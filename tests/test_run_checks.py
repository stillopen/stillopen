import os
import tempfile
import time
import unittest
from contextlib import redirect_stderr

import _path  # noqa: F401
from _path import DEMO, SKILL
from fixtures import TempProject, demo_app, demo_snapshots
from lib import context, jsonio, schema_check
import recon
import run_checks


class ReconTest(unittest.TestCase):
    def test_recon_on_the_demo(self):
        mapped = recon.recon(context.Context(demo_app("vulnerable")))
        schema = jsonio.load(os.path.join(SKILL, "schema", "recon.schema.json"))
        self.assertEqual(schema_check.validate(mapped, schema), [])
        self.assertEqual(mapped["tags"], ["fastapi", "firebase", "nextjs", "stripe", "supabase"])
        self.assertEqual(mapped["frameworks"], ["Next.js", "FastAPI"])
        self.assertEqual(mapped["providers"], ["Supabase", "Stripe", "Firebase"])
        self.assertEqual(mapped["languages"], ["JavaScript", "Python", "SQL", "TypeScript"])
        self.assertEqual(mapped["webhooks"], ["app/api/stripe/webhook/route.ts", "services/billing/app/webhooks.py"])
        folder = os.path.join(DEMO, "vulnerable-app", "supabase", "migrations")
        self.assertEqual(mapped["migrations"], ["supabase/migrations/" + name for name in sorted(os.listdir(folder))])


class RunChecksTest(unittest.TestCase):
    def test_every_check_reports_on_the_demo(self):
        fragment = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"), strict=True)
        self.assertEqual([r["id"] for r in fragment["checks"]], [m.CHECK_ID for m in run_checks.load_modules()])
        self.assertEqual({r["outcome"] for r in fragment["checks"]}, {"failed"})
        self.assertIn({"name": "supabase", "source": "fixture"}, fragment["meta"]["providers"])
        self.assertEqual({p["source"] for p in fragment["meta"]["providers"]}, {"fixture"})

    def test_checks_that_do_not_apply(self):
        with TempProject({"main.py": "print('hi')\n"}) as root:
            fragment = run_checks.run(root, strict=True)
        outcomes = {r["id"]: r["outcome"] for r in fragment["checks"]}
        self.assertEqual(outcomes["WH-001"], "not_applicable")
        self.assertEqual(outcomes["AUTH-002"], "not_applicable")
        self.assertEqual(outcomes["SEC-001"], "passed")

    def test_a_crashing_check_is_contained(self):
        class Broken:
            CHECK_ID = "SEC-001"

            @staticmethod
            def run(ctx, spec):
                raise RuntimeError("boom")
        original = run_checks.load_modules
        run_checks.load_modules = lambda: [Broken]
        try:
            with TempProject({"a.ts": ""}) as root:
                result = run_checks.run(root)["checks"][0]
                with self.assertRaises(RuntimeError):
                    run_checks.run(root, strict=True)
        finally:
            run_checks.load_modules = original
        self.assertEqual((result["outcome"], result["reason"]),
                         ("could_not_check", "The check stopped with RuntimeError."))

    def test_runs_are_byte_identical_apart_from_activity_times(self):
        def once():
            fragment = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"))
            fragment["meta"].pop("activity")
            return jsonio.dumps(fragment)
        self.assertEqual(once(), once())

    def test_activity_events(self):
        fragment = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"), strict=True)
        events = fragment["meta"]["activity"]
        actions = [e["action"] for e in events]
        self.assertEqual(actions[:3], ["scan.start", "recon", "check.run"])
        self.assertEqual(events[1]["text"], "Read %d files: Next.js, FastAPI, Supabase, Stripe, Firebase"
                         % fragment["meta"]["recon"]["files_scanned"])
        load = actions.index("snapshot.load")
        self.assertEqual(events[load]["text"], "Loaded Supabase settings from a recorded fixture")
        self.assertEqual((events[load + 1]["action"], events[load + 1]["check_id"]), ("check.run", "AUTH-002"))
        runs = [e for e in events if e["action"] == "check.run"]
        self.assertEqual([e["check_id"] for e in runs], [m.CHECK_ID for m in run_checks.load_modules()])
        by_id = {e["check_id"]: e for e in runs}
        self.assertEqual(by_id["DB-001"]["text"], "DB-001 found 2 problems")
        self.assertEqual(by_id["AUTH-002"]["source"], "config")
        schema = jsonio.load(os.path.join(SKILL, "schema", "findings.schema.json"))
        for event in events:
            self.assertEqual(schema_check.validate_def(event, schema, "event"), [])
            self.assertIsInstance(event["duration_ms"] or 0, int)


class HostileProjectTest(unittest.TestCase):
    """No file of the project stops the audit, hangs it, or makes a check pass over what it did not read."""

    def run_on(self, files):
        with TempProject(files) as root:
            return {item["id"]: item for item in run_checks.run(root, strict=True)["checks"]}

    def test_manifests_of_any_shape(self):
        deep = "[" * 100000
        cases = {"pyproject.toml": ("project = 1\n", "[project]\ndependencies = [1]\n", "[project]\ndependencies = 1\n",
                                    "a = " + deep),
                 "package.json": ("[]", "1", '{"dependencies": [1]}', deep), "deep.py": ("x = " + "-" * 100000 + "1\n",)}
        for name, texts in cases.items():
            for text in texts:
                with self.subTest(name, text=text[:40]):
                    with TempProject({name: text}) as root:
                        self.assertEqual(recon.recon(context.Context(root))["tags"], [])

    def test_pyproject_dependencies_without_a_toml_parser(self):
        text = ('[build-system]\nrequires = ["x"]\n\n[project] # app\nname = "a"\ndependencies = [\n  "fastapi>=0.1", # web\n'
                "  'uvicorn[standard]',\n  # \"flask\",\n]\n\n[tool.x]\ndependencies = [\"django\"]\n")
        self.assertEqual(recon._plain_dependencies(text), ["fastapi>=0.1", "uvicorn[standard]"])
        self.assertEqual(recon.pyproject_dependencies(text), ["fastapi>=0.1", "uvicorn[standard]"])
        self.assertEqual(recon._plain_dependencies('[tool.x]\ndependencies = ["django"]\n'), [])
        self.assertEqual(recon._plain_dependencies('[project]\nname = "a"\n[tool.x]\ndependencies = ["b"]\n'), [])

    def test_python_that_does_not_parse_is_no_pass(self):
        app = "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/x')\ndef x():\n    return 1\n%s"
        manifest = {"requirements.txt": "fastapi\nsqlalchemy\n"}
        fine = self.run_on(dict(manifest, **{"main.py": app % ""}))
        broken = self.run_on(dict(manifest, **{"main.py": app % "x = = 1\n"}))
        self.assertEqual(fine["APP-003"]["outcome"], "passed")
        self.assertEqual({name for name in run_checks._PYTHON_CODE if broken[name]["outcome"] == "passed"}, set())
        self.assertIn("main.py did not parse", broken["APP-003"]["reason"])
        script = self.run_on(dict(manifest, **{"main.py": app % "", "tools/old.py": "print 'hi'\n"}))
        self.assertEqual(script["APP-003"]["outcome"], "passed", "a script that is no part of the app")

    def test_long_lines_of_brackets_and_slashes(self):
        """Each took minutes: work grew with the square of the line's length."""
        cases = {"a.ts": ("(" * 15000 + ")" * 15000, "/[" * 15000, "a<" * 15000),
                 "schema.prisma": ("enum A {\n" * 15000,),
                 "supabase/migrations/1.sql": ("do $$ begin " + "foreach t in array array['a'] loop " * 6000 + "end $$;",
                                               "do $$ begin " + "for f in select 1 loop " * 6000 + "end $$;",
                                               "create table a(" * 8000)}
        for name, texts in cases.items():
            for text in texts:
                with self.subTest(name, text=text[:20]):
                    began = time.monotonic()
                    self.run_on({name: text, "package.json": '{"dependencies": {"next": "15.0.0"}}'})
                    self.assertLess(time.monotonic() - began, 30)

    def test_a_missing_root_is_an_error(self):
        with tempfile.TemporaryDirectory() as folder, open(os.devnull, "w") as quiet, redirect_stderr(quiet):
            for main in (run_checks.main, recon.main):
                self.assertEqual(main(["--root", os.path.join(folder, "none"), "--out",
                                       os.path.join(folder, "out.json")]), 2)
            self.assertEqual(os.listdir(folder), [])


if __name__ == "__main__":
    unittest.main()
