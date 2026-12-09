import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import _path  # noqa: F401
import audit
import merge
import reasoned
import run_checks
from fixtures import DEMO, demo_snapshots
from lib import jsonio, paths
from lib import spec as speclib

sys.path.insert(0, DEMO)
import plant  # noqa: E402

DATE = "2026-12-05T09:00:00Z"
NOTES = os.path.join(DEMO, "reasoning", "vulnerable.notes.json")


class AuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="stillopen-audit-")
        cls.app = plant.materialize(os.path.join(DEMO, "vulnerable-app"), os.path.join(cls.work, "app"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def run_main(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = audit.main(args)
        return code, out.getvalue(), err.getvalue()

    def test_one_command_writes_the_report(self):
        out = os.path.join(self.work, "full")
        report = audit.audit(self.app, out, snapshots=demo_snapshots("vulnerable"), notes=NOTES,
                             app_name="Acme Insights (demo)", generated_at=DATE)
        self.assertEqual(sorted(os.listdir(out)), ["checks.json", "findings.json", "reasoned.json", "recon.json",
                                                   "report.html"])
        specs = speclib.load_all(paths.CHECKS_DIR)
        fragments = [run_checks.run(self.app, demo_snapshots("vulnerable"), specs=specs),
                     reasoned.build(self.app, jsonio.load(NOTES), specs)]
        expected = merge.merge(fragments, specs, "Acme Insights (demo)", DATE)
        self.assertEqual([f["id"] for f in report["findings"]], [f["id"] for f in expected["findings"]])
        self.assertEqual(jsonio.load(os.path.join(out, "findings.json"))["findings"][0]["id"],
                         report["findings"][0]["id"])

    def test_summary(self):
        code, printed, _ = self.run_main(["--root", self.app, "--out", os.path.join(self.work, "plain"),
                                          "--date", DATE])
        lines = printed.splitlines()
        self.assertEqual(code, 0)
        self.assertRegex(lines[0], r"^\d+ problems found by \d+ checks \(\d+ critical, .*\)\.$")
        for line in lines[1:4]:
            self.assertRegex(line, r"^- \[(critical|high)\] .+ \([A-Z]+-\d{3}, [^ )]+:\d+\)$")
        self.assertIn("Could not check 13:", printed)
        self.assertRegex(printed, r"\n  PW-001: .{10,}\n")
        self.assertRegex(printed, r"\n  AUTH-002: No Supabase snapshot was collected")
        self.assertNotIn("Provider settings", printed)
        self.assertTrue(lines[-1].startswith("Report: ") and lines[-1].endswith("report.html"))

    def test_default_folder_and_gitignore_tip(self):
        project = os.path.join(self.work, "tip")
        shutil.copytree(self.app, project)
        code, printed, _ = self.run_main(["--root", project, "--date", DATE])
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(os.path.join(project, ".stillopen", "report.html")))
        self.assertIn("Tip: add .stillopen/ to .gitignore", printed)
        with open(os.path.join(project, ".gitignore"), "a", encoding="utf-8") as handle:
            handle.write("\n.stillopen/\n")
        self.assertNotIn("Tip:", self.run_main(["--root", project, "--date", DATE])[1])

    def test_the_tip_reads_gitignore_as_git_does(self):
        project = os.path.join(self.work, "gitignore")
        os.makedirs(project)
        cases = {
            ".stillopen/\n": True, "/.stillopen/\n": True, ".stillopen\n": True,
            ".stillopen/*\n": True, ".stillopen/**\n": True, "**/.stillopen\n": True, "*\n": True,
            ".still*/\n": True, "# .stillopen/\n": False, "node_modules/\n": False,
            ".stillopen/\n!.stillopen/\n": False, "!.stillopen/\n.stillopen/\n": True,
        }
        for text, expected in cases.items():
            with open(os.path.join(project, ".gitignore"), "w", encoding="utf-8") as handle:
                handle.write(text)
            self.assertEqual(audit.ignored(project), expected, text)

    def test_reuses_snapshots_in_the_output_folder(self):
        out = os.path.join(self.work, "reuse")
        shutil.copytree(demo_snapshots("vulnerable"), os.path.join(out, "snapshots"))
        code, printed, _ = self.run_main(["--root", self.app, "--out", out, "--date", DATE])
        self.assertEqual(code, 0)
        self.assertNotIn("AUTH-002", printed.split("Could not check")[-1])
        checks = {item["id"]: item["outcome"] for item in jsonio.load(os.path.join(out, "findings.json"))
                  ["coverage"]["checks"]}
        self.assertEqual(checks["AUTH-002"], "failed")
        self.assertIn("Provider settings from %s: dns (collected 2026-12-04T00:00:00Z), github " % os.path.join(
            out, "snapshots"), printed)
        self.assertIn("supabase (collected 2026-12-04T00:00:00Z)", printed)

    def test_two_probe_files_from_separate_scans(self):
        """Regression: two scans' results, both numbering their events from scan:1, stopped the audit with a
        duplicate event id."""
        from test_merge import scan_fragment
        out = os.path.join(self.work, "two-scans")
        files = []
        for n, (key, path) in enumerate((("a", "/api/a"), ("b", "/api/b")), start=1):
            files.append(os.path.join(self.work, "scan-%d.json" % n))
            jsonio.dump(scan_fragment(key, "failed", "", "2026-12-06T1%d:00:0%%d.000Z" % n, path), files[-1])
        code, _printed, err = self.run_main(["--root", self.app, "--out", out, "--probe", files[0], "--probe",
                                             files[1]])
        self.assertEqual(code, 0, err)
        report = jsonio.load(os.path.join(out, "findings.json"))
        ids = [item["id"] for item in report["run"]["activity"]]
        self.assertIn("scan:1", ids)
        self.assertIn("scan2:1", ids)
        self.assertEqual(len(ids), len(set(ids)))
        live = [step["event"] for item in report["findings"] if item["check_id"] == "AUTH-002"
                for step in item["trace"] if step["event"] and step["event"].startswith("scan")]
        self.assertEqual(sorted(live), ["scan2:1", "scan:1"])

    def test_a_second_run_ignores_its_own_output(self):
        project = os.path.join(self.work, "rerun")
        shutil.copytree(self.app, project)
        out = os.path.join(project, ".stillopen")
        first = audit.audit(project, out, generated_at=DATE)
        scanned = jsonio.load(os.path.join(out, "recon.json"))["files_scanned"]
        # Output that would add findings if the scan read it: a copy of a flawed route and some logs.
        logs = os.path.join(out, "logs", "app")
        os.makedirs(logs)
        shutil.copy(os.path.join(project, "app", "api", "dashboard", "route.ts"), os.path.join(out, "route.ts"))
        with open(os.path.join(logs, "app.jsonl"), "w", encoding="utf-8") as handle:
            handle.write('{"time": "2026-12-05T00:00:00Z", "event": "x"}\n')
        second = audit.audit(project, out, generated_at=DATE)
        self.assertEqual(jsonio.load(os.path.join(out, "recon.json"))["files_scanned"], scanned)
        self.assertEqual([f["id"] for f in first["findings"]], [f["id"] for f in second["findings"]])

    def test_an_output_folder_inside_the_project_must_be_the_skipped_one(self):
        code, _, err = self.run_main(["--root", self.app, "--out", os.path.join(self.app, "reports")])
        self.assertEqual(code, 2)
        self.assertIn("the scan skips only that folder", err)
        self.assertFalse(os.path.exists(os.path.join(self.app, "reports")))
        self.assertEqual(self.run_main(["--root", self.app, "--out", os.path.join(self.app, ".stillopen"),
                                        "--date", DATE])[0], 0)

    def test_bad_input(self):
        code, _, err = self.run_main(["--root", os.path.join(self.work, "missing")])
        self.assertEqual(code, 2)
        self.assertIn("No such folder", err)
        notes = jsonio.load(NOTES)
        notes["notes"][0]["files"][0]["line"] = 9999
        broken = os.path.join(self.work, "broken.notes.json")
        jsonio.dump(notes, broken)
        code, _, err = self.run_main(["--root", self.app, "--out", os.path.join(self.work, "broken"),
                                      "--notes", broken])
        self.assertEqual(code, 2)
        self.assertIn("Audit stopped:", err)

    def test_files_that_are_not_what_their_option_needs(self):
        def saved(name, data):
            path = os.path.join(self.work, name)
            jsonio.dump(data, path)
            return path

        out = os.path.join(self.work, "shapes")
        cases = (
            (["--notes", saved("list.notes.json", [])], "is not a reasoning notes file"),
            (["--notes", saved("bad.notes.json", {"notes": 5})], "notes is not a list"),
            (["--hunt", saved("empty.hunt.json", {})], "is not hunt.json from hunt.py"),
            (["--hunt", saved("list.hunt.json", [])], "is not hunt.json from hunt.py"),
            (["--probe", saved("list.probe.json", [])], "is not a probe result"),
            (["--probe", saved("empty.probe.json", {})], "missing tool"),
            (["--snapshots", os.path.join(self.work, "no-such-folder")], "--snapshots needs the folder"),
        )
        for extra, message in cases:
            code, _, err = self.run_main(["--root", self.app, "--out", out, "--date", DATE] + extra)
            self.assertEqual(code, 2, extra)
            self.assertIn(message, err)
            self.assertNotIn("Traceback", err)

    def test_a_console_that_cannot_show_a_character(self):
        project = os.path.join(self.work, "proekt-" + "".join(chr(c) for c in (0x43f, 0x440, 0x43e)))
        shutil.copytree(self.app, project)
        env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONDONTWRITEBYTECODE="1")
        run = subprocess.run([sys.executable, os.path.join(paths.SCRIPTS_DIR, "audit.py"), "--root", project,
                              "--date", DATE], capture_output=True, env=env)
        self.assertEqual(run.returncode, 0, run.stderr.decode("cp1252", "replace"))
        self.assertIn(b"Report: ", run.stdout)
        self.assertIn(b"\\u043f", run.stdout)

if __name__ == "__main__":
    unittest.main()
