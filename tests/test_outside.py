"""Files whose real path is outside the project are never opened, wherever they are reached from.

The tests replace the real-path lookup (lib.context.real_path) instead of making links, so they run the
same on every platform: the named paths of a project resolve to a folder elsewhere, as links there would.
"""
import builtins
import contextlib
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

import _path  # noqa: F401
import audit
import probe
import reasoned
import run_checks
from fixtures import TempProject, specs
from lib import context, hunt_rules, jsonio
import plant

STRIPE = plant.PLANTS["__PLANT_STRIPE_SECRET__"]
MIGRATION = "supabase/migrations/20260101000000_init.sql"
FILES = {
    "package.json": '{"dependencies": {"next": "15.0.0", "@supabase/supabase-js": "2.0.0"}}\n',
    "app/page.tsx": "export default function Page() { return null; }\n",
    ".env": "STRIPE_SECRET_KEY=%s\n" % STRIPE,
    "linked/id_rsa.ts": 'export const key = "%s";\n' % STRIPE,
    MIGRATION: "create table public.reports (id uuid primary key, body text);\n",
    ".gitignore": ".stillopen/\n",
    ".stillopen/snapshots/supabase.json": '{"provider": "supabase", "source": "fixture", "items": {}}\n',
}
LINKED = (".env", "linked", MIGRATION, ".gitignore", ".stillopen/snapshots/supabase.json")


class Links:
    """A stand-in for context.real_path: the named paths of a project (and everything under a named folder) are
    really in another folder; every other path resolves as it does."""

    def __init__(self, root, elsewhere, *named):
        self.root = os.path.normcase(os.path.abspath(root))
        self.elsewhere = elsewhere
        self.named = [os.path.normcase(name).replace(os.sep, "/") for name in named]
        self.real = os.path.realpath

    def __call__(self, path):
        absolute = os.path.normcase(os.path.abspath(path))
        try:
            rel = os.path.relpath(absolute, self.root).replace(os.sep, "/")
        except ValueError:      # another drive
            return self.real(path)
        for name in self.named:
            if rel == name or rel.startswith(name + "/"):
                return os.path.join(self.elsewhere, rel)
        return self.real(path)


class Opened:
    """Records every file opened through open() while it is active."""

    def __init__(self):
        self.paths = []
        self.real_open = builtins.open

    def __call__(self, file, *args, **kwargs):
        if isinstance(file, str):
            self.paths.append(os.path.normcase(os.path.abspath(file)))
        return self.real_open(file, *args, **kwargs)


class OutsideTest(unittest.TestCase):
    def setUp(self):
        self.project = TempProject(FILES)
        self.root = self.project.__enter__()
        self.elsewhere = os.path.realpath(tempfile.mkdtemp(prefix="stillopen-elsewhere-"))

    def tearDown(self):
        self.project.__exit__(None, None, None)
        shutil.rmtree(self.elsewhere, ignore_errors=True)

    @contextlib.contextmanager
    def links(self, *named):
        opened = Opened()
        with mock.patch.object(context, "real_path", Links(self.root, self.elsewhere, *named)), \
                mock.patch.object(builtins, "open", opened):
            yield opened

    def assert_never_opened(self, opened, *rels):
        for rel in rels:
            path = os.path.normcase(os.path.join(self.root, *rel.split("/")))
            self.assertFalse([p for p in opened.paths if p == path or p.startswith(path + os.sep)],
                             "%s was opened" % rel)

    def test_the_planted_files_are_found_when_they_are_inside(self):
        """The positive control: without links, the env file and the migration are read and reported."""
        fragment = run_checks.run(self.root, os.path.join(self.root, ".stillopen", "snapshots"), specs=specs())
        found = {(item["check_id"], item["files"][0]["path"]) for result in fragment["checks"]
                 for item in result["findings"]}
        self.assertIn(("SEC-001", ".env"), found)
        self.assertIn(("SEC-002", "linked/id_rsa.ts"), found)
        self.assertIn(("DB-001", MIGRATION), found)
        self.assertEqual(fragment["meta"]["not_read"], [])

    def test_the_walk_leaves_out_links_to_files_and_folders(self):
        with self.links(*LINKED) as opened:
            ctx = context.Context(self.root)
        self.assertEqual(ctx.files, ["app/page.tsx", "package.json"])
        self.assertEqual(ctx.outside, [".env", ".gitignore", "linked/", MIGRATION])
        self.assertIn((".env", "its real path is outside the project"), ctx.not_read())
        self.assert_never_opened(opened, *LINKED)

    def test_a_read_by_name_is_refused(self):
        with self.links(*LINKED) as opened:
            ctx = context.Context(self.root)
            with self.assertRaises(ValueError) as caught:
                ctx.read(".env")
            with self.assertRaises(ValueError):
                ctx.read("linked/id_rsa.ts")
        self.assertIn("outside the project", str(caught.exception))
        self.assert_never_opened(opened, *LINKED)

    def test_the_checks_never_see_them(self):
        snapshots = os.path.join(self.root, ".stillopen", "snapshots")
        with self.links(*LINKED) as opened:
            fragment = run_checks.run(self.root, snapshots, specs=specs())
        found = {(item["check_id"], item["files"][0]["path"]) for result in fragment["checks"]
                 for item in result["findings"]}
        self.assertFalse({path for _check, path in found} & {".env", "linked/id_rsa.ts", MIGRATION}, found)
        self.assertEqual([item["path"] for item in fragment["meta"]["not_read"]],
                         [".env", ".gitignore", ".stillopen/snapshots/supabase.json", "linked/", MIGRATION])
        said = [event["text"] for event in fragment["meta"]["activity"] if event["action"] == "recon"]
        self.assertIn(".env (its real path is outside the project)", said[-1])
        self.assertEqual(fragment["meta"]["providers"], [], "the linked snapshot was not loaded")
        self.assert_never_opened(opened, *LINKED)

    def test_a_snapshot_folder_outside_the_project_is_still_read(self):
        folder = os.path.join(self.elsewhere, "snapshots")
        os.makedirs(folder)
        jsonio.dump({"provider": "supabase", "source": "fixture", "items": {}}, os.path.join(folder, "supabase.json"))
        with self.links(*LINKED):
            ctx = context.Context(self.root, snapshots_dir=folder)
            self.assertIsNotNone(ctx.snapshot("supabase"), "a folder the user names outside the project is theirs")

    def test_the_audit_lists_what_it_skipped_and_why(self):
        out = os.path.join(self.root, ".stillopen")
        stdout = io.StringIO()
        with self.links(*LINKED) as opened, contextlib.redirect_stdout(stdout):
            code = audit.main(["--root", self.root, "--date", "2026-12-04T09:00:00Z"])
        self.assertEqual(code, 0)
        printed = stdout.getvalue()
        self.assertIn("Did not read 5:", printed)
        self.assertIn("  .env: its real path is outside the project", printed)
        self.assertIn("  linked/: its real path is outside the project", printed)
        self.assertIn("supabase (not read: its real path is outside the project)", printed)
        self.assertIn("Tip: add .stillopen/", printed, "the linked .gitignore was not read")
        recon = jsonio.load(os.path.join(out, "recon.json"))
        self.assertEqual(recon["files_outside"], [".env", ".gitignore", "linked/", MIGRATION])
        report = jsonio.load(os.path.join(out, "findings.json"))
        self.assertTrue(any(event["action"] == "recon" and "outside the project" in event["text"]
                            for event in report["run"]["activity"]))
        self.assertFalse([item for item in report["findings"] if item["files"][0]["path"] == ".env"])
        self.assert_never_opened(opened, *LINKED)

    def test_a_reasoning_note_cannot_cite_one(self):
        note = {"check_id": "PW-001", "files": [{"path": ".env", "line": 1, "expect": "STRIPE_SECRET_KEY"}],
                "exploit_path": ["a"], "broken_step": 1, "should": "a", "actually": "a", "impact": "a"}
        with self.links(*LINKED) as opened:
            with self.assertRaises(ValueError) as caught:
                reasoned.build(self.root, {"checked": ["PW-001"], "notes": [note]}, specs())
        self.assertIn(".env is not a file in the project", str(caught.exception))
        self.assert_never_opened(opened, *LINKED)

    def test_a_file_swapped_for_a_link_after_the_walk_is_not_read(self):
        real = os.path.realpath
        target = os.path.normcase(os.path.join(self.root, "app", "page.tsx"))
        calls = {"n": 0}

        def swapping(path):
            if os.path.normcase(os.path.abspath(path)) == target:
                calls["n"] += 1
                if calls["n"] > 2:      # the walk and the check before opening see the file; then it is a link
                    return os.path.join(self.elsewhere, "page.tsx")
            return real(path)
        with mock.patch.object(context, "real_path", swapping):
            ctx = context.Context(self.root)
            self.assertIn("app/page.tsx", ctx.files)
            with self.assertRaises(ValueError):
                ctx.read("app/page.tsx")
        self.assertIn("app/page.tsx", ctx.outside)

    def test_a_long_path_prefix_is_not_a_way_out(self):
        real = os.path.realpath
        root = os.path.normcase(os.path.abspath(self.root))

        real_stat = os.stat

        def prefixed(path):     # the lookup gives the project's files a long-path prefix, but not the project
            return real(path) if os.path.normcase(os.path.abspath(path)) == root else "\\\\?\\" + real(path)

        def stat(path, *args, **kwargs):    # Windows opens a prefixed path; elsewhere only this test makes one
            if isinstance(path, str) and path.startswith("\\\\?\\"):
                path = path[4:]
            return real_stat(path, *args, **kwargs)
        with mock.patch.object(context, "real_path", prefixed), mock.patch.object(context.os, "stat", stat):
            ctx = context.Context(self.root)
            self.assertEqual(ctx.outside, [])
            self.assertIn(".env", ctx.files)
            self.assertTrue(ctx.read("package.json"))

    def test_a_network_long_path_keeps_its_share(self):
        share = "\\\\host\\share\\app"     # a folder on a network share
        self.assertEqual(context._plain("\\\\?\\UNC\\host\\share\\app"), os.path.normcase(share))
        self.assertEqual(context._plain("\\\\?\\C:\\app"), os.path.normcase("C:\\app"))

    def test_a_root_given_through_a_link_and_a_snapshot_by_its_real_path(self):
        alias = os.path.join(self.elsewhere, "alias")
        real = os.path.realpath
        snapshot = os.path.normcase(os.path.join(self.root, ".stillopen", "snapshots", "supabase.json"))

        def lookup(path):
            absolute = os.path.normcase(os.path.abspath(path))
            if absolute == os.path.normcase(alias) or absolute.startswith(os.path.normcase(alias) + os.sep):
                return real(self.root) + absolute[len(os.path.normcase(alias)):]
            if absolute == snapshot:
                return os.path.join(self.elsewhere, "supabase.json")
            return real(path)
        opened = Opened()
        with mock.patch.object(context, "real_path", lookup), mock.patch.object(builtins, "open", opened):
            # The project named through the link (`alias` really is the project), the snapshot by its real path.
            ctx = context.Context(alias, snapshots_dir=os.path.join(self.root, ".stillopen", "snapshots"))
            self.assertIsNone(ctx.snapshot("supabase"))
        self.assertFalse([p for p in opened.paths if p == snapshot], "the snapshot was opened")

    def test_files_named_on_the_command_line(self):
        snapshots = os.path.join(self.root, ".stillopen", "snapshots")
        config = os.path.join(self.root, "hunt.config.json")
        probe_result = os.path.join(self.root, "probe.json")
        for path in (config, probe_result):
            jsonio.dump({}, path)
        with self.links(".stillopen/snapshots/supabase.json", "hunt.config.json", "probe.json") as opened:
            with self.assertRaises(ValueError):
                probe.snapshot_candidates(snapshots, root=self.root)
            with self.assertRaises(ValueError):
                hunt_rules.load_config(config, root=self.root)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = audit.main(["--root", self.root, "--probe", probe_result, "--out",
                                   os.path.join(self.elsewhere, "out")])
        self.assertEqual(code, 2)
        self.assertIn("outside the project", stderr.getvalue())
        self.assert_never_opened(opened, ".stillopen/snapshots/supabase.json", "hunt.config.json", "probe.json")
        self.assertEqual(probe.snapshot_candidates(snapshots, root=self.root), [], "read when it is inside")


if __name__ == "__main__":
    unittest.main()
