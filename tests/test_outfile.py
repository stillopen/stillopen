"""Output files are never written through links: the .stillopen folder and every file in it, collect's and the hunt's
output, and a file named on its own. The link checks are mocked (lib.outfile.link_at, names_of and real), so these
tests run the same on every platform, with no rights to make links; one real hard link is the positive control."""
import argparse
import io
import os
import shutil
import stat
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import _path  # noqa: F401
import audit
import collect
import hunt
import merge
import probe
import recon
import render
import run_checks
import snapshot
from fake_cli import FakeRunner, vercel_handler
from fixtures import TempProject, specs
from lib import hunt_commands, jsonio, outfile
from lib.collectors import base, vercel
from lib.collectors.base import epoch_of

SENTINEL = "DO NOT OVERWRITE"
NOW = epoch_of("2026-12-04T09:00:00Z")


def links(*paths):
    """A stand-in for outfile.link_at: these paths (made absolute) are links, nothing else is."""
    marked = {os.path.normcase(os.path.abspath(path)) for path in paths}
    return mock.patch.object(outfile, "link_at", lambda path: os.path.normcase(os.path.abspath(path)) in marked)


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def write(path, text=SENTINEL):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="stillopen-outfile-")
        self.out = os.path.join(self.work, "out")
        os.makedirs(os.path.join(self.out, "sub"))

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def test_a_plain_path_passes(self):
        path = os.path.join(self.out, "sub", "a.json")
        self.assertEqual(outfile.check(path, self.out), os.path.abspath(path))
        write(path)
        self.assertEqual(outfile.check(path, self.out), os.path.abspath(path))
        self.assertEqual(outfile.check(os.path.join(self.out, "new", "b.json"), self.out),
                         os.path.abspath(os.path.join(self.out, "new", "b.json")))

    def test_a_link_anywhere_from_the_folder_down(self):
        path = write(os.path.join(self.out, "sub", "a.json"))
        for linked in (self.out, os.path.join(self.out, "sub"), path):
            with self.subTest(linked), links(linked):
                with self.assertRaises(outfile.LinkedOutput) as caught:
                    outfile.check(path, self.out)
                self.assertIn("%s is a link (a symbolic link or a junction)" % os.path.abspath(linked),
                              str(caught.exception))
        with links(self.out):
            self.assertEqual(outfile.check(path, self.out, own_folder=False), os.path.abspath(path),
                             "a folder named on the command line is not judged")
        with links(self.work):
            self.assertEqual(outfile.check(path, self.out), os.path.abspath(path), "nor any folder above it")

    def test_a_hard_link(self):
        path = write(os.path.join(self.out, "a.json"))
        with mock.patch.object(outfile, "names_of", lambda found: 2):
            with self.assertRaises(outfile.LinkedOutput) as caught:
                outfile.check(path, self.out)
        self.assertIn("the file has 2 names (a hard link)", str(caught.exception))

    def test_a_real_hard_link_is_refused_and_its_other_name_kept(self):
        """Positive control without a mock: a hard link needs no special rights on any platform."""
        outside = write(os.path.join(self.work, "elsewhere", "sentinel.txt"))
        inside = os.path.join(self.out, "findings.json")
        os.link(outside, inside)
        with self.assertRaises(outfile.LinkedOutput):
            jsonio.dump({"a": 1}, inside, self.out)
        self.assertEqual(read(outside), SENTINEL)

    def test_a_real_path_outside(self):
        path = os.path.join(self.out, "a.json")
        elsewhere = os.path.join(self.work, "elsewhere", "a.json")
        real = lambda found: elsewhere if os.path.abspath(found) == os.path.abspath(path) else found  # noqa: E731
        with mock.patch.object(outfile, "real", real):
            with self.assertRaises(outfile.LinkedOutput) as caught:
                outfile.check(path, self.out)
        self.assertIn("its real path, %s, is outside the output folder" % elsewhere, str(caught.exception))

    def test_not_inside_the_folder(self):
        for path in (self.out, os.path.join(self.out, "..", "a.json"), os.path.join(self.work, "a.json")):
            with self.subTest(path):
                with self.assertRaises(outfile.LinkedOutput) as caught:
                    outfile.check(path, self.out)
                self.assertIn("is not inside the output folder %s." % os.path.abspath(self.out), str(caught.exception))

    def test_a_file_named_on_its_own(self):
        stillopen = os.path.join(self.work, "app", ".stillopen")
        path = os.path.join(stillopen, "probe-scan.json")
        os.makedirs(stillopen)
        with links(stillopen):
            with self.assertRaises(outfile.LinkedOutput):
                jsonio.dump({"a": 1}, path)
            with self.assertRaises(outfile.LinkedOutput):
                outfile.check_file(os.path.join(stillopen, "deeper", "x.json"))
        self.assertEqual(os.listdir(stillopen), [], "nothing was made through the link")
        plain = os.path.join(self.work, "mine", "findings.json")
        os.makedirs(os.path.dirname(plain))
        with links(os.path.dirname(plain)):
            with self.assertRaises(outfile.LinkedOutput) as caught:
                jsonio.dump({"a": 1}, plain)
        self.assertIn("%s is a link" % os.path.dirname(plain), str(caught.exception), "the file's own folder is judged")
        with links(self.work):
            jsonio.dump({"a": 1}, plain)
        self.assertEqual(jsonio.load(plain), {"a": 1}, "a folder above it is the user's own")
        with links(plain):
            with self.assertRaises(outfile.LinkedOutput):
                jsonio.dump({"a": 2}, plain)

    def test_prepare(self):
        stillopen = os.path.join(self.work, ".stillopen")
        for linked in (stillopen, os.path.join(stillopen, "logs")):
            with self.subTest(linked):
                os.makedirs(linked, exist_ok=True)
                with links(linked):
                    with self.assertRaises(outfile.LinkedOutput):
                        outfile.prepare(os.path.join(stillopen, "logs", "vercel"))
        with links(os.path.join(self.work, "hunt-out")):
            with self.assertRaises(outfile.LinkedOutput):
                outfile.prepare(os.path.join(self.work, "hunt-out"))
        self.assertEqual(outfile.prepare(os.path.join(self.work, "hunt-out")),
                         os.path.abspath(os.path.join(self.work, "hunt-out")))

    def test_what_counts_as_a_link(self):
        """link_at reads the name itself: a symbolic link, or a Windows reparse point (st_file_attributes) whose tag
        names another place (a junction, a symbolic link) or cannot be read. A cloud placeholder's tag names no other
        place: it is the file itself."""
        reparse = 0x400

        def found(mode, tag=0, attributes=0):
            return types.SimpleNamespace(st_mode=mode, st_reparse_tag=tag, st_file_attributes=attributes, st_nlink=1)
        cases = (("symbolic link", found(stat.S_IFLNK | 0o777), True),
                 ("junction", found(stat.S_IFDIR | 0o755, 0xA0000003, reparse), True),
                 ("Windows symbolic link", found(stat.S_IFREG | 0o644, 0xA000000C, reparse), True),
                 ("a reparse point whose tag is not read", found(stat.S_IFDIR | 0o755, 0, reparse), True),
                 ("cloud placeholder", found(stat.S_IFDIR | 0o755, 0x9000001A, reparse), False),
                 ("a tag without the reparse attribute", found(stat.S_IFDIR | 0o755, 0xA0000003), False),
                 ("plain file", found(stat.S_IFREG | 0o644), False),
                 ("another system's file", types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_nlink=1), False))
        for name, answer, want in cases:
            with self.subTest(name), mock.patch.object(os, "lstat", return_value=answer):
                self.assertEqual(outfile.link_at("anything"), want)
        with mock.patch.object(os, "lstat", side_effect=FileNotFoundError):
            self.assertFalse(outfile.link_at("missing"))
        with mock.patch.object(os, "lstat", return_value=mock.Mock(st_mode=stat.S_IFREG | 0o644, st_nlink=3)):
            self.assertEqual(outfile.names_of("x"), 3)

    def test_a_file_is_renamed_into_place(self):
        path = os.path.join(self.out, "sub", "a.json")
        jsonio.dump({"a": 1}, path, self.out)
        jsonio.dump({"a": 2}, path, self.out)
        self.assertEqual(jsonio.load(path), {"a": 2})
        self.assertEqual(sorted(os.listdir(os.path.join(self.out, "sub"))), ["a.json"], "no temporary file is left")
        with mock.patch.object(os, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                jsonio.dump({"a": 3}, path, self.out)
        self.assertEqual(jsonio.load(path), {"a": 2})
        self.assertEqual(sorted(os.listdir(os.path.join(self.out, "sub"))), ["a.json"], "nor one that failed")

    def test_a_hard_link_made_after_the_check_is_replaced(self):
        """The review's race, run between the check and the write: the file it named keeps its content."""
        victim = write(os.path.join(self.work, "victim.txt"), "keep")
        target = os.path.join(self.out, "hunt.json")
        made = os.makedirs

        def racing(path, exist_ok=False, **kwargs):
            made(path, exist_ok=exist_ok, **kwargs)
            if not os.path.lexists(target):
                os.link(victim, target)
        with mock.patch.object(outfile.os, "makedirs", racing):
            outfile.write_text(target, "new", self.out)
        self.assertEqual(read(victim), "keep")
        self.assertEqual(read(target), "new")
        self.assertEqual(outfile.names_of(target), 1)

    def test_a_folder_turned_into_a_link_after_the_check(self):
        """The review's junction race, portably: the output folder becomes a link once the file's folder is made. The
        folders are looked at again before anything is written."""
        target = os.path.join(self.out, "sub", "hunt.json")
        made, turned = os.makedirs, []

        def racing(path, exist_ok=False, **kwargs):
            made(path, exist_ok=exist_ok, **kwargs)
            turned.append(os.path.abspath(self.out))
        is_link = outfile.link_at
        with mock.patch.object(outfile.os, "makedirs", racing), \
                mock.patch.object(outfile, "link_at", lambda path: os.path.abspath(path) in turned or is_link(path)):
            with self.assertRaises(outfile.LinkedOutput) as caught:
                outfile.write_text(target, "x", self.out)
        self.assertIn("%s is a link" % os.path.abspath(self.out), str(caught.exception))
        self.assertEqual(os.listdir(os.path.join(self.out, "sub")), [])

    def test_where_the_file_landed_is_checked(self):
        target = os.path.join(self.out, "a.json")
        elsewhere = os.path.join(self.work, "elsewhere", "a.json")
        real = outfile.real
        with mock.patch.object(outfile, "real", lambda path: elsewhere if os.path.abspath(path) == target
                               and os.path.exists(target) else real(path)):
            with self.assertRaises(outfile.LinkedOutput) as caught:
                outfile.write_text(target, "x", self.out)
        self.assertIn("did not land inside the output folder", str(caught.exception))
        self.assertFalse(os.path.exists(target), "what was written is removed")
        write(target, "theirs")
        with mock.patch.object(os.path, "samestat", lambda a, b: False):
            with self.assertRaises(outfile.LinkedOutput):
                jsonio.dump({"a": 1}, os.path.join(self.out, "b.json"), self.out)
        self.assertEqual(read(target), "theirs")

    def test_the_real_checks(self):
        """link_at, names_of and real on plain files, so the mocks stand in for something that works."""
        path = write(os.path.join(self.out, "a.json"))
        self.assertFalse(outfile.link_at(path))
        self.assertFalse(outfile.link_at(self.out))
        self.assertEqual(outfile.names_of(path), 1)
        self.assertEqual(outfile.names_of(self.out), 1)
        self.assertEqual(outfile.names_of(os.path.join(self.out, "missing")), 1)
        other = os.path.join(self.out, "b.json")
        os.link(path, other)
        self.assertEqual(outfile.names_of(path), 2)


class MergeOutTest(unittest.TestCase):
    """merge.py --out goes through the shared writer. The review of builder A's part: --out in a folder that is a
    junction (Windows) or a symbolic link (elsewhere) to another folder was written there."""

    def test_a_linked_folder_is_refused(self):
        base = tempfile.mkdtemp(prefix="stillopen-merge-out-")
        self.addCleanup(shutil.rmtree, base, True)
        elsewhere, link = os.path.join(base, "elsewhere"), os.path.join(base, "out-link")
        os.mkdir(elsewhere)
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(elsewhere, link)
        else:
            os.symlink(elsewhere, link)
        fragment = os.path.join(base, "fragment.json")
        with TempProject({"app/page.tsx": "export default function Page() { return null }\n"}) as root:
            jsonio.dump(run_checks.run(root, None, specs=specs()), fragment)
        said = io.StringIO()
        with redirect_stderr(said):
            code = merge.main(["--fragments", fragment, "--out", os.path.join(link, "findings.json"), "--app-name",
                               "App", "--date", "2026-12-04T05:00:00Z"])
        self.assertEqual((code, os.listdir(elsewhere)), (2, []))
        self.assertIn("Merge failed: Not writing", said.getvalue())
        self.assertIn("%s is a link" % link, said.getvalue())
        plain = os.path.join(base, "plain", "findings.json")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(merge.main(["--fragments", fragment, "--out", plain, "--app-name", "App", "--date",
                                         "2026-12-04T05:00:00Z"]), 0)
        self.assertEqual(jsonio.load(plain)["tool"], "stillopen")

    def test_the_output_is_checked_before_the_merge(self):
        base = tempfile.mkdtemp(prefix="stillopen-merge-first-")
        self.addCleanup(shutil.rmtree, base, True)
        broken = write(os.path.join(base, "broken.json"), "[1, 2]")
        target = write(os.path.join(base, "findings.json"))
        said = io.StringIO()
        with links(target), redirect_stderr(said):
            code = merge.main(["--fragments", broken, "--out", target, "--app-name", "App"])
        self.assertEqual(code, 2)
        self.assertIn("%s is a link" % target, said.getvalue(), "the link is named before the fragments are read")
        self.assertEqual(read(target), SENTINEL)

    def test_a_hard_link_made_while_merging_is_refused(self):
        base = tempfile.mkdtemp(prefix="stillopen-merge-race-")
        self.addCleanup(shutil.rmtree, base, True)
        victim = write(os.path.join(base, "victim.txt"), "keep")
        out = os.path.join(base, "out", "findings.json")
        os.makedirs(os.path.dirname(out))
        fragment = os.path.join(base, "fragment.json")
        with TempProject({"app/page.tsx": "export default function Page() { return null }\n"}) as root:
            jsonio.dump(run_checks.run(root, None, specs=specs()), fragment)
        merged = merge.merge

        def racing(*args, **kwargs):
            os.link(victim, out)     # made after merge.py checked --out, before it writes
            return merged(*args, **kwargs)
        said = io.StringIO()
        with mock.patch.object(merge, "merge", racing), redirect_stderr(said):
            code = merge.main(["--fragments", fragment, "--out", out, "--app-name", "App", "--date",
                               "2026-12-04T05:00:00Z"])
        self.assertEqual(code, 2)
        self.assertIn("2 names (a hard link)", said.getvalue(), "the shared writer checks again as it writes")
        self.assertEqual(read(victim), "keep")


class AuditTest(unittest.TestCase):
    """The review's case: a .stillopen/recon.json that is a link to a file elsewhere."""

    def setUp(self):
        self.project = TempProject({"app/page.tsx": "export default function Page() { return null }\n"})
        self.root = self.project.__enter__()
        self.out = os.path.join(self.root, ".stillopen")

    def tearDown(self):
        self.project.__exit__(None, None, None)

    def run_audit(self):
        printed, said = io.StringIO(), io.StringIO()
        with redirect_stdout(printed), redirect_stderr(said):
            code = audit.main(["--root", self.root, "--date", "2026-12-04T05:00:00Z"])
        return code, said.getvalue()

    def test_a_linked_output_file_stops_the_audit_before_anything_is_written(self):
        target = write(os.path.join(self.out, "recon.json"))
        with links(target):
            code, said = self.run_audit()
        self.assertEqual(code, 2)
        self.assertIn("Audit stopped: Not writing %s: %s is a link" % (target, target), said)
        self.assertEqual(read(target), SENTINEL)
        self.assertEqual(sorted(os.listdir(self.out)), ["recon.json"], "nothing else was written either")
        # Control: the same run without the link writes everything.
        code, _said = self.run_audit()
        self.assertEqual(code, 0)
        self.assertEqual(sorted(os.listdir(self.out)), sorted(audit.OUTPUTS[:2] + audit.OUTPUTS[3:]))

    def test_every_output_is_checked_before_any_is_written(self):
        target = write(os.path.join(self.out, "report.html"))
        with links(target):
            code, said = self.run_audit()
        self.assertEqual(code, 2)
        self.assertIn("Not writing %s" % target, said)
        self.assertEqual(sorted(os.listdir(self.out)), ["report.html"], "not even recon.json was written")
        self.assertEqual(read(target), SENTINEL)

    def test_a_folder_below_a_linked_stillopen(self):
        """--out below a .stillopen folder elsewhere that is a link: judged from .stillopen down, so nothing is made
        through it."""
        work = tempfile.mkdtemp(prefix="stillopen-above-")
        self.addCleanup(shutil.rmtree, work, True)
        above = os.path.join(work, ".stillopen")
        os.makedirs(above)
        printed, said = io.StringIO(), io.StringIO()
        with links(above), redirect_stdout(printed), redirect_stderr(said):
            code = audit.main(["--root", self.root, "--out", os.path.join(above, "run"), "--date",
                               "2026-12-04T05:00:00Z"])
        self.assertEqual(code, 2)
        self.assertIn("%s is a link" % above, said.getvalue())
        self.assertEqual(os.listdir(above), [])

    def test_a_linked_output_folder(self):
        os.makedirs(self.out)
        with links(self.out):
            code, said = self.run_audit()
        self.assertEqual(code, 2)
        self.assertIn("is a link", said)
        self.assertEqual(os.listdir(self.out), [])

    def test_a_hard_linked_report(self):
        outside = write(os.path.join(os.path.dirname(self.root), "elsewhere-%s.html" % os.path.basename(self.root)))
        self.addCleanup(os.remove, outside)
        os.makedirs(self.out)
        os.link(outside, os.path.join(self.out, "report.html"))
        code, said = self.run_audit()
        self.assertEqual(code, 2)
        self.assertIn("2 names (a hard link)", said)
        self.assertEqual(read(outside), SENTINEL)


class WritersTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="stillopen-writers-")

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def test_collect(self):
        logs = os.path.join(self.work, "logs")
        page = write(os.path.join(logs, "vercel-requests", "page-0001.jsonl"))
        args = ["--out", logs, "--vercel-project", "acme-web", "--yes", "--days", "2"]

        def run():
            said, printed = io.StringIO(), io.StringIO()
            with redirect_stderr(said):
                code = collect.main(args, stdin=io.StringIO(), stdout=printed,
                                    runner=FakeRunner(vercel_handler([[NOW - 60]])), sleep=lambda s: None,
                                    now=lambda: NOW)
            return code, said.getvalue()
        with links(page):
            code, said = run()
        self.assertEqual(code, 1)
        self.assertIn("Collect failed for Vercel: Not writing %s: %s is a link" % (page, page), said)
        self.assertEqual(read(page), SENTINEL)
        with links(logs):
            code, said = run()
        self.assertEqual(code, 1)
        self.assertIn("Collect failed: Not writing %s: %s is a link" % (logs, logs), said)
        self.assertEqual(run()[0], 0, "control: without a link the same run works")
        self.assertNotEqual(read(page), SENTINEL)

    def test_a_dangling_gitignore_link_is_not_written_through(self):
        """A .gitignore that is a link, even one that leads nowhere, is never written through, and no log is written
        beside it: git does not read a .gitignore that is a link, so the raw logs would not be kept out of git."""
        logs = os.path.join(self.work, "logs2")
        os.makedirs(logs)
        ignore = os.path.abspath(os.path.join(logs, ".gitignore"))
        stood, real_lstat, real_link = os.lstat(logs), base.outfile._lstat, base.outfile.link_at
        args = argparse.Namespace(vercel_project="acme-web", vercel_activity=False, vercel_scope=None)
        with mock.patch.object(base.outfile, "_lstat", lambda path: stood if os.path.abspath(path) == ignore
                               else real_lstat(path)), \
                mock.patch.object(base.outfile, "link_at", lambda path: os.path.abspath(path) == ignore
                                  or real_link(path)):
            with self.assertRaises(base.outfile.LinkedOutput):
                base.ensure_gitignore(logs)
            with self.assertRaises(base.outfile.LinkedOutput):
                vercel.collect(FakeRunner(vercel_handler([[NOW - 60]])), args, NOW - 3600, NOW, logs, lambda s: None)
        self.assertEqual(os.listdir(logs), [], "nothing was written through it, nor beside it")
        out = vercel.collect(FakeRunner(vercel_handler([[NOW - 60]])), args, NOW - 3600, NOW, logs, lambda s: None)
        self.assertEqual(out[0]["rows"], 1, "control: without the link the same run works")

    def test_hunt(self):
        logs = os.path.join(self.work, "logs")
        write(os.path.join(logs, "supabase-auth", "x.jsonl"), "")
        out = os.path.join(self.work, "hunt-out")
        target = write(os.path.join(out, "timeline.csv"))
        said = io.StringIO()
        with links(target), redirect_stderr(said):
            code = hunt.main([logs, "--out", out, "--quiet"], stdout=io.StringIO())
        self.assertEqual(code, 1)
        self.assertIn("Hunt failed: Not writing %s" % target, said.getvalue())
        self.assertEqual(read(target), SENTINEL)
        self.assertFalse(os.path.exists(os.path.join(out, "hunt.json")), "checked before anything was written")
        self.assertEqual(hunt.main([logs, "--out", out, "--quiet"], stdout=io.StringIO()), 0)

    def test_hunt_commands(self):
        result = os.path.join(self.work, "hunt.json")
        jsonio.dump({"hits": []}, result)
        out = os.path.join(self.work, "pivots")
        target = write(os.path.join(out, "pivot-customer.txt"))
        printed = io.StringIO()
        with links(target):
            code = hunt_commands.run("pivot", [result, "--out", out], printed)
        self.assertEqual(code, 1)
        self.assertIn("Pivot failed: Not writing %s" % target, printed.getvalue())
        self.assertEqual(read(target), SENTINEL)
        self.assertEqual(os.listdir(out), ["pivot-customer.txt"], "every file is checked before any is written")
        json_out = write(os.path.join(self.work, "pivots.json"))
        with links(json_out):
            self.assertEqual(hunt_commands.run("pivot", [result, "--json", json_out], io.StringIO()), 1)
        self.assertEqual(read(json_out), SENTINEL)
        self.assertEqual(hunt_commands.run("pivot", [result, "--out", out], io.StringIO()), 0)

    def test_a_live_scan_checks_its_output_before_any_request(self):
        with TempProject({"app/api/x/route.ts": "export async function GET() { return Response.json({}) }\n"}) as root:
            out = write(os.path.join(root, ".stillopen", "probe-scan.json"))
            printed = io.StringIO()
            with links(out), mock.patch.object(probe.probing.Client, "fetch", side_effect=AssertionError("asked")):
                code = probe.scan_main(["--root", root, "--base-url", "http://127.0.0.1:9", "--confirm", "127.0.0.1",
                                        "--out", out], stdout=printed, env={})
            self.assertEqual(code, 2)
            self.assertIn("Not writing %s" % out, printed.getvalue())
            said = io.StringIO()
            with links(out), redirect_stderr(said), \
                    mock.patch.object(probe.probing.Client, "fetch", side_effect=AssertionError("asked")):
                code = probe.main(["p01", "--base-url", "http://127.0.0.1:9", "--confirm", "127.0.0.1", "--out", out,
                                   "--candidate", "https://elsewhere.example"])
            self.assertEqual(code, 2)
            self.assertIn("Not writing %s" % out, said.getvalue())
            self.assertEqual(read(out), SENTINEL)

    def test_render_recon_and_snapshot(self):
        with TempProject({"app/page.tsx": "export default function Page() { return null }\n"}) as root:
            findings = os.path.join(self.work, "findings.json")
            jsonio.dump(merge.merge([run_checks.run(root, None, specs=specs())], specs(), "Acme",
                                    "2026-12-04T05:00:00Z"), findings)
            self.assertEqual(recon.main(["--root", root, "--out", os.path.join(self.work, "recon.json")]), 0)
            stillopen = os.path.join(root, ".stillopen")
            os.makedirs(stillopen)
            said = io.StringIO()
            with links(stillopen), redirect_stderr(said):
                self.assertEqual(recon.main(["--root", root, "--out", os.path.join(stillopen, "recon.json")]), 2)
            self.assertIn("Nothing written: Not writing", said.getvalue())
            self.assertEqual(os.listdir(stillopen), [])
        page = write(os.path.join(self.work, "report.html"))
        said = io.StringIO()
        with links(page), redirect_stderr(said):
            self.assertEqual(render.main(["--findings", findings, "--out", page]), 2)
        self.assertIn("Render failed: Not writing", said.getvalue())
        self.assertEqual(read(page), SENTINEL)
        self.assertEqual(render.main(["--findings", findings, "--out", page]), 0)
        self.assertIn("<html", read(page))
        snapshots = os.path.join(self.work, ".stillopen", "snapshots")
        answer = write(os.path.join(self.work, "answer.json"), '[{"type": "pull_request"}]')
        os.makedirs(snapshots)
        with links(snapshots), redirect_stderr(io.StringIO()) as said:
            code = snapshot.main(["github", "branch_rules", "--out", snapshots, "--input", answer])
        self.assertEqual(code, 2)
        self.assertIn("Nothing written: Not writing", said.getvalue())
        self.assertEqual(os.listdir(snapshots), [])
        with links(os.path.dirname(snapshots)), redirect_stderr(io.StringIO()) as said:
            code = snapshot.main(["github", "branch_rules", "--out", snapshots, "--input", answer])
        self.assertEqual(code, 2, "a .stillopen folder above that is a link")
        self.assertEqual(os.listdir(snapshots), [])
        with links(snapshots):
            with self.assertRaises(outfile.LinkedOutput):
                snapshot.write({"provider": "github"}, os.path.join(snapshots, "github.json"))
        self.assertEqual(os.listdir(snapshots), [], "the write checks its folder too")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(snapshot.main(["github", "branch_rules", "--out", snapshots, "--input", answer]), 0)


if __name__ == "__main__":
    unittest.main()
