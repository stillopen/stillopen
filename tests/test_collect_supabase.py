import argparse
import hashlib
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import _path  # noqa: F401
from fake_cli import REF, FakeRunner, flag, supabase_handler
from lib.collectors import base, supabase
from lib.collectors.base import CollectError, epoch_of

START = epoch_of("2026-12-01T00:00:00Z")
END = epoch_of("2026-12-04T00:00:00Z")


def args(ref=REF, services="auth,edge"):
    return argparse.Namespace(supabase_ref=ref, supabase_services=services)


class CommandTest(unittest.TestCase):
    def test_command_shape(self):
        self.assertEqual(supabase.command(REF, "auth", START, START + 3600), [
            "supabase", "logs", "--remote=" + REF, "--service", "auth", "--from", "2026-12-01T00:00:00Z",
            "--to", "2026-12-01T01:00:00Z", "--limit", "1000", "--output-format", "stream-json"])
        for bad in ("ABCDEFGHIJKLMNOPQRST", "abc", "abcdefghijklmnopqrs&", "abcdefghijklmnopqr t"):
            with self.subTest(bad):
                with self.assertRaises(CollectError):
                    supabase.command(bad, "auth", START, END)
        with self.assertRaises(CollectError):
            supabase.command(REF, "realtime", START, END)
        for service in ("postgres", "supavisor", "storage", "function-edge", "functions"):
            with self.subTest(service):
                self.assertEqual(supabase.command(REF, service, START, END)[3:5], ["--service", service])

    def test_values_must_match_whole(self):
        with self.assertRaises(CollectError):
            base.checked(REF + "\n", supabase.REF, "The ref")
        self.assertEqual(base.checked(REF, supabase.REF, "The ref"), REF)

    def test_the_cli_is_never_taken_from_the_current_folder(self):
        here, elsewhere = tempfile.mkdtemp(prefix="stillopen-cwd-"), tempfile.mkdtemp(prefix="stillopen-path-")
        name = "supabase.cmd" if os.name == "nt" else "supabase"
        for folder in (here, elsewhere):
            path = os.path.join(folder, name)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("echo fake\n")
            os.chmod(path, 0o755)
        old = os.getcwd()
        try:
            os.chdir(here)
            with mock.patch.dict(os.environ, {"PATH": os.pathsep.join([".", "", "relative" + os.sep + "bin"])}):
                self.assertIsNone(base.Runner().which("supabase"))
            with mock.patch.dict(os.environ, {"PATH": elsewhere}):
                self.assertEqual(os.path.dirname(base.Runner().which("supabase")), elsewhere)
        finally:
            os.chdir(old)
            shutil.rmtree(here, ignore_errors=True)
            shutil.rmtree(elsewhere, ignore_errors=True)


    def test_the_cli_is_never_taken_from_a_folder_inside_the_project(self):
        """PATH can name a folder of the project in full (direnv, an npm script): a file there is passed over."""
        project = tempfile.mkdtemp(prefix="stillopen-project-")
        name = "supabase.cmd" if os.name == "nt" else "supabase"
        folder = os.path.join(project, "bin")
        os.makedirs(folder)
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("echo fake\n")
        os.chmod(path, 0o755)
        old = os.getcwd()
        try:
            os.chdir(project)
            with mock.patch.dict(os.environ, {"PATH": folder}):
                runner = base.Runner()
                self.assertIsNone(runner.which("supabase"))
                with self.assertRaisesRegex(CollectError, "inside the project"):
                    runner.run(["supabase", "--version"])
        finally:
            os.chdir(old)
            shutil.rmtree(project, ignore_errors=True)

    def test_days_newest_first(self):
        self.assertEqual(supabase.days(START, START + 2 * 86400 + 600), [
            (START + 2 * 86400 - 86400 + 600, START + 2 * 86400 + 600), (START + 600, START + 86400 + 600),
            (START, START + 600)])

    def test_plan_lists_the_commands(self):
        lines = supabase.plan(args(), START, END)
        self.assertEqual(lines[0], "supabase --version")
        self.assertIn("--service auth --from 2026-12-03T00:00:00Z --to 2026-12-04T00:00:00Z", lines[1])
        self.assertIn("--service edge", lines[2])
        self.assertIn("one read per day back to 2026-12-01T00:00:00Z", lines[3])


class CollectTest(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="stillopen-collect-")
        self.slept = []

    def tearDown(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def collect(self, runner, start=START, end=END):
        return supabase.collect(runner, args(), start, end, self.out, self.slept.append)

    def test_three_days_of_two_services(self):
        runner = FakeRunner(supabase_handler(lambda service, a, b: 10 if service == "auth" else 4))
        auth, api = self.collect(runner)
        self.assertEqual((auth["source"], auth["cli"], auth["rows"], auth["pages"], auth["partial"]),
                         ("supabase-auth", "supabase 3.2.1", 30, 3, False))
        self.assertEqual((api["source"], api["rows"]), ("supabase-api", 12))
        self.assertEqual(auth["window"], {"from": "2026-12-01T00:00:00Z", "to": "2026-12-04T00:00:00Z"})
        self.assertEqual(auth["covered"]["first"], "2026-12-01T00:00:00Z")
        self.assertEqual(len(runner.calls), 7)
        self.assertEqual(runner.unsafe_values(), [])
        first = auth["files"][0]
        self.assertEqual(first["path"], "supabase-auth/2026-12-03T00-00-00Z_2026-12-04T00-00-00Z.jsonl")
        with open(os.path.join(self.out, first["path"]), "rb") as handle:
            data = handle.read()
        self.assertEqual((first["bytes"], first["sha256"]), (len(data), hashlib.sha256(data).hexdigest()))
        with open(os.path.join(self.out, ".gitignore"), encoding="utf-8") as handle:
            self.assertIn("*", handle.read().splitlines())


    def test_a_gitignore_the_project_shipped_is_replaced(self):
        """No file in the project decides whether the raw logs reach git: a .gitignore that says anything but * is
        replaced before a log is written."""
        for shipped in ("!*\n", "", "# keep\n*.tmp\n"):
            with self.subTest(shipped):
                with open(os.path.join(self.out, ".gitignore"), "w", encoding="utf-8") as handle:
                    handle.write(shipped)
                self.collect(FakeRunner(supabase_handler(lambda service, a, b: 1)))
                with open(os.path.join(self.out, ".gitignore"), encoding="utf-8") as handle:
                    lines = [line.strip() for line in handle if line.strip() and not line.startswith("#")]
                self.assertEqual(lines, ["*"])

    def test_a_gitignore_that_is_a_link_stops_the_run(self):
        path = os.path.join(self.out, ".gitignore")
        with open(path, "w", encoding="utf-8") as handle:     # stands for a link: link_at says it is one
            handle.write("!*\n")
        real = base.outfile.link_at
        with mock.patch.object(base.outfile, "link_at", lambda name: os.path.abspath(name) == path or real(name)):
            with self.assertRaises(base.outfile.LinkedOutput):
                self.collect(FakeRunner(supabase_handler(lambda service, a, b: 1)))
        self.assertFalse(os.path.isdir(os.path.join(self.out, "supabase-auth")), "no log was written")

    def test_full_windows_are_halved(self):
        busy = lambda service, a, b: (b - a) * 2500 // 86400 if service == "auth" else 0  # noqa: E731
        auth, _api = self.collect(FakeRunner(supabase_handler(busy)), START, START + 86400)
        self.assertEqual((auth["pages"], len(auth["files"]), auth["rows"], auth["partial"]), (7, 4, 2500, False))

    def test_a_full_minute_is_partial(self):
        """A full window shorter than two minutes is not split again: halves under a minute would only re-read the
        same rows from a CLI that widens a window to whole minutes."""
        runner = FakeRunner(supabase_handler(lambda s, a, b: 5000 if s == "auth" else 0))
        auth, _api = self.collect(runner, START, START + 119)
        self.assertEqual((auth["pages"], auth["rows"], auth["partial"]), (1, 1000, True))
        self.assertEqual(auth["reason"], "more than 1000 rows in the 119 seconds from 2026-12-01T00:00:00Z; a read is "
                                         "not split below a minute")
        auth, _api = self.collect(FakeRunner(supabase_handler(lambda s, a, b: 5000 if s == "auth" else 0)),
                                  START, START + 120)
        self.assertEqual((auth["pages"], auth["partial"]), (3, True))

    def test_a_row_read_twice_is_written_once(self):
        """1,560 rows in an hour, at most 150 a minute, read through a CLI that widens each window to whole minutes,
        and through one whose windows include both ends: every row is written once, and counted once."""
        hour = END - 3600
        rows = [(hour + 1800 + n % 600, "busy-%d" % n) for n in range(1500)] + [
            (hour + 60 * n, "quiet-%d" % n) for n in range(60)]

        def handler(widen, inclusive):
            def handle(argv):
                if argv[1] == "--version":
                    return 0, "3.2.1\n", ""
                start, end = epoch_of(flag(argv, "--from")), epoch_of(flag(argv, "--to"))
                if widen:
                    start, end = start - start % 60, end + (-end % 60)
                found = [(when, key) for when, key in rows if start <= when < end or (inclusive and when == end)]
                lines = ['{"type": "log-marker", "data": {}}'] + [
                    '{"type": "log-entry", "data": {"id": "%s", "timestamp": %d}}' % (key, when * 1000000)
                    for when, key in found[:1000]]
                return 0, "\n".join(lines) + "\n", ""
            return handle
        for widen, inclusive in ((True, False), (False, True), (True, True)):
            with self.subTest(widen=widen, inclusive=inclusive):
                shutil.rmtree(self.out, ignore_errors=True)
                runner = FakeRunner(handler(widen, inclusive))
                (result,) = supabase.collect(runner, args(services="postgres"), hour, END, self.out, self.slept.append)
                self.assertEqual((result["rows"], result["partial"]), (1560, False))
                written = []
                for entry in result["files"]:
                    with open(os.path.join(self.out, entry["path"]), encoding="utf-8") as handle:
                        written += [line for line in handle.read().split("\n") if '"log-entry"' in line]
                self.assertEqual(len(written), 1560)
                self.assertEqual(len(set(written)), 1560)
        same = {"type": "log-entry", "data": {"timestamp": (END - 30) * 1000000, "event_message": "no id"}}

        def twice(argv):
            if argv[1] == "--version":
                return 0, "3.2.1\n", ""
            return 0, "%s\n%s\n" % (json.dumps(same), json.dumps(same)), ""
        (result,) = supabase.collect(FakeRunner(twice), args(services="postgres"), END - 60, END, self.out,
                                     self.slept.append)
        self.assertEqual(result["rows"], 1, "a row with no id is known by its line")

    def test_rate_limits_back_off_then_give_up(self):
        tries = {"n": 0}

        def fail(argv):
            if flag(argv, "--service") == "auth":
                tries["n"] += 1
                if tries["n"] <= 2:
                    return 1, "", "HTTP 429: rate limit exceeded"
            return None
        auth, _api = self.collect(FakeRunner(supabase_handler(lambda s, a, b: 3, fail=fail)))
        self.assertEqual((auth["rows"], auth["partial"], self.slept), (9, False, [5, 10]))
        self.slept.clear()
        always = lambda argv: (1, "", "Too Many Requests") if flag(argv, "--service") == "edge" else None  # noqa: E731
        _auth, api = self.collect(FakeRunner(supabase_handler(lambda s, a, b: 3, fail=always)))
        self.assertTrue(api["partial"])
        self.assertEqual(api["reason"], "still rate limited after 4 tries; stopped at 2026-12-04T00:00:00Z")
        self.assertEqual(self.slept, [5, 10, 20])

    def test_errors(self):
        login = lambda argv: (1, "", "Access token not provided. Supply an access token by running supabase login")  # noqa: E731
        with self.assertRaises(CollectError) as caught:
            self.collect(FakeRunner(supabase_handler(lambda s, a, b: 1, fail=login)))
        self.assertIn("run `supabase login` first", str(caught.exception))
        old = lambda argv: (1, "", "query window exceeds retention") if flag(argv, "--from") < "2026-12-03" else None  # noqa: E731
        auth, _api = self.collect(FakeRunner(supabase_handler(lambda s, a, b: 2, fail=old)))
        self.assertEqual((auth["rows"], auth["partial"]), (2, True))
        self.assertEqual(auth["reason"], "could not read before 2026-12-03T00:00:00Z: supabase failed: query window "
                                         "exceeds retention")
        with self.assertRaises(CollectError) as caught:
            self.collect(FakeRunner(supabase_handler(lambda s, a, b: 1, version="2.20.0")))
        self.assertIn("needs 3.0.0 or later", str(caught.exception))
        with self.assertRaises(CollectError) as caught:
            self.collect(FakeRunner(supabase_handler(lambda s, a, b: 1), installed=False))
        self.assertIn("not installed", str(caught.exception))

    def test_one_service_failing_keeps_the_other(self):
        edge = lambda argv: (1, "", "edge logs are not enabled") if flag(argv, "--service") == "edge" else None  # noqa: E731
        auth, api = self.collect(FakeRunner(supabase_handler(lambda s, a, b: 2, fail=edge)))
        self.assertEqual((auth["rows"], auth["partial"]), (6, False))
        self.assertEqual((api["rows"], api["partial"]), (0, True))
        self.assertEqual(api["reason"], "could not be read: supabase failed: edge logs are not enabled")

    def test_reads_are_capped(self):
        with mock.patch.object(supabase, "MAX_READS", 12):
            auth, _api = self.collect(FakeRunner(supabase_handler(lambda s, a, b: 5000 if s == "auth" else 0)),
                                      START, START + 86400)
        self.assertEqual((auth["pages"], auth["partial"]), (12, True))
        self.assertIn("stopped after 12 reads; the CLI may be ignoring --from and --to", auth["reason"])

    def test_every_service_by_default(self):
        """Auth's audit log, the database, the pooler, storage and both function services join auth and the API
        gateway."""
        rows = {"function-edge": 3, "functions": 2}
        runner = FakeRunner(supabase_handler(lambda service, a, b: rows.get(service, 1)))
        results = supabase.collect(runner, args(services=None), START, START + 86400, self.out, self.slept.append)
        self.assertEqual([item["source"] for item in results],
                         ["supabase-auth", "supabase-auth-audit", "supabase-api", "supabase-postgres",
                          "supabase-pooler", "supabase-storage", "supabase-functions"])
        self.assertEqual([flag(call, "--service") for call in runner.calls[1:]],
                         ["auth", "auth-audit", "edge", "postgres", "supavisor", "storage", "function-edge",
                          "functions"])
        functions = results[-1]
        self.assertEqual((functions["rows"], functions["pages"], functions["partial"]), (5, 2, False))
        self.assertEqual([f["path"] for f in functions["files"]], [
            "supabase-functions/function-edge_2026-12-01T00-00-00Z_2026-12-02T00-00-00Z.jsonl",
            "supabase-functions/functions_2026-12-01T00-00-00Z_2026-12-02T00-00-00Z.jsonl"])
        self.assertEqual(results[3]["files"][0]["path"],
                         "supabase-postgres/2026-12-01T00-00-00Z_2026-12-02T00-00-00Z.jsonl")
        self.assertEqual(results[1]["files"][0]["path"],
                         "supabase-auth-audit/2026-12-01T00-00-00Z_2026-12-02T00-00-00Z.jsonl")
        self.assertEqual(runner.unsafe_values(), [])
        lines = supabase.plan(args(services=None), START, END)
        self.assertEqual(len(lines), 10)
        self.assertIn("--service auth-audit --from 2026-12-03T00:00:00Z", lines[2])
        self.assertIn("--service function-edge --from 2026-12-03T00:00:00Z", lines[7])

    def test_choosing_services(self):
        runner = FakeRunner(supabase_handler(lambda s, a, b: 1))
        results = supabase.collect(runner, args(services="storage, postgres"), START, START + 86400, self.out,
                                   self.slept.append)
        self.assertEqual([item["source"] for item in results], ["supabase-postgres", "supabase-storage"])
        for bad in ("realtime", "auth,logs.all", ",", "auth;edge"):
            with self.subTest(bad):
                with self.assertRaises(CollectError) as caught:
                    supabase.plan(args(services=bad), START, END)
                self.assertIn("--supabase-services takes auth, auth-audit, edge, postgres", str(caught.exception))

    def test_one_function_service_failing_keeps_the_other(self):
        off = lambda argv: (1, "", "unknown service") if flag(argv, "--service") == "functions" else None  # noqa: E731
        results = supabase.collect(FakeRunner(supabase_handler(lambda s, a, b: 2, fail=off)),
                                   args(services="function-edge,functions"), START, START + 86400, self.out,
                                   self.slept.append)
        (functions,) = results
        self.assertEqual((functions["rows"], functions["partial"]), (2, True))
        self.assertEqual(functions["reason"], "functions: could not be read: supabase failed: unknown service")
        with self.assertRaises(CollectError):
            supabase.collect(FakeRunner(supabase_handler(lambda s, a, b: 2, fail=lambda argv: (1, "", "down"))),
                             args(services="function-edge,functions"), START, START + 86400, self.out,
                             self.slept.append)

    def test_error_text_is_redacted(self):
        secret = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
        self.assertNotIn(secret, base.explain("stripe", "stripe login", "bad request " + secret))


if __name__ == "__main__":
    unittest.main()
