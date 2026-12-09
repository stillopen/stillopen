"""Collecting Vercel's and Stripe's activity logs: the commands, paging, and saying so when a page is missing."""
import argparse
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest import mock

import _path  # noqa: F401
import collect
import hunt
from fake_cli import (FakeRunner, dispatch, flag, stripe_activity_handler, stripe_handler, vercel_activity_handler,
                      vercel_handler)
from lib import jsonio
from lib.collectors import base, stripe, vercel
from lib.collectors.base import CollectError, epoch_of, iso_z

START = epoch_of("2026-12-01T00:00:00Z")
END = epoch_of("2026-12-04T00:00:00Z")


def vargs(project=None, activity=True, scope=None):
    return argparse.Namespace(vercel_project=project, vercel_activity=activity, vercel_scope=scope)


def sargs(events=False, activity=True, live=False):
    return argparse.Namespace(stripe=events, stripe_activity=activity, stripe_live=live)


def iso_ms(epoch):
    return iso_z(epoch).replace("Z", ".000Z")


class VercelActivityTest(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="stillopen-vact-")

    def tearDown(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def collect(self, runner, args=None):
        return vercel.collect(runner, args or vargs(), START, END, self.out, lambda s: None)

    def test_command_shape(self):
        self.assertEqual(vercel.activity_command(START, END), [
            "vercel", "activity", "--all", "--since", "2026-12-01T00:00:00Z", "--until", "2026-12-04T00:00:00Z",
            "--limit", "100", "--json", "--non-interactive"])
        self.assertEqual(vercel.activity_command(START, END, "acme-team", "1706140800000")[-3:],
                         ["--scope", "acme-team", "--next=1706140800000"])
        with self.assertRaises(CollectError):
            vercel.activity_command(START, END, cursor="1 & calc")
        for build in (lambda cursor: vercel.activity_command(START, END, None, cursor),
                      lambda cursor: vercel.command("acme-web", START, END, None, cursor)):
            argv = build("--scope=other-team")
            self.assertEqual(argv[-1], "--next=--scope=other-team")
            self.assertNotIn("--scope=other-team", argv, "a cursor that looks like a flag stays inside --next=")
        lines = vercel.plan(vargs(project="acme-web"), START, END)
        self.assertIn("vercel logs requests --project acme-web", lines[1])
        self.assertIn("vercel logs requests --limit 10000 --json --non-interactive --next=<cursor>", lines[2])
        self.assertIn("vercel activity --all --since 2026-12-01T00:00:00Z", lines[3])
        self.assertEqual(len(vercel.plan(vargs(), START, END)), 3)

    def test_pages_wherever_the_cursor_is(self):
        pages = [[END - 60 * n for n in range(100)], [END - 7200 - n for n in range(100)], [START + 60]]
        for where in ("pagination", "next", "stderr"):
            with self.subTest(where):
                runner = FakeRunner(vercel_activity_handler(pages, cursor_in=where))
                (result,) = self.collect(runner)
                self.assertEqual((result["source"], result["rows"], result["pages"], result["partial"]),
                                 ("vercel-activity", 201, 3, False))
                self.assertEqual([flag(call, "--next") for call in runner.calls[1:]], [None, "n1", "n2"])
                self.assertEqual(result["covered"], {"first": "2026-12-01T00:01:00Z", "last": "2026-12-04T00:00:00Z"})
                self.assertEqual(runner.unsafe_values(), [])

    def test_a_full_page_with_no_cursor_is_partial(self):
        runner = FakeRunner(vercel_activity_handler([[END - n for n in range(100)], [START]], cursor_in=None))
        (result,) = self.collect(runner)
        self.assertEqual((result["rows"], result["partial"]), (100, True))
        self.assertEqual(result["reason"], "page 1 was full but the CLI gave no next page")
        (result,) = self.collect(FakeRunner(vercel_activity_handler([[END - 5, END - 9]], cursor_in=None)))
        self.assertEqual((result["rows"], result["partial"]), (2, False))

    def test_the_same_cursor_twice_stops(self):
        def handle(argv):
            if argv[1] == "--version":
                return 0, "Vercel CLI 64.7.1\n", ""
            return 0, json.dumps({"events": [{"type": "login", "createdAt": END * 1000, "text": "x"}],
                                  "pagination": {"next": "same"}}), ""
        (result,) = self.collect(FakeRunner(handle))
        self.assertEqual((result["pages"], result["partial"]), (2, True))
        self.assertIn("same next page twice", result["reason"])

    def test_versions_and_failures(self):
        with self.assertRaises(CollectError) as caught:
            self.collect(FakeRunner(vercel_activity_handler([[END]], version="Vercel CLI 64.6.9")))
        self.assertIn("the activity log needs 64.7.0 or later", str(caught.exception))
        both = dispatch(vercel=lambda argv: (vercel_handler([[END - 30]], version="Vercel CLI 64.2.0")(argv)
                                             if argv[1] in ("--version", "logs") else (1, "", "unexpected")))
        requests, activity = self.collect(FakeRunner(both), vargs(project="acme-web"))
        self.assertEqual((requests["source"], requests["rows"], requests["partial"]), ("vercel-requests", 1, False))
        self.assertEqual((activity["source"], activity["partial"], activity["commands"]),
                         ("vercel-activity", True, []))
        self.assertIn("could not be read: The vercel CLI is 64.2.0; the activity log needs 64.7.0", activity["reason"])
        for text in ("<html>", json.dumps({"error": "x"})):
            with self.subTest(text):
                with self.assertRaises(CollectError):
                    self.collect(FakeRunner(vercel_activity_handler([[END]], fail=lambda argv, t=text: (0, t, ""))))

    def test_read_activity(self):
        events, first, last, cursor = vercel.read_activity(json.dumps({"events": [], "pagination": {"next": 17}}))
        self.assertEqual((events, first, last, cursor), ([], None, None, "17"))
        self.assertEqual(vercel.read_activity("[]", "Next page: vercel activity --next=abc_1")[3], "abc_1")
        self.assertIsNone(vercel.read_activity("[]", "no hint here")[3])


class StripeActivityTest(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="stillopen-sact-")

    def tearDown(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def collect(self, runner, args=None):
        return stripe.collect(runner, args or sargs(), START, END, self.out, lambda s: None)

    def test_command_shape(self):
        """Page 2 onwards is asked by the path next_page_url gives: the CLI refuses -d for a /v2 path."""
        self.assertEqual(stripe.activity_command(), ["stripe", "get", "/v2/iam/activity_logs", "-v",
                                                     "2026-11-18.preview", "-l", "20"])
        self.assertEqual(stripe.activity_command("p40", live=True), [
            "stripe", "get", "/v2/iam/activity_logs?page=p40", "-v", "2026-11-18.preview", "--live"])
        self.assertEqual(stripe.activity_command("ab+c/d=")[2], "/v2/iam/activity_logs?page=ab%2Bc%2Fd%3D")
        for bad in ("p 40&x", "p40%", "p" * 513, "-d"):
            with self.subTest(bad):
                if bad == "-d":
                    self.assertEqual(stripe.activity_command(bad)[2], "/v2/iam/activity_logs?page=-d")
                    continue
                with self.assertRaises(CollectError):
                    stripe.activity_command(bad)
        lines = stripe.plan(sargs(events=True), START, END)
        self.assertEqual(lines[1], "stripe get /v1/events -l 100")
        self.assertEqual(lines[3], "stripe get /v2/iam/activity_logs -v 2026-11-18.preview -l 20")
        self.assertEqual(lines[4], '  ... then stripe get "/v2/iam/activity_logs?page=<next page>" -v '
                                   '2026-11-18.preview for each page next_page_url names, to the last (at most 1000 '
                                   'pages)')

    def test_newest_first_stops_at_a_page_older_than_the_window(self):
        """Newest first, the read stops at the first page that is older than the window as a whole: no later page can
        hold a newer entry. A page with older entries and some inside the window does not stop it."""
        newest_first = [iso_ms(END + 60)] + [iso_ms(END - 600 * n) for n in range(1, 31)] + [
            iso_ms(START - 600 * n) for n in range(1, 40)]
        runner = FakeRunner(stripe_activity_handler(newest_first))
        (result,) = self.collect(runner, sargs(live=True))
        self.assertEqual((result["source"], result["rows"], result["pages"], result["partial"], result["reason"]),
                         ("stripe-activity", 30, 3, False, ""))
        self.assertEqual([call[2] for call in runner.calls[1:]], [
            "/v2/iam/activity_logs", "/v2/iam/activity_logs?page=p20", "/v2/iam/activity_logs?page=p40"])
        self.assertEqual([call[-1] for call in runner.calls[1:]], ["--live"] * 3)
        self.assertNotIn("-d", [value for call in runner.calls for value in call])
        self.assertEqual(runner.unsafe_values(escaped=True), [])
        self.assertEqual(runner.unsafe_values(), ["/v2/iam/activity_logs?page=p20", "/v2/iam/activity_logs?page=p40"])
        self.assertEqual([f["path"] for f in result["files"]], ["stripe-activity/page-%04d.json" % n for n in (1, 2, 3)])
        self.assertEqual(result["covered"], {"first": iso_z(END - 600 * 30), "last": iso_z(END - 600)})

    def test_oldest_first_is_read_to_the_last_page(self):
        """Regression: entries may come oldest first; no order is assumed, every page is read, and the read is
        whole."""
        oldest_first = [iso_ms(START - 600 * n) for n in range(40, 0, -1)] + [
            iso_ms(END - 600 * n) for n in range(30, 0, -1)] + [iso_ms(END + 60)]
        runner = FakeRunner(stripe_activity_handler(oldest_first))
        (result,) = self.collect(runner)
        self.assertEqual((result["rows"], result["pages"], result["partial"], result["reason"]), (30, 4, False, ""))
        self.assertEqual(runner.calls[-1][2], "/v2/iam/activity_logs?page=p60")
        self.assertEqual(result["covered"], {"first": iso_z(END - 600 * 30), "last": iso_z(END - 600)})

    def test_mixed_order_is_read_to_the_last_page(self):
        """Entries of the same second out of order, and pages that go back and forth: a page older than the window
        stops nothing once the order has been broken."""
        inside = [iso_ms(END - 600 * n) for n in range(1, 31)]
        older = [iso_ms(START - 600 * n) for n in range(1, 41)]
        mixed = inside[:5] + older[:20] + inside[5:10] + older[20:] + inside[10:] + [inside[29]]
        mixed[1], mixed[2] = mixed[2], mixed[1]
        self.assertEqual(len(mixed), 71)
        runner = FakeRunner(stripe_activity_handler(mixed))
        (result,) = self.collect(runner)
        self.assertEqual((result["rows"], result["pages"], result["partial"], result["reason"]), (31, 4, False, ""))
        self.assertEqual(result["covered"], {"first": iso_z(END - 600 * 30), "last": iso_z(END - 600)})

    def test_an_unproven_order_reads_on(self):
        """Found in review: an oldest-first log whose first page holds one time (or one entry), older than the window,
        looked newest first and ended the read with nothing counted. Newest first needs two distinct times that fall."""
        old = iso_ms(START - 86400 * 90)
        for first in ([old, old], [old]):
            with self.subTest(len(first)):
                entries = first + [iso_ms(START + 3600 * n) for n in range(1, 21)] + [iso_ms(END - 60)]
                runner = FakeRunner(stripe_activity_handler(entries, per_page=len(first)))
                (result,) = self.collect(runner)
                self.assertEqual((result["rows"], result["partial"], result["reason"]), (21, False, ""))
        falling = [iso_ms(START - 60 * n) for n in range(1, 5)]
        (result,) = self.collect(FakeRunner(stripe_activity_handler(falling, per_page=2)))
        self.assertEqual((result["rows"], result["pages"]), (0, 1), "two falling times prove newest first")
        broken = [iso_ms(END - 120), iso_ms(END - 180), iso_ms(END - 60), iso_ms(START - 600),
                  iso_ms(START - 700), iso_ms(START - 800), iso_ms(END - 30)]
        (result,) = self.collect(FakeRunner(stripe_activity_handler(broken, per_page=2)))
        self.assertEqual((result["rows"], result["pages"], result["partial"]), (4, 4, False),
                         "once a time rises the order is broken, and a page older than the window stops nothing")

    def test_a_plus_in_the_page_token_is_kept(self):
        """Found in review: parse_qs read a literal + of a page token as a space, which the page check refused."""
        self.assertEqual(stripe.next_page({"next_page_url": "/v2/iam/activity_logs?page=ab+cd/ef="}), "ab+cd/ef=")
        self.assertEqual(stripe.next_page({"next_page_url": "/v2/iam/activity_logs?limit=20&page=ab%2Bcd"}), "ab+cd")
        self.assertIsNone(stripe.next_page({"next_page_url": "/v2/iam/activity_logs?pages=x&apage=y"}))
        self.assertEqual(stripe.activity_command("ab+cd")[2], "/v2/iam/activity_logs?page=ab%2Bcd")

    def test_max_pages_cuts_the_read_short(self):
        oldest_first = [iso_ms(START - 600 * n) for n in range(40, 0, -1)] + [
            iso_ms(END - 600 * n) for n in range(30, 0, -1)]
        with mock.patch.object(stripe, "MAX_PAGES", 2):
            (result,) = self.collect(FakeRunner(stripe_activity_handler(oldest_first)))
            self.assertEqual((result["rows"], result["pages"], result["partial"], result["reason"]),
                             (0, 2, True, "stopped after 2 pages"))
            (result,) = self.collect(FakeRunner(stripe_activity_handler(oldest_first[:40])))
            self.assertEqual((result["pages"], result["partial"], result["reason"]), (2, False, ""),
                             "the last page within MAX_PAGES is not a cut")

    def test_lines_around_the_json(self):
        """The CLI can print a line that is not JSON before or after a page: the JSON is read and saved without it,
        so the hunt reads the page."""
        tag = '<claude-code-hint v="1" type="plugin" value="example" />'
        plain = stripe_activity_handler([iso_ms(END - 30), iso_ms(END - 60)])

        def tagged(argv):
            code, out, err = plain(argv)
            return (code, "%s\n%s\n%s\n" % (tag, out, tag), err) if argv[1] != "--version" else (code, out, err)
        (result,) = self.collect(FakeRunner(tagged))
        self.assertEqual((result["rows"], result["partial"]), (2, False))
        with open(os.path.join(self.out, "stripe-activity", "page-0001.json"), encoding="utf-8") as handle:
            saved = handle.read()
        self.assertNotIn("claude-code-hint", saved)
        self.assertEqual(len(json.loads(saved)["data"]), 2)
        self.assertEqual(hunt.hunt(self.out)["sources"][0]["events"], 2)
        self.assertEqual(stripe.document('{"a": 1}'), ({"a": 1}, 0, 8))
        self.assertEqual(stripe.document('note {"x": [1, {"y": 2}]} after\n')[0], {"x": [1, {"y": 2}]})
        self.assertEqual(stripe.document('%s\n{\n  "data": [\n  {"id": 1}\n  ]\n}\n' % tag)[0], {"data": [{"id": 1}]})
        for text in ("", tag, "<html>maintenance</html>", "{not json", "[1, 2"):
            with self.subTest(text):
                self.assertIsNone(stripe.document(text))
        with self.assertRaises(CollectError) as caught:
            self.collect(FakeRunner(stripe_activity_handler([], fail=lambda argv: (0, tag + "\n", ""))))
        self.assertEqual(str(caught.exception), "stripe returned something that is not JSON")

    def test_last_page_and_unreadable_next_page(self):
        (result,) = self.collect(FakeRunner(stripe_activity_handler([iso_ms(END - 5)] * 3)))
        self.assertEqual((result["rows"], result["pages"], result["partial"]), (3, 1, False))

        def odd_link(argv):
            if argv[1] == "--version":
                return 0, "stripe version 1.21.0\n", ""
            return 0, json.dumps({"data": [{"object": "v2.iam.activity_log", "created": iso_ms(END - 5)}],
                                  "next_page_url": "/v2/iam/activity_logs?cursor=x"}), ""
        (result,) = self.collect(FakeRunner(odd_link))
        self.assertEqual((result["partial"], result["reason"]),
                         (True, "page 1 gave a next page this cannot read"))

    def test_preview_not_enabled_keeps_the_events(self):
        error = json.dumps({"error": {"type": "invalid_request_error",
                                      "message": "Activity logs are not enabled for this account"}})
        runner = FakeRunner(dispatch(stripe=lambda argv: (0, error, "") if "/v2/iam/activity_logs" in argv
                                     else stripe_handler([END - 10, END - 20])(argv)))
        events, activity = self.collect(runner, sargs(events=True))
        self.assertEqual((events["source"], events["rows"], events["partial"]), ("stripe-events", 2, False))
        self.assertEqual((activity["source"], activity["partial"]), ("stripe-activity", True))
        self.assertEqual(activity["reason"], "could not be read: stripe failed: Activity logs are not enabled for "
                                             "this account")
        with self.assertRaises(CollectError) as caught:
            self.collect(FakeRunner(stripe_activity_handler([], fail=lambda argv: (0, "[]", ""))))
        self.assertEqual(str(caught.exception), "stripe returned something that is not a list of activity log entries")


class EscapedPathTest(unittest.TestCase):
    def test_a_batch_file_never_gets_a_percent(self):
        """A value holding % could be read as a variable by a Windows batch file: the runner refuses to run one found
        as .cmd or .bat with it, and runs an installed program with it."""
        argv = ["stripe", "get", "/v2/iam/activity_logs?page=ab%2Bc", "-v", "2026-11-18.preview"]
        done = mock.Mock(returncode=0, stdout="{}", stderr="")
        for found, allowed in (("C:/tools/stripe.cmd", False), ("C:/tools/STRIPE.BAT", False),
                               ("C:/tools/stripe.exe", True), ("/usr/local/bin/stripe", True)):
            with self.subTest(found):
                with mock.patch.object(base.Runner, "which", return_value=found), \
                        mock.patch("subprocess.run", return_value=done) as run:
                    if allowed:
                        self.assertEqual(base.Runner().run(argv), (0, "{}", ""))
                        self.assertEqual(run.call_args[0][0], [found] + argv[1:])
                    else:
                        with self.assertRaises(CollectError) as caught:
                            base.Runner().run(argv)
                        self.assertIn("installed as a Windows batch file", str(caught.exception))
                        run.assert_not_called()
        with mock.patch.object(base.Runner, "which", return_value="C:/tools/stripe.cmd"), \
                mock.patch("subprocess.run", return_value=done) as run:
            self.assertEqual(base.Runner().run(["stripe", "get", "/v2/iam/activity_logs?page=p20"]), (0, "{}", ""))
            run.assert_called_once()

    def test_checked_path(self):
        pattern = r"^/x\?page=(?:[A-Za-z0-9]|%[0-9A-F]{2})+$"
        self.assertEqual(base.checked_path("/x?page=a%2Fb", pattern, "A path"), "/x?page=a%2Fb")
        with self.assertRaises(CollectError):
            base.checked_path("/y?page=a", pattern, "A path")
        for bad in ("/x?page=a%2fb", "/x?page=a%2", "/x?page=a b", "/x?page=a&b=c", '/x?page="a"'):
            with self.subTest(bad):
                with self.assertRaises(CollectError):
                    base.checked_path(bad, r"^/[xy]\?page=.+$", "A path")


class BothThroughCollectTest(unittest.TestCase):
    def test_collect_then_hunt(self):
        work = tempfile.mkdtemp(prefix="stillopen-act-")
        try:
            out = os.path.join(work, "logs")
            runner = FakeRunner(dispatch(vercel=vercel_activity_handler([[END - 100, END - 50]]),
                                         stripe=stripe_activity_handler([iso_ms(END - 10), iso_ms(START - 10)])))
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stderr(stderr):
                code = collect.main(["--out", out, "--yes", "--days", "3", "--vercel-activity", "--stripe-activity"],
                                    stdout=stdout, runner=runner, sleep=lambda s: None, now=lambda: END)
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertIn("vercel activity --all", stdout.getvalue())
            self.assertIn("stripe get /v2/iam/activity_logs", stdout.getvalue())
            manifest = jsonio.load(os.path.join(out, "collect.json"))
            self.assertEqual([s["source"] for s in manifest["sources"]], ["stripe-activity", "vercel-activity"])
            result = hunt.hunt(out)
            self.assertEqual({s["source"]: s["events"] for s in result["sources"]},
                             {"vercel-activity": 2, "stripe-activity": 1})
            stripe_source = [s for s in result["sources"] if s["source"] == "stripe-activity"][0]
            self.assertEqual([(f["events"], f["outside_window"]) for f in stripe_source["files"]], [(2, 1)],
                             "every page is read, so the entry from before the window is saved but not reported")
            self.assertEqual(hunt.hunt(os.path.join(out, "stripe-activity"))["sources"][0]["events"], 2,
                             "positive control: without collect.json there is no window")
        finally:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
