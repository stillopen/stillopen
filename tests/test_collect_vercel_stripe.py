import argparse
import base64
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr

import _path  # noqa: F401
import collect
import hunt
from fake_cli import REF, FakeRunner, dispatch, flag, stripe_handler, supabase_handler, vercel_handler
from lib import jsonio
from lib.collectors import stripe, vercel
from lib.collectors.base import CollectError, epoch_of

START = epoch_of("2026-12-01T00:00:00Z")
END = epoch_of("2026-12-04T00:00:00Z")


def vargs(project="acme-web", scope=None):
    return argparse.Namespace(vercel_project=project, vercel_scope=scope)


def sargs(live=False):
    return argparse.Namespace(stripe=True, stripe_live=live)


class VercelTest(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="stillopen-vercel-")

    def tearDown(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def test_command_shape(self):
        self.assertEqual(vercel.command("acme-web", START, END), [
            "vercel", "logs", "requests", "--project", "acme-web", "--since", "2026-12-01T00:00:00Z", "--until",
            "2026-12-04T00:00:00Z", "--limit", "10000", "--json", "--non-interactive"])
        self.assertEqual(vercel.command("acme-web", START, END, "acme-team")[-2:], ["--scope", "acme-team"])
        # A further page gives its cursor alone: the CLI refuses the project, the window and another team beside it.
        self.assertEqual(vercel.command("acme-web", START, END, "acme-team", "c2"), [
            "vercel", "logs", "requests", "--limit", "10000", "--json", "--non-interactive", "--next=c2"])
        for bad in ("Acme Web", "acme&web", ""):
            with self.subTest(bad):
                with self.assertRaises(CollectError):
                    vercel.command(bad, START, END)

    def test_pages_until_no_more(self):
        pages = [[START + 60 * n for n in range(3)], [START + 7200], [END - 60, END - 30]]
        runner = FakeRunner(vercel_handler(pages))
        (result,) = vercel.collect(runner, vargs(), START, END, self.out, lambda s: None)
        self.assertEqual((result["source"], result["cli"], result["rows"], result["pages"], result["partial"]),
                         ("vercel-requests", "vercel 64.2.0", 6, 3, False))
        self.assertEqual([f["path"] for f in result["files"]],
                         ["vercel-requests/page-0001.jsonl", "vercel-requests/page-0002.jsonl",
                          "vercel-requests/page-0003.jsonl"])
        self.assertEqual(result["covered"], {"first": "2026-12-01T00:00:00Z", "last": "2026-12-03T23:59:30Z"})
        self.assertEqual([flag(call, "--next") for call in runner.calls[1:]], [None, "c1", "c2"])
        self.assertEqual(runner.unsafe_values(), [])

    def test_a_long_cursor(self):
        """Live cursors are base64 JSON with another base64 cursor inside, 600 to 900 characters long: page 2 is read
        through one of 900."""
        inner = base64.b64encode(json.dumps({"ts": START * 1000, "id": "req_example0001"}).encode()).decode()
        outer = {"v": 1, "event": "proxy_response", "scope": "team_example0001", "project": "prj_example0001",
                 "cursor": inner, "pad": ""}
        outer["pad"] = "x" * (674 - len(json.dumps(outer)))
        cursor = base64.b64encode(json.dumps(outer).encode()).decode()
        self.assertEqual(len(cursor), 900)
        self.assertRegex(cursor, r"[+/=]", "positive control: the cursor uses base64's own characters")

        def handle(argv):
            if argv[1] == "--version":
                return 0, "Vercel CLI 64.2.0\n", ""
            second = flag(argv, "--next") == cursor
            when = END - 60 if second else END - 120
            lines = [json.dumps({"type": "request", "data": {"timestamp": when * 1000, "requestMethod": "GET",
                                                              "requestPath": "/", "httpStatus": 200}}),
                     json.dumps({"type": "summary", "recordsReturned": 1,
                                 "pagination": {"hasMore": not second, "next": None if second else cursor}})]
            return 0, "\n".join(lines) + "\n", ""
        runner = FakeRunner(handle)
        (result,) = vercel.collect(runner, vargs(), START, END, self.out, lambda s: None)
        self.assertEqual((result["rows"], result["pages"], result["partial"], result["reason"]), (2, 2, False, ""))
        self.assertEqual(runner.calls[2][-1], "--next=" + cursor)
        self.assertEqual(runner.unsafe_values(), [])
        hint = "> Next page: vercel activity --next %s\n" % cursor
        self.assertEqual(vercel.read_activity("[]", hint)[3], cursor)
        for bad in ("a" * 4097, cursor + " & calc"):
            with self.subTest(len(bad)):
                with self.assertRaises(CollectError):
                    vercel.command("acme-web", START, END, None, bad)
        self.assertEqual(vercel.command("acme-web", START, END, None, "a" * 4096)[-1], "--next=" + "a" * 4096)

    def test_more_without_a_next_page_is_partial(self):
        line = json.dumps({"type": "summary", "pagination": {"hasMore": True}}) + "\n"
        runner = FakeRunner(lambda argv: (0, "Vercel CLI 64.2.0\n" if argv[1] == "--version" else line, ""))
        (result,) = vercel.collect(runner, vargs(), START, END, self.out, lambda s: None)
        self.assertTrue(result["partial"])
        self.assertIn("gives no next page", result["reason"])

    def test_failures(self):
        with self.assertRaises(CollectError) as caught:
            vercel.collect(FakeRunner(vercel_handler([[]], version="Vercel CLI 63.9.0")), vargs(), START, END,
                           self.out, lambda s: None)
        self.assertIn("needs 64.0.0 or later", str(caught.exception))
        later = lambda argv: (1, "", "Error: internal error") if flag(argv, "--next") == "c1" else None  # noqa: E731
        (result,) = vercel.collect(FakeRunner(vercel_handler([[START], [START + 1]], fail=later)), vargs(), START,
                                   END, self.out, lambda s: None)
        self.assertEqual((result["rows"], result["partial"]), (1, True))
        self.assertEqual(result["reason"], "stopped at page 2: vercel failed: Error: internal error")


class StripeTest(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="stillopen-stripe-")

    def tearDown(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def test_command_shape(self):
        self.assertEqual(stripe.command(), ["stripe", "get", "/v1/events", "-l", "100"])
        self.assertEqual(stripe.command("evt_1Abc", live=True), ["stripe", "get", "/v1/events", "-l", "100", "-a",
                                                                 "evt_1Abc", "--live"])
        with self.assertRaises(CollectError):
            stripe.command("evt_1 & calc")

    def test_reads_back_to_the_window_start(self):
        newest_first = [END + 300] + [END - 60 * n for n in range(1, 251)] + [START - 60 * n for n in range(1, 400)]
        runner = FakeRunner(stripe_handler(newest_first))
        (result,) = stripe.collect(runner, sargs(live=True), START, END, self.out, lambda s: None)
        self.assertEqual((result["rows"], result["pages"], result["partial"]), (250, 3, False))
        self.assertEqual(result["covered"], {"first": "2026-12-03T19:50:00Z", "last": "2026-12-03T23:59:00Z"})
        self.assertEqual(runner.calls[1], ["stripe", "get", "/v1/events", "-l", "100", "--live"])
        self.assertEqual(runner.calls[2][-2:], ["evt_0099", "--live"])
        self.assertEqual(runner.unsafe_values(), [])

    def test_lines_around_the_json(self):
        tag = '<claude-code-hint v="1" type="plugin" value="example" />'
        plain = stripe_handler([END - 10, END - 20])

        def tagged(argv):
            code, out, err = plain(argv)
            return (code, "%s\n%s\n%s\n" % (tag, out, tag), err) if argv[1] != "--version" else (code, out, err)
        (result,) = stripe.collect(FakeRunner(tagged), sargs(), START, END, self.out, lambda s: None)
        self.assertEqual((result["rows"], result["partial"]), (2, False))
        with open(os.path.join(self.out, "stripe-events", "page-0001.json"), encoding="utf-8") as handle:
            self.assertEqual([event["id"] for event in json.load(handle)["data"]], ["evt_0000", "evt_0001"])
        self.assertEqual(hunt.hunt(self.out)["sources"][0]["events"], 2)

    def test_not_json(self):
        broken = lambda argv: (0, "<html>maintenance</html>", "")  # noqa: E731
        with self.assertRaises(CollectError) as caught:
            stripe.collect(FakeRunner(stripe_handler([END], fail=broken)), sargs(), START, END, self.out,
                           lambda s: None)
        self.assertIn("not JSON", str(caught.exception))

    def test_error_replies_are_not_the_end_of_the_data(self):
        error = json.dumps({"error": {"type": "invalid_request_error", "message": "Invalid API Key provided"}})
        with self.assertRaises(CollectError) as caught:
            stripe.collect(FakeRunner(stripe_handler([END], fail=lambda argv: (0, error, ""))), sargs(), START, END,
                           self.out, lambda s: None)
        self.assertEqual(str(caught.exception), "stripe failed: Invalid API Key provided")
        with self.assertRaises(CollectError):
            stripe.collect(FakeRunner(stripe_handler([END], fail=lambda argv: (0, "[1, 2]", ""))), sargs(), START,
                           END, self.out, lambda s: None)
        later = lambda argv: (0, error, "") if flag(argv, "-a") else None  # noqa: E731
        (result,) = stripe.collect(FakeRunner(stripe_handler([END - n for n in range(150)], fail=later)), sargs(),
                                   START, END, self.out, lambda s: None)
        self.assertEqual((result["rows"], result["partial"]), (100, True))
        self.assertEqual(result["reason"], "stopped at page 2: stripe failed: Invalid API Key provided")


class AllSourcesTest(unittest.TestCase):
    def test_collect_all_three_then_hunt(self):
        work = tempfile.mkdtemp(prefix="stillopen-all-")
        try:
            out = os.path.join(work, "logs")
            runner = FakeRunner(dispatch(supabase=supabase_handler(lambda s, a, b: 2),
                                         vercel=vercel_handler([[END - 100, END - 50]]),
                                         stripe=stripe_handler([END - 10, END - 20, START - 10])))
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stderr(stderr):
                code = collect.main(["--out", out, "--yes", "--days", "1", "--supabase-ref", REF,
                                     "--vercel-project", "acme-web", "--stripe"], stdout=stdout, runner=runner,
                                    sleep=lambda s: None, now=lambda: END)
            self.assertEqual(code, 0, stderr.getvalue())
            plan = stdout.getvalue()
            for text in ("supabase --version", "vercel logs requests --project acme-web", "stripe get /v1/events"):
                self.assertIn(text, plan)
            manifest = jsonio.load(os.path.join(out, "collect.json"))
            self.assertEqual([s["source"] for s in manifest["sources"]],
                             ["stripe-events", "supabase-api", "supabase-auth", "supabase-auth-audit",
                              "supabase-functions", "supabase-pooler", "supabase-postgres", "supabase-storage",
                              "vercel-requests"])
            result = hunt.hunt(out)
            counts = {s["source"]: s["events"] for s in result["sources"]}
            self.assertEqual(counts, {"supabase-auth": 2, "supabase-auth-audit": 2, "supabase-api": 2,
                                      "supabase-postgres": 2, "supabase-pooler": 2, "supabase-storage": 2,
                                      "supabase-functions": 4, "vercel-requests": 2, "stripe-events": 3})
        finally:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
