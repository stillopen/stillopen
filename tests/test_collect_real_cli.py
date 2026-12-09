"""What the collectors met under real CLIs run by Claude Code: stray lines around the JSON, a retry notice before the
real error, Vercel's cursor refusing the flags it keeps, and JSON files saved with a byte-order mark."""
import argparse
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import _path  # noqa: F401
import hunt
import merge
import reasoned
import render
import run_checks
from fake_cli import (REF, FakeRunner, flag, github_handler, supabase_handler, vercel_activity_handler,
                      vercel_handler)
from fixtures import TempProject, specs
from _path import ROOT
from lib import hunt_rules, jsonio, logsources, sigma_yaml
from lib.collectors import base, github, supabase, vercel
from lib.collectors.base import CollectError, RateLimited, epoch_of

START = epoch_of("2026-12-01T00:00:00Z")
END = epoch_of("2026-12-04T00:00:00Z")
HINT = '<claude-code-hint v="1" type="plugin" value="example@claude-plugins-official" />'
BOM = "﻿"
# The Supabase CLI under a rate limit: it waits and retries once by itself, then fails for another reason.
RETRIED = ("Rate limited. Retrying in 60s at 2026-12-07T10:01:00Z.\n" + json.dumps(
    {"_tag": "Error", "error": {"code": "LogsApiError", "message": "The logs API denied access (HTTP 403). Check that "
                                "your account or token has permission to read this project's logs."}}) + "\n")


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def hinted(handler, where="both"):
    """The handler's answers with Claude Code's hint printed before and after: on stdout, stderr or both."""
    def handle(argv):
        code, out, err = handler(argv)
        if where in ("out", "both"):
            out = "%s\n%s%s\n" % (HINT, out, HINT)
        if where in ("err", "both"):
            err = "%s\n%s" % (HINT, err)
        return code, out, err
    return handle


class OutputTest(unittest.TestCase):
    def test_document_leaves_stray_lines_out(self):
        self.assertEqual(base.document('{"a": 1}'), ({"a": 1}, 0, 8))
        self.assertEqual(base.document("[1, 2]")[0], [1, 2])
        text = "%s\n[\n  {\"id\": 1}\n]\n%s\n" % (HINT, HINT)
        value, start, end = base.document(text)
        self.assertEqual(value, [{"id": 1}])
        self.assertEqual(json.loads(text[start:end]), [{"id": 1}])
        self.assertEqual(base.document('note {"x": [1, {"y": 2}]} after\n')[0], {"x": [1, {"y": 2}]})
        # A value inside the tag that parses is not taken for the document: a line's start comes first.
        tag = '<claude-code-hint v="1" value="[1]" />'
        self.assertEqual(base.document('%s\n{"data": []}\n' % tag)[0], {"data": []})
        for text in ("", HINT, "<html>maintenance</html>", "{not json", "[1, 2"):
            with self.subTest(text):
                self.assertIsNone(base.document(text))

    def test_json_lines_leaves_stray_lines_out(self):
        """Only Claude Code's own tag is stray: a notice or a damaged line stays, for the hunt to report."""
        damaged = '{"type": "log-entry", "data": '
        text = "\n".join([HINT, '{"a": 1}', "> a notice", "", '  ["b"]', damaged, "Rate limited. Retrying...",
                          '<claude-code-other x="1"/>'])
        self.assertEqual(base.json_lines(text), "\n".join(['{"a": 1}', "> a notice", "", '  ["b"]', damaged,
                                                           "Rate limited. Retrying..."]))
        separator = '{"text": "one two"}'
        self.assertEqual(base.json_lines(separator), separator, "split at newlines only")

    def test_the_final_error(self):
        self.assertEqual(base.final_error(RETRIED), "The logs API denied access (HTTP 403). Check that your account "
                                                    "or token has permission to read this project's logs.")
        self.assertEqual(base.final_error("Error: Project not found\nLearn More: https://vercel.example/error-1\n"),
                         "Error: Project not found")
        self.assertEqual(base.final_error("%s\ngh: Not Found (HTTP 404)\n" % HINT, '{"message": "Not Found"}'),
                         "gh: Not Found (HTTP 404)")
        pretty = json.dumps({"error": {"type": "invalid_request_error", "message": "Invalid API Key provided"}},
                            indent=2)
        self.assertEqual(base.final_error("", pretty), "Invalid API Key provided")
        self.assertEqual(base.final_error(json.dumps({"_tag": "Errors", "errors": [
            {"code": "A", "message": "first"}, {"code": "B", "message": "last"}]})), "last")
        self.assertEqual(base.final_error("query window exceeds retention"), "query window exceeds retention")
        self.assertEqual(base.final_error(HINT + "\n"), "")
        self.assertEqual(base.explain("vercel", "vercel login", HINT + "\n"), "vercel failed: no error message")

    def test_only_claude_codes_tag_is_stray(self):
        for line in (HINT, '  <claude-code-hint v="1" type="plugin" value="x" />  ', "<claude-code-tip/>"):
            with self.subTest(line):
                self.assertTrue(base.stray(line))
        for line in ("<html><head><title>429 Too Many Requests</title></head><body>slow down</body></html>",
                     "<error>denied</error>", "<claude-code-hint v=\"1\">", "<br/>", "text <claude-code-hint />"):
            with self.subTest(line):
                self.assertFalse(base.stray(line))

    def test_a_one_line_html_error_page_is_read(self):
        err = "<html><head><title>429 Too Many Requests</title></head><body>slow down</body></html>\n"
        self.assertIn("429", base.final_error(err))
        slept = []
        with self.assertRaises(RateLimited):
            base.run_command(FakeRunner(lambda argv: (1, "", err)), ["vercel", "logs"], "vercel", "vercel login",
                             slept.append, None, "read")
        self.assertEqual(slept, [5, 10, 20])

    def test_the_streams_are_read_together(self):
        """The review: the CLI's retry notice on stderr and its JSON error on stdout. Order never decides."""
        notice = "Rate limited. Retrying in 60s at 2026-12-07T10:01:00Z.\n"
        denied = json.dumps({"_tag": "Error", "error": {"code": "LogsApiError",
                                                        "message": "The logs API denied access (HTTP 403)."}}) + "\n"
        for err, out in ((notice, denied), (denied, notice), (notice + denied, ""), ("", denied + notice)):
            with self.subTest(err=err[:10], out=out[:10]):
                self.assertEqual(base.final_error(err, out), "The logs API denied access (HTTP 403).")
                self.assertFalse(base.rate_limited(err, out))
        slept = []
        with self.assertRaises(CollectError) as caught:
            base.run_command(FakeRunner(lambda argv: (1, denied, notice)), ["supabase", "logs"], "supabase",
                             "supabase login", slept.append, None, "read")
        self.assertNotIsInstance(caught.exception, RateLimited)
        self.assertIn("HTTP 403", str(caught.exception))
        self.assertEqual(slept, [])

    def test_a_closing_hint_never_decides(self):
        """The review: the Supabase CLI ends a failure with a hint holding the word "error"."""
        err = ('Error: unexpected status 429: {"message":"Too many requests"}\n'
               "Try rerunning the command with --debug to troubleshoot the error.\n")
        self.assertEqual(base.final_error(err), 'Error: unexpected status 429: {"message":"Too many requests"}')
        slept = []
        with self.assertRaises(RateLimited):
            base.run_command(FakeRunner(lambda argv: (1, "", err)), ["supabase", "logs"], "supabase",
                             "supabase login", slept.append, None, "read")
        self.assertEqual(slept, [5, 10, 20])
        denied = err.replace("429", "403").replace("Too many requests", "denied")
        self.assertFalse(base.rate_limited(denied))

    def test_the_strongest_status_decides(self):
        self.assertEqual(base.final_error("Error: 429 rate limit\nError: denied (HTTP 403)\n"),
                         "Error: denied (HTTP 403)")
        self.assertEqual(base.final_error("Error: denied (HTTP 403)\nError: rate limit reached\n"),
                         "Error: denied (HTTP 403)")
        self.assertTrue(base.rate_limited("gh: API rate limit exceeded for user ID 1. (HTTP 403)\n"),
                        "GitHub sends its rate limit as a 403 that says so")
        self.assertFalse(base.rate_limited("Error: denied (HTTP 403): too many requests\n"),
                         "a 403 counts only when it says rate limit")
        self.assertFalse(base.rate_limited("Error: rate limit service down (HTTP 500)\n"), "another status")
        self.assertFalse(base.rate_limited("Error: rate limit (HTTP 403), then HTTP 500\n"), "and no other")
        self.assertTrue(base.rate_limited("Error: rate limit reached\n"))
        self.assertFalse(base.rate_limited("Rate limited. Retrying in 60s.\n"), "a retry notice alone")
        self.assertEqual(base.final_error("Rate limited. Retrying in 60s.\nError: something broke\n"),
                         "Error: something broke", "a notice before the error never decides")
        self.assertEqual(base.final_error("Error: Project not found\nSee https://vercel.example/error-1 for details\n"),
                         "Error: Project not found", "a link's words are not an error")
        self.assertEqual(base.final_error("Rate limited. Retrying in 60s.\n"), "Rate limited. Retrying in 60s.")
        self.assertEqual(base.final_error("", json.dumps({"error": {"message": "denied", "status": 403}})),
                         "denied (HTTP 403)")
        self.assertEqual(base.final_error("", json.dumps({"error": {"message": "slow down", "statusCode": "429"}})),
                         "slow down (HTTP 429)")
        self.assertTrue(base.rate_limited("", json.dumps({"error": {"message": "rate limit", "status": 429}})))
        self.assertTrue(base.rate_limited("Error: rate limit hit by client 1.429.0\n"), "a version holds no status")

    def test_a_retry_notice_is_not_the_failure(self):
        """Regression: the CLI printed its retry notice, then failed with a 403, and the collector said it was still
        rate limited. It reports the 403 now, at once."""
        slept = []
        runner = FakeRunner(lambda argv: (1, "", RETRIED))
        with self.assertRaises(CollectError) as caught:
            base.run_command(runner, ["supabase", "logs"], "supabase", "supabase login", slept.append, None, "read")
        self.assertNotIsInstance(caught.exception, RateLimited)
        self.assertEqual(str(caught.exception), (
            "supabase failed: The logs API denied access (HTTP 403). Check that your account or token has permission "
            "to read this project's logs. If the CLI is not logged in or cannot see this project, run `supabase "
            "login` first."))
        self.assertEqual((slept, len(runner.calls)), ([], 1))
        # Control: a final error that says 429 is a rate limit, waited on.
        limited = "Rate limited. Retrying in 60s.\n" + json.dumps(
            {"_tag": "Error", "error": {"code": "LogsApiError", "message": "The logs API rate limit was reached "
                                        "(HTTP 429)."}})
        with self.assertRaises(RateLimited):
            base.run_command(FakeRunner(lambda argv: (1, "", limited)), ["supabase", "logs"], "supabase",
                             "supabase login", slept.append, None, "read")
        self.assertEqual(slept, [5, 10, 20])

    def test_the_supabase_collector_reports_the_final_error(self):
        out = tempfile.mkdtemp(prefix="stillopen-final-")
        self.addCleanup(shutil.rmtree, out, True)
        slept = []
        denied = lambda argv: (1, "", RETRIED) if flag(argv, "--service") == "edge" else None  # noqa: E731
        auth, api = supabase.collect(FakeRunner(supabase_handler(lambda s, a, b: 2, fail=denied)),
                                     argparse.Namespace(supabase_ref=REF, supabase_services="auth,edge"),
                                     START, START + 86400, out, slept.append)
        self.assertEqual((auth["rows"], auth["partial"]), (2, False))
        self.assertTrue(api["partial"])
        self.assertIn("The logs API denied access (HTTP 403)", api["reason"])
        self.assertNotIn("rate limited", api["reason"])
        self.assertEqual(slept, [])


class GitHubRateLimitTest(unittest.TestCase):
    def test_a_rate_limit_sent_as_a_403_is_waited_on(self):
        from fake_cli import github_handler
        limited = (1, json.dumps({"message": "API rate limit exceeded for user ID 1.", "documentation_url":
                                  "https://docs.github.example/rest", "status": "403"}),
                   "gh: API rate limit exceeded for user ID 1. (HTTP 403)\n")
        slept = []
        out = tempfile.mkdtemp(prefix="stillopen-gh-limit-")
        self.addCleanup(shutil.rmtree, out, True)
        with self.assertRaises(CollectError) as caught:
            github.collect(FakeRunner(github_handler({"events": limited})), argparse.Namespace(github_repo="acme/web"),
                           START, END, out, slept.append)
        self.assertEqual(slept, [5, 10, 20])
        self.assertIn("still rate limited", str(caught.exception))


class StreamTest(unittest.TestCase):
    """What a read holds besides its rows: a Supabase stream that exits 0 but ends with the CLI's error, and Vercel
    cursor pages, which name no window."""

    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="stillopen-stream-")

    def tearDown(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def test_a_supabase_stream_ending_in_an_error_is_partial(self):
        def handler(argv):
            if argv[1] == "--version":
                return 0, "3.2.1\n", ""
            rows = [json.dumps({"type": "log-entry", "data": {"id": "r%d" % n, "timestamp": (START + 60) * 1000000}})
                    for n in range(2)]
            rows.append(json.dumps({"_tag": "Error", "error": {"code": "LogsApiError",
                                                               "message": "The logs API failed (HTTP 500)."}}))
            return 0, "\n".join(rows) + "\n", ""
        (result,) = supabase.collect(FakeRunner(handler), argparse.Namespace(supabase_ref=REF, supabase_services="auth"),
                                     START, START + 86400, self.out, lambda s: None)
        self.assertEqual((result["rows"], result["partial"]), (2, True))
        self.assertEqual(result["reason"], "the read from 2026-12-01T00:00:00Z to 2026-12-02T00:00:00Z ended with an "
                                           "error after 2 rows: The logs API failed (HTTP 500).")
        (control,) = supabase.collect(FakeRunner(supabase_handler(lambda s, a, b: 2)),
                                      argparse.Namespace(supabase_ref=REF, supabase_services="auth"), START,
                                      START + 86400, self.out, lambda s: None)
        self.assertFalse(control["partial"])

    def test_a_cursor_page_keeps_only_the_window(self):
        """The review: page 2 carries no window, so rows outside it are left out, of the count and the file."""
        pages = [[START + 60], [START + 30, START - 5 * 86400, START - 4 * 86400]]
        (result,) = vercel.collect(FakeRunner(vercel_handler(pages)),
                                   argparse.Namespace(vercel_project="acme-web", vercel_activity=False,
                                                      vercel_scope=None), START, END, self.out, lambda s: None)
        self.assertEqual((result["rows"], result["covered"]), (2, {"first": "2026-12-01T00:00:30Z",
                                                                   "last": "2026-12-01T00:01:00Z"}))
        with open(os.path.join(self.out, "vercel-requests", "page-0002.jsonl"), encoding="utf-8") as handle:
            self.assertEqual(handle.read().count('"type": "request"'), 1)

    def test_a_page_wholly_older_than_the_window_ends_the_read(self):
        pages = [[START + 60], [START - 86400, START - 2 * 86400], [START + 120]]
        runner = FakeRunner(vercel_handler(pages))
        (result,) = vercel.collect(runner, argparse.Namespace(vercel_project="acme-web", vercel_activity=False,
                                                              vercel_scope=None), START, END, self.out, lambda s: None)
        self.assertEqual((result["rows"], result["pages"], result["partial"]), (1, 2, False))
        self.assertEqual(len(runner.calls), 3, "the version, then two pages")


class HintTest(unittest.TestCase):
    """Each collector with the hint on stdout, stderr or both: the rows are read, the files hold no hint, the hunt
    reads them, and the version is read."""

    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="stillopen-hint-")

    def tearDown(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def saved(self, source):
        folder = os.path.join(self.out, source)
        text = ""
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name), encoding="utf-8") as handle:
                text += handle.read()
        return text

    def test_vercel_requests(self):
        pages = [[START + 60, START + 120], [END - 60]]
        runner = FakeRunner(hinted(vercel_handler(pages, version="Vercel CLI 68.6.0")))
        (result,) = vercel.collect(runner, argparse.Namespace(vercel_project="acme-web", vercel_activity=False,
                                                              vercel_scope="acme-team"), START, END, self.out,
                                   lambda s: None)
        self.assertEqual((result["cli"], result["rows"], result["pages"], result["partial"]),
                         ("vercel 68.6.0", 3, 2, False))
        self.assertNotIn("claude-code-hint", self.saved("vercel-requests"))
        self.assertEqual(hunt.hunt(self.out)["sources"][0]["events"], 3)

    def test_vercel_activity(self):
        runner = FakeRunner(hinted(vercel_activity_handler([[END - 60, END - 120], [END - 7200]])))
        (result,) = vercel.collect(runner, argparse.Namespace(vercel_project=None, vercel_activity=True,
                                                              vercel_scope=None), START, END, self.out,
                                   lambda s: None)
        self.assertEqual((result["rows"], result["pages"], result["partial"]), (3, 2, False))
        self.assertNotIn("claude-code-hint", self.saved("vercel-activity"))
        self.assertEqual(json.loads(self.saved("vercel-activity").split("}{")[0] + "}")["scope"],
                         {"teamSlug": "acme"})

    def test_supabase(self):
        runner = FakeRunner(hinted(supabase_handler(lambda s, a, b: 2)))
        (result,) = supabase.collect(runner, argparse.Namespace(supabase_ref=REF, supabase_services="auth"),
                                     START, START + 86400, self.out, lambda s: None)
        self.assertEqual((result["cli"], result["rows"], result["partial"]), ("supabase 3.2.1", 2, False))
        self.assertNotIn("claude-code-hint", self.saved("supabase-auth"))
        found = hunt.hunt(self.out)["sources"][0]
        self.assertEqual((found["events"], sum(f.get("skipped", 0) for f in found["files"])), (2, 0))

    def test_github(self):
        replies = {"events": [], "keys": [], "hooks": [], "actions/secrets": {"total_count": 0, "secrets": []},
                   "environments": {"total_count": 0, "environments": []}, "actions/runs": {"workflow_runs": []}}
        runner = FakeRunner(hinted(github_handler(replies)))
        (result,) = github.collect(runner, argparse.Namespace(github_repo="acme/web"), START, END, self.out,
                                   lambda s: None)
        self.assertEqual((result["cli"], result["partial"], result["reason"]), ("gh 2.63.0", False, ""))
        saved = self.saved("github-events")
        self.assertNotIn("claude-code-hint", saved)
        self.assertIn('"secrets": []', saved)

    def test_the_version_is_read_past_a_stray_line(self):
        tag = '<claude-code-hint v="1" type="plugin" value="tool@9.9.9" />'
        runner = FakeRunner(lambda argv: (0, "%s\nVercel CLI 68.6.0\n" % tag, HINT + "\n"))
        self.assertEqual(base.version(runner, "vercel", (64, 0, 0), "https://vercel.example"), "vercel 68.6.0")

    def test_a_failure_names_the_error_not_the_hint(self):
        later = lambda argv: (1, "", "Error: internal error\n") if flag(argv, "--next") else None  # noqa: E731
        (result,) = vercel.collect(FakeRunner(hinted(vercel_handler([[START], [START + 1]], fail=later), "err")),
                                   argparse.Namespace(vercel_project="acme-web", vercel_activity=False,
                                                      vercel_scope=None), START, END, self.out, lambda s: None)
        self.assertEqual(result["reason"], "stopped at page 2: vercel failed: Error: internal error")


class VercelCursorTest(unittest.TestCase):
    """CLI 68 refuses --project, --since and --until beside --next, and --scope unless it is the cursor's team."""

    def test_a_further_page_gives_the_cursor_alone(self):
        out = tempfile.mkdtemp(prefix="stillopen-cursor-")
        self.addCleanup(shutil.rmtree, out, True)
        pages = [[START + 60], [START + 7200], [END - 60]]
        runner = FakeRunner(vercel_handler(pages))
        (result,) = vercel.collect(runner, argparse.Namespace(vercel_project="acme-web", vercel_activity=False,
                                                              vercel_scope="acme-team"), START, END, out,
                                   lambda s: None)
        self.assertEqual((result["rows"], result["pages"], result["partial"], result["reason"]), (3, 3, False, ""))
        self.assertEqual(runner.calls[1][3:5], ["--project", "acme-web"])
        self.assertIn("--scope", runner.calls[1])
        for call in runner.calls[2:]:
            self.assertEqual(call[:7], ["vercel", "logs", "requests", "--limit", "10000", "--json",
                                        "--non-interactive"])
            self.assertEqual(len(call), 8)
        # Control: the old second page, with the project, the window and the team, is what the CLI refuses.
        refused = vercel_handler(pages)(["vercel", "logs", "requests", "--project", "acme-web", "--next=c1"])
        self.assertEqual(refused[0], 1)
        self.assertIn("can't be combined with --next", refused[2])
        refused = vercel_handler(pages)(["vercel", "logs", "requests", "--scope", "acme-team", "--next=c1"])
        self.assertIn("Remove --scope", refused[2])


class ByteOrderMarkTest(unittest.TestCase):
    """Every JSON file stillopen is given may start with a UTF-8 byte-order mark, as Windows tools write it."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="stillopen-bom-")

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def write(self, name, data, bom=True):
        path = os.path.join(self.work, name)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write((BOM if bom else "") + (data if isinstance(data, str) else json.dumps(data)))
        return path

    def test_jsonio_reads_either(self):
        self.assertEqual(jsonio.load(self.write("a.json", {"a": 1})), {"a": 1})
        self.assertEqual(jsonio.load(self.write("b.json", {"b": 2}, bom=False)), {"b": 2})
        with open(os.path.join(self.work, "a.json"), "rb") as handle:
            self.assertTrue(handle.read().startswith(b"\xef\xbb\xbf"), "positive control: the file has the mark")

    def test_a_mark_at_the_start_of_a_later_line(self):
        """Two Windows-written files joined: the second one's first record still reads."""
        record = json.dumps({"type": "request", "data": {"timestamp": (START + 60) * 1000, "requestMethod": "GET",
                                                         "requestPath": "/", "httpStatus": 200}})
        path = os.path.join(self.work, "all.jsonl")
        with open(path, "wb") as handle:
            handle.write(record.encode() + b"\n\xef\xbb\xbf" + record.encode() + b"\n")
        refs = [(ref, value is not None) for ref, value, _text in
                logsources.raw_records(path, "all.jsonl", logsources.get("vercel-requests"))]
        self.assertEqual(refs, [("all.jsonl:1", True), ("all.jsonl:2", True)])

    def test_a_whole_file_log(self):
        """A JSON document over several lines (a saved Stripe page) is read whole, not a line at a time."""
        page = {"object": "list", "has_more": False, "data": [
            {"id": "evt_1", "object": "event", "type": "charge.succeeded", "created": START + 60,
             "data": {"object": {"id": "ch_1"}}}]}
        path = os.path.join(self.work, "page.json")
        with open(path, "w", encoding="utf-8-sig", newline="\n") as handle:
            handle.write(json.dumps(page, indent=2))
        records = list(logsources.raw_records(path, "page.json", logsources.get("stripe-events")))
        self.assertEqual([(ref, value is not None) for ref, value, _text in records], [("page.json#1", True)])

    def test_a_rule_of_your_own(self):
        folder = os.path.join(self.work, "rules")
        os.makedirs(folder)
        with open(os.path.join(folder, "mine.yml"), "w", encoding="utf-8-sig") as handle:
            handle.write("title: My rule\nid: 11111111-2222-3333-4444-555555555555\nstatus: experimental\n"
                         "logsource:\n  product: vercel\n  service: requests\ndetection:\n  selection:\n"
                         "    httpStatus: 500\n  condition: selection\nlevel: low\n")
        (rule,) = hunt_rules._user_rules(folder)
        self.assertEqual(rule.title, "My rule")

    def test_the_hunt_config(self):
        path = self.write("hunt.config.json", {"placeholders": {"server_egress_ips": ["198.51.100.0/24"]}})
        config = hunt_rules.load_config(path, root=self.work)
        self.assertEqual(config["placeholders"]["server_egress_ips"], ["198.51.100.0/24"])

    def test_notes_fragments_and_findings(self):
        with TempProject({"app/page.tsx": "export default function Page() { return null }\n"}) as root:
            notes = self.write("notes.json", {"checked": [], "notes": []})
            fragment = os.path.join(self.work, "reasoned.json")
            self.assertEqual(reasoned.main(["--root", root, "--notes", notes, "--out", fragment]), 0)
            checks = self.write("checks.json", jsonio.dumps(run_checks.run(root, None, specs=specs())))
            again = self.write("reasoned-bom.json", read(fragment))
            findings = os.path.join(self.work, "findings.json")
            with redirect_stderr(io.StringIO()) as said:
                code = merge.main(["--fragments", checks, again, "--out", findings, "--app-name", "Acme",
                                   "--date", "2026-12-04T05:00:00Z"])
            self.assertEqual(code, 0, said.getvalue())
        bom_findings = self.write("findings-bom.json", read(findings))
        page = os.path.join(self.work, "report.html")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(render.main(["--findings", bom_findings, "--out", page]), 0)
        self.assertTrue(os.path.getsize(page) > 1000)

    def test_a_log_file(self):
        logs = os.path.join(self.work, "logs")
        os.makedirs(logs)
        record = {"type": "request", "data": {"timestamp": (START + 60) * 1000, "requestMethod": "GET",
                                              "requestPath": "/", "httpStatus": 200}}
        with open(os.path.join(logs, "requests.jsonl"), "w", encoding="utf-8-sig", newline="\n") as handle:
            handle.write(json.dumps(record) + "\n" + json.dumps(record) + "\n")
        source = logsources.get("vercel-requests")
        records = list(logsources.raw_records(os.path.join(logs, "requests.jsonl"), "requests.jsonl", source))
        self.assertEqual([ref for ref, value, _text in records if value is not None],
                         ["requests.jsonl:1", "requests.jsonl:2"])
        self.assertEqual(logsources.sniff(os.path.join(logs, "requests.jsonl")), "vercel-requests")
        path = os.path.join(logs, "requests.jsonl")
        parted = list(logsources.raw_records(path, "requests.jsonl", source, part=(0, os.path.getsize(path), 1)))
        self.assertEqual([ref for ref, value, _text in parted if value is not None],
                         ["requests.jsonl:1", "requests.jsonl:2"], "a file read in parts, as the workers read it")


class Sec001GuidanceTest(unittest.TestCase):
    def test_each_address_is_a_place_the_key_is_used(self):
        rule = sigma_yaml.load_all(specs()["SEC-001"]["sigma_rule"])[-1]
        said = " ".join(rule["falsepositives"])
        self.assertIn("Each address is a place the service-role key is used", said)
        self.assertIn("a copy of a key that can read and write everything, so keep them few", said)
        guide = " ".join(read(os.path.join(ROOT, "docs", "hunt.md")).split())
        self.assertIn("**Reading a SEC-001 hit.** Each address SEC-001 lists is a place the Supabase service-role key "
                      "was used from.", guide)
        self.assertIn("Keep those places few", guide)


if __name__ == "__main__":
    unittest.main()
