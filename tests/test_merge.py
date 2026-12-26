import contextlib
import copy
import io
import os
import shutil
import stat
import tempfile
import unittest
from unittest import mock

import _path  # noqa: F401
from fixtures import specs
from lib import finding, jsonio, trace
import merge

DATE = "2026-12-04T09:00:00Z"


def made(check_id, path, line, confidence="high", severity=None):
    spec = specs()[check_id]
    loc = finding.location("file", path, line, "x", line)
    return finding.make_finding(spec, [loc], spec["kinds"][0], confidence=confidence,
                                severity=severity or spec["severity"])


def frag(producer, results, meta=None):
    return finding.fragment(producer, results, meta or {})


class MergeTest(unittest.TestCase):
    def test_coverage_and_outcomes(self):
        f1 = made("SEC-001", "a.ts", 3)
        report = merge.merge([
            frag("run_checks", [finding.result("SEC-001", "failed", "", [f1]),
                                finding.result("WH-001", "passed", "ok"),
                                finding.result("DB-001", "not_applicable", "No SQL migrations were found.")]),
            frag("probe", [finding.result("AUTH-002", "passed", "P-01 refused all.")], {"probes": ["P-01"], "targets": ["h"]}),
        ], specs(), "App", DATE)
        by_id = {c["id"]: c for c in report["coverage"]["checks"]}
        self.assertEqual(report["coverage"]["total"], len(specs()))
        self.assertEqual(by_id["SEC-001"]["outcome"], "failed")
        self.assertEqual(by_id["SEC-001"]["worst"], "critical")
        self.assertEqual(by_id["AUTH-002"]["outcome"], "passed")
        self.assertEqual(by_id["DB-001"]["outcome"], "not_applicable")
        self.assertEqual(by_id["PW-001"]["reason"], "The reasoning checks were not run.")
        self.assertEqual(by_id["PAY-001"]["outcome"], "could_not_check")
        self.assertEqual(report["run"]["probes"], ["P-01"])

    def test_failed_wins_and_findings_are_deduplicated(self):
        f1 = made("AUTH-002", "supabase: auth.uri_allow_list", 2)
        report = merge.merge([
            frag("run_checks", [finding.result("AUTH-002", "failed", "", [f1])]),
            frag("run_checks", [finding.result("AUTH-002", "failed", "", [copy.deepcopy(f1)])]),
            frag("probe", [finding.result("AUTH-002", "could_not_check", "stopped")]),
        ], specs(), "App", DATE)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["coverage"]["counts"]["failed"], 1)

    def test_low_confidence_is_hidden_unless_all(self):
        results = [finding.result("PW-004", "failed", "", [made("PW-004", "a.ts", 1, confidence="low")])]
        hidden = merge.merge([frag("run_checks", results)], specs(), "App", DATE)
        self.assertEqual((len(hidden["findings"]), hidden["hidden_low_confidence"]), (0, 1))
        shown = merge.merge([frag("run_checks", results)], specs(), "App", DATE, show_all=True)
        self.assertEqual((len(shown["findings"]), shown["hidden_low_confidence"]), (1, 0))

    def test_sorted_by_severity_then_check(self):
        report = merge.merge([frag("run_checks", [
            finding.result("PW-004", "failed", "", [made("PW-004", "b.ts", 1)]),
            finding.result("SEC-001", "failed", "", [made("SEC-001", "z.ts", 9), made("SEC-001", "a.ts", 1)]),
        ])], specs(), "App", DATE)
        self.assertEqual([(f["check_id"], f["files"][0]["path"]) for f in report["findings"]],
                         [("SEC-001", "a.ts"), ("SEC-001", "z.ts"), ("PW-004", "b.ts")])

    def test_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            merge.merge([{"tool": "other"}], specs(), "App", DATE)
        with self.assertRaises(ValueError):
            merge.merge([frag("run_checks", [finding.result("ZZZ-001", "passed", "")])], specs(), "App", DATE)


def event(event_id, at):
    return {"id": event_id, "at": at, "source": "probe", "action": "probe.request", "text": "GET / answered 303",
            "check_id": "AUTH-002", "status": "303", "duration_ms": 2, "url": "http://127.0.0.1/"}


def probe_finding(event_id="probe:2", confirmed=True):
    spec = specs()["AUTH-002"]
    loc = finding.location("http", "GET /auth/v1/verify?redirect_to=https://x.vercel.app/", 2, "HTTP 303\nLocation: x", 1)
    steps = [trace.step("request", "A site anyone can create is accepted", loc, verdict="unsafe", event=event_id),
             trace.step("impact", "Login delivered")]
    return finding.make_finding(spec, [loc], "probe", key="x", confirmed_live=confirmed, observed_live=True,
                                trace_steps=steps)


def config_finding():
    spec = specs()["AUTH-002"]
    loc = finding.location("config", "supabase: auth.uri_allow_list", 2, "a\nb", 1)
    steps = [trace.step("setting", "Accepts any site", loc), trace.step("impact", "Takeover")]
    return finding.make_finding(spec, [loc], "config", key="b", trace_steps=steps)


class ScanRoutesTest(unittest.TestCase):
    """The routes the live scan did not ask, and why, reach the report (run.scan.routes)."""

    def routes(self, reads, asked, writes=(), unresolved=()):
        return {"reads": reads, "asked": asked,
                "writes": [{"path": path, "file": "app%s/route.ts" % path, "line": 2,
                            "reason": "its code changes data on a GET (a Supabase update on profiles)"}
                           for path in writes],
                "unresolved": [{"path": path, "file": "app%s/route.ts" % path, "line": 3, "asked": path == "/b",
                                "reason": "it calls sync, which the project does not define"} for path in unresolved]}

    def test_they_survive_the_merge(self):
        report = merge.merge([
            frag("probe", [finding.result("AUTH-008", "passed", "P-05: fine.")],
                 {"probes": ["P-05"], "targets": ["site.example"], "routes": self.routes(4, 5, ["/w"], ["/a", "/b"])}),
            frag("probe", [finding.result("AUTH-008", "passed", "P-05: fine.")],
                 {"probes": ["P-05"], "targets": ["api.example"], "routes": self.routes(1, 1, ["/w", "/v"])}),
        ], specs(), "App", DATE)
        routes = report["run"]["scan"]["routes"]
        self.assertEqual((routes["reads"], routes["asked"]), (5, 6))
        self.assertEqual([item["path"] for item in routes["writes"]], ["/v", "/w"], "one route listed once")
        self.assertEqual([(item["path"], item["asked"]) for item in routes["unresolved"]], [("/a", False), ("/b", True)])
        self.assertEqual(routes["unresolved"][0]["reason"], "it calls sync, which the project does not define")
        wide = {"what": "app.use(logRequest)", "file": "server.js", "line": 4, "state": "writes",
                "reason": "it calls logRequest, which changes data (a Prisma create on log)"}
        both = merge.merge([
            frag("probe", [finding.result("AUTH-008", "passed", "P-05: fine.")],
                 {"probes": ["P-05"], "targets": ["site.example"], "routes": dict(self.routes(1, 1), app_wide=[wide])}),
            frag("probe", [finding.result("AUTH-008", "passed", "P-05: fine.")],
                 {"probes": ["P-05"], "targets": ["api.example"], "routes": dict(self.routes(1, 1), app_wide=[wide])}),
        ], specs(), "App", DATE)
        self.assertEqual(both["run"]["scan"]["routes"]["app_wide"], [wide], "the code every request runs, listed once")
        without = merge.merge([frag("probe", [finding.result("AUTH-008", "passed", "P-05: fine.")], {})],
                              specs(), "App", DATE)
        self.assertNotIn("scan", without["run"], "no scan said: nothing to show")


class LinkedOutputTest(unittest.TestCase):
    """merge.py --out never writes through a link, and says why instead of failing with a traceback. The link checks
    are mocked, so the test runs the same on every platform."""

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="stillopen-merge-")
        self.fragment = os.path.join(self.folder, "fragment.json")
        self.out = os.path.join(self.folder, "findings.json")
        jsonio.dump(frag("probe", [finding.result("AUTH-002", "passed", "P-01 refused all.")]), self.fragment)

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def main(self, lstat=None, dump=None):
        real = os.lstat

        def fake(path, *args, **kwargs):
            return lstat if lstat is not None and os.path.abspath(path) == os.path.abspath(self.out) else \
                real(path, *args, **kwargs)
        err = io.StringIO()
        with mock.patch("os.lstat", side_effect=fake), contextlib.redirect_stderr(err):
            if dump is not None:
                with mock.patch("lib.jsonio.dump", side_effect=dump):
                    code = merge.main(["--fragments", self.fragment, "--out", self.out, "--app-name", "App",
                                       "--date", DATE])
            else:
                code = merge.main(["--fragments", self.fragment, "--out", self.out, "--app-name", "App",
                                   "--date", DATE])
        return code, err.getvalue()

    def test_a_link_is_refused_with_a_sentence(self):
        link = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        code, said = self.main(lstat=link)
        self.assertEqual(code, 2)
        self.assertIn("Merge failed: Not writing %s: %s is a link (a symbolic link or a junction)" % (
            self.out, self.out), said)
        self.assertNotIn("Traceback", said)
        self.assertFalse(os.path.exists(self.out))

    def test_a_hard_link_is_refused(self):
        twice = os.stat_result((stat.S_IFREG | 0o644, 0, 0, 2, 0, 0, 10, 0, 0, 0))
        code, said = self.main(lstat=twice)
        self.assertEqual(code, 2)
        self.assertIn("the file has 2 names (a hard link)", said)

    def test_a_path_the_writer_refuses_is_a_sentence_too(self):
        code, said = self.main(dump=ValueError("Not writing findings.json: its real path is outside the folder."))
        self.assertEqual((code, said.strip()), (2, "Merge failed: Not writing findings.json: its real path is outside "
                                                   "the folder."))

    def test_a_plain_file_is_written(self):
        self.assertEqual(self.main(), (0, ""))
        self.assertEqual(jsonio.load(self.out)["tool"], "stillopen")


class LiveAndActivityTest(unittest.TestCase):
    def test_probe_attaches_to_the_config_finding(self):
        report = merge.merge([
            frag("run_checks", [finding.result("AUTH-002", "failed", "", [config_finding()])]),
            frag("probe", [finding.result("AUTH-002", "failed", "", [probe_finding()])],
                 {"activity": [event("probe:2", "2026-01-01T00:00:01.000Z")]}),
        ], specs(), "App", DATE)
        self.assertEqual(len(report["findings"]), 1)
        merged = report["findings"][0]
        self.assertTrue(merged["confirmed_live"])
        self.assertEqual(merged["kind"], "config")
        self.assertEqual([s["kind"] for s in merged["trace"]], ["setting", "request", "impact"])
        self.assertEqual([loc["source"] for loc in merged["files"]], ["config", "http"])
        self.assertEqual(merged["id"], config_finding()["id"])

    def test_what_was_only_seen_stays_seen(self):
        """observed_live is kept by the merge: a probe finding that saw the flaw without proving it makes the finding
        it joins seen live, not confirmed (stage 5d, decision 6)."""
        report = merge.merge([
            frag("run_checks", [finding.result("AUTH-002", "failed", "", [config_finding()])]),
            frag("probe", [finding.result("AUTH-002", "failed", "", [probe_finding(confirmed=False)])],
                 {"activity": [event("probe:2", "2026-01-01T00:00:01.000Z")]}),
        ], specs(), "App", DATE)
        merged = report["findings"][0]
        self.assertEqual((merged["observed_live"], merged["confirmed_live"]), (True, False))
        alone = merge.merge([frag("probe", [finding.result("AUTH-002", "failed", "", [probe_finding(confirmed=False)])],
                                  {"activity": [event("probe:2", "2026-01-01T00:00:01.000Z")]})], specs(), "App", DATE)
        self.assertEqual((alone["findings"][0]["observed_live"], alone["findings"][0]["confirmed_live"]), (True, False))
        proven = merge.merge([
            frag("run_checks", [finding.result("AUTH-002", "failed", "", [config_finding()])]),
            frag("probe", [finding.result("AUTH-002", "failed", "", [probe_finding()])],
                 {"activity": [event("probe:2", "2026-01-01T00:00:01.000Z")]}),
        ], specs(), "App", DATE)["findings"][0]
        self.assertEqual((proven["observed_live"], proven["confirmed_live"]), (True, True))
        self.assertFalse(config_finding()["observed_live"], "a finding no probe saw is not seen live")

    def test_probe_alone_stays(self):
        report = merge.merge([frag("probe", [finding.result("AUTH-002", "failed", "", [probe_finding()])],
                                   {"activity": [event("probe:2", "2026-01-01T00:00:01.000Z")]})],
                             specs(), "App", DATE)
        self.assertEqual([f["kind"] for f in report["findings"]], ["probe"])

    def test_activity_is_sorted_and_links_must_resolve(self):
        report = merge.merge([
            frag("probe", [finding.result("AUTH-002", "failed", "", [probe_finding()])],
                 {"activity": [event("probe:2", "2026-01-01T00:00:02.000Z"), event("probe:1", "2026-01-01T00:00:01.000Z")]}),
        ], specs(), "App", DATE)
        self.assertEqual([e["id"] for e in report["run"]["activity"]][:2], ["probe:1", "probe:2"])
        self.assertEqual(report["run"]["activity"][-1]["action"], "merge")
        with self.assertRaises(ValueError):
            merge.merge([frag("probe", [finding.result("AUTH-002", "failed", "", [probe_finding("probe:9")])])],
                        specs(), "App", DATE)

    def test_duplicate_event_ids_in_one_fragment_are_rejected(self):
        twice = {"activity": [event("probe:1", "2026-01-01T00:00:01.000Z")] * 2}
        with self.assertRaises(ValueError) as caught:
            merge.merge([frag("probe", [], twice)], specs(), "App", DATE)
        self.assertIn("duplicate activity event id probe:1", str(caught.exception))


def scan_fragment(key, outcome, reason, at, path="/api/a"):
    """One live scan's fragment: it numbers its events from scan:1, and its finding's trace points at scan:1."""
    spec = specs()["AUTH-002"]
    loc = finding.location("http", "GET %s signed out" % path, 1, "HTTP 200", 1)
    steps = [trace.step("request", "Answered %s signed out" % path, loc, verdict="unsafe", event="scan:1"),
             trace.step("impact", "Anyone reads it")]
    found = [finding.make_finding(spec, [loc], "probe", key=key, confirmed_live=True, trace_steps=steps)] \
        if outcome == "failed" else []
    events = [dict(event("scan:%d" % n, at % n), source="probe", text="GET %s answered 200 (%d)" % (path, n))
              for n in (1, 2)]
    lead = {"route": path, "path": path, "file": "app/api.ts", "line": 1, "end": 9, "same": ["plan"],
            "paid_only": [], "check_id": "PW-011", "evidence": loc, "event": "scan:2"}
    return frag("probe", [finding.result("AUTH-002", outcome, reason, found)],
                {"probes": ["P-05"], "targets": ["app.example"], "activity": events, "leads": [lead]})


def headers_fragment(severity, actually, at, target):
    """P-06's CFG-002 finding as scan_headers builds it: key "P-06 headers" at "GET / signed out", whatever the host."""
    spec = specs()["CFG-002"]
    live = finding.location("http", "GET / signed out", 2, "HTTP 200", 1)
    steps = [trace.step("request", "The entry page was sent with %s" % actually, live, verdict="unsafe",
                        event="scan:1"), trace.step("impact", "Pages can be framed or read")]
    found = finding.make_finding(spec, [live], "probe", key="P-06 headers", trace_steps=steps, confirmed_live=True,
                                 severity=severity, actually=actually)
    events = [dict(event("scan:1", at), check_id="CFG-002")]
    return frag("probe", [finding.result("CFG-002", "failed", "", [found])],
                {"probes": ["P-06"], "targets": [target], "activity": events})


class TwoTargetsTest(unittest.TestCase):
    def test_the_worse_finding_of_two_targets_is_kept(self):
        """Found in review: CFG-002's id names the check and the place, not the host, so the second target's medium
        finding was dropped as a repeat of the first's low one, and coverage said low."""
        low = headers_fragment("low", "no Referrer-Policy", "2026-12-06T10:00:00.000Z", "app.example")
        medium = headers_fragment("medium", "no Content-Security-Policy", "2026-12-06T11:00:00.000Z",
                                  "preview.app.example")
        self.assertEqual(low["checks"][0]["findings"][0]["id"], medium["checks"][0]["findings"][0]["id"])
        report = merge.merge([low, medium], specs(), "App", DATE)
        row = {c["id"]: c for c in report["coverage"]["checks"]}["CFG-002"]
        self.assertEqual((row["worst"], row["findings"]), ("medium", 2))
        self.assertEqual(sorted(item["actually"] for item in report["findings"] if item["check_id"] == "CFG-002"),
                         ["no Content-Security-Policy", "no Referrer-Policy"])
        self.assertEqual(len({item["id"] for item in report["findings"]}), len(report["findings"]))
        self.assertEqual(merge.per_target([low, medium])[0]["checks"][0]["findings"][0]["id"],
                         low["checks"][0]["findings"][0]["id"], "the first keeps its id")

    def test_one_finding_reported_twice_keeps_the_worse(self):
        """Two scans of the same target: one finding, and the worse of the two."""
        low = headers_fragment("low", "no Referrer-Policy", "2026-12-06T10:00:00.000Z", "app.example")
        medium = headers_fragment("medium", "no Content-Security-Policy", "2026-12-06T11:00:00.000Z", "app.example")
        for order in ((low, medium), (medium, low)):
            report = merge.merge(list(order), specs(), "App", DATE)
            row = {c["id"]: c for c in report["coverage"]["checks"]}["CFG-002"]
            self.assertEqual((row["worst"], row["findings"]), ("medium", 1))


class TwoScansTest(unittest.TestCase):
    """Regression: audit.py stopped on two --probe files from separate scans, both numbering their events from
    scan:1."""

    def test_each_scan_keeps_its_own_events(self):
        first = scan_fragment("a", "failed", "", "2026-12-06T10:00:0%d.000Z", "/api/a")
        second = scan_fragment("b", "failed", "", "2026-12-06T11:00:0%d.000Z", "/api/b")
        report = merge.merge([first, second], specs(), "App", DATE)
        ids = [item["id"] for item in report["run"]["activity"]]
        self.assertEqual(ids[:4], ["scan:1", "scan:2", "scan2:1", "scan2:2"])
        self.assertEqual(len(ids), len(set(ids)))
        texts = {item["id"]: item["text"] for item in report["run"]["activity"]}
        steps = {item["files"][0]["path"]: [step["event"] for step in item["trace"] if step["event"]]
                 for item in report["findings"]}
        self.assertEqual(steps, {"GET /api/a signed out": ["scan:1"], "GET /api/b signed out": ["scan2:1"]})
        self.assertEqual((texts["scan:1"], texts["scan2:1"]), ("GET /api/a answered 200 (1)",
                                                               "GET /api/b answered 200 (1)"))
        renamed = merge.namespaced([first, second])
        self.assertEqual(renamed[1]["meta"]["leads"][0]["event"], "scan2:2")
        self.assertIs(renamed[0], first, "the first fragment is kept as it is")
        self.assertEqual(second["meta"]["activity"][0]["id"], "scan:1", "the input is not changed")
        third = merge.namespaced([first, second, scan_fragment("c", "passed", "", "2026-12-06T12:00:0%d.000Z")])
        self.assertEqual([item["id"] for item in third[2]["meta"]["activity"]], ["scan3:1", "scan3:2"])

    def test_two_scans_of_one_check_combine(self):
        """The worse outcome wins, every finding is kept, and the reasons of the winning outcome are joined."""
        cases = ((("failed", ""), ("passed", "P-05 asked 3 routes."), "failed", 1),
                 (("passed", "P-05 asked 3 routes."), ("could_not_check", "Stopped at the budget."), "passed", 0),
                 (("could_not_check", "Stopped at the budget."), ("could_not_check", "The site did not answer."),
                  "could_not_check", 0))
        for (one, why_one), (two, why_two), outcome, count in cases:
            with self.subTest(outcome=outcome, one=one, two=two):
                report = merge.merge([scan_fragment("a", one, why_one, "2026-12-06T10:00:0%d.000Z"),
                                      scan_fragment("b", two, why_two, "2026-12-06T11:00:0%d.000Z", "/api/b")],
                                     specs(), "App", DATE)
                row = {c["id"]: c for c in report["coverage"]["checks"]}["AUTH-002"]
                self.assertEqual((row["outcome"], row["findings"]), (outcome, count))
                if outcome == "passed":
                    self.assertEqual(row["reason"], "P-05 asked 3 routes. Part of it could not be checked: Stopped at "
                                                    "the budget.")
                if one == two:
                    self.assertEqual(row["reason"], "Stopped at the budget. The site did not answer.")
        both = merge.merge([scan_fragment("a", "failed", "", "2026-12-06T10:00:0%d.000Z"),
                            scan_fragment("b", "failed", "", "2026-12-06T11:00:0%d.000Z", "/api/b")],
                           specs(), "App", DATE)
        self.assertEqual(len(both["findings"]), 2, "a finding from each scan")


if __name__ == "__main__":
    unittest.main()
