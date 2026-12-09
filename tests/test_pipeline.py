"""The demo end to end: PLANTED.md matches exactly, merged runs are deterministic, no secret leaks."""
import json
import os
import re
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from _path import DEMO
from fixtures import demo_app, specs
from lib import jsonio
import merge
import plant
import render_demo

DATE = "2026-12-04T09:00:00Z"
_ROW = re.compile(r"^\|\s*([A-Z]+-\d{3})\s*\|\s*(.+?)\s*\|\s*(\d+)\s*\|")


def planted_rows():
    rows = set()
    with open(os.path.join(DEMO, "PLANTED.md"), encoding="utf-8") as handle:
        for line in handle:
            match = _ROW.match(line)
            if match:
                rows.add((match.group(1), match.group(2), int(match.group(3))))
    return rows


def live_rows():
    """The checks of PLANTED.md's live rows (line -), which a probe of the demo confirms."""
    with open(os.path.join(DEMO, "PLANTED.md"), encoding="utf-8") as handle:
        return {match.group(1) for match in re.finditer(r"^\|\s*([A-Z]+-\d{3})\s*\|[^|]+\|\s*-\s*\|", handle.read(),
                                                         re.M)}


class PlantedTest(unittest.TestCase):
    def test_vulnerable_findings_match_planted_md_exactly(self):
        fragments = render_demo.fragments_for("vulnerable", demo_app("vulnerable"), specs(), with_probe=False)
        found = {(f["check_id"], f["files"][0]["path"], f["files"][0]["line"])
                 for fragment in fragments for result in fragment["checks"] for f in result["findings"]}
        self.assertEqual(found, planted_rows())

    def test_fixed_twin_is_silent(self):
        fragments = render_demo.fragments_for("fixed", demo_app("fixed"), specs())
        report = merge.merge(fragments, specs(), "Demo", DATE)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"]["counts"]["passed"], len(specs()))

    def test_probe_confirms_the_planted_wildcard(self):
        fragments = render_demo.fragments_for("vulnerable", demo_app("vulnerable"), specs(), with_scan=False)
        probe_result = fragments[-1]["checks"][0]
        self.assertEqual((probe_result["id"], probe_result["outcome"]), ("AUTH-002", "failed"))
        report = merge.merge(fragments, specs(), "Demo", DATE)
        self.assertEqual(len(report["findings"]), len(planted_rows()))
        live = [f for f in report["findings"] if f["confirmed_live"]]
        self.assertEqual([f["check_id"] for f in live], ["AUTH-002"])
        self.assertEqual([s["kind"] for s in live[0]["trace"]], ["setting", "request", "request", "impact"])
        ids = {e["id"] for e in report["run"]["activity"]}
        self.assertTrue(all(s["event"] in ids for s in live[0]["trace"] if s["event"]))

    def test_the_scan_confirms_the_planted_flaws_it_can_reach(self):
        fragments = render_demo.fragments_for("vulnerable", demo_app("vulnerable"), specs())
        self.assertEqual(fragments[-1]["meta"]["probes"], ["P-04", "P-02", "P-03", "P-05", "P-06", "P-07", "P-08", "P-09",
                                                         "P-10", "P-11", "P-12"])
        report = merge.merge(fragments, specs(), "Demo", DATE)
        # CFG-002 and MAIL-003 are live only, and so is MAIL-002 on the preview host, which only its page tells
        self.assertEqual(len(report["findings"]), len(planted_rows()) + 3)
        live = sorted({f["check_id"] for f in report["findings"] if f["confirmed_live"]})
        self.assertEqual(live, ["AB-002", "AUTH-001", "AUTH-002", "AUTH-003", "AUTH-009", "AUTH-010", "CFG-001",
                                "CFG-002", "CFG-003", "CFG-005", "DB-001", "MAIL-001", "MAIL-002", "MAIL-003", "MAIL-004",
                                "PW-001", "PW-004", "PW-011", "SEC-001"])
        self.assertEqual(live, sorted(live_rows()), "PLANTED.md lists each live flaw with line -")
        ids = {e["id"] for e in report["run"]["activity"]}
        for item in report["findings"]:
            self.assertTrue(all(s["event"] in ids for s in item["trace"] if s["event"]), item["id"])

    def test_scanned_runs_are_byte_identical(self):
        def once():
            report = merge.merge(render_demo.fragments_for("vulnerable", demo_app("vulnerable"), specs()), specs(),
                                 "Demo", DATE)
            report.pop("run")
            return jsonio.dumps(report)
        self.assertEqual(once(), once())

    def test_merged_runs_are_byte_identical(self):
        def once():
            fragments = render_demo.fragments_for("vulnerable", demo_app("vulnerable"), specs(), with_probe=False)
            report = merge.merge(fragments, specs(), "Demo", DATE)
            report.pop("run")
            return jsonio.dumps(report)
        self.assertEqual(once(), once())


class LeakTest(unittest.TestCase):
    def test_no_planted_secret_reaches_any_output(self):
        out = tempfile.mkdtemp(prefix="stillopen-out-")
        try:
            render_demo.build("vulnerable", out, DATE, specs())
            for name in ("findings.json", "report.html"):
                with open(os.path.join(out, "vulnerable", name), encoding="utf-8") as handle:
                    text = handle.read()
                for value in plant.PLANTS.values():
                    self.assertNotIn(value, text, name)
                    self.assertNotIn(json.dumps(value)[1:-1], text, name)
        finally:
            shutil.rmtree(out, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
