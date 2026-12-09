import os
import re
import unittest

import _path  # noqa: F401
from browser import BROWSER, demo_report, dump
from fixtures import specs
from lib import finding, jsonio, paths, schema_check, viewmodel
from test_report_security import by_id, selftests
import merge

VIEW_SCHEMA = jsonio.load(os.path.join(paths.SKILL_DIR, "schema", "view.schema.json"))


def lead(route, path, same, paid_only=(), file="app/api/x/route.ts"):
    return {"check_id": "PW-001", "route": route, "path": path, "file": file, "line": 4, "same": list(same),
            "paid_only": list(paid_only), "event": "scan:1",
            "evidence": finding.location("http", "GET %s as the free account" % path, 2, "HTTP 200", 1)}


def scan_fragment(leads):
    event = {"id": "scan:1", "at": "2026-12-06T09:00:00.000Z", "source": "probe", "action": "probe.request",
             "text": "GET /api/x as the free account answered 200", "check_id": "PW-001", "status": "200",
             "duration_ms": 1, "url": "http://127.0.0.1/api/x"}
    return finding.fragment("probe", [finding.result("PW-001", "could_not_check", "P-11 compared.")],
                            {"probes": ["P-11"], "targets": ["127.0.0.1"], "activity": [event], "leads": leads})


class MergeLeadsTest(unittest.TestCase):
    def test_leads_ride_in_the_run_block(self):
        spec = specs()["PW-001"]
        item = finding.make_finding(spec, [finding.location("file", "app/api/x/route.ts", 4, "  forecast: f,", 4)],
                                    "reasoning", key="k")
        fragments = [finding.fragment("reasoned", [finding.result("PW-001", "failed", "", [item])], {}),
                     scan_fragment([lead("GET /api/x", "/api/x", ["forecast"]),
                                    lead("GET /api/a", "/api/a", ["title"], ["body"], file="app/api/a/route.ts")])]
        report = merge.merge(fragments, specs(), "App", "2026-12-06T09:00:00Z")
        self.assertEqual(report["run"]["leads"], [
            {"route": "GET /api/a", "path": "/api/a", "file": "app/api/a/route.ts", "line": 4, "same": ["title"],
             "paid_only": ["body"], "finding": None},
            {"route": "GET /api/x", "path": "/api/x", "file": "app/api/x/route.ts", "line": 4, "same": ["forecast"],
             "paid_only": [], "finding": item["id"]}])
        self.assertTrue(report["findings"][0]["confirmed_live"])
        self.assertNotIn("finding", fragments[1]["meta"]["leads"][0])      # the fragment is left as it was

    def test_no_scan_no_leads(self):
        report = merge.merge([finding.fragment("run_checks", [], {})], specs(), "App", "2026-12-06T09:00:00Z")
        self.assertNotIn("leads", report["run"])
        view = viewmodel.build(report)
        self.assertEqual(view["leads"]["rows"], [])
        self.assertEqual(schema_check.validate(view, VIEW_SCHEMA), [])


class ViewTest(unittest.TestCase):
    def test_the_demo_leads(self):
        view = viewmodel.build(demo_report("vulnerable", with_probe=True))
        self.assertEqual(schema_check.validate(view, VIEW_SCHEMA), [])
        rows = {row["route"]: row for row in view["leads"]["rows"]}
        self.assertEqual(sorted(rows), ["GET /api/billing/subscriptions/[id]", "GET /api/dashboard", "GET /api/embed",
                                        "GET /api/reports/[id]"])
        dashboard = rows["GET /api/dashboard"]
        self.assertEqual((dashboard["place"], dashboard["same"], dashboard["paid_only"]),
                         ("app/api/dashboard/route.ts:5", "forecast, headline", ""))
        self.assertTrue(dashboard["finding"].startswith("PW-001-"))
        self.assertEqual(view["leads"]["headline"], "Free and paid accounts got the same answer")
        fixed = viewmodel.build(demo_report("fixed", with_probe=True))["leads"]["rows"]
        self.assertEqual({row["route"]: row["paid_only"] for row in fixed}["GET /api/dashboard"], "forecast")
        self.assertFalse(any(row["finding"] for row in fixed))


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class PageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report("vulnerable", with_probe=True)
        cls.view = viewmodel.build(cls.report)

    def test_the_checks_page_lists_the_leads(self):
        page = by_id(dump(self.report, "#security/checks"), "ck-leads")
        self.assertIn("Free and paid accounts got the same answer", page)
        paths_shown = re.findall(r'<tr class="vx-lead-row" data-path="([^"]+)">', page)
        self.assertEqual(paths_shown, [row["path"] for row in self.view["leads"]["rows"]])
        dashboard = re.search(r'data-path="/api/dashboard">(.*?)</tr>', page).group(1)
        finding_id = {row["route"]: row["finding"] for row in self.view["leads"]["rows"]}["GET /api/dashboard"]
        self.assertIn('<a href="#security/findings/%s">Confirmed</a>' % finding_id, dashboard)
        self.assertIn("forecast, headline", dashboard)
        embed = re.search(r'data-path="/api/embed">(.*?)</tr>', page).group(1)
        self.assertIn("For a person to judge", embed)

    def test_no_leads_no_panel(self):
        self.assertNotIn('id="ck-leads"', dump(demo_report("vulnerable"), "#security/checks"))

    def test_selftests_pass(self):
        results = selftests(self.report, "1440,1000")      # a desktop window, where a wide table would spill out
        self.assertEqual(results.get("checks: one row per lead of the live scan"), "pass")
        self.assertEqual(results.get("checks: the leads table fits its panel"), "pass")
        self.assertEqual({key: value for key, value in results.items() if value != "pass"}, {})


if __name__ == "__main__":
    unittest.main()
