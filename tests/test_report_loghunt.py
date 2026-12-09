import copy
import html
import re
import unittest

import _path  # noqa: F401
from browser import BROWSER, demo_report, dump
from lib import viewmodel
from test_report_security import by_id, element, esc, selftests


def words(markup):
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", markup)))


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class LogHuntTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_hunt=True)
        cls.view = viewmodel.build(cls.report)
        cls.page = by_id(dump(cls.report, "#security/logs"), "view-logs")

    def test_the_strip(self):
        strip = by_id(self.page, "lh-strip")
        hunt = self.view["hunt"]
        for label, value in (("Hits", hunt["hits"]), ("Events", hunt["events"]), ("Rules ran", hunt["rules_ran"]),
                             ("Not run", hunt["rules_not_run"])):
            self.assertRegex(strip, r'<span class="vx-label">%s</span><span class="vx-stat-n">%d</span>' % (label, value))
        read = len([s for s in hunt["sources"] if s["events"]])
        self.assertRegex(strip, r'<span class="vx-label">Sources</span><span class="vx-stat-n">%d</span>' % read)
        self.assertIn(esc(hunt["note"]), self.page)

    def test_the_timeline(self):
        timeline = by_id(self.page, "lh-timeline")
        self.assertEqual(len(re.findall(r'<span class="vx-col">', timeline)), viewmodel.BUCKETS)
        self.assertIn('<table class="sr-only">', timeline)
        self.assertIn("The events of %d hits past the first 50 of a rule are not drawn" % self.view["logs"]["not_drawn"],
                      words(timeline))
        self.assertIn("Matching events over time", timeline)

    def test_the_rule_table(self):
        table = by_id(self.page, "lh-rules")
        matched = [row for row in self.view["rules"] if row["hits"]]
        self.assertEqual(re.findall(r'<a class="vx-mono" href="#security/logs/([^"]+)">', table), [r["id"] for r in matched])
        db = element(table, r'\sdata-rule="DB-001"')
        for finding_id in next(r for r in matched if r["id"] == "DB-001")["findings"]:
            self.assertIn('href="#security/findings/%s"' % finding_id, db)
        self.assertIn(">106<", db)

    def test_a_rule_opens_with_its_events(self):
        panel = by_id(by_id(dump(self.report, "#security/logs/WH-001"), "view-logs"), "lh-rule")
        self.assertEqual(len(re.findall(r'<tr class="vx-hit">', panel)), 15)
        self.assertIn('href="#security/explorer?rule=WH-001"', panel)
        self.assertIn('href="#security/rules/WH-001"', panel)
        self.assertIn("This is a sign of", panel)
        wh = next(r for r in self.view["rules"] if r["id"] == "WH-001")
        for finding_id in wh["findings"]:
            self.assertIn('href="#security/findings/%s"' % finding_id, panel)
        capped = by_id(by_id(dump(self.report, "#log-DB-001"), "view-logs"), "lh-rule")
        self.assertEqual(len(re.findall(r'<tr class="vx-hit">', capped)), 50)
        self.assertIn("And 56 more hits in timeline.csv.", words(capped))
        self.assertNotIn('id="lh-rule"', self.page)

    def test_what_could_not_be_searched(self):
        gaps = by_id(self.page, "lh-gaps")
        for row in self.view["hunt"]["not_run"]:
            self.assertIn(">%s<" % esc(row["id"]), gaps)
            self.assertIn(esc(row["reason"]), gaps)
        for row in self.view["hunt"]["blind"]:
            self.assertIn(esc(", ".join(row["fields"])), gaps)
        sources = by_id(self.page, "lh-sources")
        self.assertEqual(len(re.findall(r"<tr class=\"vx-src", sources)), len(self.view["hunt"]["sources"]))
        self.assertIn("<th>Unreadable lines</th>", sources)

    def test_no_email_is_shown(self):
        self.assertNotIn("@example.com", dump(self.report, "#security/logs/DB-001"))

    def test_old_links(self):
        dom = dump(self.report, "#logs")
        self.assertIn('data-page="logs" aria-current="page"', by_id(dom, "sec-nav"))
        self.assertIn('id="lh-strip"', by_id(dom, "view-logs"))

    def test_where_to_look_first(self):
        first = by_id(self.page, "lh-first")
        detail = self.view["hunt"]["detail"]
        reduction = detail["reduction"]
        self.assertIn("%d of %d events" % (reduction["events_with_hits"], reduction["events"]), words(first))
        bodies = [re.search(r"<tbody>(.*?)</tbody>", table, re.S).group(1)
                  for table in re.findall(r"<table.*?</table>", first, re.S)]
        want = [len(detail["levels"]), len(detail["busiest"]), len(detail["tactics"])] + \
            [len(group["items"]) for group in detail["entities"]]
        self.assertEqual([body.count("<tr") for body in bodies], want)
        self.assertEqual(len(want), 3 + 5, "levels, days, tactics and the five kinds the demo's hits hold")
        for group in detail["entities"]:
            self.assertIn(">%s<" % esc(group["label"]), first)
        self.assertIn(">person-1<", first)
        self.assertNotIn("@example.com", first)
        self.assertEqual(first.count('<span class="vx-hbar-track">'), len(detail["tactics"]))
        self.assertIn(">Collection<", first)

    def test_a_hunt_from_before_draws_no_first_look(self):
        report = copy.deepcopy(self.report)
        for key in ("read", "reduction", "levels", "top_rules", "busiest_days", "entities", "attack"):
            report["hunt"]["summary"].pop(key)
        self.assertIsNone(viewmodel.build(report)["hunt"]["detail"])
        page = by_id(dump(report, "#security/logs"), "view-logs")
        self.assertNotIn('id="lh-first"', page)
        self.assertIn('id="lh-rules"', page)
        self.assertEqual(selftests(report).get("log hunt: where to look first matches the view model"), "pass")

    def test_the_strip_leaves_no_empty_cell_on_a_narrow_screen(self):
        self.assertEqual(selftests(self.report, "500,900").get("log hunt: the strip leaves no empty cell"), "pass")

    def test_selftests_pass(self):
        results = selftests(self.report)
        for name in ("log hunt: the rule table matches the view model", "rules: one row per rule that ran",
                     "log hunt: where to look first matches the view model"):
            self.assertEqual(results.get(name), "pass", name)
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class RulesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_hunt=True)
        cls.view = viewmodel.build(cls.report)
        cls.page = by_id(dump(cls.report, "#security/rules"), "view-rules")

    def test_one_row_per_rule_that_ran(self):
        self.assertEqual(re.findall(r'<a class="vx-frow" href="#security/rules/([^"]+)"', self.page),
                         [row["id"] for row in self.view["rules"]])
        self.assertIn("Select a rule to see its YAML.", by_id(self.page, "rl-detail"))

    def test_a_rule_with_its_yaml(self):
        row = next(r for r in self.view["rules"] if r["id"] == "DB-001")
        sigma = next(f for f in self.report["findings"] if f["id"] == row["yaml"])["detection"]["sigma_rule"]
        detail = by_id(by_id(dump(self.report, "#security/rules/DB-001"), "view-rules"), "rl-detail")
        copy = element(detail, r'\sdata-label="Copy rule"')
        self.assertEqual(html.unescape(re.search(r'data-copy="([^"]*)"', copy).group(1)), sigma)
        self.assertIn('<pre class="code">', detail)
        for finding_id in row["findings"]:
            self.assertIn('href="#security/findings/%s"' % finding_id, detail)
        self.assertIn(esc(", ".join(row["sources"])), detail)
        self.assertIn('href="#security/logs/DB-001"', detail)

    def test_a_rule_without_yaml_in_the_report(self):
        pack = next(r for r in self.view["rules"] if r["origin"] == "pack")
        detail = by_id(by_id(dump(self.report, "#security/rules/" + pack["id"]), "view-rules"), "rl-detail")
        self.assertIn("Its YAML is in %s." % esc(pack["file"]), detail)
        self.assertNotIn("Copy rule", detail)


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class NoHuntTest(unittest.TestCase):
    def test_the_pages_say_no_logs_were_hunted(self):
        dom = dump(demo_report(), "#security/logs")
        page = by_id(dom, "view-logs")
        self.assertIn(esc(viewmodel.NO_HUNT), page)
        self.assertNotIn('id="lh-strip"', page)
        self.assertIn(esc(viewmodel.NO_HUNT), by_id(dom, "view-rules"))


if __name__ == "__main__":
    unittest.main()
