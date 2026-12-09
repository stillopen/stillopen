import html
import json
import re
import unittest

import _path  # noqa: F401
from browser import BROWSER, demo_report, dump
from lib import viewmodel

# An opening tag whose quoted attribute values may hold ">".
OPEN = r'(?:[^>"]|"[^"]*")*'


def element(dom, opening):
    """The markup of the first element whose opening tag matches the regex, through its matching close tag."""
    start = re.search(r"<(\w+)" + OPEN + opening + OPEN + ">", dom)
    if start is None:
        raise AssertionError("no element matches %s" % opening)
    name, depth = start.group(1), 0
    for tag in re.finditer(r"<(/?)%s\b%s>" % (name, OPEN), dom[start.start():]):
        depth += -1 if tag.group(1) else 1
        if depth == 0:
            return dom[start.start():start.start() + tag.end()]
    raise AssertionError("unclosed %s" % opening)


def by_id(dom, element_id):
    return element(dom, r'\sid="%s"' % re.escape(element_id))


def esc(text):
    return html.escape(text, quote=False)


def selftests(report, size=None):
    dom = dump(report, "#selftest", size)
    return json.loads(html.unescape(re.search(r'<pre[^>]*id="selftest"[^>]*>(.*?)</pre>', dom, re.S).group(1)))


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class SidebarTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_hunt=True)
        cls.view = viewmodel.build(cls.report)
        cls.dom = dump(cls.report, "#security")

    def test_the_pages_in_order(self):
        nav = by_id(self.dom, "sec-nav")
        self.assertEqual(re.findall(r'<a href="(#[^"]*)"', nav),
                         ["#security", "#security/findings", "#security/logs", "#security/checks",
                          "#security/explorer", "#security/rules"])
        self.assertEqual(re.findall(r'<a [^>]*aria-current="page"[^>]*>', nav),
                         ['<a href="#security" data-page="overview" aria-current="page">'])
        for page, count in (("findings", len(self.report["findings"])), ("logs", self.view["hunt"]["hits"]),
                            ("checks", self.report["coverage"]["total"]), ("rules", len(self.view["rules"]))):
            self.assertRegex(nav, r'data-page="%s"><span>[^<]+</span><span class="vx-side-n">%d</span>' % (page, count))

    def test_a_deep_link_marks_its_page(self):
        nav = by_id(dump(self.report, "#security/rules/DB-001"), "sec-nav")
        self.assertIn('data-page="rules" aria-current="page"', nav)
        self.assertEqual(nav.count("aria-current"), 1)


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class OverviewTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_hunt=True)
        cls.view = viewmodel.build(cls.report)
        cls.page = by_id(dump(cls.report, "#security"), "view-overview")
        cls.findings = {f["id"]: f for f in cls.report["findings"]}

    def test_headline(self):
        self.assertIn('id="overview-headline">%s</h1>' % esc(self.view["security"]["headline"]), self.page)
        self.assertIn(">%s</p>" % esc(self.view["security"]["sub"]), self.page)

    def test_problems_by_severity_open_the_findings(self):
        panel = by_id(self.page, "ov-problems")
        self.assertIn('<span class="vx-big">%d</span>' % len(self.report["findings"]), panel)
        legend = re.findall(r'<a href="#security/findings\?sev=(\w+)"><i class="sev-\w+"></i><span>([^<]+)</span>'
                            r'<span class="vx-n">(\d+)</span></a>', panel)
        self.assertEqual(legend, [(row["severity"], {"critical": "Critical", "high": "High", "medium": "Medium",
                                                     "low": "Low", "info": "Info"}[row["severity"]], str(row["count"]))
                                  for row in self.view["counts"]["severity"] if row["count"]])
        self.assertEqual(re.findall(r'href="#security/findings\?conf=(\w+)"', panel), ["high", "medium", "low"])
        ticks = re.findall(r'<i class="sev-(\w+)"></i>', element(panel, r'\sclass="vx-ticks vx-stack"'))
        self.assertEqual(len(ticks), 60)
        self.assertEqual(ticks.count("critical"), round(60 * 12 / 72))

    def test_signs_of_use(self):
        panel = by_id(self.page, "ov-signs")
        rows = re.findall(r'<a class="vx-row" href="#security/findings/([^"]+)">', panel)
        self.assertEqual(rows, [row["id"] for row in self.view["signs"]])
        first = self.view["signs"][0]
        row = element(panel, r'\shref="#security/findings/%s"' % re.escape(first["id"]))
        self.assertIn('<span class="vx-hot vx-mono">%d hits</span>' % first["hits"], row)

    def test_coverage_and_areas(self):
        cover = by_id(self.page, "ov-coverage")
        found = re.findall(r'<a class="vx-row" href="#security/findings\?found=(\w+)">', cover)
        self.assertEqual(found, ["code", "config", "reasoning", "probe"])
        self.assertIn('href="#security/checks?outcome=could_not_check"', cover)
        areas = by_id(self.page, "ov-areas")
        self.assertEqual(re.findall(r'<a class="vx-hbar" href="#security/findings\?area=(\w+)">', areas),
                         [row["area"] for row in self.view["counts"]["areas"]])

    def test_the_log_hunt_bars(self):
        panel = by_id(self.page, "ov-logs")
        self.assertEqual(len(re.findall(r'<span class="vx-col">', panel)), viewmodel.BUCKETS)
        self.assertIn('href="#security/logs"', panel)

    def test_the_most_severe_findings(self):
        panel = by_id(self.page, "ov-top")
        self.assertEqual(re.findall(r'<a class="vx-row" href="#security/findings/([^"]+)">', panel),
                         self.view["security"]["top"])

    def test_every_chart_has_a_table(self):
        self.assertEqual(len(re.findall(r'<table class="sr-only">', self.page)), 3)

    def test_findings_left_out_are_mentioned(self):
        self.assertNotIn("low-confidence", self.page)
        report = demo_report()
        report["hidden_low_confidence"] = 2
        page = by_id(dump(report, "#security"), "view-overview")
        self.assertIn(">2 low-confidence findings were left out. Run merge.py with --all to include them.</p>", page)

    def test_selftests_pass(self):
        results = selftests(self.report)
        for name in ("security: the sidebar marks one page", "overview: the panels match the view model",
                     "parts: every part of a stack shows"):
            self.assertEqual(results.get(name), "pass", name)
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})

    def test_without_a_hunt(self):
        report = demo_report()
        page = by_id(dump(report, "#security"), "view-overview")
        self.assertIn(esc(viewmodel.NO_HUNT), by_id(page, "ov-logs"))
        self.assertNotIn('<span class="vx-col">', page)
        self.assertIn(esc(viewmodel.NO_HUNT), by_id(page, "ov-signs"))


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class WideScreenTest(unittest.TestCase):
    def test_pages_fill_a_wide_screen_and_sentences_stay_readable(self):
        results = selftests(demo_report(with_hunt=True), "2400,1000")
        for name in ("security: the pages use the window's width", "findings: sentences keep a readable length"):
            self.assertEqual(results.get(name), "pass", name)


if __name__ == "__main__":
    unittest.main()
