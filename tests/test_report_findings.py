import html
import re
import unittest

import _path  # noqa: F401
from browser import BROWSER, demo_report, dump
from lib import viewmodel
from test_report_security import by_id, element, esc, selftests

SECTIONS = ["Should and actually", "What could happen", "Evidence", "Trace", "Exploit path", "Fix", "Detection", "In your logs",
            "References"]


def words(markup):
    """The visible words of some markup, the jargon helper's term spans and all other tags dropped."""
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", markup)))


def rows_shown(page):
    """The finding ids of the list rows that are not hidden, in order."""
    return re.findall(r'<a class="vx-frow" href="#security/findings/([^"?]+)[^"]*"(?![^>]*\shidden)', page)


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class FindingsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_probe=True, with_hunt=True)
        cls.view = viewmodel.build(cls.report)
        cls.findings = cls.report["findings"]
        cls.page = by_id(dump(cls.report, "#security/findings"), "view-findings")

    def of(self, check_id):
        return next(f for f in self.findings if f["check_id"] == check_id)

    def detail(self, finding, query=""):
        dom = dump(self.report, "#security/findings/%s%s" % (finding["id"], query))
        return by_id(by_id(dom, "view-findings"), "fx-detail")

    def test_one_row_per_finding(self):
        self.assertEqual(rows_shown(self.page), [f["id"] for f in self.findings])
        wh = self.of("WH-001")
        row = element(self.page, r'\shref="#security/findings/%s"' % re.escape(wh["id"]))
        self.assertIn('<span class="vx-sev vx-sev-critical">Critical</span>', row)
        self.assertIn('<span class="vx-mono vx-dim">WH-001</span>', row)
        self.assertIn(">%s</span>" % esc(wh["title"]), row)
        self.assertIn('<span class="vx-hot vx-mono">15 hits</span>', row)
        self.assertIn("Showing %d of %d" % (len(self.findings), len(self.findings)), self.page)
        self.assertIn("Select a finding to see its evidence.", by_id(self.page, "fx-detail"))

    def test_filters_come_from_the_url(self):
        def expect(test):
            return [f["id"] for f in self.findings if test(f)]
        cases = (
            ("?sev=critical&signs=1", lambda f: f["severity"] == "critical" and f["hunt"]["status"] == "signs"),
            ("?area=database&conf=high", lambda f: f["category"] == "database" and f["confidence"] == "high"),
            ("?found=config", lambda f: f["kind"] == "config"),
            ("?live=1", lambda f: f["confirmed_live"]),
            ("?q=wh-00", lambda f: "wh-00" in (f["check_id"] + " " + f["title"]).lower()),
        )
        for query, test in cases:
            with self.subTest(query):
                page = by_id(dump(self.report, "#security/findings" + query), "view-findings")
                wanted = expect(test)
                self.assertTrue(wanted)
                self.assertEqual(rows_shown(page), wanted)
                self.assertIn("Showing %d of %d" % (len(wanted), len(self.findings)), page)
        page = by_id(dump(self.report, "#security/findings?sev=critical&signs=1"), "view-findings")
        self.assertRegex(page, r'<button[^>]*data-sev="critical"[^>]*aria-pressed="true"')
        self.assertRegex(page, r'<button[^>]*id="fx-signs"[^>]*aria-pressed="true"')
        # A filter keeps the selected finding's link carrying the filters.
        self.assertIn('href="#security/findings/%s?sev=critical&amp;signs=1"' % self.of("WH-001")["id"], page)

    def test_the_detail(self):
        wh = self.of("WH-001")
        detail = self.detail(wh)
        self.assertIn('<span class="vx-sev vx-sev-critical">Critical</span>', detail)
        self.assertIn(">%s</h2>" % esc(wh["title"]), detail)
        for n in wh["cwe"]:
            self.assertIn('href="https://cwe.mitre.org/data/definitions/%d.html"' % n, detail)
        self.assertIn("ASVS " + ", ".join(wh["asvs"]), detail)
        self.assertEqual(re.findall(r'<h3 class="vx-label">([^<]+)</h3>', detail), SECTIONS)
        self.assertEqual(len(re.findall(r'<li class="vx-step', detail)), len(wh["trace"]))
        self.assertEqual(len(re.findall(r'<li class="vx-broken">', detail)), 1)
        self.assertIn("Breaks here", detail)
        prompt = element(detail, r'\sdata-label="Copy fix for Claude"')
        self.assertEqual(html.unescape(re.search(r'data-copy="([^"]*)"', prompt).group(1)), wh["fix_prompt"])
        sigma = element(detail, r'\sdata-label="Copy rule"')
        self.assertEqual(html.unescape(re.search(r'data-copy="([^"]*)"', sigma).group(1)),
                         wh["detection"]["sigma_rule"])
        logs = by_id(detail, "fx-logs")
        self.assertIn("Signs of use in your logs", logs)
        self.assertIn("15 hits in your", words(logs))
        self.assertEqual(len(re.findall(r'<tr class="vx-hit">', logs)), 5)
        self.assertIn("And 10 more hits.", logs)
        self.assertIn('href="#security/explorer?rule=WH-001"', logs)
        self.assertIn(">%s<" % esc(self.view["plain"]["cards"][wh["id"]]["urgency"]), detail)
        self.assertIn(wh["impact"], words(detail))
        self.assertIn("cwe.mitre.org", detail)
        self.assertNotIn("cwe.mitre.org", by_id(detail, "fx-refs"))

    def test_the_selected_row_is_marked(self):
        wh = self.of("WH-001")
        page = by_id(dump(self.report, "#security/findings/%s" % wh["id"]), "view-findings")
        marked = re.findall(r'<a class="vx-frow" href="#security/findings/([^"?]+)[^"]*" aria-current="true"', page)
        self.assertEqual(marked, [wh["id"]])

    def test_what_the_logs_could_show(self):
        self.assertIn("Not checked in your logs", words(self.detail(self.of("SEC-001"))))
        self.assertIn("Needs server_egress_ips: set it in hunt.config.json.", words(self.detail(self.of("SEC-001"))))
        self.assertIn("No signs of this in your logs", words(self.detail(self.of("AUTH-001"))))

    def test_missing_and_live_steps(self):
        missing = next(f for f in self.findings
                       if any(s["kind"] == "missing" and s["searched"] and s["mentions"] for s in f["trace"]))
        detail = self.detail(missing)
        self.assertIn('class="vx-searched"', detail)
        self.assertIn("only in a comment or a string", detail)
        live = next(f for f in self.findings if f["confirmed_live"])
        detail = self.detail(live)
        self.assertEqual(len(re.findall(r'class="vx-step-time"', detail)), 2)
        self.assertIn("Live test, control", detail)

    def test_the_jargon_helper_marks_terms_once(self):
        detail = self.detail(self.of("AUTH-002"))
        self.assertEqual(len(re.findall(r'<span class="term"[^>]*>redirect allowlist</span>', detail, re.I)), 1)

    def test_old_links_open_the_new_page(self):
        third = self.findings[2]
        dom = dump(self.report, "#problem-3")
        self.assertIn('id="view-findings"', dom)
        self.assertIn(">%s</h2>" % esc(third["title"]), by_id(by_id(dom, "view-findings"), "fx-detail"))
        dom = dump(self.report, "#all")
        self.assertIn('data-page="findings" aria-current="page"', by_id(dom, "sec-nav"))
        self.assertEqual(len(rows_shown(by_id(dom, "view-findings"))), len(self.findings))

    def test_selftests_pass(self):
        results = selftests(self.report)
        for name in ("findings: every trace step is drawn", "findings: the filters match the rows",
                     "findings: the search keeps what is typed", "findings: opening a finding shows its top"):
            self.assertEqual(results.get(name), "pass", name)
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})


if __name__ == "__main__":
    unittest.main()
