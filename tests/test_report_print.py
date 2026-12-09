import html
import re
import unittest

import _path  # noqa: F401
from browser import BROWSER, demo_report, dump
from lib import viewmodel
from test_report_security import by_id, element, esc


def print_rules(dom):
    """Every rule inside the page's @media print blocks, as (selectors, declarations)."""
    style = re.sub(r"/\*.*?\*/", "", re.search(r"<style>(.*?)</style>", dom, re.S).group(1), flags=re.S)
    rules = []
    for match in re.finditer(r"@media print\s*\{", style):
        depth, end = 1, match.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(style[end], 0)
            end += 1
        block = style[match.end():end - 1]
        rules += [(sel.strip(), body.strip()) for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", block)]
    return rules


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class PrintTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report()
        cls.view = viewmodel.build(cls.report)
        cls.dom = dump(cls.report, "#plain")
        cls.rules = print_rules(cls.dom)

    def hidden_in_print(self):
        return " ".join(sel for sel, body in self.rules if "display: none !important" in body)

    def test_menus_and_buttons_stay_on_screen(self):
        hidden = self.hidden_in_print()
        for selector in ("#topbar", ".door", "#sec-nav", "#plain-nav", "#foot", ".vx-filters", ".vx-hero-actions",
                         ".vx-card-actions", ".vx-btn", "#plain-more", ".vx-back",
                         ".vx-ex-side:not(:has(.vx-side-body))"):
            self.assertIn(selector, hidden)
        # What a list's emptiness means still prints.
        self.assertNotIn(".vx-empty", hidden)

    def test_tables_code_and_labels_wrap_on_paper(self):
        rules = dict(self.rules)
        self.assertIn("display: table", rules[".vx-table"])
        self.assertIn("white-space: pre-wrap", rules[".code .ln .x"])
        self.assertIn("min-width: 0", rules[".code .ln"])
        self.assertIn("overflow: visible", rules[".artifact"])
        self.assertIn("white-space: normal", rules[".vx-hbar-label"])
        wrapped = " ".join(sel for sel, body in self.rules if "overflow-wrap: anywhere" in body)
        for selector in (".vx-table td.vx-mono", ".vx-table a.vx-mono", "tr.vx-ev td:first-child"):
            self.assertIn(selector, wrapped)

    def test_charts_print_their_shades(self):
        exact = " ".join(sel for sel, body in self.rules if "print-color-adjust: exact" in body)
        for selector in (".vx-ticks i", ".vx-col i", ".vx-hbar-track i", ".vx-legend i"):
            self.assertIn(selector, exact)

    def test_home_prints_as_a_to_do_list(self):
        selectors = [sel for sel, _body in self.rules]
        self.assertIn("#view-plain-home .vx-more-cards[hidden]", selectors)
        self.assertIn("#view-plain-home .vx-card-title::before", selectors)
        home = by_id(self.dom, "view-plain-home")
        findings = {f["id"]: f for f in self.report["findings"]}
        for finding_id in self.view["plain"]["urgent"]:
            card = element(home, r'\sdata-id="%s"' % re.escape(finding_id))
            self.assertIn('<div class="vx-print-only vx-todo-fix"><strong>Fix for Claude: </strong><code>%s</code></div>'
                          % esc(findings[finding_id]["fix_prompt"]), card)

    def test_an_open_finding_prints_alone(self):
        selectors = " ".join(sel for sel, body in self.rules if "display: none !important" in body)
        self.assertIn(".vx-fx.is-open .vx-fx-list", selectors)
        self.assertIn(".vx-fx:not(.is-open) .vx-fx-detail", selectors)

    def test_every_page_prints_under_a_head(self):
        head = re.search(r'<p class="vx-print-only" id="print-head">([^<]*)</p>', self.dom)
        self.assertIsNotNone(head)
        self.assertIn(self.report["run"]["app_name"], html.unescape(head.group(1)))
        self.assertIn(".vx-print-only", [sel for sel, body in self.rules if "display: block" in body])


if __name__ == "__main__":
    unittest.main()
