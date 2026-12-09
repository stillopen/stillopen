import html
import json
import re
import unittest

import _path  # noqa: F401
from browser import BROWSER, demo_report, dump
from lib import viewmodel


def shown(dom, element_id):
    tag = re.search(r'<[^>]+\sid="%s"[^>]*>' % re.escape(element_id), dom)
    if tag is None:
        raise AssertionError("no element %s" % element_id)
    return not re.search(r"\shidden(?:=|\s|>)", tag.group(0))


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class ShellTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report()
        cls.view = viewmodel.build(cls.report)
        cls.door = dump(cls.report)

    def test_the_door_opens_first(self):
        self.assertTrue(shown(self.door, "door"))
        for hidden in ("topbar", "path-plain", "path-security", "foot"):
            self.assertFalse(shown(self.door, hidden), hidden)
        self.assertIn(">%s</h1>" % html.escape(self.view["door"]["headline"], quote=False), self.door)
        self.assertEqual(len(re.findall(r'class="vx-door-choice vx-panel"', self.door)), 2)
        self.assertIn("I don't know cyber security", html.unescape(self.door))
        self.assertIn("I know cyber security", self.door)
        self.assertIn('data-path="door"', self.door)

    def test_routes(self):
        cases = (
            ("#plain", ["path-plain", "view-plain-home"], ["door", "path-security", "view-plain-all"]),
            ("#plain/all", ["path-plain", "view-plain-all"], ["view-plain-home", "view-plain-checked"]),
            ("#plain/checked", ["path-plain", "view-plain-checked"], ["view-plain-home"]),
            ("#security", ["path-security", "view-overview"], ["path-plain", "view-explorer", "door"]),
            ("#security?sev=high", ["path-security", "view-overview"], ["view-findings"]),
            ("#security/findings", ["path-security", "view-findings"], ["view-overview"]),
            ("#security/rules/DB-001", ["path-security", "view-rules"], ["view-overview"]),
            ("#security/nowhere", ["path-security", "view-overview"], ["view-findings"]),
            ("#security/explorer", ["path-security", "view-explorer"], ["view-overview"]),
            ("#explorer", ["path-security", "view-explorer"], ["door"]),
            ("#problem-3", ["path-security", "view-findings"], ["door", "path-plain"]),
            ("#all", ["path-security", "view-findings"], ["view-overview"]),
            ("#logs", ["path-security", "view-logs"], ["door", "path-plain"]),
            ("#log-WH-001", ["path-security", "view-logs"], ["view-findings"]),
            ("#door", ["door"], ["topbar", "path-plain", "path-security"]),
            ("#nowhere", ["door"], ["path-plain", "path-security"]),
        )
        for fragment, visible, invisible in cases:
            with self.subTest(fragment):
                dom = dump(self.report, fragment)
                for element in visible:
                    self.assertTrue(shown(dom, element), element)
                for element in invisible:
                    self.assertFalse(shown(dom, element), element)

    def test_the_top_bar(self):
        dom = dump(self.report, "#plain")
        bar = re.search(r'<header[^>]*id="topbar"[^>]*>.*?</header>', dom, re.S).group(0)
        self.assertRegex(bar, r'<button[^>]*data-path="plain"[^>]*aria-pressed="true"')
        self.assertRegex(bar, r'<button[^>]*data-path="security"[^>]*aria-pressed="false"')
        self.assertRegex(bar, r'<button[^>]*data-theme-choice="(?:dark|light)"[^>]*aria-pressed="true"')
        self.assertIn('<span class="vx-chip">%s</span>' % html.escape(self.report["run"]["app_name"]), bar)
        self.assertIn(">Print</button>", bar)
        # Only the switch is a toggle: not the page root, not the door's two choices.
        self.assertNotIn("aria-pressed", re.search(r"<html[^>]*>", dom).group(0))
        self.assertNotRegex(dom, r'<button class="vx-door-choice[^>]*aria-pressed')

    def test_one_main_landmark_shows(self):
        for fragment in ("#door", "#plain", "#plain/all", "#plain/checked", "#security"):
            with self.subTest(fragment):
                mains = re.findall(r"<main\b[^>]*>", dump(self.report, fragment))
                self.assertEqual(len([tag for tag in mains if not re.search(r"\shidden(?:=|\s|>)", tag)]), 1, mains)

    def test_a_long_app_name_shows_on_its_own(self):
        report = demo_report()
        report["run"]["app_name"] = "Acme Insights customer portal and admin console (demo)"
        def door(dom):
            return re.search(r'<(?:section|main)[^>]*id="door".*?</(?:section|main)>', dom, re.S).group(0)
        self.assertIn('<p class="vx-chip vx-door-app">%s</p>' % html.escape(report["run"]["app_name"]),
                      door(dump(report)))
        self.assertNotIn("vx-door-app", door(self.door))

    def test_print_keeps_the_dashboard_light(self):
        style = re.search(r"<style>(.*?)</style>", self.door, re.S).group(1)
        prints = re.findall(r"@media print\s*\{(.*?)\n\}", style, re.S)
        self.assertTrue(any("--vx-ink: #0a0a0a" in block and "--vx-bg: #ffffff" in block for block in prints))

    def test_selftests_pass(self):
        dom = dump(self.report, "#selftest")
        results = json.loads(html.unescape(re.search(r'<pre[^>]*id="selftest"[^>]*>(.*?)</pre>', dom, re.S).group(1)))
        for name in ("door: headline and both choices", "shell: a pick is remembered",
                     "shell: each route shows one place", "shell: a new path opens at the top",
                     "shell: old links settle on their new address"):
            self.assertEqual(results.get(name), "pass", name)
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})


if __name__ == "__main__":
    unittest.main()
