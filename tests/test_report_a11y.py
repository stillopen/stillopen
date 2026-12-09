import os
import re
import unittest

import _path  # noqa: F401
from _path import SKILL
from browser import BROWSER, console, demo_report, dump, open_page
from test_report_security import by_id, selftests

STYLES = os.path.join(SKILL, "report", "styles")


def tokens(css, selector):
    """The --vx-* colours set in the first block whose selector list is exactly `selector`."""
    block = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css).group(1)
    return dict(re.findall(r"--(vx-[\w-]+):\s*(#[0-9a-fA-F]{6})", block))


def luminance(colour):
    def channel(value):
        value /= 255.0
        return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4
    r, g, b = (int(colour[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast(a, b):
    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


class ContrastTest(unittest.TestCase):
    def test_every_text_colour_reads_on_its_ground(self):
        with open(os.path.join(STYLES, "00-tokens.css"), encoding="utf-8") as handle:
            css = handle.read()
        with open(os.path.join(STYLES, "12-shell.css"), encoding="utf-8") as handle:
            paper = tokens(handle.read(), ":root, :root[data-theme]")
        themes = {"light": tokens(css, ":root"), "dark": tokens(css, ':root[data-theme="dark"]'), "print": paper}
        for name, theme in themes.items():
            for text in ("vx-ink", "vx-mid", "vx-dim", "vx-hot"):
                # vx-line-soft is the ground of a selected or hovered row, where red tags and hit counts sit.
                for ground in ("vx-bg", "vx-panel", "vx-line-soft"):
                    with self.subTest(theme=name, text=text, ground=ground):
                        self.assertGreaterEqual(contrast(theme[text], theme[ground]), 4.5)
            with self.subTest(theme=name, text="vx-ink-inv on vx-ink"):
                self.assertGreaterEqual(contrast(theme["vx-ink-inv"], theme["vx-ink"]), 4.5)

    def test_motion_follows_the_setting(self):
        with open(os.path.join(STYLES, "12-shell.css"), encoding="utf-8") as handle:
            self.assertIn("@media (prefers-reduced-motion: reduce)", handle.read())


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class ConsoleTest(unittest.TestCase):
    def test_the_check_sees_a_script_error(self):
        _dom, messages = open_page("<!doctype html><script>null.x;</script>")
        self.assertTrue(any("Uncaught TypeError" in line for line in messages), messages)

    def test_no_page_writes_to_the_console(self):
        full = demo_report(with_probe=True, with_hunt=True)
        first = full["findings"][0]["id"]
        routes = ("", "#door", "#plain", "#plain/all", "#plain/checked", "#security", "#security/findings/" + first,
                  "#security/findings?sev=critical&q=db", "#security/logs/DB-001", "#security/checks?outcome=failed",
                  "#security/explorer?rule=WH-001", "#security/rules/DB-001", "#problem-2", "#log-WH-001", "#selftest")
        for name, report, paths in (("full", full, routes), ("fixed", demo_report("fixed"), routes[:8]),
                                    ("no hunt", demo_report(), ("#security", "#security/logs", "#security/rules"))):
            for route in paths:
                with self.subTest(report=name, route=route):
                    self.assertEqual(console(report, route), [])


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class KeyboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_hunt=True)

    def test_a_skip_link_leads_the_page(self):
        dom = dump(self.report, "#security")
        self.assertIn('<button class="vx-skip" type="button" id="skip">Skip to content</button>', dom)
        self.assertLess(dom.index('id="skip"'), dom.index('id="topbar"'))

    def test_tables_have_names(self):
        for route, ids in (("#security/explorer", ["view-explorer"]), ("#security/checks", ["view-checks"]),
                           ("#security/logs/WH-001", ["view-logs"])):
            page = by_id(dump(self.report, route), ids[0])
            for table in re.findall(r"<table\b[^>]*>", page):
                with self.subTest(route=route, table=table):
                    self.assertTrue('class="sr-only"' in table or "aria-label=" in table, table)

    def test_selftests_pass(self):
        results = selftests(self.report)
        for name in ("a11y: every control has a name", "a11y: red always comes with words",
                     "a11y: each page has one heading", "a11y: moving to a page moves focus to its heading",
                     "a11y: the skip link reaches the page", "explorer: rows answer the keyboard",
                     "a11y: focus on a heading does not scroll the page"):
            self.assertEqual(results.get(name), "pass", name)
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})


if __name__ == "__main__":
    unittest.main()
