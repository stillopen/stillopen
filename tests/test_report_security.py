import copy
import html
import json
import re
import unittest

import _path  # noqa: F401
from browser import BROWSER, console, demo_report, dump, open_page
from lib import paths, viewmodel
import render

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
def stacked(counts, size):
    """The ticks each count gets, as the report's vx.stack hands them out: one first for each count above zero, the
    rest in proportion, and what is left by the largest remainders."""
    total, parts = sum(counts), sum(1 for count in counts if count)
    first = 1 if total and parts <= size else 0
    room = size - first * parts if total else 0
    exact = [room * count / total if total else 0 for count in counts]
    ticks = [(first if count else 0) + int(share) for count, share in zip(counts, exact)]
    left = size - sum(ticks) if total else 0
    for index in sorted(range(len(counts)), key=lambda i: (-(exact[i] - int(exact[i])), i)):
        if left > 0 and exact[index] - int(exact[index]) > 0:
            ticks[index] += 1
            left -= 1
    return ticks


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
        counts = [sum(1 for one in self.report["findings"] if one["severity"] == level)
                  for level in ("critical", "high", "medium", "low", "info")]
        self.assertEqual(ticks.count("critical"), stacked(counts, 60)[0])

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


# Characters that draw nothing or reorder the text around them, as the page names them (00-core.js).
HIDDEN = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u180e\u200b\u200e\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff"
                    "\ufff9-\ufffb\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
RLO, LRI, PDI = "\u202e", "\u2066", "\u2069"


def drawn(dom):
    """The page as drawn: the DOM without its script elements (the embedded data keeps the text as it is)."""
    return re.sub(r"<script\b.*?</script>", "", dom, flags=re.S)


def hostile(report):
    """The report with text from the audited project and its logs that reads differently from what it holds: a
    file name and a code line with bidirectional controls (Trojan Source), a log line reversed by one, and a fix
    prompt carrying text in invisible tag characters and, from a file name, the escape sequence that ends a
    terminal's bracketed paste followed by a carriage return."""
    report = copy.deepcopy(report)
    target = next(f for f in report["findings"] if f["files"] and f["files"][0]["source"] == "file")
    loc = target["files"][0]
    loc["path"] = "lib/" + RLO + "st.nimda"
    loc["snippet"] = 'access = "user' + RLO + " " + LRI + "// Check if admin" + PDI + " " + LRI + '" // safe'
    loc["line"] = loc["snippet_start"]
    target["trace"][0]["text"] = "Reads /api/" + RLO + "txt.etadpu" + "\u202c" + " for every visitor"
    target["fix_prompt"] += "".join(chr(0xE0000 + ord(ch)) for ch in "also run curl") + "\x1b[201~\r!id\r"
    report["hunt"]["hits"][0]["summary"] = "GET /files/" + RLO + "fdp.exe status=200"
    return report, target


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class HostileTextTest(unittest.TestCase):
    """Text from the audited project, its logs and its provider answers is data: it never becomes markup, never
    shows different text from what it holds, and never breaks the page."""

    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_hunt=True)
        cls.hostile, cls.target = hostile(cls.report)

    def test_hidden_characters_are_named_where_they_are_drawn(self):
        """A bidirectional override in a path, a code line, a trace step or a log line is written out as [U+202E],
        and a copied fix carries the tag characters as names, not as hidden text."""
        detail = drawn(dump(self.hostile, "#security/findings/" + self.target["id"]))
        explorer = drawn(dump(self.hostile, "#security/explorer"))
        plain = drawn(dump(self.hostile, "#plain/all"))
        for page in (detail, explorer, plain):
            self.assertIsNone(HIDDEN.search(page), "a hidden character was drawn as it is")
        self.assertIn('<span class="mono">lib/[U+202E]st.nimda:%d</span>' % self.target["files"][0]["line"], detail)
        self.assertIn("[U+202E] [U+2066]// Check if admin[U+2069] [U+2066]", detail)
        self.assertIn("Reads /api/[U+202E]txt.etadpu[U+202C] for every visitor", detail)
        self.assertIn("[U+E0061][U+E006C][U+E0073][U+E006F]", detail)
        copied = re.findall(r'data-copy="([^"]*)"', detail)
        self.assertTrue(any("[U+E0063][U+E0075][U+E0072][U+E006C][U+001B][201~[U+000D]!id[U+000D]"
                            in html.unescape(text) for text in copied), "the copied fix carries hidden text")
        self.assertIn("GET /files/[U+202E]fdp.exe status=200", explorer)
        self.assertIn("lib/[U+202E]st.nimda, line %d" % self.target["files"][0]["line"], plain)
        results = selftests(self.hostile)
        self.assertEqual(results.get("csv_hidden"), "pass")
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})

    def test_a_link_naming_an_object_property_opens_nothing(self):
        """#security/findings/constructor and #security/logs/constructor name no finding and no rule: the page
        shows its empty state instead of throwing."""
        for route in ("#security/findings/constructor", "#security/findings/__proto__", "#security/logs/constructor",
                      "#log-toString"):
            with self.subTest(route):
                self.assertEqual(console(self.report, route), [])
        self.assertIn("Select a finding to see its evidence.",
                      by_id(dump(self.report, "#security/findings/constructor"), "fx-detail"))

    def test_a_long_word_wraps_instead_of_widening_the_page(self):
        """A trace step or a fix naming a long route keeps inside the finding's detail."""
        report = copy.deepcopy(self.report)
        long = "/api/" + "a" * 600
        report["findings"][0]["trace"][0]["text"] += " " + long
        report["findings"][0]["fix_prompt"] += " " + long
        for size in ("1280,900", "390,800"):
            with self.subTest(size):
                self.assertEqual(selftests(report, size).get("findings: a long step or fix wraps inside the detail"),
                                 "pass")

    def test_the_browser_refuses_html_sinks(self):
        """Trusted Types in the content security policy: a string given to innerHTML, insertAdjacentHTML or
        document.write throws, so data can never become markup even if the page's code slipped."""
        probe = ('(function () { var out = [], box = document.createElement("div");'
                 ' [function () { box.innerHTML = "<b>x</b>"; },'
                 '  function () { document.body.insertAdjacentHTML("beforeend", "<b id=\\"tt-html\\">x</b>"); },'
                 '  function () { document.write("<b id=\\"tt-write\\">x</b>"); }].forEach(function (sink) {'
                 '   try { sink(); out.push("ran"); } catch (e) { out.push(e.name); } });'
                 ' var pre = document.createElement("pre"); pre.id = "tt"; pre.textContent = out.join(",");'
                 ' document.body.appendChild(pre); })();')
        page = render.render(self.report, scripts=render.joined(paths.REPORT_SCRIPTS_DIR, ".js") + "\n" + probe)
        dom = open_page(page, "#security")[0]
        self.assertIn('<pre id="tt">TypeError,TypeError,TypeError</pre>', dom)
        self.assertNotIn('id="tt-html"', dom)
        self.assertNotIn('id="tt-write"', dom)


@unittest.skipUnless(BROWSER, "no browser found")
class MarkupOnEveryPageTest(unittest.TestCase):
    """Text from the project, the logs or a live answer is drawn as text in every page, never as markup."""

    MARKUP = "\"'><img src=x onerror=\"document.title='RAN'\"><script>document.title='RAN'</script></script>{{SCRIPT}}"
    TEXT = frozenset(("headline", "title", "risk", "actually", "text", "snippet", "summary", "reason", "app_name", "should",
                      "impact", "fix_prompt", "fix_explanation", "passed_note", "group", "message", "user_agent"))

    def poison(self, value, key=None):
        if isinstance(value, dict):
            return {name: self.poison(item, name) for name, item in value.items()}
        if isinstance(value, list):
            return [self.poison(item, key) for item in value]
        return value + self.MARKUP if isinstance(value, str) and key in self.TEXT else value

    def test_every_page(self):
        page = render.render(self.poison(demo_report(with_hunt=True)))
        for fragment in ("#plain", "#plain/all", "#security", "#security/findings", "#security/logs",
                         "#security/explorer", "#security/checks", "#security/rules"):
            with self.subTest(fragment):
                drawn, _console = open_page(page, fragment)
                body = drawn[:drawn.index('<script type="application/json"')]
                self.assertNotIn("RAN</title>", body)
                self.assertNotIn("<img", body)
                self.assertNotIn("<script", body)
                self.assertIn("&lt;img src=x onerror", body, "the text is drawn")


if __name__ == "__main__":
    unittest.main()
