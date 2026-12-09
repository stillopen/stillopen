import html
import json
import re
import unittest

import _path  # noqa: F401
from browser import BROWSER, demo_report, dump
from lib import viewmodel

# What the plain view must never show outside a Claude prompt: catalogue names and check IDs.
JARGON = re.compile(r"\bCWE\b|\bASVS\b|\bSigma\b|\b[A-Z]{2,5}-\d{3}\b")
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


def words(markup):
    """The text a reader sees: tags and their attributes dropped, quoted code lines left out."""
    markup = re.sub(r"<code\b.*?</code>", " ", markup, flags=re.S)
    return html.unescape(re.sub(r"<[^>]+>", " ", markup))


def unterm(markup):
    """Markup with the jargon helper's underlined terms put back as plain text."""
    return re.sub(r'<span class="term"%s>(.*?)</span>' % OPEN, r"\1", markup)


def esc(text):
    return html.escape(text, quote=False)


def attribute(tag, name):
    return html.unescape(re.search(r'\s%s="([^"]*)"' % name, tag).group(1))


def selftests(report):
    dom = dump(report, "#selftest")
    return json.loads(html.unescape(re.search(r'<pre[^>]*id="selftest"[^>]*>(.*?)</pre>', dom, re.S).group(1)))


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class HomeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_hunt=True)
        cls.view = viewmodel.build(cls.report)
        cls.plain = cls.view["plain"]
        cls.dom = dump(cls.report, "#plain")
        cls.home = by_id(cls.dom, "view-plain-home")
        cls.findings = {f["id"]: f for f in cls.report["findings"]}
        cls.numbers = {f["id"]: i + 1 for i, f in enumerate(cls.report["findings"])}

    def test_headline_and_lede(self):
        self.assertIn('id="plain-headline">%s</h1>' % esc(self.plain["headline"]), self.home)
        hot = [part["text"] for part in self.plain["lede"] if part["hot"]]
        self.assertEqual(len(hot), 1)
        lede = by_id(self.home, "plain-lede")
        for part in self.plain["lede"]:
            tag = '<span class="vx-hot">' if part["hot"] else "<span>"
            self.assertIn(tag + esc(part["text"]) + "</span>", lede)

    def test_the_page_links(self):
        nav = by_id(self.dom, "plain-nav")
        self.assertEqual(re.findall(r'<a href="(#[^"]*)"', nav), ["#plain", "#plain/all", "#plain/checked"])
        self.assertIn('<a href="#plain" data-page="home" aria-current="page">', nav)
        self.assertEqual(nav.count("aria-current"), 1)

    def test_counts_match_the_view_model(self):
        shown = re.findall(r'<div class="vx-count(?: is-hot)?" data-severity="(\w+)"><span class="vx-label">([^<]*)'
                           r'</span><span class="vx-count-n">(\d+)</span>', self.home)
        self.assertEqual(shown, [(row["severity"], row["label"], str(row["count"])) for row in self.plain["counts"]])
        self.assertIn('<div class="vx-count is-hot" data-severity="critical">', self.home)
        self.assertNotIn('class="vx-count is-hot" data-severity="high"', self.home)

    def test_the_first_cards_then_the_rest(self):
        first = by_id(self.home, "plain-first")
        ids = re.findall(r'<article class="vx-card vx-panel" data-id="([^"]+)"', first)
        self.assertEqual(ids, self.plain["urgent"])
        rest = by_id(first, "plain-more-cards")
        self.assertEqual(re.findall(r'data-id="([^"]+)"', rest), self.plain["urgent"][len(self.plain["first"]):])
        self.assertRegex(rest, r'^<div class="vx-cards vx-more-cards" id="plain-more-cards" hidden')
        more = element(first, r'\sid="plain-more"')
        self.assertTrue(more.endswith("<span>%s</span></button>" % esc(self.plain["more"])))

    def test_each_card(self):
        for position, finding_id in enumerate(self.plain["urgent"], 1):
            with self.subTest(finding_id):
                finding, card = self.findings[finding_id], self.plain["cards"][finding_id]
                markup = element(self.home, r'\sdata-id="%s"' % re.escape(finding_id))
                self.assertIn('<span class="vx-card-n">%02d</span>' % position, markup)
                self.assertIn('<span class="vx-tag vx-tag-hot">Fix now</span>', markup)
                self.assertIn('<span class="vx-label">%s</span>' % esc(card["area"]), markup)
                self.assertIn('<h3 class="vx-card-title" tabindex="-1">%s</h3>' % esc(finding["headline"]), markup)
                self.assertIn('<span class="vx-mono">%s</span>' % esc(card["place"]), markup)
                # Only what the logs could show: signs in red, a clean search, or logs that cannot show it.
                if card["signs"]:
                    self.assertIn('<span class="vx-signs vx-hot">%s</span>' % esc(card["logs"]), markup)
                elif card["logs"]:
                    self.assertIn('<span class="vx-signs">%s</span>' % esc(card["logs"]), markup)
                else:
                    self.assertNotIn("vx-signs", markup)
                status = (finding.get("hunt") or {}).get("status")
                self.assertEqual("No signs in your logs" in markup, status == "none_seen", status)
                copy = element(markup, r'\sdata-label="Copy fix for Claude"')
                self.assertEqual(attribute(copy, "data-copy"), finding["fix_prompt"])
                self.assertIn('href="#security/findings/%s"' % finding_id, markup)
                self.assertIn('<p class="vx-card-risk">%s</p>' % esc(finding["risk"]), unterm(markup))
                why = unterm(element(markup, r'\sclass="vx-why"'))
                self.assertRegex(why, r'^<dl class="vx-why" id="home-why-%d" hidden' % self.numbers[finding_id])
                self.assertIn("<dd>%s</dd>" % esc(finding["impact"]), why)
                self.assertIn("".join("<li>%s</li>" % esc(step) for step in finding["exploit_path"]), why)
                if card["line"]:
                    self.assertIn('<code class="vx-line">%s</code>' % esc(card["line"]), why)
                self.assertIn(">%s</dd>" % esc(card["sure"]), why)
                self.assertRegex(markup, r'aria-expanded="false" aria-controls="home-why-%d"' % self.numbers[finding_id])

    def test_copy_all_urgent_fixes(self):
        button = element(self.home, r'\sid="plain-copy-all"')
        self.assertTrue(button.endswith("<span>%s</span></button>" % esc(self.plain["copy_label"])))
        lines = attribute(button, "data-copy").split("\n")
        self.assertTrue(lines[0].startswith("Please fix these security problems"))
        self.assertEqual(lines[1:-1], ["%d. %s" % (i, self.findings[finding_id]["fix_prompt"])
                                       for i, finding_id in enumerate(self.plain["urgent"], 1)])

    def test_no_jargon_in_the_plain_view(self):
        self.assertIsNone(JARGON.search(words(by_id(self.dom, "path-plain"))))
        # Positive control: the same scan finds the catalogue names in the security view.
        self.assertIsNotNone(JARGON.search(words(by_id(self.dom, "path-security"))))

    def test_selftests_pass(self):
        results = selftests(self.report)
        for name in ("plain home: counts match the view model", "plain home: the first cards, in order",
                     "plain: no catalogue names or check IDs outside prompts"):
            self.assertEqual(results.get(name), "pass", name)
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class QuietHomeTest(unittest.TestCase):
    def test_no_hunt_means_no_word_on_logs(self):
        report = demo_report()
        home = by_id(dump(report, "#plain"), "view-plain-home")
        self.assertNotIn("in your logs", home)
        self.assertNotIn("vx-hot", by_id(home, "plain-lede"))
        self.assertIn('class="vx-card vx-panel"', home)

    def test_the_jargon_selftest_catches_a_check_id(self):
        report = demo_report()
        report["findings"][0]["headline"] = "Fix AUTH-002 before launch"
        self.assertEqual(selftests(report)["plain: no catalogue names or check IDs outside prompts"], "fail")

    def test_a_clean_report(self):
        report = demo_report("fixed")
        view = viewmodel.build(report)
        home = by_id(dump(report, "#plain"), "view-plain-home")
        self.assertIn('id="plain-headline">No problems found, but 3 checks could not run.</h1>', home)
        for part in view["plain"]["lede"]:
            self.assertIn("<span>%s</span>" % esc(part["text"]), home)
        self.assertIn('href="#plain/checked"', home)
        self.assertNotIn("vx-card", home)
        self.assertNotIn("plain-copy-all", home)
        self.assertEqual(re.findall(r'<span class="vx-count-n">(\d+)</span>', home), ["0", "0", "0", "0"])
        self.assertNotIn("is-hot", home)


def mixed():
    """The clean demo with one check that could not run and one that does not apply."""
    report = demo_report("fixed")
    checks, counts = report["coverage"]["checks"], report["coverage"]["counts"]
    checks[0].update(outcome="could_not_check", reason="No sign-in settings were collected, so this was not read.")
    checks[1].update(outcome="not_applicable", reason="")
    counts["passed"] -= 2
    counts["could_not_check"] = counts.get("could_not_check", 0) + 1
    counts["not_applicable"] = counts.get("not_applicable", 0) + 1
    return report


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class AllProblemsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report()
        cls.view = viewmodel.build(cls.report)
        cls.dom = dump(cls.report, "#plain/all")
        cls.page = by_id(cls.dom, "view-plain-all")

    def test_every_problem_once_grouped_by_urgency(self):
        self.assertIn('id="all-headline">%s</h1>' % esc(self.view["door"]["headline"]), self.page)
        ids = re.findall(r'<article class="vx-card vx-panel" data-id="([^"]+)"', self.page)
        self.assertEqual(ids, [f["id"] for f in self.report["findings"]])
        present = [row for row in self.view["counts"]["severity"] if row["count"]]
        self.assertEqual(re.findall(r'<section class="vx-group" data-severity="(\w+)"', self.page),
                         [row["severity"] for row in present])
        for row in present:
            self.assertIn('id="all-group-%s">%s</h2><span class="vx-label vx-group-count">%d</span>'
                          % (row["severity"], esc(row["label"]), row["count"]), self.page)
        for n, finding in enumerate(self.report["findings"], 1):
            card = element(self.page, r'\sdata-id="%s"' % re.escape(finding["id"]))
            self.assertIn('<span class="vx-card-n">%02d</span>' % n, card)
            self.assertIn('id="all-why-%d"' % n, card)

    def test_the_area_filter(self):
        bar = by_id(self.page, "plain-filter")
        chips = re.findall(r'<button class="vx-chip-btn" type="button" data-area="([^"]*)" aria-pressed="(true|false)">'
                           r'<span>([^<]*)</span><span class="vx-chip-n">(\d+)</span></button>', bar)
        expected = [("", "true", "All areas", str(len(self.report["findings"])))]
        expected += [(row["area"], "false", row["name"], str(row["count"])) for row in self.view["counts"]["areas"]]
        self.assertEqual(chips, expected)
        total = len(self.report["findings"])
        self.assertIn('id="plain-showing" aria-live="polite">Showing %d of %d</p>' % (total, total), self.page)

    def test_the_page_link_is_current(self):
        nav = by_id(self.dom, "plain-nav")
        self.assertIn('<a href="#plain/all" data-page="all" aria-current="page">All problems</a>', nav)
        self.assertEqual(nav.count("aria-current"), 1)

    def test_selftests_pass(self):
        results = selftests(self.report)
        for name in ("plain all: one card per problem", "plain all: the area filter",
                     "plain checked: a row per check that applies", "plain checked: counts match the view model"):
            self.assertEqual(results.get(name), "pass", name)
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})

    def test_a_clean_report_has_nothing_to_filter(self):
        report = demo_report("fixed")
        page = by_id(dump(report, "#plain/all"), "view-plain-all")
        self.assertIn('id="all-headline">We found no problems in Acme Insights (demo).</h1>', page)
        self.assertIn('href="#plain/checked"', page)
        self.assertNotIn("plain-filter", page)
        self.assertNotIn("vx-card", page)


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class CheckedTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = mixed()
        cls.view = viewmodel.build(cls.report)
        cls.dom = dump(cls.report, "#plain/checked")
        cls.page = by_id(cls.dom, "view-plain-checked")

    def test_headline_lede_and_counts(self):
        checked = self.view["checked"]
        self.assertIn('id="checked-headline">%s</h1>' % esc(checked["headline"]), self.page)
        for part in checked["lede"]:
            self.assertIn("<span>%s</span>" % esc(part["text"]), by_id(self.page, "checked-lede"))
        shown = re.findall(r'<div class="vx-count" data-outcome="(\w+)"><span class="vx-label">([^<]*)</span>'
                           r'<span class="vx-count-n">(\d+)</span>', self.page)
        self.assertEqual(shown, [(row["outcome"], esc(row["label"]), str(row["count"])) for row in checked["counts"]])

    def test_one_card_per_area_and_a_row_per_check(self):
        tags = self.view["checked"]["tags"]
        self.assertEqual(re.findall(r'<section class="vx-area vx-panel" data-area="([^"]+)"', self.page),
                         [area["area"] for area in self.view["coverage"]])
        for area in self.view["coverage"]:
            with self.subTest(area["area"]):
                card = unterm(element(self.page, r'\sdata-area="%s"' % area["area"]))
                rows = re.findall(r'<li class="vx-check" data-outcome="(\w+)"><span class="vx-tag vx-tag-\w+">([^<]*)'
                                  r'</span><span class="vx-check-text">([^<]*)</span></li>', card)
                self.assertEqual(rows, [(c["outcome"], esc(tags[c["outcome"]]), esc(c["text"]))
                                        for c in area["checks"] if c["outcome"] != "not_applicable"])
                self.assertEqual(len(re.findall(r"<i class=\"is-", card)), len(area["checks"]))
                skipped = area["counts"]["not_applicable"]
                if skipped:
                    self.assertIn('<p class="vx-area-na vx-label">%s: %d</p>' % (esc(tags["not_applicable"]), skipped),
                                  card)
                else:
                    self.assertNotIn('<p class="vx-area-na', card)

    def test_could_not_check_says_why(self):
        self.assertIn('<span class="vx-tag vx-tag-could_not_check">Couldn\'t check</span><span class="vx-check-text">'
                      'No sign-in settings were collected, so this was not read.</span>', unterm(self.page))

    def test_what_this_audit_cannot_tell_you(self):
        limits = by_id(self.page, "checked-limits")
        self.assertEqual([html.unescape(text) for text in re.findall(r"<li>([^<]*)</li>", limits)],
                         self.view["checked"]["limits"])

    def test_the_page_link_is_current_and_no_jargon(self):
        nav = by_id(self.dom, "plain-nav")
        self.assertIn('<a href="#plain/checked" data-page="checked" aria-current="page">Checked</a>', nav)
        self.assertIsNone(JARGON.search(words(by_id(self.dom, "path-plain"))))


if __name__ == "__main__":
    unittest.main()
