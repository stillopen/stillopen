"""The report says how sure it is and what it could not do: confidence in words, each kind of evidence a label of its
own, no reassurance while a serious problem exists, and what the run did not cover beside the Home headline."""
import copy
import re
import unittest
from unittest import mock

import _path  # noqa: F401
from browser import BROWSER, demo_report, dump
from lib import viewmodel
from test_report_plain import by_id, element, esc, selftests



def tags(markup):
    """(kind, label) of each evidence tag in some markup."""
    return re.findall(r'<span class="vx-tag vx-tag-ev(?: vx-tag-hot)?" data-kind="(\w+)">([^<]+)</span>', markup)


def observed(report):
    """The report with one finding seen live but not confirmed, as P-05 marks a difference it saw."""
    report = copy.deepcopy(report)
    target = next(f for f in report["findings"] if not f["confirmed_live"] and f["kind"] == "code")
    target["observed_live"] = True
    return report, target


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class PlainTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_probe=True, with_hunt=True)
        cls.view = viewmodel.build(cls.report)
        cls.dom = dump(cls.report, "#plain")
        cls.home = by_id(cls.dom, "view-plain-home")

    def test_what_was_not_covered_sits_under_the_lede(self):
        # The demo with a scan and a hunt leaves out only the route whose code changes data on a GET.
        self.assertEqual([item["kind"] for item in self.view["plain"]["not_covered"]], ["routes"])
        self.assertIn("/api/unsubscribe", self.view["plain"]["not_covered"][0]["details"][0])
        self.assertIn('id="plain-gaps"', self.home)
        report = demo_report()
        gaps = viewmodel.build(report)["plain"]["not_covered"]
        self.assertEqual([item["kind"] for item in gaps], ["scan", "logs", "checks"])
        home = by_id(dump(report, "#plain"), "view-plain-home")
        box = by_id(home, "plain-gaps")
        self.assertIn('<p class="vx-label" id="plain-gaps-title">Not covered this time</p>', box)
        self.assertEqual(re.findall(r'<li data-kind="(\w+)">([^<]+)</li>', box),
                         [(item["kind"], esc(item["text"])) for item in gaps])
        hero = element(home, r'\sclass="vx-hero"')
        self.assertNotIn("vx-gap-details", box)
        self.assertLess(hero.index('id="plain-lede"'), hero.index('id="plain-gaps"'))
        self.assertLess(hero.index('id="plain-gaps"'), hero.index('class="vx-hero-actions"'))

    def test_the_routes_left_out_are_named(self):
        report = demo_report()
        report["run"]["probes"] = ["P-05"]
        report["run"]["scan"] = {"routes": {"reads": 7, "asked": 7, "unresolved": [], "writes": [
            {"path": "/api/sync", "file": "app/api/sync/route.ts", "line": 12, "reason": "it updates the reports table"}]}}
        built = viewmodel.build(report)
        (routes,) = [item for item in built["plain"]["not_covered"] if item["kind"] == "routes"]
        box = by_id(by_id(dump(report, "#plain"), "view-plain-home"), "plain-gaps")
        self.assertIn('<li data-kind="routes">%s<ul class="vx-gap-details"><li class="vx-mono">%s</li></ul></li>'
                      % (esc(routes["text"]), esc(routes["details"][0])), box)
        self.assertEqual(selftests(report)["plain home: what was not covered sits beside the headline"], "pass")

    def test_each_card_shows_its_evidence(self):
        cards = self.view["plain"]["cards"]
        for finding_id in self.view["plain"]["urgent"]:
            with self.subTest(finding_id):
                markup = element(self.home, r'\sdata-id="%s"' % re.escape(finding_id))
                want = [(item["kind"], esc(item["label"])) for item in cards[finding_id]["evidence"]
                        if item["kind"] != "logs"]
                self.assertTrue(want)
                self.assertEqual(tags(markup), want)
                self.assertIn(">%s</dd>" % esc(cards[finding_id]["sure"]), markup)
        live = [fid for fid in self.view["plain"]["urgent"] if any(
            item["kind"] == "confirmed_live" for item in cards[fid]["evidence"])]
        self.assertTrue(live, "positive control: the scan confirmed an urgent finding")

    def test_no_old_words(self):
        for words in ("We're sure", "Worth a look", "eproduced"):
            self.assertNotIn(words, self.dom)
        self.assertIn("Strong evidence", self.home)

    def test_selftests_pass(self):
        results = selftests(self.report)
        for name in ("plain: each card shows the kinds of evidence it rests on",
                     "plain home: no reassurance while a critical or high problem exists",
                     "plain home: what was not covered sits beside the headline"):
            self.assertEqual(results.get(name), "pass", name)
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class HeadlineTest(unittest.TestCase):
    def test_high_problems_are_not_called_nothing_urgent(self):
        report = demo_report()
        report["findings"] = [f for f in report["findings"] if f["severity"] != "critical"]
        self.assertTrue(any(f["severity"] == "high" for f in report["findings"]))
        home = by_id(dump(report, "#plain"), "view-plain-home")
        high = sum(1 for f in report["findings"] if f["severity"] == "high")
        self.assertIn('id="plain-headline">%d problems need fixing soon.</h1>' % high, home)
        self.assertNotIn("Nothing urgent", home)
        self.assertEqual(selftests(report)["plain home: no reassurance while a critical or high problem exists"],
                         "pass")

    def test_signs_in_the_logs_are_not_called_nothing_urgent(self):
        report = demo_report(with_hunt=True)
        report["findings"] = [f for f in report["findings"] if f["severity"] not in ("critical", "high")]
        self.assertTrue(any((f.get("hunt") or {}).get("status") == "signs" for f in report["findings"]))
        home = by_id(dump(report, "#plain"), "view-plain-home")
        self.assertNotIn("Nothing urgent", home)
        plain = viewmodel._plain

        def old(findings, coverage):
            made = plain(findings, coverage)
            made["headline"] = "Nothing urgent. " + made["headline"]
            return made
        with mock.patch.object(viewmodel, "_plain", old):
            results = selftests(report)
        self.assertEqual(results["plain home: no reassurance while a critical or high problem exists"], "fail")

    def test_nothing_checked_is_said_on_home_and_the_door(self):
        report = demo_report("fixed")
        for check in report["coverage"]["checks"]:
            check["outcome"] = "could_not_check"
        report["coverage"]["counts"] = {"failed": 0, "passed": 0, "not_applicable": 0,
                                        "could_not_check": len(report["coverage"]["checks"])}
        dom = dump(report, "#plain")
        self.assertIn('id="plain-headline">Nothing could be checked.</h1>', dom)
        self.assertNotIn("no problems", by_id(dom, "view-plain-home"))
        self.assertIn('id="plain-gaps"', dom)

    def test_the_selftest_catches_the_old_headline(self):
        report = demo_report()
        report["findings"] = [f for f in report["findings"] if f["severity"] != "critical"]
        plain = viewmodel._plain

        def old(findings, coverage):
            made = plain(findings, coverage)
            made["headline"] = "Nothing urgent. %d problems are worth fixing soon." % len(made["urgent"])
            return made
        with mock.patch.object(viewmodel, "_plain", old):
            results = selftests(report)
        self.assertEqual(results["plain home: no reassurance while a critical or high problem exists"], "fail")


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class SecurityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report, cls.seen = observed(demo_report(with_probe=True))
        cls.view = viewmodel.build(cls.report)

    def findings_page(self, query=""):
        return by_id(dump(self.report, "#security/findings" + query), "view-findings")

    def test_the_list_says_how_sure_in_words(self):
        page = self.findings_page()
        confs = re.findall(r'<span class="vx-mono vx-dim vx-frow-conf">([^<]+)</span>', page)
        self.assertEqual(len(confs), len(self.report["findings"]))
        self.assertEqual(set(confs), {viewmodel.SURE[f["confidence"]] for f in self.report["findings"]})
        self.assertTrue({"Strong evidence", "Likely"} <= set(confs))
        select = element(page, r'\sid="fx-conf"')
        self.assertEqual(re.findall(r'<option value="(\w*)">([^<]+)</option>', select),
                         [("", "Any confidence"), ("high", "Strong evidence"), ("medium", "Likely"),
                          ("low", "Possible")])

    def test_the_detail_names_each_kind_of_evidence(self):
        live = next(f for f in self.report["findings"] if f["confirmed_live"] and f["kind"] == "code")
        for finding, want in ((live, [("code", "Found in the code"), ("confirmed_live", "Confirmed live")]),
                              (self.seen, [("code", "Found in the code"), ("seen_live", "Seen live")])):
            with self.subTest(finding["id"]):
                detail = by_id(self.findings_page("/" + finding["id"]), "fx-detail")
                head = element(detail, r'\sclass="vx-dtags"')
                self.assertEqual(tags(head), want)
                self.assertIn('<span class="vx-mono vx-dim vx-dconf">%s</span>' % viewmodel.SURE[finding["confidence"]],
                              head)

    def test_seen_live_is_kept_apart_from_confirmed(self):
        overview = by_id(dump(self.report, "#security"), "view-overview")
        cover = by_id(overview, "ov-coverage")
        confirmed = sum(1 for f in self.report["findings"] if f["confirmed_live"])
        self.assertRegex(cover, r'href="#security/findings\?live=1" data-live="1"><span class="vx-row-text">Confirmed '
                                r'live</span><span></span><span class="vx-mono">%d findings</span>' % confirmed)
        self.assertRegex(cover, r'href="#security/findings\?live=seen" data-live="seen"><span class="vx-row-text">Seen '
                                r'live</span><span></span><span class="vx-mono">1 finding</span>')
        page = self.findings_page("?live=seen")
        shown = re.findall(r'<a class="vx-frow" href="#security/findings/([^"?]+)[^"]*"(?![^>]*\shidden)', page)
        self.assertEqual(shown, [self.seen["id"]])

    def test_selftests_pass(self):
        results = selftests(self.report)
        self.assertEqual(results.get("findings: the filters match the rows"), "pass")
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})


if __name__ == "__main__":
    unittest.main()
