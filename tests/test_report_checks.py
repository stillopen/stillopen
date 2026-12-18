import re
import unittest

import _path  # noqa: F401
from browser import BROWSER, demo_report, dump
from fixtures import specs
from lib import viewmodel
from test_report_findings import words
from test_report_plain import mixed
from test_report_security import by_id, element, esc, selftests


def shown_rows(page):
    """The check ids of the table rows that are not hidden, in order."""
    return re.findall(r'<tr class="vx-check-row" data-check="([^"]+)" data-outcome="\w+">', page)


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class ChecksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_hunt=True)
        cls.view = viewmodel.build(cls.report)
        cls.page = by_id(dump(cls.report, "#security/checks"), "view-checks")

    def test_every_check_in_the_view_model_order(self):
        order = [row["id"] for area in self.view["coverage"] for row in area["checks"]]
        self.assertEqual(shown_rows(self.page), order)
        self.assertEqual(len(order), self.report["coverage"]["total"])

    def test_the_outcomes_add_up(self):
        stack = element(self.page, r'\sclass="vx-ticks vx-stack"')
        self.assertEqual(len(re.findall(r"<i[ >]", stack)), 60)
        legend = re.findall(r'<a href="#security/checks\?outcome=(\w+)"><i class="out-\w+"></i><span>([^<]+)</span>'
                            r'<span class="vx-n">(\d+)</span></a>', self.page)
        counts = self.view["counts"]["outcomes"]
        self.assertEqual(legend, [(row["outcome"], esc(row["label"]), str(counts[row["outcome"]]))
                                  for row in self.view["checked"]["counts"] if counts[row["outcome"]]])

    def test_a_failed_check_links_each_finding(self):
        row = element(self.page, r'\sdata-check="SEC-001"')
        for finding in self.report["findings"]:
            if finding["check_id"] == "SEC-001":
                self.assertIn('href="#security/findings/%s"' % finding["id"], row)
        self.assertIn('<span class="vx-tag vx-tag-failed">Problem</span>', row)

    def test_how_this_report_was_made(self):
        made = by_id(self.page, "ck-method")
        self.assertIn("Sigma rules run over 1,089 log events from 6 sources", words(made))
        self.assertIn("What this tool cannot find", made)
        appendix = by_id(self.page, "ck-activity")
        self.assertIn("print-only", re.search(r"<section[^>]*>", appendix).group(0))
        self.assertEqual(len(re.findall(r'<tr class="vx-activity">', appendix)), len(self.report["run"]["activity"]))

    def test_selftests_pass(self):
        results = selftests(self.report)
        self.assertEqual(results.get("checks: one row per check, and the outcome filter"), "pass")
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class CheckFiltersTest(unittest.TestCase):
    def test_could_not_check_says_what_was_missing(self):
        report = mixed()
        page = by_id(dump(report, "#security/checks?outcome=could_not_check"), "view-checks")
        blocked = [c["id"] for c in report["coverage"]["checks"] if c["outcome"] == "could_not_check"]
        self.assertEqual(sorted(shown_rows(page)), sorted(blocked), "rows come by area, not by id")
        self.assertIn("No sign-in settings were collected, so this was not read.", page)
        self.assertRegex(page, r'<button[^>]*data-outcome="could_not_check"[^>]*aria-pressed="true"')

    def test_a_hunt_summary_without_events_still_draws(self):
        report = demo_report(with_hunt=True)
        report["hunt"]["summary"] = {"hits": report["hunt"]["summary"]["hits"]}
        page = by_id(dump(report, "#security/checks"), "view-checks")
        events = sum(s["events"] for s in report["hunt"]["sources"])
        self.assertIn("Sigma rules run over {:,} log events".format(events), words(by_id(page, "ck-method")))

    def test_a_clean_report_lists_passed_notes(self):
        page = by_id(dump(demo_report("fixed", with_probe=True), "#security/checks"), "view-checks")
        self.assertIn("Payment messages are checked to be really from Stripe", page)
        self.assertEqual(len(re.findall(r'<span class="vx-tag vx-tag-passed">Fine</span>', page)), len(specs()))


if __name__ == "__main__":
    unittest.main()
