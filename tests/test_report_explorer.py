import json
import os
import re
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from browser import BROWSER, DATE, demo_report, dump
from fixtures import specs
import hunt
import merge
from lib import finding, jsonio
from test_github_events import KEYS, PUBLIC
from test_report_security import by_id, selftests

STANDING_TEST = "explorer: a standing setting is tagged and timed by its last change"


def rows_in(page):
    return re.findall(r'<tr class="vx-ev"', page)


@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class ExplorerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_probe=True, with_hunt=True)
        cls.dom = dump(cls.report, "#security/explorer")
        cls.page = by_id(cls.dom, "view-explorer")

    def test_one_row_per_step_event_and_hit(self):
        steps = sum(len(f["trace"]) for f in self.report["findings"])
        linked = {s["event"] for f in self.report["findings"] for s in f["trace"] if s["event"]}
        unlinked = [e for e in self.report["run"]["activity"] if e["id"] not in linked]
        self.assertEqual(len(rows_in(self.page)), steps + len(unlinked) + len(self.report["hunt"]["hits"]))
        logs = sum(1 for e in unlinked if e["source"] == "logs") + len(self.report["hunt"]["hits"])
        self.assertIn('data-source="logs" aria-pressed="true"><span>Logs</span><span class="vx-n">%d</span>' % logs,
                      self.page)
        self.assertIn('id="export-csv"', self.page)
        self.assertIn("Select a row to see its evidence.", self.page)

    def test_a_rule_from_the_url(self):
        page = by_id(dump(self.report, "#security/explorer?rule=WH-001"), "view-explorer")
        wanted = [h for h in self.report["hunt"]["hits"] if h["rule"] == "WH-001"]
        self.assertEqual(len(rows_in(page)), len(wanted))
        self.assertIn('id="ex-count">%d of %d rows</p>' % (len(wanted), len(rows_in(self.page))), page)
        self.assertIn('id="ex-count">%d rows</p>' % len(rows_in(self.page)), self.page)
        self.assertRegex(page, r'<a class="vx-chip-btn" href="#security/explorer" id="ex-rule"><span>Rule WH-001</span>')

    def test_the_old_link_opens_it(self):
        dom = dump(self.report, "#explorer")
        self.assertIn('<a href="#security/explorer" data-page="explorer" aria-current="page">', dom)
        self.assertEqual(len(rows_in(by_id(dom, "view-explorer"))), len(rows_in(self.page)))

    def test_selftests_pass(self):
        results = selftests(self.report)
        for name in ("csv_formula", "csv_prefixes", "curl_quoting", "explorer_rows", "hit_rows",
                     "explorer: selecting a row shows its proof",
                     "explorer: a rule link shows its hits, whatever was filtered before", STANDING_TEST):
            self.assertEqual(results.get(name), "pass", name)
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})



@unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
class StandingTest(unittest.TestCase):
    """A GitHub setting as it stands (a deploy key added before the window) and a change inside the window (the
    repository made public), in the report's explorer."""

    @classmethod
    def setUpClass(cls):
        root = tempfile.mkdtemp(prefix="stillopen-standing-")
        try:
            os.makedirs(os.path.join(root, "github-events"))
            old_key = dict(KEYS[0], created_at="2026-11-01T00:00:00Z")
            for name, value in (("keys.json", [old_key]), ("events.json", [PUBLIC])):
                with open(os.path.join(root, "github-events", name), "w", encoding="utf-8") as handle:
                    json.dump(value, handle)
            jsonio.dump({"sources": [{"source": "github-events", "window": {"from": "2026-12-03T00:00:00Z",
                                                                             "to": "2026-12-09T00:00:00Z"}}]},
                        os.path.join(root, "collect.json"))
            result = hunt.hunt(root)
        finally:
            shutil.rmtree(root, ignore_errors=True)
        cls.report = merge.merge([finding.fragment("run_checks", [], {})], specs(), "App", DATE, hunt=result)

    def test_a_standing_setting_and_a_change(self):
        """The positive control: the report holds one of each."""
        self.assertEqual(sorted((hit["rule"], hit.get("standing", False)) for hit in self.report["hunt"]["hits"]),
                         [("HUNT-099", False), ("HUNT-103", True)])

    def test_the_rows_say_which_stands(self):
        page = by_id(dump(self.report, "#security/explorer"), "view-explorer")
        cells = [re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
                 for row in re.findall(r'<tr class="vx-ev"[^>]*>(.*?)</tr>', page, re.S)]
        titles = {hit["rule"]: hit["title"] for hit in self.report["hunt"]["hits"]}
        texts = sorted(row[3] for row in cells if any(title in row[3] for title in titles.values()))
        self.assertEqual(len(texts), 2)
        self.assertTrue(texts[0].startswith(titles["HUNT-099"] + ": "), texts[0])
        self.assertTrue(texts[1].startswith("Standing: " + titles["HUNT-103"] + ": "), texts[1])

    def test_the_proof_is_tagged_and_timed_by_its_last_change(self):
        self.assertEqual(selftests(self.report).get(STANDING_TEST), "pass")


if __name__ == "__main__":
    unittest.main()
