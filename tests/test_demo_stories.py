"""The demo's planted attacks: each story in demo/make_logs.py must be found by its rules, inside its own minutes, and
no rule may fire anywhere else in the three days of logs."""
import calendar
import os
import re
import shutil
import tempfile
import time
import unittest

import _path  # noqa: F401
from _path import DEMO
import hunt
import make_logs
from lib import hunt_rules


def epoch(text):
    return calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S"))


class StoriesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="stillopen-stories-")
        cls.logs = make_logs.Logs()
        cls.logs.background()
        cls.logs.stories()
        cls.logs.write(cls.root)
        config = hunt_rules.load_config(os.path.join(DEMO, "hunt.config.json"))
        cls.result = hunt.hunt(cls.root, config=config)
        cls.hits = [(hit["rule"], epoch(hit["first"]), epoch(hit["last"])) for hit in cls.result["hits"]]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def within(self, number, start, end):
        low, high = self.logs.windows[number]
        return end >= low - 1 and start <= high + 1

    def test_every_story_is_found_by_its_rules_in_its_own_minutes(self):
        for number, what, _flaws, rules in make_logs.STORIES:
            for rule in rules:
                with self.subTest(story=number, rule=rule):
                    found = [hit for hit in self.hits if hit[0] == rule and self.within(number, hit[1], hit[2])]
                    self.assertTrue(found, "story %d (%s): no %s hit in its minutes" % (number, what, rule))

    def test_nothing_fires_outside_the_stories(self):
        expecting = {}
        for number, _what, _flaws, rules in make_logs.STORIES:
            for rule in rules:
                expecting.setdefault(rule, []).append(number)
        stray = [hit for hit in self.hits
                 if not any(self.within(number, hit[1], hit[2]) for number in expecting.get(hit[0], []))]
        self.assertEqual(stray, [])
        self.assertGreater(len(self.hits), 100, "positive control: the hunt found the stories")

    def test_the_stories_are_numbered_in_order_and_each_has_a_method(self):
        numbers = [story[0] for story in make_logs.STORIES]
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))
        for number in numbers:
            self.assertTrue(callable(getattr(make_logs.Logs, "story_%d" % number, None)), number)

    def test_each_flaw_a_story_uses_is_planted(self):
        planted = set(re.findall(r"^\| ([A-Z]+-\d+) \| [^|]+ \| (?:\d+|-) \|", self.read_planted(), re.M))
        self.assertIn("WH-001", planted, "positive control: the planted table was read")
        for number, _what, flaws, _rules in make_logs.STORIES:
            for flaw in flaws:
                self.assertIn(flaw, planted, "story %d" % number)

    def test_planted_md_lists_the_same_stories(self):
        text = self.read_planted().split("## Planted attacks in the logs", 1)
        self.assertEqual(len(text), 2, "positive control: the section was found")
        rows = re.findall(r"^\| (\d+) \| (.+?) \| (.+?) \| (.+?) \|$", text[1], re.M)
        expected = [(str(number), what, ", ".join(flaws) or "-", ", ".join(rules))
                    for number, what, flaws, rules in make_logs.STORIES]
        self.assertEqual(rows, expected)

    def test_the_stories_stay_inside_the_three_days(self):
        for number, (low, high) in self.logs.windows.items():
            with self.subTest(story=number):
                self.assertGreaterEqual(low, make_logs.START)
                self.assertLess(high, make_logs.END)

    @staticmethod
    def read_planted():
        with open(os.path.join(DEMO, "PLANTED.md"), encoding="utf-8") as handle:
            return handle.read()


if __name__ == "__main__":
    unittest.main()
