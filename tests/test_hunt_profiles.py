"""Timeline profiles: each profile's columns, standard exactly as before, the formula quote in
every profile, and Timesketch's import columns."""
import csv
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr

import _path  # noqa: F401
from _path import DEMO
import hunt
import make_logs
from lib import hunt_rules

OLD_COLUMNS = ("time", "level", "rule", "title", "source", "group", "count", "summary", "evidence", "check_id")


def old_csv(result):
    """The timeline as hunt.py wrote it before profiles existed."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(OLD_COLUMNS)
    for hit in result["hits"]:
        row = {"time": hit["time"], "level": hit["level"], "rule": hit["rule"], "title": hit["title"],
               "source": hit["source"], "group": "; ".join("%s=%s" % i for i in sorted(hit["group"].items())),
               "count": hit["count"], "summary": hit["summary"],
               "evidence": hit["events"][0]["ref"] if hit["events"] else "", "check_id": hit["check_id"] or ""}
        writer.writerow([hunt.csv_cell(row[column]) for column in OLD_COLUMNS])
    return out.getvalue()


def rows(text):
    return list(csv.reader(io.StringIO(text)))


class DemoProfilesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="stillopen-profiles-")
        make_logs.write(os.path.join(cls.root, "logs"))
        config = hunt_rules.load_config(os.path.join(DEMO, "hunt.config.json"))
        cls.result = hunt.hunt(os.path.join(cls.root, "logs"), config=config)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_standard_is_what_it_was(self):
        self.assertEqual(hunt.timeline_csv(self.result), old_csv(self.result))
        self.assertEqual(hunt.timeline_csv(self.result, "standard"), old_csv(self.result))
        lines = hunt.timeline_jsonl(self.result).splitlines()
        self.assertEqual([json.loads(line) for line in lines], self.result["hits"])

    def test_each_profile_has_its_columns(self):
        expected = {
            "minimal": ["time", "level", "rule", "title", "summary"],
            "standard": list(OLD_COLUMNS),
            "verbose": list(OLD_COLUMNS) + ["first", "last", "tactics", "techniques", "origin", "status",
                                            "evidence_all"],
            "all": list(OLD_COLUMNS) + ["first", "last", "tactics", "techniques", "origin", "status",
                                        "evidence_all", "fields"],
            "timesketch": ["message", "datetime", "timestamp_desc", "level", "rule", "title", "source", "tactics",
                           "techniques", "evidence"],
        }
        self.assertEqual(sorted(expected), sorted(hunt.PROFILES))
        for profile, columns in expected.items():
            with self.subTest(profile):
                table = rows(hunt.timeline_csv(self.result, profile))
                self.assertEqual(table[0], columns)
                self.assertEqual(len(table), len(self.result["hits"]) + 1)
                if profile != "standard":
                    first = json.loads(hunt.timeline_jsonl(self.result, profile).splitlines()[0])
                    self.assertEqual(sorted(first), sorted(columns))

    def test_verbose_and_all(self):
        table = rows(hunt.timeline_csv(self.result, "all"))
        header = table[0]
        by_rule = {row[header.index("rule")]: dict(zip(header, row)) for row in table[1:]}
        stuffing = by_rule["HUNT-002"]
        self.assertIn("Credential Access", stuffing["tactics"])
        self.assertIn("T1110", stuffing["techniques"].split("; "))
        self.assertEqual((stuffing["origin"], stuffing["status"]), ("pack", "ran"))
        self.assertGreater(len(stuffing["evidence_all"].split("; ")), 1)
        self.assertIsInstance(json.loads(stuffing["fields"]), dict)

    def test_timesketch(self):
        table = rows(hunt.timeline_csv(self.result, "timesketch"))
        header, first = table[0], dict(zip(table[0], table[1]))
        self.assertRegex(first["datetime"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}\+00:00$")
        self.assertEqual(first["timestamp_desc"], "Hunt detection")
        self.assertTrue(first["message"].startswith("[%s] " % first["level"]))
        self.assertEqual(header[:3], ["message", "datetime", "timestamp_desc"])


class FormulaTest(unittest.TestCase):
    def test_every_profile_quotes_a_formula(self):
        hit = {"time": "2026-12-02T10:00:00.000Z", "first": "2026-12-02T10:00:00.000Z",
               "last": "2026-12-02T10:00:00.000Z", "level": "high", "rule": "=R", "title": "+T", "source": "@s",
               "group": {"k": "-1"}, "count": 1, "summary": "=HYPERLINK(\"x\")", "check_id": None, "origin": "user",
               "events": [{"ref": "=ref", "fields": {}}]}
        result = {"hits": [hit], "rules": [{"id": "=R", "status": "ran", "tags": []}]}
        for profile in hunt.PROFILES:
            with self.subTest(profile):
                table = rows(hunt.timeline_csv(result, profile))
                row = dict(zip(table[0], table[1]))
                for column, value in row.items():
                    self.assertFalse(value[:1] in ("=", "+", "-", "@"), (column, value))
                if "summary" in row:
                    self.assertEqual(row["summary"], "'=HYPERLINK(\"x\")")


class CliTest(unittest.TestCase):
    def test_the_flag(self):
        root = tempfile.mkdtemp(prefix="stillopen-profiles-cli-")
        try:
            make_logs.write(os.path.join(root, "logs"))
            out = os.path.join(root, "out")
            with open(os.devnull, "w") as quiet:
                code = hunt.main([os.path.join(root, "logs"), "--out", out, "--profile", "minimal", "--quiet",
                                  "--config", os.path.join(DEMO, "hunt.config.json")], stdout=quiet)
            self.assertEqual(code, 0)
            with open(os.path.join(out, "timeline.csv"), encoding="utf-8") as handle:
                self.assertEqual(handle.readline().strip(), "time,level,rule,title,summary")
            with self.assertRaises(SystemExit) as left, open(os.devnull, "w") as quiet, redirect_stderr(quiet):
                hunt.main([os.path.join(root, "logs"), "--profile", "huge"], stdout=quiet)
            self.assertEqual(left.exception.code, 1, "2 says a hit was found")
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
