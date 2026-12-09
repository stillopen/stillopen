import copy
import gzip
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr

import _path  # noqa: F401
import hunt
import hunt_fixture
from hunt_helpers import TempRules
from lib import jsonio, paths, schema_check
from lib.timeparse import parse_bound


def steady_clock():
    count = [0]

    def clock():
        count[0] += 1
        return "2026-12-04T09:00:%02d.000Z" % count[0]
    return clock


class HuntRunTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = hunt_fixture.build(tempfile.mkdtemp(prefix="stillopen-logs-"))
        cls.result = hunt.hunt(cls.root, clock=steady_clock())

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_matches_the_schema(self):
        self.assertEqual(schema_check.validate(self.result, jsonio.load(paths.HUNT_SCHEMA_PATH)), [])

    def test_finds_the_planted_attacks_and_nothing_else(self):
        self.assertEqual([hit["rule"] for hit in self.result["hits"]],
                         ["AUTH-007", "HUNT-001", "HUNT-002", "WH-001", "HUNT-012", "HUNT-017"])
        forged = next(hit for hit in self.result["hits"] if hit["rule"] == "WH-001")
        self.assertEqual((forged["check_id"], forged["level"], forged["summary"]),
                         ("WH-001", "high", "POST /webhooks/stripe from 203.0.113.50, status 200"))
        self.assertEqual(forged["events"][0]["ref"], "webserver/api-access.log:1")
        self.assertEqual(self.result["summary"]["by_level"],
                         {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 0})

    def test_sources_files_and_rule_statuses(self):
        sources = {s["source"]: s for s in self.result["sources"]}
        self.assertEqual(sorted(sources), ["stripe-events", "supabase-auth", "webserver"])
        self.assertEqual((sources["supabase-auth"]["events"], sources["supabase-auth"]["first"]),
                         (27, "2026-12-02T10:00:00.000Z"))
        self.assertTrue(sources["supabase-auth"]["collected"]["partial"])
        self.assertEqual(self.result["files_not_read"],
                         [{"path": "misc/notes.txt", "reason": "not a log format this tool knows"}])
        rows = {row["id"]: row for row in self.result["rules"]}
        self.assertEqual((rows["SEC-001"]["status"], rows["HUNT-007"]["status"], rows["HUNT-001"]["status"]),
                         ("not_run", "no_logs", "ran"))
        self.assertEqual(rows["HUNT-007"]["reason"], "no logs from Supabase API")
        self.assertEqual(rows["HUNT-001"]["plain"]["headline"], "Someone tried many passwords from one address")
        self.assertIn("Supabase auth was only partly collected: rate limited after 3 tries", self.result["warnings"])

    def test_activity_joins_the_collector_events(self):
        events = self.result["run"]["activity"]
        self.assertEqual([e["action"] for e in events][:3], ["collect.approve", "collect.run", "hunt.start"])
        self.assertEqual(events[-1]["action"], "hunt.done")
        self.assertIn("Read 27 events from Supabase auth (1 file)", [e["text"] for e in events])

    def test_the_same_logs_give_the_same_result(self):
        again = hunt.hunt(self.root, clock=steady_clock())
        first, second = copy.deepcopy(self.result), copy.deepcopy(again)
        del first["run"], second["run"]
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_window_and_forced_sources(self):
        later = hunt.hunt(self.root, start=parse_bound("2026-12-02T10:10:00Z"), clock=steady_clock())
        self.assertEqual([hit["rule"] for hit in later["hits"]], ["WH-001", "HUNT-012", "HUNT-017"])
        auth_file = [s for s in later["sources"] if s["source"] == "supabase-auth"][0]["files"][0]
        self.assertEqual(auth_file["outside_window"], 23)
        forced = hunt.hunt(self.root, forced=[("webserver", "misc/notes.txt")], clock=steady_clock())
        self.assertEqual(forced["files_not_read"], [])
        web = [s for s in forced["sources"] if s["source"] == "webserver"][0]
        self.assertEqual([f["skipped"] for f in web["files"] if f["path"] == "misc/notes.txt"], [1])

    def test_a_damaged_file_is_a_warning_not_a_failure(self):
        root = hunt_fixture.build(tempfile.mkdtemp(prefix="stillopen-logs-"))
        try:
            path = os.path.join(root, "webserver", "old.log.gz")
            with gzip.open(path, "wt", encoding="utf-8") as handle:
                handle.write("203.0.113.9 - - [02/Dec/2026:09:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"x\"\n" * 500)
            with open(path, "rb") as handle:
                data = handle.read()
            with open(path, "wb") as handle:
                handle.write(data[:len(data) // 2])
            result = hunt.hunt(root, clock=steady_clock())
            self.assertIn("stopped reading webserver/old.log.gz: the file ends early or is damaged (EOFError)",
                          result["warnings"])
            self.assertIn("WH-001", [hit["rule"] for hit in result["hits"]])
        finally:
            shutil.rmtree(root, ignore_errors=True)


class OutputTest(unittest.TestCase):
    def test_csv_escapes_formulas(self):
        result = {"hits": [{"time": "t", "level": "high", "rule": "R", "title": "=HYPERLINK(1)", "source": "s",
                            "group": {"c-ip": "-1"}, "count": 1, "summary": "@SUM(1)", "events": [{"ref": "f:1"}],
                            "check_id": None}]}
        text = hunt.timeline_csv(result)
        self.assertEqual(text.splitlines()[1], "t,high,R,'=HYPERLINK(1),s,c-ip=-1,1,'@SUM(1),f:1,")
        self.assertEqual(hunt.csv_cell("+1"), "'+1")
        self.assertEqual(hunt.csv_cell("ok"), "ok")


class MainTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="stillopen-hunt-")
        self.logs = hunt_fixture.build(os.path.join(self.work, "logs"))
        self.out = os.path.join(self.work, "out")

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def run_main(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stderr(stderr):
            code = hunt.main([self.logs, "--out", self.out, "--no-color"] + list(args), stdout=stdout)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_writes_files_and_prints_the_timeline(self):
        code, out, _err = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(sorted(os.listdir(self.out)), [".gitignore", "hunt.json", "timeline.csv", "timeline.jsonl"])
        self.assertIn("stillopen hunt", out)
        self.assertIn("2026-12-02 10:15:00  high          WH-001    webserver        POST /webhooks/stripe", out)
        self.assertIn("Saved hunt.json, timeline.csv, timeline.jsonl to " + self.out, out)
        with open(os.path.join(self.out, "timeline.jsonl"), encoding="utf-8") as handle:
            self.assertEqual(len(handle.read().splitlines()), 6)

    def test_default_output_sits_next_to_the_logs(self):
        stdout = io.StringIO()
        self.assertEqual(hunt.main([self.logs, "--quiet", "--no-color"], stdout=stdout), 0)
        self.assertTrue(os.path.isfile(os.path.join(self.work, "hunt-out", "hunt.json")))
        self.assertNotIn("Time (UTC)", stdout.getvalue())

    def test_fail_on(self):
        self.assertEqual(self.run_main("--fail-on", "high")[0], 2)
        self.assertEqual(self.run_main("--fail-on", "critical")[0], 0)

    def test_bad_input(self):
        code, _out, err = self.run_main("--config", os.path.join(self.work, "missing.json"))
        self.assertEqual(code, 1)
        self.assertIn("Hunt failed:", err)
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = hunt.main([os.path.join(self.work, "nothing"), "--out", self.out], stdout=io.StringIO())
        self.assertEqual(code, 1)
        self.assertIn("No logs at", stderr.getvalue())

    def test_strict_stops_on_rules_that_do_not_load(self):
        with TempRules({"bad.yml": "title: x\nlogsource:\n    product: windows\ndetection:\n    s:\n        a: 1\n"
                                   "    condition: s\n"}) as rules:
            code, _out, err = self.run_main("--rules", rules, "--strict")
            self.assertEqual(code, 1)
            self.assertIn("Not loaded: bad no log source for logsource product: windows", err)
            code, out, _err = self.run_main("--rules", rules)
            self.assertEqual(code, 0)
            self.assertIn("Not loaded      bad no log source", out)


if __name__ == "__main__":
    unittest.main()
