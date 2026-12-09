"""The hunt's results summary: every block on hand-built hits, the count of events behind a
hit on real logs, the schema and the terminal."""
import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from _path import DEMO, SKILL
import hunt
import make_logs
import merge
from lib import hunt_rules, hunt_summary, jsonio, schema_check, terminal

SCHEMA = jsonio.load(os.path.join(SKILL, "schema", "hunt.schema.json"))


def hit(rule, level, time, events=(), group=None, first=None, last=None):
    return {"rule": rule, "level": level, "time": time, "first": first or time, "last": last or time,
            "group": group or {}, "events": [{"fields": fields} for fields in events]}


def result(hits, rules, sources=None):
    if sources is None:
        sources = [{"source": "webserver", "label": "Web server", "events": 100, "first": "2026-12-01T00:00:00.000Z",
                    "last": "2026-12-03T00:00:00.000Z", "files": [{"skipped": 2}, {"skipped": 1}]}]
    return {"hits": hits, "rules": rules, "summary": {"events": 100}, "sources": sources}


RULES = [
    {"id": "A", "title": "Rule A", "tags": ["attack.credential-access", "attack.t1110", "attack.t1110.003"]},
    {"id": "B", "title": "Rule B", "tags": ["attack.command-and-control", "attack.t1071", "cve.2021-44228"]},
    {"id": "C", "title": "Rule C", "tags": []},
    {"id": "D", "title": "Rule D"},
]


class BlocksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        hits = [
            hit("A", "high", "2026-12-01T10:00:00.000Z", [{"client_ip": "198.51.100.7", "user_agent": "curl/8"}]),
            hit("A", "high", "2026-12-02T10:00:00.000Z", [{"client_ip": "198.51.100.7"}]),
            hit("A", "high", "2026-12-02T11:00:00.000Z", group={"client_ip": "203.0.113.9"},
                first="2026-12-02T10:50:00.000Z"),
            hit("B", "high", "2026-12-02T12:00:00.000Z", [{"c-ip": "203.0.113.9", "cs-host": "app.example"}]),
            hit("C", "low", "2026-12-03T09:00:00.000Z", [{"client_ip": "198.51.100.7", "email": "a@example.com"},
                                                        {"email": ["b@example.com", None, ""], "customer": "cus_1"}]),
            hit("D", "critical", "2026-12-03T09:30:00.000Z", [{"actor_id": "u-1", "ip": True}]),
        ]
        cls.blocks = hunt_summary.summary_blocks(result(hits, RULES), flagged=7)

    def test_read_and_reduction(self):
        source = self.blocks["read"]["sources"][0]
        self.assertEqual((source["files"], source["unreadable"]), (2, 3))
        self.assertEqual(self.blocks["reduction"], {"events_with_hits": 7, "events": 100, "percent": 7.0})

    def test_levels_most_severe_first(self):
        self.assertEqual([(e["level"], e["hits"], e["rules"]) for e in self.blocks["levels"]],
                         [("critical", 1, 1), ("high", 4, 2), ("medium", 0, 0), ("low", 1, 1),
                          ("informational", 0, 0)])

    def test_top_rules_and_busiest_days(self):
        self.assertEqual(self.blocks["top_rules"]["high"],
                         [{"rule": "A", "title": "Rule A", "hits": 3}, {"rule": "B", "title": "Rule B", "hits": 1}])
        self.assertNotIn("medium", self.blocks["top_rules"])
        self.assertEqual(self.blocks["busiest_days"]["high"], {"day": "2026-12-02", "hits": 3})
        self.assertEqual(self.blocks["busiest_days"]["low"], {"day": "2026-12-03", "hits": 1})

    def test_entities(self):
        addresses = {e["value"]: e for e in self.blocks["entities"]["address"]}
        seven = addresses["198.51.100.7"]
        self.assertEqual((seven["hits"], seven["level"], seven["first"], seven["last"]),
                         (3, "high", "2026-12-01T10:00:00.000Z", "2026-12-03T09:00:00.000Z"))
        nine = addresses["203.0.113.9"]
        self.assertEqual((nine["hits"], nine["first"]), (2, "2026-12-02T10:50:00.000Z"), "group and c-ip both count")
        self.assertEqual(list(addresses), ["198.51.100.7", "203.0.113.9"], "most hits first")
        self.assertNotIn("True", addresses, "a yes/no value is not an address")
        accounts = [e["value"] for e in self.blocks["entities"]["account"]]
        self.assertEqual(sorted(accounts), ["a@example.com", "b@example.com", "u-1"])
        self.assertEqual(self.blocks["entities"]["account"][0]["value"], "u-1", "a critical hit ranks first on a tie")
        self.assertEqual([e["value"] for e in self.blocks["entities"]["host"]], ["app.example"])
        self.assertEqual([e["value"] for e in self.blocks["entities"]["customer"]], ["cus_1"])
        self.assertEqual([e["value"] for e in self.blocks["entities"]["agent"]], ["curl/8"])

    def test_attack(self):
        tactics = self.blocks["attack"]["tactics"]
        self.assertEqual([(t["name"], t["hits"], t["rules"]) for t in tactics],
                         [("Credential Access", 3, 1), ("Command and Control", 1, 1)])
        techniques = {t["id"]: t for t in self.blocks["attack"]["techniques"]}
        self.assertEqual(sorted(techniques), ["T1071", "T1110", "T1110.003"])
        self.assertEqual(techniques["T1110.003"]["url"], "https://attack.mitre.org/techniques/T1110/003/")
        self.assertEqual(techniques["T1110"]["url"], "https://attack.mitre.org/techniques/T1110/")

    def test_an_empty_hunt(self):
        empty = hunt_summary.summary_blocks(result([], RULES, sources=[]), flagged=0)
        self.assertEqual(empty["reduction"], {"events_with_hits": 0, "events": 0, "percent": 0.0})
        self.assertEqual((empty["top_rules"], empty["busiest_days"]), ({}, {}))
        self.assertEqual(empty["attack"], {"tactics": [], "techniques": []})
        self.assertTrue(all(not values for values in empty["entities"].values()))
        self.assertEqual((empty["read"]["first"], empty["read"]["last"]), (None, None))


class RealLogsTest(unittest.TestCase):
    """26 refused logins and then one that works, from one address, with five other events."""

    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="stillopen-summary-")
        os.makedirs(os.path.join(cls.root, "supabase-auth"))
        with open(os.path.join(cls.root, "supabase-auth", "auth.jsonl"), "w", encoding="utf-8", newline="\n") as out:
            for n in range(26):
                out.write(json.dumps({"timestamp": "2026-12-02T10:01:%02dZ" % n, "method": "POST",
                                      "path": "/token?grant_type=password", "remote_addr": "203.0.113.50",
                                      "status": 400}) + "\n")
            out.write(json.dumps({"timestamp": "2026-12-02T10:05:00Z", "method": "POST",
                                  "path": "/token?grant_type=password", "remote_addr": "203.0.113.50",
                                  "status": 200}) + "\n")
            for n in range(5):
                out.write(json.dumps({"timestamp": "2026-12-02T11:00:%02dZ" % n, "method": "GET", "path": "/health",
                                      "remote_addr": "198.51.100.%d" % n, "status": 200}) + "\n")
        cls.result = hunt.hunt(cls.root)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_events_behind_a_hit_count_past_the_evidence_kept(self):
        rules = {h["rule"] for h in self.result["hits"]}
        self.assertTrue({"HUNT-001", "HUNT-002"} <= rules, rules)
        self.assertTrue(any(h["more_events"] for h in self.result["hits"]), "evidence was cut to 20 events")
        self.assertEqual(self.result["summary"]["reduction"], {"events_with_hits": 27, "events": 32, "percent": 84.38})

    def test_tags_reach_the_rule_rows_and_the_tactics(self):
        rows = {row["id"]: row for row in self.result["rules"]}
        self.assertIn("attack.t1110", rows["HUNT-001"]["tags"])
        names = [t["name"] for t in self.result["summary"]["attack"]["tactics"]]
        self.assertIn("Credential Access", names)
        self.assertEqual(self.result["summary"]["entities"]["address"][0]["value"], "203.0.113.50")

    def test_timing_is_kept_out_of_the_summary(self):
        timing = self.result["run"]["timing"]
        self.assertEqual(timing["workers"], 1)
        self.assertNotIn("timing", self.result["summary"])


class SchemaAndTerminalTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="stillopen-summary-demo-")
        make_logs.write(cls.root)
        config = hunt_rules.load_config(os.path.join(DEMO, "hunt.config.json"))
        cls.result = hunt.hunt(cls.root, config=config)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_the_demo_hunt_matches_the_schema(self):
        self.assertEqual(schema_check.validate(self.result, SCHEMA), [])
        broken = json.loads(json.dumps(self.result))
        broken["summary"]["levels"][0]["level"] = "severe"
        self.assertTrue(schema_check.validate(broken, SCHEMA), "positive control: the schema checks the new blocks")

    def test_a_hunt_json_from_before_still_validates_and_prints(self):
        old = json.loads(json.dumps(self.result))
        for key in ("read", "reduction", "levels", "top_rules", "busiest_days", "entities", "attack"):
            del old["summary"][key]
        del old["run"]["timing"]
        for row in old["rules"]:
            del row["tags"]
        self.assertEqual(schema_check.validate(old, SCHEMA), [])
        self.assertEqual(terminal.details(old, False), [])

    def test_the_terminal_blocks(self):
        text = terminal.render(self.result, quiet=True)
        for label in ("Read", "Speed", "Behind a hit", "By level", "Top rules", "Busiest days", "Addresses",
                      "Accounts", "User agents", "Hosts", "Customers", "Tactics"):
            self.assertRegex(text, r"\n  %s +\S" % label, label)
        self.assertIn("DB-001", text)
        self.assertNotIn("\x1b[", text, "no colour unless asked")
        self.assertIn("\x1b[", terminal.render(self.result, quiet=True, color=True))


EVIL = "evil" + chr(27) + "]0;PWNED" + chr(7) + chr(27) + "[2J" + chr(0x202E) + "txt"


class HostileLogsTest(unittest.TestCase):
    """Odd values in logs and rules: digits from other scripts, terminal escapes, short emails."""

    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="stillopen-hostile-")
        os.makedirs(os.path.join(cls.root, "logs", "app"))
        with open(os.path.join(cls.root, "logs", "app", "api.jsonl"), "w", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps({"time": "2026-12-02T10:00:00Z", "event": "odd", "email": "jo", "user_agent": EVIL,
                                  "summary": EVIL}) + "\n")
        os.makedirs(os.path.join(cls.root, "rules"))
        digits = "".join(chr(0x0661 + n) for n in (0, 0, 0, 0))
        with open(os.path.join(cls.root, "rules", "odd.yml"), "w", encoding="utf-8", newline="\n") as handle:
            handle.write("title: Odd%s\nstatus: experimental\nlogsource:\n    product: webapp\ndetection:\n"
                         "    s:\n        event: odd\n    condition: s\nlevel: high\ntags:\n"
                         "    - attack.t%s\n    - attack.t1110\n" % (EVIL, digits))
        cls.result = hunt.hunt(os.path.join(cls.root, "logs"), rules_dir=os.path.join(cls.root, "rules"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_technique_ids_are_ascii(self):
        self.assertIsNone(hunt_summary.technique("attack.t" + chr(0x0661) * 4))
        self.assertEqual([t["id"] for t in self.result["summary"]["attack"]["techniques"]], ["T1110"])
        self.assertEqual(schema_check.validate(self.result, SCHEMA), [])

    def test_no_escape_reaches_the_terminal(self):
        self.assertEqual(terminal.safe("a" + chr(27) + "[2Jb" + chr(0x202E)), "a?[2Jb?")
        self.assertEqual(terminal.safe("plain caf" + chr(0xe9)), "plain caf" + chr(0xe9))
        text = terminal.render(self.result)
        self.assertIn("User agents", text)
        for char in (chr(27), chr(7), chr(0x202E)):
            self.assertNotIn(char, text)

    def test_a_short_email_is_named_in_the_report(self):
        report = merge.hunt_for_report(self.result)
        accounts = [item["value"] for item in report["summary"]["entities"]["account"]]
        self.assertEqual(accounts, ["person-1"])
        self.assertEqual(merge.hunt_for_report(self.result, raw=True)["summary"]["entities"]["account"][0]["value"],
                         "jo")


if __name__ == "__main__":
    unittest.main()
