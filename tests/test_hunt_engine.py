import os
import time
import unittest

import _path  # noqa: F401
from _path import CHECKS_DIR, SKILL
from hunt_helpers import config_with, user_rules
from lib import hunt_engine, hunt_rules, jsonio, logsources
from lib import spec as speclib

DETECT = """\
title: Failed password login
name: failed_login
logsource:
    product: supabase
    service: auth
detection:
    selection:
        path: /token
        grant_type: password
        status|gte: 400
    condition: selection
level: low
"""
OK = """\
title: Password login
name: password_login
logsource:
    product: supabase
    service: auth
detection:
    selection:
        path: /token
        grant_type: password
        status: 200
    condition: selection
level: informational
"""
BURST = """\
title: Many failed logins
name: many_failed
correlation:
    type: event_count
    rules:
        - failed_login
    group-by:
        - client_ip
    timespan: 10m
    condition:
        gte: 20
level: medium
"""
AFTER = """\
title: Login after many failures
correlation:
    type: temporal_ordered
    rules:
        - many_failed
        - password_login
    group-by:
        - client_ip
    timespan: 30m
level: high
"""
TABLE = """\
title: Reads the invoices table
logsource:
    product: supabase
    service: api_gateway
detection:
    selection:
        table: invoices
        jwt_role: anon
    condition: selection
level: high
"""


def login(minute, second, ip, status, secret=None):
    record = {"timestamp": "2026-12-02T10:%02d:%02dZ" % (minute, second), "path": "/token?grant_type=password",
              "method": "POST", "status": status, "remote_addr": ip}
    if secret:
        record["error"] = "token=" + secret
    return record


def login_at(offset, ip, status):
    """A password login at 2026-12-02 10:00 UTC plus offset seconds."""
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(1796205600 + offset))
    return {"timestamp": stamp, "path": "/token?grant_type=password", "method": "POST", "status": status,
            "remote_addr": ip}


class EngineTest(unittest.TestCase):
    def test_detection_and_chained_correlation_hits(self):
        records = [login(1, n, "198.51.100.7", 400) for n in range(25)] + [login(5, 0, "198.51.100.7", 200)]
        records += [login(2, n, "192.0.2.4", 400) for n in range(3)] + [login(3, 0, "192.0.2.4", 200)]
        ruleset = user_rules({"a.yml": DETECT, "b.yml": OK, "c.yml": BURST})
        hits = hunt_engine.hits_for_records(ruleset, "supabase-auth", records)
        self.assertEqual([(hit["id"], hit["rule"]) for hit in hits],
                         [("hit-0001", "c"), ("hit-0002", "b"), ("hit-0003", "b")])
        burst = hits[0]
        ruleset = user_rules({"a.yml": DETECT, "b.yml": OK, "c.yml": BURST, "d.yml": AFTER})
        hits = hunt_engine.hits_for_records(ruleset, "supabase-auth", records)
        self.assertEqual([(hit["id"], hit["rule"]) for hit in hits], [("hit-0001", "d")])
        after = hits[0]
        self.assertEqual((burst["count"], burst["group"], burst["time"], burst["first"], burst["last"]),
                         (25, {"client_ip": "198.51.100.7"}, "2026-12-02T10:01:19.000Z",
                          "2026-12-02T10:01:00.000Z", "2026-12-02T10:01:24.000Z"))
        self.assertEqual(burst["summary"], "25 events for client_ip 198.51.100.7 within 24s")
        self.assertEqual((len(burst["events"]), burst["more_events"]), (20, 5))
        self.assertEqual(burst["events"][0]["ref"], "test:1")
        self.assertEqual(burst["events"][-1]["ref"], "test:25")
        self.assertEqual(after["level"], "high")
        self.assertEqual(after["summary"],
                         "Many failed logins, then password login for client_ip 198.51.100.7 within 4m 0s")
        self.assertEqual(after["count"], 26)
        self.assertEqual(after["source"], "supabase-auth")

    def test_a_long_attack_still_chains(self):
        records = [login_at(n * 10, "198.51.100.7", 400) for n in range(720)]
        records.append(login_at(6300, "198.51.100.7", 200))
        ruleset = user_rules({"a.yml": DETECT, "b.yml": OK, "c.yml": BURST, "d.yml": AFTER})
        hits = hunt_engine.hits_for_records(ruleset, "supabase-auth", records)
        self.assertEqual([hit["rule"] for hit in hits], ["d"])
        self.assertEqual(hits[0]["time"], "2026-12-02T11:45:00.000Z")

    def test_value_count_summary(self):
        varied = BURST.replace("type: event_count", "type: value_count").replace(
            "        gte: 20", "        gte: 3\n        field: status")
        ruleset = user_rules({"a.yml": DETECT, "c.yml": varied})
        hits = hunt_engine.hits_for_records(ruleset, "supabase-auth", [
            login(1, 0, "198.51.100.7", 400), login(1, 1, "198.51.100.7", 401), login(1, 2, "198.51.100.7", 429)])
        self.assertEqual([hit["summary"] for hit in hits],
                         ["3 different values of status for client_ip 198.51.100.7 within 2s"])

    def test_group_values_are_redacted(self):
        secret = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
        by_error = BURST.replace("client_ip", "error").replace("gte: 20", "gte: 2")
        ruleset = user_rules({"a.yml": DETECT, "c.yml": by_error})
        hits = hunt_engine.hits_for_records(ruleset, "supabase-auth",
                                            [login(1, n, "198.51.100.7", 400, secret) for n in range(3)])
        self.assertEqual(len(hits), 1)
        self.assertNotIn(secret, str(hits[0]))

    def test_reported_detections_give_one_hit_per_event_and_redact(self):
        secret = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
        ruleset = user_rules({"a.yml": DETECT})
        hits = hunt_engine.hits_for_records(ruleset, "supabase-auth",
                                            [login(1, 0, "198.51.100.7", 400, secret), login(1, 1, "x", 200)])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["summary"], "POST /token from 198.51.100.7, status 400")
        self.assertNotIn(secret, str(hits[0]))
        self.assertEqual(hits[0]["events"][0]["fields"]["error"], "token=sk_live_" + chr(0x2026) + "p7dc")

    def test_rule_rows(self):
        stripe = ("title: Refund\nlogsource:\n    product: stripe\n    service: events\n"
                  "detection:\n    selection:\n        type: charge.refunded\n    condition: selection\n")
        ruleset = user_rules({"a.yml": DETECT, "t.yml": TABLE, "s.yml": stripe})
        events = logsources.events_from_records("supabase-auth", [login(1, 0, "198.51.100.7", 400)])
        events += logsources.events_from_records("supabase-api", [{
            "timestamp": "2026-12-02T10:00:00Z", "log_attributes": {"request.path": "/rest/v1/invoices",
                                                                    "request.method": "GET"}}])
        hits, stats, _matched = hunt_engine.run(ruleset, events)
        found = {row["id"]: (row["status"], row["reason"], row["blind_fields"], row["hits"])
                 for row in hunt_engine.rule_rows(ruleset, hits, stats)}
        self.assertEqual(found["a"], ("ran", "", [], 1))
        self.assertEqual(found["t"], ("ran", "these logs never had jwt_role", ["jwt_role"], 0))
        self.assertEqual(found["s"], ("no_logs", "no logs from Stripe events", [], 0))
        self.assertEqual(stats.sources["supabase-auth"]["events"], 1)

    def test_duration_words(self):
        self.assertEqual([hunt_engine.duration(s) for s in (0, 59, 61, 3599, 3661)],
                         ["0s", "59s", "1m 1s", "59m 59s", "1h 1m"])


class CheckRuleEventsTest(unittest.TestCase):
    def test_each_check_rule_fires_on_its_own_events(self):
        specs = speclib.load_all(CHECKS_DIR)
        folder = os.path.join(SKILL, "hunt", "rules", "checks")
        self.assertEqual(sorted(name[:-5] for name in os.listdir(folder)), sorted(specs))
        for check_id in specs:
            side = jsonio.load(os.path.join(folder, check_id + ".json"))
            ruleset = hunt_rules.load_rules(specs={check_id: specs[check_id]},
                                            config=config_with(side["placeholders"]), include_pack=False)
            rule = ruleset.by_key(check_id)
            with self.subTest(check_id):
                self.assertEqual((rule.status, rule.reason), ("ready", ""))
                hits = hunt_engine.hits_for_records(ruleset, side["source"], side["match"])
                self.assertTrue(hits, "no hit on the match events")
                self.assertEqual({hit["rule"] for hit in hits}, {check_id})
                self.assertEqual(hits[0]["check_id"], check_id)
                self.assertEqual(hunt_engine.hits_for_records(ruleset, side["source"], side["no_match"]), [])


if __name__ == "__main__":
    unittest.main()
