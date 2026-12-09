import os
import shutil
import tempfile
import time
import unittest

import _path  # noqa: F401
from _path import CHECKS_DIR
from hunt_helpers import config_with, user_rules, write_json
from lib import hunt_rules, sigma_yaml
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


def rows(ruleset):
    return {rule.key: (rule.status, rule.reason) for rule in ruleset.rules}


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_shipped_snapshot_and_user_overrides(self):
        config = hunt_rules.load_config()
        self.assertIn("3.18.12.63", config["placeholders"]["stripe_webhook_ips"])
        self.assertEqual(config["snapshots"]["stripe_webhook_ips"]["fetched"], "2026-12-04")
        path = os.path.join(self.root, "hunt.config.json")
        write_json(path, {"placeholders": {"stripe_webhook_ips": ["192.0.2.1"], "server_egress_ips": "198.51.100.1"},
                          "exclude_rules": ["HUNT-012"], "thresholds": {"HUNT-001": 50}})
        config = hunt_rules.load_config(path)
        self.assertEqual(config["placeholders"]["stripe_webhook_ips"], ["192.0.2.1"])
        self.assertEqual(config["placeholders"]["server_egress_ips"], ["198.51.100.1"])
        self.assertNotIn("stripe_webhook_ips", config["snapshots"])
        self.assertEqual((config["exclude_rules"], config["thresholds"]), (["HUNT-012"], {"HUNT-001": 50}))

    def test_bad_configs(self):
        for body, words in (({"placholders": {}}, "unknown key placholders"),
                            ({"placeholders": {"x": [1]}}, "list of text"),
                            ({"placeholders": {"server_egress_ips": [""]}}, "server_egress_ips holds an empty value"),
                            ({"placeholders": {"server_egress_ips": ["198.51.100.0/24", "  "]}}, "an empty value"),
                            ({"placeholders": {"server_egress_ips": ""}}, "an empty value"),
                            ({"placeholders": {"server_egress_ips": []}}, "server_egress_ips is an empty list"),
                            ({"placeholders": {"server_egress_ips": ["0.0.0.0/0"]}}, "0.0.0.0/0, which is every address"),
                            ({"placeholders": {"admin_ips": ["::/0"]}}, "::/0, which is every address"),
                            ({"thresholds": {"HUNT-001": 0}}, "whole number"),
                            ({"exclude_rules": "HUNT-001"}, "list of rule ids")):
            path = os.path.join(self.root, "c.json")
            write_json(path, body)
            with self.subTest(words):
                with self.assertRaises(ValueError) as caught:
                    hunt_rules.load_config(path)
                self.assertIn(words, str(caught.exception))

    def test_stale_snapshot_warning(self):
        config = hunt_rules.load_config()
        fetched = 1796342400  # 2026-12-04
        fresh = hunt_rules.stale_snapshots(config, fetched + 30 * 86400)
        late = hunt_rules.stale_snapshots(config, fetched + 120 * 86400)
        self.assertEqual(fresh, [])
        self.assertEqual(len(late), 1)
        self.assertIn("stripe_webhook_ips list was fetched on 2026-12-04", late[0])


class CheckRulesTest(unittest.TestCase):
    def test_check_rules_load_with_their_ids(self):
        specs = speclib.load_all(CHECKS_DIR)
        ruleset = hunt_rules.load_rules(specs=specs, include_pack=False)
        reported = {rule.key: rule for rule in ruleset.reported()}
        self.assertEqual(sorted(reported), sorted(specs))
        self.assertEqual(reported["AUTH-001"].type, "value_count")
        self.assertFalse(ruleset.by_key("AUTH-001#1").reported)
        self.assertEqual(reported["WH-001"].status, "ready")
        self.assertEqual(reported["SEC-001"].status, "not_run")
        self.assertEqual(reported["SEC-001"].reason, "needs server_egress_ips: set it in hunt.config.json")
        self.assertEqual(reported["DB-001"].sources, ["supabase-api"])
        self.assertEqual(reported["PW-001"].sources, ["app"])
        self.assertEqual(reported["AUTH-001"].level, "medium")
        self.assertEqual(reported["AUTH-001"].sources, ["supabase-auth"])


class OptionalPlaceholderTest(unittest.TestCase):
    """A pack rule's sidecar can name optional placeholders: unset, their selection matches nothing and the rule
    runs; set, they leave events out. Any other placeholder left unset still keeps the rule from running."""

    RULE = ("title: Server errors\nid: 00000009-0000-4000-8000-000000000000\nstatus: experimental\n"
            "logsource:\n    category: webserver\ndetection:\n    s:\n        sc-status: 500\n"
            "    mine:\n        c-ip|expand: '%%mine%%'\n    tools:\n        cs-user-agent|expand|startswith:\n"
            "            - '%%tools%%'\n%s    condition: s and not mine and not tools%s\nlevel: low\n")

    def load(self, optional, placeholders, extra=("", "")):
        root = tempfile.mkdtemp(prefix="stillopen-optional-")
        try:
            with open(os.path.join(root, "HUNT-909-errors.yml"), "w", encoding="utf-8", newline="\n") as handle:
                handle.write(self.RULE % extra)
            write_json(os.path.join(root, "HUNT-909-errors.json"), {"optional_placeholders": optional})
            ruleset = hunt_rules.load_rules(pack_dir=root, config=config_with(placeholders))
            return {rule.key: rule for rule in ruleset.rules}["HUNT-909"]
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def matches(self, rule, ip, agent):
        return rule.compiled.match({"sc-status": 500, "c-ip": ip, "cs-user-agent": agent})

    def test_unset_matches_nothing_and_set_leaves_out(self):
        rule = self.load(["mine", "tools"], {})
        self.assertEqual((rule.status, rule.reason), ("ready", ""))
        self.assertTrue(self.matches(rule, "198.51.100.1", "job/1"))
        self.assertEqual(rule.needs, {"sc-status"})
        rule = self.load(["mine", "tools"], {"mine": ["198.51.100.0/24"], "tools": ["Job/"]})
        self.assertFalse(self.matches(rule, "198.51.100.1", "curl/8"))
        self.assertFalse(self.matches(rule, "203.0.113.1", "job/1 (nightly)"))
        self.assertTrue(self.matches(rule, "203.0.113.1", "curl/8 job/1"))

    def test_only_what_the_sidecar_names(self):
        rule = self.load(["mine"], {})
        self.assertEqual((rule.status, rule.reason), ("not_run", "needs tools: set it in hunt.config.json"))
        rule = self.load([], {})
        self.assertEqual((rule.status, rule.reason), ("not_run", "needs mine, tools: set them in hunt.config.json"))

    def test_one_value_of_two_set(self):
        """Regression: HUNT-077 with spa_catch_all_hosts set and spa_index_bytes not was reported as not loaded,
        needing the value that was set."""
        rule = self.load([], {"mine": ["198.51.100.0/24"]})
        self.assertEqual((rule.status, rule.reason), ("not_run", "needs tools: set it in hunt.config.json"))
        ruleset = hunt_rules.load_rules(config=config_with({"spa_catch_all_hosts": ["spa.acme.example"]}))
        rule = {rule.key: rule for rule in ruleset.reported()}["HUNT-077"]
        self.assertEqual((rule.status, rule.reason), ("not_run", "needs spa_index_bytes: set it in hunt.config.json"))

    def test_a_field_used_elsewhere_stays_needed(self):
        rule = self.load(["mine", "tools"], {}, ("    agents:\n        cs-user-agent|contains: bot\n",
                                                 " and not agents"))
        self.assertEqual(rule.needs, {"sc-status", "cs-user-agent"})


class UserRulesTest(unittest.TestCase):
    def test_lint_and_refusals(self):
        files = {
            "unknown_field.yml": DETECT.replace("grant_type: password", "grant: password"),
            "unknown_source.yml": DETECT.replace("product: supabase", "product: windows"),
            "bad_yaml.yml": "title: x\ndetection: &a\n",
            "modifier.yml": DETECT.replace("status|gte", "status|windash"),
            "old.yml": DETECT + "status: deprecated\n",
        }
        found = rows(user_rules(files))
        self.assertEqual(found["unknown_field"], ("not_loaded", "uses fields supabase-auth never has: grant"))
        self.assertEqual(found["unknown_source"],
                         ("not_loaded", "no log source for logsource product: windows, service: auth"))
        self.assertEqual(found["bad_yaml"], ("not_loaded", "bad YAML: line 2: anchors are not supported"))
        self.assertEqual(found["modifier"], ("not_loaded", "unsupported modifier windash"))
        self.assertEqual(found["old"], ("not_loaded", "status deprecated"))

    def test_hostile_rules_land_in_not_loaded(self):
        deep = "title: x\nx:\n" + "- " * 3000 + "y\n"
        long_condition = DETECT.replace("condition: selection", "condition: selection" + " and selection" * 3000)
        found = rows(user_rules({"deep.yml": deep, "long.yml": long_condition}))
        self.assertEqual(found["deep"], ("not_loaded", "bad YAML: nested too deeply"))
        self.assertEqual(found["long"], ("not_loaded", "nested too deeply to load"))

    def test_many_chained_correlations_load_quickly(self):
        files = {"a.yml": DETECT, "b.yml": DETECT.replace("failed_login", "other")}
        names = ["failed_login", "other"]
        for n in range(40):
            name = "c%02d" % n
            refs = "".join("        - %s\n" % ref for ref in names[-2:])
            files[name + ".yml"] = ("title: %s\nname: %s\ncorrelation:\n    type: temporal\n    rules:\n%s"
                                    "    group-by:\n        - client_ip\n    timespan: 10m\n" % (name, name, refs))
            names.append(name)
        started = time.monotonic()
        ruleset = user_rules(files)
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertEqual(ruleset.by_key("c39").status, "ready")

    def test_correlations_resolve_across_files(self):
        ruleset = user_rules({"a_detect.yml": DETECT, "b_burst.yml": BURST})
        self.assertEqual(rows(ruleset), {"a_detect": ("ready", ""), "b_burst": ("ready", "")})
        self.assertEqual([rule.key for rule in ruleset.reported()], ["b_burst"])
        burst = ruleset.by_key("b_burst")
        self.assertEqual((burst.sources, burst.level), (["supabase-auth"], "medium"))
        self.assertEqual(sorted(burst.needs), ["client_ip", "grant_type", "path", "status"])

    def test_broken_references(self):
        found = rows(user_rules({"burst.yml": BURST}))
        self.assertEqual(found["burst"], ("not_loaded", "refers to unknown rule failed_login"))
        found = rows(user_rules({"a.yml": DETECT.replace("status|gte", "status|windash"), "b.yml": BURST}))
        self.assertEqual(found["b"], ("not_loaded", "uses failed_login, which was not loaded"))
        found = rows(user_rules({"a.yml": DETECT, "b.yml": BURST.replace("client_ip", "country")}))
        self.assertEqual(found["b"], ("not_loaded", "groups by country, which failed_login does not have"))
        loop = BURST.replace("- failed_login", "- many_failed")
        found = rows(user_rules({"loop.yml": loop}))
        self.assertEqual(found["loop"], ("not_loaded", "its rules refer back to it"))
        found = rows(user_rules({"a.yml": DETECT, "b.yml": DETECT}))
        self.assertEqual(found["b"][0], "not_loaded")
        self.assertIn("duplicate name failed_login", found["b"][1])

    def test_user_rules_cannot_hide_check_rules(self):
        specs = speclib.load_all(CHECKS_DIR)
        webhook = sigma_yaml.load(specs["WH-001"]["sigma_rule"])["id"]
        burst = BURST.replace("- failed_login", "- " + webhook).replace("client_ip", "c-ip")
        ruleset = user_rules({"b.yml": burst}, specs={"WH-001": specs["WH-001"]})
        self.assertEqual(ruleset.by_key("b").status, "ready")
        self.assertTrue(ruleset.by_key("WH-001").reported)
        broken = BURST.replace("timespan: 10m", "timespan: soon")
        ruleset = user_rules({"a.yml": DETECT, "b.yml": broken})
        self.assertEqual(ruleset.by_key("b").status, "not_loaded")
        self.assertTrue(ruleset.by_key("a").reported)

    def test_one_file_many_documents(self):
        ruleset = user_rules({"pair.yml": DETECT + "---\n" + DETECT.replace("failed_login", "other")})
        self.assertEqual(sorted(rule.key for rule in ruleset.reported()), ["pair#1", "pair#2"])
        ruleset = user_rules({"chain.yml": BURST + "---\n" + DETECT})
        self.assertEqual(sorted(rule.key for rule in ruleset.rules), ["chain", "chain#2"])

    def test_generate_reports_the_helper_too(self):
        burst = BURST.replace("    timespan: 10m", "    timespan: 10m\n    generate: true")
        ruleset = user_rules({"chain.yml": burst + "---\n" + DETECT})
        self.assertEqual(sorted(rule.key for rule in ruleset.reported()), ["chain#1", "chain#2"])

    def test_placeholders_exclusions_and_thresholds(self):
        guarded = DETECT.replace("        status|gte: 400\n", "        status|gte: 400\n    servers:\n"
                                 "        client_ip|expand: '%server_egress_ips%'\n").replace(
            "condition: selection", "condition: selection and not servers")
        found = rows(user_rules({"guarded.yml": guarded}))
        self.assertEqual(found["guarded"], ("not_run", "needs server_egress_ips: set it in hunt.config.json"))
        found = rows(user_rules({"guarded.yml": guarded}, config_with({"server_egress_ips": ["198.51.100.0/24"]})))
        self.assertEqual(found["guarded"], ("ready", ""))
        ruleset = user_rules({"a.yml": DETECT, "b.yml": BURST}, config_with(exclude_rules=["b"],
                                                                             thresholds={"b": 50}))
        self.assertEqual(rows(ruleset)["b"], ("not_run", "excluded in hunt.config.json"))
        self.assertEqual(ruleset.by_key("b").spec["condition"], {"gte": 50})


if __name__ == "__main__":
    unittest.main()
