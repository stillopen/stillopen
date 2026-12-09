"""Rule control: each filter, tags by prefix, a kept correlation keeping its helpers, noisy
rules, the rules command and the scan/command dispatch."""
import io
import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from _path import CHECKS_DIR, DEMO
import hunt
import make_logs
from hunt_helpers import config_with
from lib import hunt_commands, hunt_engine, hunt_rules, jsonio, logsources, schema_check
from lib import spec as speclib
from test_hunt_pack import pack

SCHEMA = jsonio.load(os.path.join(_path.SKILL, "schema", "hunt.schema.json"))


def placeholders():
    found = {}
    for _key, _file, side in pack():
        found.update(side["tests"]["placeholders"])
    return found


def keys(ruleset):
    return sorted(rule.key for rule in ruleset.reported())


class _Rule:
    def __init__(self, key="HUNT-900", tags=(), status="experimental", noisy=False, uuid="u-1", name="n-1"):
        self.key, self.uuid, self.name, self.noisy = key, uuid, name, noisy
        self.doc = {"tags": list(tags), "status": status}


class WantedTest(unittest.TestCase):
    def test_tags_match_exactly_or_by_prefix(self):
        rule = _Rule(tags=["attack.credential-access", "attack.t1110.003"])
        self.assertTrue(hunt_rules.wanted(rule, {"include_tags": ["attack.t1110"]}))
        self.assertTrue(hunt_rules.wanted(rule, {"include_tags": ["ATTACK.T1110.003"]}))
        self.assertFalse(hunt_rules.wanted(rule, {"include_tags": ["attack.t111"]}), "a prefix ends at a dot")
        self.assertFalse(hunt_rules.wanted(rule, {"exclude_tags": ["attack.t1110"]}))
        self.assertTrue(hunt_rules.wanted(rule, {"exclude_tags": ["attack.t1078"]}))

    def test_rules_by_key_id_or_name(self):
        rule = _Rule()
        for name in ("HUNT-900", "u-1", "n-1"):
            self.assertTrue(hunt_rules.wanted(rule, {"include_rules": [name]}), name)
            self.assertFalse(hunt_rules.wanted(rule, {"exclude_rules": [name]}), name)
        self.assertFalse(hunt_rules.wanted(rule, {"include_rules": ["HUNT-901"]}))

    def test_every_include_given_must_hold(self):
        rule = _Rule(tags=["attack.t1110"])
        self.assertFalse(hunt_rules.wanted(rule, {"include_tags": ["attack.t1110"], "include_rules": ["other"]}))
        self.assertTrue(hunt_rules.wanted(rule, {"include_tags": ["attack.t1110"], "include_rules": ["HUNT-900"]}))

    def test_statuses_and_noisy(self):
        self.assertFalse(hunt_rules.wanted(_Rule(status="experimental"), {"statuses": ["stable", "test"]}))
        self.assertTrue(hunt_rules.wanted(_Rule(status="test"), {"statuses": ["stable", "test"]}))
        self.assertFalse(hunt_rules.wanted(_Rule(noisy=True), {}))
        self.assertTrue(hunt_rules.wanted(_Rule(noisy=True), {"enable_noisy": True}))
        self.assertTrue(hunt_rules.wanted(_Rule(), {}))


class LoadTest(unittest.TestCase):
    def load(self, **filters):
        return hunt_rules.load_rules(specs=speclib.load_all(CHECKS_DIR), config=config_with(placeholders()),
                                     filters=filters)

    def test_no_filters_keep_everything(self):
        everything = self.load()
        self.assertEqual(everything.left_out, 0)
        self.assertEqual(len(everything.reported()), 205)

    def test_a_kept_correlation_keeps_its_helpers_and_still_fires(self):
        only = self.load(include_rules=["HUNT-002"])
        self.assertEqual(keys(only), ["HUNT-002"])
        self.assertEqual(only.left_out, 204)
        self.assertGreater(len(only.rules), 1, "its helper rules came with it")
        side = next(side for key, _file, side in pack() if key == "HUNT-002")
        hits = hunt_engine.hits_for_records(only, side["tests"]["source"], side["tests"]["match"])
        self.assertEqual({hit["rule"] for hit in hits}, {"HUNT-002"})

    def test_a_left_out_correlation_takes_its_helpers(self):
        everything, without = self.load(), self.load(exclude_rules=["HUNT-002"])
        self.assertNotIn("HUNT-002", keys(without))
        helpers = {rule.key for rule in everything.rules if not rule.reported}
        kept_helpers = {rule.key for rule in without.rules if not rule.reported}
        self.assertLess(len(kept_helpers), len(helpers))
        used_elsewhere = set()
        for rule in without.rules:
            used_elsewhere |= {used.key for used in rule.uses}
        self.assertLessEqual(kept_helpers, used_elsewhere, "only helpers another kept rule uses stay")

    def test_noisy_pack_rules(self):
        root = tempfile.mkdtemp(prefix="stillopen-noisy-")
        try:
            for name, noisy in (("HUNT-901-loud", True), ("HUNT-902-quiet", False)):
                with open(os.path.join(root, name + ".yml"), "w", encoding="utf-8", newline="\n") as handle:
                    handle.write("title: %s\nid: 0000000%d-0000-4000-8000-000000000000\nstatus: experimental\n"
                                 "logsource:\n    category: webserver\ndetection:\n    s:\n        sc-status: 500\n"
                                 "    condition: s\nlevel: low\n" % (name, 1 if noisy else 2))
                with open(os.path.join(root, name + ".json"), "w", encoding="utf-8", newline="\n") as handle:
                    json.dump({"noisy": noisy}, handle)
            quiet = hunt_rules.load_rules(pack_dir=root)
            loud = hunt_rules.load_rules(pack_dir=root, filters={"enable_noisy": True})
            self.assertEqual((keys(quiet), quiet.left_out), (["HUNT-902"], 1))
            self.assertEqual((keys(loud), loud.left_out), (["HUNT-901", "HUNT-902"], 0))
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_a_pack_on_another_drive(self):
        """Found in CI: on Windows the checkout was on D: and the pack in the temp folder on C:, and relpath raised."""
        from unittest import mock
        from lib import paths
        real = os.path.relpath

        def relpath(path, start=os.curdir):
            if os.path.normcase(start) == os.path.normcase(paths.SKILL_DIR):
                raise ValueError("path is on mount 'C:', start on mount 'D:'")
            return real(path, start)
        pack = os.path.join(tempfile.gettempdir(), "pack")
        with mock.patch("os.path.relpath", relpath):
            self.assertEqual(hunt_rules.shown_path(os.path.join(pack, "web", "HUNT-903-x.yml"), pack),
                             "web/HUNT-903-x.yml")
        bundled = os.path.join(paths.SKILL_DIR, "hunt", "rules", "web", "HUNT-012-attack-tool-user-agent.yml")
        self.assertEqual(hunt_rules.shown_path(bundled, pack), "hunt/rules/web/HUNT-012-attack-tool-user-agent.yml")

    def test_a_left_out_rule_a_kept_correlation_reports_through(self):
        """A correlation with generate: true keeps the rule it uses reported. Left out by the
        filters, that rule still feeds the correlation but shows no hits of its own."""
        pair = ("title: One not found\nname: one_404\nstatus: experimental\nlogsource:\n    category: webserver\n"
                "detection:\n    s:\n        sc-status: 404\n    condition: s\nlevel: low\n---\n"
                "title: Three not found\nstatus: experimental\ncorrelation:\n    type: event_count\n    rules:\n"
                "        - one_404\n    group-by:\n        - c-ip\n    timespan: 10m\n    generate: true\n"
                "    condition:\n        gte: 3\nlevel: medium\n")
        lines = ['198.51.100.9 - - [02/Dec/2026:10:00:0%d +0000] "GET /x HTTP/1.1" 404 5 "-" "x"' % n for n in range(4)]
        root = tempfile.mkdtemp(prefix="stillopen-generate-")
        try:
            with open(os.path.join(root, "pair.yml"), "w", encoding="utf-8", newline="\n") as handle:
                handle.write(pair)
            everything = hunt_rules.load_rules(user_dir=root, include_pack=False)
            self.assertEqual(keys(everything), ["pair#1", "pair#2"], "generate: true reports both")
            for filters in ({"exclude_rules": ["pair#1"]}, {"include_rules": ["pair#2"]}):
                with self.subTest(filters):
                    ruleset = hunt_rules.load_rules(user_dir=root, include_pack=False, filters=filters)
                    self.assertEqual((keys(ruleset), ruleset.left_out), (["pair#2"], 1))
                    hits = hunt_engine.hits_for_records(ruleset, "webserver", lines)
                    self.assertEqual({hit["rule"] for hit in hits}, {"pair#2"})
            hits = hunt_engine.hits_for_records(everything, "webserver", lines)
            self.assertEqual({hit["rule"] for hit in hits}, {"pair#1", "pair#2"}, "positive control")
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_no_shipped_rule_is_noisy(self):
        for key, _file, side in pack():
            self.assertNotIn("noisy", side, key)


class HuntTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="stillopen-filters-")
        cls.logs = os.path.join(cls.root, "rules")
        make_logs.write(cls.logs)
        cls.config = hunt_rules.load_config(os.path.join(DEMO, "hunt.config.json"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_a_filtered_hunt(self):
        filters = {"include_tags": ["attack.t1110"]}
        one = hunt.hunt(self.logs, config=self.config, filters=filters)
        self.assertEqual(one["filters"], {"include_tags": ["attack.t1110"], "left_out": 192})
        self.assertEqual(schema_check.validate(one, SCHEMA), [])
        self.assertEqual({hit["rule"] for hit in one["hits"]}, {"AUTH-007", "HUNT-001", "HUNT-002"})
        three = hunt.hunt(self.logs, config=self.config, filters=filters, workers=3, part_bytes=4096)
        for result in (one, three):
            result.pop("run")
        self.assertEqual(json.dumps(three, sort_keys=True), json.dumps(one, sort_keys=True),
                         "every worker builds the same filtered rules")
        self.assertNotIn("filters", hunt.hunt(self.logs, config=self.config))

    def test_scan_runs_a_folder_named_like_a_command(self):
        out = io.StringIO()
        code = hunt.main(["scan", self.logs, "--out", os.path.join(self.root, "out"), "--quiet", "--no-color",
                          "--config", os.path.join(DEMO, "hunt.config.json"), "--include-rule", "HUNT-012"], out)
        self.assertEqual(code, 0)
        self.assertIn("left out by filters", out.getvalue())
        self.assertIn("low 12", out.getvalue())

    def test_the_rules_command(self):
        out = io.StringIO()
        listing = os.path.join(self.root, "rules.json")
        self.assertEqual(hunt.main(["rules", "--include-tag", "attack.credential-access", "--json", listing], out), 0)
        text = out.getvalue()
        self.assertIn("HUNT-002", text)
        self.assertIn("correlation (temporal_ordered)", text)
        self.assertRegex(text, r"\n33 rules: ")
        self.assertIn("172 rules left out by the filters", text)
        data = jsonio.load(listing)
        self.assertEqual(data["left_out"], 172)
        self.assertTrue(all("Credential Access" in entry["tactics"] for entry in data["rules"]))
        self.assertEqual(hunt.main(["rules", "--rules", os.path.join(self.root, "missing")], io.StringIO()), 1)


if __name__ == "__main__":
    unittest.main()
