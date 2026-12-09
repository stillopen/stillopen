import os
import re
import unittest
import uuid

import _path  # noqa: F401
from _path import CHECKS_DIR
from hunt_helpers import config_with
from lib import hunt_engine, hunt_rules, jsonio, sigma_yaml
from lib import spec as speclib
from test_sigma_yaml import missing, pyyaml_or_skip, stringify_dates

LEVELS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pack_levels")


def levels():
    """{rule key: level} for every pack rule, from tests/pack_levels/*.json: one file per family of rules, so
    that a family added on its own touches no other family's file."""
    found = {}
    for name in sorted(os.listdir(LEVELS_DIR)):
        if name.endswith(".json"):
            for key, level in jsonio.load(os.path.join(LEVELS_DIR, name)).items():
                assert key not in found, "%s is listed twice in tests/pack_levels" % key
                found[key] = level
    return found


LEVELS = levels()
JARGON = ("webhook", "rls", "row-level", "jwt", "csrf", "pkce", "allowlist", "endpoint", "token", "cwe")


def pack():
    """(key, path, sidecar) for every pack rule."""
    return [(key, path, jsonio.load(os.path.splitext(path)[0] + ".json")) for key, path in hunt_rules.pack_files()]


def full_ruleset():
    placeholders = {}
    for _key, _path, side in pack():
        placeholders.update(side["tests"]["placeholders"])
    return hunt_rules.load_rules(config=config_with(placeholders))


class PackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ruleset = full_ruleset()
        cls.files = pack()

    def test_every_pack_rule_loads_ready(self):
        reported = {rule.key: rule for rule in self.ruleset.reported()}
        self.assertEqual(sorted(reported), sorted(LEVELS), "tests/pack_levels lists every pack rule, no more")
        for key, level in LEVELS.items():
            rule = reported[key]
            with self.subTest(rule.key):
                self.assertEqual((rule.status, rule.reason, rule.level, rule.origin), ("ready", "", level, "pack"))

    def test_each_rule_fires_on_its_own_events(self):
        for key, _path, side in self.files:
            tests = side["tests"]
            with self.subTest(key):
                hits = hunt_engine.hits_for_records(self.ruleset, tests["source"], tests["match"])
                self.assertIn(key, {hit["rule"] for hit in hits})
                quiet = hunt_engine.hits_for_records(self.ruleset, tests["source"], tests["no_match"])
                self.assertNotIn(key, {hit["rule"] for hit in quiet})

    def test_each_event_of_a_single_event_rule_fires_alone(self):
        """A rule that reads one event at a time fires on each of its match events by itself, so an evasion it
        must catch cannot pass the test on the strength of another event."""
        kinds = {rule.key: rule.kind for rule in self.ruleset.reported()}
        checked = set()
        for key, _path, side in self.files:
            if kinds.get(key) != "detection":
                continue
            tests = side["tests"]
            for n, event in enumerate(tests["match"]):
                with self.subTest(key=key, event=n):
                    hits = hunt_engine.hits_for_records(self.ruleset, tests["source"], [event])
                    self.assertIn(key, {hit["rule"] for hit in hits})
                    checked.add(key)
        self.assertIn("HUNT-013", checked, "positive control: a single-event rule's events were read one by one")
        self.assertNotIn("HUNT-001", checked, "a correlation's events are read as a set")

    def test_plain_copy(self):
        for key, _path, side in self.files:
            plain = side["plain"]
            with self.subTest(key):
                self.assertEqual(sorted(plain), ["headline", "meaning", "next"])
                self.assertLess(len(plain["headline"]), 80)
                self.assertFalse([word for word in JARGON if re.search(r"\b%s\b" % word, plain["headline"].lower())])
                for text in plain.values():
                    self.assertNotIn(chr(0x2014), text)
                    self.assertTrue(text.strip().endswith((".", ")")) or text is plain["headline"])

    def test_ids_are_stable(self):
        for key, path, _side in self.files:
            name = os.path.basename(path)
            with open(path, encoding="utf-8") as handle:
                docs = sigma_yaml.load_all(handle.read())
            with self.subTest(key):
                self.assertTrue(name.startswith(key + "-"))
                for index, doc in enumerate(docs, start=1):
                    self.assertEqual(doc["id"], str(uuid.uuid5(uuid.NAMESPACE_URL,
                                                               "stillopen/hunt/%s/%d" % (name, index))))
                    self.assertEqual((doc["author"], doc["status"]), ("stillopen", "experimental"))

    def test_pack_files_match_pyyaml(self):
        yaml = pyyaml_or_skip(self)
        for key, path, _side in self.files:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            with self.subTest(key):
                self.assertEqual(sigma_yaml.load_all(text), [stringify_dates(d) for d in yaml.safe_load_all(text)])


class PySigmaTest(unittest.TestCase):
    def test_every_bundled_rule_passes_pysigma(self):
        try:
            from sigma.collection import SigmaCollection
        except ImportError:
            missing(self, "pySigma")
        texts = [spec["sigma_rule"] for spec in speclib.load_all(CHECKS_DIR).values()]
        for _key, path, _side in pack():
            with open(path, encoding="utf-8") as handle:
                texts.append(handle.read())
        collection = SigmaCollection.from_yaml("\n---\n".join(text.strip() for text in texts))
        collection.resolve_rule_references()
        self.assertEqual(len(collection.rules), sum(len(sigma_yaml.load_all(text)) for text in texts))


if __name__ == "__main__":
    unittest.main()
