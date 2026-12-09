import datetime
import os
import unittest

import _path  # noqa: F401
from _path import CHECKS_DIR
from lib import sigma_yaml
from lib import spec as speclib

RULE = """\
title: Stripe webhook endpoint called from outside Stripe
id: 9ea4e487-ba25-588b-8cb2-5044de085566
status: experimental
description: Detects POST requests to the webhook endpoint
    from addresses that are not on the published list.
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-method: POST
        cs-uri-stem|endswith: '/webhooks/stripe'
    filter_stripe:
        c-ip|expand: '%stripe_webhook_ips%'
    condition: selection and not filter_stripe   # the whole point
falsepositives:
    - Local testing with the Stripe CLI
level: high
"""

MULTI = """\
---
title: Correlation
name: outer
correlation:
    type: event_count
    rules:
        - inner
    group-by:
        - client_ip
    timespan: 10m
    condition:
        gte: 20
---
title: Inner
name: inner
logsource:
    product: supabase
detection:
    selection:
        status|gte: 400
    condition: selection
"""


def pyyaml_or_skip(test):
    try:
        import yaml
    except ImportError:
        missing(test, "PyYAML")
    return yaml


def missing(test, tool):
    """Skip a test that needs a development tool, unless CI said the tool must be there."""
    if os.environ.get("STILLOPEN_REQUIRE_PYSIGMA"):
        test.fail("%s is not installed, and STILLOPEN_REQUIRE_PYSIGMA says it must be" % tool)
    test.skipTest("%s is not installed (CI installs it)" % tool)


def stringify_dates(value):
    if isinstance(value, (datetime.date, datetime.datetime)):
        return value.isoformat()
    if isinstance(value, list):
        return [stringify_dates(item) for item in value]
    if isinstance(value, dict):
        return {key: stringify_dates(item) for key, item in value.items()}
    return value


class ParseTest(unittest.TestCase):
    def test_a_full_rule(self):
        doc = sigma_yaml.load(RULE)
        self.assertEqual(doc["title"], "Stripe webhook endpoint called from outside Stripe")
        self.assertEqual(doc["description"],
                         "Detects POST requests to the webhook endpoint from addresses that are not on the published list.")
        self.assertEqual(doc["tags"], ["attack.initial-access", "attack.t1190"])
        self.assertEqual(doc["detection"]["selection"], {"cs-method": "POST", "cs-uri-stem|endswith": "/webhooks/stripe"})
        self.assertEqual(doc["detection"]["condition"], "selection and not filter_stripe")
        self.assertEqual(doc["falsepositives"], ["Local testing with the Stripe CLI"])

    def test_multi_document(self):
        docs = sigma_yaml.load_all(MULTI)
        self.assertEqual([doc["name"] for doc in docs], ["outer", "inner"])
        self.assertEqual(docs[0]["correlation"]["condition"], {"gte": 20})
        self.assertEqual(docs[1]["detection"]["selection"], {"status|gte": 400})
        with self.assertRaises(sigma_yaml.YamlError):
            sigma_yaml.load(MULTI)

    def test_lists_of_maps_and_nested_lists(self):
        doc = sigma_yaml.load(
            "selection:\n"
            "    - path: /token\n"
            "      grant_type: password\n"
            "    - path: /verify\n"
            "keys:\n"
            "- a\n"
            "-\n"
            "    - b\n"
            "    - c\n"
            "- - d\n"
            "  - e\n")
        self.assertEqual(doc["selection"], [{"path": "/token", "grant_type": "password"}, {"path": "/verify"}])
        self.assertEqual(doc["keys"], ["a", ["b", "c"], ["d", "e"]])

    def test_scalars(self):
        doc = sigma_yaml.load(
            "a: 200\nb: '200'\nc: true\nd: yes\ne: ~\nf:\ng: 1.5\nh: -3\ni: \"x\"\nj: 012\nk: 1e5\nl: 2026-12-04\n")
        self.assertEqual(doc, {"a": 200, "b": "200", "c": True, "d": True, "e": None, "f": None, "g": 1.5,
                               "h": -3, "i": "x", "j": "012", "k": "1e5", "l": "2026-12-04"})

    def test_quotes_and_comments(self):
        doc = sigma_yaml.load(
            "a: 'it''s # not a comment'\n"
            "b: \"tab\\there \\x41 \\\"q\\\"\"\n"
            "c: '*.vercel.app'\n"
            "d: a#b   # trailing comment\n"
            "'e f': 1\n")
        self.assertEqual(doc, {"a": "it's # not a comment", "b": "tab\there A \"q\"", "c": "*.vercel.app",
                               "d": "a#b", "e f": 1})

    def test_block_scalars(self):
        doc = sigma_yaml.load("a: |\n    line one\n    line two\nb: >-\n    folded\n    text\n\n    para\nc: 1\n")
        self.assertEqual(doc, {"a": "line one\nline two\n", "b": "folded text\npara", "c": 1})

    def test_flow_lists(self):
        doc = sigma_yaml.load("a: [one, 'two, three', 4]\nb: []\n")
        self.assertEqual(doc, {"a": ["one", "two, three", 4], "b": []})

    def test_refusals_carry_the_line(self):
        cases = {
            "a: 1\nb: &anchor 2\n": (2, "anchors"),
            "a: 1\nb: *x\n": (2, "aliases"),
            "a: !!str 1\n": (1, "tags"),
            "a:\n  b: {c: 1}\n": (2, "flow mappings"),
            "a:\n\tb: 1\n": (2, "tabs"),
            "a: 1\na: 2\n": (2, "duplicate key"),
            "a: 1\n   b: 2\n": (1, "': '"),
            "a:\n  b: 1\n c: 2\n": (3, "indentation"),
            "a: x: y\n": (1, "': '"),
            "a: 'open\n": (1, "same line"),
            "a: [b, [c]]\n": (1, "nested"),
            "a: 1\nb: \"\\U00110000\"\n": (2, "out of range"),
        }
        for text, (line, words) in cases.items():
            with self.subTest(text=text):
                with self.assertRaises(sigma_yaml.YamlError) as caught:
                    sigma_yaml.load(text)
                self.assertEqual(caught.exception.line, line)
                self.assertIn(words, str(caught.exception))

    def test_every_check_rule_parses(self):
        for check_id, spec in speclib.load_all(CHECKS_DIR).items():
            with self.subTest(check_id):
                docs = sigma_yaml.load_all(spec["sigma_rule"])
                self.assertTrue(docs)
                for doc in docs:
                    self.assertTrue("detection" in doc or "correlation" in doc)
                    self.assertIn(doc["level"], ("informational", "low", "medium", "high", "critical"))


class PyYamlAgreementTest(unittest.TestCase):
    def assert_same(self, text):
        yaml = pyyaml_or_skip(self)
        self.assertEqual(sigma_yaml.load_all(text), [stringify_dates(d) for d in yaml.safe_load_all(text) if d is not None])

    def test_samples_match_pyyaml(self):
        for text in (RULE, MULTI, "a: |\n    x\n    y\nb: >-\n    f\n    g\n\n    h\nc: [1, 'two']\n",
                     "a: 200\nb: '200'\nc: true\nd: yes\ne: ~\ng: 1.5\nh: -3\nk: 1e5\nl: 2026-12-04\n"):
            with self.subTest(text[:30]):
                self.assert_same(text)

    def test_check_rules_match_pyyaml(self):
        for check_id, spec in speclib.load_all(CHECKS_DIR).items():
            with self.subTest(check_id):
                self.assert_same(spec["sigma_rule"])


if __name__ == "__main__":
    unittest.main()
