import time
import unittest

import _path  # noqa: F401
from _path import CHECKS_DIR
from lib import sigma, sigma_yaml
from lib import spec as speclib


def match(detection, event, placeholders=None):
    return sigma.compile_detection(detection, placeholders).match(event)


def sel(body, condition="selection"):
    return {"selection": body, "condition": condition}


class ValueTest(unittest.TestCase):
    def test_and_across_fields_or_across_values(self):
        detection = sel({"method": "POST", "path": ["/a", "/b"]})
        self.assertTrue(match(detection, {"method": "post", "path": "/b"}))
        self.assertFalse(match(detection, {"method": "GET", "path": "/b"}))
        self.assertFalse(match(detection, {"method": "POST", "path": "/c"}))
        self.assertFalse(match(detection, {"path": "/a"}))

    def test_list_of_maps_is_or(self):
        detection = sel([{"path": "/token", "status": 400}, {"path": "/verify"}])
        self.assertTrue(match(detection, {"path": "/token", "status": "400"}))
        self.assertTrue(match(detection, {"path": "/verify"}))
        self.assertFalse(match(detection, {"path": "/token", "status": 200}))

    def test_wildcards_and_escapes(self):
        self.assertTrue(match(sel({"p": "/api/*/admin"}), {"p": "/API/v1/Admin"}))
        self.assertTrue(match(sel({"p": "file?.txt"}), {"p": "file1.txt"}))
        self.assertFalse(match(sel({"p": "file?.txt"}), {"p": "file12.txt"}))
        self.assertTrue(match(sel({"p": "a\\*b"}), {"p": "a*b"}))
        self.assertFalse(match(sel({"p": "a\\*b"}), {"p": "axxb"}))
        self.assertTrue(match(sel({"p": "C:\\temp"}), {"p": "c:\\TEMP"}))

    def test_wildcards_cannot_hang(self):
        started = time.monotonic()
        self.assertFalse(match(sel({"ua": "*a*a*a*a*a*a*b"}), {"ua": "a" * 5000}))
        self.assertTrue(match(sel({"ua": "*a?c*e"}), {"ua": "xxabcxxe"}))
        self.assertLess(time.monotonic() - started, 1.0)

    def test_regexes_read_at_most_8_kb_of_a_value(self):
        self.assertTrue(match(sel({"q|re": "^a+z"}), {"q": "a" * 8000 + "z"}))
        self.assertFalse(match(sel({"q|re": "z$"}), {"q": "a" * 9000 + "z"}))

    def test_escapes_survive_the_added_wildcards(self):
        self.assertTrue(match(sel({"p|contains": "..\\"}), {"p": "x..\\y"}))
        self.assertFalse(match(sel({"p|contains": "..\\"}), {"p": "x..*y"}))
        self.assertTrue(match(sel({"p|startswith": "a\\*"}), {"p": "a*b"}))
        self.assertFalse(match(sel({"p|startswith": "a\\*"}), {"p": "ab"}))

    def test_empty_values(self):
        self.assertTrue(match(sel({"referer": ""}), {"referer": ""}))
        self.assertFalse(match(sel({"referer": ""}), {"referer": "x"}))
        self.assertFalse(match(sel({"referer": ""}, "not selection"), {"referer": ""}))

    def test_string_modifiers(self):
        self.assertTrue(match(sel({"ua|contains": "SQLMap"}), {"ua": "sqlmap/1.7"}))
        self.assertTrue(match(sel({"p|startswith": "/admin"}), {"p": "/Admin/users"}))
        self.assertTrue(match(sel({"p|endswith": "/webhooks/stripe"}), {"p": "/api/webhooks/stripe"}))
        self.assertFalse(match(sel({"p|endswith": "/webhooks/stripe"}), {"p": "/webhooks/stripe/x"}))
        self.assertTrue(match(sel({"p|contains": "a*c"}), {"p": "xxabbcxx"}))
        self.assertFalse(match(sel({"p|contains|cased": "Admin"}), {"p": "/admin"}))
        self.assertTrue(match(sel({"p|cased": "Admin"}), {"p": "Admin"}))

    def test_numbers_and_comparisons(self):
        self.assertTrue(match(sel({"status": 200}), {"status": "200"}))
        self.assertTrue(match(sel({"status": "200"}), {"status": 200}))
        self.assertTrue(match(sel({"status|gte": 400}), {"status": 404}))
        self.assertFalse(match(sel({"status|gte": 400}), {"status": 399}))
        self.assertTrue(match(sel({"status|lt": 500}), {"status": "499"}))
        self.assertFalse(match(sel({"status|gt": 1}), {"status": "n/a"}))
        self.assertTrue(match(sel({"live": True}), {"live": True}))
        with self.assertRaises(sigma.RuleError):
            sigma.compile_detection(sel({"status|gt": "x"}))

    def test_list_fields_and_nested_lookup(self):
        self.assertTrue(match(sel({"price_id": "price_b"}), {"price_id": ["price_a", "price_b"]}))
        self.assertTrue(match(sel({"request.method": "GET"}), {"request": {"method": "GET"}}))
        self.assertTrue(match(sel({"user.plan": "free"}), {"user": [{"plan": "free"}]}))

    def test_null_and_exists(self):
        self.assertTrue(match(sel({"referer": None}), {}))
        self.assertTrue(match(sel({"referer": None}), {"referer": ""}))
        self.assertFalse(match(sel({"referer": None}), {"referer": "x"}))
        self.assertTrue(match(sel({"table|exists": True}), {"table": "profiles"}))
        self.assertTrue(match(sel({"table|exists": False}), {}))
        self.assertFalse(match(sel({"table|exists": True}), {}))
        with self.assertRaises(sigma.RuleError):
            sigma.compile_detection(sel({"table|exists": "yes"}))

    def test_exists_is_presence_whatever_the_value(self):
        """The Sigma modifiers appendix: exists "only verifies the presence of a field, not its value, be it empty or
        null"."""
        for value in (None, "", [], "x", {"a": 1}):
            with self.subTest(value=value):
                self.assertTrue(match(sel({"table|exists": True}), {"table": value}))
                self.assertFalse(match(sel({"table|exists": False}), {"table": value}))
        self.assertTrue(match(sel({"user.plan|exists": True}), {"user": {"plan": None}}), "a nested null is there")
        self.assertTrue(match(sel({"user.plan|exists": False}), {"user": {}}))
        self.assertTrue(match(sel({"user.plan|exists": False}), {"user": None}))

    def test_cidr(self):
        self.assertTrue(match(sel({"ip|cidr": "198.51.100.0/24"}), {"ip": "198.51.100.23"}))
        self.assertFalse(match(sel({"ip|cidr": "198.51.100.0/24"}), {"ip": "203.0.113.5"}))
        self.assertTrue(match(sel({"ip|cidr": "2001:db8::/32"}), {"ip": "2001:db8::1"}))
        self.assertFalse(match(sel({"ip|cidr": "2001:db8::/32"}), {"ip": "not-an-ip"}))
        self.assertTrue(match(sel({"ip|cidr": "198.51.100.0/24"}), {"ip": "::ffff:198.51.100.7"}))
        self.assertTrue(match(sel({"ip|cidr": "198.51.100.0/24"}), {"ip": "198.51.100.7:443"}))
        self.assertTrue(match(sel({"ip|cidr": "2001:db8::/32"}), {"ip": "[2001:db8::1]:443"}))
        self.assertFalse(match(sel({"ip|cidr": "2001:db8::/32"}), {"ip": "198.51.100.7"}))
        with self.assertRaises(sigma.RuleError):
            sigma.compile_detection(sel({"ip|cidr": "300.1.1.0/24"}))

    def test_regex(self):
        self.assertTrue(match(sel({"q|re": "union\\s+select"}), {"q": "id=1 union  select"}))
        self.assertFalse(match(sel({"q|re": "UNION"}), {"q": "union"}))
        self.assertTrue(match(sel({"q|re|i": "UNION"}), {"q": "union"}))
        with self.assertRaises(sigma.RuleError):
            sigma.compile_detection(sel({"q|re": "("}))
        with self.assertRaises(sigma.RuleError):
            sigma.compile_detection(sel({"q|i": "x"}))

    def test_all(self):
        detection = sel({"q|contains|all": ["union", "select"]})
        self.assertTrue(match(detection, {"q": "UNION ALL SELECT"}))
        self.assertFalse(match(detection, {"q": "union"}))

    def test_expand(self):
        detection = sel({"ip|expand": "%servers%"}, "not selection")
        self.assertTrue(match(detection, {"ip": "203.0.113.9"}, {"servers": ["198.51.100.0/24", "192.0.2.1"]}))
        self.assertFalse(match(detection, {"ip": "198.51.100.7"}, {"servers": ["198.51.100.0/24", "192.0.2.1"]}))
        self.assertFalse(match(detection, {"ip": "192.0.2.1"}, {"servers": ["198.51.100.0/24", "192.0.2.1"]}))
        with self.assertRaises(sigma.MissingPlaceholder) as caught:
            sigma.compile_detection(sel({"ip|expand": "%servers%", "h|expand": "%hosts%"}), {"hosts": []})
        self.assertEqual(caught.exception.names, ["hosts", "servers"])
        with self.assertRaises(sigma.RuleError):
            sigma.compile_detection(sel({"ip|expand": "pre%servers%"}), {"servers": ["x"]})

    def test_keywords_search_the_raw_text(self):
        detection = {"keywords": ["sqlmap", "nikto"], "condition": "keywords"}
        self.assertTrue(match(detection, {"_raw": "GET / HTTP/1.1 Nikto/2.5"}))
        self.assertFalse(match(detection, {"_raw": "GET / curl"}))

    def test_unsupported_modifiers(self):
        for key in ("cmd|windash", "cmd|base64offset|contains", "cmd|fieldref"):
            with self.subTest(key):
                with self.assertRaises(sigma.RuleError) as caught:
                    sigma.compile_detection(sel({key: "x"}))
                self.assertIn("unsupported modifier", str(caught.exception))

    def test_fields_and_placeholders_are_reported(self):
        compiled = sigma.compile_detection(
            {"selection": {"method": "POST", "path|endswith": "/x"}, "filter": {"ip|expand": "%servers%"},
             "condition": "selection and not filter"}, {"servers": ["192.0.2.1"]})
        self.assertEqual(compiled.fields, ("ip", "method", "path"))
        self.assertEqual(compiled.placeholders, ("servers",))


class ConditionTest(unittest.TestCase):
    DET = {"a": {"x": 1}, "b": {"y": 1}, "c": {"z": 1}, "sel_one": {"p": 1}, "sel_two": {"q": 1},
           "_hidden": {"h": 1}}

    def check(self, condition, event):
        detection = dict(self.DET, condition=condition)
        return match(detection, event)

    def test_precedence(self):
        self.assertTrue(self.check("a or b and c", {"x": 1}))
        self.assertFalse(self.check("(a or b) and c", {"x": 1}))
        self.assertTrue(self.check("not a and b", {"y": 1}))
        self.assertFalse(self.check("not (a or b)", {"y": 1}))

    def test_of_patterns(self):
        self.assertTrue(self.check("1 of sel_*", {"q": 1}))
        self.assertFalse(self.check("all of sel_*", {"q": 1}))
        self.assertTrue(self.check("all of sel_*", {"p": 1, "q": 1}))
        self.assertTrue(self.check("1 of them", {"z": 1}))
        self.assertFalse(self.check("1 of them", {"h": 1}))
        self.assertTrue(self.check("any of sel_*", {"p": 1}))

    def test_errors(self):
        for condition, words in (("a and d", "unknown search identifier d"), ("1 of nope*", "matches no"),
                                 ("a b", "unexpected b"), ("(a", "too early"), ("a and", "too early"),
                                 ("2 of sel_*", "unexpected 2")):
            with self.subTest(condition):
                with self.assertRaises(sigma.RuleError) as caught:
                    self.check(condition, {})
                self.assertIn(words, str(caught.exception))


class RuleShapeTest(unittest.TestCase):
    BASE = {"title": "t", "logsource": {"product": "supabase"},
            "detection": {"selection": {"a": 1}, "condition": "selection"}}

    def test_malformed_rules(self):
        cases = (
            ({"title": ""}, "title"),
            ({"logsource": {}}, "logsource"),
            ({"detection": {"selection": {"a": 1}, "condition": ["selection"]}}, "list"),
            ({"detection": {"selection": {"a": 1}, "timeframe": "5m", "condition": "selection"}}, "timeframe"),
            ({"level": "severe"}, "level"),
        )
        for change, words in cases:
            with self.subTest(words):
                with self.assertRaises(sigma.RuleError) as caught:
                    sigma.compile_rule(dict(self.BASE, **change))
                self.assertIn(words, str(caught.exception))

    def test_level_defaults_to_medium(self):
        self.assertEqual(sigma.level_of(self.BASE), "medium")

    def test_every_check_rule_compiles(self):
        for check_id, spec in speclib.load_all(CHECKS_DIR).items():
            for doc in sigma_yaml.load_all(spec["sigma_rule"]):
                if "detection" not in doc:
                    continue
                with self.subTest(check_id):
                    try:
                        sigma.compile_rule(doc)
                    except sigma.MissingPlaceholder as exc:
                        sigma.compile_rule(doc, {name: ["192.0.2.1"] for name in exc.names})


if __name__ == "__main__":
    unittest.main()
