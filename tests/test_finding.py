import json
import unittest

import _path  # noqa: F401
from _path import SKILL
from lib import finding, schema_check, trace
import plant

SPEC = {
    "id": "XYZ-001", "title": "Sample", "category": "secrets", "kinds": ["code"],
    "severity": "high", "confidence": "high", "cwe": [798], "asvs": ["13.3.1"],
    "should": "Safe.", "actually": "Unsafe.", "impact": "Bad.", "passed_note": "Fine.",
    "exploit_path": ["One.", "Two."], "broken_step": 2, "fix_explanation": "Fix it.",
    "fix_diff": "-a\n+b", "log_signals": ["Signal."], "sigma_rule": "title: x",
    "references": ["https://example.org/"],
    "headline": "Something is open", "risk": "Anyone can use it.",
    "fix_prompt": "Fix {check_id} in {path} at line {line}.",
}

with open(SKILL + "/schema/findings.schema.json", encoding="utf-8") as handle:
    SCHEMA = json.load(handle)


class PlainLayerTest(unittest.TestCase):
    def test_plain_fields_and_prompt_placeholders(self):
        made = finding.make_finding(SPEC, [finding.location("file", "lib/a.ts", 7, "x", 7)], "code")
        self.assertEqual((made["headline"], made["risk"]), ("Something is open", "Anyone can use it."))
        self.assertEqual(made["fix_prompt"], "Fix XYZ-001 in lib/a.ts at line 7.")
        self.assertFalse(made["confirmed_live"])
        self.assertEqual(schema_check.validate_def(made, SCHEMA, "finding"), [])

    def test_default_trace_is_one_flaw_per_location(self):
        locs = [finding.location("file", "a.ts", 1, "x", 1), finding.location("file", "b.ts", 2, "y", 2)]
        made = finding.make_finding(SPEC, locs, "code")
        self.assertEqual([(s["kind"], s["text"], s["location"]["path"]) for s in made["trace"]],
                         [("flaw", "Unsafe.", "a.ts"), ("flaw", "Unsafe.", "b.ts")])

    def test_explicit_trace_and_overrides(self):
        loc = finding.location("config", "supabase: x", 1, "x", 1)
        steps = [trace.step("setting", "A setting", loc), trace.step("impact", "Bad things")]
        made = finding.make_finding(SPEC, [loc], "code", trace_steps=steps, confirmed_live=True,
                                    headline="Specific", fix_prompt="Do {check_id}")
        self.assertEqual([s["kind"] for s in made["trace"]], ["setting", "impact"])
        self.assertEqual((made["headline"], made["fix_prompt"], made["confirmed_live"]),
                         ("Specific", "Do XYZ-001", True))
        with self.assertRaises(ValueError):
            finding.make_finding(SPEC, [loc], "code", trace_steps=[])

    def test_trace_text_is_redacted(self):
        secret = plant.PLANTS["__PLANT_STRIPE_SECRET__"]
        made = finding.make_finding(SPEC, [finding.location("file", "a.ts", 1, "x", 1)], "code",
                                    trace_steps=[trace.step("flaw", "Key " + secret)])
        self.assertNotIn(secret, json.dumps(made))

    def test_headline_length_is_capped(self):
        made = finding.make_finding(SPEC, [finding.location("file", "a.ts", 1, "x", 1)], "code",
                                    headline="This headline is far too long " * 3)
        self.assertTrue(schema_check.validate_def(made, SCHEMA, "finding"))


class FindingTest(unittest.TestCase):
    def test_file_location_and_redaction(self):
        secret = plant.PLANTS["__PLANT_STRIPE_SECRET__"]
        text = "a\nb\nkey = '%s'\nd\ne\nf\ng" % secret
        loc = finding.file_location("x.ts", text, 3)
        self.assertEqual(loc["snippet_start"], 1)
        self.assertEqual(loc["snippet"].count("\n"), 5)
        self.assertNotIn(secret, loc["snippet"])

    def test_ids_are_stable_and_keyed(self):
        loc = finding.location("file", "a.ts", 3, "x", 3)
        one = finding.make_finding(SPEC, [loc], "code")
        two = finding.make_finding(SPEC, [loc], "code")
        three = finding.make_finding(SPEC, [loc], "code", key="other")
        self.assertEqual(one["id"], two["id"])
        self.assertNotEqual(one["id"], three["id"])
        self.assertRegex(one["id"], r"^XYZ-001-[0-9a-f]{8}$")

    def test_overrides_and_validation(self):
        loc = finding.location("file", "a.ts", 3, "x", 3)
        made = finding.make_finding(SPEC, [loc], "code", actually="Specific.", severity="critical")
        self.assertEqual((made["actually"], made["severity"]), ("Specific.", "critical"))
        self.assertEqual(schema_check.validate_def(made, SCHEMA, "finding"), [])
        with self.assertRaises(ValueError):
            finding.make_finding(SPEC, [loc], "probe")
        with self.assertRaises(ValueError):
            finding.make_finding(SPEC, [loc], "code", colour="red")
        with self.assertRaises(ValueError):
            finding.make_finding(SPEC, [], "code")

    def test_sort_order(self):
        def made(severity, path, line):
            return finding.make_finding(SPEC, [finding.location("file", path, line, "x", 1)], "code",
                                        severity=severity, key=path + str(line))
        items = [made("low", "a.ts", 1), made("critical", "b.ts", 9), made("critical", "b.ts", 2)]
        ordered = finding.sort_findings(items)
        self.assertEqual([(f["severity"], f["files"][0]["line"]) for f in ordered],
                         [("critical", 2), ("critical", 9), ("low", 1)])

    def test_result_invariants(self):
        loc = finding.location("file", "a.ts", 3, "x", 3)
        made = finding.make_finding(SPEC, [loc], "code")
        self.assertEqual(finding.from_findings("XYZ-001", [], "ok")["outcome"], "passed")
        self.assertEqual(finding.from_findings("XYZ-001", [made], "ok")["outcome"], "failed")
        with self.assertRaises(ValueError):
            finding.result("XYZ-001", "passed", "", [made])
        with self.assertRaises(ValueError):
            finding.result("XYZ-001", "failed", "", [])
        frag = finding.fragment("run_checks", [finding.result("XYZ-001", "passed", "ok")], {})
        self.assertEqual(schema_check.validate_def(frag, SCHEMA, "fragment"), [])


class SchemaCheckTest(unittest.TestCase):
    def test_reports_paths(self):
        errors = schema_check.validate_def({"source": "disk", "path": "", "line": "3",
                                            "snippet": "", "snippet_start": 1, "extra": 1},
                                           SCHEMA, "location")
        joined = "\n".join(errors)
        for fragment in ("$.source", "$.path", "$.line", "$.extra"):
            self.assertIn(fragment, joined)

    def test_types_and_patterns(self):
        self.assertEqual(schema_check.validate(True, {"type": "integer"}), ["$: expected integer"])
        self.assertEqual(schema_check.validate("ab", {"type": "string", "pattern": "^a"}), [])
        self.assertTrue(schema_check.validate([], {"type": "array", "minItems": 1}))
        with self.assertRaises(ValueError):
            schema_check.validate(1, {"$ref": "other.json"})

    def test_any_of_and_max_length(self):
        either = {"anyOf": [{"type": "integer"}, {"type": "null"}]}
        self.assertEqual(schema_check.validate(None, either), [])
        self.assertEqual(schema_check.validate(3, either), [])
        self.assertTrue(schema_check.validate("3", either))
        self.assertTrue(schema_check.validate("abcd", {"type": "string", "maxLength": 3}))


if __name__ == "__main__":
    unittest.main()
