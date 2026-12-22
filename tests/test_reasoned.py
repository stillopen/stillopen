import copy
import os
import unittest

import _path  # noqa: F401
from _path import DEMO
from fixtures import TempProject, demo_app, specs, steps
from lib import jsonio
import reasoned

NOTES = jsonio.load(os.path.join(DEMO, "reasoning", "vulnerable.notes.json"))
ROUTE = "app/api/dashboard/route.ts"
CARD = "components/ForecastCard.tsx"


class DemoNotesTest(unittest.TestCase):
    def test_vulnerable_notes_become_a_finding_with_real_snippets(self):
        fragment = reasoned.build(demo_app("vulnerable"), NOTES, specs())
        result = next(check for check in fragment["checks"] if check["id"] == "PW-001")
        self.assertEqual((result["id"], result["outcome"]), ("PW-001", "failed"))
        made = result["findings"][0]
        self.assertEqual(made["kind"], "reasoning")
        self.assertEqual([(f["path"], f["line"]) for f in made["files"]],
                         [("app/api/dashboard/route.ts", 19), ("components/ForecastCard.tsx", 10)])
        self.assertIn("forecast: latest?.body", made["files"][0]["snippet"])

    def test_plain_fields_and_trace(self):
        made = next(check for check in reasoned.build(demo_app("vulnerable"), NOTES, specs())["checks"]
                    if check["id"] == "PW-001")["findings"][0]
        self.assertEqual(made["headline"], "Free users can read the Pro forecast")
        self.assertTrue(made["fix_prompt"].startswith("Fix PW-001: in app/api/dashboard/route.ts,"))
        self.assertEqual(steps(made), [("entry", ROUTE, 7), ("flaw", ROUTE, 19), ("missing", None, None),
                                       ("flaw", CARD, 10), ("impact", None, None)])
        self.assertEqual(made["trace"][2]["searched"], ['user.plan === "pro"', "requirePro()"])

    def test_activity_event(self):
        fragment = reasoned.build(demo_app("vulnerable"), NOTES, specs())
        events = fragment["meta"]["activity"]
        self.assertEqual([(e["action"], e["check_id"], e["status"]) for e in events],
                         [("notes.verify", check, "failed") for check in ("PRIV-006", "PRIV-007", "PW-001", "PW-012")])
        pw_001 = next(e for e in events if e["check_id"] == "PW-001")
        self.assertEqual(pw_001["text"], "PW-001 traced: 5 cited lines verified against the source")

    def test_trace_lines_are_verified(self):
        notes = copy.deepcopy(NOTES)
        notes["notes"][0]["trace"][1]["line"] = 18
        with self.assertRaises(ValueError) as caught:
            reasoned.build(demo_app("vulnerable"), notes, specs())
        self.assertIn("does not contain", str(caught.exception))

    def test_trace_step_validation(self):
        for bad in ({"kind": "guess", "text": "x"}, {"kind": "flaw", "text": "x", "colour": "red"},
                    {"kind": "flaw", "text": "x", "path": "../etc/passwd", "line": 1, "expect": "root"}):
            notes = copy.deepcopy(NOTES)
            notes["notes"][0]["trace"] = [bad]
            with self.subTest(bad):
                with self.assertRaises(ValueError):
                    reasoned.build(demo_app("vulnerable"), notes, specs())

    def test_fixed_notes_pass(self):
        notes = jsonio.load(os.path.join(DEMO, "reasoning", "fixed.notes.json"))
        result = reasoned.build(demo_app("fixed"), notes, specs())["checks"][0]
        self.assertEqual(result["outcome"], "passed")


class RejectionTest(unittest.TestCase):
    def rejected(self, mutate):
        notes = copy.deepcopy(NOTES)
        mutate(notes["notes"][0])
        with self.assertRaises(ValueError) as caught:
            reasoned.build(demo_app("vulnerable"), notes, specs())
        return str(caught.exception)

    def test_line_must_contain_the_quoted_text(self):
        def move(note):
            note["files"][0]["line"] = 18
        self.assertIn("does not contain", self.rejected(move))

    def test_the_rejection_never_repeats_a_secret(self):
        secret = "correct horse " + "battery staple"

        def quote(note):
            note["files"][0]["expect"] = 'DB_PASSWORD="%s"' % secret
        message = self.rejected(quote)
        self.assertIn("does not contain", message)
        self.assertTrue(secret not in message, "the quoted secret was repeated")

    def test_paths_must_stay_inside_the_project(self):
        for bad in ("../outside.ts", "/etc/passwd", "C:/Windows/win.ini", ""):
            def point(note, bad=bad):
                note["files"][0]["path"] = bad
            with self.subTest(bad):
                self.assertIn("note 1", self.rejected(point))

    def test_missing_line_and_unknown_keys(self):
        def far(note):
            note["files"][0]["line"] = 999
        self.assertIn("has no line", self.rejected(far))

        def extra(note):
            note["score"] = 10
        self.assertIn("unknown keys", self.rejected(extra))

    def test_only_reasoning_checks(self):
        def wrong(note):
            note["check_id"] = "SEC-001"
        self.assertIn("not a reasoning check", self.rejected(wrong))

    def test_a_note_needs_its_story(self):
        def bare(note):
            del note["actually"]
        self.assertIn("needs actually", self.rejected(bare))

    def test_crlf_sources(self):
        with TempProject({"a.ts": ""}) as root:
            with open(os.path.join(root, "a.ts"), "w", encoding="utf-8", newline="") as handle:
                handle.write("one\r\nreturn premium\r\n")
            note = copy.deepcopy(NOTES["notes"][0])
            note["files"] = [{"path": "a.ts", "line": 2, "expect": "return premium"}]
            del note["trace"]
            made = reasoned.note_finding(root, note, specs())
            self.assertEqual(made["files"][0]["snippet"], "one\nreturn premium")


if __name__ == "__main__":
    unittest.main()
