import re
import unittest

import _path  # noqa: F401
from lib import trace


class StepTest(unittest.TestCase):
    def test_step_shape(self):
        made = trace.step("missing", "No check", searched=["a", "b"], mentions=[11, 3, 11])
        self.assertEqual(made, {"kind": "missing", "text": "No check", "location": None,
                                "searched": ["a", "b"], "mentions": [3, 11], "verdict": None, "event": None})

    def test_step_validation(self):
        with self.assertRaises(ValueError):
            trace.step("guess", "text")
        with self.assertRaises(ValueError):
            trace.step("flaw", "  ")
        with self.assertRaises(ValueError):
            trace.step("request", "text", verdict="maybe")


class MentionTest(unittest.TestCase):
    def test_python_comments_and_strings_do_not_count(self):
        source = ('"""Uses construct_event later."""\n'
                  "# stripe.Webhook.construct_event(payload)\n"
                  "event = stripe.Webhook.construct_event(payload, sig, key)\n"
                  "note = 'construct_event'\n")
        code = trace.python_code_text(source)
        self.assertEqual(trace.find_mentions(source, code, ["construct_event"]), [1, 2, 4])

    def test_python_code_text_keeps_lines(self):
        source = "a = 1  # one\nb = '''two\nthree'''\n"
        code = trace.python_code_text(source)
        self.assertEqual(code.count("\n"), source.count("\n"))
        self.assertNotIn("one", code)
        self.assertNotIn("three", code)

    def test_javascript_comment_mention(self):
        source = 'const c = createClient(u, k, {\n  // flowType: "pkce",\n  persist: true,\n});\n'
        self.assertEqual(trace.find_mentions(source, trace.js_code_text(source), ["flowType"]), [2])

    def test_regex_patterns(self):
        source = "-- alter table reports enable row level security;\nalter table other enable row level security;\n"
        blanked = "\nalter table other enable row level security;\n"
        pattern = re.compile(r"(?i)\breports\b.*enable\s+row\s+level\s+security")
        self.assertEqual(trace.find_mentions(source, blanked, [pattern]), [1])


if __name__ == "__main__":
    unittest.main()
