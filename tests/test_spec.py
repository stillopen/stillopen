import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from lib import spec as speclib

SAMPLE = """---
id: XYZ-001
title: Sample check
category: secrets
kinds: [code, probe]
severity: high
confidence: medium
cwe: [798]
asvs: [13.3.1]
applies_to: [any]
should: It should be safe.
actually: It is not safe.
impact: Bad things.
passed_note: Nothing found.
broken_step: 2
headline: Something is open
risk: Anyone can use it.
fix_prompt: Fix {check_id} in {path} at line {line}.
---

## What it is

First line
continues here.

Second paragraph.

## Exploit path

1. Step one.
2. Step two.

## How it is detected

The lexer reads it.

## Evidence required

File and line.

## Fix

Do the safe thing.

```diff
-bad
+good
```

## Detection

### Log signals

- Signal one.
- Signal two.

```yaml
title: Sample
## not a heading inside a fence
detection:
    condition: selection
```

## References

- CWE-798: https://cwe.mitre.org/data/definitions/798.html
"""


class SpecTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def write(self, name, text):
        path = os.path.join(self.folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_parses_every_section(self):
        spec = speclib.load_spec(self.write("XYZ-001.md", SAMPLE))
        self.assertEqual(spec["summary"], "First line continues here.\n\nSecond paragraph.")
        self.assertEqual(spec["exploit_path"], ["Step one.", "Step two."])
        self.assertEqual(spec["broken_step"], 2)
        self.assertEqual(spec["fix_explanation"], "Do the safe thing.")
        self.assertEqual(spec["fix_diff"], "-bad\n+good")
        self.assertEqual(spec["log_signals"], ["Signal one.", "Signal two."])
        self.assertIn("## not a heading inside a fence", spec["sigma_rule"])
        self.assertEqual(spec["references"],
                         ["CWE-798: https://cwe.mitre.org/data/definitions/798.html"])

    def test_rejects_problems(self):
        cases = {
            "id mismatch": ("ABC-001.md", SAMPLE),
            "bad severity": ("XYZ-001.md", SAMPLE.replace("severity: high", "severity: severe")),
            "broken step out of range": ("XYZ-001.md", SAMPLE.replace("broken_step: 2", "broken_step: 3")),
            "missing section": ("XYZ-001.md", SAMPLE.replace("## Evidence required", "## Evidence")),
            "bad asvs": ("XYZ-001.md", SAMPLE.replace("asvs: [13.3.1]", "asvs: [V13]")),
            "no sigma": ("XYZ-001.md", SAMPLE.replace("```yaml", "```text")),
            "no headline": ("XYZ-001.md", SAMPLE.replace("headline: Something is open\n", "")),
            "unknown placeholder": ("XYZ-001.md", SAMPLE.replace("at line {line}", "for {user}")),
        }
        for label, (name, text) in cases.items():
            with self.subTest(label):
                with self.assertRaises(ValueError):
                    speclib.load_spec(self.write(name, text))

    def test_load_all_orders_by_id(self):
        self.write("XYZ-001.md", SAMPLE)
        self.write("XYZ-000.md", SAMPLE.replace("XYZ-001", "XYZ-000"))
        self.write("notes.txt", "ignored")
        self.assertEqual(list(speclib.load_all(self.folder)), ["XYZ-000", "XYZ-001"])


if __name__ == "__main__":
    unittest.main()
