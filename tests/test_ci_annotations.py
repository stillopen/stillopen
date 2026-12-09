import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

import _path  # noqa: F401
from _path import ROOT

sys.path.insert(0, os.path.join(ROOT, "tools"))
import ci_annotations  # noqa: E402

FAILING = '''import unittest


class Demo(unittest.TestCase):
    def test_passes(self):
        self.assertTrue(True)

    def test_fails(self):
        self.assertEqual(1, 2, "counts differ")

    def test_errors(self):
        raise KeyError("missing: key, here")
'''


class CiAnnotationsTest(unittest.TestCase):
    def test_each_failure_becomes_an_error_annotation(self):
        with tempfile.TemporaryDirectory() as work:
            with open(os.path.join(work, "test_demo.py"), "w", encoding="utf-8") as handle:
                handle.write(FAILING)
            run = subprocess.run([sys.executable, "-m", "unittest", "test_demo"], cwd=work, capture_output=True,
                                 text=True)
            report = os.path.join(work, "out.txt")
            with open(report, "w", encoding="utf-8") as handle:
                handle.write(run.stdout + run.stderr)
            out = io.StringIO()
            with redirect_stdout(out):
                ci_annotations.main([report])
        lines = out.getvalue().splitlines()
        errors = [line for line in lines if line.startswith("::error ")]
        self.assertEqual(len(errors), 2)
        joined = "\n".join(errors)
        self.assertIn("title=FAIL test_fails", joined)
        self.assertIn("title=ERROR test_errors", joined)
        self.assertIn("counts differ", joined)
        self.assertIn("KeyError: 'missing: key, here'", joined, "the message keeps its text, escaping only newlines")
        self.assertNotIn("\n", errors[0].split("::", 2)[2].replace("%0A", ""))
        self.assertTrue(lines[-1].startswith("::notice title=Test summary::"))
        self.assertIn("FAILED (failures=1, errors=1)", lines[-1])

    def test_escaping(self):
        self.assertEqual(ci_annotations.escape("a%b\nc"), "a%25b%0Ac")
        self.assertEqual(ci_annotations.escape("t: x, y", prop=True), "t%3A x%2C y")


if __name__ == "__main__":
    unittest.main()
