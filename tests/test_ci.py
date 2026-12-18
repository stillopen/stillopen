"""The repository's own CI: what it promises, and that it passes the tool's own CI checks."""
import os
import re
import unittest
from unittest import mock

import _path  # noqa: F401
from _path import ROOT
from fixtures import specs
from lib import context
from test_sigma_yaml import missing

WORKFLOW = os.path.join(ROOT, ".github", "workflows", "ci.yml")


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


class StrictSwitchTest(unittest.TestCase):
    def outcome(self, environ):
        case = unittest.TestCase()
        with mock.patch.dict(os.environ, environ, clear=False):
            if not environ:
                os.environ.pop("STILLOPEN_REQUIRE_PYSIGMA", None)
            try:
                missing(case, "pySigma")
            except unittest.SkipTest as skip:
                return "skip", str(skip)
            except AssertionError as failure:
                return "fail", str(failure)
        return "ran", ""

    def test_a_missing_tool_skips_unless_ci_requires_it(self):
        self.assertEqual(self.outcome({})[0], "skip")
        kind, message = self.outcome({"STILLOPEN_REQUIRE_PYSIGMA": "1"})
        self.assertEqual(kind, "fail")
        self.assertIn("pySigma is not installed", message)


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = read(WORKFLOW)

    def test_the_token_is_read_only(self):
        self.assertRegex(self.text, r"(?m)^permissions:\n  contents: read$")
        self.assertNotRegex(self.text, r"write-all|: write\b")

    def test_actions_are_pinned_to_a_commit(self):
        uses = re.findall(r"uses: (\S+)", self.text)
        self.assertTrue(uses)
        for ref in uses:
            if ref == "./":
                continue    # the repository's own action, at the commit being tested
            self.assertRegex(ref, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")
        self.assertIn("persist-credentials: false", self.text)

    def test_the_matrix_covers_the_supported_range(self):
        self.assertRegex(self.text, r"os: ubuntu-24\.04\n\s+python: \"3\.9\"")
        self.assertRegex(self.text, r"os: windows-latest\n\s+python: \"3\.x\"")
        self.assertRegex(self.text, r"python: \"[\d.]+\"\n\s+sigma: true")
        self.assertIn("STILLOPEN_REQUIRE_PYSIGMA: ${{ matrix.sigma && '1' || '' }}", self.text)
        self.assertIn("python -m pip install pysigma==2.3.0", self.text)
        self.assertIn("python -m unittest discover -s tests", self.text)
        self.assertIn("python demo/render_demo.py", self.text)

    def test_the_repository_passes_its_own_ci_checks(self):
        from checks import ci_001, ci_002, ci_003
        ctx = context.Context(ROOT)
        for module in (ci_001, ci_002, ci_003):
            result = module.run(ctx, specs()[module.CHECK_ID])
            self.assertEqual(result["outcome"], "passed", (module.CHECK_ID, result.get("reason")))


if __name__ == "__main__":
    unittest.main()
