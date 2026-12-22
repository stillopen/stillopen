import unittest

import _path  # noqa: F401
from checks import ci_005
from fixtures import TempProject, demo_app, run_check

WORKFLOW = "name: Test\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n%s    steps:\n      - run: npm test\n"


class DemoTest(unittest.TestCase):
    def test_vulnerable_app(self):
        found = run_check(ci_005, demo_app("vulnerable"))["findings"]
        self.assertEqual([(f["files"][0]["path"], f["files"][0]["line"], f["severity"]) for f in found],
                         [("services/billing/tests/test_webhook_signature.py", 10, "medium")])
        self.assertIn("skipped while STRIPE_WEBHOOK_SECRET is unset, and no CI file sets it", found[0]["actually"])

    def test_fixed_app(self):
        self.assertEqual(run_check(ci_005, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def said(self, files, env="      NODE_ENV: test\n"):
        project = dict(files)
        if env is not None:
            project[".github/workflows/test.yml"] = WORKFLOW % env
        with TempProject(project) as root:
            return [(f["files"][0]["path"], f["files"][0]["line"], f["actually"].split(": ", 1)[1])
                    for f in run_check(ci_005, root)["findings"]]

    def test_always_skipped(self):
        for source in ("it.skip('rejects a forged webhook signature', () => {});\n", "xit('denies access to another tenant', () => {});\n",
                       "describe.skip('session revocation', () => {});\n",
                       "test('blocks the sixth sign-in', () => {\n  test.skip();\n});\n"):
            with self.subTest(source):
                self.assertEqual(len(self.said({"tests/a.test.ts": source})), 1)
        python = ("import pytest\n\n\n@pytest.mark.skip(reason='flaky')\ndef test_admin_route_refuses_members():\n    pass\n\n\n"
                  "def test_redaction():\n    pytest.skip('later')\n")
        self.assertEqual(self.said({"tests/test_access.py": python}),
                         [("tests/test_access.py", 4, "the test is skipped every time the suite runs.")])

    def test_skipped_by_a_variable(self):
        cases = {
            "describe.skipIf(!process.env.RUN_DB)('row level security', () => {});\n": "RUN_DB",
            "const RUN = process.env.RUN_DB === 'true';\ndescribe.skipIf(!RUN)('row level security', () => {});\n": "RUN_DB",
            "test('rate limits block the sixth try', () => {\n  test.skip(process.env.SCIM !== 'true', 'set SCIM');\n});\n": "SCIM",
            "it.runIf(process.env.RUN_DB)('signature check', () => {});\n": "RUN_DB",
            "test('webhook signature', async () => {\n  if (!process.env.RUN_DB) return;\n});\n": "RUN_DB",
        }
        for source, variable in cases.items():
            with self.subTest(source):
                said = self.said({"tests/a.test.ts": source})
                self.assertEqual(len(said), 1)
                self.assertIn("skipped while %s is unset, and no CI file sets it" % variable, said[0][2])
        python = ("import os\nimport pytest\n\n\n@pytest.mark.skipif(not os.environ.get('RUN_DB'), reason='db')\n"
                  "def test_policies():\n    pass\n")
        self.assertEqual(len(self.said({"tests/test_rls.py": python})), 1)

    def test_skipped_by_the_value_ci_gives(self):
        source = "test.skip(process.env.BYPASS_RATE_LIMITS === 'true', 'bypassed');\ntest('rate limits', () => {});\n"
        self.assertEqual([item[2] for item in self.said({"e2e/limits.spec.ts": source}, "      BYPASS_RATE_LIMITS: 'true'\n")],
                         ["the test is skipped with the value CI gives BYPASS_RATE_LIMITS."])
        self.assertEqual(self.said({"e2e/limits.spec.ts": source}, "      BYPASS_RATE_LIMITS: 'false'\n"), [])
        self.assertEqual(self.said({"e2e/limits.spec.ts": source}), [], "not set, so it runs")

    def test_left_alone(self):
        cases = {
            "set by CI": ({"tests/a.test.ts": "describe.skipIf(!process.env.RUN_DB)('row level security', () => {});\n"},
                          "      RUN_DB: '1'\n"),
            "set from a secret": ({"tests/a.test.ts": "describe.skipIf(!process.env.RUN_DB)('row level security', () => {});\n"},
                                  "      RUN_DB: ${{ secrets.RUN_DB }}\n"),
            "a constant of the code": ({"tests/a.test.ts": "import { HAS_SSO } from '../lib/flags';\ntest.skipIf(!HAS_SSO)('sso sign-in', () => {});\n"},
                                       "      NODE_ENV: test\n"),
            "not about security": ({"tests/a.test.ts": "it.skip('renders the pricing table', () => {});\n"}, "      NODE_ENV: test\n"),
            "an operating system": ({"tests/test_auth.py": "import sys\nimport pytest\n\n\n@pytest.mark.skipif(sys.platform == 'win32', reason='x')\n"
                                                           "def test_session():\n    pass\n"}, "      NODE_ENV: test\n"),
            "no CI files": ({"tests/a.test.ts": "describe.skipIf(!process.env.RUN_DB)('row level security', () => {});\n"}, None),
            "app code, not a test": ({"lib/auth.ts": "it.skip('rejects a forged webhook signature', () => {});\n"}, "      NODE_ENV: test\n"),
        }
        for name, (files, env) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.said(files, env), [])

    def test_one_finding_for_each_file(self):
        source = "it.skip('webhook signature', () => {});\nit.skip('access to another tenant', () => {});\n"
        said = self.said({"tests/a.test.ts": source})
        self.assertEqual(len(said), 1)
        with TempProject({"tests/a.test.ts": source, ".github/workflows/t.yml": WORKFLOW % "      A: b\n"}) as root:
            found = run_check(ci_005, root)["findings"][0]
        self.assertTrue(found["actually"].startswith("tests/a.test.ts holds 2 security tests that never run in CI"))
        self.assertEqual([place["line"] for place in found["files"]], [1, 2])


if __name__ == "__main__":
    unittest.main()
