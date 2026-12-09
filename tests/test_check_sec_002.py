import base64
import json
import unittest

import _path  # noqa: F401
from checks import sec_002
from fixtures import TempProject, demo_app, run_check, where

SCRIPT = "scripts/backfill-plans.ts"
WORKFLOW = ".github/workflows/nightly-backfill.yml"


def _claims(data):
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def jwt(role):
    return _claims({"alg": "HS256", "typ": "JWT"}) + "." + _claims({"role": role, "iss": "supabase"}) + \
        ".c2lnbmF0dXJlLW5vdC1yZWFs"


def workflow(env_block, steps):
    return "name: Job\non: push\n" + env_block + "jobs:\n  run:\n    runs-on: ubuntu-latest\n    steps:\n" + steps


SLACK = "      - uses: slackapi/slack-github-action@v1\n"
CHECKOUT = "      - uses: actions/checkout@v4\n      - run: npm test\n"
TOP_ENV = "env:\n  SUPABASE_SERVICE_ROLE_KEY: ${{ secrets.SUPABASE_SERVICE_ROLE_KEY }}\n"


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(sec_002, demo_app("vulnerable"))
        self.assertEqual(where(result), [(WORKFLOW, 7), (SCRIPT, 3)])
        by_path = {f["files"][0]["path"]: f for f in result["findings"]}
        self.assertEqual(by_path[SCRIPT]["headline"], "Your database master key is saved in your code")
        self.assertIn("including slackapi/slack-github-action@v1.27.0", by_path[WORKFLOW]["actually"])

    def test_fixed_app(self):
        self.assertEqual(run_check(sec_002, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(sec_002, root)

    def test_privileged_literals(self):
        for name, value in (("service", jwt("service_role")), ("stripe", "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0")):
            with self.subTest(name):
                self.assertEqual(where(self.check({"scripts/job.py": "KEY = '%s'\n" % value})), [("scripts/job.py", 1)])
        self.assertEqual(where(self.check({"config/app.yaml": "key: %s\n" % jwt("service_role")})),
                         [("config/app.yaml", 1)])

    def test_public_and_test_keys_and_other_files_pass(self):
        cases = {"lib/anon.ts": 'export const ANON = "%s";\n' % jwt("anon"),
                 "lib/test-key.ts": 'export const KEY = "%s";\n' % ("sk_" + "test_" + "a1B2c3D4e5F6g7H8i9J0"),
                 "tests/fixtures.ts": 'export const KEY = "%s";\n' % jwt("service_role"),
                 ".env.local": "SUPABASE_SERVICE_ROLE_KEY=%s\n" % jwt("service_role"),
                 "components/Widget.tsx": '"use client";\nexport const KEY = "%s";\n' % jwt("service_role")}
        for rel, source in cases.items():
            with self.subTest(rel):
                self.assertEqual(self.check({rel: source})["outcome"], "passed")

    def test_placeholders_and_the_local_dev_key_pass(self):
        local = (_claims({"alg": "HS256", "typ": "JWT"}) + "." + _claims({"role": "service_role", "iss": "supabase-demo"})
                 + ".c2lnbmF0dXJlLW5vdC1yZWFs")
        cases = {"docker-compose.yml": "SERVICE_ROLE_KEY: %s\n" % local,
                 "lib/stripe.ts": "// e.g. %sXXXXXXXXXXXXXXXXXXXXXXXX\n" % ("sk_" + "live_"),
                 "lib/zero.ts": 'const k = "%s000000000000000000000000";\n' % ("sk_" + "live_")}
        for rel, source in cases.items():
            with self.subTest(rel):
                self.assertEqual(self.check({rel: source})["outcome"], "passed")

    def test_the_vendors_own_action_is_not_a_stranger(self):
        source = ("name: Deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    env:\n"
                  "      SUPABASE_DB_PASSWORD: ${{ secrets.SUPABASE_DB_PASSWORD }}\n    steps:\n"
                  "      - uses: actions/checkout@v4\n      - uses: supabase/setup-cli@v1\n"
                  "      - run: supabase db push\n")
        self.assertEqual(self.check({".github/workflows/deploy.yml": source})["outcome"], "passed")
        renamed = source.replace("${{ secrets.SUPABASE_DB_PASSWORD }}", "${{ secrets.PRODUCTION_DB_PASSWORD }}")
        self.assertEqual(self.check({".github/workflows/deploy.yml": renamed})["outcome"], "passed")

    def test_ci_scope(self):
        self.assertEqual(where(self.check({".github/workflows/a.yml": workflow(TOP_ENV, CHECKOUT + SLACK)})),
                         [(".github/workflows/a.yml", 4)])
        first_party = self.check({".github/workflows/a.yml": workflow(TOP_ENV, CHECKOUT)})
        self.assertEqual(first_party["outcome"], "passed")
        step_level = workflow("", CHECKOUT + "        env:\n          SUPABASE_SERVICE_ROLE_KEY: "
                                            "${{ secrets.SUPABASE_SERVICE_ROLE_KEY }}\n" + SLACK)
        self.assertEqual(self.check({".github/workflows/a.yml": step_level})["outcome"], "passed")
        harmless = workflow("env:\n  NODE_VERSION: 20\n  SLACK_CHANNEL: ${{ secrets.SLACK_CHANNEL }}\n", CHECKOUT + SLACK)
        self.assertEqual(self.check({".github/workflows/a.yml": harmless})["outcome"], "passed")

    def test_job_level_env(self):
        source = ("name: Job\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    env:\n"
                  "      DATABASE_URL: ${{ secrets.DATABASE_URL }}\n    steps:\n" + SLACK)
        self.assertEqual(where(self.check({".github/workflows/a.yml": source})), [(".github/workflows/a.yml", 7)])

    def test_unreadable_workflow(self):
        result = self.check({".github/workflows/a.yml": "jobs:\n\tbuild: x\n"})
        self.assertEqual(result["outcome"], "could_not_check")

    def test_privileged_names(self):
        self.assertEqual([n for n in ("SUPABASE_SERVICE_ROLE_KEY", "STRIPE_SECRET_KEY", "DATABASE_URL", "GITHUB_TOKEN",
                                      "SLACK_WEBHOOK_URL", "NEXT_PUBLIC_SUPABASE_ANON_KEY") if sec_002.privileged(n)],
                         ["SUPABASE_SERVICE_ROLE_KEY", "STRIPE_SECRET_KEY", "DATABASE_URL"])


if __name__ == "__main__":
    unittest.main()
