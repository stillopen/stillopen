import unittest

import _path  # noqa: F401
from checks import pay_004
from fixtures import TempProject, demo_app, line_text, run_check, steps, where

ROUTE = "app/api/revenuecat/route.ts"
HANDLER = """export async function POST(req: Request) {
  const { event } = await req.json();
  if (event.type === "INITIAL_PURCHASE") {
    await grantPro(event.app_user_id);
  }
}
"""


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(pay_004, demo_app("vulnerable"))
        self.assertEqual(where(result), [(ROUTE, 12)])
        self.assertIn('"INITIAL_PURCHASE"', line_text(demo_app("vulnerable"), ROUTE, 12))
        found = result["findings"][0]
        self.assertEqual(steps(found), [("flaw", ROUTE, 12), ("missing", None, None), ("impact", None, None)])
        self.assertEqual(found["trace"][0]["text"], 'Access is granted on "INITIAL_PURCHASE" purchase events')

    def test_fixed_app(self):
        self.assertEqual(run_check(pay_004, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_004, root)

    def test_revenuecat_handler_without_an_environment_check(self):
        self.assertEqual(where(self.check({"route.ts": HANDLER})), [("route.ts", 3)])

    def test_environment_or_app_checks_pass(self):
        for guard in ('event.environment !== "PRODUCTION"', 'event.app_id !== APP_ID'):
            with self.subTest(guard):
                source = HANDLER.replace("  if (event.type", "  if (%s) return;\n  if (event.type" % guard)
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")

    def test_a_check_only_in_a_comment_still_fires(self):
        source = HANDLER.replace("  if (event.type", "  // TODO ignore SANDBOX purchases\n  if (event.type")
        result = self.check({"route.ts": source})
        self.assertEqual(result["findings"][0]["trace"][1]["mentions"], [3])

    def test_app_store_notifications_in_python(self):
        source = ("def handle(payload):\n    kind = payload['notificationType']\n"
                  "    if kind in ('SUBSCRIBED', 'DID_RENEW'):\n        grant(payload['data']['appAccountToken'])\n")
        self.assertEqual(where(self.check({"apple.py": source})), [("apple.py", 3)])
        guarded = source.replace("    if kind in", "    if payload['data']['environment'] != 'Production':\n"
                                                 "        return\n    if kind in")
        self.assertEqual(self.check({"apple.py": guarded})["outcome"], "passed")

    def test_unrelated_constants_are_ignored(self):
        self.assertEqual(self.check({"x.ts": 'export const RENEWAL_DAYS = 30;\nconst s = "RENEWAL";\n'})["outcome"],
                         "passed")
        domains = 'export function label(o) { return o.kind === "RENEWAL" ? "Renew domain" : "Buy"; }\n'
        self.assertEqual(self.check({"domains.ts": domains})["outcome"], "passed")

    def test_guards_are_read_by_word(self):
        for guard in ("if (sub.is_sandbox) return;", "if (!isProductionEvent(event)) return;",
                      "if (event.isSandbox) return;"):
            with self.subTest(guard):
                source = HANDLER.replace("  if (event.type", "  %s\n  if (event.type" % guard)
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")
        node_env = HANDLER.replace("  if (event.type", '  if (process.env.NODE_ENV !== "production") return;\n'
                                                     "  if (event.type")
        self.assertEqual(self.check({"route.ts": node_env})["outcome"], "failed")

    def test_membership_tests_count(self):
        source = ('const GRANT = ["INITIAL_PURCHASE", "RENEWAL"];\nexport async function POST(req) {\n'
                  "  const { event } = await req.json();\n  if (GRANT.includes(event.type)) await grant(event.app_user_id);\n}\n")
        self.assertEqual(where(self.check({"route.ts": source})), [("route.ts", 1)])


if __name__ == "__main__":
    unittest.main()
