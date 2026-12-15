import sys
import unittest

import _path  # noqa: F401
from checks import pay_002
from fixtures import TempProject, demo_app, line_text, run_check, steps, where

ROUTE = "app/api/stripe/webhook/route.ts"
HOOK = "services/billing/app/webhooks.py"
GRANT_JS = """export async function POST(req: Request) {
  const event = await verify(req);
  switch (event.type) {
    case "checkout.session.completed":
      await grantPro(event.data.object.client_reference_id);
      break;
  }
}
"""
DISPATCH = """import { handleCheckout } from "@/lib/stripe/handlers";
export async function POST(req: Request) {
  const event = await verify(req);
  if (event.type === "checkout.session.completed") return handleCheckout(event.data.object);
}
"""


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(pay_002, demo_app("vulnerable"))
        self.assertEqual(where(result), [(ROUTE, 21), (HOOK, 16)])
        self.assertIn('"checkout.session.completed"', line_text(demo_app("vulnerable"), ROUTE, 21))

    def test_vulnerable_trace(self):
        found = run_check(pay_002, demo_app("vulnerable"))["findings"][0]
        self.assertEqual(steps(found), [("flaw", ROUTE, 21), ("missing", None, None), ("impact", None, None)])
        self.assertEqual(found["trace"][1]["searched"], ['payment_status compared with "paid"'])
        self.assertIn(ROUTE, found["fix_prompt"])

    def test_fixed_app(self):
        self.assertEqual(run_check(pay_002, demo_app("fixed"))["outcome"], "passed")


class CardsOnlyTest(unittest.TestCase):
    PY_SESSION = ("import stripe\n\ndef start(user):\n    params = {\"mode\": \"subscription\", "
                  "\"payment_method_types\": %s}\n    return stripe.checkout.Session.create(**params)\n")
    JS_SESSION = ("export async function POST() {\n  return stripe.checkout.sessions.create({ mode: \"payment\", "
                  "payment_method_types: %s });\n}\n")

    def check(self, extra):
        files = {ROUTE: GRANT_JS}
        files.update(extra)
        with TempProject(files) as root:
            return run_check(pay_002, root)

    def test_cards_only_is_kept_but_lowered(self):
        for rel, session in (("billing/checkout.py", self.PY_SESSION % '["card"]'),
                             ("app/api/checkout/route.ts", self.JS_SESSION % '["card"]')):
            with self.subTest(rel):
                result = self.check({rel: session})
                self.assertEqual(result["outcome"], "failed")
                found = result["findings"][0]
                self.assertEqual(found["severity"], "low")
                self.assertIn("only takes cards", found["actually"])
                self.assertEqual([step["kind"] for step in found["trace"]], ["flaw", "missing", "note", "impact"])

    def test_delayed_or_unknown_methods_stay_high(self):
        cases = {
            "bank_debit": {"billing/checkout.py": self.PY_SESSION % '["card", "us_bank_account"]'},
            "variable": {"billing/checkout.py": self.PY_SESSION % "METHODS"},
            "one_card_one_bank": {"billing/checkout.py": self.PY_SESSION % '["card"]',
                                  "app/api/checkout/route.ts": self.JS_SESSION % '["sepa_debit"]'},
            "not_set": {},
        }
        for name, extra in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(extra)["findings"][0]["severity"], "high")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_002, root)

    def test_case_label_without_a_paid_check(self):
        self.assertEqual(where(self.check({"app/api/hook/route.ts": GRANT_JS})), [("app/api/hook/route.ts", 4)])

    def test_a_paid_check_passes(self):
        paid = GRANT_JS.replace("      await grantPro", '      if (event.data.object.payment_status !== "paid") break;\n'
                                                      "      await grantPro")
        self.assertEqual(self.check({"route.ts": paid})["outcome"], "passed")

    def test_handling_delayed_payments_alone_is_not_a_check(self):
        delayed = GRANT_JS.replace("      break;\n", '      break;\n    case "checkout.session.async_payment_succeeded":\n'
                                                 "      break;\n")
        self.assertEqual(self.check({"route.ts": delayed})["outcome"], "failed")

    def test_storing_payment_status_is_not_a_check(self):
        stored = GRANT_JS.replace("      await grantPro", "      await save({ payment_status: event.data.object.payment_status });\n"
                                                        "      await grantPro")
        self.assertEqual(self.check({"route.ts": stored})["outcome"], "failed")

    def test_a_paid_check_in_a_comment_does_not_count(self):
        commented = GRANT_JS.replace("      await grantPro", "      // TODO check payment_status\n      await grantPro")
        result = self.check({"route.ts": commented})
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["findings"][0]["trace"][1]["mentions"], [5])

    def test_a_branch_that_grants_nothing_passes(self):
        linked = GRANT_JS.replace("await grantPro(event.data.object.client_reference_id)",
                                  "await db.user.update({ where: { id: event.data.object.client_reference_id }, "
                                  "data: { stripeCustomerId: event.data.object.customer } })")
        self.assertEqual(self.check({"route.ts": linked})["outcome"], "passed")

    def test_called_functions_are_followed_one_step(self):
        checked = ('export async function handleCheckout(s) {\n  if (s.payment_status !== "paid") return;\n'
                   "  await grantPro(s.client_reference_id);\n}\n")
        self.assertEqual(self.check({"route.ts": DISPATCH, "lib/stripe/handlers.ts": checked})["outcome"], "passed")
        unchecked = "export async function handleCheckout(s) {\n  await grantPro(s.client_reference_id);\n}\n"
        self.assertEqual(where(self.check({"route.ts": DISPATCH, "lib/stripe/handlers.ts": unchecked})),
                         [("route.ts", 4)])

    def test_membership_tests_and_early_exits(self):
        listed = ('export async function POST(req) {\n  const event = await verify(req);\n'
                  '  if (["checkout.session.completed"].includes(event.type)) await grantPro(event);\n}\n')
        self.assertEqual(where(self.check({"route.ts": listed})), [("route.ts", 3)])
        early = ('export async function POST(req) {\n  const event = await verify(req);\n'
                 '  if (event.type !== "checkout.session.completed") return;\n  await grantPro(event);\n}\n')
        self.assertEqual(where(self.check({"route.ts": early})), [("route.ts", 3)])

    def test_an_event_name_that_is_not_compared_is_ignored(self):
        listed = 'export const EVENTS = ["checkout.session.completed", "invoice.paid"];\n'
        self.assertEqual(self.check({"lib/events.ts": listed})["outcome"], "passed")

    def test_test_files_are_left_out(self):
        self.assertEqual(self.check({"__tests__/webhook.test.ts": GRANT_JS, "app/hook.spec.ts": GRANT_JS})["outcome"],
                         "passed")

    def test_python_comparisons(self):
        source = ('"""Checks payment_status later."""\n'
                  "def handle(kind, data):\n"
                  "    if kind in ('checkout.session.completed', 'invoice.paid'):\n"
                  "        grant(data['client_reference_id'])\n")
        self.assertEqual(where(self.check({"hook.py": source})), [("hook.py", 3)])
        fixed = source.replace("    if kind in", "    if data['payment_status'] == 'paid' and kind in")
        self.assertEqual(self.check({"hook.py": fixed})["outcome"], "passed")

    @unittest.skipIf(sys.version_info < (3, 10), "match statements need Python 3.10")
    def test_python_match_statements(self):
        source = ("def handle(event):\n    match event['type']:\n"
                  "        case 'checkout.session.completed' | 'x.y':\n            set_plan(event, 'pro')\n")
        self.assertEqual(where(self.check({"hook.py": source})), [("hook.py", 3)])

    def test_python_that_does_not_parse_could_not_be_checked(self):
        broken = "def handle(kind:\n    if kind == 'checkout.session.completed':\n        grant()\n"
        result = self.check({"hook.py": broken})
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("hook.py did not parse with Python", result["reason"])


class EventListTest(unittest.TestCase):
    """A list of handled events is a filter, not the branch: found on open-source webhooks."""

    ROUTE = """import { onCheckout } from "./checkout";
const relevantEvents = new Set([
  "checkout.session.completed",
  "invoice.paid",
  "entitlements.active_entitlement_summary.updated",
]);
export async function POST(req: Request) {
  const event = await verify(req);
  if (!relevantEvents.has(event.type)) return new Response("skip");
  switch (event.type) {
    case "checkout.session.completed":
      await onCheckout(event.data.object);
      break;
  }
  return new Response("ok");
}
"""
    CHECKED = """export async function onCheckout(session) {
  if (session.payment_status !== "paid") return;
  await db.workspace.update({ where: { id: session.client_reference_id }, data: { plan: "pro" } });
}
"""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_002, root)

    def test_the_real_branch_and_its_handler_are_read(self):
        files = {"app/api/stripe/route.ts": self.ROUTE, "app/api/stripe/checkout.ts": self.CHECKED}
        self.assertEqual(self.check(files)["outcome"], "passed")
        typed = self.ROUTE.replace("const relevantEvents = new Set([", "const relevantEvents: Set<string> = new Set([")
        self.assertEqual(self.check(dict(files, **{"app/api/stripe/route.ts": typed}))["outcome"], "passed")
        array = self.ROUTE.replace("new Set([", "[").replace("]);\nexport", "];\nexport").replace(".has(", ".includes(")
        self.assertEqual(self.check(dict(files, **{"app/api/stripe/route.ts": array}))["outcome"], "passed")

    def test_a_handler_that_does_not_check_still_fires_at_the_branch(self):
        unchecked = self.CHECKED.replace('  if (session.payment_status !== "paid") return;\n', "")
        found = self.check({"app/api/stripe/route.ts": self.ROUTE, "app/api/stripe/checkout.ts": unchecked})
        self.assertEqual(where(found), [("app/api/stripe/route.ts", 11)])

    def test_with_no_other_test_the_list_is_read_where_it_is_used(self):
        route = """const relevantEvents = new Set(["checkout.session.completed", "invoice.paid"]);
export async function POST(req: Request) {
  const event = await verify(req);
  if (!relevantEvents.has(event.type)) return new Response("skip");
  await grantPro(event.data.object.client_reference_id);
  return new Response("ok");
}
"""
        self.assertEqual(where(self.check({"route.ts": route})), [("route.ts", 1)])
        checked = route.replace("  await grantPro", '  if (event.data.object.payment_status !== "paid") return;\n'
                                                     "  await grantPro")
        self.assertEqual(self.check({"route.ts": checked})["outcome"], "passed")
        quiet = route.replace("await grantPro(event.data.object.client_reference_id)", "console.log(event.id)")
        self.assertEqual(self.check({"route.ts": quiet})["outcome"], "passed", "nothing granted where it is read")


if __name__ == "__main__":
    unittest.main()
