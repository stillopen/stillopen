import unittest

import _path  # noqa: F401
from checks import pay_003
from fixtures import TempProject, demo_app, line_text, run_check, steps, where

ENTITLEMENTS = "lib/entitlements.ts"


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(pay_003, demo_app("vulnerable"))
        self.assertEqual(where(result), [(ENTITLEMENTS, 12)])
        self.assertIn('!== "free"', line_text(demo_app("vulnerable"), ENTITLEMENTS, 12))
        found = result["findings"][0]
        self.assertEqual(steps(found), [("flaw", ENTITLEMENTS, 12), ("impact", None, None)])
        self.assertIn("lib/entitlements.ts line 12", found["fix_prompt"])

    def test_fixed_app(self):
        self.assertEqual(run_check(pay_003, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_003, root)

    def test_javascript_shapes(self):
        source = ('export const canExport = (user) => user.subscription.tier != "free";\n'
                  'export const tierOf = (profile) => profile?.plan ?? "premium";\n'
                  'export const isLocked = (user) => user.plan !== "pro";\n'
                  'export const label = "free" !== mode;\n')
        result = self.check({"lib/plans.ts": source})
        self.assertEqual(where(result), [("lib/plans.ts", 1), ("lib/plans.ts", 2)])

    def test_catch_returning_true_in_an_access_check(self):
        source = ("export async function hasProAccess(id) {\n  try {\n    return await lookup(id);\n"
                  "  } catch (error) {\n    return true;\n  }\n}\n")
        self.assertEqual(where(self.check({"lib/access.ts": source})), [("lib/access.ts", 4)])
        renamed = source.replace("hasProAccess", "loadProfile")
        self.assertEqual(self.check({"lib/profile.ts": renamed})["outcome"], "passed")

    def test_only_code_that_decides_access_counts(self):
        cases = {
            "checkout.ts": 'export async function upgrade(plan) {\n  if (plan !== "free") return createCheckout(plan);\n}\n',
            "delete.ts": 'if (user.plan !== "free") await stripe.subscriptions.cancel(user.subId);\n',
            "pricing.tsx": 'export default function Pricing({ searchParams }) {\n'
                           '  const selectedPlan = searchParams.plan ?? "pro";\n  return null;\n}\n',
            "views.py": 'def checkout(request):\n    plan = request.args.get("plan", "pro")\n',
            "tokens.ts": "export function isTokenExpired(t) {\n  try { verify(t); return false; }\n  catch { return true; }\n}\n",
            "tokens.py": "def is_token_expired(t):\n    try:\n        decode(t)\n        return False\n"
                         "    except Exception:\n        return True\n",
            "util.ts": "export const hashPassword = async (p) => hash(p, 10);\n"
                       "export async function ping() {\n  try { await fetch('/x'); } catch (e) { return true; }\n}\n",
        }
        for rel, source in cases.items():
            with self.subTest(rel):
                self.assertEqual(self.check({rel: source})["outcome"], "passed")

    def test_operands_are_read_whole(self):
        for operand in ("u.plan!", "(u.plan as string)", 'u["plan"]', "getPlan(u)", "u.plan.toLowerCase()"):
            with self.subTest(operand):
                source = 'export function isPro(u) {\n  return %s !== "free";\n}\n' % operand
                self.assertEqual(where(self.check({"a.ts": source})), [("a.ts", 2)])

    def test_promise_catch_returning_true(self):
        source = ('export async function isPro(u) {\n'
                  '  return await lookupPlan(u).then((p) => p === "pro").catch(() => true);\n}\n')
        self.assertEqual(where(self.check({"a.ts": source})), [("a.ts", 2)])

    def test_comments_and_strings_never_count(self):
        source = ('// return user.plan !== "free";\n'
                  'export const help = "use plan !== \'free\' to unlock";\n'
                  'export const ok = (user) => user.plan === "pro";\n')
        self.assertEqual(self.check({"lib/plans.ts": source})["outcome"], "passed")

    def test_python_shapes(self):
        source = ("def can_export(user):\n    return user.plan != 'free'\n\n"
                  "def tier(row):\n    return row.get('plan', 'pro')\n\n"
                  "def level(user):\n    return getattr(user, 'subscription_tier', 'business')\n\n"
                  "def is_pro(user_id):\n    try:\n        return lookup(user_id) == 'pro'\n"
                  "    except LookupError:\n        return True\n\n"
                  "def unlocked(user):\n    return user.plan not in ('free',)\n")
        self.assertEqual(where(self.check({"plans.py": source})),
                         [("plans.py", 2), ("plans.py", 5), ("plans.py", 8), ("plans.py", 13), ("plans.py", 17)])
        safe = "def can_export(user):\n    return user.plan == 'pro'\n\ndef name(row):\n    return row.get('plan', 'free')\n"
        self.assertEqual(self.check({"plans.py": safe})["outcome"], "passed")


class FailClosedTest(unittest.TestCase):
    """The review of catch_true: where a true answer denies access, a catch that returns true fails closed."""

    JS = ("export async function %s(userId) {\n  try {\n    return compute(await getSubscription(userId));\n"
          "  } catch {\n    return true;\n  }\n}\n")
    PY = "def %s(user_id):\n    try:\n        return compute(get_subscription(user_id))\n    except Exception:\n        return True\n"

    def outcome(self, files):
        with TempProject(files) as root:
            return run_check(pay_003, root)["outcome"]

    def test_denials_pass(self):
        for name in ("hasReachedPlanLimit", "isFeatureLocked", "isOverPlanQuota", "isPlanLimitReached", "hasNoAccess",
                     "isNotPro", "isPlanRestricted", "isBlockedByPlan"):
            with self.subTest(name):
                self.assertEqual(self.outcome({"lib/plan.ts": self.JS % name}), "passed")
        for name in ("is_over_plan_quota", "has_reached_plan_limit", "is_subscription_expired"):
            with self.subTest(name):
                self.assertEqual(self.outcome({"plan.py": self.PY % name}), "passed")
        promise = ("export async function isFeatureLocked(u) {\n"
                   "  return await lookupPlan(u).then((p) => p === \"free\").catch(() => true);\n}\n")
        self.assertEqual(self.outcome({"a.ts": promise}), "passed")

    def test_grants_still_fail(self):
        for name in ("isPro", "hasAccess", "isWithinPlanLimit", "hasActiveSubscription", "isNotPlanLocked",
                     "canAccessPremium", "isFreeTrialActive"):
            with self.subTest(name):
                self.assertEqual(self.outcome({"lib/plan.ts": self.JS % name}), "failed")
        self.assertEqual(self.outcome({"plan.py": self.PY % "is_not_plan_limited"}), "failed", "two denials cancel")
        self.assertEqual(pay_003.denies("hasReachedPlanLimit"), True)
        self.assertEqual(pay_003.denies("isNotOverQuota"), False)


if __name__ == "__main__":
    unittest.main()
