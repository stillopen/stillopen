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

    def test_a_function_named_without_words(self):
        """A name with no words in it (`_`, `$`) decides nothing, and stopped the check before."""
        source = ('export const _ = (user) => user.plan !== "free";\n'
                  'export function $(profile) { return profile.plan !== "free"; }\n')
        self.assertEqual(self.check({"lib/plans.ts": source})["outcome"], "passed")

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


class RealWorldTest(unittest.TestCase):
    """False positives found on open-source apps, with the still-vulnerable shapes next to them."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_003, root)

    def test_a_fallback_only_shown_is_no_entitlement(self):
        cases = {
            "banner.tsx": 'export const Banner = ({ org }) => <TrialBanner planName={org.billing.plan ?? "pro"} />;\n',
            "pricing.tsx": "export const Pricing = ({ plusPlan }) => <PricingCard name={plusPlan?.name || 'Plus'} />;\n",
            "tiers.tsx": 'export const Tiers = ({ tiers }) => tiers.map((tier) => <tr key={`${tier.firstUnit}-'
                         '${tier.lastUnit ?? "unlimited"}`} />);\n',
            "toast.ts": 'export function done(plan) {\n  toast.success(t("upgraded", { plan: getPlanLabel(plan ?? "pro") }));\n}\n',
            "query.ts": 'export function done(plan) {\n  queryParams({ set: { upgraded: "true", plan: plan ?? "pro" } });\n}\n',
            "storage.ts": 'export function done(plan) {\n  sessionStorage.setItem("k", JSON.stringify({ plan: plan ?? "pro" }));\n}\n',
        }
        for rel, source in cases.items():
            with self.subTest(rel):
                self.assertEqual(self.check({rel: source})["outcome"], "passed")

    def test_a_fallback_that_sets_the_plan_still_fires(self):
        cases = {
            "assign.ts": 'export function load(user) {\n  const plan = user.plan ?? "pro";\n  return plan;\n}\n',
            "gate.tsx": 'export const Gate = ({ user }) => <ProFeature plan={user.plan ?? "pro"} />;\n',
            "limits.ts": 'export function limitsFor(user) {\n  return getLimits(user.plan ?? "pro");\n}\n',
            "session.ts": 'export function session(s, user) {\n  return { ...s, plan: user.plan ?? "pro" };\n}\n',
            "allowed.tsx": 'export const Gate = ({ user }) => <Feature allowed={user.plan ?? "pro"} />;\n',
        }
        for rel, source in cases.items():
            with self.subTest(rel):
                line = 1 if rel.endswith(".tsx") else 2
                self.assertEqual(where(self.check({rel: source})), [(rel, line)])

    def test_upgrade_and_billing_flow_helpers_do_not_decide_access(self):
        cases = {
            "picker.ts": 'export const canCancelAtPeriodEnd = (plan: Plan, isTrialing: boolean) =>\n'
                         '  plan !== "free" && !isTrialing;\n',
            "switch.ts": 'export async function changePlan(sub, targetPlan) {\n'
                         '  const isTrialConversion = sub.status === "trialing" && targetPlan !== "free";\n'
                         '  return isTrialConversion;\n}\n',
            "cta.ts": 'export const isSwitchAtPeriodEndCta = ({ plan, hasPaymentMethod }) => {\n'
                      '  if (!hasPaymentMethod && plan !== "free") return false;\n  return true;\n};\n',
            "button.tsx": 'export function Upgrade({ currentPlan, isTrialActive }) {\n'
                          '  const isSwitchingTrialPlan = isTrialActive && currentPlan !== "free";\n'
                          '  return isSwitchingTrialPlan;\n}\n',
            "plans.tsx": 'export function Plans({ plans }) {\n'
                         '  const paidPlans = plans.filter((plan) => plan.key !== "free");\n  return paidPlans;\n}\n',
            "requests.ts": 'export function useFolderAccessRequests() {\n  const { id, plan } = useWorkspace();\n'
                           '  return useSWR(id && plan !== "free" ? "/api/requests" : null, fetcher);\n}\n',
            "flow.py": 'def can_cancel_at_period_end(plan, trialing):\n    return plan != "free" and not trialing\n',
        }
        for rel, source in cases.items():
            with self.subTest(rel):
                self.assertEqual(self.check({rel: source})["outcome"], "passed")

    def test_access_checks_still_fire(self):
        cases = {
            "export.ts": ('export const canExport = (user) => user.plan !== "free";\n', 1),
            "memo.ts": ('export function useAccess(plan) {\n  const isPro = useMemo(() => plan !== "free", [plan]);\n'
                        '  return isPro;\n}\n', 2),
            "grant.ts": ('export const hasTrialAccess = (plan: Plan, isTrialing: boolean) => plan !== "free";\n', 1),
            "upgraded.ts": ('export const isUpgraded = (user) => user.plan !== "free";\n', 1),
            "paid.ts": ('export const hasPaidPlans = (org) => org.plan !== "free";\n', 1),
        }
        for rel, (source, line) in cases.items():
            with self.subTest(rel):
                self.assertEqual(where(self.check({rel: source})), [(rel, line)])

    def test_a_truthiness_guard_denies_a_missing_plan(self):
        for guard in ("plan && plan", "!!plan && plan", "user?.plan && user.plan", "plan && isLoaded && plan"):
            with self.subTest(guard):
                source = 'export function Qr({ plan, user, isLoaded }) {\n  const isPro = %s !== "free";\n' \
                         '  return isPro;\n}\n' % guard
                self.assertEqual(self.check({"qr.tsx": source})["outcome"], "passed")
        for guard in ("user && user.plan", "plan || plan", "other && plan"):
            with self.subTest(guard):
                source = 'export function Qr({ plan, user, other }) {\n  const isPro = %s !== "free";\n' \
                         '  return isPro;\n}\n' % guard
                self.assertEqual(where(self.check({"qr.tsx": source})), [("qr.tsx", 2)])
        self.assertEqual(self.check({"a.py": 'def is_pro(plan):\n    return plan and plan != "free"\n'})["outcome"],
                         "passed")
        self.assertEqual(where(self.check({"a.py": 'def is_pro(user):\n    return user and user.plan != "free"\n'})),
                         [("a.py", 2)])



class KnownPlanTest(unittest.TestCase):
    """A plan that can only hold known values is neither missing nor unknown, so `plan !== "FREE"` lets none in."""

    SCHEMA = ("enum Plan {\n  FREE\n  BASIC\n}\n\nmodel Team {\n  id   Int  @id\n  // the plan it pays for\n"
              "  plan Plan @default(FREE)\n}\n")
    FIELD = ('export function isPaid(team) {\n  const isPaidPlan = team.isActive && team.plan !== "FREE";\n'
             '  return isPaidPlan;\n}\n')

    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_003, root)

    def test_known_values_pass(self):
        cases = {
            "field": self.FIELD,
            "named_for_the_model": self.FIELD.replace("team.", "currentTeam.").replace("(team)", "(currentTeam)"),
            "typed_function": ("function getActivePlan(team: { plan: Plan }): Plan {\n  return team.plan;\n}\n"
                               "export function limits(team) {\n  const activePlan = getActivePlan(team);\n"
                               '  const isPro = activePlan !== "FREE";\n  return isPro;\n}\n'),
            "literal_returns": ('function planFor(ids: string[]) {\n  if (ids.length) {\n    return "BASIC";\n  }\n'
                                '  return "FREE";\n}\nexport async function check(ids) {\n  const nextPlan = await '
                                'planFor(ids);\n  const isPaid = nextPlan !== "FREE";\n  return isPaid;\n}\n'),
            "typed_const": ('export function check(load) {\n  const plan: Plan = load();\n  const isPro = plan !== '
                            '"FREE";\n  return isPro;\n}\n'),
            "const_of_a_field": ('export function check(team) {\n  const plan = team.plan;\n  const isPro = plan !== '
                                 '"FREE";\n  return isPro;\n}\n'),
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({"prisma/schema.prisma": self.SCHEMA, "a.ts": source})["outcome"],
                                 "passed")

    def test_values_that_may_be_missing_or_unpaid_still_fire(self):
        lapsed = self.SCHEMA.replace("  BASIC\n", "  BASIC\n  PAST_DUE\n")
        optional = self.SCHEMA.replace("plan Plan @default(FREE)", "plan Plan?")
        second = self.SCHEMA + "\nmodel Invite {\n  id   Int  @id\n  plan Plan?\n}\n"
        cases = {
            # a value that is not FREE may be one that pays nothing
            "lapsed_value": (lapsed, self.FIELD),
            "optional_field": (optional, self.FIELD),
            "optional_in_another_model": (second, self.FIELD),
            # "free" is no value of the enum, so every plan counts as paid
            "another_spelling": (self.SCHEMA, self.FIELD.replace('"FREE"', '"free"')),
            "optional_chaining": (self.SCHEMA, self.FIELD.replace("team.plan", "team?.plan")),
            "another_object": (self.SCHEMA, self.FIELD.replace("team.plan", "user.plan")),
            "from_a_session": (self.SCHEMA, self.FIELD.replace("team.plan", "session.team.plan")),
            "no_schema": ("", self.FIELD),
            "may_run_off_its_end": (self.SCHEMA, 'function planFor(ids) {\n  if (ids.length) {\n    return "BASIC";\n'
                                                 '  }\n}\nexport function check(ids) {\n  const nextPlan = planFor(ids);'
                                                 '\n  const isPaid = nextPlan !== "FREE";\n  return isPaid;\n}\n'),
            "let": (self.SCHEMA, 'export function check(team) {\n  let plan = team.plan;\n  const isPro = plan !== '
                                 '"FREE";\n  return isPro;\n}\n'),
        }
        for name, (schema, source) in cases.items():
            with self.subTest(name):
                files = {"a.ts": source}
                if schema:
                    files["prisma/schema.prisma"] = schema
                self.assertEqual(self.check(files)["outcome"], "failed")


class NoGrantTest(unittest.TestCase):
    """Paid fallbacks that grant nothing: a tier something needs, a plan held before, a name shown."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_003, root)

    def test_no_grant_passes(self):
        cases = {
            "required_tier.ts": ('export function canAccessModel(userPlan, modelId) {\n'
                                 '  const minTier = MODEL_MIN_TIER[modelId] ?? "pro";\n'
                                 '  return PLAN_ORDER.indexOf(userPlan) >= PLAN_ORDER.indexOf(minTier);\n}\n'),
            "required_key.ts": ('export const list = (models, hasAccess) => models.map((m) => ({ id: m.id, '
                                'minTier: MODEL_TIERS[m.id] ?? "pro", accessible: hasAccess }));\n'),
            "previous.ts": ('export async function downgraded(ws) {\n  await sendPlanDowngraded({ to: ws.email, '
                            'previousPlan: ws.plan ?? "paid" });\n}\n'),
            "plan_name.tsx": ('export const Done = ({ planInfo }) => <p>Welcome to the app {planInfo?.name || '
                              '"Premium"}!</p>;\n'),
            "jsx_text.tsx": ('export const Limits = ({ subscription }) => <dd>{subscription.limits.tokens ?? '
                             '"Unlimited"}</dd>;\n'),
            "display_function.ts": ('export function getPremiumTierName(tier) {\n  return tierMap[tier] ?? '
                                    '"Premium";\n}\n'),
            "display_name.ts": ('export function getDisplayNameFromPlan(slug) {\n  const plan = PLANS.find((p) => '
                                'p.slug === slug);\n  return plan?.name ?? "paid";\n}\n'),
            "session.ts": ('export async function hasActiveSession(fetcher) {\n  try {\n    const res = await '
                           'fetcher("/api/auth/session");\n    return res.ok;\n  } catch {\n    return true;\n  }\n}\n'),
        }
        for rel, source in cases.items():
            with self.subTest(rel):
                self.assertEqual(self.check({rel: source})["outcome"], "passed")

    def test_grants_still_fire(self):
        cases = {
            # the plan itself, given a paid default, for a function not named for display
            "plan.ts": ('export function getPlan(user) {\n  return user.plan ?? "pro";\n}\n', 2),
            "next.ts": ('export function load(user) {\n  const nextPlan = user.plan ?? "pro";\n  return nextPlan;\n}\n',
                        2),
            "child.tsx": ('export const Gate = ({ user }) => <Pro plan={user.plan ?? "pro"}>{user.name}</Pro>;\n', 1),
            "trial.ts": ('export async function hasTrial(u) {\n  try {\n    return await lookupPlan(u);\n  } catch {\n'
                         '    return true;\n  }\n}\n', 4),
        }
        for rel, (source, line) in cases.items():
            with self.subTest(rel):
                self.assertEqual(where(self.check({rel: source})), [(rel, line)])


class ScopeTest(unittest.TestCase):
    """A const vouches only for the uses that mean it, not for another function's plan of the same name."""

    SHOW = "export function show(team) {\n  const plan = team.plan;\n  return plan;\n}\n"
    TOP = "const plan = team.plan;\n"

    def outcome(self, source):
        with TempProject({"a.ts": source, "prisma/schema.prisma": KnownPlanTest.SCHEMA}) as root:
            return run_check(pay_003, root)["outcome"]

    def test_another_plan_of_the_same_name(self):
        cases = {
            "a parameter": self.SHOW + 'export function isPro(plan) {\n  return plan !== "FREE";\n}\n',
            "a typed parameter over a file's const": self.TOP + "export function isPro(plan?: string): boolean {\n"
                                                    '  return plan !== "FREE";\n}\n',
            "an arrow": self.TOP + 'export const isPro = (plan) => plan !== "FREE";\n',
            "a bare arrow": self.TOP + 'export const isPro = plan => plan !== "FREE";\n',
            "a destructured parameter": self.TOP + 'export function isPro({ plan }) {\n  return plan !== "FREE";\n}\n',
            "a let": self.TOP + 'export function isPro(u) {\n  let plan = u.plan;\n  return plan !== "FREE";\n}\n',
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(source), "failed")

    def test_the_const_it_means(self):
        cases = {
            "the file's": self.TOP + 'export function isPro() {\n  return plan !== "FREE";\n}\n',
            "after a test of it": 'export function isPro(team) {\n  const plan = team.plan;\n  if (plan) {\n'
                                  '    return plan !== "FREE";\n  }\n  return false;\n}\n',
            "beside another function's parameter": "export function f(plan) {\n  return plan;\n}\nexport function isPro("
                                                   'team) {\n  const plan = team.plan;\n  return plan !== "FREE";\n}\n',
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(source), "passed")


if __name__ == "__main__":
    unittest.main()
