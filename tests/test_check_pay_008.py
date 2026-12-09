import unittest

import _path  # noqa: F401
from checks import pay_008
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where

ROUTE = "app/api/upgrade/route.ts"
NEXT = ('import { getUser } from "@/lib/auth";\nimport { supabaseAdmin } from "@/lib/supabaseAdmin";\n'
        "export async function POST(req: Request) {\n"
        "  const user = await getUser(req);\n"
        "%s"
        "  return Response.json({ ok: true });\n}\n")


def route(body, path=ROUTE):
    return {path: NEXT % body}


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(pay_008, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("app/api/billing/confirm/route.ts", 11)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "POST /api/billing/confirm (app/api/billing/confirm/route.ts) writes plan "
                                            "from the request, without checking the payment with the provider.")
        self.assertEqual(found["severity"], "critical")
        self.assertEqual([step["kind"] for step in found["trace"]], ["entry", "flaw", "missing", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(pay_008, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class NextTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_008, root)

    def test_client_said_it_paid(self):
        cases = {
            "body_value": "  const body = await req.json();\n"
                          '  await supabaseAdmin.from("profiles").update({ plan: body.plan }).eq("id", user.id);\n',
            "prisma": "  const { tier } = await req.json();\n"
                      "  await prisma.user.update({ where: { id: user.id }, data: { tier } });\n",
            "credits": "  const { credits } = await req.json();\n"
                       '  await supabaseAdmin.from("wallets").upsert({ user_id: user.id, credits });\n',
            "paid_after_session": "  const { sessionId } = await req.json();\n"
                                  '  await supabaseAdmin.from("profiles").update({ is_pro: true }).eq("id", user.id);\n',
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(route(body))["outcome"], "failed")
        found = self.check(route(cases["paid_after_session"]))["findings"][0]
        self.assertIn("writes is_pro = true after reading what was bought from the request", found["actually"])

    def test_verified_or_not_a_purchase(self):
        retrieve = ("  const { sessionId } = await req.json();\n"
                    "  const session = await stripe.checkout.sessions.retrieve(sessionId);\n"
                    '  if (session.payment_status === "paid") await supabaseAdmin.from("profiles").update({ plan: '
                    '"pro" }).eq("id", user.id);\n')
        helper = ("export async function confirmCheckout(id: string) {\n"
                  "  return stripe.checkout.sessions.retrieve(id);\n}\n")
        via_helper = ("  const { sessionId } = await req.json();\n  await confirmCheckout(sessionId);\n"
                      '  await supabaseAdmin.from("profiles").update({ plan: "pro" }).eq("id", user.id);\n')
        cases = {
            "retrieve": route(retrieve),
            "helper": dict(route(via_helper), **{"lib/billing.ts": helper}),
            "coupon": route("  const { code } = await req.json();\n  await redeem(code);\n"
                            '  await supabaseAdmin.from("profiles").update({ plan: "pro" }).eq("id", user.id);\n'),
            "downgrade": route("  const { sessionId } = await req.json();\n"
                               '  await supabaseAdmin.from("profiles").update({ plan: "free" }).eq("id", user.id);\n'),
            "role": route("  const { role } = await req.json();\n"
                          '  await supabaseAdmin.from("profiles").update({ role }).eq("id", user.id);\n'),
            "no_user": {ROUTE: (NEXT % ("  const { plan } = await req.json();\n"
                                        '  await supabaseAdmin.from("profiles").update({ plan }).eq("id", "x");\n'))
                        .replace("  const user = await getUser(req);\n", "")},
            "admin": route("  await requireAdmin(user);\n  const { plan, userId } = await req.json();\n"
                           '  await supabaseAdmin.from("profiles").update({ plan }).eq("id", userId);\n'),
            "admin_path": route("  const { plan } = await req.json();\n"
                                '  await supabaseAdmin.from("profiles").update({ plan }).eq("id", user.id);\n',
                                "app/api/admin/plans/route.ts"),
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(files)["outcome"], "passed")


class FastApiTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_008, root)

    def test_python(self):
        head = ("import stripe\nfrom fastapi import APIRouter, Depends\nfrom pydantic import BaseModel\n"
                "router = APIRouter()\n\n\nclass Confirm(BaseModel):\n    plan: str\n    session_id: str\n\n\n"
                "@router.post('/confirm')\ndef confirm(body: Confirm, user=Depends(current_user)):\n")
        supabase = head + "    _client.table('profiles').update({'plan': body.plan}).eq('id', user.id).execute()\n"
        self.assertEqual(where(self.check({"app/billing.py": supabase})), [("app/billing.py", 14)])
        orm = head + "    user.plan = body.plan\n    db.commit()\n"
        self.assertEqual(where(self.check({"app/billing.py": orm})), [("app/billing.py", 14)])
        checked = head + ("    session = stripe.checkout.Session.retrieve(body.session_id)\n"
                          "    if session.payment_status == 'paid':\n"
                          "        _client.table('profiles').update({'plan': 'pro'}).eq('id', user.id).execute()\n")
        self.assertEqual(self.check({"app/billing.py": checked})["outcome"], "passed")


class ReviewTest(unittest.TestCase):
    """Cases from the stage 2f review."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_008, root)

    def test_still_reported(self):
        cases = {
            "admin_client": "  const supabase = createAdminClient();\n  const { plan } = await req.json();\n"
                            '  await supabase.from("profiles").update({ plan }).eq("id", user.id);\n',
            "notify_admin": "  const { plan } = await req.json();\n  await notifyAdmin(user);\n"
                            '  await supabaseAdmin.from("profiles").update({ plan }).eq("id", user.id);\n',
            "camel_case": "  const { receipt } = await req.json();\n"
                          "  await prisma.user.update({ where: { id: user.id }, data: { isPro: true } });\n",
            "object_variable": "  const { plan } = await req.json();\n  const updates = { plan, updated_at: new Date() };\n"
                               '  await supabaseAdmin.from("profiles").update(updates).eq("id", user.id);\n',
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(route(body))["outcome"], "failed")
        python = ("from fastapi import APIRouter, Depends\nrouter = APIRouter()\n\n\n@router.post('/upgrade')\n"
                  "def upgrade(plan: str, user=Depends(current_user)):\n    sb = get_supabase_admin()\n"
                  "    sb.table('profiles').update({'plan': plan}).eq('id', user.id).execute()\n")
        self.assertEqual(self.check({"app/up.py": python})["outcome"], "failed")

    def test_left_alone(self):
        cases = {
            "checkout": "  const { plan } = await req.json();\n"
                        "  const session = await stripe.checkout.sessions.create({ line_items: [] });\n"
                        '  await supabaseAdmin.from("checkout_sessions").insert({ id: session.id, user_id: user.id, '
                        'plan, status: "open" });\n',
            "paddle": "  const { transactionId } = await req.json();\n"
                      "  const txn = await paddle.transactions.get(transactionId);\n"
                      '  await supabaseAdmin.from("profiles").update({ plan: "pro" }).eq("id", user.id);\n',
            "lemon": "  const { orderId } = await req.json();\n  const order = await getOrder(orderId);\n"
                     '  await supabaseAdmin.from("profiles").update({ plan: "pro" }).eq("id", user.id);\n',
            "line_items": "  const { sessionId } = await req.json();\n"
                          "  const items = await stripe.checkout.sessions.listLineItems(sessionId);\n"
                          '  await supabaseAdmin.from("profiles").update({ is_pro: true }).eq("id", user.id);\n',
            "trial": "  const { product } = await req.json();\n"
                     '  await supabaseAdmin.from("profiles").update({ subscription_status: "trialing" })'
                     '.eq("id", user.id);\n',
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(route(body))["outcome"], "passed")
        python = ("from fastapi import APIRouter, Depends\nrouter = APIRouter()\n\n\n@router.post('/grant')\n"
                  "def grant(user_id: str, plan: str, admin=Depends(get_current_admin_user)):\n"
                  "    _client.table('profiles').update({'plan': plan}).eq('id', user_id).execute()\n")
        self.assertEqual(self.check({"app/grant.py": python})["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
