import unittest

import _path  # noqa: F401
from checks import pw_005
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where

ROUTE = "app/api/data/route.ts"
NEXT = ("export async function GET(req: Request) {\n"
        "%s"
        "  return Response.json({ ok: true });\n}\n")


def next_route(body, path=ROUTE):
    return {path: NEXT % body}


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(pw_005, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("app/api/insights/route.ts", 12)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "GET /api/insights (app/api/insights/route.ts) reads plan from the query "
                                            "string and decides paid access on it.")
        self.assertEqual([step["kind"] for step in found["trace"]], ["entry", "flaw", "flaw", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(pw_005, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class NextTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(pw_005, root)

    def test_decisions_on_request_plans(self):
        cases = {
            "query": '  const plan = new URL(req.url).searchParams.get("plan");\n'
                     '  if (plan === "pro") return Response.json({ full: true });\n',
            "header": '  const tier = req.headers.get("x-tier");\n'
                      '  if ("premium" === tier) return Response.json({ full: true });\n',
            "cookie": '  const { cookies } = await import("next/headers");\n'
                      '  if (cookies().get("plan")?.value === "pro") return Response.json({ full: true });\n',
            "not_free": '  const plan = new URL(req.url).searchParams.get("plan") ?? "free";\n'
                        '  if (plan !== "free") return Response.json({ full: true });\n',
            "includes": '  const tier = new URL(req.url).searchParams.get("tier");\n'
                        '  if (["pro", "team"].includes(tier)) return Response.json({ full: true });\n',
            "flag": "  const { isPro } = await req.json();\n  if (isPro) return Response.json({ full: true });\n",
            "body_flag": "  const body = await req.json();\n  return Response.json(body.premium ? FULL : TEASER);\n",
            "inline": '  if (new URL(req.url).searchParams.get("plan") === "pro") return Response.json({});\n',
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(next_route(body))["outcome"], "failed")

    def test_left_alone(self):
        cases = {
            "filter": '  const plan = new URL(req.url).searchParams.get("plan");\n'
                      '  let query = db.from("users").select("*");\n  if (plan) query = query.eq("plan", plan);\n',
            "plan_id": '  const planId = new URL(req.url).searchParams.get("planId");\n'
                       '  if (planId === "pro") return Response.json({});\n',
            "server_plan": '  const user = await getUser(req);\n  if (user?.plan === "pro") return Response.json({});\n',
            "stripe": '  const { plan } = await req.json();\n'
                      '  if (plan === "pro") await stripe.checkout.sessions.create({ line_items: [] });\n',
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(next_route(body))["outcome"], "passed")
        checkout = '  const plan = new URL(req.url).searchParams.get("plan");\n  if (plan === "pro") price = PRO;\n'
        self.assertEqual(self.check(next_route(checkout, "app/api/checkout/route.ts"))["outcome"], "passed")

    def test_express(self):
        source = ('const express = require("express");\nconst app = express();\n'
                  'app.get("/data", (req, res) => {\n'
                  '  if (req.query.plan === "pro") return res.json({ full: true });\n  res.json({});\n});\n')
        self.assertEqual(where(self.check({"server.js": source})), [("server.js", 4)])


class FastApiTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(pw_005, root)

    def test_python_decisions(self):
        head = ("from fastapi import Depends, FastAPI, Header, Request\nfrom pydantic import BaseModel\napp = FastAPI()\n"
                "\n\nclass Ask(BaseModel):\n    question: str\n    is_pro: bool = False\n\n\n")
        cases = {
            "query": ("@app.get('/data')\ndef data(plan: str = 'free'):\n    if plan == 'pro':\n"
                      "        return {'full': True}\n    return {}\n", 13),
            "header": ("@app.get('/data')\ndef data(x_plan: str = Header('free')):\n    if x_plan in ('pro', 'team'):\n"
                       "        return {'full': True}\n    return {}\n", 13),
            "model": ("@app.post('/data')\ndef data(body: Ask):\n    if body.is_pro:\n        return {'full': True}\n"
                      "    return {}\n", 13),
            "request": ("@app.get('/data')\ndef data(request: Request):\n"
                        "    if request.query_params.get('tier') == 'premium':\n        return {'full': True}\n"
                        "    return {}\n", 13),
        }
        for name, (route, line) in cases.items():
            with self.subTest(name):
                self.assertEqual(where(self.check({"api/main.py": head + route})), [("api/main.py", line)])
        server = ("@app.get('/data')\ndef data(user=Depends(current_user)):\n    if user.plan == 'pro':\n"
                  "        return {'full': True}\n    return {}\n")
        self.assertEqual(self.check({"api/main.py": head + server})["outcome"], "passed")


class ReviewTest(unittest.TestCase):
    """Cases from the stage 2f review."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(pw_005, root)

    def test_still_decisions(self):
        cases = {
            "cookie_store": '  const { cookies } = await import("next/headers");\n'
                            "  const cookieStore = await cookies();\n"
                            '  if (cookieStore.get("plan")?.value !== "pro") return Response.json({ teaser: true });\n',
            "header_store": "  const h = headers();\n"
                            '  if (h.get("x-plan") === "pro") return Response.json({ full: true });\n',
            "derived": '  const plan = new URL(req.url).searchParams.get("plan");\n  const full = plan === "pro";\n'
                       "  if (full) return Response.json({ full: true });\n",
            "ternary_data": '  const plan = new URL(req.url).searchParams.get("plan");\n'
                            '  return Response.json(plan === "pro" ? FULL : TEASER);\n',
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(next_route(body))["outcome"], "failed")

    def test_left_alone(self):
        cases = {
            "validation": ("app/api/feedback/route.ts",
                           "  const { plan, message } = await req.json();\n"
                           '  if (plan !== "free" && plan !== "pro") return Response.json({}, { status: 400 });\n'),
            "newsletter": ("app/api/preferences/route.ts",
                           "  const { subscribed } = await req.json();\n"
                           "  if (subscribed) await resend.contacts.create({ email: 'a@b.example' });\n"),
            "invoice_paid": ("app/api/invoices/[id]/route.ts",
                             "  const { paid } = await req.json();\n"
                             '  return Response.json({ status: paid ? "paid" : "open" });\n'),
            "subscription_path": ("app/api/subscription/route.ts",
                                  "  const { plan } = await req.json();\n"
                                  '  if (plan === "free") return Response.json({ cancel: true });\n'),
            "stripe_call": ("app/api/me/route.ts",
                            "  const { plan } = await req.json();\n"
                            '  if (plan === "pro") await stripe.subscriptions.update("sub_1", {});\n'),
            "prices": ("app/api/prices/route.ts",
                       '  const tier = new URL(req.url).searchParams.get("tier");\n'
                       '  if (tier === "pro") return Response.json({ amount: 2000 });\n'),
            "admin": ("app/api/users/[id]/route.ts",
                      "  await requireAdmin(req);\n  const { plan } = await req.json();\n"
                      '  if (plan === "pro") return Response.json({ upgraded: true });\n'),
            "flag_filter": ("app/api/reports/route.ts",
                            '  const premium = new URL(req.url).searchParams.get("premium");\n'
                            '  let q = db.from("reports").select("*");\n'
                            '  if (premium) q = q.eq("is_premium", true);\n'),
            "label": ("app/api/me/route.ts",
                      '  const plan = new URL(req.url).searchParams.get("plan");\n'
                      '  return Response.json({ label: plan === "pro" ? "Pro plan" : "Free plan" });\n'),
            "analytics": ("app/api/track/route.ts",
                          "  const { plan } = await req.json();\n"
                          '  analytics.track({ properties: { isPaid: plan !== "free" } });\n'),
            "meal_plan": ("app/api/meals/route.ts",
                          "  const { mealPlan } = await req.json();\n"
                          '  if (mealPlan === "pro") return Response.json({});\n'),
            "workout": ("app/api/workouts/route.ts",
                        "  const { plan } = await req.json();\n"
                        '  if (plan === "starter") return Response.json({ weeks: 4 });\n'),
        }
        for name, (path, body) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(next_route(body, path))["outcome"], "passed")

    def test_python_display_and_validation(self):
        head = "from fastapi import FastAPI\napp = FastAPI()\n\n\n@app.get('/x')\ndef x(plan: str = 'free'):\n"
        label = head + "    return {'text': 'Thanks' if plan == 'pro' else 'Try Pro'}\n"
        known = head + "    if plan not in ('free', 'pro'):\n        raise ValueError('plan')\n    return {}\n"
        derived = head + "    full = plan == 'pro'\n    if full:\n        return {'full': True}\n    return {}\n"
        self.assertEqual(self.check({"api/main.py": label})["outcome"], "passed")
        self.assertEqual(self.check({"api/main.py": known})["outcome"], "passed")
        self.assertEqual(self.check({"api/main.py": derived})["outcome"], "failed")


class ServerPlanTest(unittest.TestCase):
    """The review of PW-005: a requested tier checked against the plan the server holds decides nothing alone."""

    JS = ('import { getUser } from "@/lib/auth";\nexport async function GET(req: Request) {\n'
          "  const user = await getUser(req);\n  const tier = new URL(req.url).searchParams.get(\"tier\");\n%s\n"
          "  return Response.json(await loadReport(tier));\n}\n")
    PY = ("from fastapi import APIRouter, Depends, HTTPException\nrouter = APIRouter()\n\n\n@router.get('/reports')\n"
          "def report(tier: str, user=Depends(current_user)):\n%s\n    return load_report(tier)\n")

    def outcome(self, files):
        with TempProject(files) as root:
            return run_check(pw_005, root)["outcome"]

    def js(self, body):
        return self.outcome({"app/api/reports/route.ts": self.JS % body})

    def py(self, body):
        return self.outcome({"app/reports.py": self.PY % body})

    def test_checked_against_the_server_plan(self):
        for body in ('  if (tier === "pro" && user.plan !== "pro") return new Response("no", { status: 403 });',
                     '  if (tier === "pro" && !user.isPro) return new Response("no", { status: 403 });',
                     '  if (tier === "pro" && session.user.plan !== "pro") return new Response(null, { status: 403 });',
                     '  if (tier === "pro" && user.subscription?.status !== "active") return new Response(null);',
                     '  const denied = tier === "pro" && user.plan !== "pro";\n  if (denied) return new Response(null);',
                     '  const data = tier === "pro" && user.isPro ? await loadPro() : await loadFree();'):
            with self.subTest(body):
                self.assertEqual(self.js(body), "passed")
        for body in ('    if tier == "pro" and user.plan != "pro":\n        raise HTTPException(403)',
                     '    denied = tier == "pro" and not user.is_pro\n    if denied:\n        raise HTTPException(403)',
                     '    data = load_pro() if tier == "pro" and user.plan == "pro" else load_free()'):
            with self.subTest(body):
                self.assertEqual(self.py(body), "passed")

    def test_still_decided_by_the_request(self):
        for body in ('  if (tier !== "pro") return new Response("no", { status: 403 });',
                     '  if (tier === "pro" || user.plan === "pro") return Response.json(await loadPro());',
                     '  if (tier === "pro" && (user.plan ?? tier) !== "pro") return new Response(null);',
                     '  const selected = PLANS[tier];\n  if (tier === "pro" && selected.paid) return Response.json({});',
                     '  const body = await req.json();\n  if (tier === "pro" && body.user.plan !== "pro") return null;',
                     '  // if (tier === "pro" && user.plan !== "pro") return null;\n  if (tier === "pro") return null;'):
            with self.subTest(body):
                self.assertEqual(self.js(body), "failed")
        for body in ('    if tier != "pro":\n        raise HTTPException(403)',
                     '    if tier == "pro" or user.plan == "pro":\n        return load_pro()'):
            with self.subTest(body):
                self.assertEqual(self.py(body), "failed")


if __name__ == "__main__":
    unittest.main()
