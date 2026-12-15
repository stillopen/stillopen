import unittest

import _path  # noqa: F401
from checks import ab_001
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where

NEXT_SIGN_IN = ('import { createClient } from "@supabase/supabase-js";\n'
                'const supabase = createClient("https://db.example", "public-anon");\n\n'
                "export async function POST(req: Request) {\n"
                "  const { email, password } = await req.json();\n"
                "%s"
                "  const { error } = await supabase.auth.signInWithPassword({ email, password });\n"
                "  return Response.json({ ok: !error });\n"
                "}\n")
LIMITED = ('  const { success } = await ratelimit.limit(email);\n'
           '  if (!success) return Response.json({ error: "Slow down" }, { status: 429 });\n')
SIGN_IN_ROUTE = "app/api/sign-in/route.ts"
FASTAPI_HEAD = ("from fastapi import FastAPI, Depends\nfrom passlib.hash import bcrypt\n"
                "app = FastAPI()\n\n")
FASTAPI_LOGIN = ("%s@app.post('/login')\n%s"
                 "def login(body: dict%s):\n"
                 "    if not verify_password(body['password'], load_hash(body['email'])):\n"
                 "        return {'ok': False}\n"
                 "    return {'ok': True}\n")


def express(routes):
    return ('const express = require("express");\nconst bcrypt = require("bcryptjs");\n'
            "const app = express();\n%s" % routes)


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(ab_001, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("app/api/auth/magic-link/route.ts", 5)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "POST /api/auth/magic-link (app/api/auth/magic-link/route.ts) calls "
                                            "signInWithOtp and no rate limit covers it.")
        self.assertEqual(found["headline"], "Anyone can make your app send sign-up, sign-in or reset emails nonstop")
        self.assertEqual([step["kind"] for step in found["trace"]], ["entry", "missing", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(ab_001, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class NextTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_001, root)

    def test_unlimited_sign_in_is_reported(self):
        result = self.check({SIGN_IN_ROUTE: NEXT_SIGN_IN % ""})
        self.assertEqual(where(result), [(SIGN_IN_ROUTE, 4)])
        found = result["findings"][0]
        self.assertEqual(found["headline"], "Anyone can guess passwords on your sign-in route as fast as they like")
        self.assertEqual(found["severity"], "medium")

    def test_limits_in_the_route_or_one_step_in(self):
        helper = ('import { Ratelimit } from "@upstash/ratelimit";\n'
                  "export async function guard(key: string) {\n"
                  "  const { success } = await authLimiter.limit(key);\n"
                  "  return success;\n}\n")
        cases = {
            "in_route": {SIGN_IN_ROUTE: NEXT_SIGN_IN % LIMITED},
            "helper": {SIGN_IN_ROUTE: NEXT_SIGN_IN % "  if (!(await guard(email))) return new Response(null, "
                                                     "{ status: 429 });\n",
                       "lib/guard.ts": helper},
            "named_helper": {SIGN_IN_ROUTE: NEXT_SIGN_IN % "  await checkRateLimit(req);\n"},
            "flexible": {SIGN_IN_ROUTE: NEXT_SIGN_IN % "  await loginLimiter.consume(email);\n"},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(files)["outcome"], "passed")

    def test_middleware_limits_only_the_paths_it_matches(self):
        middleware = ('import { NextResponse } from "next/server";\n'
                      "export async function middleware(req) {\n"
                      "  const { success } = await ratelimit.limit(req.ip ?? \"anon\");\n"
                      "  return success ? NextResponse.next() : new NextResponse(null, { status: 429 });\n}\n"
                      'export const config = { matcher: ["%s"] };\n')
        covered = {SIGN_IN_ROUTE: NEXT_SIGN_IN % "", "middleware.ts": middleware % "/api/:path*"}
        self.assertEqual(self.check(covered)["outcome"], "passed")
        elsewhere = {SIGN_IN_ROUTE: NEXT_SIGN_IN % "", "middleware.ts": middleware % "/dashboard/:path*"}
        self.assertEqual(self.check(elsewhere)["outcome"], "failed")

    def test_kinds_by_call(self):
        reset = NEXT_SIGN_IN.replace("signInWithPassword({ email, password })", "resetPasswordForEmail(email)")
        code = NEXT_SIGN_IN.replace("signInWithPassword({ email, password })",
                                    'verifyOtp({ email, token: password, type: "email" })')
        found = self.check({"app/api/reset/route.ts": reset % ""})["findings"][0]
        self.assertTrue(found["headline"].startswith("Anyone can make your app send"))
        found = self.check({"app/api/check/route.ts": code % ""})["findings"][0]
        self.assertEqual(found["headline"], "Anyone can guess one-time codes on your app as fast as they like")

    def test_path_words(self):
        bare = ("export async function POST(req: Request) {\n  const { email, password } = await req.json();\n"
                "  return Response.json(await signIn(email, password));\n}\n")
        self.assertEqual(where(self.check({"app/api/login/route.ts": bare})), [("app/api/login/route.ts", 1)])
        get_only = bare.replace("POST", "GET")
        self.assertEqual(self.check({"app/api/login/route.ts": get_only})["outcome"], "passed")
        for path in ("app/api/auth/callback/route.ts", "app/api/webhooks/signup/route.ts",
                     "app/api/cron/register/route.ts", "app/api/profile/route.ts"):
            with self.subTest(path):
                self.assertEqual(self.check({path: bare})["outcome"], "passed")

    def test_path_words_need_credentials_in_the_route(self):
        push = ("export async function POST(req: Request) {\n  const subscription = await req.json();\n"
                "  await savePushSubscription(subscription);\n  return Response.json({ ok: true });\n}\n")
        mfa = ("export async function POST(req: Request) {\n"
               '  const { data } = await supabase.auth.mfa.enroll({ factorType: "totp" });\n'
               "  return Response.json(data);\n}\n")
        resend = ("export async function POST(req: Request, { params }) {\n  await mailInvoice(params.id);\n"
                  "  return Response.json({ sent: true });\n}\n")
        for path, source in (("app/api/push/register/route.ts", push), ("app/register/route.ts", push),
                             ("app/api/account/mfa/route.ts", mfa), ("app/api/invoices/[id]/resend/route.ts", resend)):
            with self.subTest(path):
                self.assertEqual(self.check({path: source})["outcome"], "passed")
        signup = push.replace("const subscription", "const { email }").replace("savePushSubscription(subscription)",
                                                                              "createAccount(email)")
        self.assertEqual(self.check({"app/api/register/route.ts": signup})["outcome"], "failed")

    def test_hash_checks_by_library(self):
        route = ('import %s from "%s";\n'
                 "export async function POST(req: Request) {\n  const { email, password } = await req.json();\n"
                 "  const ok = await %s(password, await hashFor(email));\n  return Response.json({ ok });\n}\n")
        cases = {
            "bcrypt": ("bcrypt", "bcrypt", "bcrypt.compare"),
            "bcryptjs_named": ("{ compare }", "bcryptjs", "compare"),
            "argon2": ("* as argon2", "argon2", "argon2.verify"),
        }
        for name, (binding, module, call) in cases.items():
            with self.subTest(name):
                result = self.check({"app/api/session/route.ts": route % (binding, module, call)})
                self.assertEqual(result["findings"][0]["headline"],
                                 "Anyone can guess passwords on your sign-in route as fast as they like")
        other = route % ("{ compare }", "./strings", "compare")
        self.assertEqual(self.check({"app/api/session/route.ts": other})["outcome"], "passed")

    def test_supabase_email_confirmation_is_not_a_code_check(self):
        confirm = ('import { type NextRequest } from "next/server";\n'
                   "export async function GET(request: NextRequest) {\n"
                   '  const token_hash = request.nextUrl.searchParams.get("token_hash");\n'
                   '  const { error } = await supabase.auth.verifyOtp({ type: "email", token_hash });\n'
                   "  return Response.redirect(error ? \"/error\" : \"/\");\n}\n")
        self.assertEqual(self.check({"app/auth/confirm/route.ts": confirm})["outcome"], "passed")

    def test_sign_in_one_step_in_points_at_the_helper(self):
        helper = ('import { supabase } from "@/lib/supabase";\n'
                  "export async function login(email: string, password: string) {\n"
                  "  return supabase.auth.signInWithPassword({ email, password });\n}\n")
        route = ('import { login } from "@/lib/auth";\nexport async function POST(req: Request) {\n'
                 "  const { email, password } = await req.json();\n  return Response.json(await login(email, password));\n"
                 "}\n")
        found = self.check({"app/api/session/route.ts": route, "lib/auth.ts": helper})["findings"][0]
        self.assertIn("calls login(), which calls signInWithPassword", found["actually"])
        flaw = [step for step in found["trace"] if step["kind"] == "flaw"][0]
        self.assertEqual((flaw["location"]["path"], flaw["location"]["line"]), ("lib/auth.ts", 3))

    def test_tests_and_browser_sign_in_are_left_alone(self):
        page = ('"use client";\nimport { supabase } from "@/lib/supabase";\n'
                "export default function Page() {\n"
                "  return <form onSubmit={() => supabase.auth.signInWithPassword({ email: 'a', password: 'b' })} />;\n"
                "}\n")
        files = {"app/login/page.tsx": page, "app/api/sign-in/route.test.ts": NEXT_SIGN_IN % ""}
        self.assertEqual(self.check(files)["outcome"], "passed")


class FastApiTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_001, root)

    def login(self, head="", decorator="", params=""):
        return {"app/main.py": FASTAPI_LOGIN % (FASTAPI_HEAD + head, decorator, params)}

    def test_unlimited_login_is_reported(self):
        result = self.check(self.login())
        self.assertEqual(where(result), [("app/main.py", 6)])
        self.assertIn("calls verify_password", result["findings"][0]["actually"])

    def test_limits(self):
        slowapi = "from slowapi import Limiter\nlimiter = Limiter(key_func=lambda r: r.client.host)\n"
        cases = {
            "slowapi": self.login(slowapi, "@limiter.limit('5/minute')\n", ", request=None"),
            "dependency": self.login("from fastapi_limiter.depends import RateLimiter\n",
                                     "", ", _=Depends(RateLimiter(times=5, seconds=60))"),
            "route_dependencies": {"app/main.py": (FASTAPI_LOGIN % (FASTAPI_HEAD, "", "")).replace(
                "@app.post('/login')", "@app.post('/login', dependencies=[Depends(RateLimiter(times=5, seconds=60))])")},
            "default_limits": self.login("from slowapi import Limiter\nfrom slowapi.middleware import "
                                         "SlowAPIMiddleware\nlimiter = Limiter(key_func=lambda r: r.client.host, "
                                         "default_limits=['100/hour'])\napp.add_middleware(SlowAPIMiddleware)\n"),
            "limits_hit": self.login("from limits import RateLimitItemPerMinute\n", "", "").copy(),
        }
        cases["limits_hit"]["app/main.py"] = cases["limits_hit"]["app/main.py"].replace(
            "    if not verify_password", "    if not limiter.hit(FIVE, body['email']):\n"
                                         "        return {'ok': False}\n    if not verify_password")
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(files)["outcome"], "passed")

    def test_default_limits_need_the_middleware(self):
        files = self.login("from slowapi import Limiter\nlimiter = Limiter(key_func=lambda r: r.client.host, "
                           "default_limits=['100/hour'])\n")
        self.assertEqual(self.check(files)["outcome"], "failed")


class ExpressTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_001, root)

    def test_unlimited_route_is_reported(self):
        routes = ('app.post("/login", async (req, res) => {\n'
                  "  const ok = bcrypt.compareSync(req.body.password, hashFor(req.body.email));\n"
                  "  res.json({ ok });\n});\n")
        result = self.check({"server.js": express(routes)})
        self.assertEqual(where(result), [("server.js", 4)])
        self.assertIn("POST /login", result["findings"][0]["actually"])

    def test_route_and_app_middleware(self):
        route = ('app.post("/auth/login", %s(req, res) => {\n'
                 "  res.json({ ok: bcrypt.compareSync(req.body.password, hashFor(req.body.email)) });\n});\n")
        limiter = 'const rateLimit = require("express-rate-limit");\nconst loginLimiter = rateLimit({ limit: 5 });\n'
        on_route = express(limiter + route % "loginLimiter, ")
        self.assertEqual(self.check({"server.js": on_route})["outcome"], "passed")
        on_prefix = express(limiter + 'app.use("/auth", loginLimiter);\n' + route % "")
        self.assertEqual(self.check({"server.js": on_prefix})["outcome"], "passed")
        other_prefix = express(limiter + 'app.use("/api", loginLimiter);\n' + route % "")
        self.assertEqual(self.check({"server.js": other_prefix})["outcome"], "failed")
        everywhere = express(limiter + "app.use(loginLimiter);\n" + route % "")
        self.assertEqual(self.check({"server.js": everywhere})["outcome"], "passed")

    def test_limiters_known_by_their_library_whatever_their_name(self):
        """A reviewer's false positive: a limiter whose name does not say so (authLimit) was not seen."""
        route = ('app.post("/api/login", %s async (req, res) => {\n'
                 "  res.json({ ok: await bcrypt.compare(req.body.password, hashFor(req.body.email)) });\n});\n")
        made = {
            "require": 'const rateLimit = require("express-rate-limit");\n'
                       "const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 5 });\n",
            "named_import": 'import { rateLimit } from "express-rate-limit";\n'
                            "const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 5 });\n",
            "slow_down": 'const { slowDown } = require("express-slow-down");\n'
                         "const authLimit = slowDown({ windowMs: 15 * 60 * 1000, delayAfter: 1 });\n",
        }
        for name, limiter in made.items():
            with self.subTest(name):
                on_route = express(limiter + route % "authLimit,")
                self.assertEqual(self.check({"server.js": on_route})["outcome"], "passed")
                on_prefix = express(limiter + 'app.use("/api/login", authLimit);\n' + route % "")
                self.assertEqual(self.check({"server.js": on_prefix})["outcome"], "passed")
        shared = {"middleware/limits.js": made["require"] + "module.exports = { authLimit };\n",
                  "server.js": express('const { authLimit } = require("./middleware/limits");\n'
                                       + route % "authLimit,")}
        self.assertEqual(self.check(shared)["outcome"], "passed")

    def test_middleware_that_is_no_limiter_still_fails(self):
        route = ('app.post("/api/login", %s async (req, res) => {\n'
                 "  res.json({ ok: await bcrypt.compare(req.body.password, hashFor(req.body.email)) });\n});\n")
        own = "const authLimit = sizeCheck({ limit: 5 });\n"
        self.assertEqual(self.check({"server.js": express(own + route % "authLimit,")})["outcome"], "failed")
        elsewhere = ('const rateLimit = require("express-rate-limit");\nconst authLimit = rateLimit({ limit: 5 });\n'
                     'app.use("/api/orders", authLimit);\n')
        self.assertEqual(self.check({"server.js": express(elsewhere + route % "")})["outcome"], "failed")


if __name__ == "__main__":
    unittest.main()
