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
            "helper": {SIGN_IN_ROUTE: 'import { guard } from "@/lib/guard";\n' + NEXT_SIGN_IN % (
                "  if (!(await guard(email))) return new Response(null, { status: 429 });\n"),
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

    def test_asgi_ratelimit_patterns(self):
        """asgi-ratelimit's RateLimitMiddleware limits the paths its config's patterns match. A real project builds
        the config from tables spread into one another and picks one by environment, in a factory app.add_middleware
        is given."""
        limits = ("from ratelimit import RateLimitMiddleware, Rule\nfrom ratelimit.backends.redis import RedisBackend\n"
                  "\n_AUTH_RULES = {\n    '^/v1/auth/totp': [Rule(minute=6, block_time=900)],\n}\n"
                  "_BASE = {\n    '^/v1/refunds': [Rule(method='post', hour=10)],\n}\n"
                  "_PRODUCTION = {**_BASE, %s}\n\n\n"
                  "def get_middleware(app, redis):\n    if settings.ENV == 'production':\n"
                  "        rules = _PRODUCTION\n    else:\n        rules = {}\n"
                  "    return RateLimitMiddleware(app, authenticate, RedisBackend(redis), rules)\n\n\n"
                  "def get_auth_middleware(app, redis):\n"
                  "    rules = _AUTH_RULES if settings.ENV == 'production' else {}\n"
                  "    return RateLimitMiddleware(app, authenticate, RedisBackend(redis), config=rules)\n")
        app = ("from fastapi import FastAPI, APIRouter\nfrom app import rate_limit\napp = FastAPI()\n"
               "app.add_middleware(rate_limit.get_middleware, redis=redis)\n"
               "router = APIRouter(prefix='/v1')\n\n\n@router.post('/%s')\ndef login(body: dict):\n"
               "    if not verify_password(body['password'], load_hash(body['email'])):\n"
               "        return {'ok': False}\n    return {'ok': True}\n\n\napp.include_router(router)\n")
        def files(catch_all, route):
            return {"app/rate_limit.py": limits % catch_all, "app/main.py": app % route}
        for name, catch_all, route in (("its own pattern", "", "auth/totp"),
                                       ("the catch-all", "'^/v1': [Rule(second=100)]", "login")):
            with self.subTest(name):
                self.assertEqual(self.check(files(catch_all, route))["outcome"], "passed")
        self.assertEqual(where(self.check(files("", "login"))), [("app/main.py", 9)],
                         "no pattern matches /v1/login")
        posts_only = files("", "refunds")
        posts_only["app/main.py"] = posts_only["app/main.py"].replace("@router.post", "@router.put")
        self.assertEqual(self.check(posts_only)["outcome"], "failed", "the /v1/refunds rule limits POST only")
        self.assertEqual(self.check(files("", "refunds"))["outcome"], "passed")
        other_library = files("'^/v1': [Rule(second=100)]", "login")
        other_library["app/rate_limit.py"] = other_library["app/rate_limit.py"].replace(
            "from ratelimit import RateLimitMiddleware", "from someone.else import RateLimitMiddleware")
        self.assertEqual(self.check(other_library)["outcome"], "failed", "only asgi-ratelimit's middleware")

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



PAGES_HANDLER = ("export default async function handler(req, res) {\n"
                 '  if (req.method === "POST") await handlePOST(req, res);\n}\n')


class NamesTest(unittest.TestCase):
    """A real-world false positive: every route file had its own handlePOST, and each was read as the one in
    forgot-password.ts, so team and billing routes were reported for a reset email they never send."""

    def check(self, files):
        files = dict(files, **{"package.json": '{"dependencies":{"next":"14.0.0"}}'})
        with TempProject(files) as root:
            return run_check(ab_001, root)

    def test_each_file_keeps_its_own_helper(self):
        forgot = ('import { sendPasswordResetEmail } from "@/lib/email";\n' + PAGES_HANDLER
                  + "const handlePOST = async (req, res) => {\n  await sendPasswordResetEmail(req.body.email);\n"
                    "  res.json({});\n};\n")
        teams = PAGES_HANDLER + ("const handlePOST = async (req, res) => {\n"
                                 "  res.json({ team: await createTeam(req.body.name) });\n};\n")
        result = self.check({"pages/api/auth/forgot-password.ts": forgot, "pages/api/teams.ts": teams})
        self.assertEqual(where(result), [("pages/api/auth/forgot-password.ts", 2)])
        self.assertIn("calls handlePOST(), which calls sendPasswordResetEmail", result["findings"][0]["actually"])

    def test_a_helper_is_followed_only_where_it_is_imported(self):
        helper = ('import bcrypt from "bcrypt";\n'
                  "export async function checkLogin(email, password) {\n"
                  "  return bcrypt.compare(password, await hashFor(email));\n}\n")
        route = ("%sexport async function POST(req: Request) {\n  const body = await req.json();\n"
                 "  return Response.json(await checkLogin(body.email, body.password));\n}\n")
        imported = {"app/api/session/route.ts": route % 'import { checkLogin } from "../../../lib/auth";\n',
                    "lib/auth.ts": helper}
        self.assertEqual(where(self.check(imported)), [("app/api/session/route.ts", 2)])
        barrel = {"app/api/session/route.ts": route % 'import { checkLogin } from "@/lib";\n',
                  "lib/index.ts": 'export * from "./auth";\n', "lib/auth.ts": helper}
        self.assertEqual(where(self.check(barrel)), [("app/api/session/route.ts", 2)])
        base_url = {"app/api/session/route.ts": route % 'import { checkLogin } from "lib/auth";\n',
                    "lib/auth.ts": helper}
        self.assertEqual(where(self.check(base_url)), [("app/api/session/route.ts", 2)])
        private = helper.replace("export async function", "async function")
        own = route % "async function checkLogin(email, password) {\n  return lookup(email, password);\n}\n"
        self.assertEqual(self.check({"app/api/session/route.ts": own, "lib/auth.ts": private})["outcome"], "passed")

    def test_python_helpers_by_import(self):
        crud = "from app.security import verify_password\n\ndef authenticate(email, password):\n" \
               "    return verify_password(password, lookup(email))\n"
        security = "def verify_password(plain, hashed):\n    return plain == hashed\n"
        route = ("from fastapi import APIRouter\n%s\nrouter = APIRouter()\n\n\n@router.post('/access-token')\n"
                 "def token(form: dict):\n    return %s(form['username'], form['password'])\n")
        module = {"app/crud.py": crud, "app/security.py": security,
                  "app/routes/login.py": route % ("from app import crud", "crud.authenticate")}
        self.assertEqual(where(self.check(module)), [("app/routes/login.py", 7)])
        other = {"app/crud.py": crud, "app/security.py": security,
                 "app/routes/login.py": route % ("from app.tokens import authenticate", "authenticate"),
                 "app/tokens.py": "def authenticate(username, password):\n    return issue(username)\n"}
        self.assertEqual(self.check(other)["outcome"], "passed")


class ResetTest(unittest.TestCase):
    """Real-world false positives: the second step of a password reset (a token from the email and a new password)
    was read as a route that sends emails."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_001, root)

    def test_the_step_that_takes_the_token_is_no_email_route(self):
        fastapi = ("from fastapi import APIRouter\nfrom pydantic import BaseModel\nrouter = APIRouter()\n\n\n"
                   "class NewPassword(BaseModel):\n    token: str\n    new_password: str\n\n\n"
                   "@router.post('/reset-password/')\ndef reset_password(body: NewPassword):\n"
                   "    email = verify_password_reset_token(token=body.token)\n"
                   "    user = get_user_by_email(email=email)\n    update_user(user, password=body.new_password)\n")
        self.assertEqual(self.check({"app/login.py": fastapi})["outcome"], "passed")
        pages = (PAGES_HANDLER + "const handlePOST = async (req, res) => {\n"
                 "  const { token, password } = req.body;\n  const reset = await getPasswordReset(token);\n"
                 "  await updateUser({ where: { email: reset.email }, data: { password: await hashPassword(password) } });\n"
                 "  res.json({});\n};\n")
        self.assertEqual(self.check({"pages/api/auth/reset-password.ts": pages})["outcome"], "passed")

    def test_a_reset_route_that_sends_the_email_is_still_reported(self):
        request = (PAGES_HANDLER + "const handlePOST = async (req, res) => {\n  const { email } = req.body;\n"
                   "  const token = crypto.randomBytes(32).toString('hex');\n  await savePasswordReset(email, token);\n"
                   "  await mailer.deliver(email, `reset?token=${token}&password=new`);\n  res.json({});\n};\n")
        result = self.check({"pages/api/auth/reset-password.ts": request})
        self.assertEqual(result["findings"][0]["headline"],
                         "Anyone can make your app send sign-up, sign-in or reset emails nonstop")

    def test_password_recovery_and_sign_up_paths(self):
        recovery = ("from fastapi import APIRouter\nrouter = APIRouter()\n\n\n"
                    "@router.post('/password-recovery/{email}')\ndef recover_password(email: str):\n"
                    "    token = generate_password_reset_token(email=email)\n"
                    "    send_email(email_to=email, html_content=token)\n")
        found = self.check({"app/login.py": recovery})["findings"][0]
        self.assertIn("POST /password-recovery/{email}", found["actually"])
        html = recovery.replace("/password-recovery/{email}", "/password-recovery-html-content/{email}")
        self.assertEqual(self.check({"app/login.py": html})["outcome"], "passed")
        signup = ("from fastapi import APIRouter\nrouter = APIRouter()\n\n\n@router.post('/signup')\n"
                  "def register_user(user_in: UserRegister):\n    if get_user_by_email(email=user_in.email):\n"
                  "        raise HTTPException(400)\n    return create_user(user_in)\n")
        found = self.check({"app/users.py": signup})["findings"][0]
        self.assertEqual(found["headline"], "Anyone can create accounts on your app as fast as they like")
        self.assertIn("is a sign-up route", found["actually"])


class NestedExpressTest(unittest.TestCase):
    """A real-world false positive: app.use("/v1", routes) and, in routes, a loop of router.use(r.path, r.route)
    left the routes without their /v1/auth prefix, so app.use("/v1/auth", authLimiter) was not seen to cover them."""

    APP = ('const express = require("express");\nconst rateLimit = require("express-rate-limit");\n'
           'const routes = require("./routes");\nconst app = express();\n'
           "const authLimiter = rateLimit({ windowMs: 900000, max: 20%s });\n"
           'app.use("/v1/auth", authLimiter);\napp.use("/v1", routes);\nmodule.exports = app;\n')
    INDEX = ('const express = require("express");\nconst authRoute = require("./auth.route");\n'
             "const router = express.Router();\n%s\nmodule.exports = router;\n")
    LOOP = ("const defaultRoutes = [{ path: \"/auth\", route: authRoute }];\n"
            "defaultRoutes.forEach((route) => {\n  router.use(route.path, route.route);\n});\n")
    AUTH = ('const express = require("express");\nconst bcrypt = require("bcryptjs");\n'
            "const router = express.Router();\n"
            'router.post("/login", async (req, res) => {\n'
            "  res.json({ ok: bcrypt.compareSync(req.body.password, hashFor(req.body.email)) });\n});\n"
            'router.post("/forgot-password", async (req, res) => {\n'
            "  await sendResetPasswordEmail(req.body.email);\n  res.status(204).send();\n});\n"
            "module.exports = router;\n")

    def check(self, app, index):
        files = {"src/app.js": app, "src/routes/index.js": self.INDEX % index, "src/routes/auth.route.js": self.AUTH}
        with TempProject(files) as root:
            return run_check(ab_001, root)

    def test_nested_and_looped_mounts_take_every_prefix(self):
        for name, index in (("literal", 'router.use("/auth", authRoute);'), ("loop", self.LOOP),
                            ("destructured", self.LOOP.replace("(route) =>", "({ path, route }) =>")
                             .replace("route.path, route.route", "path, route")),
                            ("for_of", self.LOOP.replace("defaultRoutes.forEach((route) => {", "for (const route of "
                                                         "defaultRoutes) {").replace("});", "}"))):
            with self.subTest(name):
                self.assertEqual(self.check(self.APP % "", index)["outcome"], "passed")
        elsewhere = (self.APP % "").replace('app.use("/v1/auth", authLimiter)', 'app.use("/v2/auth", authLimiter)')
        self.assertEqual(len(self.check(elsewhere, self.LOOP)["findings"]), 2)

    def test_a_limiter_that_skips_successful_requests_does_not_limit_emails(self):
        """express-rate-limit's docs: with skipSuccessfulRequests, a request answered below 400 is not counted, so a
        sent email (a 204) never counts toward the limit, while a failed sign-in (a 401) does."""
        result = self.check(self.APP % ", skipSuccessfulRequests: true", self.LOOP)
        self.assertEqual(where(result), [("src/routes/auth.route.js", 7)])
        self.assertIn("POST /v1/auth/forgot-password", result["findings"][0]["actually"])
        imported = {"src/app.js": (self.APP % "").replace(
            'const authLimiter = rateLimit({ windowMs: 900000, max: 20 });\n',
            'const { authLimiter } = require("./limits");\n'),
            "src/limits.js": 'const rateLimit = require("express-rate-limit");\n'
                             "const authLimiter = rateLimit({ max: 20, skipSuccessfulRequests: true });\n"
                             "module.exports = { authLimiter };\n",
            "src/routes/index.js": self.INDEX % self.LOOP, "src/routes/auth.route.js": self.AUTH}
        with TempProject(imported) as root:
            self.assertEqual(where(run_check(ab_001, root)), [("src/routes/auth.route.js", 7)])

    def test_controllers_wrapped_in_a_pass_through(self):
        controller = ('const catchAsync = require("../utils/catchAsync");\n'
                      "const register = catchAsync(async (req, res) => {\n"
                      "  res.status(201).send(await createUser(req.body.email, req.body.password));\n});\n"
                      "module.exports = { register };\n")
        catch = "const catchAsync = (fn) => (req, res, next) => {\n  Promise.resolve(fn(req, res, next)).catch(next);\n};\n" \
                "module.exports = catchAsync;\n"
        route = ('const express = require("express");\nconst authController = require("../controllers/auth");\n'
                 "const router = express.Router();\nrouter.post(\"/register\", authController.register);\n"
                 "module.exports = router;\n")
        files = {"src/controllers/auth.js": controller, "src/utils/catchAsync.js": catch, "src/routes/auth.js": route}
        with TempProject(files) as root:
            result = run_check(ab_001, root)
        self.assertEqual(where(result), [("src/routes/auth.js", 4)])
        self.assertEqual(result["findings"][0]["headline"], "Anyone can create accounts on your app as fast as they like")
        logs = dict(files, **{"src/utils/catchAsync.js": catch.replace("fn(req, res, next)", "log(req)")})
        with TempProject(logs) as root:
            self.assertEqual(run_check(ab_001, root)["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
