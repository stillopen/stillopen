import unittest

import _path  # noqa: F401
from fixtures import TempProject, demo_app
from lib import context, handlers

EXPRESS = ('const express = require("express");\nconst app = express();\n'
           'app.get("/health", (req, res) => res.send("ok"));\n'
           'app.post("/orders", requireUser, async function (req, res) {\n  res.json(await place(req));\n});\n'
           'router.delete("/orders/:id", async (req, res) => {\n  res.sendStatus(204);\n});\n'
           'app.get(path, (req, res) => res.send("dynamic paths are not read"));\n')


def listed(files):
    with TempProject(files) as root:
        ctx = context.Context(root)
        return sorted((h.framework, h.method, h.path, h.file, h.line) for h in handlers.handlers(ctx))


class HandlersTest(unittest.TestCase):
    def test_express_routes(self):
        self.assertEqual(listed({"server.js": EXPRESS}), [
            ("express", "DELETE", "/orders/:id", "server.js", 7),
            ("express", "GET", "/health", "server.js", 3),
            ("express", "POST", "/orders", "server.js", 4),
        ])

    def test_express_route_middleware_is_kept(self):
        with TempProject({"server.js": EXPRESS}) as root:
            ctx = context.Context(root)
            orders = [h for h in handlers.handlers(ctx) if h.path == "/orders"][0]
            self.assertEqual(orders.middleware, ["requireUser"])

    def test_next_and_fastapi_routes(self):
        files = {
            "app/api/notes/[id]/route.ts": "export async function GET() {\n  return Response.json([]);\n}\n"
                                           "export async function PATCH() {\n  return Response.json({});\n}\n",
            "api/main.py": "from fastapi import FastAPI\napp = FastAPI()\n\n@app.post('/notes')\n"
                           "def create():\n    return {}\n",
            "app/api/notes/route.test.ts": "export async function GET() {\n  return Response.json([]);\n}\n",
        }
        self.assertEqual(listed(files), [
            ("fastapi", "POST", "/notes", "api/main.py", 5),
            ("nextjs", "GET", "/api/notes/[id]", "app/api/notes/[id]/route.ts", 1),
            ("nextjs", "PATCH", "/api/notes/[id]", "app/api/notes/[id]/route.ts", 4),
        ])

    def test_demo_routes_have_no_limits_in_the_vulnerable_twin(self):
        ctx = context.Context(demo_app("vulnerable"))
        found = handlers.handlers(ctx)
        limits = handlers.global_limits(ctx)
        self.assertEqual((limits["fastapi_folders"], limits["express"], limits["middleware"]), ([], [], {}))
        limited = sorted(h.path for h in found if handlers.limited(ctx, h, limits))
        self.assertEqual(limited, ["/coupons/redeem", "/invoices"])      # /invoices for P-07

    def test_fixed_twin_limits_its_auth_and_costly_routes(self):
        ctx = context.Context(demo_app("fixed"))
        limited = {h.path for h in handlers.handlers(ctx) if handlers.limited(ctx, h)}
        self.assertTrue({"/api/auth/magic-link", "/api/reports/summarize", "/api/account/password",
                         "/coupons/redeem"} <= limited)


def coverage(files):
    """{(method, path): limited} for every route in a temporary project."""
    with TempProject(files) as root:
        ctx = context.Context(root)
        return {(h.method, h.path): handlers.limited(ctx, h) for h in handlers.handlers(ctx)}


NEXT_ROUTE = "export async function POST(req: Request) {\n  return Response.json(await run(req));\n}\n"
FASTAPI_HEAD = ("from fastapi import APIRouter, Depends, FastAPI\nfrom fastapi_limiter.depends import RateLimiter\n"
                "app = FastAPI()\n")


class ShapesTest(unittest.TestCase):
    """Route shapes from the stage 2e review."""

    def test_express_named_member_chained_and_generic_handlers(self):
        server = ('const express = require("express");\nconst auth = require("./controllers/auth");\n'
                  "const app = express();\n"
                  'app.post("/login", login);\n'
                  'app.post("/session", auth.login);\n'
                  'app.route("/profile").get((req, res) => res.json({})).put((req, res) => res.json({}));\n'
                  'app.post<{}, {}, { email: string }>("/typed", (req, res) => res.json({}));\n'
                  "function login(req, res) {\n  res.json({});\n}\n")
        controller = "exports.login = function login(req, res) {\n  res.json({});\n};\n"
        found = coverage({"server.ts": server, "controllers/auth.js": controller})
        self.assertEqual(sorted(found), [("GET", "/profile"), ("POST", "/login"), ("POST", "/session"),
                                         ("POST", "/typed"), ("PUT", "/profile")])

    def test_pages_router_default_arrow_and_wrapper(self):
        arrow = "export default async (req, res) => {\n  res.json({});\n};\n"
        wrapped = ("async function loginRoute(req, res) {\n  res.json({});\n}\n"
                   "export default withIronSessionApiRoute(loginRoute, options);\n")
        found = coverage({"pages/api/a.ts": arrow, "pages/api/b.ts": wrapped})
        self.assertEqual(sorted(found), [("ANY", "/api/a"), ("ANY", "/api/b")])

    def test_only_express_files_give_express_routes(self):
        files = {
            "src/mocks/handlers.ts": 'import { http, HttpResponse } from "msw";\n'
                                     'export const handlers = [http.post("/api/login", async () => '
                                     "HttpResponse.json({}))];\n",
            "public/js/login.js": '$.post("/login", $(this).serialize(), function (data) {\n  show(data);\n});\n',
            "fastify.js": 'const fastify = require("fastify")();\nfastify.post("/login", async (req) => ({}));\n',
            "hono.ts": 'import { Hono } from "hono";\nconst app = new Hono();\napp.post("/api/login", (c) => c.json({}));\n',
        }
        self.assertEqual(coverage(files), {})


class LimitsTest(unittest.TestCase):
    """Rate limits from the stage 2e review."""

    def test_fastapi_limiters_by_name(self):
        by_function = (FASTAPI_HEAD + "\nasync def rate_limit(request):\n    return None\n\n\n"
                       "@app.post('/login', dependencies=[Depends(rate_limit)])\ndef login():\n    return {}\n")
        by_variable = (FASTAPI_HEAD + "rl = RateLimiter(times=5, seconds=60)\n\n\n"
                       "@app.post('/login', dependencies=[Depends(rl)])\ndef login():\n    return {}\n")
        for name, source in (("function", by_function), ("variable", by_variable)):
            with self.subTest(name):
                self.assertEqual(coverage({"api/main.py": source}), {("POST", "/login"): True})

    def test_fastapi_router_and_app_dependencies(self):
        limit = "dependencies=[Depends(RateLimiter(times=5, seconds=60))]"
        router = ("from fastapi import APIRouter, Depends\nfrom fastapi_limiter.depends import RateLimiter\n"
                  "router = APIRouter(prefix='/auth', %s)\n\n\n@router.post('/login')\ndef login():\n"
                  "    return {}\n" % limit)
        self.assertEqual(coverage({"api/auth.py": router}), {("POST", "/auth/login"): True})
        plain = router.replace(", " + limit, "")
        main = FASTAPI_HEAD + "from . import auth\napp.include_router(auth.router, %s)\n" % limit
        self.assertEqual(coverage({"api/auth.py": plain, "api/main.py": main}), {("POST", "/auth/login"): True})
        whole = FASTAPI_HEAD.replace("FastAPI()", "FastAPI(%s)" % limit) + "\n\n@app.post('/login')\ndef login():\n" \
                                                                           "    return {}\n"
        self.assertEqual(coverage({"api/main.py": whole}), {("POST", "/login"): True})

    def test_an_included_routers_limit_covers_that_router_only(self):
        """Two modules both named endpoints.py, each with a router called `router`: the limiter on one include covers
        that module's routes, and the other module, bound by its own import, stays uncovered."""
        limit = "dependencies=[Depends(RateLimiter(times=5, seconds=60))]"
        module = ("from fastapi import APIRouter\nrouter = APIRouter(prefix='/%s')\n\n\n@router.post('/send')\n"
                  "def send():\n    return {}\n")
        main = (FASTAPI_HEAD + "from fastapi_limiter.depends import RateLimiter\n"
                "from app.auth.endpoints import router as auth_router\n"
                "from app.mail.endpoints import router as mail_router\n"
                "app.include_router(auth_router, %s)\napp.include_router(mail_router)\n" % limit)
        files = {"app/auth/endpoints.py": module % "auth", "app/mail/endpoints.py": module % "mail", "app/main.py": main}
        self.assertEqual(coverage(files), {("POST", "/auth/send"): True, ("POST", "/mail/send"): False})
        through = dict(files, **{"app/main.py": main.replace("app.include_router(mail_router)\n",
                                                             "app.include_router(mail_router, %s)\n" % limit)})
        self.assertEqual(coverage(through), {("POST", "/auth/send"): True, ("POST", "/mail/send"): True})

    def test_express_router_mounted_under_a_prefix(self):
        server = ('const express = require("express");\nconst rateLimit = require("express-rate-limit");\n'
                  'const authRouter = require("./routes/auth");\nconst app = express();\n'
                  "const authLimiter = rateLimit({ limit: 5 });\n"
                  'app.use("/api/auth", authLimiter, authRouter);\n')
        routes = ('const router = require("express").Router();\n'
                  'router.post("/login", (req, res) => res.json({}));\nmodule.exports = router;\n')
        found = coverage({"server.js": server, "routes/auth.js": routes})
        self.assertEqual(found, {("POST", "/api/auth/login"): True})

    def test_express_prefixes_match_whole_segments_and_stay_in_their_app(self):
        app = ('const express = require("express");\nconst rateLimit = require("express-rate-limit");\n'
               "const app = express();\n%s"
               'app.post("/apiary/login", (req, res) => res.json({}));\n')
        prefixed = app % 'app.use("/api", rateLimit({ limit: 5 }));\n'
        self.assertEqual(coverage({"server.js": prefixed}), {("POST", "/apiary/login"): False})
        other = 'const express = require("express");\nconst app = express();\n' \
                'app.post("/login", (req, res) => res.json({}));\n'
        everywhere = app % "app.use(rateLimit({ limit: 5 }));\n"
        found = coverage({"services/a/server.js": everywhere, "services/b/server.js": other})
        self.assertEqual(found, {("POST", "/apiary/login"): True, ("POST", "/login"): False})

    def test_slowapi_default_limits_stay_in_their_app(self):
        limited_app = ("from fastapi import FastAPI\nfrom slowapi import Limiter\n"
                       "from slowapi.middleware import SlowAPIMiddleware\napp = FastAPI()\n"
                       "limiter = Limiter(key_func=lambda r: 'k', default_limits=['100/hour'])\n"
                       "app.add_middleware(SlowAPIMiddleware)\n\n\n@app.post('/a')\ndef a():\n    return {}\n")
        open_app = "from fastapi import FastAPI\napp = FastAPI()\n\n\n@app.post('/b')\ndef b():\n    return {}\n"
        found = coverage({"svc_a/main.py": limited_app, "svc_b/main.py": open_app})
        self.assertEqual(found, {("POST", "/a"): True, ("POST", "/b"): False})

    def test_limiters_known_by_their_library(self):
        arcjet = ('import arcjet, { tokenBucket } from "@arcjet/next";\n'
                  "const aj = arcjet({ key: process.env.ARCJET_KEY!, rules: [tokenBucket({ mode: \"LIVE\" })] });\n"
                  "export async function POST(req: Request) {\n  const decision = await aj.protect(req);\n"
                  "  if (decision.isDenied()) return new Response(null, { status: 429 });\n"
                  "  return Response.json({});\n}\n")
        unkey = ('import { Ratelimit } from "@unkey/ratelimit";\n'
                 'const unkey = new Ratelimit({ rootKey: "k", namespace: "login", limit: 5, duration: "60s" });\n'
                 "export async function POST(req: Request) {\n  const result = await unkey.limit(\"id\");\n"
                 "  return Response.json(result);\n}\n")
        shared = 'import { Ratelimit } from "@upstash/ratelimit";\nexport const rl = new Ratelimit({} as any);\n'
        upstash = ('import { rl } from "@/lib/rl";\nexport async function POST(req: Request) {\n'
                   "  await rl.limit(\"k\");\n  return Response.json({});\n}\n")
        found = coverage({"app/api/a/route.ts": arcjet, "app/api/b/route.ts": unkey, "app/api/c/route.ts": upstash,
                          "lib/rl.ts": shared})
        self.assertEqual(found, {("POST", "/api/a"): True, ("POST", "/api/b"): True, ("POST", "/api/c"): True})

    def test_limits_called_on_a_limiter_further_along_the_receiver(self):
        upstash = ('import { Ratelimit } from "@upstash/ratelimit";\n'
                   "const limits = { free: new Ratelimit({} as any), paid: new Ratelimit({} as any) };\n"
                   "export async function POST(req: Request) {\n  await limits.free.limit(\"k\");\n"
                   "  return Response.json({});\n}\n")
        indexed = upstash.replace("limits.free.limit", "limits[plan].limit")
        query = ("export async function POST(req: Request) {\n"
                 "  await db.select().from(rateLimits).limit(1);\n  return Response.json({});\n}\n")
        python = (FASTAPI_HEAD + "from limits import strategies\n"
                  "limiters = {'free': strategies.MovingWindowRateLimiter(storage)}\n\n\n"
                  "@app.post('/a')\ndef a():\n    limiters['free'].hit(item, 'k')\n    return {}\n\n\n"
                  "@app.post('/b')\ndef b():\n    rate_limit_rows.select().limit(1)\n    return {}\n")
        found = coverage({"app/api/a/route.ts": upstash, "app/api/b/route.ts": indexed,
                          "app/api/c/route.ts": query, "api/main.py": python})
        self.assertEqual(found, {("POST", "/api/a"): True, ("POST", "/api/b"): True, ("POST", "/api/c"): False,
                                 ("POST", "/a"): True, ("POST", "/b"): False})

    def test_express_limiters_known_by_their_library(self):
        server = ('const express = require("express");\nconst { slowDown } = require("express-slow-down");\n'
                  "const app = express();\nconst authLimit = slowDown({ delayAfter: 1 });\n"
                  'app.post("/a", authLimit, (req, res) => res.json({}));\n'
                  'app.post("/b", bodyLimit, (req, res) => res.json({}));\n')
        self.assertEqual(coverage({"server.js": server}), {("POST", "/a"): True, ("POST", "/b"): False})

    def test_next_middleware(self):
        middleware = ('import { NextResponse } from "next/server";\nimport { guard } from "@/lib/guard";\n'
                      "export async function middleware(req) {\n%s  return NextResponse.next();\n}\n"
                      "export const config = { matcher: [%s] };\n")
        guard = "export async function guard(req) {\n  return ratelimit.limit(req.ip);\n}\n"
        routes = {"app/api/chat/route.ts": NEXT_ROUTE, "app/api/login/route.ts": NEXT_ROUTE}
        one_step = dict(routes, **{"middleware.ts": middleware % ("  await guard(req);\n", "'/api/:path*'"),
                                   "lib/guard.ts": guard})
        self.assertEqual(coverage(one_step), {("POST", "/api/chat"): True, ("POST", "/api/login"): True})
        narrow = dict(routes, **{"middleware.ts": middleware % ("  await ratelimit.limit(req.ip);\n", "'/api/log'")})
        self.assertEqual(coverage(narrow), {("POST", "/api/chat"): False, ("POST", "/api/login"): False})
        branch = ('  if (req.nextUrl.pathname.startsWith("/api/chat")) {\n    await ratelimit.limit(req.ip);\n'
                  "  }\n")
        conditional = dict(routes, **{"middleware.ts": middleware % (branch, "'/api/:path*'")})
        self.assertEqual(coverage(conditional), {("POST", "/api/chat"): True, ("POST", "/api/login"): False})
        regex = dict(routes, **{"middleware.ts": middleware % ("  await ratelimit.limit(req.ip);\n",
                                                               "'/(?<locale>en|fr)/:path*'")})
        self.assertEqual(set(coverage(regex)), {("POST", "/api/chat"), ("POST", "/api/login")})



class MountsTest(unittest.TestCase):
    """Real-world shapes: routers mounted two levels deep, through a loop over a list of {path, route}, and
    controllers wrapped in a pass-through (catchAsync)."""

    APP = ('const express = require("express");\nconst routes = require("./routes");\nconst app = express();\n'
           '%sapp.use("/v1", routes);\nmodule.exports = app;\n')
    INDEX = ('const express = require("express");\nconst authRoute = require("./auth.route");\n'
             "const router = express.Router();\n%s\nmodule.exports = router;\n")
    LOOP = ("const defaultRoutes = [\n  { path: \"/auth\", route: authRoute },\n];\n"
            "defaultRoutes.forEach((route) => {\n  router.use(route.path, route.route);\n});\n")
    AUTH = ('const express = require("express");\nconst router = express.Router();\n'
            'router.post("/login", (req, res) => res.json({}));\nmodule.exports = router;\n')

    def files(self, app="", index=None):
        return {"src/app.js": self.APP % app, "src/routes/index.js": self.INDEX % (index or self.LOOP),
                "src/routes/auth.route.js": self.AUTH}

    def test_prefixes_of_every_level_are_joined(self):
        for name, index in (("loop", self.LOOP), ("literal", 'router.use("/auth", authRoute);'),
                            ("slash", 'router.use("/", authRoute);')):
            with self.subTest(name):
                found = [path for _f, _m, path, _r, _l in listed(self.files(index=index))]
                self.assertEqual(found, ["/v1/login" if name == "slash" else "/v1/auth/login"])

    def test_limiters_on_the_app_or_a_parent_router(self):
        limiter = 'const rateLimit = require("express-rate-limit");\nconst authLimiter = rateLimit({ max: 5 });\n'
        on_app = self.files(limiter + 'app.use("/v1/auth", authLimiter);\n')
        self.assertEqual(coverage(on_app), {("POST", "/v1/auth/login"): True})
        on_parent = self.files(index=limiter.replace("express-rate-limit", "express-rate-limit")
                               + 'router.use("/auth", authLimiter);\n' + self.LOOP)
        self.assertEqual(coverage(on_parent), {("POST", "/v1/auth/login"): True})
        other = self.files(limiter + 'app.use("/v2/auth", authLimiter);\n')
        self.assertEqual(coverage(other), {("POST", "/v1/auth/login"): False})

    def test_limiters_that_skip_successful_requests(self):
        limiter = ('const rateLimit = require("express-rate-limit");\n'
                   "const authLimiter = rateLimit({ max: 5, skipSuccessfulRequests: true });\n"
                   'app.use("/v1/auth", authLimiter);\n')
        with TempProject(self.files(limiter)) as root:
            ctx = context.Context(root)
            login = handlers.handlers(ctx)[0]
            self.assertTrue(handlers.limited(ctx, login))
            self.assertFalse(handlers.limited(ctx, login, successes=True))
        counted = limiter.replace(", skipSuccessfulRequests: true", ", skipSuccessfulRequests: false")
        with TempProject(self.files(counted)) as root:
            ctx = context.Context(root)
            self.assertTrue(handlers.limited(ctx, handlers.handlers(ctx)[0], successes=True))

    def test_wrapped_controllers(self):
        controller = ('const catchAsync = require("../utils/catchAsync");\nconst { authService } = '
                      'require("../services");\n'
                      "const login = catchAsync(async (req, res) => {\n  res.send(await authService.login(req.body));\n});\n"
                      "const logout = catchAsync(async (req, res) => {\n  await authService.logout(req.body.token);\n"
                      "  res.status(204).send();\n});\nmodule.exports = { login, logout };\n")
        service = "const login = async (body) => body;\nconst logout = async (token) => token;\n" \
                  "module.exports = { login, logout };\n"
        catch = "module.exports = (fn) => (req, res, next) => {\n  Promise.resolve(fn(req, res, next)).catch(next);\n};\n"
        route = ('const express = require("express");\nconst authController = require("../controllers/auth");\n'
                 "const router = express.Router();\n"
                 'router.post("/login", authController.login);\nrouter.post("/logout", authController.logout);\n'
                 "module.exports = router;\n")
        files = {"src/controllers/auth.js": controller, "src/services/auth.js": service,
                 "src/services/index.js": 'module.exports.authService = require("./auth");\n',
                 "src/utils/catchAsync.js": catch, "src/routes/auth.js": route}
        with TempProject(files) as root:
            ctx = context.Context(root)
            found = {h.path: h.source for h in handlers.handlers(ctx)}
        self.assertEqual(found, {"/login": "src/controllers/auth.js", "/logout": "src/controllers/auth.js"})

    def test_a_limiter_helper_counts_only_where_it_is_imported(self):
        guard = "export async function guard(req) {\n  return ratelimit.limit(req.ip);\n}\n"
        route = "export async function POST(req: Request) {\n  await guard(req);\n  return Response.json({});\n}\n"
        imported = {"app/api/chat/route.ts": 'import { guard } from "@/lib/guard";\n' + route, "lib/guard.ts": guard}
        self.assertEqual(coverage(imported), {("POST", "/api/chat"): True})
        own = route + "async function guard(req) {\n  return req.ip;\n}\n"
        self.assertEqual(coverage({"app/api/chat/route.ts": own, "lib/guard.ts": guard}), {("POST", "/api/chat"): False})


if __name__ == "__main__":
    unittest.main()
