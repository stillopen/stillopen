import re
import unittest

import _path  # noqa: F401
from checks import auth_008
from fixtures import TempProject, demo_app, run_check, steps, where

REFUNDS = "app/api/admin/refunds/route.ts"
OPEN_WRITE = ('export async function POST(req: Request) {\n  const body = await req.json();\n'
              '  await db.from("notes").insert({ text: body.text });\n  return Response.json({ ok: true });\n}\n')
MIDDLEWARE = ('import { NextResponse } from "next/server";\nexport async function middleware(request) {\n'
              "  const user = await getUser(request);\n"
              '  if (!user) return NextResponse.redirect(new URL("/login", request.url));\n}\n'
              "export const config = {\n  matcher: [MATCHER],\n};\n")


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(auth_008, demo_app("vulnerable"))
        self.assertEqual(where(result), [(REFUNDS, 7)])
        found = result["findings"][0]
        self.assertEqual(steps(found), [("flaw", REFUNDS, 7), ("impact", None, None)])
        self.assertEqual(found["headline"], "Anyone can use one of your admin tools")
        self.assertEqual(found["trace"][0]["text"],
                         "/api/admin/refunds answers POST requests with no check of who is calling")

    def test_fixed_app(self):
        self.assertEqual(run_check(auth_008, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(auth_008, root)

    def test_open_write_route(self):
        result = self.check({"app/api/notes/route.ts": OPEN_WRITE})
        self.assertEqual(where(result), [("app/api/notes/route.ts", 1)])
        self.assertEqual(result["findings"][0]["headline"], "Anyone can change data through one of your API routes")

    def test_auth_in_the_handler_or_one_step_away(self):
        guarded = OPEN_WRITE.replace("  const body", "  const user = await getUser(req);\n"
                                                    '  if (!user) return new Response("no", { status: 401 });\n  const body')
        self.assertEqual(self.check({"app/api/notes/route.ts": guarded})["outcome"], "passed")
        helper = OPEN_WRITE.replace("  const body", "  await ensureSignedIn(req);\n  const body")
        lib = "export async function ensureSignedIn(req) {\n  const session = await getServerSession();\n}\n"
        self.assertEqual(self.check({"app/api/notes/route.ts": helper, "lib/guard.ts": lib})["outcome"], "passed")
        cron = ('export async function POST(req: Request) {\n'
                '  if (req.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) {\n'
                '    return new Response("no", { status: 401 });\n  }\n  await db.from("jobs").delete();\n}\n')
        self.assertEqual(self.check({"app/api/cron/cleanup/route.ts": cron})["outcome"], "passed")
        wrapped = 'export const POST = withAuth(async (req) => {\n  await db.from("notes").insert({});\n});\n'
        self.assertEqual(self.check({"app/api/notes/route.ts": wrapped})["outcome"], "passed")

    def test_public_reads_and_public_forms_pass(self):
        read = 'export async function GET() {\n  return Response.json(await db.from("plans").select("*"));\n}\n'
        self.assertEqual(self.check({"app/api/plans/route.ts": read})["outcome"], "passed")
        for path in ("app/api/contact/route.ts", "app/api/newsletter/route.ts", "app/auth/callback/route.ts"):
            with self.subTest(path):
                self.assertEqual(self.check({path: OPEN_WRITE})["outcome"], "passed")
        webhook = ('export async function POST(req: Request) {\n'
                   "  const event = stripe.webhooks.constructEvent(await req.text(), sig, secret);\n"
                   '  await db.from("payments").insert({ id: event.id });\n}\n')
        self.assertEqual(self.check({"app/api/payments/route.ts": webhook})["outcome"], "passed")

    def test_admin_reads_count(self):
        admin = 'export async function GET() {\n  return Response.json(await db.from("users").select("*"));\n}\n'
        self.assertEqual(where(self.check({"app/api/admin/users/route.ts": admin})),
                         [("app/api/admin/users/route.ts", 1)])

    def test_middleware_covers_or_misses_the_path(self):
        covering = MIDDLEWARE.replace("MATCHER", '"/api/:path*"')
        self.assertEqual(self.check({"middleware.ts": covering, "app/api/notes/route.ts": OPEN_WRITE})["outcome"],
                         "passed")
        template = MIDDLEWARE.replace("MATCHER", '"/((?!api|_next/static|_next/image|favicon.ico).*)"')
        result = self.check({"middleware.ts": template, "app/api/notes/route.ts": OPEN_WRITE})
        self.assertEqual(where(result), [("app/api/notes/route.ts", 1)])
        self.assertIn("middleware.ts checks sign-in, but its matcher skips this path", result["findings"][0]["actually"])
        everything = MIDDLEWARE.replace("  matcher: [MATCHER],\n", "")
        self.assertEqual(self.check({"src/proxy.ts": everything, "app/api/notes/route.ts": OPEN_WRITE})["outcome"],
                         "passed")

    def test_matcher_regex(self):
        cases = {"/api/:path*": ("/api", "/api/a/b"), "/dashboard/:id": ("/dashboard/7",),
                 "/((?!api|_next/static).*)": ("/settings", "/")}
        for pattern, paths in cases.items():
            for path in paths:
                with self.subTest(pattern=pattern, path=path):
                    self.assertTrue(re.fullmatch(auth_008.matcher_regex(pattern), path))
        self.assertFalse(re.fullmatch(auth_008.matcher_regex("/((?!api|_next/static).*)"), "/api/notes"))
        self.assertFalse(re.fullmatch(auth_008.matcher_regex("/dashboard/:id"), "/dashboard"))

    def test_auth_middleware_re_exports(self):
        authorized = ('import NextAuth from "next-auth";\nexport const { auth, handlers } = NextAuth({\n'
                      "  providers: [],\n  callbacks: { authorized: async ({ auth }) => !!auth },\n});\n")
        for middleware in ('export { default } from "next-auth/middleware";\n'
                           'export const config = { matcher: ["/api/:path*"] };\n',
                           'export { auth as middleware } from "@/auth";\n'
                           'export const config = { matcher: ["/api/:path*"] };\n'):
            with self.subTest(middleware):
                files = {"middleware.ts": middleware, "auth.ts": authorized, "app/api/projects/route.ts": OPEN_WRITE}
                self.assertEqual(self.check(files)["outcome"], "passed")
        # Auth.js v5 middleware only keeps the session alive; the authorized callback is what refuses anyone.
        bare = {"middleware.ts": 'export { auth as middleware } from "@/auth";\n',
                "auth.ts": authorized.replace("  callbacks: { authorized: async ({ auth }) => !!auth },\n", ""),
                "app/api/projects/route.ts": OPEN_WRITE}
        self.assertEqual(where(self.check(bare)), [("app/api/projects/route.ts", 1)])
        wrapped = ('import { auth } from "@/auth";\nexport default auth((req) => {\n'
                   '  if (!req.auth && req.nextUrl.pathname !== "/login") {\n'
                   '    return Response.redirect(new URL("/login", req.nextUrl.origin));\n  }\n});\n')
        files = {"middleware.ts": wrapped, "app/api/projects/route.ts": OPEN_WRITE}
        self.assertEqual(self.check(files)["outcome"], "passed")
        files["middleware.ts"] = 'import { auth } from "@/auth";\nexport default auth((req) => {\n  // req.auth\n});\n'
        self.assertEqual(self.check(files)["outcome"], "failed")
        bare_clerk = ('import { clerkMiddleware } from "@clerk/nextjs/server";\nexport default clerkMiddleware();\n'
                      'export const config = { matcher: ["/api/:path*"] };\n')
        result = self.check({"middleware.ts": bare_clerk, "app/api/projects/route.ts": OPEN_WRITE})
        self.assertEqual(result["outcome"], "failed")
        protected = bare_clerk.replace("clerkMiddleware();", "clerkMiddleware(async (auth) => { await auth.protect(); });")
        self.assertEqual(self.check({"middleware.ts": protected, "app/api/projects/route.ts": OPEN_WRITE})["outcome"],
                         "passed")

    def test_middleware_that_never_refuses_does_not_count(self):
        # The Supabase template's updateSession only refreshes the session; it signs nobody out of anything.
        refresh = ('export async function updateSession(request) {\n  const supabase = createServerClient(url, key, {});\n'
                   "  await supabase.auth.getUser();\n  return NextResponse.next({ request });\n}\n")
        root = ('import { updateSession } from "@/utils/supabase/middleware";\n'
                "export async function middleware(request) {\n  return await updateSession(request);\n}\n"
                'export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"] };\n')
        files = {"middleware.ts": root, "utils/supabase/middleware.ts": refresh, "app/api/notes/route.ts": OPEN_WRITE}
        self.assertEqual(where(self.check(files)), [("app/api/notes/route.ts", 1)])
        protected_only = refresh.replace(
            "  await supabase.auth.getUser();\n",
            "  const user = await supabase.auth.getUser();\n"
            '  if (request.nextUrl.pathname.startsWith("/protected") && user.error) {\n'
            '    return NextResponse.redirect(new URL("/sign-in", request.url));\n  }\n')
        files["utils/supabase/middleware.ts"] = protected_only
        result = self.check(files)
        self.assertIn("middleware.ts checks sign-in, but only on other paths", result["findings"][0]["actually"])
        # The current template refuses every path but /, /login and /auth when there is no user.
        everywhere = refresh.replace(
            "  await supabase.auth.getUser();\n",
            "  const { data } = await supabase.auth.getClaims();\n  const user = data?.claims;\n"
            '  if (request.nextUrl.pathname !== "/" && !user && !request.nextUrl.pathname.startsWith("/login")\n'
            '      && !request.nextUrl.pathname.startsWith("/auth")) {\n'
            '    const url = request.nextUrl.clone();\n    url.pathname = "/auth/login";\n'
            "    return NextResponse.redirect(url);\n  }\n")
        files["utils/supabase/middleware.ts"] = everywhere
        self.assertEqual(self.check(files)["outcome"], "passed")
        locale = ('export async function middleware(request) {\n  await supabase.auth.getUser();\n'
                  "  return NextResponse.redirect(new URL(`/${locale}${request.nextUrl.pathname}`, request.url));\n}\n")
        self.assertEqual(self.check({"middleware.ts": locale, "app/api/notes/route.ts": OPEN_WRITE})["outcome"],
                         "failed")

    def test_middleware_that_refuses_only_some_paths(self):
        clerk = ('import { clerkMiddleware, createRouteMatcher } from "@clerk/nextjs/server";\n'
                 'const isProtectedRoute = createRouteMatcher(["/dashboard(.*)"]);\n'
                 "export default clerkMiddleware(async (auth, req) => {\n"
                 "  if (isProtectedRoute(req)) await auth.protect();\n});\n"
                 'export const config = { matcher: ["/(api|trpc)(.*)"] };\n')
        files = {"middleware.ts": clerk, "app/api/notes/route.ts": OPEN_WRITE}
        self.assertEqual(where(self.check(files)), [("app/api/notes/route.ts", 1)])
        files["middleware.ts"] = clerk.replace('["/dashboard(.*)"]', '["/dashboard(.*)", "/api(.*)"]')
        self.assertEqual(self.check(files)["outcome"], "passed")
        files["middleware.ts"] = clerk.replace("isProtectedRoute", "isPublicRoute").replace(
            '["/dashboard(.*)"]', '["/sign-in(.*)", "/"]').replace("if (isPublicRoute", "if (!isPublicRoute")
        self.assertEqual(self.check(files)["outcome"], "passed")
        listed = ('const protectedRoutes = ["/dashboard", "/settings"];\nexport async function middleware(req) {\n'
                  '  const token = req.cookies.get("token")?.value;\n'
                  "  const isProtected = protectedRoutes.some((r) => req.nextUrl.pathname.startsWith(r));\n"
                  '  if (isProtected && !token) return NextResponse.redirect(new URL("/login", req.url));\n}\n')
        files["middleware.ts"] = listed
        self.assertEqual(where(self.check(files)), [("app/api/notes/route.ts", 1)])
        files["middleware.ts"] = listed.replace('"/settings"]', '"/settings", "/api"]')
        self.assertEqual(self.check(files)["outcome"], "passed")

    def test_middleware_early_returns_and_unread_paths(self):
        early = ("export async function middleware(req) {\n"
                 '  if (req.nextUrl.pathname.startsWith("/api/notes")) return NextResponse.next();\n'
                 "  const session = await getSession(req);\n"
                 '  if (!session) return NextResponse.json({ error: "no" }, { status: 401 });\n}\n')
        files = {"middleware.ts": early, "app/api/notes/route.ts": OPEN_WRITE}
        self.assertEqual(where(self.check(files)), [("app/api/notes/route.ts", 1)])
        files["middleware.ts"] = early.replace('"/api/notes"', '"/api/public"')
        self.assertEqual(self.check(files)["outcome"], "passed")
        files["middleware.ts"] = ("export async function middleware(req) {\n  const session = await getSession(req);\n"
                                  "  if (session) {\n    return NextResponse.next();\n  } else {\n"
                                  '    return new NextResponse("Unauthorized", { status: 401 });\n  }\n}\n')
        self.assertEqual(self.check(files)["outcome"], "passed")
        files["middleware.ts"] = ("export async function middleware(req) {\n  const user = await getUser(req);\n"
                                  "  if (isProtectedPath(req.nextUrl.pathname) && !user) {\n"
                                  '    return NextResponse.redirect(new URL("/login", req.url));\n  }\n}\n')
        result = self.check(files)
        self.assertEqual(where(result), [("app/api/notes/route.ts", 1)])
        self.assertEqual(result["findings"][0]["confidence"], "low")
        self.assertIn("could not be read", result["findings"][0]["actually"])

    def test_middleware_refusals_must_be_for_signed_out_callers(self):
        files = {"app/api/notes/route.ts": OPEN_WRITE}
        files["middleware.ts"] = ("export async function middleware(req) {\n  const user = await getUser(req);\n"
                                  '  if (user) return NextResponse.redirect(new URL("/dashboard", req.url));\n}\n')
        self.assertEqual(where(self.check(files)), [("app/api/notes/route.ts", 1)])
        for condition in ("error", "user === null", 'token?.role !== "admin"'):
            with self.subTest(condition):
                files["middleware.ts"] = ("export async function middleware(req) {\n"
                                          "  const { data: { user }, error } = await supabase.auth.getUser();\n"
                                          "  const token = await getToken({ req });\n"
                                          "  if (%s) return NextResponse.json({ error: \"no\" }, { status: 401 });\n}\n"
                                          % condition)
                self.assertEqual(self.check(files)["outcome"], "passed")

    def test_token_libraries_that_verify(self):
        jwt_route = ('import jwt from "jsonwebtoken";\nexport async function POST(req: Request) {\n'
                     '  const token = req.headers.get("authorization")?.replace("Bearer ", "") ?? "";\n'
                     "  let claims;\n  try {\n    claims = jwt.verify(token, process.env.JWT_SECRET!);\n"
                     '  } catch {\n    return Response.json({ error: "unauthorized" }, { status: 401 });\n  }\n'
                     '  await db.from("notes").insert({ owner: claims.sub });\n}\n')
        self.assertEqual(self.check({"app/api/notes/route.ts": jwt_route})["outcome"], "passed")
        pages = ('import { verify } from "jsonwebtoken";\nexport default async function handler(req, res) {\n'
                 '  const token = req.headers.authorization?.split(" ")[1];\n'
                 "  const claims = verify(token, process.env.JWT_SECRET);\n"
                 "  await prisma.note.create({ data: { owner: claims.sub } });\n}\n")
        self.assertEqual(self.check({"pages/api/notes.ts": pages})["outcome"], "passed")
        # jsonwebtoken's decode reads a token without checking its signature.
        decoded = jwt_route.replace("jwt.verify(token, process.env.JWT_SECRET!)", "jwt.decode(token)")
        self.assertEqual(where(self.check({"app/api/notes/route.ts": decoded})), [("app/api/notes/route.ts", 2)])

    def test_fastapi_class_dependencies(self):
        head = ("from fastapi import FastAPI, Depends, HTTPException, Request\n"
                "from fastapi.security import HTTPBearer\nimport jwt\napp = FastAPI()\n\n")
        bearer = ("class JWTBearer(HTTPBearer):\n    async def __call__(self, request: Request):\n"
                  "        credentials = await super().__call__(request)\n        try:\n"
                  "            jwt.decode(credentials.credentials, SECRET, algorithms=['HS256'])\n"
                  "        except jwt.PyJWTError:\n            raise HTTPException(status_code=403)\n"
                  "        return credentials.credentials\n\n")
        route = "@app.post('/posts', dependencies=[Depends(JWTBearer())])\nasync def add_post(post: Post):\n" \
                "    db.insert_post(post)\n"
        self.assertEqual(self.check({"main.py": head + bearer + route})["outcome"], "passed")
        instance = head + bearer + "auth_scheme = JWTBearer()\n\n" + route.replace("JWTBearer()", "auth_scheme")
        self.assertEqual(self.check({"main.py": instance})["outcome"], "passed")
        # HTTPBearer only reads the header, and decoding without the signature proves nothing.
        plain = head + route.replace("JWTBearer()", "HTTPBearer()")
        self.assertEqual(where(self.check({"main.py": plain})), [("main.py", 7)])
        unverified = bearer.replace("algorithms=['HS256']", "options={'verify_signature': False}")
        self.assertEqual(where(self.check({"main.py": head + unverified + route})), [("main.py", 16)])
        inline = head + ("@app.post('/posts')\nasync def add_post(post: Post, authorization: str = Header()):\n"
                         "    claims = jwt.decode(authorization[7:], SECRET, algorithms=['HS256'])\n"
                         "    db.insert_post(post, claims['sub'])\n")
        self.assertEqual(self.check({"main.py": inline})["outcome"], "passed")
        starlette = head + ("@app.post('/posts')\n@requires('authenticated')\nasync def add_post(request: Request):\n"
                            "    db.insert_post(await request.json())\n")
        self.assertEqual(self.check({"main.py": starlette})["outcome"], "passed")
        checked = head + ("@app.post('/posts')\nasync def add_post(request: Request):\n"
                          "    if not request.user.is_authenticated:\n        raise HTTPException(401)\n"
                          "    db.insert_post(await request.json())\n")
        self.assertEqual(self.check({"main.py": checked})["outcome"], "passed")

    def test_reads_and_lookups_are_not_writes_or_checks(self):
        search = ('export async function POST(req: Request) {\n  const supabase = createClient();\n'
                  '  const { q } = await req.json();\n'
                  '  return Response.json(await supabase.from("reports").select("*").ilike("title", q));\n}\n')
        self.assertEqual(self.check({"app/api/search/route.ts": search})["outcome"], "passed")
        guest = ('export async function POST(req: Request) {\n'
                 '  const session = await stripe.checkout.sessions.create({ mode: "payment" });\n'
                 "  return Response.json({ url: session.url });\n}\n")
        self.assertEqual(self.check({"app/api/checkout/route.ts": guest})["outcome"], "passed")
        lookup = ('export async function PATCH(req: Request, { params }) {\n  const target = await getUserById(params.id);\n'
                  '  await db.from("orders").update({ status: "shipped" }).eq("id", params.id);\n}\n')
        self.assertEqual(where(self.check({"app/api/orders/[id]/status/route.ts": lookup})),
                         [("app/api/orders/[id]/status/route.ts", 1)])
        account = ('export async function DELETE() {\n  await db.from("profiles").delete().eq("id", 1);\n}\n')
        self.assertEqual(where(self.check({"app/api/auth/delete-account/route.ts": account})),
                         [("app/api/auth/delete-account/route.ts", 1)])

    def test_demo_routes_path_setters_and_local_containers(self):
        head = "from fastapi import FastAPI\napp = FastAPI()\n\n"
        demo = head + ("@app.post('/api/demo/quotes/estimate')\ndef demo_estimate(req: Items):\n"
                       "    db.insert_demo_run(req)\n    return compute(req)\n")
        self.assertEqual(self.check({"main.py": demo})["outcome"], "passed")
        setter = head + ("def _set_data_path(path):\n    global RATES\n    RATES = path\n\n\n"
                         "def _core(req):\n    _set_data_path(DATA / 'rates.json')\n    return price(req)\n\n\n"
                         "@app.post('/api/quotes/estimate')\ndef estimate(req: Items):\n    return _core(req)\n")
        self.assertEqual(self.check({"main.py": setter})["outcome"], "passed")
        local = head + ("@app.post('/api/quotes/total')\ndef total_items(req: Items):\n    out = {}\n"
                        "    seen = set()\n    out.update(base(req))\n    seen.add(req.id)\n    return out\n")
        self.assertEqual(self.check({"main.py": local})["outcome"], "passed")
        real = head + ("@app.post('/api/quotes/total')\ndef total_items(req: Items):\n    out = {}\n"
                       "    supabase.table('totals').update(out).eq('id', req.id).execute()\n    return out\n")
        self.assertEqual(where(self.check({"main.py": real})), [("main.py", 5)])

    def test_fastapi_dependencies_in_annotations_and_aliases(self):
        annotated = ("from typing import Annotated\n@app.delete('/notes/{note_id}')\n"
                     "def delete_note(note_id: int, user: Annotated[User, Depends(get_current_user)]):\n"
                     "    db.delete_note(note_id)\n")
        self.assertEqual(self.check({"main.py": annotated})["outcome"], "passed")
        deps = "CurrentUser = Annotated[User, Depends(get_current_user)]\n"
        alias = ("from .deps import CurrentUser\n@router.delete('/items/{item_id}')\n"
                 "def delete_item(item_id: int, current_user: CurrentUser):\n    crud.delete_item(item_id)\n")
        self.assertEqual(self.check({"app/deps.py": deps, "app/items.py": alias})["outcome"], "passed")

    def test_fastapi_routers_api_keys_and_env_secrets(self):
        admin = ("from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.post('/refunds')\n"
                 "def refund(payment: str):\n    stripe.Refund.create(payment_intent=payment)\n")
        main = ("from .routers import admin\napp.include_router(admin.router, prefix='/admin', "
                "dependencies=[Depends(get_token_header)])\n")
        self.assertEqual(self.check({"app/routers/admin.py": admin, "app/main.py": main})["outcome"], "passed")
        bare = main.replace(", dependencies=[Depends(get_token_header)]", "")
        result = self.check({"app/routers/admin.py": admin, "app/main.py": bare})
        self.assertIn("/admin/refunds", result["findings"][0]["actually"])
        key = ("@app.post('/sync')\ndef sync(x_api_key: str = Header(...), key=Depends(verify_api_key)):\n"
               "    db.insert_rows()\n")
        self.assertEqual(self.check({"main.py": key})["outcome"], "passed")
        inline = ("@app.post('/sync')\ndef sync(x_api_key: str = Header(...)):\n"
                  "    if x_api_key != os.environ['INTERNAL_API_KEY']:\n        raise HTTPException(401)\n"
                  "    db.insert_rows()\n")
        self.assertEqual(self.check({"main.py": inline})["outcome"], "passed")
        lookup = ("@app.post('/users/{user_id}/ban')\ndef ban(user_id: str):\n    user = get_user(user_id)\n"
                  "    db.ban_user(user)\n")
        self.assertEqual(where(self.check({"main.py": lookup})), [("main.py", 2)])

    def test_pages_router(self):
        handler = ('export default async function handler(req, res) {\n'
                   '  await prisma.user.delete({ where: { id: req.query.id } });\n  res.status(200).end();\n}\n')
        self.assertEqual(where(self.check({"pages/api/users.ts": handler})), [("pages/api/users.ts", 1)])

    def test_fastapi(self):
        open_route = ("from fastapi import FastAPI\napp = FastAPI()\n\n@app.post('/notes')\n"
                      "def add_note(text: str):\n    db.insert_note(text)\n")
        self.assertEqual(where(self.check({"main.py": open_route})), [("main.py", 5)])
        guarded = open_route.replace("def add_note(text: str):", "def add_note(text: str, user=Depends(get_current_user)):")
        self.assertEqual(self.check({"main.py": guarded})["outcome"], "passed")
        router = ("from fastapi import APIRouter, Depends\nrouter = APIRouter(prefix='/admin', "
                  "dependencies=[Depends(require_admin)])\n\n@router.get('/users')\ndef users():\n    return []\n")
        self.assertEqual(self.check({"admin.py": router})["outcome"], "passed")
        bare = router.replace(", dependencies=[Depends(require_admin)]", "")
        self.assertEqual(where(self.check({"admin.py": bare})), [("admin.py", 5)])
        included = {"admin.py": bare,
                    "main.py": "from .admin import router as admin\napp.include_router(admin, "
                               "dependencies=[Depends(require_admin)])\n"}
        self.assertEqual(self.check(included)["outcome"], "passed")

    def test_a_project_helper_is_judged_by_its_body_not_its_name(self):
        stub = ('export function createMethodNotAllowedHandler(allowed: string[]) {\n'
                '  return function methodNotAllowed() {\n'
                '    return Response.json({ error: "Method not allowed" }, { status: 405 });\n  };\n}\n')
        route = ('import { createMethodNotAllowedHandler } from "../../../lib/errors";\n'
                 'export const POST = createMethodNotAllowedHandler(["GET"]);\n')
        self.assertEqual(self.check({"lib/errors.ts": stub, "app/api/rules/route.ts": route})["outcome"], "passed")
        quiet = ('export async function tidy(id: string) {\n  await prisma.note.delete({ where: { id } });\n}\n')
        calls = ('import { tidy } from "../../../lib/notes";\nexport async function POST(req: Request) {\n'
                 '  await tidy((await req.json()).id);\n  return Response.json({ ok: true });\n}\n')
        self.assertEqual(where(self.check({"lib/notes.ts": quiet, "app/api/notes/route.ts": calls})),
                         [("app/api/notes/route.ts", 2)], "a mild name, a body that deletes")
        unseen = ('import { deleteNote } from "notes-sdk";\nexport async function POST(req: Request) {\n'
                  '  await deleteNote((await req.json()).id);\n  return Response.json({ ok: true });\n}\n')
        self.assertEqual(where(self.check({"app/api/notes/route.ts": unseen})), [("app/api/notes/route.ts", 2)],
                         "a package's function the analysis cannot read is still judged by its name")

    def test_a_wrapper_chain_that_checks_the_caller_further_in(self):
        """inbox-zero's shape: withEmailProvider hands emailProviderMiddleware to withMiddleware, which calls it, and it
        calls authMiddleware, which answers 401 with no session."""
        middleware = ('import { auth } from "./auth";\n'
                      "async function authMiddleware(req) {\n  const session = await auth();\n"
                      '  if (!session?.user) return Response.json({ error: "Unauthorized" }, { status: 401 });\n'
                      "  return req;\n}\n"
                      "async function emailProviderMiddleware(req) {\n  const authed = await authMiddleware(req);\n"
                      "  return authed;\n}\n"
                      "function withMiddleware(handler, middleware) {\n  return async (req) => {\n"
                      "    const result = await middleware(req);\n    if (result instanceof Response) return result;\n"
                      "    return handler(result);\n  };\n}\n"
                      "export function withEmailProvider(handler) {\n"
                      "  return withMiddleware(handler, emailProviderMiddleware);\n}\n")
        route = ('import { withEmailProvider } from "../../../utils/middleware";\n'
                 "export const POST = withEmailProvider(async (request) => {\n"
                 "  await db.insert_label((await request.json()).name);\n  return Response.json({ ok: true });\n});\n")
        files = {"utils/middleware.ts": middleware, "utils/auth.ts": "export async function auth() { return null; }\n",
                 "app/api/labels/route.ts": route}
        self.assertEqual(self.check(files)["outcome"], "passed")
        no_check = dict(files, **{"utils/middleware.ts": middleware.replace(
            "  const session = await auth();\n"
            '  if (!session?.user) return Response.json({ error: "Unauthorized" }, { status: 401 });\n',
            "  console.info(req.url);\n")})
        self.assertEqual(where(self.check(no_check)), [("app/api/labels/route.ts", 2)], "a chain that never checks")
        elsewhere = dict(no_check, **{"utils/session.ts": 'import { auth } from "./auth";\n'
                                                          "export async function requireUser() {\n"
                                                          "  return await auth();\n}\n"})
        self.assertEqual(where(self.check(elsewhere)), [("app/api/labels/route.ts", 2)],
                         "a check somewhere else in the project, off the wrapper's chain, does not count")

    def test_routers_are_bound_by_their_file_not_their_name(self):
        """Many modules call their router `router` in files of one name (endpoints.py): each include is bound to the
        module its import names, a parent router's own prefix joins its children's paths, and one include's
        dependencies protect only the router it includes."""
        endpoints = ("from fastapi import APIRouter\nrouter = APIRouter(prefix='/%s')\n\n@router.post('/%s')\n"
                     "def act(x: str):\n    db.insert_rows(x)\n")
        api = ("from fastapi import APIRouter, Depends\nfrom polar.auth.endpoints import router as auth_router\n"
               "from polar.support.endpoints import router as support_router\n"
               "router = APIRouter(prefix='/v1')\nrouter.include_router(auth_router)\n"
               "router.include_router(support_router, prefix='/cases', dependencies=[Depends(get_current_user)])\n")
        app = "from fastapi import FastAPI\nfrom polar.api import router\napp = FastAPI()\napp.include_router(router)\n"
        files = {"server/polar/auth/endpoints.py": endpoints % ("auth", "totp"),
                 "server/polar/support/endpoints.py": endpoints % ("support", "reply"),
                 "server/polar/api.py": api, "server/polar/app.py": app}
        result = self.check(files)
        self.assertEqual(where(result), [("server/polar/auth/endpoints.py", 5)],
                         "the support include's dependency protects the support router only")
        self.assertIn("/v1/auth/totp", result["findings"][0]["actually"])
        with TempProject(files) as root:
            from lib import context, handlers
            paths = sorted((h.file, h.path) for h in handlers.handlers(context.Context(root)))
        self.assertEqual(paths, [("server/polar/auth/endpoints.py", "/v1/auth/totp"),
                                 ("server/polar/support/endpoints.py", "/v1/cases/support/reply")])

    def test_a_router_reached_two_ways_is_protected_only_if_both_are(self):
        admin = ("from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.post('/refunds')\n"
                 "def refund(payment: str):\n    stripe.Refund.create(payment_intent=payment)\n")
        main = ("from .routers import admin\napp.include_router(admin.router, prefix='/admin', "
                "dependencies=[Depends(get_token_header)])\napp.include_router(admin.router, prefix='/legacy')\n")
        result = self.check({"app/routers/admin.py": admin, "app/main.py": main})
        self.assertEqual(where(result), [("app/routers/admin.py", 5)])
        self.assertIn("/legacy/refunds", result["findings"][0]["actually"])



class RealWorldTest(unittest.TestCase):
    """False positives from real projects, and the shapes next to them that stay findings."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(auth_008, root)

    def test_a_dependency_that_takes_an_auth_alias(self):
        deps = ("from typing import Annotated\nfrom fastapi import Depends, HTTPException\nimport jwt\n\n\n"
                "def get_current_user(token: str) -> dict:\n    return jwt.decode(token, SECRET, algorithms=['HS256'])\n\n\n"
                "CurrentUser = Annotated[dict, Depends(get_current_user)]\n\n\n"
                "def get_active_operator(current_user: CurrentUser) -> dict:\n"
                "    if not current_user['is_superuser']:\n        raise HTTPException(status_code=403)\n"
                "    return current_user\n")
        routes = ("from fastapi import APIRouter, Depends\nfrom app.deps import get_active_operator\n"
                  "router = APIRouter(prefix='/users')\n\n\n"
                  "@router.post('/', dependencies=[Depends(get_active_operator)])\ndef create_user(name: str):\n"
                  "    return crud.create_user(name)\n")
        self.assertEqual(self.check({"app/deps.py": deps, "app/routes/users.py": routes})["outcome"], "passed")
        plain = deps.replace("current_user: CurrentUser", "current_user: dict").replace("    if not current_user", "    if current_user")
        self.assertEqual(where(self.check({"app/deps.py": plain, "app/routes/users.py": routes})),
                         [("app/routes/users.py", 7)])

    def test_dependencies_a_factory_returns(self):
        """A reviewer's false positive: guards built by factories, `Depends(org_guard(policy))` whose inner function
        depends on a local `_auth = authenticator(...)`, and a module-level `_portal = authenticator(...)`."""
        deps = ("from typing import Annotated\nfrom fastapi import Depends\n\n\n"
                "def get_current_user(request):\n    return request.state.user\n\n\n"
                "def authenticator(scopes):\n"
                "    def check(user: dict = Depends(get_current_user)):\n        return user\n"
                "    return check\n\n\n"
                "def org_guard(policy):\n    _auth = authenticator({'write'})\n\n"
                "    async def dependency(org_id: str, subject: Annotated[dict, Depends(_auth)]):\n"
                "        return await policy(subject, org_id)\n\n    return dependency\n\n\n"
                "OrgManage = Annotated[dict, Depends(org_guard(can_manage))]\n"
                "_portal = authenticator({'portal'})\nPortalUser = Annotated[dict, Depends(_portal)]\n")
        routes = ("from fastapi import APIRouter\nfrom app.deps import OrgManage, PortalUser\n"
                  "router = APIRouter(prefix='/orgs')\n\n\n"
                  "@router.patch('/{org_id}/billing')\nasync def update_billing(authz: OrgManage, body: dict):\n"
                  "    await billing.update(authz, body)\n\n\n"
                  "@router.post('/{org_id}/notes')\nasync def add_note(subject: PortalUser, note: dict):\n"
                  "    return await notes.create(subject, note)\n")
        self.assertEqual(self.check({"app/deps.py": deps, "app/routes/orgs.py": routes})["outcome"], "passed")
        unguarded = deps.replace("subject: Annotated[dict, Depends(_auth)]", "subject: dict")
        self.assertEqual(where(self.check({"app/deps.py": unguarded, "app/routes/orgs.py": routes})),
                         [("app/routes/orgs.py", 7)], "a factory whose function checks nothing")
        no_check = deps.replace("user: dict = Depends(get_current_user)", "user: dict")
        self.assertEqual(where(self.check({"app/deps.py": no_check, "app/routes/orgs.py": routes})),
                         [("app/routes/orgs.py", 7), ("app/routes/orgs.py", 12)], "the authenticator checks nothing")

    def test_a_guard_that_calls_its_base_class(self):
        head = ("from fastapi import FastAPI, Depends, Request\napp = FastAPI()\n\n\n"
                "class BaseGuard:\n    async def __call__(self, request: Request):\n"
                "        return get_current_user(request)\n\n\n")
        scoped = ("class ScopedGuard(BaseGuard):\n    async def __call__(self, request: Request):\n"
                  "        return await super().__call__(request)\n\n\n"
                  "@app.post('/posts', dependencies=[Depends(ScopedGuard())])\nasync def add_post(post: dict):\n"
                  "    db.insert_post(post)\n")
        self.assertEqual(self.check({"main.py": head + scoped})["outcome"], "passed")
        own = scoped.replace("return await super().__call__(request)", "return request.headers")
        self.assertEqual(where(self.check({"main.py": head + own})), [("main.py", 16)])

    def test_an_api_key_looked_up_by_a_wrapper(self):
        """A reviewer's false positive: a wrapper that takes the key from the Authorization header, looks it up and
        answers 401 when no workspace has it. A header that is only checked for being there proves nothing."""
        wrapper = ("import { NextResponse } from \"next/server\";\nimport { prisma } from \"../prisma\";\n\n"
                   "export const withPublishableKey = (handler) => async (req: Request) => {\n"
                   "  const header = req.headers.get(\"Authorization\");\n"
                   "  if (!header?.startsWith(\"Bearer \")) {\n"
                   "    return NextResponse.json({ error: \"missing key\" }, { status: 400 });\n  }\n"
                   "  const publishableKey = header.replace(\"Bearer \", \"\");\n"
                   "  const workspace = await prisma.project.findUnique({ where: { publishableKey } });\n"
                   "  if (!workspace) {\n"
                   "    return NextResponse.json({ error: \"unauthorized\" }, { status: 401 });\n  }\n"
                   "  return handler({ req, workspace });\n};\n")
        route = ("import { withPublishableKey } from \"../../../lib/auth/publishable-key\";\n"
                 "export const POST = withPublishableKey(async ({ req, workspace }) => {\n"
                 "  await prisma.lead.create({ data: { workspaceId: workspace.id } });\n"
                 "  return Response.json({ ok: true });\n});\n")
        files = {"lib/auth/publishable-key.ts": wrapper, "app/api/leads/route.ts": route}
        self.assertEqual(self.check(files)["outcome"], "passed")
        present = dict(files, **{"lib/auth/publishable-key.ts": wrapper.replace(
            "await prisma.project.findUnique({ where: { publishableKey } })", "publishableKey.length > 0")})
        self.assertEqual(where(self.check(present)), [("app/api/leads/route.ts", 2)], "no lookup")
        let_in = dict(files, **{"lib/auth/publishable-key.ts": wrapper.replace(
            "{ error: \"unauthorized\" }, { status: 401 }", "{ error: \"missing\" }, { status: 200 }")})
        self.assertEqual(where(self.check(let_in)), [("app/api/leads/route.ts", 2)], "no refusal")

    def test_asking_for_a_password_reset_is_public(self):
        recovery = ("from fastapi import APIRouter\nrouter = APIRouter()\n\n\n@router.post('%s')\n"
                    "def recover_password(email: str):\n    send_email(email_to=email, html_content='link')\n"
                    "    db.save_reset(email)\n")
        for path in ("/password-recovery/{email}", "/forgot-password", "/auth/recover"):
            with self.subTest(path):
                self.assertEqual(self.check({"app/login.py": recovery % path})["outcome"], "passed")
        reset = recovery % "/reset-password"
        self.assertEqual(where(self.check({"app/login.py": reset})), [("app/login.py", 6)])

    def test_ai_calls_change_no_data(self):
        route = ('import OpenAI from "openai";\nconst openai = new OpenAI();\n'
                 "export async function POST(req: Request) {\n  const { prompt } = await req.json();\n%s"
                 '  return new Response("ok");\n}\n')
        edge = ('import { Configuration, OpenAIApi } from "openai-edge";\n'
                "const openai = new OpenAIApi(new Configuration({ apiKey: process.env.KEY }));\n"
                "export default async function handler(req) {\n  const { prompt } = await req.json();\n"
                "  await openai.createModeration({ input: prompt });\n"
                "  const e = await openai.createEmbedding({ model: 'm', input: prompt });\n"
                "  return new Response(JSON.stringify(e));\n}\n")
        for name, files in (
                ("chat", {"app/api/ask/route.ts": route % '  await openai.chat.completions.create({ model: "m", '
                                                         'messages: [] });\n'}),
                ("embeddings", {"app/api/ask/route.ts": route % '  await openai.embeddings.create({ model: "m", '
                                                               "input: prompt });\n"}),
                ("openai_edge", {"pages/api/vector-search.ts": edge})):
            with self.subTest(name):
                self.assertEqual(self.check(files)["outcome"], "passed")
        stored = route % ('  await openai.chat.completions.create({ model: "m", messages: [] });\n'
                          '  await db.from("answers").insert({ prompt });\n')
        self.assertEqual(where(self.check({"app/api/ask/route.ts": stored})), [("app/api/ask/route.ts", 3)])
        own = route.replace('import OpenAI from "openai";\nconst openai = new OpenAI();\n', "") % (
            "  await completions.create({ prompt });\n")
        self.assertEqual(where(self.check({"app/api/ask/route.ts": own})), [("app/api/ask/route.ts", 1)])

    def test_a_saved_key_read_for_any_record_with_full_rights(self):
        """chatbot-ui's custom model route: it reads any model row by the id in the body, with the service-role
        key, and calls the model with that row's api_key. It changes no data, but anyone with an id spends its
        owner's key."""
        route = ('import { createClient } from "@supabase/supabase-js";\nimport OpenAI from "openai";\n'
                 "export async function POST(request: Request) {\n  const json = await request.json();\n"
                 "  const { messages, customModelId } = json as { messages: any[]; customModelId: string };\n%s"
                 "  const supabaseAdmin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, "
                 "process.env.SUPABASE_SERVICE_ROLE_KEY!);\n"
                 '  const { data: customModel } = await supabaseAdmin.from("models").select("*").eq("id", '
                 "customModelId).single();\n"
                 "  const custom = new OpenAI({ apiKey: customModel.%s, baseURL: customModel.base_url });\n"
                 '  return Response.json(await custom.chat.completions.create({ model: "m", messages }));\n}\n')
        result = self.check({"app/api/chat/custom/route.ts": route % ("", "api_key")})
        self.assertEqual(where(result), [("app/api/chat/custom/route.ts", 3)])
        found = result["findings"][0]
        self.assertEqual(found["headline"], "Anyone can use keys your users saved, through one of your API routes")
        self.assertIn("uses a saved key of a record the request picks", found["actually"])
        guarded = route % ("  const session = await getServerSession();\n", "api_key")
        self.assertEqual(self.check({"app/api/chat/custom/route.ts": guarded})["outcome"], "passed")
        public = route % ("", "base_url")
        self.assertEqual(self.check({"app/api/chat/custom/route.ts": public})["outcome"], "passed")
        anon = (route % ("", "api_key")).replace("process.env.SUPABASE_SERVICE_ROLE_KEY!", "process.env.ANON_KEY!") \
            .replace("supabaseAdmin", "supabase")
        self.assertEqual(self.check({"app/api/chat/custom/route.ts": anon})["outcome"], "passed")

    def test_a_helper_is_followed_only_where_it_is_imported(self):
        route = ("%sexport async function POST(req: Request) {\n  await keepNote(await req.json());\n"
                 "  return Response.json({ ok: true });\n}\n")
        helper = 'export async function keepNote(note) {\n  await db.from("notes").insert(note);\n}\n'
        imported = {"app/api/notes/route.ts": route % 'import { keepNote } from "@/lib/notes";\n',
                    "lib/notes.ts": helper}
        self.assertEqual(where(self.check(imported)), [("app/api/notes/route.ts", 2)])
        own = route % "async function keepNote(note) {\n  return note;\n}\n"
        self.assertEqual(self.check({"app/api/notes/route.ts": own, "lib/notes.ts": helper})["outcome"], "passed")


class FurtherInTest(unittest.TestCase):
    """A check of the caller two steps into the handler's own calls counts, and a route that only answers a refusal
    is not reported."""

    AUTH = ('import { timingSafeEqual } from "node:crypto";\n'
            "export function isAutomationAuthorized(request: Request) {\n"
            '  const given = Buffer.from(request.headers.get("authorization") ?? "");\n'
            "  const want = Buffer.from(`Bearer ${process.env.CRON_SECRET}`);\n"
            "  return given.length === want.length && timingSafeEqual(given, want);\n}\n")
    SYNC = ('import { isAutomationAuthorized } from "./route-auth";\n'
            "export async function handleSync(request: Request) {\n"
            '%s  await db.from("jobs").insert({ at: 1 });\n  return Response.json({ ok: true });\n}\n')
    ROUTE = ('import { handleSync } from "../../../../lib/sync";\n'
             "export async function POST(request: Request) {\n  return handleSync(request);\n}\n")

    def check(self, files):
        with TempProject(files) as root:
            return run_check(auth_008, root)["outcome"]

    def test_a_check_two_calls_in(self):
        guard = '  if (!isAutomationAuthorized(request)) return new Response("no", { status: 401 });\n'
        files = {"app/api/cron/sync/route.ts": self.ROUTE, "lib/sync.ts": self.SYNC % guard,
                 "lib/route-auth.ts": self.AUTH}
        self.assertEqual(self.check(files), "passed")
        files["lib/sync.ts"] = self.SYNC % ""
        self.assertEqual(self.check(files), "failed", "no check anywhere on the way")

    def test_a_route_that_only_refuses(self):
        helper = ("export function methodNotAllowed(allow: string) {\n"
                  '  return Response.json({ error: "Use " + allow }, { status: 405, headers: { Allow: allow } });\n}\n')
        refusing = ('import { methodNotAllowed } from "../../../../lib/http";\n'
                    'export async function GET() {\n  return methodNotAllowed("POST");\n}\n')
        self.assertEqual(self.check({"app/api/cron/old/route.ts": refusing, "lib/http.ts": helper}), "passed")
        inline = 'export async function GET() {\n  return new Response("Method not allowed", { status: 405 });\n}\n'
        self.assertEqual(self.check({"app/api/cron/old/route.ts": inline}), "passed")
        working = 'export async function GET() {\n  await db.from("jobs").delete();\n  return Response.json({ ok: true });\n}\n'
        self.assertEqual(self.check({"app/api/cron/old/route.ts": working}), "failed")
        writing = helper.replace("  return Response.json", '  db.from("log").insert({ at: 1 });\n  return Response.json')
        self.assertEqual(self.check({"app/api/cron/old/route.ts": refusing, "lib/http.ts": writing}), "failed",
                         "a refusal that also writes")

    def test_a_refusal_through_a_helper_that_stamps_a_header(self):
        stamp = ("export function withRequestId(res: Response, req: Request) {\n"
                 '  res.headers.set("X-Request-Id", req.headers.get("x-request-id") ?? crypto.randomUUID());\n'
                 "  return res;\n}\n")
        route = ('import { withRequestId } from "../../../../lib/ids";\n'
                 "function methodNotAllowed(req: Request) {\n"
                 "  return withRequestId(new Response(JSON.stringify({ error: \"read only\" }),\n"
                 '    { status: 405, headers: { Allow: "GET" } }), req);\n}\n'
                 "export function POST(req: Request) {\n  return methodNotAllowed(req);\n}\n")
        self.assertEqual(self.check({"app/api/admin/admins/route.ts": route, "lib/ids.ts": stamp}), "passed")
        calling = stamp.replace("  return res;", '  await fetch("https://log.example/", { method: "POST" });\n  return res;')
        self.assertEqual(self.check({"app/api/admin/admins/route.ts": route, "lib/ids.ts": calling}), "failed",
                         "a helper that also calls another service")

    def test_a_handler_exported_by_its_name(self):
        """export const GET = handle: the function is read, so a check two calls into it counts."""
        auth = ('import { timingSafeEqual } from "node:crypto";\n'
                "function same(a: string, b: string) {\n"
                "  return a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}\n"
                "export function cronAllowed(req: Request) {\n"
                '  const given = req.headers.get("x-cron-secret") ?? "";\n'
                "  const accepted = [process.env.CRON_SECRET].filter((s): s is string => !!s);\n"
                "  return accepted.some((secret) => same(given, secret));\n}\n")
        route = ('import { cronAllowed } from "../../../../lib/cron-auth";\n'
                 "async function handle(req: Request) {\n"
                 '%s  await db.from("jobs").update({ done: true }).eq("done", false);\n'
                 "  return Response.json({ ok: true });\n}\n"
                 "export const GET = handle;\nexport const POST = handle;\n")
        guard = '  if (!cronAllowed(req)) return Response.json({ error: "forbidden" }, { status: 403 });\n'
        files = {"app/api/cron/jobs/route.ts": route % guard, "lib/cron-auth.ts": auth}
        self.assertEqual(self.check(files), "passed")
        files["app/api/cron/jobs/route.ts"] = route % ""
        self.assertEqual(self.check(files), "failed", "the same route with no check")


if __name__ == "__main__":
    unittest.main()
