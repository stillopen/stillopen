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
        for middleware in ('export { default } from "next-auth/middleware";\n'
                           'export const config = { matcher: ["/api/:path*"] };\n',
                           'export { auth as middleware } from "@/auth";\n'
                           'export const config = { matcher: ["/api/:path*"] };\n'):
            with self.subTest(middleware):
                files = {"middleware.ts": middleware, "app/api/projects/route.ts": OPEN_WRITE}
                self.assertEqual(self.check(files)["outcome"], "passed")
        bare_clerk = ('import { clerkMiddleware } from "@clerk/nextjs/server";\nexport default clerkMiddleware();\n'
                      'export const config = { matcher: ["/api/:path*"] };\n')
        result = self.check({"middleware.ts": bare_clerk, "app/api/projects/route.ts": OPEN_WRITE})
        self.assertEqual(result["outcome"], "failed")
        protected = bare_clerk.replace("clerkMiddleware();", "clerkMiddleware(async (auth) => { await auth.protect(); });")
        self.assertEqual(self.check({"middleware.ts": protected, "app/api/projects/route.ts": OPEN_WRITE})["outcome"],
                         "passed")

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


if __name__ == "__main__":
    unittest.main()
