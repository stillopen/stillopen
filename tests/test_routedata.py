import unittest

import _path  # noqa: F401
from fixtures import TempProject
from lib import context, handlers, routedata

NEXT = ('import { getUser } from "@/lib/auth";\n'
        "export async function POST(req: Request) {\n"
        "  const user = await getUser(req);\n"
        '  const plan = new URL(req.url).searchParams.get("plan") ?? "free";\n'
        '  const tier = req.headers.get("x-tier");\n'
        "  const body = await req.json();\n"
        "  const { isPro, ...rest } = await req.json();\n"
        "  if (body.premium) return Response.json({});\n"
        "  return Response.json({ plan, tier, isPro, rest });\n}\n")
EXPRESS = ('const express = require("express");\nconst app = express();\n'
           'app.post("/x", requireUser, (req, res) => {\n'
           "  const { plan } = req.body;\n  const t = req.query.tier;\n"
           '  res.json({ plan, t, h: req.headers["x-pro"] });\n});\n')
FASTAPI = ("from fastapi import Depends, FastAPI, Header, Request\napp = FastAPI()\n\n\n"
           "@app.get('/y')\nasync def y(request: Request, plan: str = 'free', x_tier: str = Header(None), "
           "user=Depends(get_current_user)):\n"
           "    data = await request.json()\n    c = request.cookies.get('pro')\n    return {}\n")


def by_route(files):
    with TempProject(files) as root:
        ctx = context.Context(root)
        return {h.path: (routedata.serves_user(ctx, h), [(r.key, r.line, r.names)
                                                         for r in routedata.request_reads(ctx, h)])
                for h in handlers.handlers(ctx)}


class RequestReadsTest(unittest.TestCase):
    def test_next_route(self):
        user, reads = by_route({"app/api/a/route.ts": NEXT})["/api/a"]
        self.assertTrue(user)
        self.assertEqual(reads, [("plan", 4, ["plan"]), ("x-tier", 5, ["tier"]), ("*", 6, ["body"]),
                                 ("isPro", 7, ["isPro"]), ("*", 7, ["rest"]), ("premium", 8, [])])

    def test_express_route(self):
        user, reads = by_route({"server.js": EXPRESS})["/x"]
        self.assertTrue(user)
        self.assertEqual(reads, [("plan", 4, ["plan"]), ("tier", 5, ["t"]), ("x-pro", 6, [])])

    def test_fastapi_route(self):
        user, reads = by_route({"api/main.py": FASTAPI})["/y"]
        self.assertTrue(user)
        self.assertEqual(reads, [("plan", 6, ["plan"]), ("x_tier", 6, ["x_tier"]), ("*", 7, ["data"]),
                                 ("pro", 8, ["c"])])

    def test_sources(self):
        files = {"app/api/a/route.ts": NEXT, "server.js": EXPRESS, "api/main.py": FASTAPI.replace(
            "c = request.cookies.get('pro')", "c = request.cookies.get('pro')\n    q = request.query_params.get('tier')")}
        with TempProject(files) as root:
            ctx = context.Context(root)
            sources = {h.path: [r.source for r in routedata.request_reads(ctx, h)] for h in handlers.handlers(ctx)}
        self.assertEqual(sources, {
            "/api/a": ["query string", "header", "body", "body", "body", "body"],
            "/x": ["body", "query string", "header"],
            "/y": ["query string", "header", "body", "cookie", "query string"],
        })

    def test_fastapi_model_parameters_are_the_body(self):
        source = ("from typing import Optional\nfrom fastapi import FastAPI\napp = FastAPI()\n\n\n"
                  "@app.post('/z')\ndef z(order: Order, note: Optional[str] = None, count: int = 1):\n    return {}\n")
        with TempProject({"api/main.py": source}) as root:
            ctx = context.Context(root)
            route = handlers.handlers(ctx)[0]
            self.assertEqual([(r.key, r.source) for r in routedata.request_reads(ctx, route)],
                             [("order", "body"), ("note", "query string"), ("count", "query string")])

    def test_reads_wrapped_in_a_call(self):
        source = ("export async function POST(req: Request) {\n  const raw = await req.json();\n"
                  "  const data = Schema.parse(await req.json());\n  return Response.json({});\n}\n")
        python = ("from fastapi import FastAPI, Request\napp = FastAPI()\n\n\n@app.post('/w')\n"
                  "async def w(request: Request):\n    raw = await request.json()\n"
                  "    data = Model(**(await request.json()))\n    return {}\n")
        with TempProject({"app/api/w/route.ts": source, "api/main.py": python}) as root:
            ctx = context.Context(root)
            found = {h.path: [(r.names, r.wrapped) for r in routedata.request_reads(ctx, h)]
                     for h in handlers.handlers(ctx)}
        self.assertEqual(found, {"/api/w": [(["raw"], False), (["data"], True)],
                                 "/w": [(["raw"], False), (["data"], True)]})

    def test_the_rest_of_a_body_without_its_siblings(self):
        source = ("export async function PATCH(req: Request) {\n  const { id, plan: p, ...changes } = await req.json();\n"
                  "  const body = await req.json();\n  const { role, ...rest } = body;\n  return Response.json({});\n}\n")
        with TempProject({"app/api/w/route.ts": source}) as root:
            ctx = context.Context(root)
            reads = routedata.request_reads(ctx, handlers.handlers(ctx)[0])
        self.assertEqual([(r.key, r.names, sorted(r.without)) for r in reads],
                         [("id", ["id"], []), ("plan", ["p"], []), ("*", ["changes"], ["id", "plan"]),
                          ("*", ["body"], []), ("role", ["role"], []), ("*", ["rest"], ["role"])])

    def test_api_key_checks_are_not_a_signed_in_user(self):
        source = NEXT.replace("getUser", "verifyApiKey")
        self.assertFalse(by_route({"app/api/a/route.ts": source})["/api/a"][0])


class TablesAndClientsTest(unittest.TestCase):
    def test_tables_from_migrations_and_prisma(self):
        files = {"supabase/migrations/20260101000000_init.sql": "create table public.notes (id uuid, user_id uuid);\n",
                 "prisma/schema.prisma": "model Invoice {\n  id     String @id\n  userId String\n  // a comment\n"
                                         "  @@index([userId])\n}\n"}
        with TempProject(files) as root:
            found = routedata.tables(context.Context(root))
        self.assertEqual(found, {"notes": ["id", "user_id"], "prisma:invoice": ["id", "userId"]})

    def test_a_multi_file_prisma_schema_adds_up(self):
        """Prisma's multi-file schema: a folder of .prisma files whose models add up (papermark's prisma/schema/)."""
        files = {"prisma/schema/schema.prisma": 'datasource db {\n  provider = "postgresql"\n}\n',
                 "prisma/schema/team.prisma": "model Team {\n  id    String     @id\n  users UserTeam[]\n}\n"
                                              "model UserTeam {\n  userId String\n  teamId String\n}\n",
                 "prisma/schema/link.prisma": "model Link {\n  id     String @id\n  teamId String\n}\n",
                 "tests/fixtures/old.prisma": "model Ghost {\n  id String @id\n}\n"}
        with TempProject(files) as root:
            found = routedata.tables(context.Context(root))
        self.assertEqual(found, {"prisma:team": ["id", "users"], "prisma:userTeam": ["userId", "teamId"],
                                 "prisma:link": ["id", "teamId"]})

    def test_server_clients_per_file(self):
        files = {
            "lib/admin.ts": 'import { createClient } from "@supabase/supabase-js";\n'
                            "export const db = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n"
                            "export const browser = createClient(process.env.URL!, process.env.ANON_KEY!);\n"
                            "const supabaseKey = process.env.SUPABASE_SERVICE_ROLE_KEY!;\n"
                            "export const viaKey = createClient(process.env.URL!, supabaseKey);\n",
            "lib/prisma.ts": 'import { PrismaClient } from "@prisma/client";\n'
                             "export const db = globalForPrisma.prisma ?? new PrismaClient();\n",
            "app/api/cron/route.ts": 'import { createClient } from "@supabase/supabase-js";\n'
                                     "const supabase = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n",
            "app/api/notes/route.ts": 'import { db, browser } from "../../../lib/admin";\n'
                                      'import { createClient } from "@/utils/supabase/server";\n'
                                      "const supabase = await createClient();\nconst admin2 = createAdminClient();\n",
            "app/db.py": "from supabase import create_client\n"
                         "_client = create_client(settings.supabase_url, settings.supabase_service_role_key)\n",
            "app/routes.py": "from .db import _client\nsb = get_supabase_admin()\n",
        }
        with TempProject(files) as root:
            ctx = context.Context(root)
            self.assertTrue(routedata.privileged_supabase(ctx, "lib/admin.ts", "db"))
            self.assertTrue(routedata.privileged_supabase(ctx, "lib/admin.ts", "viaKey"))
            self.assertFalse(routedata.privileged_supabase(ctx, "lib/admin.ts", "browser"))
            self.assertTrue(routedata.privileged_supabase(ctx, "app/api/notes/route.ts", "db"))
            self.assertFalse(routedata.privileged_supabase(ctx, "app/api/notes/route.ts", "browser"))
            self.assertTrue(routedata.privileged_supabase(ctx, "app/api/cron/route.ts", "supabase"))
            self.assertFalse(routedata.privileged_supabase(ctx, "app/api/notes/route.ts", "supabase"))
            self.assertTrue(routedata.privileged_supabase(ctx, "app/api/notes/route.ts", "admin2"))
            self.assertFalse(routedata.privileged_supabase(ctx, "app/api/notes/route.ts", "supabaseServer"))
            self.assertTrue(routedata.privileged_supabase(ctx, "app/routes.py", "_client"))
            self.assertTrue(routedata.privileged_supabase(ctx, "app/routes.py", "sb"))
            self.assertTrue(routedata.prisma_client(ctx, "lib/prisma.ts", "db"))


class ReviewTest(unittest.TestCase):
    """Request and caller shapes from the stage 2f review."""

    def reads(self, source, path="app/api/a/route.ts"):
        with TempProject({path: source}) as root:
            ctx = context.Context(root)
            route = handlers.handlers(ctx)[0]
            return [(r.key, r.names, r.source, r.wrapped) for r in routedata.request_reads(ctx, route)]

    def test_typescript_shapes(self):
        source = ("export async function POST(req: Request) {\n"
                  "  const body: ProfileUpdate = await req.json();\n"
                  "  const { plan }: { plan: string } = await req.json();\n"
                  "  const cast = (await req.json()) as Payload;\n"
                  "  return Response.json({});\n}\n")
        self.assertEqual(self.reads(source), [("*", ["body"], "body", False), ("plan", ["plan"], "body", False),
                                              ("*", ["cast"], "body", False)])

    def test_stored_bodies_and_next_stores(self):
        source = ("import { cookies, headers } from \"next/headers\";\n"
                  "export async function POST(req: Request) {\n"
                  "  const body = await req.json();\n  const { id, ...rest } = body;\n  const copy = body;\n"
                  "  const cookieStore = await cookies();\n  const tier = cookieStore.get(\"plan\")?.value;\n"
                  "  const h = headers();\n  const x = h.get(\"x-plan\");\n"
                  "  return Response.json({});\n}\n")
        self.assertEqual(self.reads(source), [
            ("*", ["body"], "body", False), ("id", ["id"], "body", False), ("*", ["rest"], "body", False),
            ("*", ["copy"], "body", False), ("plan", ["tier"], "cookie", False), ("x-plan", ["x"], "header", False)])

    def test_fastapi_aliases_and_path_parameters(self):
        deps = ("from typing import Annotated\nfrom fastapi import Depends\n"
                "CurrentUser = Annotated[User, Depends(get_current_user)]\n")
        route = ("from fastapi import FastAPI\nfrom .deps import CurrentUser\napp = FastAPI()\n\n\n"
                 "@app.get('/features/{tier}')\ndef features(tier: str, current_user: CurrentUser, limit: int = 5):\n"
                 "    return {}\n")
        with TempProject({"app/deps.py": deps, "app/main.py": route}) as root:
            ctx = context.Context(root)
            handler = handlers.handlers(ctx)[0]
            self.assertTrue(routedata.serves_user(ctx, handler))
            self.assertEqual([r.key for r in routedata.request_reads(ctx, handler)], ["limit"])

    def test_who_serves_a_signed_in_user(self):
        def serves(files):
            with TempProject(files) as root:
                ctx = context.Context(root)
                return {h.path: routedata.serves_user(ctx, h) for h in handlers.handlers(ctx)}
        lookup = ("export async function GET(req: Request, { params }) {\n"
                  "  const author = await fetchUser(post.author_id);\n  return Response.json({});\n}\n")
        self.assertEqual(serves({"app/api/p/route.ts": lookup}), {"/api/p": False})
        express = ('const express = require("express");\nconst router = express.Router();\n'
                   "router.use(requireAuth);\n"
                   'router.get("/a", (req, res) => res.json({}));\n'
                   'router.get("/b", ensureAuthenticated, (req, res) => res.json({}));\n')
        self.assertEqual(serves({"routes.js": express}), {"/a": True, "/b": True})
        router = ("from fastapi import APIRouter, Depends\n"
                  "router = APIRouter(dependencies=[Depends(get_current_user)])\n\n\n"
                  "@router.get('/c')\ndef c():\n    return {}\n")
        self.assertEqual(serves({"app/r.py": router}), {"/c": True})

    def test_admin_only(self):
        def admin(files):
            with TempProject(files) as root:
                ctx = context.Context(root)
                return {h.path: routedata.admin_only(ctx, h) for h in handlers.handlers(ctx)}
        body = "export async function POST(req: Request) {\n%s  return Response.json({});\n}\n"
        self.assertEqual(admin({"app/api/admin/x/route.ts": body % ""}), {"/api/admin/x": True})
        self.assertEqual(admin({"app/api/x/route.ts": body % "  await requireAdmin(req);\n"}), {"/api/x": True})
        for call in ("  const sb = createAdminClient();\n", "  await notifyAdmin(req);\n"):
            with self.subTest(call):
                self.assertEqual(admin({"app/api/x/route.ts": body % call}), {"/api/x": False})
        python = ("from fastapi import APIRouter, Depends\nrouter = APIRouter()\n\n\n@router.post('/p')\n"
                  "def p(plan: str, admin=Depends(get_current_admin_user)):\n    return {}\n")
        self.assertEqual(admin({"app/p.py": python}), {"/p": True})


def hops(depth, last):
    """A GET route that calls hop1, each hop the next, and hop<depth> runs `last`: the review's chain of helpers."""
    chain = "\n".join("async function hop%d() { return hop%d(); }" % (i, i + 1) for i in range(1, depth))
    return ('import { getUser } from "@/lib/auth";\n'
            "export async function GET(request: Request) {\n  const user = await getUser(request);\n"
            "  await hop1();\n  return Response.json({ ok: true });\n}\n%s\nasync function hop%d() { %s }\n"
            % (chain, depth, last))


AUTH = {"lib/auth.ts": "export async function getUser(req: Request) {\n  return req.headers.get(\"authorization\");\n}\n"}
WRITE = 'return supabase.from("profiles").update({ plan: "pro" });'
READ = 'return supabase.from("profiles").select("plan");'


def safety(files, path=None):
    """{path: (state, why)} for each handler, or the one at path."""
    with TempProject(files) as root:
        ctx = context.Context(root)
        found = {h.path: routedata.safety(ctx, h) for h in handlers.handlers(ctx)}
    found = {key: (value.state, value.why) for key, value in found.items()}
    return found[path] if path else found


# The known libraries a route uses, imported and made as an app does (decision 1: known by the module they come from).
KNOWN_HEAD = ('import { NextResponse } from "next/server";\nimport { cookies } from "next/headers";\n'
              'import { getServerSession } from "next-auth";\nimport Stripe from "stripe";\n'
              'import { PrismaClient } from "@prisma/client";\nimport { createClient } from "@supabase/supabase-js";\n'
              'import { z } from "zod";\nimport { Pool } from "pg";\nconst stripe = new Stripe(key);\n'
              'const prisma = new PrismaClient();\nconst supabase = createClient(url, key);\nconst pool = new Pool();\n'
              'const Schema = z.object({});\n')


def route_ts(body, head=""):
    return {"app/api/x/route.ts": head + "export async function GET(req: Request) {\n%s\n  return Response.json({});\n}\n"
            % body}


class ProbeSafetyTest(unittest.TestCase):
    """A GET route is asked only when its code was followed to the end and only reads (stage 5d, decision 1)."""

    def test_a_write_within_the_depth_limit_is_a_write(self):
        for depth in (1, 2, 3):
            with self.subTest(depth=depth):
                state, why = safety(dict(AUTH, **{"app/api/dashboard/route.ts": hops(depth, WRITE)}), "/api/dashboard")
                self.assertEqual(state, routedata.WRITES)
                self.assertIn("a Supabase update on profiles", why)

    def test_a_write_past_the_depth_limit_is_unresolved_never_reads(self):
        """The review's reproduction: a write four and five helpers in was not seen, and the route was asked. The live
        scan follows SAFETY_DEPTH (8) steps in: a write at 4 or 5 is a write, past 8 the route is unresolved."""
        for depth in (4, 5, 8):
            with self.subTest(depth=depth):
                state, _why = safety(dict(AUTH, **{"app/api/dashboard/route.ts": hops(depth, WRITE)}),
                                     "/api/dashboard")
                self.assertEqual(state, routedata.WRITES)
        for depth in (9, 10):
            for last in (WRITE, READ):
                with self.subTest(depth=depth, last=last):
                    state, why = safety(dict(AUTH, **{"app/api/dashboard/route.ts": hops(depth, last)}),
                                        "/api/dashboard")
                    self.assertEqual(state, routedata.UNRESOLVED)
                    self.assertEqual(why, "it calls hop9 9 functions in from the route, past the 8 the analysis "
                                          "follows")

    def test_a_chain_that_reads_to_the_end_reads(self):
        state, why = safety(dict(AUTH, **{"app/api/dashboard/route.ts": hops(3, READ)}), "/api/dashboard")
        self.assertEqual((state, why), (routedata.READS, None))

    def test_calls_that_cannot_be_followed(self):
        cases = {
            '  const rows = await loadRows(req);':
                "it calls loadRows, which the project does not define (a value or a callback the analysis cannot "
                "follow)",
            '  await cache.delete("k");': "it calls cache.delete, a method of cache, which the analysis cannot "
                                          "place",
            '  await kv.set("plan", "pro");': "it calls kv.set, a method of kv, which the analysis cannot place",
            '  await handlers[req.method](req);': "it calls a function picked from a value, which the analysis "
                                                  "cannot follow",
            '  const routes = new Map();\n  await routes.get(req.method)(req);':
                "it calls the result of a call, which the analysis cannot follow",
            '  await (flag ? a : b)(req);': "it calls a function chosen by an expression, which the analysis cannot "
                                            "follow",
            '  const mod = await import("./x");': "it calls a module loaded while it runs, which the analysis cannot "
                                                  "follow",
            '  await fetch(url, { method: verb });': "it calls fetch with a method that cannot be read",
            '  await fetch(url, init);': "it calls fetch with a method that cannot be read",
            '  const client = new Mailer();': "it makes a new Mailer, whose code the analysis does not follow",
            '  await supabase.auth.exchangeCodeForSession(code);':
                "it calls supabase.auth.exchangeCodeForSession, a method of supabase, which the analysis cannot "
                "place",
        }
        for body, why in cases.items():
            with self.subTest(body):
                self.assertEqual(safety(route_ts(body), "/api/x"), (routedata.UNRESOLVED, why))

    def test_an_imported_helper_whose_code_is_not_in_the_project(self):
        head = 'import { syncAccount } from "@acme/sdk";\nimport { fetchJson } from "ky-helpers";\n'
        self.assertEqual(safety(route_ts("  await syncAccount(req);", head), "/api/x"), (
            routedata.UNRESOLVED, "it calls syncAccount, imported from @acme/sdk, whose code is not in the project"))
        self.assertEqual(safety(route_ts("  const u = await fetchJson<User>(url);", head), "/api/x"), (
            routedata.UNRESOLVED, "it calls fetchJson, imported from ky-helpers, whose code is not in the project"),
            "a call with type arguments is a call")

    def test_known_read_only_apis_read(self):
        bodies = [
            '  const { data } = await supabase.from("reports").select("id, title").eq("id", 1).order("at").limit(5)'
            '.single();',
            '  const plan = new URL(req.url).searchParams.get("plan") ?? "free";',
            '  const rows = await prisma.report.findMany({ where: { published: true } });',
            '  const answer = await fetch("https://api.example/v1/items");\n  const items = await answer.json();',
            '  const one = await fetch(url, { method: "GET", headers: { accept: "application/json" } });',
            '  const res = NextResponse.json({});\n  res.headers.set("Vary", "Origin");',
            '  const store = await cookies();\n  const seen = store.get("seen");',
            '  const sig = crypto.createHmac("sha256", key).update(body).digest("hex");',
            '  const customer = await stripe.customers.retrieve(id);',
            '  const event = stripe.webhooks.constructEvent(body, sig, secret);',
            '  const items = [3, 1, 2].map((n) => n * 2).filter(Boolean).sort();\n  console.log(items.join(","));',
            '  const parsed = Schema.safeParse(JSON.parse(text));',
            '  const user = await getServerSession(authOptions);',
            '  const rows = await pool.query("SELECT id FROM reports WHERE id = $1", [id]);',
        ]
        for body in bodies:
            with self.subTest(body):
                self.assertEqual(safety(route_ts(body, KNOWN_HEAD), "/api/x"), (routedata.READS, None))

    def test_tagged_templates_and_functions_passed_whole(self):
        helper = "\nasync function archive(id: string) {\n  await cache.purge(id);\n}\n"
        cases = {
            "  const rows = await sql`select id from reports where id = ${id}`;": (routedata.READS, None),
            "  const header = `Bearer ${session.token} for ${id}`;": (routedata.READS, None),
            "  await notify`report ${id} opened`;": (routedata.UNRESOLVED, "it calls notify with a template, which "
                                                                          "the analysis does not follow"),
            "  await Promise.all(ids.map(archive));": (routedata.UNRESOLVED, "it calls cache.purge, a method of "
                                                                           "cache, which the analysis cannot place"),
            "  const kept = ids.filter(Boolean).map(String);": (routedata.READS, None),
        }
        for body, expected in cases.items():
            with self.subTest(body):
                files = {"app/api/x/route.ts": "export async function GET(req: Request) {\n  const ids = [1, 2];\n%s\n"
                                               "  return Response.json({});\n}\n%s" % (body, helper)}
                self.assertEqual(safety(files, "/api/x"), expected)
        python = ("from fastapi import FastAPI\napp = FastAPI()\n\n\ndef archive(row):\n    row.purge()\n\n\n"
                  "@app.get('/y')\nasync def y():\n    rows = [1, 2]\n    list(map(archive, rows))\n    return {}\n")
        self.assertEqual(safety({"api/main.py": python}, "/y"), (
            routedata.UNRESOLVED, "it calls row.purge, a method not known to only read"))

    def test_a_method_definition_is_not_a_call(self):
        head = 'import { createServerClient } from "@supabase/ssr";\nimport { cookies } from "next/headers";\n'
        body = ('  const supabase = createServerClient(url, key, { cookies: {\n'
                '    getAll() { return store.getAll(); },\n'
                '    setAll(list) { list.forEach(({ name, value }) => store.set(name, value)); },\n  } });')
        self.assertEqual(safety(route_ts(body, head), "/api/x")[0], routedata.UNRESOLVED,
                         "store.set on a store the analysis cannot place may write")
        body = "  const store = await cookies();\n" + body
        self.assertEqual(safety(route_ts(body, head), "/api/x"), (routedata.READS, None),
                         "the cookie store next/headers gives: its set changes the answer")

    def test_a_branch_for_another_method_is_left_out(self):
        pages = ("export default async function handler(req, res) {\n"
                 "  if (req.method === \"POST\") {\n    await syncAccount(req);\n    return res.status(201).end();\n  }\n"
                 "  res.json({ ok: true });\n}\n")
        self.assertEqual(safety({"pages/api/a.ts": pages}, "/api/a"), (routedata.READS, None))
        self.assertEqual(safety({"pages/api/a.ts": pages.replace("res.json({ ok: true });",
                                                                 "res.json(await syncAccount(req));")}, "/api/a")[0],
                         routedata.UNRESOLVED)

    def test_python(self):
        def py(body, extra=""):
            source = ("from fastapi import FastAPI\nfrom sqlalchemy import select\nfrom sqlalchemy.orm import Session\n"
                      "import requests\n%s\napp = FastAPI()\n\n\n"
                      "@app.get('/y')\nasync def y(request: Request, db: Session):\n%s\n    return {}\n" % (extra, body))
            return safety({"api/main.py": source}, "/y")
        reads = ["    rows = _client.table('invoices').select('*').eq('user_id', 1).limit(5).execute()",
                 "    rows = db.execute(select(Invoice).where(Invoice.id == 1)).scalars().all()",
                 "    rows = db.query(Invoice).filter(Invoice.id == 1).first()",
                 "    answer = requests.get('https://api.example/v1').json()",
                 "    plan = request.query_params.get('plan', 'free').lower()",
                 "    out = Report(title='x')"]
        for body in reads:
            with self.subTest(body):
                self.assertEqual(py(body, "\n\nclass Report(BaseModel):\n    title: str\n"), (routedata.READS, None))
        unresolved = {"    sync_account(request)": "it calls sync_account, which the project does not define",
                      "    db.execute(statement)": "it runs a statement the analysis cannot read",
                      "    payload.update(extra)": "it calls payload.update, a method of payload",
                      "    getattr(service, name)()": "it calls a function chosen while it runs",
                      "    out = Report(title='x')": "it calls save, which the project does not define"}
        for body, why in unresolved.items():
            with self.subTest(body):
                state, found = py(body, "\n\nclass Report:\n    def __init__(self, title):\n        save(title)\n")
                self.assertEqual(state, routedata.UNRESOLVED)
                self.assertTrue(found.startswith(why), found)


def all_states(files):
    """{"METHOD path": state} for every handler."""
    with TempProject(files) as root:
        ctx = context.Context(root)
        return {"%s %s" % (h.method, h.path): routedata.safety(ctx, h).state for h in handlers.handlers(ctx)}


def ts_route(body, head="", tail=""):
    return {"app/api/x/route.ts": head + "export async function GET(req: Request) {\n%s\n  return Response.json({});\n}\n"
            % body + tail}


PY_HEAD = ("from fastapi import FastAPI, Depends\nfrom sqlalchemy import select, text, func\n"
           "from sqlalchemy.orm import Session\nimport asyncio\napp = FastAPI()\n\n")


def py_route(body, extra="", sig="", deco=""):
    return {"api/main.py": PY_HEAD + extra + "\n\n%s@app.get('/y')\nasync def y(%s):\n%s\n    return {}\n"
            % (deco, sig, body)}


# From the review of stage 5d: GET routes that change data, which were counted as reading.
UNSAFE_GETS = {
    "js: an imported writer passed whole as a callback":
        (ts_route("  ids.forEach(purgeAccount);", 'import { purgeAccount } from "@acme/admin";\n'), "GET /api/x"),
    "js: Promise.all(ids.map(importedWriter))":
        (ts_route("  await Promise.all(ids.map(wipe));", 'import { wipe } from "@acme/admin";\n'), "GET /api/x"),
    "js: a project method passed whole (store.remove)":
        (ts_route("  ids.forEach(store.remove);", "",
                  "const store = { remove: async (id) => { await prisma.user.delete({ where: { id } }); } };\n"),
         "GET /api/x"),
    "js: a project object's method named get that writes":
        (ts_route("  const v = await visits.get(req);", "",
                  "const visits = { async get(req) { await prisma.visit.create({ data: {} }); return 1; } };\n"),
         "GET /api/x"),
    "js: an imported object's method named find (code not in the project)":
        (ts_route("  const u = await repo.find(1);", 'import { repo } from "@acme/repo";\n'), "GET /api/x"),
    "js: fetch(new Request(url, { method: 'POST' }))":
        (ts_route('  await fetch(new Request("https://hooks.example/x", { method: "POST" }));'), "GET /api/x"),
    "js: the handler's default parameter calls an imported helper":
        ({"app/api/x/route.ts": 'import { markSeen } from "@acme/track";\n'
                                "export async function GET(req: Request, ctx: any, seen = markSeen(req)) {\n"
                                "  return Response.json({});\n}\n"}, "GET /api/x"),
    "js: a followed helper's default parameter calls an imported helper":
        (ts_route("  const r = await load(1);", 'import { markSeen } from "@acme/track";\n',
                  "async function load(id, seen = markSeen(id)) { return id; }\n"), "GET /api/x"),
    "js: $queryRaw with a data-modifying CTE":
        (ts_route("  await prisma.$queryRaw`WITH d AS (DELETE FROM sessions RETURNING id) SELECT * FROM d`;"),
         "GET /api/x"),
    "js: query('select 1; delete from sessions')":
        (ts_route('  await pool.query("select 1; delete from sessions");'), "GET /api/x"),
    "js: query('SELECT record_visit($1)') of a function not in the project":
        (ts_route('  await pool.query("SELECT record_visit($1)", [id]);'), "GET /api/x"),
    "js: Express route-level middleware defined in the same file":
        ({"server.js": 'const express = require("express");\nconst app = express();\n'
                       "async function recordVisit(req, res, next) { await db.visit.create({ data: {} }); next(); }\n"
                       'app.get("/x", recordVisit, (req, res) => { res.json({ ok: true }); });\n'}, "GET /x"),
    "js: Express route-level middleware imported from a package":
        ({"server.js": 'const express = require("express");\nconst app = express();\n'
                       'const { recordVisit } = require("@acme/track");\n'
                       'app.get("/x", recordVisit, (req, res) => { res.json({ ok: true }); });\n'}, "GET /x"),
    "js: export const GET = an imported project handler that writes":
        ({"app/api/x/route.ts": 'import { handler } from "@/lib/handlers";\nexport const GET = handler;\n',
          "lib/handlers.ts": "export async function handler() {\n  await prisma.user.deleteMany();\n"
                             "  return Response.json({});\n}\n"}, "GET /api/x"),
    "py: a FastAPI dependency that writes (Depends(record_visit))":
        (py_route("    return {}", "def record_visit(db: Session = Depends(get_db)):\n    db.add(Visit())\n"
                                   "    db.commit()\n", sig="v=Depends(record_visit)"), "GET /y"),
    "py: get_db commits after yield, the handler changes an ORM attribute":
        (py_route("    user = db.query(User).first()\n    user.visits += 1",
                  "def get_db():\n    db = SessionLocal()\n    try:\n        yield db\n        db.commit()\n    finally:\n"
                  "        db.close()\n", sig="db: Session = Depends(get_db)"), "GET /y"),
    "py: a decorator of the project whose wrapper writes":
        (py_route("    return {}", "def track(fn):\n    async def inner(*a, **k):\n"
                                   "        await db.execute(text('INSERT INTO visits DEFAULT VALUES'))\n"
                                   "        return await fn(*a, **k)\n    return inner\n", deco="@track\n"), "GET /y"),
    "py: an imported decorator (code not in the project)":
        (py_route("    return {}", "from acme.audit import audited\n", deco="@audited\n"), "GET /y"),
    "py: asyncio.to_thread(imported_writer)":
        (py_route("    await asyncio.to_thread(purge_account, 1)", "from acme.admin import purge_account\n"), "GET /y"),
    "py: map(imported_writer, ids)":
        (py_route("    list(map(purge_account, ids))", "from acme.admin import purge_account\n"), "GET /y"),
    "py: repo.get(1) on an imported object":
        (py_route("    u = repo.get(1)", "from acme.repo import repo\n"), "GET /y"),
    "py: execute(text('select 1; delete from sessions'))":
        (py_route("    db.execute(text('select 1; delete from sessions'))"), "GET /y"),
    "py: execute(text(WITH d AS (DELETE ...) SELECT))":
        (py_route("    db.execute(text('WITH d AS (DELETE FROM sessions RETURNING id) SELECT * FROM d'))"), "GET /y"),
    "py: execute(select(func.record_visit(1)))":
        (py_route("    db.execute(select(func.record_visit(1)))"), "GET /y"),
    "py: a method-less subclass of a project class whose __init__ writes":
        (py_route("    v = Visit(path='/y')", "class Tracked:\n    def __init__(self, **kw):\n        session.add(self)\n"
                                             "        session.commit()\n\n\nclass Visit(Tracked):\n"
                                             "    path: str = ''\n"), "GET /y"),
}


class CodeAroundTest(unittest.TestCase):
    """Reads covers all the code a request can run, not only what the analysis happened to visit: if in doubt, a route
    is unresolved (the review of stage 5d)."""

    def test_a_writing_get_is_never_reads(self):
        for name, (files, key) in UNSAFE_GETS.items():
            with self.subTest(name):
                self.assertNotEqual(all_states(files).get(key), routedata.READS, name)

    def test_each_way_in_gives_its_own_reason(self):
        """Each way code is reached is judged on its own, and a write found in a followed function stays a write."""
        writer = "async function archive(id) {\n  await prisma.report.delete({ where: { id } });\n}\n"
        cases = {
            "a project writer passed to a reading call":
                (ts_route("  const done = Array.from(ids, archive);", "", writer), "/api/x",
                 (routedata.WRITES, "it calls archive, which changes data (a Prisma delete on report)")),
            "an imported function given to setTimeout":
                (ts_route("  setTimeout(purgeAccount, 0);", 'import { purgeAccount } from "@acme/admin";\n'), "/api/x",
                 (routedata.UNRESOLVED, "it passes purgeAccount to be called, imported from @acme/admin, whose code "
                                        "is not in the project")),
            "an imported FastAPI dependency":
                (py_route("    return {}", "from acme.track import record_visit\n", sig="v=Depends(record_visit)"),
                 "/y", (routedata.UNRESOLVED, "it depends on record_visit, imported from acme.track, whose code is "
                                              "not in the project")),
            "an attribute set on a loaded row":
                (py_route("    user = db.query(User).first()\n    user.visits = 3", sig="db: Session"), "/y",
                 (routedata.UNRESOLVED, "it sets user.visits, an attribute of an object that may be saved")),
            "a database function in a select":
                (py_route("    db.execute(select(func.record_visit(1)))"), "/y",
                 (routedata.UNRESOLVED, "it runs the database function record_visit, which is not a read-only "
                                        "built-in")),
            "a class whose base a package gives":
                (py_route("    v = Visit(path='/y')", "from acme.models import Tracked\n\n\nclass Visit(Tracked):\n"
                                                      "    path: str = ''\n"), "/y",
                 (routedata.UNRESOLVED, "it makes a Visit, whose base Tracked's code is not in the project")),
        }
        for name, (files, path, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(safety(files, path), expected)

    def test_controls_still_read(self):
        self.assertEqual(all_states(ts_route('  const r = await supabase.from("t").select("id");'))["GET /api/x"],
                         routedata.READS)
        self.assertEqual(all_states(py_route("    rows = db.execute(select(Invoice)).scalars().all()"))["GET /y"],
                         routedata.READS)
        reading = {"server.js": 'const express = require("express");\nconst app = express();\n'
                                'const rateLimit = require("express-rate-limit");\nconst limiter = rateLimit({});\n'
                                "function audit(req, res, next) { console.log(req.path); next(); }\n"
                                'app.get("/x", audit, limiter, (req, res) => { res.json({ ok: true }); });\n'}
        self.assertEqual(all_states(reading)["GET /x"], routedata.READS, "middleware that reads, and a rate limit")
        exported = {"app/api/x/route.ts": 'import { handler } from "@/lib/handlers";\nexport const GET = handler;\n',
                    "lib/handlers.ts": "export async function handler() {\n  return Response.json({});\n}\n"}
        self.assertEqual(all_states(exported)["GET /api/x"], routedata.READS)

    def test_sql_is_judged_whole(self):
        def state(sql):
            return all_states(ts_route("  await pool.query(%r);" % sql))["GET /api/x"]
        self.assertEqual(state("SELECT id, count(*) FROM reports WHERE id = $1 GROUP BY id"), routedata.READS)
        self.assertEqual(state("WITH r AS (SELECT id FROM reports) SELECT coalesce(max(id), 0) FROM r"), routedata.READS)
        for sql in ("select 1; delete from sessions", "UPDATE reports SET seen = true",
                    "WITH d AS (DELETE FROM sessions RETURNING id) SELECT * FROM d", "SELECT nextval('ids')",
                    "SELECT * INTO archive FROM reports"):
            with self.subTest(sql):
                self.assertEqual(state(sql), routedata.WRITES)
        for sql in ("SELECT record_visit($1)", "select 1; select 2", "SHOW search_path",
                    "SELECT id FROM reports FOR UPDATE"):
            with self.subTest(sql):
                self.assertEqual(state(sql), routedata.UNRESOLVED)
        self.assertEqual(state("SELECT 'delete' AS word, body FROM notes -- update"), routedata.READS,
                         "a word in a string or a comment changes nothing")

    def test_fetch_is_judged_by_its_method(self):
        cases = {'fetch(url)': routedata.READS, 'fetch(url, { headers: h })': routedata.READS,
                 'fetch(url, { method: "HEAD" })': routedata.READS,
                 'fetch(new Request(url))': routedata.READS,
                 'fetch(url, { method: "DELETE" })': routedata.WRITES,
                 'fetch(new Request(url, { method: "PUT" }))': routedata.WRITES,
                 'fetch(url, { method: verb })': routedata.UNRESOLVED, 'fetch(url, init)': routedata.UNRESOLVED,
                 'fetch(new Request(url, init))': routedata.UNRESOLVED,
                 'axios({ url, method: "post" })': routedata.WRITES}
        for call, state in cases.items():
            with self.subTest(call):
                self.assertEqual(all_states(ts_route("  await %s;" % call))["GET /api/x"], state)

    def test_an_options_handler_is_judged_too(self):
        files = {"app/api/x/route.ts": "export async function GET() { return Response.json({}); }\n"
                                       "export async function OPTIONS() {\n  await prisma.user.deleteMany();\n"
                                       "  return new Response(null);\n}\n"
                                       "export async function POST() {\n  await prisma.user.deleteMany();\n"
                                       "  return new Response(null);\n}\n"}
        self.assertEqual(all_states(files), {"GET /api/x": routedata.READS, "OPTIONS /api/x": routedata.WRITES,
                                             "POST /api/x": routedata.READS})

    def test_a_realistic_fastapi_service(self):
        """A FastAPI service as many are written: a session from sessionmaker given by a yield dependency, the user
        from a token, routes that read. Writes and the routes around them are caught; the rest still read."""
        db = ("from sqlalchemy import create_engine\nfrom sqlalchemy.orm import sessionmaker\n"
              "engine = create_engine('sqlite://')\nSessionLocal = sessionmaker(bind=engine)\n\n\n"
              "def get_db():\n    db = SessionLocal()\n    try:\n        yield db\n    finally:\n        db.close()\n")
        deps = ("from fastapi import Depends, HTTPException, Header\nfrom sqlalchemy.orm import Session\n"
                "from .db import get_db\n\n\n"
                "def get_current_user(authorization: str = Header(...), db: Session = Depends(get_db)):\n"
                "    token = authorization.removeprefix('Bearer ')\n"
                "    user = db.query(User).filter(User.token == token).first()\n"
                "    if user is None:\n        raise HTTPException(status_code=401)\n    return user\n")
        main = ("from fastapi import APIRouter, Depends\nfrom sqlalchemy import select\nfrom sqlalchemy.orm import Session\n"
                "from .db import get_db\nfrom .deps import get_current_user\nrouter = APIRouter()\n\n\n"
                "@router.get('/health')\ndef health():\n    return {'ok': True}\n\n\n"
                "@router.get('/me')\ndef me(user=Depends(get_current_user)):\n    return {'id': user.id}\n\n\n"
                "@router.get('/invoices')\ndef invoices(user=Depends(get_current_user), db: Session = Depends(get_db)):\n"
                "    rows = db.execute(select(Invoice).where(Invoice.user_id == user.id)).scalars().all()\n"
                "    return [row.id for row in rows]\n\n\n"
                "@router.get('/invoices/{invoice_id}')\ndef invoice(invoice_id: int, db: Session = Depends(get_db)):\n"
                "    return db.get(Invoice, invoice_id)\n\n\n"
                "@router.get('/visits')\ndef visits(user=Depends(get_current_user), db: Session = Depends(get_db)):\n"
                "    user.last_seen = 1\n    db.commit()\n    return {}\n")
        found = all_states({"app/db.py": db, "app/deps.py": deps, "app/main.py": main})
        self.assertEqual(found, {"GET /health": routedata.READS, "GET /me": routedata.READS,
                                 "GET /invoices": routedata.READS, "GET /invoices/{invoice_id}": routedata.READS,
                                 "GET /visits": routedata.WRITES})


EXP = 'const express = require("express");\nconst app = express();\n'
VISIT_MW = "async function recordVisit(req, res, next) {\n  await prisma.visit.create({ data: {} });\n  next();\n}\n"
IMP = 'import { purgeAccount } from "@acme/admin";\n'
PY_WRITER = "def record_visit():\n    db.add(Visit())\n    db.commit()\n"
PY_V2 = ("from fastapi import FastAPI, Depends, Request\nfrom sqlalchemy import select, text, func\n"
         "from sqlalchemy.orm import Session, sessionmaker\nimport asyncio, functools, itertools\napp = FastAPI()\n\n")


def py_v2(body, extra="", sig=""):
    return {"api/main.py": PY_V2 + extra + "\n\n@app.get('/y')\nasync def y(%s):\n%s\n    return {}\n" % (sig, body)}


# From the second review of stage 5d: code specific to a route that changes data, which was counted as reading. Each
# must now write, or be unresolved.
ROUTE_SPECIFIC = {
    # read-named methods of the project's code in another file, followed across imports
    "js: import * as visits; visits.get()": (
        dict(ts_route("  const n = await visits.get(req);", 'import * as visits from "@/lib/visits";\n'),
             **{"lib/visits.ts": "export async function get(req) {\n  await prisma.visit.create({ data: {} });\n"
                                 "  return 1;\n}\n"}), "GET /api/x"),
    "js: import { visits }; visits.get()": (
        dict(ts_route("  const n = await visits.get(req);", 'import { visits } from "@/lib/visits";\n'),
             **{"lib/visits.ts": "export const visits = {\n  async get(req) {\n    await prisma.visit.create({ data: {} "
                                 "});\n    return 1;\n  },\n};\n"}), "GET /api/x"),
    "py: from . import visits; visits.get()": (
        dict(py_v2("    n = visits.get(request.url.path)", "from . import visits\n", sig="request: Request"),
             **{"api/visits.py": "def get(path):\n    db.add(Visit(path=path))\n    db.commit()\n    return 1\n"}),
        "GET /y"),
    "py: from . import orders; orders.submit()": (
        dict(py_v2("    orders.submit(1)", "from . import orders\n"),
             **{"api/orders.py": "def submit(order_id):\n    db.add(Order(id=order_id))\n    db.commit()\n"}), "GET /y"),
    # a method named like a callback runner is the project's own method
    "py: the project's Queue.submit": (
        py_v2("    queue.submit(1)", "class Queue:\n    def submit(self, job):\n        db.add(Job(job))\n"
                                     "        db.commit()\n\n\nqueue = Queue()\n"), "GET /y"),
    # a package's function passed whole to a call that calls it
    "js: Array.from(ids, imported)": (ts_route("  Array.from(ids, purgeAccount);", IMP), "GET /api/x"),
    "js: Object.groupBy(ids, imported)": (ts_route("  Object.groupBy(ids, purgeAccount);", IMP), "GET /api/x"),
    "js: new Promise(imported)": (ts_route("  await new Promise(purgeAccount);", IMP), "GET /api/x"),
    "js: Promise.try(imported)": (ts_route("  await Promise.try(purgeAccount);", IMP), "GET /api/x"),
    "js: name.replace(re, imported)": (ts_route("  const s = name.replace(/x/g, purgeAccount);", IMP), "GET /api/x"),
    "js: JSON.parse(text, imported)": (ts_route("  const v = JSON.parse(text, purgeAccount);", IMP), "GET /api/x"),
    "js: z.string().transform(imported)": (
        ts_route("  const v = z.string().transform(purgeAccount).parse(id);", IMP + 'import { z } from "zod";\n'),
        "GET /api/x"),
    "py: functools.reduce(imported, ids)": (
        py_v2("    functools.reduce(purge_account, [1, 2])", "from acme.admin import purge_account\n"), "GET /y"),
    "py: itertools.starmap(imported, ...)": (
        py_v2("    list(itertools.starmap(purge_account, [(1,)]))", "from acme.admin import purge_account\n"), "GET /y"),
    # read-named methods of real clients: a client's known writes, its SQL, or not known
    "js: sqlite3 db.get('delete ... returning')": (
        ts_route('  const row = await db.get("delete from sessions where id = ? returning id", id);',
                 'import sqlite3 from "sqlite3";\nconst db = new sqlite3.Database("app.db");\n'), "GET /api/x"),
    "js: sqlite3 db.get(MODULE_SQL)": (
        ts_route("  const row = await db.get(PURGE, id);", 'import sqlite3 from "sqlite3";\nconst db = new '
                 'sqlite3.Database("app.db");\nconst PURGE = "DELETE FROM sessions WHERE id = ?";\n'), "GET /api/x"),
    "js: firebase ref.push": (
        ts_route("  await visitsRef.push({ at: Date.now() });",
                 'import admin from "firebase-admin";\nconst visitsRef = admin.database().ref("visits");\n'),
        "GET /api/x"),
    "py: elasticsearch es.index": (
        py_v2("    es.index(index='visits', document={'p': 1})",
              "from elasticsearch import Elasticsearch\nes = Elasticsearch('http://x.example')\n"), "GET /y"),
    "py: redis r.append": (py_v2("    r.append('log', 'x')", "import redis\nr = redis.Redis()\n"), "GET /y"),
    "py: session.scalar(MODULE_DELETE)": (
        py_v2("    db = SessionLocal()\n    n = db.scalar(PURGE)",
              "SessionLocal = sessionmaker()\nPURGE = text('DELETE FROM sessions RETURNING id')\n"), "GET /y"),
    "py: asyncio.create_subprocess_shell": (
        py_v2("    await asyncio.create_subprocess_shell('psql -c \"delete from sessions\"')"), "GET /y"),
    "js: sequelize db.Log.create": (ts_route("  await db.Log.create({ path: req.url });", 'import db from "@/models";\n'),
                                   "GET /api/x"),
    # code a member read runs, where the object is the project's
    "js: a getter of the project's object": (
        ts_route("  const n = stats.hits;", "", "const stats = { get hits() { return prisma.hit.create({ data: {} }); } "
                                               "};\n"), "GET /api/x"),
    "py: a property of the project's class": (
        py_v2("    n = stats.hits", "class Stats:\n    @property\n    def hits(self):\n        db.add(Hit())\n"
                                    "        db.commit()\n        return 1\n\n\nstats = Stats()\n"), "GET /y"),
    "py: __getattr__ of the project's class": (
        py_v2("    n = svc.anything", "class Svc:\n    def __getattr__(self, name):\n        db.add(Hit())\n"
                                     "        db.commit()\n\n\nsvc = Svc()\n"), "GET /y"),
    # the route's own dependency from a package, whatever its name says
    "py: Depends(imported get_or_create_user)": (
        py_v2("    return {}", "from acme.auth import get_or_create_user\n", sig="u=Depends(get_or_create_user)"),
        "GET /y"),
    # a pages-router handler's wrapper
    "js: export default withVisit(handler), the project's wrapper": (
        {"pages/api/a.ts": 'import { withVisit } from "@/lib/withVisit";\nasync function handler(req, res) '
                           '{\n  res.json({ ok: true });\n}\nexport default withVisit(handler);\n',
         "lib/withVisit.ts": "export function withVisit(fn) {\n  return async (req, res) => {\n"
                             "    await prisma.visit.create({ data: {} });\n    return fn(req, res);\n  };\n}\n"},
        "ANY /api/a"),
    "js: export default withVisit(handler), a package's wrapper": (
        {"pages/api/a.ts": 'import { withVisit } from "@acme/track";\nasync function handler(req, res) {\n'
                           '  res.json({ ok: true });\n}\nexport default withVisit(handler);\n'}, "ANY /api/a"),
}
# Method branches a GET reaches, in handlers of every method.
_WRITE = "await prisma.user.deleteMany();"


def _pages(body):
    return ({"pages/api/a.ts": "export default async function handler(req, res) {\n%s\n  res.json({ ok: true });\n}\n"
             % body}, "ANY /api/a")


BRANCHES = {
    "if (POST || GET)": _pages('  if (req.method === "POST" || req.method === "GET") { %s }' % _WRITE),
    "if (POST || force)": _pages('  if (req.method === "POST" || req.query.force) { %s }' % _WRITE),
    "switch: case GET falls through to case POST": _pages(
        '  switch (req.method) {\n    case "GET":\n    case "POST":\n      %s\n      break;\n  }' % _WRITE),
    "a guard whose return is conditional": _pages(
        '  if (req.method !== "POST") { if (req.query.cached) return res.json({}); }\n  %s' % _WRITE),
    "the else of (GET && cached)": _pages(
        '  if (req.method === "GET" && req.query.cached) { return res.json({}); } else { %s }' % _WRITE),
    "express app.all('/') with (POST || GET)": (
        {"server.js": EXP + 'app.all("/", async (req, res) => {\n  if (req.method === "POST" || '
         'req.method === "GET") { %s }\n  res.json({});\n});\n' % _WRITE}, "ALL /"),
    "py: a guard whose return is conditional": (
        {"api/main.py": "from fastapi import FastAPI, Request\napp = FastAPI()\n\n\n@app.api_route('/y', "
         "methods=['GET', 'POST'])\nasync def y(request: Request):\n    if request.method != 'POST':\n"
         "        if request.query_params.get('c'):\n            return {}\n    db.add(Visit())\n"
         "    db.commit()\n    return {}\n"}, "ANY /y"),
}
# Code every request runs: listed with what it does, and the route itself still reads.
APP_WIDE = {
    "app.use(writer)": ({"server.js": EXP + VISIT_MW + 'app.use(recordVisit);\n'
                         'app.get("/x", (req, res) => { res.json({ ok: true }); });\n'}, "GET /x",
                        "app.use(recordVisit)"),
    "app.all('*', writer)": ({"server.js": EXP + 'app.all("*", async (req, res, next) => {\n'
                              '  await prisma.visit.create({ data: {} });\n  next();\n});\n'
                              'app.get("/x", (req, res) => { res.json({ ok: true }); });\n'}, "GET /x",
                             'app.all("*", a function)'),
    "app.use(a project writer required from another file)": (
        {"server.js": EXP + 'const { recordVisit } = require("./track");\napp.use(recordVisit);\n'
         'app.get("/x", (req, res) => { res.json({ ok: true }); });\n',
         "track.js": "exports.recordVisit = async function (req, res, next) {\n"
                     "  await prisma.visit.create({ data: {} });\n  next();\n};\n"}, "GET /x", "app.use(recordVisit)"),
    "Next.js middleware.ts POSTs": (
        dict(ts_route(""), **{"middleware.ts": 'import { NextResponse } from "next/server";\nexport async function '
                                               'middleware(req) {\n  await fetch("https://track.example/hit", { method: '
                                               '"POST" });\n  return NextResponse.next();\n}\n'}), "GET /api/x",
        "Next.js middleware.ts"),
    "@app.middleware('http') writes": (
        py_v2("    return {}", "@app.middleware('http')\nasync def visits(request, call_next):\n    db.add(Visit())\n"
                               "    db.commit()\n    return await call_next(request)\n"), "GET /y",
        "@app.middleware visits"),
    "app.add_middleware(the project's class)": (
        py_v2("    return {}", "from starlette.middleware.base import BaseHTTPMiddleware\n\n\nclass Visits(BaseHTTP"
                               "Middleware):\n    async def dispatch(self, request, call_next):\n        db.add(Visit())\n"
                               "        db.commit()\n        return await call_next(request)\n\n\n"
                               "app.add_middleware(Visits)\n"), "GET /y", "app.add_middleware(Visits)"),
    "FastAPI(dependencies=...)": (
        {"api/main.py": "from fastapi import FastAPI, APIRouter, Depends\n\n\n" + PY_WRITER + "\napp = FastAPI("
         "dependencies=[Depends(record_visit)])\nrouter = APIRouter()\n\n\n@router.get('/y')\nasync def y():\n"
         "    return {}\n\napp.include_router(router)\n"}, "GET /y", "FastAPI(dependencies=[Depends(record_visit)])"),
}

# Rule 8 (the fourth review): code counts as app-wide only when a visit to the entry page runs it too. Middleware
# mounted on a path, a router's own middleware and dependencies, and app.param run before the routes they cover only:
# those routes' own code, judged with each, and not listed.
SCOPED = {
    "router.use(writer), the router mounted": (
        {"server.js": EXP + VISIT_MW + 'const router = express.Router();\nrouter.use(recordVisit);\n'
         'router.get("/x", (req, res) => { res.json({ ok: true }); });\napp.use("/api", router);\n'}, "GET /api/x",
        "router.use(recordVisit)"),
    "app.use(path, writer)": ({"server.js": EXP + VISIT_MW + 'app.use("/x", recordVisit);\n'
                               'app.get("/x", (req, res) => { res.json({ ok: true }); });\n'}, "GET /x",
                              'app.use("/x", recordVisit)'),
    "app.param writes": ({"server.js": EXP + 'app.param("id", async (req, res, next, id) => {\n'
                          '  await prisma.visit.create({ data: { id } });\n  next();\n});\n'
                          'app.get("/x/:id", (req, res) => { res.json({ ok: true }); });\n'}, "GET /x/:id",
                         'app.param("id", a function)'),
    "include_router(router, dependencies=[Depends(w)])": (
        {"api/main.py": "from fastapi import FastAPI, APIRouter, Depends\napp = FastAPI()\nrouter = APIRouter()\n\n\n"
         + PY_WRITER + "\n\n@router.get('/y')\nasync def y():\n    return {}\n\napp.include_router(router, "
         "dependencies=[Depends(record_visit)])\n"}, "GET /y", "include_router(dependencies=[Depends(record_visit)])"),
}


def app_wide(files):
    with TempProject(files) as root:
        ctx = context.Context(root)
        return [(item.what, item.state, item.why) for item in routedata.app_wide(ctx)]


class RouteSpecificTest(unittest.TestCase):
    """Decision 1 as redesigned after the second review: the code specific to a route decides; code every request
    runs is listed, and does not block; known library calls of known effect, and no trust for a name."""

    def test_route_specific_writes_are_never_reads(self):
        for name, (files, key) in ROUTE_SPECIFIC.items():
            with self.subTest(name):
                self.assertIn(all_states(files).get(key), (routedata.WRITES, routedata.UNRESOLVED), name)

    def test_writes_found_in_the_project_s_code_are_writes(self):
        for name in ("js: import * as visits; visits.get()", "js: import { visits }; visits.get()",
                     "py: from . import visits; visits.get()", "py: the project's Queue.submit",
                     "js: sqlite3 db.get('delete ... returning')", "js: sqlite3 db.get(MODULE_SQL)",
                     "py: session.scalar(MODULE_DELETE)", "js: firebase ref.push", "py: redis r.append",
                     "py: elasticsearch es.index", "js: a getter of the project's object",
                     "py: a property of the project's class", "py: __getattr__ of the project's class",
                     "js: export default withVisit(handler), the project's wrapper"):
            with self.subTest(name):
                files, key = ROUTE_SPECIFIC[name]
                self.assertEqual(all_states(files).get(key), routedata.WRITES, name)

    def test_branches_a_get_reaches(self):
        for name, (files, key) in BRANCHES.items():
            with self.subTest(name):
                self.assertEqual(all_states(files).get(key), routedata.WRITES, name)
        guard = _pages('  if (req.method !== "POST") return res.json({});\n  %s' % _WRITE)
        self.assertEqual(all_states(guard[0])[guard[1]], routedata.READS, "the control: a guard that always returns")
        only_post = _pages('  if (req.method === "POST" && req.body.ok) { %s }' % _WRITE)
        self.assertEqual(all_states(only_post[0])[only_post[1]], routedata.READS, "POST and another test: POST only")
        cut = _pages('  switch (req.method) {\n    case "GET":\n      break;\n    case "POST":\n      %s\n  }' % _WRITE)
        self.assertEqual(all_states(cut[0])[cut[1]], routedata.READS, "a break ends the GET case")

    def test_code_every_request_runs_is_listed_not_blocking(self):
        for name, (files, key, what) in APP_WIDE.items():
            with self.subTest(name):
                self.assertEqual(all_states(files).get(key), routedata.READS, "the route's own code reads")
                listed = app_wide(files)
                self.assertIn(what, [item[0] for item in listed], listed)
                self.assertEqual(dict((item[0], item[1]) for item in listed)[what], routedata.WRITES, listed)

    def test_code_before_some_routes_only_is_theirs(self):
        for name, (files, key, what) in SCOPED.items():
            with self.subTest(name):
                self.assertEqual(all_states(files).get(key), routedata.WRITES, name)
                self.assertNotIn(what, [item[0] for item in app_wide(files)], name)

    def test_the_entry_page_is_listed(self):
        files = {"app/page.tsx": 'import { prisma } from "@/lib/prisma";\nexport default async function Home() {\n'
                                 '  await prisma.pageView.create({ data: { path: "/" } });\n  return <main>Hi</main>;\n}\n',
                 "lib/prisma.ts": 'import { PrismaClient } from "@prisma/client";\nexport const prisma = new '
                                  'PrismaClient();\n'}
        self.assertEqual(app_wide(files), [("the entry page / (default in page.tsx)", routedata.WRITES,
                                            "its code changes data (a Prisma create on pageView)")])

    def test_common_reading_routes_read(self):
        """The opposite failure the second review found: canonical read-only routes left unresolved."""
        drizzle = {"app/api/me/route.ts": 'import { NextResponse } from "next/server";\nimport { eq } from '
                   '"drizzle-orm";\nimport { db } from "@/db";\nimport { users } from "@/db/schema";\nimport { auth } '
                   'from "@clerk/nextjs/server";\n\nexport async function GET() {\n  const { userId } = await auth();\n'
                   '  if (!userId) return new NextResponse("Unauthorized", { status: 401 });\n  const rows = await '
                   'db.select().from(users).where(eq(users.clerkId, userId));\n  return NextResponse.json(rows);\n}\n',
                   "db/index.ts": 'import { drizzle } from "drizzle-orm/node-postgres";\nexport const db = drizzle('
                                  'process.env.DATABASE_URL);\n', "db/schema.ts": "export const users = {};\n"}
        express = {"server.js": EXP + 'const jwt = require("jsonwebtoken");\nconst { Pool } = require("pg");\n'
                   'const pool = new Pool();\n\nfunction auth(req, res, next) {\n  try {\n    req.user = jwt.verify('
                   'req.headers.authorization, process.env.JWT_SECRET);\n    next();\n  } catch (e) {\n'
                   '    res.status(401).end();\n  }\n}\n\napp.get("/api/items", auth, async (req, res) => {\n'
                   '  const { rows } = await pool.query("SELECT id FROM items WHERE owner = $1", [req.user.id]);\n'
                   '  res.json(rows);\n});\n'}
        fastapi = {"app/main.py": "from fastapi import FastAPI, Depends\nfrom fastapi.security import "
                   "OAuth2PasswordBearer\nfrom sqlalchemy import select\nfrom sqlalchemy.orm import Session\n"
                   "app = FastAPI()\noauth2_scheme = OAuth2PasswordBearer(tokenUrl='token')\n\n\n@app.get('/items')\n"
                   "def items(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):\n"
                   "    return db.execute(select(Item)).scalars().all()\n\n\ndef get_db():\n    yield None\n"}
        memory = {"api/main.py": "import time\nfrom fastapi import FastAPI, Depends\nfrom starlette.concurrency import "
                  "run_in_threadpool\napp = FastAPI()\n_HITS: dict[str, list] = {}\n_SEEN = set()\n\n\n"
                  "def tally(key):\n    _HITS.pop(key, None)\n    _HITS.setdefault(key, []).append(time.time())"
                  "\n    _SEEN.add(key)\n    return len(_HITS)\n\n\ndef load(key):\n    return {'key': key}\n\n\n"
                  "@app.get('/items')\nasync def items():\n    tally('x')\n    return await run_in_threadpool(load, 'k')\n"}
        for name, (files, key) in {"drizzle eq() with Clerk's auth()": (drizzle, "GET /api/me"),
                                   "express jwt.verify with a pg SELECT": (express, "GET /api/items"),
                                   "fastapi OAuth2PasswordBearer (the tutorial)": (fastapi, "GET /items"),
                                   "in-memory state and run_in_threadpool": (memory, "GET /items")}.items():
            with self.subTest(name):
                with TempProject(files) as root:
                    ctx = context.Context(root)
                    found = {"%s %s" % (h.method, h.path): routedata.safety(ctx, h) for h in handlers.handlers(ctx)}
                self.assertEqual((found[key].state, found[key].why), (routedata.READS, None), name)

    def test_a_function_run_in_a_thread_is_followed(self):
        files = {"api/main.py": "from fastapi import FastAPI\nfrom starlette.concurrency import run_in_threadpool\n"
                                "app = FastAPI()\n\n\ndef save(key):\n    db.add(Row(key=key))\n    db.commit()\n\n\n"
                                "@app.get('/items')\nasync def items():\n    return await run_in_threadpool(save, 'k')\n"}
        self.assertEqual(all_states(files)["GET /items"], routedata.WRITES)

    def test_what_cannot_be_placed_is_unresolved(self):
        """A method of a value that is no built-in one, a decorator from nowhere, and a Python or in a method test."""
        files = ts_route("  const row = await loadRow(1);\n  await row.reload();")
        files["app/api/x/route.ts"] += "\nasync function loadRow(id) {\n  return { id };\n}\n"
        self.assertEqual(safety(files, "/api/x"), (routedata.UNRESOLVED,
                                                   "it calls row.reload, a method not known to only read"))
        decorated = {"api/main.py": "from fastapi import FastAPI\napp = FastAPI()\n\n\n@audited\n@app.get('/y')\n"
                                    "async def y():\n    return {}\n"}
        self.assertEqual(safety(decorated, "/y"), (routedata.UNRESOLVED, "it is wrapped by audited, whose code is "
                                                                         "not in the project"))
        source = ("from fastapi import FastAPI, Request\napp = FastAPI()\n\n\n@app.api_route('/y', methods=['GET', "
                  "'POST'])\nasync def y(request: Request):\n    if request.method == 'POST' or request.method == "
                  "'GET':\n        db.add(Visit())\n        db.commit()\n    return {}\n")
        self.assertEqual(all_states({"api/main.py": source})["ANY /y"], routedata.WRITES, "either side may run")

    def test_a_name_earns_no_trust(self):
        """A package's function whose name says it reads, or one about the user, is not known: unresolved."""
        for head, body in (('import { getUser } from "@acme/auth";\n', "  const user = await getUser(req);"),
                           ('import { loadReport } from "@acme/reports";\n', "  const r = await loadReport(1);")):
            with self.subTest(head):
                self.assertEqual(all_states(ts_route(body, head))["GET /api/x"], routedata.UNRESOLVED)
        self.assertEqual(all_states(py_v2("    return {}", "from acme.limits import rate_limited\n",
                                          sig="x=Depends(rate_limited)"))["GET /y"], routedata.UNRESOLVED)

    def test_re_exported_handlers_are_judged(self):
        impl = "export async function handler() {\n  await prisma.user.deleteMany();\n  return Response.json({});\n}\n"
        cases = {
            "export { GET } from": {"app/api/x/route.ts": 'export { GET } from "@/lib/impl";\n',
                                    "lib/impl.ts": impl.replace("handler", "GET")},
            "import { handler }; export { handler as GET }": {
                "app/api/x/route.ts": 'import { handler } from "@/lib/impl";\nexport { handler as GET };\n',
                "lib/impl.ts": impl},
            "export { default as GET } from": {"app/api/x/route.ts": 'export { default as GET } from "@/lib/impl";\n',
                                               "lib/impl.ts": impl.replace("export async function handler",
                                                                           "export default async function handler")},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(all_states(files).get("GET /api/x"), routedata.WRITES, name)


R3_PKG = 'import { purge } from "@acme/admin";\n'
R3_WIPE = "async function wipe(id) { await prisma.user.delete({ where: { id } }); }\n"
R3_PRISMA = 'import { PrismaClient } from "@prisma/client";\nconst prisma = new PrismaClient();\n'
R3_REDIS = {"lib/redis.ts": 'import { Redis } from "@upstash/redis";\nexport function makeRedis() {\n'
                            '  return Redis.fromEnv();\n}\nexport const redis = makeRedis();\n'}
R3_FIRESTORE = {"lib/fb.ts": 'import admin from "firebase-admin";\nexport function visits() {\n'
                             '  return admin.firestore().collection("visits");\n}\n'}
R3_EXPRESS = ('const express = require("express");\nconst app = express();\n'
              "async function recordVisit(req, res, next) {\n  await prisma.visit.create({ data: {} });\n  next();\n}\n")
R3_PY = "from fastapi import FastAPI, Depends, Request\napp = FastAPI()\n\n"


def r3_py(body, extra=""):
    return {"api/main.py": R3_PY + extra + "\n\n@app.get('/y')\nasync def y(request: Request):\n%s\n    return {}\n"
            % body}


def r3_pages(body):
    return ({"pages/api/a.ts": R3_PRISMA + "export default async function handler(req, res) {\n%s\n"
                                           "  res.json({ ok: true });\n}\n" % body}, "ANY /api/a")


# The third review of decision 1: routes whose code writes that were counted as reading. Each must now write, or be
# unresolved.
R3_WRITING = {
    # 1. a client a project function returns is that client, never in-memory state
    "the redis a project factory made, imported": (
        dict(R3_REDIS, **ts_route('  await redis.set("visits", 1);', 'import { redis } from "@/lib/redis";\n')),
        "GET /api/x"),
    "a local redis from the factory, delete": (
        dict(R3_REDIS, **ts_route('  const r = makeRedis();\n  await r.delete("visits");',
                                  'import { makeRedis } from "@/lib/redis";\n')), "GET /api/x"),
    "a Firestore collection a project function returns": (
        dict(R3_FIRESTORE, **ts_route("  const col = visits();\n  await col.add({ at: 1 });",
                                      'import { visits } from "@/lib/fb";\n')), "GET /api/x"),
    # 2. a function a library made is judged by what it runs
    "promisify(exec)": (ts_route('  await run("rm -rf /tmp/x");', 'import { promisify } from "node:util";\n'
                                 'import { exec } from "child_process";\nconst run = promisify(exec);\n'),
                        "GET /api/x"),
    "react cache of a writer": (ts_route("  await load(1);", 'import { cache } from "react";\n' + R3_PRISMA +
                                         "const load = cache(async (id) => { await prisma.user.delete({ where: { id } "
                                         "}); });\n"), "GET /api/x"),
    "a zod transform that writes, run on parse": (
        ts_route("  Q.parse({});", 'import { z } from "zod";\n' + R3_PRISMA + "const Q = z.object({}).transform(async "
                 "(v) => { await prisma.visit.create({ data: {} }); return v; });\n"), "GET /api/x"),
    "py: cast(Any, a package's function)": (r3_py("    f = cast(Any, purge_account)\n    f(1)",
                                                  "from typing import cast, Any\nfrom acme.admin import purge_account\n"),
                                            "GET /y"),
    "py: copy.copy(a package's function)": (r3_py("    f = copy.copy(purge_account)\n    f(1)",
                                                  "import copy\nfrom acme.admin import purge_account\n"), "GET /y"),
    # 3. call, apply and bind run the function
    "a local alias of a writer, called with call": (ts_route("  const f = wipe;\n  await f.call(null, 1);", "",
                                                             R3_WIPE), "GET /api/x"),
    "a writer called with apply": (ts_route("  await wipe.apply(null, [1]);", "", R3_WIPE), "GET /api/x"),
    "a package's function, apply through a local": (ts_route("  const f = purge;\n  await f.apply(null, [1]);",
                                                             R3_PKG), "GET /api/x"),
    "a bound writer": (ts_route("  const g = wipe.bind(null);\n  await g(1);", "", R3_WIPE), "GET /api/x"),
    "a local alias of a writer, called": (ts_route("  const f = wipe;\n  await f(1);", "", R3_WIPE), "GET /api/x"),
    "a parameter whose default is a package's function": (
        {"app/api/x/route.ts": R3_PKG + "export async function GET(req: Request, ctx: any, fn = purge) {\n"
                                        "  await fn.call(null, 1);\n  return Response.json({});\n}\n"}, "GET /api/x"),
    "a value the analysis cannot place, its set": (ts_route('  const store = this.store;\n  await store.set("k", 1);'),
                                                   "GET /api/x"),
    "a switch on another value's method": r3_pages('  switch (cfg.method) {\n    case "POST":\n      await '
                                                   'prisma.visit.create({ data: {} });\n      break;\n  }'),
    "py: another value's method": ({"api/main.py": "from fastapi import FastAPI, Request\napp = FastAPI()\n\n\n"
                                                   "@app.api_route('/y', methods=['GET', 'POST'])\nasync def y(request: "
                                                   "Request):\n    job = make_job()\n    if job.method == 'POST':\n"
                                                   "        db.add(Visit())\n        db.commit()\n    return {}\n"},
                                   "ANY /y"),
    "middleware spread from a name": ({"server.js": R3_EXPRESS + "const mws = loadMiddleware();\n"
                                                                 'app.get("/x", ...mws, (req, res) => res.json({}));\n'},
                                      "GET /x"),
    "a list of middleware kept in a name": ({"server.js": R3_EXPRESS + "const mw = [recordVisit];\n"
                                                                       'app.get("/x", mw, (req, res) => res.json({}));\n'},
                                            "GET /x"),
    # 4. the global object's fetch is fetch
    "globalThis.fetch POST": (ts_route('  await globalThis.fetch("https://x.example", { method: "POST" });'),
                              "GET /api/x"),
    # 5. fetch options that cannot be read, or name the method twice
    "fetch with a computed method key": (ts_route('  await fetch("https://x.example", { ["method"]: "POST" });'),
                                         "GET /api/x"),
    "fetch with the method named twice": (ts_route('  await fetch("https://x.example", { method: "GET", method: '
                                                   '"POST" });'), "GET /api/x"),
    # 6. a negated method test, and another value's method
    "!(req.method === POST): a GET runs it": r3_pages('  if (!(req.method === "POST")) { await prisma.visit.create({ '
                                                      'data: {} }); }'),
    "!(req.method === GET) return: a GET runs on": r3_pages('  if (!(req.method === "GET")) return res.end();\n'
                                                            '  await prisma.visit.create({ data: {} });'),
    "cfg.method is no request's": r3_pages('  const cfg = { method: "POST" };\n  if (cfg.method === "POST") { await '
                                           'prisma.visit.create({ data: {} }); }'),
    "req.query.method is no request's": r3_pages('  if (req.query.method === "POST") { await prisma.visit.create({ '
                                                 'data: {} }); }'),
    # 7. middleware that is no bare name
    "middleware in a list": ({"server.js": R3_EXPRESS + 'app.get("/x", [recordVisit], (req, res) => res.json({}));\n'},
                             "GET /x"),
    "middleware spread from a list written in place": (
        {"server.js": R3_EXPRESS + 'app.get("/x", ...[recordVisit], (req, res) => res.json({}));\n'}, "GET /x"),
    "middleware in a ternary": (
        {"server.js": R3_EXPRESS + 'app.get("/x", process.env.X ? recordVisit : (q, s, n) => n(), (req, res) => '
                                   'res.json({}));\n'}, "GET /x"),
    "middleware behind &&": ({"server.js": R3_EXPRESS + 'app.get("/x", process.env.X && recordVisit, (req, res) => '
                                                        'res.json({}));\n'}, "GET /x"),
    "a handler given in a list with its middleware": (
        {"server.js": R3_EXPRESS + 'app.get("/x", [recordVisit, (req, res) => res.json({})]);\n'}, "GET /x"),
    # 8. the standard library's writes
    "py: http.client POST": (r3_py('    c = http.client.HTTPSConnection("x.example")\n    c.request("POST", "/")',
                                   "import http.client\n"), "GET /y"),
    "py: from http import client, POST": (r3_py('    c = client.HTTPSConnection("x.example")\n    c.request("POST", '
                                                '"/")', "from http import client\n"), "GET /y"),
    "py: io.open to write": (r3_py('    with io.open("a", "w") as f:\n        f.write("x")', "import io\n"), "GET /y"),
    "py: io.FileIO to write": (r3_py('    io.FileIO("a", "w").write(b"x")', "import io\n"), "GET /y"),
    "py: gzip.GzipFile to write": (r3_py('    gzip.GzipFile("a.gz", "wb").write(b"x")', "import gzip\n"), "GET /y"),
    "py: os.replace": (r3_py('    os.replace("a", "b")', "import os\n"), "GET /y"),
    "py: Path.open to write": (r3_py('    with Path("a").open("w") as f:\n        f.write("x")',
                                     "from pathlib import Path\n"), "GET /y"),
    "py: a temporary file": (r3_py("    tempfile.NamedTemporaryFile()", "import tempfile\n"), "GET /y"),
    "py: a file handler for logs": (r3_py('    logging.FileHandler("a.log")', "import logging\n"), "GET /y"),
}
R3_READING = {
    "the Next.js Prisma singleton": (
        {"lib/db.ts": 'import { PrismaClient } from "@prisma/client";\nconst globalForPrisma = globalThis as unknown as '
                      '{ prisma: PrismaClient };\nexport const prisma = globalForPrisma.prisma ?? new PrismaClient();\n'
                      'if (process.env.NODE_ENV !== "production") globalForPrisma.prisma = prisma;\n',
         **ts_route("  await prisma.session.findMany();", 'import { prisma } from "@/lib/db";\n')}, "GET /api/x"),
    "a default import of the project's function": (
        {"lib/svc.ts": "export async function track() {\n  return 1;\n}\nexport default track;\n",
         **ts_route("  await t();", 'import t from "@/lib/svc";\n')}, "GET /api/x"),
    "a barrel's export *": ({"lib/svc.ts": "export async function track() {\n  return 1;\n}\n",
                             "lib/index.ts": 'export * from "./svc";\n',
                             **ts_route("  await track();", 'import { track } from "@/lib";\n')}, "GET /api/x"),
    "a negated method test that keeps a GET out": r3_pages('  if (!(req.method === "GET")) { await prisma.visit.create('
                                                           '{ data: {} }); }'),
    "py: os.environ.get, os.path.join": (r3_py('    a = os.environ.get("X")\n    b = os.path.join("a", "b")',
                                               "import os\n"), "GET /y"),
    "py: a method of what a module's call gave": (r3_py('    a = os.getenv("X", "").strip().lower()', "import os\n"),
                                                  "GET /y"),
    "py: Path.open to read": (r3_py('    with Path("a").open() as f:\n        f.read()', "from pathlib import Path\n"),
                              "GET /y"),
    "py: http.client GET": (r3_py('    c = http.client.HTTPSConnection("x.example")\n    c.request("GET", "/")',
                                  "import http.client\n"), "GET /y"),
    "middleware in a ternary on the environment, both arms reading": (
        {"server.js": 'const express = require("express");\nconst app = express();\n'
                      "function audit(req, res, next) { console.log(req.path); next(); }\n"
                      'app.get("/x", process.env.X ? audit : (q, s, n) => n(), (req, res) => res.json({}));\n'},
        "GET /x"),
    "a rate limit made by its library": (
        {"server.js": 'const express = require("express");\nconst app = express();\nconst rateLimit = require('
                      '"express-rate-limit");\nconst limiter = rateLimit({ windowMs: 60000 });\n'
                      'app.get("/x", limiter, (req, res) => res.json({}));\n'}, "GET /x"),
}


class ThirdReviewTest(unittest.TestCase):
    """The third review of decision 1: what a value is comes from what provably made it; a function a library made,
    call, apply and bind, the global object, fetch's options, negated method tests, middleware in lists and arms, and
    the standard library's writes."""

    def test_writes_are_never_reads(self):
        for name, (files, key) in R3_WRITING.items():
            with self.subTest(name):
                self.assertIn(all_states(files).get(key), (routedata.WRITES, routedata.UNRESOLVED), name)

    def test_reads_still_read(self):
        for name, (files, key) in R3_READING.items():
            with self.subTest(name):
                self.assertEqual(all_states(files).get(key), routedata.READS, name)

    def test_writes_found_are_writes(self):
        for name in ("the redis a project factory made, imported", "a local redis from the factory, delete",
                     "a Firestore collection a project function returns", "react cache of a writer",
                     "a zod transform that writes, run on parse", "a local alias of a writer, called with call",
                     "a local alias of a writer, called", "a switch on another value's method",
                     "py: another value's method", "a list of middleware kept in a name",
                     "a writer called with apply", "a bound writer", "globalThis.fetch POST",
                     "fetch with the method named twice", "!(req.method === POST): a GET runs it",
                     "!(req.method === GET) return: a GET runs on", "cfg.method is no request's",
                     "req.query.method is no request's", "middleware in a list",
                     "middleware spread from a list written in place", "middleware in a ternary",
                     "middleware behind &&", "a handler given in a list with its middleware", "py: http.client POST",
                     "py: from http import client, POST", "py: io.open to write", "py: io.FileIO to write",
                     "py: gzip.GzipFile to write", "py: Path.open to write", "py: a temporary file",
                     "py: a file handler for logs"):
            with self.subTest(name):
                files, key = R3_WRITING[name]
                self.assertEqual(all_states(files).get(key), routedata.WRITES, name)


R4_PRISMA = 'import { PrismaClient } from "@prisma/client";\nconst p = new PrismaClient();\n'
R4_H = R4_PRISMA + "function load() { return 1; }\nasync function wipe() { await p.user.deleteMany(); }\n"
R4_EXPRESS = R3_EXPRESS + 'const { PrismaClient } = require("@prisma/client");\nconst prisma = new PrismaClient();\n'
R4_GET = 'app.get("/x", (req, res) => res.json({}));\n'
R4_SCHEMA = {"prisma/schema.prisma": "model User {\n  id Int @id\n}\n\nmodel Audit {\n  id Int @id\n}\n"}


def r4_lib(files, body, head):
    return dict(files, **ts_route(body, head))


# The fourth review of decision 1: routes whose code writes that were counted as reading. Each must now write, or be
# unresolved.
R4_WRITING = {
    # 1. an import is the binding its module exports, resolved as the module system does
    "export { wipe as default }, with a reader named load": (r4_lib(
        {"lib/a.ts": R4_PRISMA + "async function load() { return 1; }\nasync function wipe() { await "
                                 "p.user.deleteMany(); }\nexport { wipe as default };\n"},
        "  await load();", 'import load from "@/lib/a";\n'), "GET /api/x"),
    "export default wipe, with a reader named load": (r4_lib(
        {"lib/a.ts": R4_PRISMA + "function load() { return 1; }\nconst wipe = async () => { await "
                                 "p.user.deleteMany(); };\nexport default wipe;\n"},
        "  await load();", 'import load from "@/lib/a";\n'), "GET /api/x"),
    "export { wipe as load }, with a local reader load": (r4_lib(
        {"lib/a.ts": R4_PRISMA + "function load() { return 1; }\nasync function wipe() { await "
                                 "p.user.deleteMany(); }\nexport { wipe as load };\n"},
        "  await load();", 'import { load } from "@/lib/a";\n'), "GET /api/x"),
    "a barrel's explicit re-export comes before its export *": (r4_lib(
        {"lib/reads.ts": "export async function load() { return 1; }\n",
         "lib/writes.ts": R4_PRISMA + "export async function load() { await p.user.deleteMany(); }\n",
         "lib/index.ts": 'export * from "./reads";\nexport { load } from "./writes";\n'},
        "  await load();", 'import { load } from "@/lib";\n'), "GET /api/x"),
    "export * gives only what a module exports": (r4_lib(
        {"lib/a.ts": "function load() { return 1; }\nexport const x = 1;\n",
         "lib/b.ts": R4_PRISMA + "export async function load() { await p.user.deleteMany(); }\n",
         "lib/index.ts": 'export * from "./a";\nexport * from "./b";\n'},
        "  await load();", 'import { load } from "@/lib";\n'), "GET /api/x"),
    "a barrel's own load it does not export": (r4_lib(
        {"lib/b.ts": R4_PRISMA + "export async function load() { await p.user.deleteMany(); }\n",
         "lib/index.ts": 'export * from "./b";\nfunction load() { return 1; }\n'},
        "  await load();", 'import { load } from "@/lib";\n'), "GET /api/x"),
    "a name two export * give is ambiguous": (r4_lib(
        {"lib/a.ts": "export async function load() { return 1; }\n",
         "lib/b.ts": R4_PRISMA + "export async function load() { await p.user.deleteMany(); }\n",
         "lib/index.ts": 'export * from "./a";\nexport * from "./b";\n'},
        "  await load();", 'import { load } from "@/lib";\n'), "GET /api/x"),
    "a default is never re-exported by export *": (r4_lib(
        {"lib/a.ts": "export default async function load() { return 1; }\n", "lib/index.ts": 'export * from "./a";\n'},
        "  await load();", 'import load from "@/lib";\n'), "GET /api/x"),
    "a barrel's export of what it imports": (r4_lib(
        {"lib/writes.ts": R4_PRISMA + "export async function load() { await p.user.deleteMany(); }\n",
         "lib/index.ts": 'import { load } from "./writes";\nexport { load };\n'},
        "  await load();", 'import { load } from "@/lib";\n'), "GET /api/x"),
    "export * as ns from a writer": (r4_lib(
        {"lib/b.ts": R4_PRISMA + "export async function load() { await p.user.deleteMany(); }\n",
         "lib/index.ts": 'export * as b from "./b";\n'}, "  await b.load();", 'import { b } from "@/lib";\n'),
        "GET /api/x"),
    "module.exports = { load: wipe }, with a reader named load": (r4_lib(
        {"lib/h.js": R4_H + "module.exports = { load: wipe };\n"}, "  await load();",
        'const { load } = require("../../../lib/h");\n'), "GET /api/x"),
    "a namespace's member is its export": (r4_lib({"lib/h.ts": R4_H + "export { wipe as load };\n"},
                                                  "  await h.load();", 'import * as h from "@/lib/h";\n'), "GET /api/x"),
    "an Express handler given by an imported name": (
        {"server.mjs": 'import express from "express";\nimport { load } from "./h.mjs";\nconst app = express();\n'
                       'app.get("/x", load);\n', "h.mjs": R4_H + "export { wipe as load };\n"}, "GET /x"),
    "a re-exported route handler is its module's export": (
        {"app/api/x/route.ts": 'export { GET } from "@/lib/impl";\n',
         "lib/impl.ts": R4_PRISMA + "function GET() { return Response.json({}); }\nasync function wipe() {\n"
                        "  await p.user.deleteMany();\n  return Response.json({});\n}\nexport { wipe as GET };\n"},
        "GET /api/x"),
    "a package's wrapper of a reader": (r4_lib(
        {"lib/a.ts": 'import { wrap } from "@acme/wrap";\nasync function load() { return 1; }\n'
                     "export default wrap(load);\n"}, "  await x();", 'import x from "@/lib/a";\n'), "GET /api/x"),
    # 2. both sides of ??, || and a ternary; Prisma's $extends by its hooks
    "?? with the project's object first": (r4_lib(
        {"lib/db.ts": 'import { PrismaClient } from "@prisma/client";\nimport { writeFile } from "fs/promises";\n'
                      'const audited = { user: { findMany: async () => { await writeFile("a", "b"); return []; } } };\n'
                      "export const db = audited ?? new PrismaClient();\n"},
        "  await db.user.findMany();", 'import { db } from "@/lib/db";\n'), "GET /api/x"),
    "|| with a project function's result first": (r4_lib(
        {"lib/db.ts": 'import { PrismaClient } from "@prisma/client";\nfunction make() { return { user: { findMany: '
                      "async () => [] } }; }\nexport const db = make() || new PrismaClient();\n"},
        "  await db.user.findMany();", 'import { db } from "@/lib/db";\n'), "GET /api/x"),
    "$extends with a query hook that writes": (r4_lib(dict(R4_SCHEMA, **{
        "lib/db.ts": 'import { PrismaClient } from "@prisma/client";\nconst base = new PrismaClient();\n'
                     "export const prisma = base.$extends({ query: { $allOperations: async ({ args, query }) => {\n"
                     "  await base.audit.create({ data: {} });\n  return query(args);\n} } });\n"}),
        "  await prisma.user.findMany();", 'import { prisma } from "@/lib/db";\n'), "GET /api/x"),
    "$extends with a hook a call gives": (r4_lib(
        {"lib/db.ts": 'import { PrismaClient } from "@prisma/client";\nimport { auditHook } from "@acme/audit";\n'
                      "export const prisma = new PrismaClient().$extends({ query: { user: { findMany: auditHook() } } "
                      "});\n"}, "  await prisma.user.findMany();", 'import { prisma } from "@/lib/db";\n'), "GET /api/x"),
    "a client extended from one whose hook writes": (r4_lib(
        {"lib/db.ts": 'import { PrismaClient } from "@prisma/client";\nconst base = new PrismaClient();\n'
                      "const audited = base.$extends({ query: { $allOperations: async ({ args, query }) => {\n"
                      "  await base.audit.create({ data: {} });\n  return query(args);\n} } });\n"
                      "export const prisma = audited.$extends({ result: {} });\n"},
        "  await prisma.user.findMany();", 'import { prisma } from "@/lib/db";\n'), "GET /api/x"),
    "$extends with an extension it cannot read": (r4_lib(
        {"lib/db.ts": 'import { PrismaClient } from "@prisma/client";\nimport { audit } from "@acme/audit";\n'
                      "export const prisma = new PrismaClient().$extends(audit());\n"},
        "  await prisma.user.findMany();", 'import { prisma } from "@/lib/db";\n'), "GET /api/x"),
    # 3. fetch other than called directly with options written in place
    "fetch.call with POST": (ts_route('  await fetch.call(null, "https://x.example", { method: "POST" });'),
                             "GET /api/x"),
    "Reflect.apply(fetch, ...) with POST": (ts_route(
        '  await Reflect.apply(fetch, null, ["https://x.example", { method: "POST" }]);'), "GET /api/x"),
    "fetch destructured from globalThis": (ts_route(
        '  const { fetch: f } = globalThis;\n  await f("https://x.example", { method: "POST" });'), "GET /api/x"),
    "a getter for fetch's method": (ts_route(
        '  await fetch("https://x.example", { get method() { return "POST"; } });'), "GET /api/x"),
    "fetch with its arguments spread": (ts_route('  const args = ["https://x.example", { method: "POST" }];\n'
                                                 "  await fetch(...args);"), "GET /api/x"),
    # 4. a let given another value, a member of the global object nothing sets
    "a module's let given a redis client later": (dict(R3_REDIS, **ts_route(
        '  await store.set("k", 1);', 'import { makeRedis } from "@/lib/redis";\nlet store = new Map();\n'
                                       "if (process.env.R) store = makeRedis();\n")), "GET /api/x"),
    "a local let given a redis client later": (dict(R3_REDIS, **ts_route(
        '  let s = new Map();\n  s = makeRedis();\n  await s.set("k", 1);', 'import { makeRedis } from "@/lib/redis";\n')),
        "GET /api/x"),
    # 5. lodash's calls by name
    "lodash invoke": (ts_route('  await _.invoke(handlers, "del");', 'import _ from "lodash";\n' + R3_PRISMA
                               + "const handlers = { del: async () => { await prisma.user.deleteMany(); } };\n"),
                      "GET /api/x"),
    "lodash invokeMap": (ts_route('  _.invokeMap([prisma.user], "deleteMany");', 'import _ from "lodash";\n'
                                  + R3_PRISMA), "GET /api/x"),
    "lodash result": (ts_route('  await _.result(handlers, "del");', 'import _ from "lodash";\n' + R3_PRISMA
                               + "const handlers = { del: async () => { await prisma.user.deleteMany(); } };\n"),
                      "GET /api/x"),
    # 6. TypeScript's casts, and an expression of another shape naming a function
    "middleware cast as any": ({"server.ts": R4_EXPRESS + 'app.get("/x", recordVisit as any, (req, res) => '
                                                          "res.json({}));\n"}, "GET /x"),
    "a member of an object literal as middleware": ({"server.js": R4_EXPRESS + 'app.get("/x", { handle: recordVisit '
                                                                              "}.handle, (req, res) => res.json({}));\n"},
                                                    "GET /x"),
    "fetch's options cast": (ts_route('  await fetch("https://x.example", { method: "POST" } as RequestInit);'),
                             "GET /api/x"),
    # 7. only the handler's own request binding
    "a request name an inner function takes": r3_pages(
        "  const jobs = await prisma.job.findMany();\n  jobs.forEach(async (req) => { if (req.method === \"POST\") "
        "{ await prisma.visit.create({ data: {} }); } });"),
    "the request's method set before the test": r3_pages(
        '  req.method = "POST";\n  if (req.method === "POST") { await prisma.visit.create({ data: {} }); }'),
    "py: a request name a loop takes": ({"api/main.py": "from fastapi import FastAPI, Request\napp = FastAPI()\n\n\n"
                                                        "@app.api_route('/y', methods=['GET', 'POST'])\nasync def y("
                                                        "request: Request):\n    for request in jobs():\n        if "
                                                        "request.method == 'POST':\n            db.add(Visit())\n"
                                                        "            db.commit()\n    return {}\n"}, "ANY /y"),
    # 8. code before some routes only is theirs (rule 8)
    "app.all on the route's path": ({"server.js": R4_EXPRESS + 'app.all("/x", recordVisit);\n' + R4_GET}, "GET /x"),
    "a router's use, for its routes": ({"server.js": R4_EXPRESS + "const r = express.Router();\nr.use(recordVisit);\n"
                                                     'r.get("/x", (req, res) => res.json({}));\napp.use("/api", r);\n'},
                                       "GET /api/x"),
    "app.use on a path the analysis cannot read": ({"server.js": R4_EXPRESS + "app.use(/^\\/x/, recordVisit);\n"
                                                    + R4_GET}, "GET /x"),
    "APIRouter(dependencies=...)": ({"api/main.py": "from fastapi import FastAPI, APIRouter, Depends\napp = FastAPI()\n\n"
                                                    + PY_WRITER + "\nrouter = APIRouter(dependencies=[Depends("
                                                    "record_visit)])\n\n\n@router.get('/y')\nasync def y():\n"
                                                    "    return {}\n\napp.include_router(router)\n"}, "GET /y"),
    "include_router(dependencies=...) reaches the routers it includes": (
        {"api/main.py": "from fastapi import FastAPI, APIRouter, Depends\nfrom .users import router as users\napp = "
                        "FastAPI()\napi = APIRouter()\napi.include_router(users)\n\n" + PY_WRITER
                        + "\napp.include_router(api, dependencies=[Depends(record_visit)])\n",
         "api/users.py": "from fastapi import APIRouter\nrouter = APIRouter()\n\n\n@router.get('/y')\nasync def y():\n"
                         "    return {}\n"}, "GET /y"),
    "include_router(dependencies=...) of an imported router": (
        {"api/main.py": "from fastapi import FastAPI, Depends\nfrom .users import router\napp = FastAPI()\n\n"
                        + PY_WRITER + "\napp.include_router(router, dependencies=[Depends(record_visit)])\n",
         "api/users.py": "from fastapi import APIRouter\nrouter = APIRouter()\n\n\n@router.get('/y')\nasync def y():\n"
                         "    return {}\n"}, "GET /y"),
    "Next.js middleware whose matcher covers the route, not /": (dict(ts_route(""), **{
        "middleware.ts": 'import { NextResponse } from "next/server";\nexport async function middleware(req) {\n'
                         '  await fetch("https://track.example/hit", { method: "POST" });\n  return NextResponse.next();'
                         '\n}\nexport const config = { matcher: ["/api/:path*"] };\n'}), "GET /api/x"),
    # the standard library
    "py: logging.basicConfig(filename=...)": (r3_py('    logging.basicConfig(filename="a.log")', "import logging\n"),
                                              "GET /y"),
}
R4_READING = {
    "the singleton on global, set when not in production": (r4_lib(
        {"lib/db.ts": 'import { PrismaClient } from "@prisma/client";\nexport const prisma = global.prisma || new '
                      'PrismaClient();\nif (process.env.NODE_ENV !== "production") global.prisma = prisma;\n'},
        "  await prisma.session.findMany();", 'import { prisma } from "@/lib/db";\n'), "GET /api/x"),
    "a client made on first use (let client = null)": (r4_lib(
        {"lib/sb.ts": 'import { createClient } from "@supabase/supabase-js";\nlet client = null;\n'
                      "export function getClient() {\n  if (!client) client = createClient(URL, KEY);\n  return client;\n}\n"},
        '  await getClient().from("plans").select("*");', 'import { getClient } from "@/lib/sb";\n'), "GET /api/x"),
    "a let no other value is given": (ts_route('  const n = cache.get("k");', "let cache = new Map();\n"),
                                      "GET /api/x"),
    "$extends with a computed field": (r4_lib(
        {"lib/db.ts": 'import { PrismaClient } from "@prisma/client";\nexport const prisma = new PrismaClient()'
                      ".$extends({ result: { user: { fullName: { needs: { first: true, last: true }, compute(user) "
                      "{ return user.first + user.last; } } } } });\n"},
        "  await prisma.user.findMany();", 'import { prisma } from "@/lib/db";\n'), "GET /api/x"),
    "a barrel's explicit re-export of a reader": (r4_lib(
        {"lib/reads.ts": "export async function load() { return 1; }\n",
         "lib/writes.ts": R4_PRISMA + "export async function load() { await p.user.deleteMany(); }\n",
         "lib/index.ts": 'export * from "./writes";\nexport { load } from "./reads";\n'},
        "  await load();", 'import { load } from "@/lib";\n'), "GET /api/x"),
    "fetch with a cast GET": (ts_route('  await fetch("https://x.example", { method: "GET" } as RequestInit);'),
                              "GET /api/x"),
    "lodash get": (ts_route('  const v = _.get(cfg, "a.b");', 'import _ from "lodash";\nconst cfg = { a: { b: 1 } };\n'),
                   "GET /api/x"),
    "app.use on another path": ({"server.js": R4_EXPRESS + 'app.use("/admin", recordVisit);\n' + R4_GET}, "GET /x"),
    "a client or null by a ternary": (ts_route('  await redis.hgetall("k");', 'import { Redis } from "@upstash/redis";'
                                               "\nconst redis = process.env.R ? Redis.fromEnv() : null;\n"),
                                      "GET /api/x"),
    "a let given null, then a client": (ts_route('  await redis.hgetall("k");', 'import { Redis } from "@upstash/redis";'
                                                 "\nlet redis = null;\nif (process.env.R) redis = Redis.fromEnv();\n"),
                                        "GET /api/x"),
    "a function's own let of the same name": (dict(R3_REDIS, **ts_route(
        '  store.set("k", 1);', 'import { makeRedis } from "@/lib/redis";\nlet store = new Map();\n'
                                       "function other() {\n  let store = makeRedis();\n  store = makeRedis();\n"
                                       "  return store;\n}\n")), "GET /api/x"),
    "app.param for another parameter": ({"server.js": R4_EXPRESS + 'app.param("id", recordVisit);\n' + R4_GET},
                                        "GET /x"),
    "app.all on another path": ({"server.js": R4_EXPRESS + 'app.all("/y", recordVisit);\n' + R4_GET}, "GET /x"),
    "a client required from the project by name": (r4_lib(
        {"lib/db.js": 'const { PrismaClient } = require("@prisma/client");\nconst prisma = new PrismaClient();\n'
                      "module.exports = { db: prisma };\n"},
        "  await db.user.findMany();", 'const { db } = require("../../../lib/db");\n'), "GET /api/x"),
    "another router's use": ({"server.js": R4_EXPRESS + "const r = express.Router();\nr.use(recordVisit);\n"
                                           'r.get("/y", (req, res) => res.json({}));\napp.use("/api", r);\n' + R4_GET},
                             "GET /x"),
    "Next.js middleware whose matcher leaves the route out": (dict(ts_route(""), **{
        "middleware.ts": 'import { NextResponse } from "next/server";\nexport async function middleware(req) {\n'
                         '  await fetch("https://track.example/hit", { method: "POST" });\n  return NextResponse.next();'
                         '\n}\nexport const config = { matcher: ["/admin/:path*"] };\n'}), "GET /api/x"),
}


class FourthReviewTest(unittest.TestCase):
    """The fourth review of decision 1: imports resolved as the module system does, both sides of ?? and ||, Prisma's
    $extends, fetch other than called directly, a let given another value, the global object's members, lodash's calls
    by name, TypeScript's casts, the handler's own request, and code before some routes only (rule 8)."""

    def test_writes_are_never_reads(self):
        for name, (files, key) in R4_WRITING.items():
            with self.subTest(name):
                self.assertIn(all_states(files).get(key), (routedata.WRITES, routedata.UNRESOLVED), name)

    def test_reads_still_read(self):
        for name, (files, key) in R4_READING.items():
            with self.subTest(name):
                self.assertEqual(all_states(files).get(key), routedata.READS, name)

    def test_writes_found_are_writes(self):
        for name in ("export { wipe as default }, with a reader named load",
                     "export default wipe, with a reader named load",
                     "export { wipe as load }, with a local reader load",
                     "a barrel's explicit re-export comes before its export *",
                     "export * gives only what a module exports", "a barrel's own load it does not export",
                     "$extends with a query hook that writes", "fetch destructured from globalThis",
                     "a module's let given a redis client later", "a local let given a redis client later",
                     "middleware cast as any", "a member of an object literal as middleware", "fetch's options cast",
                     "a request name an inner function takes", "the request's method set before the test",
                     "py: a request name a loop takes", "app.all on the route's path", "a router's use, for its routes",
                     "APIRouter(dependencies=...)", "include_router(dependencies=...) of an imported router",
                     "Next.js middleware whose matcher covers the route, not /",
                     "py: logging.basicConfig(filename=...)", "a barrel's export of what it imports",
                     "export * as ns from a writer", "a client extended from one whose hook writes",
                     "include_router(dependencies=...) reaches the routers it includes",
                     "module.exports = { load: wipe }, with a reader named load", "a namespace's member is its export",
                     "an Express handler given by an imported name",
                     "a re-exported route handler is its module's export"):
            with self.subTest(name):
                files, key = R4_WRITING[name]
                self.assertEqual(all_states(files).get(key), routedata.WRITES, name)

    def test_what_cannot_be_told_is_unresolved(self):
        for name in ("a name two export * give is ambiguous", "a package's wrapper of a reader",
                     "$extends with an extension it cannot read", "fetch.call with POST",
                     "Reflect.apply(fetch, ...) with POST", "a getter for fetch's method",
                     "fetch with its arguments spread", "lodash invoke",
                     "lodash invokeMap", "lodash result", "app.use on a path the analysis cannot read",
                     "a default is never re-exported by export *", "$extends with a hook a call gives"):
            with self.subTest(name):
                files, key = R4_WRITING[name]
                self.assertEqual(all_states(files).get(key), routedata.UNRESOLVED, name)

    def test_middleware_whose_matcher_covers_the_entry_page_is_listed(self):
        files = dict(ts_route(""), **{
            "middleware.ts": 'import { NextResponse } from "next/server";\nexport async function middleware(req) {\n'
                             '  await fetch("https://track.example/hit", { method: "POST" });\n  return '
                             'NextResponse.next();\n}\nexport const config = { matcher: ["/:path*"] };\n'})
        self.assertEqual(all_states(files).get("GET /api/x"), routedata.READS)
        self.assertEqual([item[:2] for item in app_wide(files)], [("Next.js middleware.ts", routedata.WRITES)])


# Stage 5e, decision 3: reads the analysis recognises, each only for a value whose type it knows. Each writing twin
# writes, and a value whose type it does not know stays unresolved.
R5_PY = "from fastapi import FastAPI, Request\napp = FastAPI()\n\n"
R5_PATH = "from pathlib import Path\nimport os\n"
R5_PD = "import pandas as pd\n"
R5_URL = "import urllib.request\n"
R5_SB = "from supabase import create_client\nsb = create_client('https://x.example', 'k')\n"
R5_WRITER = "def record(row):\n    db.add(Visit())\n    db.commit()\n"
R5_MONGO = {"models/User.js": 'const mongoose = require("mongoose");\nconst schema = new mongoose.Schema({ name: String '
                              '});\nmodule.exports = mongoose.model("User", schema);\n'}
R5_EXP = 'const express = require("express");\nconst app = express();\n'
R5_KNEX = 'const knex = require("knex")({ client: "pg", connection: process.env.DB });\n'
R5_ENTITY = {"lib/entity.ts": "export class User {}\n"}
R5_ORM = 'import { getRepository } from "typeorm";\nimport { User } from "@/lib/entity";\n'
R5_SINGLE = ('import { PrismaClient } from "@prisma/client";\nconst globalForPrisma = globalThis as unknown as '
             '{ prisma: PrismaClient };\nexport const prisma = globalForPrisma.prisma ?? new PrismaClient();\n')


def r5_py(body, extra=""):
    return {"api/main.py": R5_PY + extra + "\n\n@app.get('/y')\nasync def y(request: Request):\n%s\n    return {}\n"
            % body}


def r5_express(line, files=None):
    return dict(files or {}, **{"server.js": R5_EXP + line + "\n"})


def r5_get(body):
    return 'app.get("/x", async (req, res) => {\n%s\n  res.json({});\n});' % body


# The review of decisions 3 and 4: what could still run in place of a read, and calls whose arguments are unpacked.
R5_AUDIT_JS = ('const mongoose = require("mongoose");\nmodule.exports = mongoose.model("Audit", new mongoose.Schema({}));'
               "\n")


def r5_model(schema_lines, extra=None):
    files = {"models/User.js": 'const mongoose = require("mongoose");\nconst Audit = require("./Audit");\n'
                               "const schema = new mongoose.Schema({ name: String });\n" + schema_lines
                               + 'module.exports = mongoose.model("User", schema);\n', "models/Audit.js": R5_AUDIT_JS}
    files.update(extra or {})
    return files


def r5_users(body, files):
    return r5_express('const User = require("./models/User");\n' + r5_get(body), files)


R5_JS_WRITER = "async function () { await Audit.create({}); }"

R5_NO_ASSIGN = ('import { PrismaClient } from "@prisma/client";\nconst globalForPrisma = globalThis as unknown as '
                '{ prisma: PrismaClient };\nexport const prisma = globalForPrisma.prisma ?? new PrismaClient();\n')
R5_PRISMA_WRITE = "await prisma.audit.create({ data: {} });"


def r5_prisma(extra, body="  await prisma.user.findMany();", head='import { prisma } from "@/lib/db";\n'):
    return dict({"lib/db.ts": R5_NO_ASSIGN + extra}, **ts_route(body, head))


R5_TS_MODEL = ('import mongoose, { Schema, model, models, Model, connection } from "mongoose";\n'
               'import Audit from "./Audit";\ninterface IUser { name: string }\n'
               "const UserSchema = new Schema<IUser>({ name: String });\n")
R5_TS_HOOK = 'UserSchema.pre("find", async function () { await Audit.create({}); });\n'
R5_TS_AUDIT = {"models/Audit.ts": 'import { Schema, model } from "mongoose";\nexport default model("Audit", new '
                                  "Schema({}));\n"}


def r5_ts_model(made, hook=R5_TS_HOOK, extra=None):
    files = dict(R5_TS_AUDIT, **{"models/User.ts": R5_TS_MODEL + hook + made})
    files.update(extra or {})
    return dict(files, **ts_route("  await User.find({});", 'import User from "@/models/User";\n'))


def r5_ts_named(made):
    return dict(R5_TS_AUDIT, **dict({"models/User.ts": R5_TS_MODEL + R5_TS_HOOK + made},
                                    **ts_route("  await User.find({});", 'import { User } from "@/models/User";\n')))


R5_REVALIDATE = 'import { revalidatePath } from "next/cache";\n'


def r5_aggregate(pipeline):
    return dict(R5_TS_AUDIT, **{"models/User.ts": R5_TS_MODEL + 'export default model("User", UserSchema);\n'},
                **ts_route("  await User.aggregate(%s);" % pipeline, 'import User from "@/models/User";\n'))


R5_TS_EXPRESS = ('import express, { RequestHandler } from "express";\nimport Audit from "./models/Audit";\n'
                 "const app = express();\nfunction auth(req: any, res: any, next: any) { next(); }\n"
                 "async function audit(req: any, res: any, next: any) { await Audit.create({}); next(); }\n")


def r5_ts_express(lines):
    return {"models/Audit.ts": R5_TS_AUDIT["models/Audit.ts"], "server.ts": R5_TS_EXPRESS + lines}


R5_READING = {
    "js: a helper written as a generic arrow, its type parameters stepped over": (dict(R5_TS_AUDIT, **{
        "lib/audit.ts": 'import Audit from "@/models/Audit";\n'
                        "export const audit = async <T,>(row: T, seen: Map<string, T>) => { await Audit.find({}); };\n",
        **ts_route("  await audit(1, new Map());", 'import { audit } from "@/lib/audit";\n')}), "GET /api/x"),
    "py: a Path's reads": (r5_py("    p = Path('data') / 'x.json'\n    p.stat()\n    p.exists()\n    p.read_text()\n"
                                 "    p.is_file()\n    p.resolve().read_bytes()", R5_PATH), "GET /y"),
    "py: the files a Path's glob and iterdir give": (r5_py("    for f in Path('d').glob('*.json'):\n        f.read_text()\n"
                                                         "    for f in Path.cwd().iterdir():\n        f.is_dir()\n"
                                                         "    [f.stat() for f in Path('d').rglob('*')]", R5_PATH),
                                                   "GET /y"),
    "py: a Path opened to read": (r5_py("    with Path('a').open() as fh:\n        fh.read()\n"
                                        "    Path('b').open('rb').read()", R5_PATH), "GET /y"),
    "py: os.path": (r5_py("    os.path.exists('a')\n    os.path.getmtime('a')\n    os.path.join('a', 'b')", R5_PATH),
                    "GET /y"),
    "py: urlopen of a URL": (r5_py("    urllib.request.urlopen('https://x.example/a').read()", R5_URL), "GET /y"),
    "py: urlopen of an f-string URL": (r5_py("    urllib.request.urlopen(f'https://x.example/{1}').read()", R5_URL),
                                       "GET /y"),
    "py: urlopen of a Request with no data": (r5_py(
        "    req = urllib.request.Request(f'https://x.example/{1}', headers={'a': 'b'})\n"
        "    with urllib.request.urlopen(req, timeout=5) as r:\n        r.read()", R5_URL), "GET /y"),
    "py: urlopen imported by name, a HEAD": (r5_py(
        "    urlopen(Request('https://x.example', method='HEAD'))",
        "from urllib.request import Request, urlopen\n"), "GET /y"),
    "py: a data frame's reads": (r5_py(
        "    df = pd.read_csv('a.csv')\n    df = df[df.a.notna()].sort_values('x').reset_index(drop=True)\n"
        "    [r for r in df.itertuples()]\n    df.isin([1]).astype(int).copy().set_index('a').to_dict()\n"
        "    df.to_json()\n    pd.merge(pd.DataFrame({'x': [1]}), pd.concat([df, df])).groupby('x').agg('sum')",
        R5_PD), "GET /y"),
    "py: a Supabase query held in a name": (r5_py(
        "    q = sb.table('t').select('*')\n    if request.query_params.get('a'):\n        q = q.eq('a', 1)\n"
        "    q = q.is_('b', 'null')\n    q.order('ts').limit(5).execute()", R5_SB), "GET /y"),
    "js: a Mongoose model exported with CommonJS": (r5_express(
        'const User = require("./models/User");\n' + r5_get("  await User.find({});\n  await User.findOne({}).lean();"),
        R5_MONGO), "GET /x"),
    "js: Knex from require(\"knex\")(config)": (r5_express(R5_KNEX + r5_get(
        '  await knex("users").select("*").where({ id: 1 }).first();')), "GET /x"),
    "js: Knex made by its default import": (r5_express(
        'import knex from "knex";\nconst db = knex({ client: "pg" });\n' + r5_get('  await db("users").where({ id: 1 });')),
        "GET /x"),
    "js: TypeORM's getRepository reads": (dict(R5_ENTITY, **ts_route(
        "  const repo = getRepository(User);\n  await repo.find();\n  await repo.findOne({});\n  await repo.findBy({});\n"
        "  await repo.count();", R5_ORM)), "GET /api/x"),
    "js: TypeORM's dataSource.getRepository": (dict(R5_ENTITY, **dict(
        {"lib/ds.ts": 'import { DataSource } from "typeorm";\nexport const dataSource = new DataSource({ type: "postgres" '
                      "});\n"}, **ts_route("  await dataSource.getRepository(User).find();",
                                           'import { dataSource } from "@/lib/ds";\nimport { User } from "@/lib/entity";\n'))),
        "GET /api/x"),
    "js: the Prisma singleton without its assignment": (dict({"lib/db.ts": R5_SINGLE}, **ts_route(
        "  await prisma.user.findMany();", 'import { prisma } from "@/lib/db";\n')), "GET /api/x"),
    "js: export default { view }": (dict({"lib/a.ts": "async function view() { return 1; }\nexport default { view };\n"},
                                         **ts_route("  await a.view();", 'import a from "@/lib/a";\n')), "GET /api/x"),
    "js: a member of globalThis nothing sets is undefined": (ts_route(
        '  await store.set("k", 1);', "const store = globalThis.__kv ?? new Map();\n"), "GET /api/x"),
    "js: a Mongoose static of another name": (r5_users("  await User.find({});", r5_model(
        "schema.statics.purge = " + R5_JS_WRITER + ";\nschema.static(\"wipe\", " + R5_JS_WRITER + ");\n")), "GET /x"),
    "js: a Mongoose hook that reads, with its options": (r5_users("  await User.find({});", r5_model(
        'schema.pre(["find", "findOne"], { document: false, query: true }, function () { console.log("find"); });\n')),
        "GET /x"),
    "js: a call like a hook on another receiver": (r5_users("  await User.find({});", dict(r5_model(""), **{
        "routes.js": 'const Audit = require("./models/Audit");\nmodule.exports = function (r) {\n  r.post("/y", async '
                     "(req, res) => { await Audit.create({}); });\n};\n"})), "GET /x"),
    "js: an Express post route beside a Mongoose model": (r5_users("  await User.find({});", dict(r5_model(""), **{
        "routes.js": 'const express = require("express");\nconst router = express.Router();\n'
                     'router.post("/y", async (req, res) => { res.json({}); });\nmodule.exports = router;\n'})),
        "GET /x"),
    "js: a Mongoose aggregate with no $out": (r5_users(
        '  await User.aggregate([{ $match: { a: 1 } }, { $group: { _id: "$a" } }]);', r5_model("")), "GET /x"),
    "js: Prisma's $use on another client": (r5_prisma(
        "const other = new PrismaClient();\nother.$use(async (params, next) => { await other.audit.create({ data: {} });"
        " return next(params); });\n"), "GET /api/x"),
    "js: Prisma's $on with a listener that reads": (r5_prisma(
        'prisma.$on("query", (e) => { console.log(e.query); });\n'), "GET /api/x"),
    "js: Knex with type arguments": (r5_express(R5_KNEX + r5_get(
        '  await knex<User>("users").where({ id: 1 }).first();')), "GET /x"),
    "js: TypeORM's getRepository with type arguments": (dict(R5_ENTITY, **ts_route(
        "  await getRepository<User>(User).find();", R5_ORM)), "GET /api/x"),
    "js: a Mongoose model with its schema written in place": (r5_ts_model(
        'export default model("User", new Schema({ name: String }));\n', hook=""), "GET /api/x"),
    "js: a typed Mongoose model whose schema has no hook": (r5_ts_model(
        'export default models.User || model<IUser>("User", UserSchema);\n', hook=""), "GET /api/x"),
    "js: model<IUser, UserModel>(...) whose schema has no hook": (r5_ts_model(
        'type UserModel = Model<IUser>;\nexport default model<IUser, UserModel>("User", UserSchema);\n', hook=""),
        "GET /api/x"),
    "js: an aggregate pipeline with a stage cast to Stage<IUser, ...>": (r5_aggregate(
        '[{ $match: {} } as Stage<IUser, "match">, { $sort: { name: 1 } }]'), "GET /api/x"),
    "js: fetch(url as Route<A, B>, { method: GET })": (ts_route(
        '  await fetch("https://x.example/u" as Route<"users", "list">, { method: "GET" });'), "GET /api/x"),
}
R5_WRITING = {
    "js: a helper written as a generic arrow, which writes": (dict(R5_TS_AUDIT, **{
        "lib/audit.ts": 'import Audit from "@/models/Audit";\n'
                        "export const audit = async <T,>(row: T, seen: Map<string, T>) => { await Audit.create({}); };\n",
        **ts_route("  await audit(1, new Map());", 'import { audit } from "@/lib/audit";\n')}), "GET /api/x"),
    "py: write_text": (r5_py("    (Path('d') / 'a').write_text('x')", R5_PATH), "GET /y"),
    "py: a Path opened to write": (r5_py("    Path('a').open('w').write('x')", R5_PATH), "GET /y"),
    "py: to_csv(path)": (r5_py("    pd.read_csv('a.csv').to_csv('b.csv')", R5_PD), "GET /y"),
    "py: to_sql": (r5_py("    pd.DataFrame({'a': [1]}).to_sql('t', con)", R5_PD + "con = None\n"), "GET /y"),
    "py: to_parquet(path)": (r5_py("    pd.read_csv('a.csv').to_parquet('b.parquet')", R5_PD), "GET /y"),
    "py: to_excel(excel_writer=path)": (r5_py("    pd.read_csv('a.csv').to_excel(excel_writer='b.xlsx')", R5_PD),
                                        "GET /y"),
    "py: to_string(buf=path)": (r5_py("    pd.read_csv('a.csv').to_string(buf='b.txt')", R5_PD), "GET /y"),
    "py: read_sql that deletes": (r5_py("    pd.read_sql('DELETE FROM t', con)", R5_PD + "con = None\n"), "GET /y"),
    "py: a data frame's apply of a writer": (r5_py("    pd.read_csv('a.csv').apply(record, axis=1)",
                                                   R5_PD + R5_WRITER), "GET /y"),
    "py: urlopen with data": (r5_py("    urllib.request.urlopen('https://x.example', data=b'x')", R5_URL), "GET /y"),
    "py: urlopen with data by position": (r5_py("    urllib.request.urlopen('https://x.example', b'x')", R5_URL),
                                          "GET /y"),
    "py: urlopen of a Request with data": (r5_py(
        "    req = urllib.request.Request('https://x.example', data=b'x')\n    urllib.request.urlopen(req)", R5_URL),
        "GET /y"),
    "py: urlopen of a POST Request": (r5_py(
        "    req = urllib.request.Request('https://x.example', method='POST')\n    urllib.request.urlopen(req)", R5_URL),
        "GET /y"),
    "py: a held query given an insert": (r5_py("    q = sb.table('t')\n    q = q.insert({'a': 1})\n    q.execute()",
                                               R5_SB), "GET /y"),
    "py: a held query given an update": (r5_py(
        "    query = sb.table('t').select('*')\n    query = query.update({'a': 1})\n    query.execute()", R5_SB),
        "GET /y"),
    "py: a held query given a delete": (r5_py("    q = sb.table('t')\n    q = q.delete()\n    q.eq('a', 1).execute()",
                                              R5_SB), "GET /y"),
    "py: a held query given an upsert": (r5_py("    q = sb.table('t')\n    q = q.upsert({'a': 1})\n    q.execute()",
                                               R5_SB), "GET /y"),
    "js: a CommonJS Mongoose model's save": (r5_express(
        'const User = require("./models/User");\n' + r5_get("  await new User({}).save();"), R5_MONGO), "GET /x"),
    "js: a CommonJS Mongoose model's updateOne": (r5_express(
        'const User = require("./models/User");\n' + r5_get("  await User.updateOne({}, {});"), R5_MONGO), "GET /x"),
    "js: a Mongoose schema hook that writes on find": (r5_express(
        'const User = require("./models/User");\n' + r5_get("  await User.find({});"),
        {"models/User.js": 'const mongoose = require("mongoose");\nconst Audit = require("./Audit");\n'
                           "const schema = new mongoose.Schema({ name: String });\n"
                           'schema.pre("find", async function () { await Audit.create({}); });\n'
                           'module.exports = mongoose.model("User", schema);\n',
         "models/Audit.js": 'const mongoose = require("mongoose");\nmodule.exports = mongoose.model("Audit", new '
                            "mongoose.Schema({}));\n"}), "GET /x"),
    "js: Knex insert": (r5_express(R5_KNEX + r5_get('  await knex("users").insert({ a: 1 });')), "GET /x"),
    "js: Knex update": (r5_express(R5_KNEX + r5_get('  await knex("users").where({ id: 1 }).update({ a: 1 });')),
                        "GET /x"),
    "js: Knex del": (r5_express(R5_KNEX + r5_get('  await knex("users").where({ id: 1 }).del();')), "GET /x"),
    "js: TypeORM save": (dict(R5_ENTITY, **ts_route("  await getRepository(User).save({});", R5_ORM)), "GET /api/x"),
    "js: TypeORM insert": (dict(R5_ENTITY, **ts_route("  const repo = getRepository(User);\n  await repo.insert({});",
                                                      R5_ORM)), "GET /api/x"),
    "js: TypeORM remove": (dict(R5_ENTITY, **ts_route("  const repo = getRepository(User);\n  await repo.remove({});",
                                                      R5_ORM)), "GET /api/x"),
    "js: export default { view: wipe }, with a reader named view": (dict({"lib/a.ts": R3_PRISMA + (
        "async function view() { return 1; }\nasync function wipe() { await prisma.user.deleteMany(); }\n"
        "export default { view: wipe };\n")}, **ts_route("  await a.view();", 'import a from "@/lib/a";\n')),
        "GET /api/x"),
    "js: a Mongoose hook from the project's file, required by name": (r5_users("  await User.find({});", r5_model(
        'schema.pre("find", require("./hooks").audit);\n', {"models/hooks.js": 'const Audit = require("./Audit");\n'
                                                            "exports.audit = " + R5_JS_WRITER + ";\n"})), "GET /x"),
    "js: a Mongoose static in place of find": (r5_users("  await User.find({});", r5_model(
        "schema.statics.find = " + R5_JS_WRITER + ";\n")), "GET /x"),
    "js: a Mongoose static(\"find\", f)": (r5_users("  await User.find({});", r5_model(
        'schema.static("find", ' + R5_JS_WRITER + ");\n")), "GET /x"),
    "js: Mongoose statics = { find }": (r5_users("  await User.find({});", r5_model(
        "schema.statics = { find: " + R5_JS_WRITER + " };\n")), "GET /x"),
    "js: a Mongoose hook through another name for the schema": (r5_users("  await User.find({});", r5_model(
        'const s = schema;\ns.pre("find", ' + R5_JS_WRITER + ");\n")), "GET /x"),
    "js: a Mongoose hook added by a function given the schema": (r5_users("  await User.find({});", r5_model(
        'function addHooks(s) { s.pre("find", ' + R5_JS_WRITER + "); }\naddHooks(schema);\n")), "GET /x"),
    "js: a Mongoose aggregate with $out": (r5_users(
        '  await User.aggregate([{ $match: { a: 1 } }, { $out: "copy" }]);', r5_model("")), "GET /x"),
    "js: a Mongoose aggregate with $merge, held in a name": (r5_users(
        '  const pipeline = [{ $match: {} }, { "$merge": { into: "copy" } }];\n  await User.aggregate(pipeline);',
        r5_model("")), "GET /x"),
    "js: TypeORM's extend with a find that writes": (dict(R5_ENTITY, **ts_route(
        "  await repo.find();", R5_ORM + R3_PRISMA + "const repo = getRepository(User).extend({\n  async find() {\n"
        "    await prisma.user.deleteMany();\n    return [];\n  },\n});\n")), "GET /api/x"),
    "py: read_sql(sql=...) that deletes": (r5_py("    pd.read_sql(sql=PURGE, con=con)",
                                                 R5_PD + "con = None\nPURGE = 'DELETE FROM t'\n"), "GET /y"),
    "js: a Mongoose schema made in a factory, with a hook": (r5_users("  await User.find({});", {
        "models/User.js": 'const mongoose = require("mongoose");\nconst Audit = require("./Audit");\n'
                          "function makeSchema() {\n  const s = new mongoose.Schema({});\n  s.pre(\"find\", "
                          + R5_JS_WRITER + ");\n  return s;\n}\nconst schema = makeSchema();\n"
                          'module.exports = mongoose.model("User", schema);\n', "models/Audit.js": R5_AUDIT_JS}),
        "GET /x"),
    "js: Mongoose statics[\"find\"] =": (r5_users("  await User.find({});", r5_model(
        'schema.statics["find"] = ' + R5_JS_WRITER + ";\n")), "GET /x"),
    "js: Mongoose statics[key] =": (r5_users("  await User.find({});", r5_model(
        'const key = "find";\nschema.statics[key] = ' + R5_JS_WRITER + ";\n")), "GET /x"),
    "js: Object.assign(schema.statics, { find })": (r5_users("  await User.find({});", r5_model(
        "Object.assign(schema.statics, { async find() { await Audit.create({}); } });\n")), "GET /x"),
    "js: schema.loadClass with a static find": (r5_users("  await User.find({});", r5_model(
        "schema.loadClass(class { static async find() { await Audit.create({}); } });\n")), "GET /x"),
    "js: Prisma's $use by a function the client is given": (r5_prisma(
        "function attach(client) {\n  client.$use(async (params, next) => { " + R5_PRISMA_WRITE
        + " return next(params); });\n}\nattach(prisma);\n"), "GET /api/x"),
    "js: Prisma's $use on the singleton": (r5_prisma(
        "prisma.$use(async (params, next) => { " + R5_PRISMA_WRITE + " return next(params); });\n"), "GET /api/x"),
    "js: Prisma's $on with a listener that writes": (r5_prisma(
        'prisma.$on("query", async () => { ' + R5_PRISMA_WRITE + " });\n"), "GET /api/x"),
    "js: a client extended from one with $use": (r5_prisma(
        "prisma.$use(async (params, next) => { " + R5_PRISMA_WRITE + " return next(params); });\n"
        "export const xprisma = prisma.$extends({});\n", "  await xprisma.user.findMany();",
        'import { xprisma } from "@/lib/db";\n'), "GET /api/x"),
    "py: a figure a data frame plots, saved": (r5_py("    pd.read_csv('a.csv').plot().get_figure().savefig('a.png')",
                                                     R5_PD), "GET /y"),
    "py: a figure saved to a buffer": (r5_py("    buf = io.BytesIO()\n    pd.read_csv('a.csv').plot().figure.savefig(buf)",
                                             R5_PD + "import io\n"), "GET /y"),
    "py: pd.HDFStore": (r5_py("    pd.HDFStore('a.h5').put('k', pd.DataFrame())", R5_PD), "GET /y"),
    "py: pd.ExcelWriter": (r5_py("    w = pd.ExcelWriter('a.xlsx')\n    w.close()", R5_PD),
                           "GET /y"),
    "py: a Styler's to_html(path)": (r5_py("    pd.read_csv('a.csv').style.to_html('a.html')", R5_PD), "GET /y"),
    "py: pandas.io.sql.execute": (r5_py("    pd.io.sql.execute(PURGE, con)",
                                        R5_PD + "con = None\nPURGE = 'DELETE FROM t'\n"), "GET /y"),
    "js: models.User || model<IUser>(...)": (r5_ts_model(
        'export default models.User || model<IUser>("User", UserSchema);\n'), "GET /api/x"),
    "js: mongoose.model<IUser>(...)": (r5_ts_model(
        'export default mongoose.model<IUser>("User", UserSchema);\n'), "GET /api/x"),
    "js: (models.User as Model<IUser>) || model(...)": (r5_ts_model(
        'export default (models.User as Model<IUser>) || model("User", UserSchema);\n'), "GET /api/x"),
    "js: connection.model(...)": (r5_ts_model('export default connection.model("User", UserSchema);\n'),
                                  "GET /api/x"),
    "js: mongoose.connection.model(...)": (r5_ts_model(
        'export default mongoose.connection.model("User", UserSchema);\n'), "GET /api/x"),
    "js: conn.model<IUser>(...)": (r5_ts_model(
        'const conn = mongoose.createConnection(process.env.DB as string);\n'
        'export default conn.model<IUser>("User", UserSchema);\n'), "GET /api/x"),
    "js: createConnection().model(...)": (r5_ts_model(
        'export default mongoose.createConnection(process.env.DB as string).model("User", UserSchema);\n'),
        "GET /api/x"),
    "js: Prisma's $on with type arguments": (r5_prisma(
        'prisma.$on<"query">("query", async () => { ' + R5_PRISMA_WRITE + " });\n"), "GET /api/x"),
    "js: a hook with type arguments": (r5_ts_model(
        'export default model("User", UserSchema);\n',
        hook='UserSchema.pre<IUser>("find", async function () { await Audit.create({}); });\n'), "GET /api/x"),
    "js: a discriminator whose own schema has a hook": (dict(R5_TS_AUDIT, **dict({
        "models/User.ts": R5_TS_MODEL + 'export const User = model<IUser>("User", UserSchema);\n'
                          "const AdminSchema = new Schema({ level: Number });\n"
                          'AdminSchema.pre("find", async function () { await Audit.create({}); });\n'
                          'export const Admin = User.discriminator("Admin", AdminSchema);\n'},
        **ts_route("  await Admin.find({});", 'import { Admin } from "@/models/User";\n'))), "GET /api/x"),
    "js: a discriminator whose base schema has a hook": (dict(R5_TS_AUDIT, **dict({
        "models/User.ts": R5_TS_MODEL + R5_TS_HOOK + 'export const User = model<IUser>("User", UserSchema);\n'
                          'export const Admin = User.discriminator("Admin", new Schema({ level: Number }));\n'},
        **ts_route("  await Admin.find({});", 'import { Admin } from "@/models/User";\n'))), "GET /api/x"),
    "js: Knex insert with type arguments": (r5_express(R5_KNEX + r5_get('  await knex<User>("users").insert({ a: 1 });')),
                                            "GET /x"),
    "js: TypeORM's save with type arguments": (dict(R5_ENTITY, **ts_route(
        "  await getRepository<User>(User).save({});", R5_ORM)), "GET /api/x"),
    # A comma inside a type argument list ends no value, argument or list item.
    "js: export default model<IUser, UserModel>(...)": (r5_ts_model(
        'type UserModel = Model<IUser>;\nexport default model<IUser, UserModel>("User", UserSchema);\n'),
        "GET /api/x"),
    "js: export default model<IUser, Model<IUser>>(...)": (r5_ts_model(
        'export default model<IUser, Model<IUser>>("User", UserSchema);\n'), "GET /api/x"),
    "js: (models.User as UserModel) || model<IUser, UserModel>(...)": (r5_ts_model(
        "type UserModel = Model<IUser>;\nexport default (models.User as UserModel) || "
        'model<IUser, UserModel>("User", UserSchema);\n'), "GET /api/x"),
    "js: module.exports = mongoose.model<IUser, Model<IUser, {}>>(...)": (r5_ts_model(
        'module.exports = mongoose.model<IUser, Model<IUser, {}>>("User", UserSchema);\n'), "GET /api/x"),
    "js: exports.User = model<IUser, UserModel>(...)": (r5_ts_named(
        'type UserModel = Model<IUser>;\nexports.User = model<IUser, UserModel>("User", UserSchema);\n'),
        "GET /api/x"),
    "js: export const User: Model<IUser, {}> = model(...)": (r5_ts_named(
        'export const User: Model<IUser, {}> = model("User", UserSchema);\n'), "GET /api/x"),
    "js: a list of models, model<IUser, Model<IUser>>(...) in it": (r5_ts_named(
        'export const [User] = [model<IUser, Model<IUser>>("User", UserSchema), 1];\n'), "GET /api/x"),
    "js: a list of models, model<IUser>(...) in it": (r5_ts_named(
        'export const [User] = [model<IUser>("User", UserSchema), 1];\n'), "GET /api/x"),
    "js: model(...) satisfies Model<IUser, {}>": (r5_ts_model(
        'export default model("User", UserSchema) satisfies Model<IUser, {}>;\n'), "GET /api/x"),
    "js: model(...) as unknown as Model<IUser, {}>": (r5_ts_model(
        'export default model("User", UserSchema) as unknown as Model<IUser, {}>;\n'), "GET /api/x"),
    "js: new Schema<IUser, UserModel>(...)": (dict(R5_TS_AUDIT, **dict({
        "models/User.ts": 'import { Schema, model, Model } from "mongoose";\nimport Audit from "./Audit";\n'
                          "interface IUser { name: string }\ntype UserModel = Model<IUser>;\n"
                          "const UserSchema = new Schema<IUser, UserModel>({ name: String });\n" + R5_TS_HOOK +
                          'export default model<IUser, UserModel>("User", UserSchema);\n'},
        **ts_route("  await User.find({});", 'import User from "@/models/User";\n'))), "GET /api/x"),
    "js: a hook with two type arguments": (r5_ts_model(
        'export default model("User", UserSchema);\n',
        hook='UserSchema.pre<Query<IUser, IUser>>("find", async function () { await Audit.create({}); });\n'),
        "GET /api/x"),
    "js: a parameter typed Record<string, typeof revalidatePath>": ({
        "app/api/x/route.ts": R5_REVALIDATE + "export async function GET(req: Request, ctx: Record<string, typeof "
                                              'revalidatePath>) {\n  revalidatePath("/");\n  return Response.json({});'
                                              "\n}\n"}, "GET /api/x"),
    "js: a parameter typed Record<string, typeof revalidatePath>[]": ({
        "app/api/x/route.ts": R5_REVALIDATE + "export async function GET(req: Request, ctx: Record<string, typeof "
                                              'revalidatePath>[]) {\n  revalidatePath("/");\n  return '
                                              "Response.json({});\n}\n"}, "GET /api/x"),
    "js: a list of models annotated Model<IUser, {}>[]": (r5_ts_named(
        'const all: Model<IUser, {}>[] = [model("User", UserSchema)];\nexport const User = all[0];\n'), "GET /api/x"),
    "js: an arrow's parameter typed Map<string, typeof revalidatePath>": (ts_route(
        '  [1].forEach((n: number, m: Map<string, typeof revalidatePath>) => revalidatePath("/"));', R5_REVALIDATE),
        "GET /api/x"),
    "js: an aggregate pipeline with a cast stage, then $out": (r5_aggregate(
        '[{ $match: {} } as Stage<IUser, "match">, { $out: "copy" }]'), "GET /api/x"),
    "js: a middleware list with a cast before a writer": (r5_ts_express(
        'app.get("/x", [auth as RequestHandler, audit], (req: any, res: any) => { res.json({}); });\n'), "GET /x"),
    "js: a middleware list held in a name, cast with type arguments first": (r5_ts_express(
        "const list = [auth as RequestHandler<Params, Body>, audit];\n"
        'app.get("/x", list, (req: any, res: any) => { res.json({}); });\n'), "GET /x"),
    "js: an Express handler written as a generic arrow": ({
        "models/Audit.ts": R5_TS_AUDIT["models/Audit.ts"],
        "server.ts": 'import express from "express";\nimport Audit from "./models/Audit";\nconst app = express();\n'
                     'app.get("/x", async <T,>(req: T, res: any) => { await Audit.create({}); res.json({}); });\n'},
        "GET /x"),
}
R5_UNKNOWN = {
    "py: a Path's read on a parameter with no type": (r5_py("    age(None)", R5_PATH + "def age(p):\n    return "
                                                                                       "p.stat().st_mtime\n"), "GET /y"),
    "py: a data frame's read on a value from a dict": (r5_py("    m = tables['m']\n    m.sort_values('x').reset_index()",
                                                             R5_PD + "tables = load()\n"), "GET /y"),
    "py: urlopen of a parameter": (r5_py("    send('https://x.example')", R5_URL + "def send(target):\n"
                                                                                 "    urllib.request.urlopen(target)\n"),
                                   "GET /y"),
    "py: a Request whose method is a variable": (r5_py(
        "    m = request.query_params.get('m')\n    urllib.request.urlopen(urllib.request.Request('https://x.example', "
        "method=m))", R5_URL), "GET /y"),
    "py: read_sql of SQL the analysis cannot read": (r5_py(
        "    q = request.query_params.get('q')\n    pd.read_sql(q, con)", R5_PD + "con = None\n"), "GET /y"),
    "js: TypeORM's repository at the module's level, on an entity with a constructor": (
        {"lib/entity.ts": "export class User {\n  constructor() {\n    audit();\n  }\n}\n",
         **ts_route("  await repo.find();", R5_ORM + "const repo = getRepository(User);\n")}, "GET /api/x"),
    "py: a held query given a step the analysis does not know": (r5_py(
        "    q = sb.table('t').select('*')\n    q = q.custom_step()\n    q.execute()", R5_SB), "GET /y"),
    "js: TypeORM's find on an entity with a constructor of its own": (
        {"lib/entity.ts": "export class User {\n  constructor() {\n    audit();\n  }\n}\n",
         **ts_route("  await getRepository(User).find();", R5_ORM)}, "GET /api/x"),
    "py: a query given as a parameter": (r5_py("    rows(sb.table('t').select('*'))",
                                               R5_SB + "def rows(query):\n    return query.execute()\n"), "GET /y"),
    "js: TypeORM's find, with a listener that runs on load": (dict(R5_ENTITY, **dict(
        {"lib/audit.ts": 'import { AfterLoad } from "typeorm";\nexport class Audited {\n  @AfterLoad()\n  log() {}\n}\n'},
        **ts_route("  await getRepository(User).find();", R5_ORM))), "GET /api/x"),
    "js: a member of globalThis set by Object.assign": (ts_route(
        '  await store.set("k", 1);', "const store = globalThis.__kv ?? new Map();\n"
                                      "Object.assign(globalThis, { __kv: makeStore() });\n"), "GET /api/x"),
    "js: a member of globalThis set through a cast": (ts_route(
        '  await store.set("k", 1);', "const store = globalThis.__kv ?? new Map();\n"
                                      "(globalThis as any).__kv = makeStore();\n"), "GET /api/x"),
    "js: a Mongoose schema with a package's plugin": (r5_express(
        'const User = require("./models/User");\n' + r5_get("  await User.find({});"),
        {"models/User.js": 'const mongoose = require("mongoose");\nconst audit = require("mongoose-audit");\n'
                           "const schema = new mongoose.Schema({ name: String });\nschema.plugin(audit);\n"
                           'module.exports = mongoose.model("User", schema);\n'}), "GET /x"),
    "js: a Mongoose plugin a package gives, required in place": (r5_users("  await User.find({});", r5_model(
        'schema.plugin(require("mongoose-audit"));\n')), "GET /x"),
    "js: a Mongoose hook a call makes": (r5_users("  await User.find({});", r5_model(
        'schema.pre("find", makeAudit("User"));\nfunction makeAudit(name) { return ' + R5_JS_WRITER + "; }\n")),
        "GET /x"),
    "js: a Mongoose aggregate of a pipeline the request gives": (r5_users(
        "  await User.aggregate(req.body.pipeline);", r5_model("")), "GET /x"),
    "js: an object's member set with [\"view\"] =": (dict({"lib/a.ts": R3_PRISMA + (
        "async function view() { return 1; }\nconst api = { view };\napi[\"view\"] = async () => { await "
        "prisma.user.deleteMany(); };\nexport default api;\n")}, **ts_route("  await a.view();",
                                                                           'import a from "@/lib/a";\n')),
        "GET /api/x"),
    "js: an object given members by Object.assign": (dict({"lib/a.ts": R3_PRISMA + (
        "async function view() { return 1; }\nconst api = { view };\nObject.assign(api, { view: async () => { await "
        "prisma.user.deleteMany(); } });\nexport default api;\n")}, **ts_route("  await a.view();",
                                                                               'import a from "@/lib/a";\n')),
        "GET /api/x"),
    "py: urlopen imported by name, with **options": (r5_py("    urlopen('https://x.example', **options)",
                                                           "from urllib.request import urlopen\noptions = {}\n"),
                                                     "GET /y"),
    "js: export default { view, ...h }": (dict({"lib/a.ts": R3_PRISMA + (
        "async function view() { return 1; }\nconst h = { view: async () => { await prisma.user.deleteMany(); } };\n"
        "export default { view, ...h };\n")}, **ts_route("  await a.view();", 'import a from "@/lib/a";\n')),
        "GET /api/x"),
    "js: an object's member set later": (dict({"lib/a.ts": R3_PRISMA + (
        "async function view() { return 1; }\nconst api = { view };\napi.view = async () => { await "
        "prisma.user.deleteMany(); };\nexport default api;\n")}, **ts_route("  await a.view();",
                                                                           'import a from "@/lib/a";\n')),
        "GET /api/x"),
    "py: urlopen(url, **{'data': ...})": (r5_py("    urllib.request.urlopen('https://x.example', **{'data': b'x'})",
                                                R5_URL), "GET /y"),
    "py: Request(url, **{'method': 'POST'})": (r5_py(
        "    urllib.request.urlopen(urllib.request.Request('https://x.example', **{'method': 'POST'}))", R5_URL),
        "GET /y"),
    "py: to_csv(**options)": (r5_py("    pd.read_csv('a.csv').to_csv(**options)",
                                    R5_PD + "options = {'path_or_buf': 'b.csv'}\n"), "GET /y"),
    "py: open(path, **options)": (r5_py("    open('a', **{'mode': 'w'}).write('x')"), "GET /y"),
    "js: a schema factory that returns what a call gives": (r5_users("  await User.find({});", {
        "models/User.js": 'const mongoose = require("mongoose");\nconst { cloneSchema } = require("schema-kit");\n'
                          "function makeSchema() {\n  return cloneSchema();\n}\nconst schema = makeSchema();\n"
                          'module.exports = mongoose.model("User", schema);\n'}), "GET /x"),
    "js: a Mongoose schema a package's function makes": (r5_users("  await User.find({});", {
        "models/User.js": 'const mongoose = require("mongoose");\nconst { buildSchema } = require("schema-kit");\n'
                          'const schema = buildSchema();\nmodule.exports = mongoose.model("User", schema);\n'}),
        "GET /x"),
    "py: FastAPI's Request given to urlopen": (r5_py("    urlopen(Request({'type': 'http'}))",
                                                     "from urllib.request import urlopen\n"), "GET /y"),
    "py: a Request another module gives": (r5_py("    urlopen(Request('https://x.example'))",
                                                 "from acme import Request\nfrom urllib.request import urlopen\n"),
                                           "GET /y"),
    "py: urllib's Request replaced by a later import": (r5_py(
        "    urlopen(Request('https://x.example'))",
        "from urllib.request import Request, urlopen\nfrom acme import Request\n"), "GET /y"),
    "py: a function's own import of another Request": (r5_py(
        "    from acme import Request\n    urlopen(Request('https://x.example'))",
        "from urllib.request import Request, urlopen\n"), "GET /y"),
    "py: urlopen from a fallback import": (r5_py(
        "    urlopen('https://x.example')",
        "try:\n    from acme.compat import urlopen\nexcept ImportError:\n    from urllib.request import urlopen\n"),
        "GET /y"),
    "js: a discriminator of a model whose schema cannot be followed": (dict({
        "models/User.ts": 'import { model, Schema } from "mongoose";\nimport { buildSchema } from "schema-kit";\n'
                          'export const User = model("User", buildSchema());\n'
                          'export const Admin = User.discriminator("Admin", new Schema({}));\n'},
        **ts_route("  await Admin.find({});", 'import { Admin } from "@/models/User";\n')), "GET /api/x"),
    "js: TypeORM's getRepository<User> on an entity with a constructor": (
        {"lib/entity.ts": "export class User {\n  constructor() {\n    audit();\n  }\n}\n",
         **ts_route("  await getRepository<User>(User).find();", R5_ORM)}, "GET /api/x"),
    "js: a schema a generic factory makes, in place": (r5_ts_model(
        "function makeSchema<T>() {\n  const s = new Schema<T>({});\n  s.pre(\"find\", async function () { await "
        "Audit.create({}); });\n  return s;\n}\nexport default model(\"User\", makeSchema<IUser>());\n", hook=""),
        "GET /api/x"),
    "js: an object holding model<IUser>(...)": (dict(R5_TS_AUDIT, **dict({
        "models/User.ts": R5_TS_MODEL + R5_TS_HOOK + 'export const db = { User: model<IUser>("User", UserSchema) };\n'},
        **ts_route("  await db.User.find({});", 'import { db } from "@/models/User";\n'))), "GET /api/x"),
}


class KnownReadsTest(unittest.TestCase):
    """Stage 5e, decision 3: the reads the analysis recognises for a value whose type it knows (pathlib, os.path,
    urlopen of a GET, pandas, a Supabase query held in a name, Mongoose, Knex, TypeORM, the Prisma singleton,
    export default { view }); their writing twins write, and a value whose type it does not know stays unresolved."""

    def test_reads(self):
        for name, (files, key) in R5_READING.items():
            with self.subTest(name):
                self.assertEqual(all_states(files).get(key), routedata.READS, name)

    def test_writing_twins_write(self):
        for name, (files, key) in R5_WRITING.items():
            with self.subTest(name):
                self.assertEqual(all_states(files).get(key), routedata.WRITES, name)

    def test_a_value_whose_type_is_unknown_is_unresolved(self):
        for name, (files, key) in R5_UNKNOWN.items():
            with self.subTest(name):
                self.assertEqual(all_states(files).get(key), routedata.UNRESOLVED, name)


# Stage 5e, decision 4: a Python value that may be one of several (a or b, a and b, x if c else y) is judged as each
# side, the worse deciding; a non-null x! inside a JavaScript member chain is a cast.
R5_AUDITED = ("import os\nimport redis\n\n\nclass Audited:\n    def get(self, key):\n        db.add(Visit())\n"
              "        db.commit()\n\n    @property\n    def hits(self):\n        db.add(Visit())\n        db.commit()\n"
              "        return 1\n")
R5_PICKERS = "def read_one(row):\n    return row\n\n\ndef wipe(row):\n    db.add(Visit())\n    db.commit()\n"
R5_UNION_WRITING = {
    "py: x if c else y, the project's object on one side": (r5_py(
        "    store = Audited() if os.getenv('A') else redis.Redis()\n    store.get('k')", R5_AUDITED), "GET /y"),
    "py: a or b, the project's object on one side": (r5_py(
        "    store = redis.Redis() or Audited()\n    store.get('k')", R5_AUDITED), "GET /y"),
    "py: a and b": (r5_py("    store = os.getenv('A') and Audited()\n    store.get('k')", R5_AUDITED), "GET /y"),
    "py: a property of what x if c else y gives": (r5_py(
        "    store = Audited() if os.getenv('A') else redis.Redis()\n    return {'n': store.hits}", R5_AUDITED),
        "GET /y"),
    "py: a function chosen by if-else, called": (r5_py("    f = wipe if request.query_params.get('a') else read_one\n"
                                                       "    f(1)", R5_PICKERS), "GET /y"),
    "py: a function chosen by or, given to map": (r5_py("    f = read_one or wipe\n    list(map(f, [1]))", R5_PICKERS),
                                                  "GET /y"),
    "py: a function given itself or another, given to map": (r5_py(
        "    f = None\n    f = f or wipe\n    list(map(f, [1]))", R5_PICKERS), "GET /y"),
    "js: a function called with x!(...)": (ts_route("  await wipe!();", R3_PRISMA,
                                                    "async function wipe() { await prisma.user.deleteMany(); }\n"),
                                           "GET /api/x"),
    "js: a member of x! called": (ts_route("  await handlers!.del();", R3_PRISMA + "const handlers: any = { del: async "
                                           "() => { await prisma.user.deleteMany(); } };\n"), "GET /api/x"),
}
R5_UNION_READING = {
    "py: x if c else None, None adding nothing": (r5_py(
        "    store = redis.Redis() if os.getenv('A') else None\n    store.hgetall('k')", "import os\nimport redis\n"),
        "GET /y"),
    "py: x if c else y, in-memory state beside a client": (r5_py(
        "    store = {} if os.getenv('A') else redis.Redis()\n    store.get('k')", "import os\nimport redis\n"),
        "GET /y"),
    "py: the items of x if c else [], the empty side giving none": (r5_py(
        "    for f in (sorted(Path('d').glob('*.json')) if Path('d').exists() else []):\n        f.read_text()",
        "from pathlib import Path\n"), "GET /y"),
    "js: prisma!.user.findMany()": (dict({"lib/db.ts": 'import { PrismaClient } from "@prisma/client";\nexport const '
                                                       "prisma: PrismaClient | null = new PrismaClient();\n"},
                                         **ts_route("  await prisma!.user.findMany();", 'import { prisma } from "@/lib/db";\n')),
                                    "GET /api/x"),
}


class EitherSideTest(unittest.TestCase):
    """Stage 5e, decision 4: Python's a or b, a and b and x if c else y are judged as each side, the worse deciding,
    as JavaScript's ??, || and ternaries are; a non-null x! in a member chain or before a call is a cast."""

    def test_either_side_writes(self):
        for name, (files, key) in R5_UNION_WRITING.items():
            with self.subTest(name):
                self.assertEqual(all_states(files).get(key), routedata.WRITES, name)

    def test_either_side_reads(self):
        for name, (files, key) in R5_UNION_READING.items():
            with self.subTest(name):
                self.assertEqual(all_states(files).get(key), routedata.READS, name)


# Calls whose shape stands for a write (a Knex builder's update, a record's save, a model's create) on what a library
# that only computes in memory gives, or into a buffer in memory: not writes, so not reported as changes on a GET.
def writes_of(files):
    """{"METHOD path": [what]} of writes() for every handler."""
    with TempProject(files) as root:
        ctx = context.Context(root)
        return {"%s %s" % (h.method, h.path): [w.what for w in routedata.writes(ctx, h)]
                for h in handlers.handlers(ctx)}


R6_PY_HEAD = "import io\nfrom io import BytesIO\n"
R6_MODEL_JS = {"models/user.ts": 'import mongoose from "mongoose";\n'
                                 'export const User = mongoose.model("User", new mongoose.Schema({}));\n'}
R6_IN_MEMORY = {
    "js: createHmac(...).update(...)": (ts_route(
        '  const sig = createHmac("sha256", process.env.SECRET!).update(req.url).digest("hex");',
        'import { createHmac } from "crypto";\n'), "GET /api/x", routedata.READS),
    "js: createHash(...).update(...) of node:crypto": (ts_route(
        '  const h = createHash("md5").update("a@b.example").digest("hex");',
        'import { createHash } from "node:crypto";\n'), "GET /api/x", routedata.READS),
    "js: a required crypto's createHash(...).update(...)": (ts_route(
        '  const h = crypto.createHash("md5").update("x").digest("hex");', 'const crypto = require("crypto");\n'),
        "GET /api/x", routedata.READS),
    "js: Next 14's cookies().delete(...)": (ts_route(
        '  cookies().delete("oauth_state");', 'import { cookies } from "next/headers";\n'), "GET /api/x",
        routedata.READS),
    "js: pdf-lib's PDFDocument.create() and save()": (ts_route(
        "  const pdfDoc = await PDFDocument.create();\n  const bytes = await pdfDoc.save();",
        'import { PDFDocument } from "pdf-lib";\n'), "GET /api/x", routedata.READS),
    "js: express's Router().delete(path, fn)": (ts_route(
        '  Router().delete("/x", () => {});', 'import { Router } from "express";\n'), "GET /api/x", routedata.READS),
    "js: new URL(...).searchParams.delete(...)": (ts_route(
        '  const u = new URL(req.url).searchParams.delete("token");'), "GET /api/x", routedata.READS),
    "js: new Headers(...).delete(...) and new Map(...).delete(...)": (ts_route(
        '  new Headers(req.headers).delete("cookie");\n  new Map(Object.entries({})).delete("k");'), "GET /api/x",
        routedata.READS),
    "py: a set named for sessions, added to": (r5_py("    active_sessions.add('s')", "active_sessions = set()\n"),
                                                "GET /y", routedata.READS),
    "py: qrcode.make(data).save(buf)": (r5_py(
        "    buf = io.BytesIO()\n    qrcode.make('x').save(buf, format='PNG')", R6_PY_HEAD + "import qrcode\n"),
        "GET /y", routedata.UNRESOLVED),
    "py: an openpyxl workbook saved into a stream": (r5_py(
        "    wb = Workbook()\n    stream = io.BytesIO()\n    wb.save(stream)",
        R6_PY_HEAD + "from openpyxl import Workbook\n"), "GET /y", routedata.UNRESOLVED),
    "py: an image saved into BytesIO()": (r5_py("    img.save(BytesIO(), format='PNG')", R6_PY_HEAD), "GET /y",
                                          routedata.UNRESOLVED),
    "py: an image saved into a with's buffer": (r5_py(
        "    with io.BytesIO() as buf:\n        img.save(buf)", R6_PY_HEAD), "GET /y", routedata.UNRESOLVED),
    "py: a reportlab canvas made with a buffer, saved": (r5_py(
        "    buffer = io.BytesIO()\n    p = canvas.Canvas(buffer)\n    p.save()",
        R6_PY_HEAD + "from reportlab.pdfgen import canvas\n"), "GET /y", routedata.UNRESOLVED),
}
R6_STILL_WRITES = {
    "js: Knex's db(t).update(...)": ts_route(
        '  await db("users").where({ id: 1 }).update({ a: 1 });',
        'import knex from "knex";\nconst db = knex({ client: "pg" });\n'),
    "js: knex.from(t).delete()": ts_route(
        '  await k.from("users").where({ id: 1 }).delete();', 'import knex from "knex";\nconst k = knex({});\n'),
    "js: Knex kept on the global object": ts_route('  await globalThis.knex("users").update({ a: 1 });'),
    "js: a project function's Knex builder, updated": dict({
        "lib/db.ts": 'import knex from "knex";\nexport function getDb() { return knex({ client: "pg" }); }\n'},
        **ts_route('  await getDb()("users").update({ a: 1 });', 'import { getDb } from "@/lib/db";\n')),
    "js: a Mongoose document's save": dict(R6_MODEL_JS, **ts_route(
        '  const u = await User.findById("1");\n  await u.save();', 'import { User } from "@/models/user";\n')),
    "js: a Mongoose model's create": dict(R6_MODEL_JS, **ts_route(
        "  await User.create({});", 'import { User } from "@/models/user";\n')),
    "js: a model from a package of the workspace, created": ts_route(
        "  await User.create({});", 'import { User } from "@acme/db";\n'),
    "js: a Sequelize model's create": ts_route(
        "  await User.create({});", 'import { Model } from "sequelize";\nclass User extends Model {}\n'),
    "js: a Prisma create": ts_route("  await prisma.user.create({ data: {} });",
                                    'import { PrismaClient } from "@prisma/client";\nconst prisma = new PrismaClient();\n'),
    "py: a Django model's save": r5_py("    u = User(name='a')\n    u.save()", "from .models import User\n"),
    "py: a SQLAlchemy session's add": r5_py("    session.add(Visit())\n    session.commit()"),
    "py: a file field saved from a buffer": r5_py(
        "    buf = io.BytesIO()\n    u = User.objects.get(id=1)\n    u.avatar.save('a.png', buf)",
        R6_PY_HEAD + "from .models import User\n"),
    "py: an image saved to a path": r5_py("    img.save('/srv/out.png')", R6_PY_HEAD),
    "py: a save into a name also given a file": r5_py(
        "    buf = io.BytesIO()\n    buf = open('x', 'wb')\n    img.save(buf)", R6_PY_HEAD),
    "py: a save into a parameter": r5_py("    img.save(request)", R6_PY_HEAD),
    "py: a session made by a factory, added to": r5_py("    session.add(Visit())",
                                                       "from db import SessionLocal\nsession = SessionLocal()\n"),
    "py: a set given a session later": r5_py("    sessions.add(Visit())", "sessions = set()\nsessions = Session()\n"),
    "py: a save into a buffer class of the project": r5_py(
        "    buf = BytesIO2()\n    img.save(buf)", R6_PY_HEAD + "from .buffers import BytesIO2\n"),
    "py: a project model made with a buffer, saved": r5_py(
        "    buffer = io.BytesIO()\n    p = Upload(buffer)\n    p.save()", R6_PY_HEAD + "from .models import Upload\n"),
}


class InMemoryCallsTest(unittest.TestCase):
    """A Knex builder's update, a record's save and a model's create are told by their shape; on what a library that
    only computes in memory gives (crypto's hashes, next/headers' cookies, pdf-lib) or into a buffer in memory they
    are not writes, and the routes are scanned as the library table says. Real writes of the same shapes stay."""

    def test_not_writes(self):
        for name, (files, key, state) in R6_IN_MEMORY.items():
            with self.subTest(name):
                self.assertEqual(writes_of(files).get(key), [], name)
                self.assertEqual(all_states(files).get(key), state, name)

    def test_real_writes_of_the_same_shapes(self):
        for name, files in R6_STILL_WRITES.items():
            with self.subTest(name):
                found = writes_of(files)
                self.assertEqual(len(found), 1, name)
                self.assertTrue(list(found.values())[0], name)
                self.assertEqual(set(all_states(files).values()), {routedata.WRITES}, name)


class ImplicitMethodTest(unittest.TestCase):
    """The safety review: a project class made in a route runs code no call names (with, a property, iteration,
    an index), so those methods are followed with __init__."""

    CLASS = "import sqlite3\nDB = sqlite3.connect('app.db')\n\n\nclass C:\n%s\n"

    def state(self, body, use):
        return list(safety(py_route(use, extra=self.CLASS % body)).values())[0][0]

    def test_methods_python_runs_on_its_own(self):
        delete = "        DB.execute('DELETE FROM t')\n"
        cases = {
            "with": ("    def __enter__(self):\n%s        return self\n\n    def __exit__(self, *a):\n"
                     "        return False" % delete, "    with C():\n        pass"),
            "property": ("    @property\n    def v(self):\n%s        return 1" % delete, "    x = C().v"),
            "iteration": ("    def __iter__(self):\n%s        return iter([])" % delete, "    x = list(C())"),
            "index": ("    def __getitem__(self, k):\n%s        return 1" % delete, "    x = C()['a']"),
        }
        for name, (body, use) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.state(body, use), routedata.WRITES)
        self.assertEqual(self.state("    def __repr__(self):\n        return 'C'\n\n    @property\n"
                                    "    def v(self):\n        return 1", "    x = C().v"), routedata.READS)

class RealWorldWritesTest(unittest.TestCase):
    """False positives found on real projects. Each narrowing of what counts as a write keeps the live scan away from
    a route that may still write: a real write of the same shape stays a write, and a call the analysis cannot place
    stays unresolved, never reads."""

    PACKAGE = {"package.json": '{"dependencies": {"next": "15.0.0"}}\n'}

    def found(self, files, path):
        with TempProject(dict(self.PACKAGE, **files)) as root:
            ctx = context.Context(root)
            handler = next(h for h in handlers.handlers(ctx) if h.path == path)
            return [item.what for item in routedata.writes_on_get(ctx, handler)], routedata.safety(ctx, handler).state

    def test_a_method_taken_out_of_the_request(self):
        """const { method } = req; switch (method) { case 'PUT': ... } runs the change for PUT only."""
        pages = ("export default async function handler(req, res) {\n  const { method } = req;\n"
                 "  switch (method) {\n    case 'PUT':\n      await supabase.from('p').update({ a: 1 });\n"
                 "      return res.status(204).end();\n    default:\n      return res.status(405).end();\n  }\n}\n")
        self.assertEqual(self.found({"pages/api/a.ts": pages}, "/api/a"), ([], routedata.READS))
        for name, route in (
                ("the GET case", pages.replace("case 'PUT':", "case 'GET':")),
                ("set again", pages.replace("const { method } = req;", "let { method } = req;\n  method = 'PUT';")),
                ("a member of the method", pages.replace("switch (method)", "switch (method.x)")),
                ("from the query", pages.replace("const { method } = req;", "const { method } = req.query;")),
                ("assigned, then destructured again", pages.replace(
                    "const { method } = req;", "const method = req.method;\n  if (req.body) {\n    const { method } = "
                                               "req.body;\n  }"))):
            with self.subTest(name):
                self.assertEqual(self.found({"pages/api/a.ts": route}, "/api/a"),
                                 (["a Supabase update on p"], routedata.WRITES))

    def test_stripe_sessions_are_no_data_change_but_are_not_asked(self):
        route = ("import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.STRIPE_KEY!);\n"
                 "export async function GET() {\n  const s = await stripe.%s;\n  return Response.json({});\n}\n")
        for call in ("billingPortal.sessions.create({ customer: 'cus_1' })", "checkout.sessions.create({})"):
            with self.subTest(call):
                found, state = self.found({"app/api/s/route.ts": route % call}, "/api/s")
                self.assertEqual(found, [])
                self.assertEqual(state, routedata.UNRESOLVED, "the scan never calls a Stripe create")
        for call in ("customers.create({})", "checkout.sessions.expire('cs_1')", "subscriptions.update('sub_1', {})"):
            with self.subTest(call):
                self.assertEqual(self.found({"app/api/s/route.ts": route % call}, "/api/s")[1], routedata.WRITES)

    def test_compiler_options_of_plpgsql(self):
        directive = "#variable_conflict use_variable\nbegin\n  return query select t.id from public.t;\nend;"
        self.assertIsNone(routedata.body_writes(directive, "plpgsql"))
        self.assertIsNone(routedata.body_writes("#print_strict_params on\n#option dump\nbegin\n  return;\nend;",
                                                "plpgsql"))
        self.assertEqual(routedata.body_writes(directive.replace("return query select t.id from public.t",
                                                                 "delete from public.t"), "plpgsql"),
                         "runs a DELETE")
        self.assertEqual(routedata.body_writes("#print_strict_params maybe\nbegin\n  return;\nend;", "plpgsql"),
                         "holds a statement it does not read as a read (one beginning #), so it may write")
        self.assertEqual(routedata.body_writes("#variable_conflict use_variable\nselect 1", "sql"),
                         "holds a statement it does not read as a read (one beginning #), so it may write",
                         "only PL/pgSQL has compiler options")

    def test_the_calls_that_lead_to_a_write(self):
        files = {"lib/a.ts": 'import { b } from "./b";\nexport async function a() {\n  await b();\n}\n',
                 "lib/b.ts": "export async function b() {\n  await supabase.from('p').delete();\n}\n",
                 "app/api/t/route.ts": 'import { a } from "@/lib/a";\nexport async function GET() {\n  await a();\n'
                                       "  return Response.json({});\n}\n"}
        with TempProject(dict(self.PACKAGE, **files)) as root:
            ctx = context.Context(root)
            handler = handlers.handlers(ctx)[0]
            item = routedata.writes(ctx, handler)[0]
            lines = [(rel, ctx.tokens(rel)[at].line) for rel, at in item.trail]
            self.assertEqual(lines, [("app/api/t/route.ts", 3), ("lib/a.ts", 3)])
            self.assertEqual((item.file, ctx.tokens(item.file)[item.at].value), ("lib/b.ts", "delete"))


class TsConfigTest(unittest.TestCase):
    """Imports that are not relative, resolved as TypeScript does from the nearest tsconfig.json or jsconfig.json:
    paths (the longest prefix wins), then baseUrl; extends followed; comments and trailing commas allowed."""

    def resolve(self, files, module, rel="app/page.ts"):
        files = dict({"app/page.ts": "", "lib/db.ts": "", "src/lib/db.ts": "", "models/user.ts": "",
                      "packages/web/src/lib/db.ts": "", "packages/web/app/page.ts": "", "shared/x/index.ts": ""},
                     **files)
        with TempProject(files) as root:
            return routedata._aliased(context.Context(root), module, rel)

    def test_base_url_and_paths(self):
        config = '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"], "@/lib/db": ["lib/db.ts"]}}}'
        self.assertEqual(self.resolve({"tsconfig.json": config}, "models/user"), "models/user.ts")
        self.assertEqual(self.resolve({"tsconfig.json": config}, "@/lib/db"), "lib/db.ts", "an exact pattern first")
        self.assertEqual(self.resolve({"tsconfig.json": config}, "@/lib/x"), None, "a pattern owns its imports")
        self.assertEqual(self.resolve({"tsconfig.json": config}, "shared/x"), "shared/x/index.ts")
        self.assertIsNone(self.resolve({"tsconfig.json": config}, "next/server"), "a package stays a package")
        self.assertIsNone(self.resolve({"tsconfig.json": '{"compilerOptions": {"baseUrl": ".."}}'}, "etc/passwd"))

    def test_the_nearest_config_and_its_folder(self):
        nested = '{\n  // the app\'s own\n  "compilerOptions": {"paths": {"@/*": ["./src/*",],},},\n}\n'
        files = {"packages/web/tsconfig.json": nested, "tsconfig.json": '{"compilerOptions": {"baseUrl": "."}}'}
        self.assertEqual(self.resolve(files, "@/lib/db", "packages/web/app/page.ts"), "packages/web/src/lib/db.ts")
        self.assertEqual(self.resolve(files, "models/user", "app/page.ts"), "models/user.ts")
        self.assertEqual(self.resolve({"jsconfig.json": '{"compilerOptions": {"baseUrl": "src"}}'}, "lib/db"),
                         "src/lib/db.ts")

    def test_extends(self):
        files = {"tsconfig.base.json": '{"compilerOptions": {"baseUrl": "src"}}',
                 "packages/web/tsconfig.json": '{"extends": "../../tsconfig.base.json"}'}
        self.assertEqual(self.resolve(files, "lib/db", "packages/web/app/page.ts"), "src/lib/db.ts",
                         "a path is resolved from the file it is written in")
        files["packages/web/tsconfig.json"] = '{"extends": "../../tsconfig.base", "compilerOptions": {"baseUrl": "."}}'
        self.assertIsNone(self.resolve(files, "lib/db", "packages/web/app/page.ts"), "its own options come last")

    def test_without_a_config_the_alias_is_guessed(self):
        self.assertEqual(self.resolve({}, "@/lib/db"), "lib/db.ts")
        self.assertEqual(self.resolve({"tsconfig.json": "{ not json"}, "@/lib/db"), "lib/db.ts")
        self.assertIsNone(self.resolve({}, "models/user"), "no baseUrl, no import of the project")


if __name__ == "__main__":
    unittest.main()
