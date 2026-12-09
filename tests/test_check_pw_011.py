import unittest

import _path  # noqa: F401
from checks import pw_011
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where

MIGRATION = ("supabase/migrations/20260101000000_init.sql",
             "create table public.subscriptions (\n  id text primary key,\n  user_id uuid references auth.users (id),\n"
             "  status text\n);\ncreate table public.posts (\n  id uuid primary key,\n  title text\n);\n")
ADMIN = ("lib/supabaseAdmin.ts", 'import { createClient } from "@supabase/supabase-js";\n'
         "export const supabaseAdmin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, "
         "process.env.SUPABASE_SERVICE_ROLE_KEY!);\n")
ROUTE = "app/api/subscriptions/[id]/route.ts"
NEXT = ('import { getUser } from "@/lib/auth";\nimport { supabaseAdmin } from "@/lib/supabaseAdmin";\n'
        "export async function %s(req: Request, { params }: { params: { id: string } }) {\n"
        "  const user = await getUser(req);\n"
        '  const { data } = await supabaseAdmin.from("%s").%s.eq("id", params.id)%s.single();\n'
        "%s"
        "  return Response.json({ data });\n}\n")


def next_route(method="GET", table="subscriptions", action='select("*")', extra="", after=""):
    return NEXT % (method, table, action, extra, after)


def project(source, *more):
    files = dict([MIGRATION, ADMIN] + list(more))
    files[ROUTE] = source
    return files


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(pw_011, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("app/api/billing/subscriptions/[id]/route.ts", 11)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "GET /api/billing/subscriptions/[id] (app/api/billing/subscriptions/[id]/"
                                            "route.ts) reads a row of subscriptions by id through supabaseAdmin, with "
                                            "no check that it belongs to the signed-in user.")
        self.assertEqual([step["kind"] for step in found["trace"]], ["entry", "flaw", "missing", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(pw_011, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class SupabaseTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(pw_011, root)

    def test_reads_changes_and_deletes_by_the_visitors_id(self):
        self.assertEqual(where(self.check(project(next_route()))), [(ROUTE, 5)])
        cases = {
            "change": ("PATCH", 'update({ status: "canceled" })', "Signed-in users can change other people's records "
                                                                  "by changing the id"),
            "delete": ("DELETE", "delete()", "Signed-in users can delete other people's records by changing the id"),
        }
        for name, (method, action, headline) in cases.items():
            with self.subTest(name):
                found = self.check(project(next_route(method, action=action)))["findings"][0]
                self.assertEqual(found["headline"], headline)

    def test_owner_checked_or_not_needed(self):
        cases = {
            "owner_filter": project(next_route(extra='.eq("user_id", user.id)')),
            "owner_compared": project(next_route(after="  if (data?.user_id !== user.id) return new Response(null, "
                                                       "{ status: 404 });\n")),
            "no_owner_column": project(next_route(table="posts")),
            "own_id": project(next_route().replace('.eq("id", params.id)', '.eq("id", user.id)')),
            "no_user": project(next_route().replace("  const user = await getUser(req);\n", "")),
            "row_security_client": project(next_route().replace("supabaseAdmin", "supabase").replace(
                'import { supabase } from "@/lib/supabaseAdmin";', 'import { supabase } from "@/lib/supabase";')),
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(files)["outcome"], "passed")

    def test_service_key_clients_by_how_they_are_built(self):
        client = ('import { createClient } from "@supabase/supabase-js";\n'
                  "export const db = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SECRET_KEY!);\n")
        source = next_route().replace("supabaseAdmin", "db").replace('"@/lib/db"', '"@/lib/db"')
        self.assertEqual(self.check(project(source, ("lib/db.ts", client)))["outcome"], "failed")

    def test_fastapi_and_express(self):
        db = ("app/db.py", "import os\nfrom supabase import create_client\n"
                           "_client = create_client(os.environ['SUPABASE_URL'], os.environ['SUPABASE_SERVICE_ROLE_KEY'])\n")
        route = ("from fastapi import APIRouter, Depends\nfrom .db import _client\nrouter = APIRouter()\n\n\n"
                 "@router.get('/subscriptions/{sub_id}')\ndef read(sub_id: str, user=Depends(current_user)):\n"
                 "    return _client.table('subscriptions').select('*').eq('id', sub_id)%s.execute().data\n")
        files = {MIGRATION[0]: MIGRATION[1], db[0]: db[1], "app/subs.py": route % ""}
        self.assertEqual(where(self.check(files)), [("app/subs.py", 8)])
        files["app/subs.py"] = route % ".eq('user_id', user.id)"
        self.assertEqual(self.check(files)["outcome"], "passed")
        express = ('const express = require("express");\nconst { supabaseAdmin } = require("./admin");\n'
                   "const router = express.Router();\n"
                   'router.get("/subs/:id", requireUser, async (req, res) => {\n'
                   '  const { data } = await supabaseAdmin.from("subscriptions").select().eq("id", req.params.id);\n'
                   "  res.json(data);\n});\n")
        self.assertEqual(where(self.check({MIGRATION[0]: MIGRATION[1], "server.js": express})), [("server.js", 5)])


class PrismaTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(pw_011, root)

    def test_prisma(self):
        schema = ("prisma/schema.prisma", "model Invoice {\n  id     String @id\n  userId String\n  total  Int\n}\n")
        route = ('import { prisma } from "@/lib/prisma";\nimport { auth } from "@/auth";\n'
                 "export async function GET(req: Request, { params }: { params: { id: string } }) {\n"
                 "  const session = await auth();\n"
                 "  const invoice = await prisma.invoice.%s({ where: { id: params.id%s } });\n"
                 "  return Response.json(invoice);\n}\n")
        files = {schema[0]: schema[1], "app/api/invoices/[id]/route.ts": route % ("findUnique", "")}
        self.assertEqual(where(self.check(files)), [("app/api/invoices/[id]/route.ts", 5)])
        files["app/api/invoices/[id]/route.ts"] = route % ("findFirst", ", userId: session.user.id")
        self.assertEqual(self.check(files)["outcome"], "passed")


class ReviewTest(unittest.TestCase):
    """Cases from the stage 2f review."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(pw_011, root)

    def test_express_handler_in_another_file(self):
        routes = ('const express = require("express");\nconst { getDocument } = require("./controllers/documents");\n'
                  'const router = express.Router();\nrouter.get("/documents/:id", requireAuth, getDocument);\n'
                  "module.exports = router;\n")
        controller = ('const { supabaseAdmin } = require("../admin");\n\n\n'
                      "async function getDocument(req, res) {\n"
                      '  const { data } = await supabaseAdmin.from("subscriptions").select().eq("id", req.params.id);\n'
                      "  res.json(data);\n}\nmodule.exports = { getDocument };\n")
        files = {MIGRATION[0]: MIGRATION[1], "server/routes.js": routes, "server/controllers/documents.js": controller}
        self.assertEqual(where(self.check(files)), [("server/controllers/documents.js", 5)])

    def test_owner_filter_from_the_visitor_does_not_count(self):
        source = next_route(extra='.eq("user_id", new URL(req.url).searchParams.get("userId"))')
        self.assertEqual(self.check(project(source))["outcome"], "failed")
        nested = next_route(extra='.eq("user_id", params.userId)')
        self.assertEqual(self.check(project(nested))["outcome"], "failed")

    def test_shared_secret_team_helper_and_admin(self):
        migration = MIGRATION[1] + ("create table public.docs (id uuid, author_id uuid, published boolean, token text, "
                                    "team_id uuid);\n")
        cases = {
            "published": next_route(table="docs", extra='.eq("published", true)'),
            "token": next_route(table="docs").replace('.eq("id", params.id)', '.eq("token", params.id)'),
            "team": next_route(table="docs", extra='.eq("team_id", member.team_id)'),
            "helper": next_route(after="  assertOwner(data, user);\n"),
            "admin": next_route().replace("const user = await getUser(req);", "const user = await requireAdmin(req);"),
        }
        guard = ("lib/guards.ts", "export function assertOwner(row, user) {\n"
                 '  if (row.user_id !== user.id) throw new Error("Not found");\n}\n')
        for name, source in cases.items():
            with self.subTest(name):
                files = {MIGRATION[0]: migration, ADMIN[0]: ADMIN[1], guard[0]: guard[1], ROUTE: source}
                self.assertEqual(self.check(files)["outcome"], "passed")

    def test_rls_clients_named_like_another_files_service_client(self):
        cron = ("app/api/cron/route.ts", 'import { createClient } from "@supabase/supabase-js";\n'
                "const supabase = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n")
        source = next_route().replace('import { supabaseAdmin } from "@/lib/supabaseAdmin";',
                                      'import { createClient } from "@/utils/supabase/server";\n'
                                      "const supabase = await createClient();").replace("supabaseAdmin.", "supabase.")
        self.assertEqual(self.check(project(source, cron))["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
