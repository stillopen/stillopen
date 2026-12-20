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

    def test_an_id_a_lookup_confirmed_is_the_users_own(self):
        """devtrack's shape: the row is looked up by the visitor's id and the user's own, the route stops when none is
        found, and a later query by that id alone reads the same row."""
        route = ('import { getUser } from "@/lib/auth";\nimport { supabaseAdmin } from "@/lib/supabaseAdmin";\n'
                 "export async function POST(req: Request, { params }: { params: { id: string } }) {\n"
                 "  const user = await getUser(req);\n  const { id } = params;\n"
                 '  const { data: found, error } = await supabaseAdmin\n    .from("subscriptions")\n    .select("id")\n'
                 '    .eq("id", id)\n    .eq("user_id", user.id)\n    .single();\n'
                 '  if (!found) {\n    return Response.json({ error: "Not found" }, { status: 404 });\n  }\n'
                 '  const { data } = await supabaseAdmin.from("subscriptions").select("status").eq("id", id).single();\n'
                 "  return Response.json({ data });\n}\n")
        self.assertEqual(self.check(project(route))["outcome"], "passed")
        for name, changed, places in (
                ("never checked", route.replace('  if (!found) {\n    return Response.json({ error: "Not found" }, '
                                                "{ status: 404 });\n  }\n", ""), [(ROUTE, 12)]),
                ("checked without leaving", route.replace("    return Response.json", "    console.warn(1);\n    "
                                                                                       "Response.json"), [(ROUTE, 16)]),
                ("not looked up by the user", route.replace('    .eq("user_id", user.id)\n', ""),
                 [(ROUTE, 7), (ROUTE, 14)]),
                ("the whole result kept", route.replace("{ data: found, error }", "found"), [(ROUTE, 15)])):
            with self.subTest(name):
                self.assertEqual(where(self.check(project(changed))), places)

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
            "helper": 'import { assertOwner } from "@/lib/guards";\n' + next_route(after="  assertOwner(data, user);\n"),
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


class PrismaRelationTest(unittest.TestCase):
    """The review of Prisma's where clause: relation filters, AND and OR, read as Prisma reads them."""

    SCHEMA = ("model Project {\n  id        String   @id\n  name      String\n  published Boolean\n"
              "  ownerId   String\n  teamId    String\n"
              "  owner     User     @relation(fields: [ownerId], references: [id])\n"
              "  team      Team     @relation(fields: [teamId], references: [id])\n  members   Member[]\n}\n"
              "model Member {\n  id        String  @id\n  userId    String\n  projectId String\n"
              "  user      User    @relation(fields: [userId], references: [id])\n}\n"
              "model Team {\n  id      String       @id\n  members TeamMember[]\n}\n"
              "model TeamMember {\n  id     String @id\n  userId String\n  teamId String\n}\n"
              "model User {\n  id       String    @id\n  email    String\n  projects Project[]\n}\n")
    ROUTE = ('import { prisma } from "@/lib/prisma";\nimport { auth } from "@/auth";\n'
             "export async function GET(req: Request, { params }: { params: { id: string } }) {\n"
             "  const session = await auth();\n  const id = params.id;\n"
             "  const project = await prisma.project.findFirst({ where: %s });\n"
             "  return Response.json(project);\n}\n")
    ME = "session.user.id"

    def check(self, where_clause):
        files = {"prisma/schema.prisma": self.SCHEMA, "app/api/projects/[id]/route.ts": self.ROUTE % where_clause}
        with TempProject(files) as root:
            return run_check(pw_011, root)

    def test_the_reported_filters_pass(self):
        for clause in ("{ id, members: { some: { userId: %s } } }" % self.ME,
                       "{ id, owner: { id: %s } }" % self.ME,
                       "{ AND: [{ id }, { ownerId: %s }] }" % self.ME):
            with self.subTest(clause):
                self.assertEqual(self.check(clause)["outcome"], "passed")
        found = self.check("{ AND: [{ id }, { name: 'x' }] }")["findings"][0]
        self.assertIn("reads a row of project by id through Prisma", found["actually"], "not by AND")

    def test_a_team_the_route_confirmed_is_the_users_own(self):
        """papermark's shape: one pages-router handler, a PATCH branch that looks the team up with the user as a member
        and stops when none is found, then acts on a record by id and that team; and a PUT branch that does not."""
        schema = (self.SCHEMA + "model Agreement {\n  id     String @id\n  teamId String\n"
                  "  team   Team   @relation(fields: [teamId], references: [id])\n}\n")
        handler = ('import { prisma } from "@/lib/prisma";\nimport { getServerSession } from "next-auth/next";\n'
                   "export default async function handler(req, res) {\n"
                   "  const session = await getServerSession(req, res, authOptions);\n"
                   "  if (!session) return res.status(401).end();\n"
                   "  const userId = session.user.id;\n  const { teamId, agreementId } = req.query;\n"
                   '  if (req.method === "PATCH") {\n'
                   "    const team = await prisma.team.findUnique({ where: { id: teamId, members: { some: { userId } } } });\n"
                   "    if (!team) {\n      return res.status(401).end();\n    }\n"
                   "    const found = await prisma.agreement.findFirst({ where: { id: agreementId, teamId } });\n"
                   "    return res.json(found);\n"
                   '  } else if (req.method === "PUT") {\n'
                   "    await prisma.agreement.update({ where: { id: agreementId, teamId }, data: { deletedAt: new Date() } });\n"
                   "    return res.json({ ok: true });\n  }\n}\n")
        rel = "pages/api/teams/[teamId]/agreements/[agreementId].ts"
        with TempProject({"prisma/schema.prisma": schema, rel: handler}) as root:
            result = run_check(pw_011, root)
        self.assertEqual(where(result), [(rel, 16)], "the PATCH branch is covered; the PUT branch is not")
        self.assertIn("changes a row of agreement", result["findings"][0]["actually"])
        unchecked = handler.replace("    if (!team) {\n      return res.status(401).end();\n    }\n", "")
        with TempProject({"prisma/schema.prisma": schema, rel: unchecked}) as root:
            self.assertEqual(where(run_check(pw_011, root)), [(rel, 10), (rel, 13)],
                             "a lookup whose result is never checked vouches for nothing")

    def test_a_record_found_through_a_confirmed_team_is_the_users_own(self):
        """papermark's shape: the team is confirmed, then the document is looked up by its id and that team and the
        route stops when none is found, so the document's id is the user's own from there on: the update by id alone
        touches a document of the user's team."""
        schema = (self.SCHEMA + "model Document {\n  id     String @id\n  teamId String\n  pages  Int\n"
                  "  team   Team   @relation(fields: [teamId], references: [id])\n}\n")
        handler = ('import { prisma } from "@/lib/prisma";\nimport { getServerSession } from "next-auth/next";\n'
                   "export default async function handler(req, res) {\n"
                   "  const session = await getServerSession(req, res, authOptions);\n"
                   "  if (!session) return res.status(401).end();\n"
                   "  const userId = session.user.id;\n  const { teamId } = req.query;\n"
                   "  const { documentId, pages } = req.body;\n"
                   "  const team = await prisma.team.findUnique({ where: { id: teamId, members: { some: { userId } } } });\n"
                   "  if (!team) return res.status(401).end();\n"
                   "  const document = await prisma.document.findUnique({ where: { id: documentId, teamId } });\n"
                   "  if (!document) {\n    return res.status(404).end();\n  }\n"
                   "  await prisma.document.update({ where: { id: documentId }, data: { pages } });\n"
                   "  return res.json({ ok: true });\n}\n")
        rel = "pages/api/teams/[teamId]/documents/update.ts"
        with TempProject({"prisma/schema.prisma": schema, rel: handler}) as root:
            self.assertEqual(run_check(pw_011, root)["outcome"], "passed")
        for name, changed, places in (
                ("the document never checked", handler.replace("  if (!document) {\n    return res.status(404).end();\n"
                                                               "  }\n", ""), [(rel, 12)]),
                ("the team never checked", handler.replace("  if (!team) return res.status(401).end();\n", ""),
                 [(rel, 10), (rel, 14)]),
                ("the document not looked up by the team", handler.replace("{ id: documentId, teamId }",
                                                                           "{ id: documentId }"),
                 [(rel, 11), (rel, 15)])):
            with self.subTest(name):
                with TempProject({"prisma/schema.prisma": schema, rel: changed}) as root:
                    self.assertEqual(where(run_check(pw_011, root)), places)

    def test_relations_that_tie_the_row_to_the_user(self):
        for clause in ("{ id, owner: { is: { email: session.user.email } } }",
                       "{ id, members: { some: { user: { id: %s } } } }" % self.ME,
                       "{ id, team: { members: { some: { userId: %s } } } }" % self.ME,
                       "{ id, team: { id: session.user.teamId } }",
                       "{ AND: [{ id }, { members: { some: { userId: %s } } }] }" % self.ME,
                       "{ id, OR: [{ ownerId: %s }, { published: true }] }" % self.ME,
                       "{ id, OR: [{ ownerId: %s }, { members: { some: { userId: %s } } }] }" % (self.ME, self.ME),
                       "{ id, ownerId: { equals: %s } }" % self.ME,
                       "{ id_ownerId: { id: params.id, ownerId: %s } }" % self.ME):
            with self.subTest(clause):
                self.assertEqual(self.check(clause)["outcome"], "passed")

    def test_filters_that_tie_nothing(self):
        for clause in ("{ id, members: { every: { userId: %s } } }" % self.ME,     # an empty relation meets it
                       "{ id, members: { none: { userId: %s } } }" % self.ME,
                       "{ id, owner: { isNot: { id: %s } } }" % self.ME,
                       "{ id, NOT: { ownerId: %s } }" % self.ME,
                       "{ OR: [{ id }, { ownerId: %s }] }" % self.ME,
                       "{ id, OR: [{ ownerId: %s }, { name: 'x' }] }" % self.ME,
                       "{ id, ownerId: { not: %s } }" % self.ME,
                       "{ id, ownerId: undefined }",
                       "{ id_ownerId: { id: params.id, ownerId: params.owner } }",
                       "{ id, members: { some: { userId: params.userId } } }",
                       "{ id, members: { some: {} } }",
                       "{ id, owner: { id: params.ownerId } }"):
            with self.subTest(clause):
                self.assertEqual(self.check(clause)["outcome"], "failed")

    def test_owner_evidence_names_the_relation(self):
        files = {"prisma/schema.prisma": self.SCHEMA,
                 "app/api/projects/[id]/route.ts": self.ROUTE % ("{ id, members: { some: { userId: %s } } }" % self.ME)}
        with TempProject(files) as root:
            from lib import context
            ctx = context.Context(root)
            self.assertEqual(pw_011.owner_evidence(ctx, "app/api/projects/[id]/route.ts", 3, filters_only=True),
                             "filters prisma:project through members by a value the server holds")


if __name__ == "__main__":
    unittest.main()
