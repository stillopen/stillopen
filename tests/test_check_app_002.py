import unittest

import _path  # noqa: F401
from checks import app_002
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where

MIGRATION = ("supabase/migrations/20260101000000_init.sql",
             "create table public.profiles (id uuid primary key, display_name text, plan text);\n"
             "create table public.posts (id uuid primary key, user_id uuid, title text);\n"
             "create table public.notes (id uuid primary key, body text);\n")
ROUTE = "app/api/profile/route.ts"
NEXT = ('import { supabaseAdmin } from "@/lib/supabaseAdmin";\n'
        "export async function PATCH(req: Request) {\n"
        "  const user = await getUser(req);\n"
        "%s"
        "  return Response.json({ ok: true });\n}\n")


def route(body):
    return {MIGRATION[0]: MIGRATION[1], ROUTE: NEXT % body}


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(app_002, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("services/billing/app/profile.py", 12)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "PATCH /profile (services/billing/app/profile.py) writes the request body "
                                            "(changes) to profiles, so a user can set plan.")
        self.assertEqual(found["severity"], "high")

    def test_fixed_app(self):
        self.assertEqual(run_check(app_002, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class NextTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(app_002, root)

    def test_whole_bodies(self):
        cases = {
            "body": "  const body = await req.json();\n"
                    '  await supabaseAdmin.from("profiles").update(body).eq("id", user.id);\n',
            "spread": "  const body = await req.json();\n"
                      '  await supabaseAdmin.from("profiles").update({ ...body, id: user.id }).eq("id", user.id);\n',
            "array": "  const body = await req.json();\n"
                     '  await supabaseAdmin.from("profiles").insert([body]);\n',
            "rest": "  const { id, ...rest } = await req.json();\n"
                    '  await supabaseAdmin.from("profiles").update(rest).eq("id", id);\n',
        }
        for name, body in cases.items():
            with self.subTest(name):
                found = self.check(route(body))["findings"]
                self.assertEqual([(f["severity"], f["files"][0]["line"]) for f in found], [("high", 5)])

    def test_picked_parsed_or_harmless(self):
        cases = {
            "picked": "  const body = await req.json();\n"
                      '  await supabaseAdmin.from("profiles").update({ display_name: body.display_name })'
                      '.eq("id", user.id);\n',
            "parsed": "  const data = ProfileSchema.parse(await req.json());\n"
                      '  await supabaseAdmin.from("profiles").update(data).eq("id", user.id);\n',
            "plain_table": "  const body = await req.json();\n  await supabaseAdmin.from(\"notes\").insert(body);\n",
            "unknown_table": "  const body = await req.json();\n  await supabaseAdmin.from(\"events\").insert(body);\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(route(body))["outcome"], "passed")

    def test_owner_columns_are_medium(self):
        found = self.check(route("  const body = await req.json();\n"
                                 '  await supabaseAdmin.from("posts").insert(body);\n'))["findings"][0]
        self.assertEqual(found["severity"], "medium")
        self.assertEqual(found["headline"], "Users can set fields they should not, such as who owns a record")

    def test_prisma_and_express(self):
        schema = ("prisma/schema.prisma", "model User {\n  id    String @id\n  name  String\n  role  String\n}\n")
        prisma = ('import { prisma } from "@/lib/prisma";\nexport async function PATCH(req: Request) {\n'
                  "  const body = await req.json();\n"
                  "  await prisma.user.update({ where: { id: body.id }, data: body });\n"
                  "  return Response.json({});\n}\n")
        self.assertEqual(where(self.check({schema[0]: schema[1], ROUTE: prisma})), [(ROUTE, 4)])
        express = ('const express = require("express");\nconst app = express();\n'
                   'app.patch("/profile", async (req, res) => {\n'
                   '  await supabaseAdmin.from("profiles").update(req.body).eq("id", req.user.id);\n'
                   "  res.json({});\n});\n")
        self.assertEqual(where(self.check({MIGRATION[0]: MIGRATION[1], "server.js": express})), [("server.js", 4)])


class PythonTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(app_002, root)

    def test_python_bodies(self):
        head = ("from fastapi import APIRouter, Body, Depends, Request\nfrom pydantic import BaseModel\n"
                "router = APIRouter()\n_client = create_client(URL, 'SUPABASE_SERVICE_ROLE_KEY')\n\n\n"
                "class Changes(BaseModel):\n    display_name: str\n%s\n\n")
        dict_body = head % "" + ("@router.patch('/profile')\ndef update(changes: dict = Body(...)):\n"
                                 "    _client.table('profiles').update(changes).eq('id', 'x').execute()\n")
        self.assertEqual(where(self.check({MIGRATION[0]: MIGRATION[1], "app/p.py": dict_body})), [("app/p.py", 13)])
        raw = head % "" + ("@router.patch('/profile')\nasync def update(request: Request):\n"
                           "    data = await request.json()\n"
                           "    _client.table('profiles').update({**data}).eq('id', 'x').execute()\n")
        self.assertEqual(where(self.check({MIGRATION[0]: MIGRATION[1], "app/p.py": raw})), [("app/p.py", 14)])
        model = head % "    plan: str = 'free'" + ("@router.patch('/profile')\ndef update(changes: Changes):\n"
                                                    "    _client.table('profiles').update(changes.model_dump())"
                                                    ".eq('id', 'x').execute()\n")
        found = self.check({MIGRATION[0]: MIGRATION[1], "app/p.py": model})["findings"][0]
        self.assertIn("the Changes model, which accepts plan", found["actually"])
        safe = head % "" + ("@router.patch('/profile')\ndef update(changes: Changes):\n"
                            "    _client.table('profiles').update(changes.model_dump()).eq('id', 'x').execute()\n")
        self.assertEqual(self.check({MIGRATION[0]: MIGRATION[1], "app/p.py": safe})["outcome"], "passed")

    def test_sqlalchemy_model(self):
        models = ("from sqlalchemy import Column, String\n\n\nclass Account(Base):\n"
                  "    id = Column(String, primary_key=True)\n    role = Column(String)\n")
        route = ("from fastapi import APIRouter, Request\nfrom .models import Account\nrouter = APIRouter()\n\n\n"
                 "@router.post('/accounts')\nasync def create(request: Request):\n    data = await request.json()\n"
                 "    db.add(Account(**data))\n")
        self.assertEqual(where(self.check({"app/models.py": models, "app/routes.py": route})), [("app/routes.py", 9)])


class ReviewTest(unittest.TestCase):
    """Cases from the stage 2f review."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(app_002, root)

    def test_server_values_after_the_spread(self):
        cases = {
            "profile": "  const body = await req.json();\n"
                       '  await supabaseAdmin.from("profiles").update({ ...body, plan: user.plan }).eq("id", user.id);\n',
            "owner": "  const body = await req.json();\n"
                     '  await supabaseAdmin.from("posts").insert({ ...body, user_id: user.id });\n',
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(route(body))["outcome"], "passed")
        before = "  const body = await req.json();\n" \
                 '  await supabaseAdmin.from("profiles").update({ plan: "free", ...body }).eq("id", user.id);\n'
        self.assertEqual(self.check(route(before))["outcome"], "failed")
        schema = ("prisma/schema.prisma", "model Post {\n  id       String @id\n  title    String\n  authorId String\n}\n")
        prisma = ('import { prisma } from "@/lib/prisma";\nexport async function POST(req: Request) {\n'
                  "  const body = await req.json();\n"
                  "  await prisma.post.create({ data: { ...body, authorId: session.user.id } });\n"
                  "  return Response.json({});\n}\n")
        self.assertEqual(self.check({schema[0]: schema[1], ROUTE: prisma})["outcome"], "passed")
        python = ("from fastapi import APIRouter, Request\nrouter = APIRouter()\n"
                  "_client = create_client(URL, 'SUPABASE_SERVICE_ROLE_KEY')\n\n\n@router.patch('/profile')\n"
                  "async def update(request: Request):\n    body = await request.json()\n"
                  "    _client.table('profiles').update({**body, 'plan': 'free'}).eq('id', 'x').execute()\n")
        self.assertEqual(self.check({MIGRATION[0]: MIGRATION[1], "app/p.py": python})["outcome"], "passed")

    def test_more_body_shapes(self):
        express = ('const express = require("express");\nconst app = express();\n'
                   'app.post("/posts", async (req, res) => {\n'
                   '  await supabaseAdmin.from("posts").insert({ ...req.body });\n  res.json({});\n});\n')
        self.assertEqual(where(self.check({MIGRATION[0]: MIGRATION[1], "server.js": express})), [("server.js", 4)])
        copied = ("  const body = await req.json();\n  const changes = { ...body, updated_at: new Date() };\n"
                  '  await supabaseAdmin.from("profiles").update(changes).eq("id", user.id);\n')
        self.assertEqual(self.check(route(copied))["outcome"], "failed")
        model = ("from fastapi import APIRouter\nfrom pydantic import BaseModel\nrouter = APIRouter()\n"
                 "_client = create_client(URL, 'SUPABASE_SERVICE_ROLE_KEY')\n\n\nclass Changes(BaseModel):\n"
                 "    display_name: str\n    plan: str = 'free'\n\n\n@router.patch('/profile')\n"
                 "def update(changes: Changes):\n%s")
        dumped = model % ("    data = changes.model_dump(exclude_unset=True)\n"
                          "    _client.table('profiles').update(data).eq('id', 'x').execute()\n")
        self.assertEqual(self.check({MIGRATION[0]: MIGRATION[1], "app/p.py": dumped})["outcome"], "failed")
        excluded = model % ("    _client.table('profiles').update(changes.model_dump(exclude={'plan'}))"
                            ".eq('id', 'x').execute()\n")
        self.assertEqual(self.check({MIGRATION[0]: MIGRATION[1], "app/p.py": excluded})["outcome"], "passed")
        sqlmodel = ("from sqlmodel import SQLModel\n\n\nclass User(SQLModel, table=True):\n    id: int\n"
                    "    is_superuser: bool = False\n")
        create = ("from fastapi import APIRouter, Request\nfrom .models import User\nrouter = APIRouter()\n\n\n"
                  "@router.post('/users')\nasync def create(request: Request):\n    payload = await request.json()\n"
                  "    db.add(User(**payload))\n")
        self.assertEqual(where(self.check({"app/models.py": sqlmodel, "app/users.py": create})), [("app/users.py", 9)])

    def test_keys_taken_out_before_the_rest(self):
        """Reported: const { id, plan, role, ...changes } = await req.json(), then update(changes)."""
        migration = (MIGRATION[0], "create table public.profiles (id uuid primary key, display_name text, plan text, "
                                   "role text);\n")
        admin = ("lib/admin.ts", 'import { createClient } from "@supabase/supabase-js";\nexport const supabaseAdmin = '
                                 "createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, "
                                 "process.env.SUPABASE_SERVICE_ROLE_KEY!);\n")
        next_route = NEXT.replace("@/lib/supabaseAdmin", "@/lib/admin")
        update = '  await supabaseAdmin.from("profiles").update(%s).eq("id", user.id);\n'

        def outcome(body):
            files = {migration[0]: migration[1], admin[0]: admin[1], ROUTE: next_route % body}
            return self.check(files)

        cases = {
            "the reported case": ("  const { id, plan, role, ...changes } = await req.json();\n" + update % "changes",
                                  "passed"),
            "renamed keys": ("  const { plan: p, role: r, ...changes } = await req.json();\n" + update % "changes",
                             "passed"),
            "the rest of a stored body": ("  const body = await req.json();\n  const { plan, role, ...changes } = body;\n"
                                          + update % "changes", "passed"),
            "the rest spread again": ("  const { plan, role, ...changes } = await req.json();\n"
                                      + update % "{ ...changes, updated_at: new Date() }", "passed"),
            "role left in": ("  const { id, plan, ...changes } = await req.json();\n" + update % "changes", "failed"),
            "the body itself": ("  const body = await req.json();\n  const { plan, role, ...changes } = body;\n"
                                + update % "body", "failed"),
        }
        for name, (body, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(outcome(body)["outcome"], expected)
        found = outcome(cases["role left in"][0])["findings"][0]
        self.assertTrue(found["actually"].endswith("so a user can set role."), found["actually"])

    def test_model_dump_include(self):
        model = ("from fastapi import APIRouter\nfrom pydantic import BaseModel\nrouter = APIRouter()\n"
                 "_client = create_client(URL, 'SUPABASE_SERVICE_ROLE_KEY')\n\n\nclass Changes(BaseModel):\n"
                 "    display_name: str\n    plan: str = 'free'\n\n\n@router.patch('/profile')\n"
                 "def update(changes: Changes):\n%s")
        update = "    _client.table('profiles').update(%s).eq('id', 'x').execute()\n"
        cases = {
            "include": (update % "changes.model_dump(include={'display_name'})", "passed"),
            "include held in a name": ("    data = changes.dict(include={'display_name'})\n" + update % "data",
                                       "passed"),
            "include with the paid field": (update % "changes.model_dump(include={'display_name', 'plan'})", "failed"),
            "include from a name": ("    fields = {'display_name'}\n" + update % "changes.model_dump(include=fields)",
                                    "failed"),
        }
        for name, (body, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({MIGRATION[0]: MIGRATION[1], "app/p.py": model % body})["outcome"],
                                 expected)

    def test_row_security_clients_and_admin_routes(self):
        rls = ('import { createClient } from "@/utils/supabase/server";\nexport async function PATCH(req: Request) {\n'
               "  const supabase = await createClient();\n  const body = await req.json();\n"
               '  await supabase.from("profiles").update(body);\n  return Response.json({});\n}\n')
        self.assertEqual(self.check({MIGRATION[0]: MIGRATION[1], ROUTE: rls})["outcome"], "passed")
        admin = (NEXT % ("  await requireAdmin(req);\n  const body = await req.json();\n"
                         '  await supabaseAdmin.from("profiles").update(body).eq("id", "x");\n'))
        self.assertEqual(self.check({MIGRATION[0]: MIGRATION[1], ROUTE: admin})["outcome"], "passed")

    def test_headline_by_column_kind(self):
        schema = ("prisma/schema.prisma", "model Customer {\n  id               String @id\n  name             String\n"
                  "  stripeCustomerId String\n}\n")
        prisma = ('import { prisma } from "@/lib/prisma";\nexport async function POST(req: Request) {\n'
                  "  const body = await req.json();\n  await prisma.customer.update({ where: { id: 'x' }, data: body });\n"
                  "  return Response.json({});\n}\n")
        found = self.check({schema[0]: schema[1], ROUTE: prisma})["findings"][0]
        self.assertEqual((found["headline"], found["severity"]),
                         ("Users can set fields that only the server should set", "medium"))
        self.assertIn("stripeCustomerId", found["risk"])


if __name__ == "__main__":
    unittest.main()
