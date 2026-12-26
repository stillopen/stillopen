import unittest

import _path  # noqa: F401
from checks import app_003
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
from lib import context, handlers, migrations, routedata

ADMIN = ('import { createClient } from "@supabase/supabase-js";\n'
         "export const supabaseAdmin = createClient(process.env.SUPABASE_URL!, "
         "process.env.SUPABASE_SERVICE_ROLE_KEY!);\n")
NEXT = ('import { supabaseAdmin } from "@/lib/supabaseAdmin";\n'
        "export async function %s(req: Request) {\n"
        "%s"
        "  return Response.json({ ok: true });\n}\n")


def next_route(body, method="GET", extra=None):
    files = {"package.json": '{"dependencies": {"next": "15.0.0"}}\n', "lib/supabaseAdmin.ts": ADMIN,
             "app/api/thing/route.ts": NEXT % (method, body)}
    files.update(extra or {})
    return files


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(app_003, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("app/api/unsubscribe/route.ts", 7)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "GET /api/unsubscribe (app/api/unsubscribe/route.ts) changes data when it "
                                            "is opened: a Supabase update on profiles.")
        self.assertEqual((found["severity"], found["confidence"]), ("medium", "high"))

    def test_fixed_app(self):
        self.assertEqual(run_check(app_003, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class NextTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(app_003, root)

    def test_every_kind_of_change(self):
        cases = {
            "supabase update": ('  await supabaseAdmin.from("profiles").update({ seen: true }).eq("id", 1);\n',
                                "a Supabase update on profiles"),
            "supabase delete": ('  await supabaseAdmin.from("sessions").select().eq("id", 1).delete();\n',
                                "a Supabase delete on sessions"),
            "supabase insert": ('  await supabaseAdmin.from("visits").insert({ path: "/" });\n',
                                "a Supabase insert on visits"),
            "supabase upsert": ('  await supabaseAdmin.from("visits").upsert({ id: 1 });\n',
                                "a Supabase upsert on visits"),
            "rpc": ('  await supabaseAdmin.rpc("grant_pro", { id: 1 });\n',
                    "a Supabase call to grant_pro (its definition is not in the migrations, so it may write)"),
            "prisma": ('  await prisma.user.deleteMany({ where: { stale: true } });\n', "a Prisma deleteMany on user"),
            "prisma update": ('  await prisma.post.update({ where: { id: 1 }, data: { views: 2 } });\n',
                              "a Prisma update on post"),
            "raw sql": ("  await sql`DELETE FROM sessions WHERE id = ${1}`;\n", "an SQL DELETE"),
            "lowercase sql in a query call": ("  await pool.query('delete from sessions where id = $1', [1]);\n",
                                              "an SQL DELETE"),
            "stripe": ('  await stripe.refunds.create({ payment_intent: "pi_1" });\n',
                       "a Stripe call (stripe.refunds.create)"),
            "stripe cancel": ('  await stripe.subscriptions.cancel("sub_1");\n',
                              "a Stripe call (stripe.subscriptions.cancel)"),
            "resend": ('  await resend.emails.send({ to: "a@example.com" });\n', "an email sent with Resend"),
            "sendgrid": ("  await sgMail.send({});\n", "an email sent with SendGrid"),
            "nodemailer": ("  await transporter.sendMail({});\n", "an email sent with Nodemailer"),
            "postmark": ("  await postmark.sendEmail({});\n", "an email sent with Postmark"),
        }
        for name, (body, what) in cases.items():
            with self.subTest(name):
                found = self.check(next_route(body))["findings"]
                self.assertEqual([(f["files"][0]["path"], f["files"][0]["line"]) for f in found],
                                 [("app/api/thing/route.ts", 3)])
                self.assertTrue(found[0]["actually"].endswith(": %s." % what), found[0]["actually"])
                self.assertEqual(found[0]["confidence"], "high")

    def test_a_database_function_by_its_body(self):
        """Regression: a GET route that calls database functions whose bodies only SELECT. A function whose
        definition the migrations hold counts only when its body writes, and the finding says which applied."""
        functions = ("create function public.admin_counts() returns json language sql security definer as $$\n"
                     "  select json_build_object('rows', count(*)) from public.reports;\n$$;\n"
                     "create function public.admin_lock(x uuid) returns void language plpgsql as $f$\n"
                     "declare v int;\nbegin\n  select 1 into v from public.reports where id = x for update;\n"
                     "  -- update public.reports set seen = true;\nend;\n$f$;\n"
                     "create function public.touch_report(x uuid) returns void language plpgsql as $$\n"
                     "begin\n  update public.reports set reviewed = true where id = x;\nend;\n$$;\n"
                     "create function public.audit(x uuid) returns void language plpgsql as $$\n"
                     "begin\n  perform public.touch_report(x);\nend;\n$$;\n"
                     "create function public.next_number() returns bigint language sql as $$ "
                     "select nextval('public.numbers') $$;\n"
                     "create function public.run_dynamic(q text) returns void language plpgsql as $$\n"
                     "begin execute q; end; $$;\n")
        migration = {"supabase/migrations/20260101000000_functions.sql": functions}
        for called, what in (("admin_counts", None), ("admin_lock", None),
                             ("touch_report", ", whose body runs an UPDATE"),
                             ("audit", ", whose body calls public.touch_report, whose body runs an UPDATE"),
                             ("next_number", ", whose body runs nextval (a sequence moves on)"),
                             ("run_dynamic", ", whose body runs an EXECUTE of dynamic SQL, which may write"),
                             ("not_there", " (its definition is not in the migrations, so it may write)")):
            with self.subTest(called):
                found = self.check(next_route('  await supabaseAdmin.rpc("%s");\n' % called, extra=migration))
                if what is None:
                    self.assertEqual((found["outcome"], found["findings"]), ("passed", []))
                else:
                    self.assertEqual(found["findings"][0]["actually"],
                                     "GET /api/thing (app/api/thing/route.ts) changes data when it is opened: a "
                                     "Supabase call to %s%s." % (called, what))

    def test_a_change_one_step_in(self):
        helper = {"lib/track.ts": 'import { supabaseAdmin } from "./supabaseAdmin";\n'
                                  "export async function track(path: string) {\n"
                                  '  await supabaseAdmin.from("visits").insert({ path });\n}\n'}
        files = next_route('  await track("/");\n', extra=helper)
        files["app/api/thing/route.ts"] = 'import { track } from "@/lib/track";\n' + files["app/api/thing/route.ts"]
        found = self.check(files)["findings"]
        self.assertEqual([(f["files"][0]["path"], f["files"][0]["line"], f["confidence"]) for f in found],
                         [("lib/track.ts", 3, "medium")])
        self.assertEqual(found[0]["trace"][1]["text"], "It calls track, which makes a Supabase insert on visits")
        same_name = dict(files, **{"app/api/thing/route.ts": NEXT % ("GET", '  await track("/");\n')})
        self.assertEqual(self.check(same_name)["outcome"], "passed", "a function it cannot reach does not count")

    def test_near_misses(self):
        cases = {
            "reads": '  const { data } = await supabaseAdmin.from("profiles").select("*").eq("id", 1);\n',
            "logs": '  console.log("deleted the stale rows");\n  logger.info("DELETE FROM sessions");\n'
                    '  log.warn("UPDATE users SET seen = 1");\n',
            "other deletes": '  const seen = new Map();\n  seen.delete("a");\n  url.searchParams.delete("b");\n'
                             '  hash.update("c");\n  headers.delete("d");\n',
            "comment and string": '  // await supabaseAdmin.from("profiles").delete();\n'
                                  "  const text = 'supabaseAdmin.from(\"profiles\").delete()';\n",
            "stripe reads": '  await stripe.customers.retrieve("cus_1");\n  await stripe.prices.list();\n',
            "a project helper that reads": "  await load();\n",
        }
        helper = {"lib/load.ts": 'import { supabaseAdmin } from "./supabaseAdmin";\nexport async function load() {\n'
                                 '  return supabaseAdmin.from("profiles").select("*");\n}\n'}
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(next_route(body, extra=helper))["outcome"], "passed")

    def test_other_methods_may_change_data(self):
        body = '  await supabaseAdmin.from("profiles").update({ seen: true }).eq("id", 1);\n'
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            with self.subTest(method):
                self.assertEqual(self.check(next_route(body, method))["outcome"], "passed")


TOUCH = ("create function public.touch_report(x uuid) returns void language plpgsql as $$\n"
         "begin\n  update public.reports set seen = now() where id = x;\nend;\n$$;\n")


def plpgsql(body, name="f", returns="void"):
    return "create function public.%s(x uuid) returns %s language plpgsql as $$\n%s\n$$;\n" % (name, returns, body)


def sql(body, name="f", returns="int"):
    return "create function public.%s() returns %s language sql as $$ %s $$;\n" % (name, returns, body)


def chain(names, first="f"):
    """f calls the first of names, which calls the next, and so on; the last is left to the caller to define."""
    out, caller = [], first
    for name in names:
        out.append(sql("select public.%s()" % name, name=caller))
        caller = name
    return "".join(out[1:] + out[:1])


class RpcWritesTest(unittest.TestCase):
    """From review: a function counted as only reading whenever no write word was in its body, so a call of another
    function, a CALL, setval, a REFRESH, pg_net, an overload or a BEGIN ATOMIC body cut at its first semicolon read
    as reads. A function only reads on positive evidence now (routedata.rpc_writes)."""

    def writes(self, text, called="f"):
        files = {"package.json": "{}\n", "supabase/migrations/20260101000000_f.sql": text}
        with TempProject(files) as root:
            return routedata.rpc_writes(context.Context(root), called)

    def test_what_may_write(self):
        calls_touch = "calls public.touch_report, whose body runs an UPDATE"
        cases = {
            "select other_fn()": (TOUCH + sql("select public.touch_report(x)", returns="void"), calls_touch),
            "assign := other_fn()": (TOUCH + plpgsql("declare v void;\nbegin\n  v := public.touch_report(x);\nend;"),
                                     calls_touch),
            "a call in a condition": (TOUCH + plpgsql("begin if public.touch_report(x) is null then null; end if; end;"),
                                      calls_touch),
            "a call in a declared value": (TOUCH + plpgsql("declare v void := public.touch_report(x);\nbegin\n"
                                                           "  return;\nend;"), calls_touch),
            "perform * from other_fn()": (TOUCH + plpgsql("begin\n  perform * from public.touch_report(x);\nend;"),
                                          calls_touch),
            "begin atomic split at ;": ("create function public.f(x uuid) returns void language sql begin atomic\n"
                                        "  select 1;\n  update public.reports set seen = true where id = x;\nend;\n",
                                        "runs an UPDATE"),
            "begin atomic, a CASE before its write": ("create function public.f() returns void language sql begin "
                                                      "atomic\n  select case when true then 1 end;\n"
                                                      "  delete from public.reports;\nend;\n", "runs a DELETE"),
            "overload, reader defined last": ("create function public.f(x int) returns void language sql as $$ "
                                              "delete from public.reports $$;\n"
                                              "create function public.f(x text) returns int language sql as $$ "
                                              "select 1 $$;\n", "runs a DELETE (as f(x int), one of 2 definitions)"),
            "call procedure": ("create function public.f() returns void language plpgsql as $$ begin "
                               "call public.purge(); end; $$;\n", "runs a CALL of a procedure, which may write"),
            "setval": (sql("select setval('public.numbers', 1)"), "runs setval (a sequence moves on)"),
            "refresh matview": ("create function public.f() returns void language plpgsql as $$ begin "
                                "refresh materialized view public.stats; end; $$;\n", "runs a REFRESH"),
            "pg_net http_post": (sql("select net.http_post('https://x.example/hook')", returns="bigint"),
                                 "calls net.http_post, which is not a read-only built-in, so it may write"),
            "dblink": (sql("select a from dblink('db', 'select 1') as t(a int)"),
                       "calls dblink, which is not a read-only built-in, so it may write"),
            "$$ in a leading comment": ("-- bodies below use $$ quoting\n"
                                        "create function public.f() returns void language plpgsql as $$\n"
                                        "begin delete from public.reports; end;\n$$;\n", "runs a DELETE"),
            "execute format": ("create function public.f() returns void language plpgsql as $$ begin "
                               "execute format('update %I set x = 1', 't'); end; $$;\n",
                               "runs an EXECUTE of dynamic SQL, which may write"),
            "nested exception insert": ("create function public.f() returns void language plpgsql as $$ begin "
                                        "begin insert into public.t values (1); exception when others then null; "
                                        "end; end; $$;\n", "runs an INSERT"),
            "perform writer": (TOUCH + plpgsql("begin perform public.touch_report(x); end;"), calls_touch),
            "perform of a function not defined": (plpgsql("begin perform public.elsewhere(x); end;"),
                                                  "calls public.elsewhere, which is not a read-only built-in, so it "
                                                  "may write"),
            "a call aliased in a select list": (TOUCH + sql("select 1, public.touch_report(null) as done",
                                                            returns="void"), calls_touch),
            "redefined, writer last": (sql("select 1") + "create or replace function public.f() returns int "
                                       "language sql as $$ delete from public.t returning 1 $$;\n", "runs a DELETE"),
            "a data-changing WITH": (sql("with gone as (delete from public.t returning id) select count(*) from gone"),
                                     "runs a DELETE"),
            "select into a table": (sql("select * into public.copy from public.t", returns="void"),
                                    "runs a SELECT INTO, which makes a table"),
            "a loop": (plpgsql("declare r record;\nbegin\n  for r in select * from public.t loop\n    null;\n"
                               "  end loop;\nend;"),
                       "holds a statement it does not read as a read (one beginning FOR), so it may write"),
            "another language": ("create function public.f() returns int language plv8 as $$ return 1 $$;\n",
                                 "is written in plv8, which is not read here, so it may write"),
            "a lock": (plpgsql("begin lock table public.t; end;"), "runs a LOCK"),
            "nextval": (sql("select nextval('public.numbers')", returns="bigint"), "runs nextval (a sequence moves on)"),
            "a compiler option before a write": (plpgsql("#variable_conflict use_column\nbegin\n  update public.t "
                                                         "set seen = true where id = x;\nend;"), "runs an UPDATE"),
            "an option that is not one": (plpgsql("#variable_conflict anything\nbegin\n  return;\nend;"),
                                          "holds a statement it does not read as a read (one beginning #), so it "
                                          "may write"),
            "an option inside the block": (plpgsql("begin\n  #variable_conflict use_variable\n  return;\nend;"),
                                           "holds a statement it does not read as a read (one beginning #), so it "
                                           "may write"),
            "a storage call that is not a path helper": (sql("select storage.search('files', '')", returns="int"),
                                                         "calls storage.search, which is not a read-only built-in, "
                                                         "so it may write"),
        }
        for name, (text, what) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.writes(text), (what, True))

    def test_what_only_reads(self):
        reads = {
            "comment and string": "create function public.f() returns int language plpgsql as $$ begin -- update t\n"
                                  "  raise notice 'delete'; return 1; end; $$;\n",
            "a row lock": plpgsql("declare v int;\nbegin\n  select 1 into v from public.t where id = x for update;\n"
                                  "  select 1 into v from public.t where id = x for no key update;\nend;"),
            "blocks, conditions and assignments": plpgsql(
                "declare n int := 0; v text; t jsonb;\nbegin\n"
                "  if auth.uid() is null then raise exception 'sign in'; end if;\n"
                "  select count(*) into n from public.reports where owner = auth.uid();\n"
                "  case when n > 10 then v := 'many'; else v := coalesce(v, 'few'); end case;\n"
                "  <<inner>> begin n := n + 1; exception when others then null; end inner;\n"
                "  t[1] := to_jsonb(n); t := jsonb_build_object('n', n, 'v', v, 'at', now());\n"
                "  return n;\nend;", returns="int"),
            "SQL's own words and types": sql(
                "select coalesce(sum(amount)::numeric(12,2), 0), cast(now() as varchar(30)), "
                "row_number() over (partition by owner order by id) from public.t "
                "where exists (select 1 from public.u where u.id = t.owner) and owner = any(array[auth.uid()]) "
                "and pg_catalog.lower(name) in ('a', 'b')"),
            "a type with a size and an alias's columns": sql(
                "select embedding <-> '[1,2,3]'::vector(3), a from (values (1, 2)) as v(a, b), public.items"),
            "begin atomic": "create function public.f() returns int language sql begin atomic\n"
                            "  select case when true then 1 else 0 end;\n  select 2;\nend;\n",
            "a quoted body": "create function public.f() returns int language sql as 'select ''x''::text = ''y'' ';\n",
            "two readers": sql("select 1") + "create function public.f(x text) returns int language sql as $$ "
                                             "select length(x) $$;\n",
            # found on a real project: PL/pgSQL compiler options before the block are no statements (PostgreSQL
            # 41.11.1 and 41.5.3)
            "#variable_conflict": plpgsql("#variable_conflict use_variable\nbegin\n  return query select t.id from "
                                          "public.t where t.id = x;\nend;", returns="setof uuid"),
            "#print_strict_params and a declare": plpgsql("#print_strict_params on\n#option dump\ndeclare v int;\n"
                                                          "begin\n  select 1 into strict v from public.t;\nend;"),
            # Supabase Storage's path helpers only split the name
            "storage path helpers": sql("select exists (select 1 from public.files where id::text = "
                                        "(storage.foldername('a/b'))[1] and storage.filename('a/b') <> '' and "
                                        "storage.extension('a/b') = 'png')", returns="boolean"),
        }
        for name, text in reads.items():
            with self.subTest(name):
                self.assertEqual(self.writes(text), (None, True))
        self.assertEqual(self.writes("create function private.f() returns void language sql as $$ "
                                     "delete from t $$;\n"), (None, False), "another schema's: not found, may write")

    def test_the_functions_a_body_calls_are_read(self):
        """Found on a real project: a role lookup whose SQL body calls the project's own context function, which only
        reads, counted as may write on every route that checks a role. A function the migrations define is read like
        the one called, six deep at most (the one called counted); one being read already is read where it began."""
        reader = sql("select 1", name="context")
        cases = {
            "a reader": (reader + sql("select public.context()"), (None, True)),
            "unqualified": (reader + sql("select context()"), (None, True)),
            "two in": (sql("select 1", name="inner") + sql("select public.inner()", name="context")
                       + sql("select public.context()"), (None, True)),
            "a writer two in": (TOUCH + sql("select public.touch_report(null)", name="context", returns="void")
                                + sql("select public.context()", returns="void"),
                                ("calls public.context, whose body calls public.touch_report, whose body runs an "
                                 "UPDATE", True)),
            "a cycle": (sql("select public.f()", name="g") + sql("select public.g()"), (None, True)),
            "a cycle with a write": (sql("select public.f()", name="g") + plpgsql(
                "begin\n  if public.g() is null then delete from public.t; end if;\nend;"), ("runs a DELETE", True)),
            "not defined": (sql("select public.elsewhere()"),
                            ("calls public.elsewhere, which is not a read-only built-in, so it may write", True)),
            "six in": (chain("bcdeg") + sql("select 1", name="g"), (None, True)),
            "seven in": (chain("bcdegh") + sql("select 1", name="h"),
                         ("calls public.b, whose body calls public.c, whose body calls public.d, whose body calls "
                          "public.e, whose body calls public.g, whose body calls public.h, which is not a read-only "
                          "built-in, so it may write", True)),
        }
        for name, (text, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.writes(text), expected)

    def test_sql_that_only_reads(self):
        """Found on a real project: ordered-set aggregates, a CTE's column list, a check that a table exists and a
        byte read of a cipher text were taken for calls of functions that may write."""
        cases = {
            "within group": sql("select percentile_cont(0.5) within group (order by n) from public.t"),
            "a CTE's columns": sql("with levels(role, lvl) as (values ('viewer', 1), ('admin', 2)), "
                                   "other(a) as materialized (select 1) select max(lvl) from levels, other"),
            "to_regclass": plpgsql("begin\n  if to_regclass('public.sales') is null then return; end if;\nend;"),
            "get_byte": plpgsql("begin\n  if get_byte(x::text::bytea, 0) < 128 then return; end if;\nend;"),
            "perform of a reader": (sql("select 1", name="assert_actor") +
                                    plpgsql("begin\n  perform public.assert_actor();\n  return;\nend;")),
            "perform of a locking select": plpgsql("begin\n  perform 1 from public.t where id = x for update;\nend;"),
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self.writes(text), (None, True))

    def test_a_helper_read_once_is_used_where_it_fits(self):
        """A helper many functions call is read once; a chain deeper than six still stops at six."""
        helper = sql("select public.leaf()", name="helper") + sql("select 1", name="leaf")
        shallow = sql("select public.helper()", name="short")
        deep = chain("bcde") + sql("select public.helper()", name="e")
        files = {"package.json": "{}\n", "supabase/migrations/20260101000000_f.sql": helper + shallow + deep}
        with TempProject(files) as root:
            ctx = context.Context(root)
            self.assertEqual(routedata.rpc_writes(ctx, "short"), (None, True))
            self.assertEqual(routedata.rpc_writes(ctx, "f")[0],
                             "calls public.b, whose body calls public.c, whose body calls public.d, whose body calls "
                             "public.e, whose body calls public.helper, whose body calls public.leaf, which is not a "
                             "read-only built-in, so it may write")

    def test_a_begin_atomic_function_is_one_statement(self):
        """Its statements end in semicolons; the END that closes it ends it, CASE ... END counted."""
        text = ("create function public.f() returns int language sql begin atomic\n"
                "  select case when 1 = 1 then 1 end;\n  select 2;\nend;\n"
                "create table public.later (id int primary key);\n")
        with TempProject({"package.json": "{}\n", "supabase/migrations/20260101000000_f.sql": text}) as root:
            state = migrations.read(context.Context(root))
        self.assertIn(("public", "later"), state.tables)
        self.assertTrue(state.functions[("public", "f")].body.rstrip().endswith("end"))
        self.assertEqual(list(state.definitions[("public", "f")]), [""])


PAGES = {"package.json": '{"dependencies": {"next": "15.0.0", "stripe": "14.0.0"}}\n',
         "lib/prisma.ts": "import { PrismaClient } from '@prisma/client';\nexport const prisma = new PrismaClient();\n",
         "lib/stripe.ts": "import Stripe from 'stripe';\nexport const stripe = new Stripe(process.env.STRIPE_KEY!);\n"}


class RealWorldTest(unittest.TestCase):
    """False positives found on real projects, each with the shape that must still be reported."""

    def check(self, files):
        with TempProject(dict(PAGES, **files)) as root:
            return run_check(app_003, root)

    METHOD = ("import type { NextApiRequest, NextApiResponse } from 'next';\n"
              "import { prisma } from '@/lib/prisma';\n"
              "export default async function handler(req: NextApiRequest, res: NextApiResponse) {\n"
              "  const { method } = req;\n"
              "  switch (method) {\n"
              "    case 'GET':\n      return res.json(await prisma.user.findMany());\n"
              "    case 'PUT':\n      await handlePUT(req, res);\n      break;\n"
              "    default:\n      res.setHeader('Allow', 'GET, PUT');\n      res.status(405).end();\n"
              "  }\n}\n"
              "const handlePUT = async (req: NextApiRequest, res: NextApiResponse) => {\n"
              "  await prisma.user.update({ where: { id: 1 }, data: { name: 'x' } });\n"
              "  res.status(204).end();\n};\n")

    def test_a_switch_on_a_method_taken_out_of_the_request(self):
        """A pages-router handler that destructures the method and switches on it: the change is only for PUT."""
        self.assertEqual(self.check({"pages/api/password.ts": self.METHOD})["outcome"], "passed")
        forms = {
            "renamed": self.METHOD.replace("const { method } = req;", "const { method: verb, query } = req;")
                                  .replace("switch (method)", "switch (verb)"),
            "assigned": self.METHOD.replace("const { method } = req;", "const method = req.method;"),
            "an if": self.METHOD.replace("switch (method) {", "if (method === 'PUT') {\n    await handlePUT(req, res);"
                                         "\n    return;\n  }\n  switch (method) {"),
            "a guard": self.METHOD.replace("  switch (method) {", "  if (method !== 'PUT') {\n    return "
                                           "res.status(405).end();\n  }\n  await handlePUT(req, res);\n  switch "
                                           "(method) {"),
        }
        for name, route in forms.items():
            with self.subTest(name):
                self.assertEqual(self.check({"pages/api/password.ts": route})["outcome"], "passed")
        still = {
            "the GET case": self.METHOD.replace("case 'PUT':", "case 'GET2':").replace(
                "    case 'GET':\n      return res.json(await prisma.user.findMany());\n", "    case 'GET':\n"),
            "another value's method": self.METHOD.replace("const { method } = req;", "const { method } = req.query;"),
            "set again": self.METHOD.replace("const { method } = req;", "let { method } = req;\n  method = 'PUT';"),
            "declared twice": self.METHOD.replace("const { method } = req;", "const { method } = req;\n  {\n    "
                                                  "const method = 'PUT';\n  }"),
            "a callback's own": self.METHOD.replace("const { method } = req;",
                                                    "const { method } = req;\n  ['PUT'].forEach((method) => method);"),
            "taken out of something else": self.METHOD.replace("const { method } = req;",
                                                               "const { method } = await getOptions(req);"),
        }
        for name, route in still.items():
            with self.subTest(name):
                found = self.check({"pages/api/password.ts": route})["findings"]
                self.assertEqual([item["trace"][1]["text"] for item in found],
                                 ["It calls handlePUT, which makes a Prisma update on user"])

    def test_stripe_sessions_change_no_data(self):
        """A GET that sends the user to Stripe's customer portal or to Checkout creates a short-lived session at
        Stripe, which changes no customer, subscription or payment."""
        route = ("import { redirect } from 'next/navigation';\nimport { stripe } from '@/lib/stripe';\n"
                 "export async function GET() {\n%s  redirect(url);\n}\n")
        sessions = {
            "portal": "  const { url } = await stripe.billingPortal.sessions.create({ customer: 'cus_1' });\n",
            "checkout": "  const { url } = await stripe.checkout.sessions.create({ mode: 'subscription' });\n",
            "a client named otherwise": "  const { url } = await stripeAdmin.billingPortal.sessions.create({});\n",
        }
        for name, body in sessions.items():
            with self.subTest(name):
                self.assertEqual(self.check({"app/manage/route.ts": route % body})["outcome"], "passed")
        writes = {
            "a customer": "  const { url } = await stripe.customers.create({ email: 'a@b.example' });\n",
            "a subscription": "  const { url } = await stripe.subscriptions.create({ customer: 'cus_1' });\n",
            "a session expired": "  const { url } = await stripe.checkout.sessions.expire('cs_1');\n",
            "the portal's settings": "  const { url } = await stripe.billingPortal.configurations.create({});\n",
        }
        for name, body in writes.items():
            with self.subTest(name):
                self.assertEqual(where(self.check({"app/manage/route.ts": route % body})), [("app/manage/route.ts", 4)])
        app = "import stripe\nfrom fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get(\"/billing\")\ndef billing():\n"
        for call, outcome in (("stripe.checkout.Session.create(mode=\"payment\")", "passed"),
                              ("stripe.billing_portal.Session.create(customer=\"cus_1\")", "passed"),
                              ("stripe.Customer.create(email=\"a@b.example\")", "failed")):
            with self.subTest(call):
                files = {"requirements.txt": "fastapi\nstripe\n", "app/main.py": app + "    s = %s\n    return {}\n"
                         % call}
                self.assertEqual(self.check(files)["outcome"], outcome)

    WEBHOOK = ("import { stripe } from '@/lib/stripe';\nimport { prisma } from '@/lib/prisma';\n"
               "export const config = { api: { bodyParser: false } };\n"
               "export default async function POST(req, res) {\n"
               "  const rawBody = await getRawBody(req);\n"
               "  const sig = req.headers['stripe-signature'];\n"
               "  let event;\n"
               "  try {\n"
               "    if (!sig || !process.env.WHSEC) {\n      return;\n    }\n"
               "    event = stripe.webhooks.constructEvent(rawBody, sig, process.env.WHSEC);\n"
               "  } catch (err) {\n"
               "    return res.status(400).json({ error: { message: err.message } });\n"
               "  }\n"
               "  switch (event.type) {\n"
               "    case 'customer.subscription.created':\n      await handleCreated(event);\n      break;\n"
               "  }\n"
               "  return res.status(200).json({ received: true });\n}\n"
               "async function handleCreated(event) {\n"
               "  await prisma.subscription.create({ data: { id: event.data.object.id } });\n}\n"
               "async function getRawBody(req) {\n  return '';\n}\n")

    def test_a_webhook_a_get_cannot_sign(self):
        """A pages-router webhook answers every method, but its changes come after Stripe's signature check, which a
        GET from a browser, a preview or a crawler cannot pass."""
        self.assertEqual(self.check({"pages/api/webhooks/stripe.ts": self.WEBHOOK})["outcome"], "passed")
        still = {
            "the failure swallowed": self.WEBHOOK.replace("    return res.status(400).json({ error: { message: "
                                                          "err.message } });\n", "    console.error(err);\n"),
            "a change before the check": self.WEBHOOK.replace("  let event;\n", "  let event;\n  await "
                                                              "prisma.log.create({ data: {} });\n"),
            "checked on some paths only": self.WEBHOOK.replace(
                "    event = stripe.webhooks.constructEvent(rawBody, sig, process.env.WHSEC);\n",
                "    if (process.env.VERIFY) {\n      event = stripe.webhooks.constructEvent(rawBody, sig, "
                "process.env.WHSEC);\n    } else {\n      event = JSON.parse(rawBody);\n    }\n"),
            "no check": self.WEBHOOK.replace("stripe.webhooks.constructEvent(rawBody, sig, process.env.WHSEC)",
                                             "JSON.parse(rawBody)"),
        }
        for name, route in still.items():
            with self.subTest(name):
                self.assertEqual(self.check({"pages/api/webhooks/stripe.ts": route})["outcome"], "failed")
        app = ("import stripe\nfrom fastapi import FastAPI, Request\n\napp = FastAPI()\n\n\n"
               '@app.api_route("/hook", methods=["GET", "POST"])\nasync def hook(request: Request):\n'
               "    payload = await request.body()\n"
               '    event = stripe.Webhook.construct_event(payload, request.headers["stripe-signature"], "whsec")\n'
               '    client.table("subs").insert({"id": event["id"]}).execute()\n    return {}\n')
        files = {"requirements.txt": "fastapi\nstripe\n", "app/main.py": app}
        self.assertEqual(self.check(files)["outcome"], "passed")
        files["app/main.py"] = app.replace("    event = stripe.Webhook.construct_event", "    try:\n        event = "
                                           "stripe.Webhook.construct_event").replace(
            '    client.table', "    except Exception:\n        event = {}\n    client.table")
        self.assertEqual(self.check(files)["outcome"], "failed", "a failure swallowed does not stop the change")

    CALLBACK = ("import { NextResponse } from 'next/server';\n"
                "import { createClient } from '@/utils/supabase/server';\n"
                "import { db } from '@/utils/db/db';\n"
                "import { usersTable } from '@/utils/db/schema';\n"
                "export async function GET(request: Request) {\n"
                "  const { searchParams, origin } = new URL(request.url);\n"
                "  const code = searchParams.get('code');\n"
                "  if (code) {\n"
                "    const supabase = createClient();\n"
                "    const { error } = await supabase.auth.exchangeCodeForSession(code);\n"
                "    if (!error) {\n"
                "      const { data: { user } } = await supabase.auth.getUser();\n"
                "      await db.insert(usersTable).values({ id: user!.id, plan: 'none' });\n"
                "      return NextResponse.redirect(`${origin}/`);\n"
                "    }\n"
                "  }\n"
                "  return NextResponse.redirect(`${origin}/auth/auth-code-error`);\n}\n")

    def test_first_sign_in_after_a_code_exchange(self):
        """Supabase's sign-in callback must be a GET, and its change comes after the single-use code is exchanged with
        the verifier the same browser stored: a GET from elsewhere carries neither."""
        self.assertEqual(self.check({"app/auth/callback/route.ts": self.CALLBACK})["outcome"], "passed")
        guard = self.CALLBACK.replace("    if (!error) {\n", "    if (error) {\n      return "
                                      "NextResponse.redirect(`${origin}/error`);\n    }\n    {\n")
        self.assertEqual(self.check({"app/auth/callback/route.ts": guard})["outcome"], "passed")
        still = {
            "the result ignored": self.CALLBACK.replace("const { error } = await", "await")
                                               .replace("    if (!error) {\n", "    {\n"),
            "only logged": self.CALLBACK.replace("    if (!error) {\n", "    if (error) console.error(error);\n"
                                                 "    {\n"),
            "a change before it": self.CALLBACK.replace("    const supabase = createClient();\n",
                                                        "    const supabase = createClient();\n    await "
                                                        "db.insert(usersTable).values({ id: code });\n"),
            "another client's method": self.CALLBACK.replace("supabase.auth.exchangeCodeForSession",
                                                             "supabase.exchangeCodeForSession"),
        }
        for name, route in still.items():
            with self.subTest(name):
                self.assertEqual(self.check({"app/auth/callback/route.ts": route})["outcome"], "failed")

    OPTIONS = ("import { NextAuthOptions } from 'next-auth';\n"
               "import { prisma } from '@/lib/prisma';\n"
               "export const getAuthOptions = (req, res) => {\n"
               "  const authOptions: NextAuthOptions = {\n"
               "    providers: [],\n"
               "    callbacks: {\n"
               "      async signIn({ user, account }) {\n"
               "        const existing = await prisma.user.findUnique({ where: { email: user.email } });\n"
               "        if (!existing) {\n"
               "          await prisma.user.create({ data: { email: user.email } });\n"
               "        }\n"
               "        return true;\n"
               "      },\n"
               "      async session({ session }) {\n        return session;\n      },\n"
               "    },\n"
               "  };\n"
               "  return authOptions;\n"
               "};\n")
    AUTH_ROUTE = ("import NextAuth from 'next-auth';\nimport { getAuthOptions } from '@/lib/nextAuth';\n"
                  "export default async function auth(req, res) {\n"
                  "  return await NextAuth(req, res, getAuthOptions(req, res));\n}\n")

    def test_first_sign_in_in_nextauths_sign_in_callback(self):
        """NextAuth runs the signIn callback only while a sign-in completes, after it has checked the state it stored
        when the sign-in began."""
        files = {"pages/api/auth/[...nextauth].ts": self.AUTH_ROUTE, "lib/nextAuth.ts": self.OPTIONS}
        self.assertEqual(self.check(files)["outcome"], "passed")
        arrow = self.OPTIONS.replace("      async signIn({ user, account }) {\n",
                                     "      signIn: async ({ user, account }): Promise<boolean> => {\n")
        self.assertEqual(self.check(dict(files, **{"lib/nextAuth.ts": arrow}))["outcome"], "passed")
        for name, head in (("typed", "      async signIn({ user, account }): Promise<boolean> {\n"),
                           ("one parameter", "      signIn: params => {\n        const { user } = params;\n"),
                           ("a name for its type", "      signIn: async (params): boolean => {\n"),
                           ("a function", "      signIn: async function signIn({ user }) {\n")):
            with self.subTest(name):
                options = self.OPTIONS.replace("      async signIn({ user, account }) {\n", head)
                self.assertEqual(self.check(dict(files, **{"lib/nextAuth.ts": options}))["outcome"], "passed")
        still = {
            "the session callback, run on every session read": self.OPTIONS.replace(
                "      async session({ session }) {\n",
                "      async session({ session }) {\n        await prisma.visit.create({ data: {} });\n"),
            "a signIn that is not NextAuth's callback": self.OPTIONS.replace("    callbacks: {\n", "    hooks: {\n"),
            "a file that does not use NextAuth": self.OPTIONS.replace("import { NextAuthOptions } from 'next-auth';\n",
                                                                      "import { NextAuthOptions } from './types';\n"),
        }
        for name, options in still.items():
            with self.subTest(name):
                self.assertEqual(self.check(dict(files, **{"lib/nextAuth.ts": options}))["outcome"], "failed")

    def test_imports_through_tsconfig_paths_and_base_url(self):
        """A helper imported through tsconfig's baseUrl ("models/passwordReset") was judged by its name, and
        getPasswordReset, a findUnique, read as a write for the word reset."""
        model = ("import { prisma } from '@/lib/prisma';\n"
                 "export const getPasswordReset = async (token: string) => {\n"
                 "  return await prisma.passwordReset.findUnique({ where: { token } });\n};\n"
                 "export const deletePasswordReset = async (token: string) => {\n"
                 "  return await prisma.passwordReset.delete({ where: { token } });\n};\n")
        route = ("import { %s } from 'models/passwordReset';\n"
                 "export async function GET(req: Request) {\n  const row = await %s('t');\n"
                 "  return Response.json(row);\n}\n")
        config = '{\n  // comments and trailing commas, as tsconfig allows\n  "compilerOptions": {\n' \
                 '    "baseUrl": ".",\n    "paths": { "@/lib/*": ["lib/*"], },\n  },\n}\n'
        files = {"tsconfig.json": config, "models/passwordReset.ts": model,
                 "app/api/reset/route.ts": route % ("getPasswordReset", "getPasswordReset")}
        self.assertEqual(self.check(files)["outcome"], "passed")
        files["app/api/reset/route.ts"] = route % ("deletePasswordReset", "deletePasswordReset")
        found = self.check(files)["findings"]
        self.assertEqual(where({"findings": found}), [("models/passwordReset.ts", 6)])
        self.assertIn("a Prisma delete on passwordReset", found[0]["actually"], "read in its code, not by its name")


class ExpressTest(unittest.TestCase):
    def test_a_get_route_and_its_named_handler(self):
        files = {
            "package.json": '{"dependencies": {"express": "4.21.0"}}\n',
            "server.js": 'const express = require("express");\nconst { remove } = require("./handlers");\n'
                         "const app = express();\n"
                         'app.get("/items/:id/remove", remove);\n'
                         'app.get("/items", async (req, res) => res.json(await prisma.item.findMany()));\n'
                         'app.post("/items", async (req, res) => { await prisma.item.create({ data: {} }); '
                         "res.end(); });\n",
            "handlers.js": "exports.remove = async function remove(req, res) {\n"
                           "  await prisma.item.delete({ where: { id: req.params.id } });\n"
                           '  res.redirect("/items");\n};\n',
        }
        with TempProject(files) as root:
            result = run_check(app_003, root)
        self.assertEqual(where(result), [("handlers.js", 2)])
        self.assertIn("GET /items/:id/remove (handlers.js) changes data", result["findings"][0]["actually"])


class FastApiTest(unittest.TestCase):
    APP = ("from fastapi import FastAPI, Depends\nfrom sqlalchemy import delete\nimport logging\nimport resend\n"
           "import stripe\n\napp = FastAPI()\nlogger = logging.getLogger(__name__)\n\n\n")

    def check(self, body):
        files = {"requirements.txt": "fastapi\nsqlalchemy\n", "app/main.py": self.APP + body}
        with TempProject(files) as root:
            return run_check(app_003, root)

    def test_every_kind_of_change(self):
        cases = {
            "session": ('@app.get("/visit")\ndef visit(db=Depends(get_db)):\n    db.add(Visit())\n'
                        "    db.commit()\n    return {}\n", 13, "a SQLAlchemy add and a SQLAlchemy commit"),
            "statement": ('@app.get("/clear")\nasync def clear(session=Depends(get_session)):\n'
                          "    await session.execute(delete(Item))\n    return {}\n", 13,
                          "a SQLAlchemy delete statement"),
            "raw sql": ('@app.get("/seen")\ndef seen(conn=Depends(get_conn)):\n'
                        '    conn.execute("UPDATE users SET seen = true")\n    return {}\n', 13, "an SQL UPDATE"),
            "supabase": ('@app.get("/touch")\ndef touch():\n    client.table("profiles").upsert({"id": 1}).execute()\n'
                         "    return {}\n", 13, "a Supabase upsert on profiles"),
            "stripe": ('@app.get("/refund")\ndef refund():\n    stripe.Refund.create(payment_intent="pi_1")\n'
                       "    return {}\n", 13, "a Stripe call (stripe.Refund.create)"),
            "resend": ('@app.get("/hello")\ndef hello():\n    resend.Emails.send({"to": "a@example.com"})\n'
                       "    return {}\n", 13, "an email sent with Resend"),
        }
        for name, (body, line, what) in cases.items():
            with self.subTest(name):
                result = self.check(body)
                self.assertEqual(where(result), [("app/main.py", line)])
                self.assertTrue(result["findings"][0]["actually"].endswith(": %s." % what),
                                result["findings"][0]["actually"])

    def test_near_misses(self):
        cases = {
            "reads": '@app.get("/items")\ndef items(db=Depends(get_db)):\n    return db.query(Item).all()\n',
            "logs": '@app.get("/items")\ndef items():\n    logger.info("INSERT INTO audit VALUES (1)")\n'
                    '    logging.warning("DELETE FROM x")\n    print("UPDATE y SET z = 1")\n    return []\n',
            "a set": '@app.get("/items")\ndef items():\n    seen = set()\n    seen.add(1)\n    return list(seen)\n',
            "a post": '@app.post("/items")\ndef create(db=Depends(get_db)):\n    db.add(Item())\n    db.commit()\n'
                      "    return {}\n",
            "a docstring": '@app.get("/items")\ndef items():\n    """DELETE FROM items runs nightly, not here."""\n'
                           "    return []\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(body)["outcome"], "passed")


class WritesTest(unittest.TestCase):
    def test_each_route_gets_its_own_changes(self):
        with TempProject(next_route('  await supabaseAdmin.from("p").delete().eq("id", 1);\n')) as root:
            ctx = context.Context(root)
            listed = {(h.method, h.path): [w.what for w in routedata.writes(ctx, h)] for h in handlers.handlers(ctx)}
        self.assertEqual(listed, {("GET", "/api/thing"): ["a Supabase delete on p"]})


class MoreFormsTest(unittest.TestCase):
    """Database clients beyond Supabase, Prisma and SQLAlchemy, outbound writes, helpers, and handlers of every
    method."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(app_003, root)

    def changes(self, body, head="", extra=None, path="app/api/thing/route.ts"):
        files = {"package.json": '{"dependencies": {"next": "15.0.0"}}\n',
                 path: head + "export async function GET(req: Request) {\n" + body + "  return Response.json({});\n}\n"}
        files.update(extra or {})
        found = self.check(files)["findings"]
        return found[0]["actually"].split(": ", 1)[1] if found else None

    def test_javascript_clients(self):
        cases = {
            "a table in a variable": ("  const t = 'subs';\n  await supabase.from(t).delete().eq('id', 1);\n",
                                      "a Supabase delete on t."),
            "a query kept in a name": ("  const q = supabase.from('subs');\n  await q.delete().eq('id', 1);\n",
                                       "a Supabase delete on subs."),
            "drizzle insert": ("  await db.insert(visits).values({ at: 1 });\n", "a Drizzle insert."),
            "drizzle delete": ("  await database.delete(subs).where(eq(subs.id, 1));\n", "a Drizzle delete."),
            "kysely": ("  await db.deleteFrom('subs').where('id', '=', 1).execute();\n",
                       "a database write (deleteFrom)."),
            "mongoose": ("  await Subscriber.findByIdAndDelete(id);\n", "a database write (findByIdAndDelete)."),
            "mongoose save": ("  const s = await Subscriber.findById(id);\n  await s.save();\n",
                              "a record saved (save)."),
            "mongoose create": ("  await Visit.create({ at: 1 });\n", "a record created on Visit."),
            "knex": ("  await knex('subs').where({ id: 1 }).del();\n", "a Knex del."),
            "firestore": ("  await deleteDoc(doc(db, 'subs', id));\n", "a Firestore deleteDoc."),
            "firestore admin": ("  await firestore.collection('subs').doc(id).delete();\n", "a Firestore delete."),
            "fetch post": ("  await fetch('https://billing.example/cancel', { method: 'POST' });\n",
                           "a POST request to another service."),
            "axios": ("  await axios.delete('https://hooks.example/x');\n", "a DELETE request to another service."),
        }
        for name, (body, what) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.changes(body), what)

    def test_helpers_reached_in_steps_and_imported_ones(self):
        steps = {"lib/steps.ts": 'import { step2 } from "./steps2";\nexport async function step1() {\n'
                                 "  await step2();\n}\n",
                 "lib/steps2.ts": "export async function step2() {\n  await supabase.rpc('unsubscribe_all');\n}\n"}
        self.assertEqual(self.changes("  await step1();\n", 'import { step1 } from "@/lib/steps";\n', steps),
                         "a Supabase call to unsubscribe_all (its definition is not in the migrations, so it may "
                         "write).")
        self.assertEqual(self.changes("  await deleteAccount(id);\n", 'import { deleteAccount } from "account-kit";\n'),
                         "a call to deleteAccount, whose name says it changes data.")
        self.assertEqual(self.changes("  await deleteUserFromTeam(id);\n",
                                      'import { deleteUserFromTeam } from "team-kit";\n'),
                         "a call to deleteUserFromTeam, whose name says it changes data.")

    def test_near_misses(self):
        for name, body, head in (
                ("a cache", "  await redis.set('k', '1');\n  cache.delete('k');\n", ""),
                ("a map and a hash", "  const m = new Map();\n  m.delete('x');\n  crypto.createHash('sha256').update('x');\n",
                 ""),
                ("a URL", "  const u = new URL(req.url);\n  u.searchParams.delete('token');\n", ""),
                ("a label", "  const label = 'Delete from saved items';\n", ""),
                ("a client made in memory", "  const supabase = createClient(url, key);\n",
                 'import { createClient } from "@supabase/supabase-js";\n'),
                ("a client made from a context", "  const api = createTrpcClientFromCtx(ctx);\n",
                 'import { createTrpcClientFromCtx } from "@acme/trpc";\n'),
                ("a response made", "  return createHealthResponse();\n",
                 'import { createHealthResponse } from "@acme/health";\n'),
                ("a fetch that reads", "  await fetch('https://api.example/x', { method: 'GET' });\n", ""),
                ("an object made", "  const o = Object.create(null);\n", "")):
            with self.subTest(name):
                self.assertIsNone(self.changes(body, head))

    def test_workspace_packages_are_read_not_judged_by_name(self):
        """A helper in one of the project's own packages (a monorepo's packages/db), imported by its package name, is
        read like any other: Node's resolution of its exports, main or index, a build output looked for as source."""
        def package(name, fields, files):
            found = {"packages/db/package.json": '{"name": "%s"%s}\n' % (name, fields)}
            found.update({"packages/db/" + path: text for path, text in files.items()})
            return found
        builds = {"src/index.ts": 'export * from "./client";\n',
                  "src/client.ts": "export function createDb() {\n  return { pool: 1 };\n}\n"}
        writes = {"src/index.ts": 'export { purgeOld } from "./purge";\n',
                  "src/purge.ts": "export async function purgeOld() {\n"
                                  "  await supabase.from('subs').delete().eq('id', 1);\n}\n"}
        for name, fields in (("exports", ', "exports": {".": "./src/index.ts"}'),
                             ("conditions", ', "exports": {".": {"types": "./dist/index.d.ts", '
                                            '"import": "./dist/index.js"}}'),
                             ("sugar", ', "exports": "./src/index.ts"'),
                             ("main", ', "main": "src/index.ts"'),
                             ("index", "")):
            with self.subTest(name):
                self.assertIsNone(self.changes("  const db = createDb();\n", 'import { createDb } from "@acme/db";\n',
                                               package("@acme/db", fields, builds)))
                self.assertEqual(self.changes("  await purgeOld();\n", 'import { purgeOld } from "@acme/db";\n',
                                              package("@acme/db", fields, writes)), "a Supabase delete on subs.")
        pattern = package("@acme/kit", ', "exports": {"./lib/*": "./src/lib/*.ts"}',
                          {"src/lib/purge.ts": writes["src/purge.ts"]})
        self.assertEqual(self.changes("  await purgeOld();\n", 'import { purgeOld } from "@acme/kit/lib/purge";\n',
                                      pattern), "a Supabase delete on subs.")
        # a subpath the exports map does not give is not read (Node refuses it), so the name decides again
        hidden = package("@acme/kit", ', "exports": {".": "./src/index.ts"}',
                         {"src/index.ts": "", "src/deleteAll.ts": "export function deleteAll() {}\n"})
        self.assertEqual(self.changes("  await deleteAll();\n", 'import { deleteAll } from "@acme/kit/src/deleteAll";\n',
                                      hidden), "a call to deleteAll, whose name says it changes data.")

    def test_an_oauth_callback_that_matches_its_state_with_a_cookie(self):
        head = 'import { cookies } from "next/headers";\n'
        write = "  await prisma.account.create({ data: { code } });\n"
        start = ('  const url = new URL(req.url);\n  const code = url.searchParams.get("code");\n'
                 '  const state = url.searchParams.get("state");\n'
                 '  const stored = (await cookies()).get("oauth_state")?.value ?? null;\n')
        for name, check in (
                ("names", "  if (!code || !state || !stored || state !== stored) {\n"
                          "    return new Response(null, { status: 400 });\n  }\n"),
                ("in place", '  if (req.cookies.get("oauth_state")?.value != url.searchParams.get("state")) '
                             'throw new Error("state");\n'),
                ("reversed", "  if (stored !== state) return Response.redirect('/login?error=state');\n")):
            with self.subTest(name):
                self.assertIsNone(self.changes(start + check + write, head))
        for name, check in (
                ("only when both are there", "  if (state && stored && state !== stored) return new Response(null);\n"),
                ("a header, not a cookie", '  if (state !== req.headers.get("x-state")) return new Response(null);\n'),
                ("a fixed value", '  if (state !== "web") return new Response(null);\n'),
                ("logged, not refused", "  if (state !== stored) console.warn('state');\n"),
                ("after the change", "")):
            with self.subTest(name):
                body = start + check + write + ("  if (state !== stored) return new Response(null);\n"
                                                if name == "after the change" else "")
                self.assertEqual(self.changes(body, head), "a Prisma create on account.")
        app = ("from fastapi import FastAPI, Query, Request\n\napp = FastAPI()\n\n\n"
               '@app.get("/sso/callback")\nasync def callback(request: Request, code: str | None = Query(None), '
               "state: str | None = Query(None)):\n"
               "    if state is None:\n        raise ValueError('state')\n"
               '    state_cookie = request.cookies.get("oauth_state")\n%s'
               "    try:\n        session.add(Account(code=code))\n    finally:\n        pass\n    return {}\n")
        for name, check, outcome in (
                ("matched", "    if state_cookie is None or state != state_cookie:\n        raise ValueError('x')\n",
                 "passed"),
                ("from the query", '    if request.query_params.get("state") != state_cookie:\n        return None\n',
                 "passed"),
                ("not refused", "    if state != state_cookie:\n        print('mismatch')\n", "failed"),
                ("a fixed value", "    if state != 'web':\n        raise ValueError('x')\n", "failed")):
            with self.subTest(name):
                self.assertEqual(self.check({"requirements.txt": "fastapi\n", "app/main.py": app % check})["outcome"],
                                 outcome)

    def test_an_oauth_callback_that_checks_a_state_it_stored(self):
        """The state the app kept server-side when the sign-in began (Redis, its database, a helper named for it): a
        lookup by the query's state that refuses when nothing is found, or a call that throws."""
        write = "  await prisma.installation.create({ data: { code } });\n"
        query = ('  const url = new URL(req.url);\n  const code = url.searchParams.get("code");\n'
                 '  const state = url.searchParams.get("state");\n')
        parsed = "  const { code, state } = callbackSchema.parse(getSearchParams(req.url));\n"
        refused = "  if (!%s) return new Response(null, { status: 400 });\n"
        for name, check in (
                ("redis, by a key built from it", parsed + "  const key = `slack:install:state:${state}`;\n"
                 "  const teamId = await redis.get<string>(key);\n" + refused % "teamId"),
                ("a helper named for it", query + "  const stored = await getStoredOAuthState(state, 1);\n"
                 + refused % "stored"),
                ("a helper that throws, in a try whose catch leaves", query + "  let found;\n  try {\n"
                 "    found = await consumeOAuthState({ provider: 'notion', userId: 1, state });\n"
                 "  } catch (error) {\n    if (error instanceof Error) return new Response(null);\n    throw error;\n"
                 "  }\n"),
                ("a helper given the state and the cookie", "  const params = req.nextUrl.searchParams;\n"
                 '  const storedState = req.cookies.get("linking_state")?.value;\n'
                 "  const validation = validateOAuthCallback({ code: params.get(\"code\"), "
                 "receivedState: params.get(\"state\"), storedState });\n"
                 "  if (!validation.success) return validation.response;\n  const { code } = validation;\n")):
            with self.subTest(name):
                self.assertIsNone(self.changes(check + write))
        for name, check in (
                ("only decoded", query + "  const data = decodeState(state);\n" + refused % "data"),
                ("a lookup by something else", query + '  const team = await redis.get("team");\n'
                 + refused % "team"),
                ("a state helper not given it", query + "  await consumeOAuthState({ userId: 1 });\n"),
                ("a helper given the state alone", query + "  const validation = validateCallback({ state });\n"
                 + refused % "validation.success"),
                ("a catch that goes on", query + "  try {\n    await consumeOAuthState({ state });\n"
                 "  } catch (error) {\n    console.warn(error);\n  }\n")):
            with self.subTest(name):
                self.assertEqual(self.changes(check + write), "a Prisma create on installation.")
        # a method the provider's class inherits, which takes the state from Redis and throws when it is unknown
        base = ("export class OAuthProvider {\n"
                "  async exchange(request: Request): Promise<{ id: string; token: string }> {\n"
                "    const { code, state } = schema.parse(getSearchParams(request.url));\n"
                "    const id = await redis.getdel(`oauth:${state}`);\n"
                "    if (!id) {\n      throw new Error(\"Invalid or expired state\");\n    }\n"
                "    return { id, token: code };\n  }\n}\n")
        slack = ('import { OAuthProvider } from "./provider";\n\nclass SlackProvider extends OAuthProvider {}\n\n'
                 "export const slack = new SlackProvider();\n")
        head = 'import { slack } from "../../../lib/slack";\n'
        call = "  const { id: code } = await slack.exchange(req);\n"
        self.assertIsNone(self.changes(call + write, head, {"lib/provider.ts": base, "lib/slack.ts": slack}))
        unchecked = base.replace("    if (!id) {\n      throw new Error(\"Invalid or expired state\");\n    }\n", "")
        self.assertEqual(self.changes(call + write, head, {"lib/provider.ts": unchecked, "lib/slack.ts": slack}),
                         "a Prisma create on installation.")

    def test_authlib_checks_the_state_itself(self):
        app = ("from fastapi import FastAPI, Request\n\napp = FastAPI()\n\n\n"
               '@app.get("/oauth/callback")\nasync def callback(request: Request):\n%s'
               "    session.add(Account(sub=token['sub']))\n    return {}\n")
        for name, check, outcome in (
                ("alone", "    token = await oauth.google.authorize_access_token(request)\n", "passed"),
                ("in a try whose except raises", "    try:\n        token = await client.authorize_access_token(request)\n"
                 "    except Exception as exc:\n        raise ValueError('oauth') from exc\n", "passed"),
                ("an except that goes on", "    try:\n        token = await client.authorize_access_token(request)\n"
                 "    except Exception:\n        token = {}\n", "failed"),
                ("another call", "    token = await client.fetch_access_token(code='x')\n", "failed")):
            with self.subTest(name):
                self.assertEqual(self.check({"requirements.txt": "fastapi\n", "app/main.py": app % check})["outcome"],
                                 outcome)

    def test_a_name_destructured_from_a_call_is_not_a_method_of_its_arguments(self):
        """export const { signIn } = NextAuth({ callbacks: { async signIn() {...} } }): the route's signIn("workos")
        starts a sign-in, and the callback runs on the provider's return, not on this GET."""
        callback = "    async signIn() {\n      await prisma.member.create({ data: { role: 'member' } });\n      return true;\n    },\n"
        made = ('import NextAuth from "next-auth";\nexport const { handlers, signIn, auth } = NextAuth({\n'
                "  callbacks: {\n" + callback + "  },\n  events: {\n" + callback + "  },\n});\n")
        own = "export async function signIn() {\n  await prisma.member.create({ data: { role: 'member' } });\n}\n"
        head = 'import { signIn } from "@/lib/auth";\n'
        self.assertIsNone(self.changes('  await signIn("workos");\n', head, {"lib/auth.ts": made}))
        self.assertEqual(self.changes('  await signIn("workos");\n', head, {"lib/auth.ts": own}),
                         "a Prisma create on member.")

    def test_builders_and_constructors_are_not_judged_by_name(self):
        for name, body, head in (
                ("a decipher", '  const d = createDecipheriv("aes-256-gcm", key, iv);\n',
                 'import { createDecipheriv } from "node:crypto";\n'),
                ("a cipher", '  const c = createCipheriv("aes-256-gcm", key, iv);\n',
                 'import { createCipheriv } from "crypto";\n'),
                ("an archive", "  const zip = new ZipArchive();\n", 'import { ZipArchive } from "archiver";\n'),
                ("a translator", "  const t = createTranslator({ locale: 'en' });\n",
                 'import { createTranslator } from "use-intl";\n')):
            with self.subTest(name):
                self.assertIsNone(self.changes(body, head))
        # the same words from a package that may change data still count
        self.assertEqual(self.changes("  await cancelOrder(id);\n", 'import { cancelOrder } from "shop-kit";\n'),
                         "a call to cancelOrder, whose name says it changes data.")
        app = ("from fastapi import FastAPI\nfrom pydantic import create_model\n"
               "from sqlalchemy.ext.asyncio import create_async_engine as create_ready_engine\n"
               "from app.modals import DeleteAccountModal\nfrom app.kit import delete_account\n\napp = FastAPI()\n\n\n")
        modals = "class DeleteAccountModal:\n    def __init__(self, id):\n        self.id = id\n"
        for name, body in (
                ("a model", '@app.get("/form")\ndef form():\n    Form = create_model("Form", reason=(str, ...))\n'
                            "    return {}\n"),
                ("an engine", '@app.get("/readyz")\nasync def readyz():\n    engine = create_ready_engine("sqlite://")\n'
                              "    return {}\n"),
                ("a modal", '@app.get("/delete")\ndef confirm(id: str):\n    return DeleteAccountModal(id)\n')):
            with self.subTest(name):
                self.assertEqual(self.check({"requirements.txt": "fastapi\n", "app/main.py": app + body,
                                             "app/modals.py": modals})["outcome"], "passed")
        reported = self.check({"requirements.txt": "fastapi\n", "app/modals.py": modals, "app/main.py": app
                               + '@app.get("/delete")\ndef go(id: str):\n    delete_account(id)\n    return {}\n'})
        self.assertEqual(reported["outcome"], "failed")

    def test_in_memory_calls_shaped_like_writes(self):
        """Reported: a signature, a hash, a cookie removed, a PDF and a QR code made on a GET read as Knex, record
        and model writes."""
        for name, body, head in (
                ("an hmac", '  const sig = createHmac("sha256", process.env.SECRET!).update(req.url).digest("hex");\n',
                 'import { createHmac } from "crypto";\n'),
                ("a hash", '  const h = createHash("md5").update("a@b.example").digest("hex");\n',
                 'import { createHash } from "node:crypto";\n'),
                ("a cookie removed", '  cookies().delete("oauth_state");\n', 'import { cookies } from "next/headers";\n'),
                ("a pdf", "  const pdfDoc = await PDFDocument.create();\n  const bytes = await pdfDoc.save();\n",
                 'import { PDFDocument } from "pdf-lib";\n')):
            with self.subTest(name):
                self.assertIsNone(self.changes(body, head))
        app = "import io\nimport qrcode\nfrom openpyxl import Workbook\nfrom fastapi import FastAPI\n\napp = FastAPI()\n\n\n"
        for name, body in (
                ("a qr code", '@app.get("/qr")\ndef qr(data: str):\n    buf = io.BytesIO()\n'
                              '    qrcode.make(data).save(buf, format="PNG")\n    return buf.getvalue()\n'),
                ("a workbook", '@app.get("/x")\ndef x():\n    wb = Workbook()\n    stream = io.BytesIO()\n'
                               "    wb.save(stream)\n    return stream.getvalue()\n")):
            with self.subTest(name):
                self.assertEqual(self.check({"requirements.txt": "fastapi\n", "app/main.py": app + body})["outcome"],
                                 "passed")
        # the same shapes on a database client or a record still write
        self.assertEqual(self.changes('  await db("subs").where({ id: 1 }).update({ a: 1 });\n',
                                      'import knex from "knex";\nconst db = knex({ client: "pg" });\n'),
                         "a Knex update.")
        self.assertEqual(self.changes("  const h = createHash('md5');\n  await Visit.create({ at: 1 });\n",
                                      'import { createHash } from "crypto";\n'), "a record created on Visit.")
        found = self.check({"requirements.txt": "fastapi\n", "app/main.py": app + (
            '@app.get("/x")\ndef x():\n    img = qrcode.make("x")\n    img.save("/srv/qr.png")\n'
            "    u = User(name='a')\n    u.save()\n    return {}\n")})["findings"]
        self.assertEqual(where({"findings": found}), [("app/main.py", 12)])

    def test_handlers_of_every_method(self):
        pages = "export default async function handler(req, res) {\n%s  res.json({ ok: true });\n}\n"
        delete = "  await supabase.from('subs').delete().eq('email', req.query.email);\n"
        found = self.check({"package.json": '{"dependencies": {"next": "15.0.0"}}\n',
                            "pages/api/unsubscribe.ts": pages % delete})["findings"]
        self.assertEqual([(f["files"][0]["path"], f["files"][0]["line"]) for f in found],
                         [("pages/api/unsubscribe.ts", 2)])
        self.assertIn("its handler answers every method", found[0]["trace"][0]["text"])
        express = {"package.json": '{"dependencies": {"express": "4.21.0"}}\n',
                   "server.js": "const express = require('express');\nconst app = express();\n"
                                "app.all('/api/optout', async (req, res) => {\n" + delete + "  res.json({});\n});\n"}
        self.assertEqual(where(self.check(express)), [("server.js", 4)])
        branches = {
            "if post": "  if (req.method === 'POST') {\n  " + delete + "  }\n",
            "else of get": "  if (req.method === 'GET') {\n    return res.json({});\n  } else {\n  " + delete + "  }\n",
            "a guard": "  if (req.method !== 'POST') return res.status(405).end();\n" + delete,
            "a guard for get": "  if (req.method === 'GET') {\n    return res.json({});\n  }\n" + delete,
            "a switch": "  switch (req.method) {\n    case 'GET':\n      return res.json({});\n    case 'DELETE':\n  "
                        + delete + "      return res.json({});\n  }\n",
        }
        for name, body in branches.items():
            with self.subTest(name):
                files = {"package.json": '{"dependencies": {"next": "15.0.0"}}\n',
                         "pages/api/unsubscribe.ts": pages % body}
                self.assertEqual(self.check(files)["outcome"], "passed")

    def test_python_clients_and_methods(self):
        app = ("from fastapi import FastAPI, Request\nimport requests\n\napp = FastAPI()\n\n\n")
        cases = {
            "pymongo": ('@app.get("/a")\ndef a():\n    db.subs.delete_one({"id": 1})\n    return {}\n',
                        "a database write (delete_one)."),
            "django": ('@app.get("/a")\ndef a():\n    Visit.objects.create(at=1)\n    return {}\n',
                       "a Django ORM create."),
            "requests": ('@app.get("/a")\ndef a():\n    requests.post("https://hooks.example/x")\n    return {}\n',
                         "a POST request to another service."),
            "a query kept in a name": ('@app.get("/a")\ndef a():\n    q = client.table("subs")\n'
                                       "    q.delete().eq(\"id\", 1).execute()\n    return {}\n",
                                       "a Supabase delete on subs."),
            "every method": ('@app.api_route("/a", methods=["GET", "POST"])\ndef a():\n'
                             '    client.table("subs").delete().execute()\n    return {}\n',
                             "a Supabase delete on subs."),
        }
        for name, (body, what) in cases.items():
            with self.subTest(name):
                found = self.check({"requirements.txt": "fastapi\n", "app/main.py": app + body})["findings"]
                self.assertTrue(found and found[0]["actually"].endswith(": " + what), found and found[0]["actually"])
        for name, body in (
                ("post only", '@app.api_route("/a", methods=["POST"])\ndef a():\n'
                              '    client.table("subs").delete().execute()\n    return {}\n'),
                ("a branch", '@app.api_route("/a", methods=["GET", "POST"])\ndef a(request: Request):\n'
                             '    if request.method == "POST":\n        client.table("subs").delete().execute()\n'
                             "    return {}\n"),
                ("a label", '@app.get("/a")\ndef a():\n    label = "Delete from saved items"\n    return {"l": label}\n')):
            with self.subTest(name):
                self.assertEqual(self.check({"requirements.txt": "fastapi\n", "app/main.py": app + body})["outcome"],
                                 "passed")


class BookkeepingTest(unittest.TestCase):
    """An update that only records a use (lastUsed, lastSeenAt, updatedAt set to the current time) is left out; any
    other field, a value that is not the time, a spread, a shorthand, or a create, upsert or insert is a change."""

    def outcome(self, body, extra=None):
        with TempProject(next_route(body, extra=extra)) as root:
            return run_check(app_003, root)["outcome"]

    def test_use_times_are_left_out(self):
        cases = {
            "prisma": "  await prisma.token.update({ where: { id: 1 }, data: { lastUsed: new Date() } });\n",
            "prisma, its arguments in a name": ("  const args = { where: { id: 1 }, data: { lastUsedAt: new Date() } };\n"
                                                "  await prisma.apiKey.update(args);\n"),
            "prisma updateMany": ("  await prisma.session.updateMany({ where: { id: 1 }, "
                                  "data: { last_seen_at: new Date().toISOString() } });\n"),
            "updatedAt alone": "  await prisma.post.update({ where: { id: 1 }, data: { updatedAt: new Date() } });\n",
            "supabase": ('  await supabaseAdmin.from("profiles").update({ last_seen_at: new Date().toISOString() })'
                         '.eq("id", 1);\n'),
            "drizzle": "  await db.update(users).set({ lastActiveAt: sql`now()` }).where(eq(users.id, 1));\n",
            "Date.now()": "  await prisma.member.update({ where: { id: 1 }, data: { lastLoginAt: Date.now() } });\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "passed")

    def test_a_use_time_held_in_a_name(self):
        stamp = "  const usedAt = new Date().toISOString();\n"
        cases = {
            "supabase": stamp + '  await supabaseAdmin.from("api_keys").update({ last_used_at: usedAt }).eq("id", 1);\n',
            "a shorthand": ("  const lastUsedAt = new Date();\n"
                            "  await prisma.apiKey.update({ where: { id: 1 }, data: { lastUsedAt } });\n"),
            "in a callback run later": (stamp + "  after(async () => {\n    await supabaseAdmin.from(\"api_keys\")"
                                        ".update({ last_used_at: usedAt }).eq(\"id\", 1);\n  });\n"),
            "the data object in a name": ("  const data = { lastUsedAt: new Date() };\n"
                                          "  await prisma.apiKey.update({ where: { id: 1 }, data });\n"),
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "passed")
        changes = {
            "given another value later": ("  let usedAt = new Date();\n  usedAt = new Date(req.headers.get('d')!);\n"
                                          '  await supabaseAdmin.from("api_keys").update({ last_used_at: usedAt })'
                                          '.eq("id", 1);\n'),
            "not the time": ("  const usedAt = req.headers.get('d');\n"
                             '  await supabaseAdmin.from("api_keys").update({ last_used_at: usedAt }).eq("id", 1);\n'),
            "a shorthand never declared": "  await prisma.apiKey.update({ where: { id: 1 }, data: { lastUsedAt } });\n",
            "a data object given more": ("  const data = { lastUsedAt: new Date() };\n  Object.assign(data, await req.json());\n"
                                         "  await prisma.apiKey.update({ where: { id: 1 }, data });\n"),
            "a data object never declared": "  await prisma.apiKey.update({ where: { id: 1 }, data });\n",
        }
        for name, body in changes.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "failed")

    def test_audit_trail_inserts(self):
        row = "{ user_id: 1, action: 'export', ip: req.headers.get('x-forwarded-for') }"
        cases = {
            "supabase": '  await supabaseAdmin.from("data_export_audit").insert(%s);\n' % row,
            "prisma": "  await prisma.auditLog.create({ data: { action: 'view' } });\n",
            "an access log": "  await prisma.accessLog.createMany({ data: [{ path: '/a' }] });\n",
            "drizzle": "  await db.insert(auditEvents).values({ action: 'view' });\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "passed")
        changes = {
            "a log of something else": "  await prisma.emailLog.create({ data: { to: 'a@b.example' } });\n",
            "a table named logs": '  await supabaseAdmin.from("logs").insert({ line: 1 });\n',
            "an update of the trail": "  await prisma.auditLog.update({ where: { id: 1 }, data: { action: 'x' } });\n",
            "an upsert": '  await supabaseAdmin.from("audit_log").upsert({ id: 1 });\n',
        }
        for name, body in changes.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "failed")
        app = "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n"
        for table, outcome in (("audit_log", "passed"), ("orders", "failed")):
            with self.subTest(table):
                body = '    client.table("%s").insert({"action": "view"}).execute()\n' % table
                files = {"requirements.txt": "fastapi\n", "app/main.py": app + '@app.get("/a")\ndef a():\n' + body
                         + "    return {}\n"}
                with TempProject(files) as root:
                    self.assertEqual(run_check(app_003, root)["outcome"], outcome)

    def test_through_a_helper_every_route_calls(self):
        helper = ('export async function withKey(key: string) {\n'
                  "  const args = { where: { hashedKey: key }, data: { lastUsed: new Date() } };\n"
                  "  await prisma.token.update(args);\n}\n")
        body = '  await withKey("k");\n'
        self.assertEqual(self.outcome('import { withKey } from "@/lib/key";\n' + body,
                                      {"lib/key.ts": helper, "tsconfig.json": '{"compilerOptions": {"paths": '
                                                                              '{"@/*": ["./*"]}}}\n'}), "passed")

    def test_anything_else_is_a_change(self):
        cases = {
            "another field": ("  await prisma.domain.update({ where: { id: 1 }, "
                              "data: { verified: false, lastChecked: new Date() } });\n"),
            "not the time": "  await prisma.token.update({ where: { id: 1 }, data: { lastUsed: req.headers.get('d') } });\n",
            "a spread": "  await prisma.token.update({ where: { id: 1 }, data: { ...changes, lastUsed: new Date() } });\n",
            "a shorthand": "  await prisma.token.update({ where: { id: 1 }, data: { lastUsed } });\n",
            "spread arguments": ("  const args = { ...base, data: { lastUsed: new Date() } };\n"
                                 "  await prisma.token.update(args);\n"),
            "arguments from a call": "  await prisma.token.update(build());\n",
            "a create": "  await prisma.visit.create({ data: { lastSeenAt: new Date() } });\n",
            "a supabase upsert": ('  await supabaseAdmin.from("profiles").upsert({ last_seen_at: new Date() });\n'),
            "a drizzle insert": "  await db.insert(visits).values({ lastSeenAt: new Date() });\n",
            "a name that only starts like one": ("  await prisma.token.update({ where: { id: 1 }, "
                                                 "data: { lastUsedIp: new Date() } });\n"),
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "failed")

    def test_database_functions_that_only_record_a_use(self):
        stamp = ("create function public.check_key(k text) returns boolean language plpgsql security definer as $$\n"
                 "declare r record;\nbegin\n  select * into r from private.keys where hash = encode(digest(k, 'sha256'), "
                 "'hex');\n  if found then\n    perform set_config('request.jwt.claim.sub', r.user_id::text, true);\n"
                 "    update private.keys set last_used_at = now(), total_requests = coalesce(total_requests, 0) + 1,\n"
                 "      request_count = request_count + 1 where id = r.id;\n    return true;\n  end if;\n"
                 "  return false;\nend;\n$$;\n")
        call = '  await supabaseAdmin.rpc("check_key", { k: "x" });\n'
        name = "supabase/migrations/20260101000000_keys.sql"
        self.assertEqual(self.outcome(call, {name: stamp}), "passed")
        changes = {
            "another field": "plan = 'pro'",
            "a timestamp given a value": "last_used_at = k::timestamptz",
            "a counter raised by more": "total_requests = total_requests + 10",
            "a counter of something else": "credits = credits + 1",
            "another perform": None,
        }
        for label, assignment in changes.items():
            with self.subTest(label):
                if assignment is None:
                    sql = stamp.replace("perform set_config('request.jwt.claim.sub', r.user_id::text, true)",
                                        "perform public.audit(r.id)")
                else:
                    sql = stamp.replace("last_used_at = now()", assignment)
                self.assertEqual(self.outcome(call, {name: sql}), "failed")

    def test_python_use_times(self):
        app = "from datetime import datetime, timezone\nfrom fastapi import FastAPI\n\napp = FastAPI()\n\n\n"
        cases = {
            ('    client.table("profiles").update({"last_seen_at": datetime.now(timezone.utc).isoformat()})'
             '.eq("id", 1).execute()\n'): "passed",
            "    Visit.objects.filter(id=1).update(last_seen=timezone.now())\n": "passed",
            '    client.table("profiles").update({"seen": True}).eq("id", 1).execute()\n': "failed",
            '    Visit.objects.filter(id=1).update(last_seen=timezone.now(), plan="pro")\n': "failed",
            "    Visit.objects.update_or_create(id=1, defaults={})\n": "failed",
        }
        for body, outcome in cases.items():
            with self.subTest(body.strip()):
                files = {"requirements.txt": "fastapi\n", "app/main.py": app + '@app.get("/a")\ndef a():\n' + body
                         + "    return {}\n"}
                with TempProject(files) as root:
                    self.assertEqual(run_check(app_003, root)["outcome"], outcome)


class LoggingHelperTest(unittest.TestCase):
    """What a logging function of the project does is left out: papermark's log() posts each message to Slack."""

    def check(self, name, body):
        helper = ("export async function %s(message: string) {\n"
                  "  await fetch(process.env.SLACK_WEBHOOK_URL!, { method: 'POST', body: JSON.stringify({ text: message }) });\n"
                  "}\n" % name)
        files = next_route(body % name, extra={"lib/utils.ts": helper,
                                               "tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./*"]}}}\n'})
        route = "app/api/thing/route.ts"
        files[route] = 'import { %s } from "@/lib/utils";\n' % name + files[route]
        with TempProject(files) as root:
            return run_check(app_003, root)

    def test_a_logging_helper_is_left_out(self):
        for name in ("log", "logError", "logToSlack"):
            with self.subTest(name):
                self.assertEqual(self.check(name, '  await %s("viewed");\n')["outcome"], "passed")

    def test_other_helpers_and_real_writes_still_count(self):
        found = self.check("notify", '  await %s("viewed");\n')["findings"]
        self.assertTrue(found and "POST request to another service" in found[0]["actually"], found)
        both = self.check("log", '  await %s("viewed");\n  await supabaseAdmin.from("views").insert({ at: 1 });\n')
        self.assertTrue(both["findings"] and "a Supabase insert on views" in both["findings"][0]["actually"],
                        both["findings"])


class TypeScriptHelpersTest(unittest.TestCase):
    """A helper written with type parameters or a declared type is followed into, not judged by its name."""

    def check(self, helper):
        files = next_route("  return Response.json(createResult(1));\n", extra={
            "lib/result.ts": helper, "tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./*"]}}}\n'})
        route = "app/api/thing/route.ts"
        files[route] = 'import { createResult } from "@/lib/result";\n' + files[route]
        with TempProject(files) as root:
            return run_check(app_003, root)

    def test_a_helper_that_only_reads(self):
        for helper in ("export const createResult = <T>(err: unknown): T[] => {\n  return [err as T];\n};\n",
                       "export function createResult<T extends object>(x: T): T[] {\n  return [x];\n}\n",
                       "type Make = (x: number) => number[];\nexport const createResult: Make = (x) => {\n"
                       "  return [x];\n};\n"):
            with self.subTest(helper.splitlines()[0]):
                self.assertEqual(self.check(helper)["outcome"], "passed")

    def test_a_helper_that_writes(self):
        helper = ('import { supabaseAdmin } from "@/lib/supabaseAdmin";\n'
                  "export const createResult = async <T>(x: T) => {\n"
                  '  await supabaseAdmin.from("results").insert({ x });\n};\n')
        found = self.check(helper)["findings"]
        self.assertTrue(found and found[0]["actually"].endswith(": a Supabase insert on results."),
                        found and found[0]["actually"])


class ExportListTest(unittest.TestCase):
    """Handlers exported under another name: export { handler as GET, handler as POST } (the NextAuth pattern)."""

    PACKAGE = {"package.json": '{"dependencies": {"next": "15.0.0"}}\n'}

    def methods(self, files):
        with TempProject(dict(self.PACKAGE, **files)) as root:
            ctx = context.Context(root)
            return sorted((h.method, h.path) for h in handlers.handlers(ctx))

    def test_a_handler_exported_under_a_method_name(self):
        route = ("async function handler(req: Request) {\n"
                 "  await supabase.from('subs').delete().eq('id', 1);\n  return Response.json({});\n}\n"
                 "export { handler as GET, handler as POST };\n")
        files = {"app/api/optout/route.ts": route}
        self.assertEqual(self.methods(files), [("GET", "/api/optout"), ("POST", "/api/optout")])
        with TempProject(dict(self.PACKAGE, **files)) as root:
            self.assertEqual(where(run_check(app_003, root)), [("app/api/optout/route.ts", 2)])

    def test_the_nextauth_pattern(self):
        route = ('import NextAuth from "next-auth";\n'
                 "const handler = NextAuth({ providers: [] });\n"
                 "export { handler as GET, handler as POST };\n")
        files = {"app/api/auth/[...nextauth]/route.ts": route}
        self.assertEqual(self.methods(files), [("GET", "/api/auth/[...nextauth]"), ("POST", "/api/auth/[...nextauth]")])
        with TempProject(dict(self.PACKAGE, **files)) as root:
            self.assertEqual(run_check(app_003, root)["outcome"], "passed", "NextAuth's own handler is not a write")

    def test_a_list_that_exports_from_another_module(self):
        self.assertEqual(self.methods({"app/api/x/route.ts": 'export { GET } from "../shared";\n'}), [])


class CommitWithNothingToSaveTest(unittest.TestCase):
    """A SQLAlchemy commit saves the session's pending changes: one the code the route runs leaves none to (a commit
    that ends a transaction before a stream, or one after a host's last call was stamped) is left out."""

    APP = ("from datetime import datetime, timezone\nfrom fastapi import FastAPI, Depends\n"
           "from sqlalchemy.orm import Session\n\napp = FastAPI()\n\n\n"
           "def get_session():\n    yield SessionLocal()\n\n\n"
           "def transact(session, work, *args):\n    result = work(session, *args)\n    session.commit()\n"
           "    return result\n\n\n"
           "def read_items(session):\n    return session.query(Item).all()\n\n\n"
           "def stamp(session, name):\n    row = session.get(Host, name)\n    if row is not None:\n"
           "        row.last_call_at = datetime.now(timezone.utc)\n\n\n"
           "def rename(session, name):\n    item = session.get(Item, 1)\n    item.name = name\n\n\n"
           "def tag(session, name):\n    item = session.get(Item, 1)\n    item.tags.append(name)\n\n\n"
           "class Inbox:\n    def mark_read(self, item):\n        item.read = True\n\n\n"
           "def opened_item(session: Session = Depends(get_session)):\n    item = session.get(Item, 1)\n"
           "    item.opened = True\n    return item\n\n\n")

    def outcome(self, route):
        files = {"requirements.txt": "fastapi\nsqlalchemy\n", "app/main.py": self.APP + route}
        with TempProject(files) as root:
            return run_check(app_003, root)["outcome"]

    def test_nothing_to_save(self):
        cases = {
            "read-only work handed over": ('@app.get("/items")\ndef items(session: Session = Depends(get_session)):\n'
                                           "    return transact(session, read_items)\n"),
            "a host's last call stamped": ('@app.get("/search")\ndef search(session: Session = Depends(get_session)):\n'
                                           '    transact(session, stamp, "hub")\n    return []\n'),
            "a transaction ended before a stream": (
                '@app.get("/file")\ndef file(session: Session = Depends(get_session)):\n'
                "    item = session.get(Item, 1)\n    path = item.path\n    session.commit()\n"
                "    return FileResponse(path)\n"),
        }
        for name, route in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(route), "passed")

    def test_methods_of_objects_the_project_does_not_make(self):
        """A list's append and a Redis client's pubsub are not the project's append and subscribe, which change rows."""
        classes = ("from redis import Redis\n\n\nclass Queue:\n    def append(self, item):\n"
                   "        self.items.append(item)\n\n\nclass Broker:\n    def subscribe(self, name):\n"
                   "        self.row.subscribed = True\n\n\n")
        route = ('@app.get("/stream")\ndef stream(redis: %s, session: Session = Depends(get_session)):\n'
                 "    channels = %s\n    channels.append(\"user\")\n    pubsub = redis.pubsub()\n"
                 "    pubsub.subscribe(*channels)\n    session.commit()\n    return {}\n")
        self.assertEqual(self.outcome(classes + route % ("Redis", "[]")), "passed")
        self.assertEqual(self.outcome(classes + route % ("Optional[Redis]", "list()")), "passed")
        for name, (annotation, channels) in {
                "an object of the project's": ("Broker", "[]"),
                "an object of no known class": ("", "[]"),
                "a list the function does not make": ("Redis", "get_channels()")}.items():
            with self.subTest(name):
                source = classes + route % (annotation, channels)
                if not annotation:
                    source = source.replace("redis: , ", "redis, ")
                self.assertEqual(self.outcome(source), "failed")

    def test_aliases_of_the_projects_own_classes(self):
        route = ('@app.get("/read")\ndef rd(inbox: %s, session: Session = Depends(get_session)):\n'
                 "    inbox.mark_read(session.get(Item, 1))\n    session.commit()\n    return {}\n")
        head = "from typing import Annotated\nfrom redis import Redis\n"
        for name, alias in {"annotated": "InboxDep = Annotated[Inbox, Depends(Inbox)]\n",
                            "twice": "Box = Inbox\nInboxDep = Annotated[Box, Depends(Inbox)]\n",
                            "quoted": 'InboxDep = Annotated["Inbox", Depends(make)]\n'}.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(head + alias + "\n\n" + route % "InboxDep"), "failed")
        library = "RedisDep = Annotated[Redis, Depends(get_redis)]\n\n\n"
        self.assertEqual(self.outcome(head + library + route % "RedisDep"), "passed")

    def test_a_change_to_save(self):
        cases = {
            "a column set in the work handed over": (
                '@app.get("/rename")\ndef r(session: Session = Depends(get_session)):\n'
                '    transact(session, rename, "x")\n    return {}\n'),
            "a collection an attribute holds": ('@app.get("/tag")\ndef t(session: Session = Depends(get_session)):\n'
                                                '    transact(session, tag, "x")\n    return {}\n'),
            "a column set in the route": ('@app.get("/seen")\ndef s(session: Session = Depends(get_session)):\n'
                                          "    item = session.get(Item, 1)\n    item.seen = True\n"
                                          "    session.commit()\n    return {}\n"),
            "a method of the project on an object not placed": (
                '@app.get("/read")\ndef rd(inbox, session: Session = Depends(get_session)):\n'
                "    inbox.mark_read(session.get(Item, 1))\n    session.commit()\n    return {}\n"),
            "a dependency that changes a row": (
                '@app.get("/open")\ndef o(item=Depends(opened_item), session: Session = Depends(get_session)):\n'
                "    session.commit()\n    return {}\n"),
            "a use time that is not the time": ('@app.get("/x")\ndef x(session: Session = Depends(get_session)):\n'
                                                "    row = session.get(Host, 1)\n    row.last_call_at = None\n"
                                                "    session.commit()\n    return {}\n"),
            "a session add": ('@app.get("/v")\ndef v(session: Session = Depends(get_session)):\n'
                              "    session.add(Visit())\n    session.commit()\n    return {}\n"),
        }
        for name, route in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(route), "failed")


class MirroredAnswerTest(unittest.TestCase):
    """An update that only stores what another service just answered (a GET that polls a generation API for a job's
    state) is left out: made under an if that tests the answer, every value from the answer or a literal."""

    POLL = ("  const res = await fetch(`https://api.example/predictions/${1}`%s);\n"
            "  if (res.ok) {\n"
            "    const answer = await res.json();\n"
            "    const state = answer.status || answer.state;\n"
            "%s"
            "  }\n")
    STORE = ('    if (state === "succeeded") {\n'
             "      await prisma.job.update({ where: { id: 1 }, data: { status: \"completed\", "
             "output: answer.outputs?.[0] ?? null%s } });\n"
             '    } else if (state === "failed") {\n'
             "      await prisma.job.update({ where: { id: 1 }, data: { status: \"failed\", "
             "error: answer.error || \"Generation failed\" } });\n"
             "    }\n")

    def outcome(self, body):
        with TempProject(next_route(body)) as root:
            return run_check(app_003, root)["outcome"]

    def test_an_answer_stored(self):
        cases = {
            "a job's state": self.POLL % ("", self.STORE % ""),
            "fetch with method GET": self.POLL % (', { method: "GET", headers: { "x-api-key": key } }',
                                                  self.STORE % ""),
            "a value built in steps": self.POLL % ("", (
                '    let text = "";\n'
                "    if (answer.output) {\n      text = answer.output.text;\n    }\n"
                "    if (text) {\n"
                "      await prisma.job.update({ where: { id: 1 }, data: { result: cleanJson(text.trim()) } });\n"
                "    }\n")),
            "a stripe subscription": ("  const sub = await stripe.subscriptions.retrieve(subId);\n"
                                      "  if (sub.status) {\n"
                                      "    await prisma.subscription.upsert({ where: { userId: 1 }, "
                                      "create: { userId: 1, status: sub.status }, "
                                      "update: { status: sub.status, periodEnd: new Date(sub.current_period_end * 1000) } "
                                      "});\n  }\n"),
            "supabase": self.POLL % ("", '    if (state) {\n      await supabaseAdmin.from("jobs").update('
                                         '{ status: answer.status }).eq("id", 1);\n    }\n'),
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "passed")

    def test_anything_else_is_a_change(self):
        cases = {
            "a value from the request": self.POLL % ("", self.STORE % (
                ', owner: new URL(req.url).searchParams.get("owner")')),
            "not under a test of the answer": (
                "  const res = await fetch(`https://api.example/predictions/${1}`);\n"
                "  const answer = await res.json();\n"
                "  await prisma.job.update({ where: { id: 1 }, data: { status: answer.status } });\n"),
            "a literal under a test of something else": (
                "  const res = await fetch(`https://api.example/predictions/${1}`);\n"
                "  if (process.env.DONE) {\n"
                '    await prisma.job.update({ where: { id: 1 }, data: { status: "done" } });\n  }\n'),
            "a name given the answer and the request": self.POLL % ("", (
                "    let status = answer.status;\n"
                '    status = new URL(req.url).searchParams.get("s");\n'
                "    if (state) {\n"
                "      await prisma.job.update({ where: { id: 1 }, data: { status: status } });\n    }\n")),
            "a create": self.POLL % ("", '    if (state) {\n      await prisma.job.create({ data: { status: state } });\n'
                                         "    }\n"),
            "a fetch whose options are not known": self.POLL % (", options", self.STORE % ""),
            "a shorthand of something else": self.POLL % ("", (
                '    const owner = new URL(req.url).searchParams.get("owner");\n'
                "    if (state) {\n      await prisma.job.update({ where: { id: 1 }, data: { state, owner } });\n"
                "    }\n")),
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "failed")

    def test_values_read_through_names_and_spreads(self):
        """A shorthand is its name, an object held in a name is read where it is declared, and a spread of a const
        object of fixed values (linkwarden's stripeStoreReset, imported from the project) writes nothing a request
        could choose."""
        retrieve = "  const sub = await stripe.subscriptions.retrieve(subId);\n  if (!sub) return Response.json({});\n"
        reset = ('import { Prisma } from "@prisma/client";\n'
                 "export const storeReset = { productId: null, storeMetadata: Prisma.DbNull, provider: \"STRIPE\" };\n")
        head = 'import { storeReset } from "../../../lib/reset";\n'

        def outcome(body, helper=reset):
            files = next_route(body, extra={"lib/reset.ts": helper})
            files["app/api/thing/route.ts"] = head + files["app/api/thing/route.ts"]
            with TempProject(files) as root:
                return run_check(app_003, root)["outcome"]
        passed = {
            "a shorthand": "  const { status, quantity } = sub;\n"
                           "  await prisma.subscription.update({ where: { userId: 1 }, data: { status, quantity } });\n",
            "a spread of fixed values": "  const status = sub.status;\n  await prisma.subscription.upsert({ where: "
                                        "{ userId: 1 }, create: { userId: 1, status, ...storeReset }, "
                                        "update: { status, ...storeReset } });\n",
            "an object held in a name": "  const data = { status: sub.status, cancelAt: null };\n"
                                        "  await prisma.subscription.update({ where: { userId: 1 }, data });\n",
            "spread from a name": "  const cleared = { priceId: null, status: null };\n"
                                  "  await prisma.subscription.upsert({ where: { userId: 1 }, update: cleared, "
                                  "create: { ...cleared, userId: 1 } });\n",
            "the name declared again after an earlier block": (
                "  if (!sub.items) {\n    const data = { status: null };\n"
                "    await prisma.subscription.update({ where: { userId: 1 }, data });\n  }\n"
                "  const data = { status: sub.status };\n"
                "  await prisma.subscription.update({ where: { userId: 1 }, data });\n"),
            "casts": "  await prisma.subscription.update({ where: { userId: 1 }, data: { provider: \"APPLE\" as const, "
                     "raw: sub.raw as unknown as Prisma.InputJsonValue } });\n",
        }
        for name, body in passed.items():
            with self.subTest(name):
                self.assertEqual(outcome(retrieve + body), "passed")
        failed = {
            "a held value from the request": '  const data = { status: sub.status, plan: new URL(req.url)'
                                             '.searchParams.get("plan") };\n'
                                             "  await prisma.subscription.update({ where: { userId: 1 }, data });\n",
            "a held object changed before the update": "  const data = { status: sub.status };\n"
                                                       "  data.plan = await req.text();\n"
                                                       "  await prisma.subscription.update({ where: { userId: 1 }, "
                                                       "data });\n",
            "a spread of the request": "  const body = await req.json();\n"
                                       "  await prisma.subscription.update({ where: { userId: 1 }, data: "
                                       "{ status: sub.status, ...body } });\n",
            "the one in scope from the request": (
                "  if (!sub.items) {\n    const data = { status: null };\n  }\n"
                '  const data = { status: sub.status, plan: new URL(req.url).searchParams.get("plan") };\n'
                "  await prisma.subscription.update({ where: { userId: 1 }, data });\n"),
            "declared only in a closed block": (
                "  if (sub.items) {\n    const data = { status: sub.status };\n  }\n"
                "  await prisma.subscription.update({ where: { userId: 1 }, data });\n"),
        }
        for name, body in failed.items():
            with self.subTest(name):
                self.assertEqual(outcome(retrieve + body), "failed")
        for name, helper in (("a let", reset.replace("export const", "export let")),
                             ("a value that is not fixed", reset.replace("productId: null", "productId: pick()"))):
            with self.subTest(name):
                self.assertEqual(outcome(retrieve + passed["a spread of fixed values"], helper), "failed")

    def test_an_answer_a_helper_returns(self):
        """A function of the project that reads another service, itself or through one it calls, gives its answer:
        dub's getConfigResponse(domain) asks Vercel for the domain's configuration."""
        vercel = ("const getVercelConfig = async (domain: string) => {\n"
                  "  return await fetch(`https://api.vercel.example/v6/domains/${domain}/config`, "
                  '{ method: "GET", headers: { Authorization: "Bearer x" } }).then((res) => res.json());\n};\n\n'
                  "export const getConfigResponse = async (domain: string) => {\n"
                  "  if (!domain) return { misconfigured: false };\n  return await getVercelConfig(domain);\n};\n")
        body = ('  const config = await getConfigResponse("a.example");\n'
                "  if (config.misconfigured) {\n"
                '    await prisma.domain.update({ where: { slug: "a.example" }, '
                "data: { verified: false, lastChecked: new Date() } });\n  }\n")
        head = 'import { getConfigResponse } from "../../../lib/vercel";\n'
        files = {"package.json": '{"dependencies": {"next": "15.0.0"}}\n',
                 "app/api/thing/route.ts": head + "export async function GET(req: Request) {\n" + body
                 + "  return Response.json({});\n}\n"}
        for name, helper, outcome in (
                ("read through another function", vercel, "passed"),
                ("a write to the service", vercel.replace('method: "GET"', 'method: "POST"'), "failed"),
                ("the database, not another service", "export const getConfigResponse = async (domain: string) => "
                 "prisma.domain.findFirst({ where: { slug: domain } });\n", "failed")):
            with self.subTest(name):
                with TempProject(dict(files, **{"lib/vercel.ts": helper})) as root:
                    self.assertEqual(run_check(app_003, root)["outcome"], outcome)

    def test_an_answer_tested_before_the_update(self):
        """An if that leaves when the answer says no, earlier on the update's path, makes the update depend on the
        answer as one that holds it does."""
        retrieve = "  const sub = await stripe.subscriptions.retrieve(subId);\n"
        update = "  await prisma.subscription.update({ where: { userId: 1 }, data: { status: sub.status, active: true } });\n"
        self.assertEqual(self.outcome(retrieve + "  if (!sub || !sub.status) return Response.json({});\n" + update),
                         "passed")
        for name, test in (("a test of something else", "  if (!subId) return Response.json({});\n"),
                           ("a test that does not leave", "  if (!sub) console.warn('no subscription');\n")):
            with self.subTest(name):
                self.assertEqual(self.outcome(retrieve + test + update), "failed")


    def test_a_closure_called_where_the_answer_allows(self):
        """A function held in a name that writes only literals is judged where it is called: a store sync that marks
        the caller's row inactive only when the store answers that the subscription lapsed."""
        retrieve = "  const state = await stripe.subscriptions.retrieve(subId);\n"
        closure = ("  const deactivate = async () => {\n    await prisma.subscription.updateMany({ where: { userId: 1 }, "
                   "data: { active: %s } });\n  };\n")
        self.assertEqual(self.outcome(closure % "false" + retrieve + "  if (!state) return deactivate();\n"
                                      "  if (state.status !== \"active\") { return deactivate(); }\n"), "passed")
        cases = {
            "called without a test": closure % "false" + retrieve + "  await deactivate();\n",
            "one call before the answer": closure % "false" + "  await deactivate();\n" + retrieve
                                          + "  if (!state) return deactivate();\n",
            "a test of something else": closure % "false" + retrieve + "  if (!subId) return deactivate();\n",
            "handed on": closure % "false" + retrieve + "  if (!state) return deactivate();\n"
                                                        "  setTimeout(deactivate, 10);\n",
            "a value of the request's": "  const body = await req.json();\n" + closure % "body.active" + retrieve
                                        + "  if (!state) return deactivate();\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "failed")

    def test_answers_from_the_app_and_play_stores(self):
        """The App Store Server API client's reads, and google-auth-library's client.request({ url }) with no method,
        are reads from another service, in a file that imports the library."""
        apple = ('import { AppStoreServerAPIClient } from "@apple/app-store-server-library";\n'
                 "const client = new AppStoreServerAPIClient(key, id, issuer, bundle, env);\n"
                 "export async function storeState(id: string) {\n"
                 "  const statuses = await client.%s(id);\n  return statuses.data;\n}\n")
        google = ('import { JWT } from "google-auth-library";\nconst getClient = () => new JWT({ keyFile: "k" });\n'
                  "export async function storeState(token: string) {\n"
                  "  const res = await getClient().request<{ active: boolean }>({ url: `https://play.example/${token}`%s });\n"
                  "  return res.data;\n}\n")
        body = ('  const state = await storeState("t");\n'
                "  if (!state) {\n    await prisma.subscription.update({ where: { userId: 1 }, data: { active: false } });\n"
                "  }\n")
        head = 'import { storeState } from "../../../lib/store";\n'
        files = {"package.json": '{"dependencies": {"next": "15.0.0"}}\n',
                 "app/api/thing/route.ts": head + "export async function GET(req: Request) {\n" + body
                 + "  return Response.json({});\n}\n"}
        for name, helper, outcome in (
                ("apple", apple % "getAllSubscriptionStatuses", "passed"),
                ("google", google % "", "passed"),
                ("google with GET", google % ', method: "GET"', "passed"),
                ("an apple write", apple % "extendSubscriptionRenewalDate", "failed"),
                ("a google POST", google % ', method: "POST"', "failed"),
                ("not the library", apple.replace("@apple/app-store-server-library", "./apple") % "getTransactionInfo",
                 "failed")):
            with self.subTest(name):
                with TempProject(dict(files, **{"lib/store.ts": helper})) as root:
                    self.assertEqual(run_check(app_003, root)["outcome"], outcome)


class SecretGateTest(unittest.TestCase):
    """A change a request reaches only after showing a secret in a header (a scheduler's Bearer CRON_SECRET) is left
    out: a link, a preview, a crawler or another site's page cannot send it."""

    WRITE = '  await supabaseAdmin.from("jobs").update({ done: true }).eq("id", 1);\n'
    INLINE = ('  const auth = req.headers.get("authorization");\n'
              '  if (!process.env.CRON_SECRET || auth !== `Bearer ${process.env.CRON_SECRET}`) {\n'
              '    return Response.json({ error: "Unauthorized" }, { status: 401 });\n  }\n')
    HELPERS = {"lib/cron.ts": (
        'import { timingSafeEqual } from "node:crypto";\n'
        "export function isAuthorizedCron(req: Request) {\n"
        '  const given = Buffer.from(req.headers.get("authorization") ?? "");\n'
        "  const want = Buffer.from(`Bearer ${process.env.CRON_SECRET}`);\n"
        "  return given.length === want.length && timingSafeEqual(given, want);\n}\n"
        "export function validateCronRequest(req: Request) {\n"
        '  if (req.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) {\n'
        '    return Response.json({ error: "Unauthorized" }, { status: 401 });\n  }\n  return null;\n}\n'
        "export async function verifyCron(req: Request) {\n"
        '  if (req.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) throw new Error("no");\n}\n'
        "export const withCron = (handler) => async (req: Request) => {\n"
        "  await verifyCron(req);\n  return handler(req);\n};\n")}
    IMPORT = 'import { isAuthorizedCron, validateCronRequest, verifyCron } from "../../../lib/cron";\n'

    def outcome(self, body, route=None):
        files = next_route(body, extra=self.HELPERS)
        if route is not None:
            files["app/api/thing/route.ts"] = route
        else:
            files["app/api/thing/route.ts"] = self.IMPORT + files["app/api/thing/route.ts"]
        with TempProject(files) as root:
            return run_check(app_003, root)["outcome"]

    def test_a_gate_before_the_change(self):
        cases = {
            "inline": self.INLINE + self.WRITE,
            "a helper that compares safely": ('  if (!isAuthorizedCron(req)) return new Response("no", { status: 401 });\n'
                                              + self.WRITE),
            "a helper's answer kept in a name": "  const denied = validateCronRequest(req);\n  if (denied) return denied;\n"
                                                + self.WRITE,
            "a helper that throws": "  await verifyCron(req);\n" + self.WRITE,
            "inside a try": ("  try {\n" + self.INLINE.replace("\n  ", "\n    ") + "  " + self.WRITE
                             + '  } catch (e) {\n    return new Response("err", { status: 500 });\n  }\n'),
            "a custom header": ('  if (req.headers.get("x-cron-secret") !== process.env.CRON_SECRET) {\n'
                                '    return new Response("no", { status: 401 });\n  }\n' + self.WRITE),
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "passed")
        wrapped = (ADMIN.replace("export const supabaseAdmin", "const supabaseAdmin")
                   + 'import { withCron } from "../../../lib/cron";\n'
                   "export const GET = withCron(async (req: Request) => {\n" + self.WRITE
                   + "  return Response.json({ ok: true });\n});\n")
        self.assertEqual(self.outcome("", route=wrapped), "passed")

    def test_anything_else_is_a_change(self):
        cases = {
            "the if leaves on a match": ('  if (req.headers.get("authorization") === `Bearer ${process.env.CRON_SECRET}`) {\n'
                                         "    return Response.json({ ok: true });\n  }\n" + self.WRITE),
            "checked only in production": (
                '  if (process.env.NODE_ENV === "production" && req.headers.get("authorization") !== '
                '`Bearer ${process.env.CRON_SECRET}`) {\n    return new Response("no", { status: 401 });\n  }\n'
                + self.WRITE),
            "after the change": self.WRITE + self.INLINE,
            "no secret": '  if (!req.headers.get("x-request-id")) {\n    return new Response("no", { status: 400 });\n  }\n'
                         + self.WRITE,
            "the if does not leave": ('  if (req.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) {\n'
                                      '    console.warn("bad cron");\n  }\n' + self.WRITE),
            "in a branch the change is not in": (
                '  if (req.method === "POST") {\n' + self.INLINE.replace("\n  ", "\n    ") + "  }\n" + self.WRITE),
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "failed")


class CreateIfMissingTest(unittest.TestCase):
    """A create that only makes a missing row, from nothing the request chose, is left out: a GET that opens it early
    makes what the app makes anyway (resolveAppUser(session.githubId) creating the caller's own users row)."""

    HELPER = ('import { supabaseAdmin } from "./supabaseAdmin";\n'
              "export async function resolveUser(githubId: string, login: string) {\n"
              "  const { data: existing } = await supabaseAdmin\n    .from(\"users\")\n    .select(\"id\")\n"
              '    .eq("github_id", githubId)\n    .single();\n'
              "%s"
              '  const { data } = await supabaseAdmin.from("users").upsert({ github_id: %s, github_login: login, '
              'updated_at: new Date().toISOString() }, { onConflict: "github_id" }).select("id").single();\n'
              "  return data;\n}\n")
    EXIT = "  if (existing) return existing;\n"
    SESSION = '  const session = await getServerSession();\n'

    def outcome(self, body, helper=None):
        files = next_route(self.SESSION + body,
                           extra={"lib/user.ts": helper if helper is not None else self.HELPER % (self.EXIT, "githubId")})
        files["app/api/thing/route.ts"] = 'import { resolveUser } from "../../../lib/user";\n' + \
            files["app/api/thing/route.ts"]
        with TempProject(files) as root:
            return run_check(app_003, root)["outcome"]

    def test_the_callers_own_row(self):
        self.assertEqual(self.outcome("  await resolveUser(session.githubId, session.login);\n"), "passed")

    def test_anything_else_is_a_change(self):
        cases = {
            "an id the request names": ('  const id = new URL(req.url).searchParams.get("id");\n'
                                        "  await resolveUser(id, session.login);\n", None),
            "a row other than the one looked up": ("  await resolveUser(session.githubId, session.login);\n",
                                                   self.HELPER % (self.EXIT, "session.otherId")),
            "no leaving when found": ("  await resolveUser(session.githubId, session.login);\n", self.HELPER % ("", "githubId")),
            "leaving when missing": ("  await resolveUser(session.githubId, session.login);\n",
                                     self.HELPER % ("  if (!existing) return null;\n", "githubId")),
        }
        for name, (body, helper) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body, helper), "failed")

    def test_a_helper_given_the_request(self):
        """A helper the route hands `req` may make the row, as long as what it passes on is not the request's."""
        def outcome(route, helper):
            files = next_route(route, extra={"lib/user.ts": self.HELPER % (self.EXIT, "githubId"),
                                             "lib/context.ts": 'import { resolveUser } from "./user";\n' + helper})
            files["app/api/thing/route.ts"] = 'import { contextFor } from "../../../lib/context";\n' + \
                files["app/api/thing/route.ts"]
            with TempProject(files) as root:
                return run_check(app_003, root)["outcome"]
        session = ("export async function contextFor(r: Request) {\n  const session = await getServerSession();\n"
                   "  return resolveUser(session.githubId, session.login);\n}\n")
        self.assertEqual(outcome("  await contextFor(req);\n", session), "passed")
        cases = {
            # the parameter is the request, under another name
            "read_from_it": ("  await contextFor(req);\n",
                             'export async function contextFor(r: Request) {\n  const id = new URL(r.url).'
                             'searchParams.get("id");\n  return resolveUser(id, "x");\n}\n'),
            "passed_on": ("  const body = await req.json();\n  await contextFor(body.id);\n",
                          'export async function contextFor(id: string) {\n  return resolveUser(id, "x");\n}\n'),
            "second_argument": ("  const body = await req.json();\n  await contextFor(1, body.id);\n",
                                'export async function contextFor(n: number, id: string) {\n'
                                '  return resolveUser(id, "x");\n}\n'),
            "rest_parameter": ("  const body = await req.json();\n  await contextFor(1, body.id);\n",
                               'export async function contextFor(...ids: string[]) {\n'
                               '  return resolveUser(ids[1], "x");\n}\n'),
            # its parameters cannot be read, so it may pass the request on
            "one_bare_parameter": ("  await contextFor(req);\n",
                                   'export const contextFor = r => resolveUser(new URL(r.url).searchParams.get("id"), '
                                   '"x");\n'),
        }
        for name, (route, helper) in cases.items():
            with self.subTest(name):
                self.assertEqual(outcome(route, helper), "failed")

    def test_upserts_that_only_fill_a_gap(self):
        cases = {
            "a prisma upsert with an empty update": ("  await prisma.preference.upsert({ where: { id: 1 }, "
                                                     'create: { id: 1, theme: "dark" }, update: {} });\n', "passed"),
            "a supabase upsert that ignores duplicates": ('  await supabaseAdmin.from("days").upsert({ day: "2026-01-01" }, '
                                                          "{ ignoreDuplicates: true });\n", "passed"),
            "the request's value": ("  const body = await req.json();\n"
                                    '  await supabaseAdmin.from("follows").upsert({ target: body.target }, '
                                    "{ ignoreDuplicates: true });\n", "failed"),
            "an update that changes a row": ("  await prisma.preference.upsert({ where: { id: 1 }, "
                                             'create: { id: 1, theme: "dark" }, update: { theme: "dark" } });\n',
                                             "failed"),
        }
        for name, (body, expected) in cases.items():
            with self.subTest(name):
                with TempProject(next_route(body)) as root:
                    self.assertEqual(run_check(app_003, root)["outcome"], expected)

    def test_made_in_the_branch_for_a_missing_row_and_with_drizzle(self):
        session = "  const session = await auth.api.getSession({ headers: req.headers });\n  const userId = session.user.id;\n"
        lookup = "  const [prefs] = await db.select().from(userPreferences).where(eq(userPreferences.userId, userId)).limit(1);\n"
        insert = '    await db.insert(userPreferences).values({ userId, theme: "system" }).returning();\n'
        cases = {
            "supabase, if missing": ("  const session = await getServerSession();\n"
                                     '  const { data: existing } = await supabaseAdmin.from("prefs").select("id")'
                                     '.eq("user_id", session.userId).single();\n'
                                     '  if (!existing) {\n    await supabaseAdmin.from("prefs").insert({ user_id: '
                                     'session.userId, theme: "dark" });\n  }\n', "passed"),
            "drizzle, if missing": (session + lookup + "  if (!prefs) {\n" + insert + "  }\n", "passed"),
            "drizzle, leaving when found": (session + lookup + "  if (prefs) return Response.json(prefs);\n"
                                            + insert, "passed"),
            "drizzle, nothing on a conflict": ('  await db.insert(visits).values({ day: "2026-01-01" })'
                                               ".onConflictDoNothing();\n", "passed"),
            "a value the request chose": (session + "  const body = await req.json();\n" + lookup
                                          + "  if (!prefs) {\n" + insert.replace('"system"', "body.theme") + "  }\n",
                                          "failed"),
            "a branch on something else": (session + lookup + "  const other = null;\n  if (!other) {\n" + insert
                                           + "  }\n", "failed"),
            "another row than the one looked up": (session + lookup + "  if (!prefs) {\n"
                                                   + insert.replace("{ userId,", "{ userId: session.user.otherId,")
                                                   + "  }\n", "failed"),
            "the request's value on a conflict": ("  const day = new URL(req.url).searchParams.get(\"day\");\n"
                                                  "  await db.insert(visits).values({ day }).onConflictDoNothing();\n",
                                                  "failed"),
        }
        for name, (body, expected) in cases.items():
            with self.subTest(name):
                with TempProject(next_route(body)) as root:
                    self.assertEqual(run_check(app_003, root)["outcome"], expected)


class DeadBranchTest(unittest.TestCase):
    """A change under an if that a call can never reach is left out: checkAuth(callback) leaves isGetMethod at its
    default of true, so `if (over && !isGetMethod)` never holds."""

    HELPER = ('import { supabaseAdmin } from "./supabaseAdmin";\n'
              "export async function checkAuth(callback: Function, isGetMethod = true) {\n"
              "  const user = await getUser();\n"
              "  if (user.over && %s) {\n"
              '    await supabaseAdmin.from("users").update({ warned: true }).eq("id", user.id);\n'
              "  }\n  return callback(user);\n}\n")

    def outcome(self, call, test="!isGetMethod"):
        files = next_route("  return %s;\n" % call, extra={"lib/auth.ts": self.HELPER % test})
        files["app/api/thing/route.ts"] = 'import { checkAuth } from "../../../lib/auth";\n' + \
            files["app/api/thing/route.ts"]
        with TempProject(files) as root:
            return run_check(app_003, root)["outcome"]

    def test_a_branch_the_call_cannot_reach(self):
        self.assertEqual(self.outcome("checkAuth(async (user) => Response.json(user))"), "passed")
        self.assertEqual(self.outcome("checkAuth(async (user) => Response.json(user))", "isGetMethod === false"),
                         "passed")

    def test_branches_a_call_can_reach(self):
        self.assertEqual(self.outcome("checkAuth(async (user) => Response.json(user), false)"), "failed",
                         "the call passes false")
        self.assertEqual(self.outcome("checkAuth(async (user) => Response.json(user))", "isGetMethod"), "failed",
                         "the default makes the term true")


if __name__ == "__main__":
    unittest.main()
