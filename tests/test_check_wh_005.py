import unittest

import _path  # noqa: F401
from checks import wh_005
from fixtures import TempProject, demo_app, run_check, steps, where

MIGRATION = "supabase/migrations/20260201090000_subscriptions.sql"
ROUTE = "app/api/stripe/webhook/route.ts"
SQL = "create table subs (\n  id text primary key,\n  status text check (status in ('active', 'canceled'))\n);\n"
WRITER = ('export async function POST(req: Request) {\n  const event = await req.json();\n'
          '  if (event.type === "customer.subscription.updated") {\n'
          '    await save(event.data.object.id, event.data.object.status);\n  }\n}\n')


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(wh_005, demo_app("vulnerable"))
        self.assertEqual(where(result), [(MIGRATION, 5)])
        found = result["findings"][0]
        self.assertEqual(steps(found), [("entry", ROUTE, 29), ("flaw", MIGRATION, 5), ("impact", None, None)])
        self.assertEqual(found["trace"][1]["text"], "The database only accepts some statuses; it rejects incomplete, "
                                                    "incomplete_expired, past_due, paused, trialing, unpaid")

    def test_fixed_app(self):
        self.assertEqual(run_check(wh_005, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(wh_005, root)

    def test_short_list_with_a_writer(self):
        self.assertEqual(where(self.check({"db/schema.sql": SQL, "route.ts": WRITER})), [("db/schema.sql", 3)])

    def test_no_writer_or_a_complete_list_passes(self):
        self.assertEqual(self.check({"db/schema.sql": SQL})["outcome"], "passed")
        full = SQL.replace("'active', 'canceled'", ", ".join("'%s'" % s for s in wh_005.STRIPE_STATUSES))
        self.assertEqual(self.check({"db/schema.sql": full, "route.ts": WRITER})["outcome"], "passed")

    def test_unrelated_status_lists_and_comments_are_ignored(self):
        orders = "create table orders (\n  status text check (status in ('open', 'shipped'))\n);\n"
        commented = "-- status text check (status in ('active'))\ncreate table t (id int);\n"
        self.assertEqual(self.check({"a.sql": orders, "b.sql": commented, "route.ts": WRITER})["outcome"], "passed")

    def test_unrelated_tables_and_mapped_statuses_pass(self):
        express = ('app.post("/webhook", express.raw({ type: "application/json" }), async (req, res) => {\n'
                   '  const event = stripe.webhooks.constructEvent(req.body, req.headers["stripe-signature"], secret);\n'
                   '  if (event.type === "customer.subscription.updated") await syncAll(event.data.object.customer);\n'
                   "  res.status(200).end();\n});\n")
        invites = "create table team_invites (id uuid, status text check (status in ('pending', 'active', 'canceled')));\n"
        self.assertEqual(self.check({"server.js": express, "migrations/001.sql": invites, "route.ts": WRITER})["outcome"],
                         "passed")
        mapped = ('export async function POST(req: Request) {\n  const event = verify(await req.text());\n'
                  '  if (event.type === "customer.subscription.updated") {\n    const s = event.data.object;\n'
                  '    await db.from("profiles").update({ plan_status: ["active", "trialing"].includes(s.status) ? "active" '
                  ': "inactive" });\n  }\n}\n')
        column = "alter table profiles add column plan_status text check (plan_status in ('active', 'inactive'));\n"
        self.assertEqual(self.check({"route.ts": mapped, "supabase/migrations/1.sql": column})["outcome"], "passed")

    def test_more_constraint_forms(self):
        dump = ("CREATE TABLE subs (status text, CONSTRAINT subs_status_check "
                "CHECK ((status = ANY (ARRAY['active'::text, 'canceled'::text]))));\n")
        cast = "create table subs (\n  status text check (status::text in ('active', 'canceled'))\n);\n"
        enum = ("create type subscription_status as enum ('trialing', 'active', 'canceled');\n"
                "create table subs (id text, status subscription_status);\n")
        for name, sql in (("dump", dump), ("cast", cast), ("enum", enum)):
            with self.subTest(name):
                self.assertEqual(self.check({"schema.sql": sql, "route.ts": WRITER})["outcome"], "failed")

    def test_values_in_sql_comments_do_not_count(self):
        sql = ("create table subs (status text check (status in (\n 'active', 'canceled', 'incomplete', "
               "'incomplete_expired', 'past_due', 'paused',\n -- 'trialing', 'unpaid' not used yet\n 'x')));\n")
        result = self.check({"schema.sql": sql, "route.ts": WRITER})
        self.assertIn("trialing, unpaid", result["findings"][0]["actually"])

    UPSERT = ('import Stripe from "stripe";\nexport async function POST(req: Request) {\n'
              '  const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get("stripe-signature")!, s);\n'
              '  if (event.type === "customer.subscription.updated") {\n'
              "    const sub = event.data.object as Stripe.Subscription;\n"
              '    await supabase.from("subscriptions").upsert({ id: sub.id, status: sub.status });\n  }\n'
              '  return new Response("ok");\n}\n')
    ALL = ", ".join("'%s'" % status for status in wh_005.STRIPE_STATUSES)
    FIRST = "supabase/migrations/001_subscriptions.sql"
    SECOND = "supabase/migrations/002_statuses.sql"

    def migrated(self, first, second=None, writer=None):
        files = {self.FIRST: first, ROUTE: writer or self.UPSERT}
        if second is not None:
            files[self.SECOND] = second
        return self.check(files)

    def test_a_check_replaced_by_a_later_migration(self):
        """A reviewer's false positive: 002 drops the short check by the name PostgreSQL gave it and adds all eight."""
        first = ("create table subscriptions (\n  id text primary key,\n"
                 "  status text check (status in ('active', 'canceled', 'trialing', 'past_due'))\n);\n")
        fixed = ("alter table subscriptions drop constraint subscriptions_status_check;\n"
                 "alter table subscriptions add constraint subscriptions_status_check check (status in (%s));\n" % self.ALL)
        self.assertEqual(where(self.migrated(first)), [(self.FIRST, 3)], "the control")
        self.assertEqual(self.migrated(first, fixed)["outcome"], "passed")
        self.assertEqual(self.migrated(first, fixed.replace("if exists", "").replace(
            "drop constraint subscriptions_status_check", "drop constraint if exists subscriptions_status_check"))[
            "outcome"], "passed")
        table_level = first.replace("  status text check (status in", "  status text,\n  check (status in")
        self.assertEqual(self.migrated(table_level, fixed)["outcome"], "passed", "an unnamed table check")
        named = first.replace("status text check", "status text constraint subscriptions_status_ck check")
        self.assertEqual(where(self.migrated(named, fixed)), [(self.FIRST, 3)], "the drop names another constraint")
        added = fixed.split("\n", 1)[1].replace("subscriptions_status_check", "subscriptions_status_all")
        self.assertEqual(where(self.migrated(first, added)), [(self.FIRST, 3)], "the short check is still there")
        narrowed = ("alter table subscriptions drop constraint subscriptions_status_check;\n"
                    "alter table subscriptions add constraint subscriptions_status_check check (status in ('active'));\n")
        self.assertEqual(where(self.migrated(first.replace("'trialing', 'past_due'", "'trialing', 'past_due', "
                                                                                      "'incomplete', 'paused'"), narrowed)),
                         [(self.SECOND, 2)], "a later migration can narrow it")
        dropped = "alter table subscriptions drop column status;\nalter table subscriptions add column status text;\n"
        self.assertEqual(self.migrated(first, dropped)["outcome"], "passed", "the column dropped with its check")
        recreated = "drop table subscriptions;\ncreate table subscriptions (id text, status text);\n"
        self.assertEqual(self.migrated(first, recreated)["outcome"], "passed")

    def test_an_enum_given_a_value_later(self):
        """A reviewer's false positive: ALTER TYPE ... ADD VALUE 'paused' in a later migration."""
        statuses = [status for status in wh_005.STRIPE_STATUSES if status != "paused"]
        first = ("create type subscription_status as enum (%s);\n"
                 "create table subscriptions (id text primary key, status subscription_status);\n"
                 % ", ".join("'%s'" % status for status in statuses))
        result = self.migrated(first)
        self.assertEqual(where(result), [(self.FIRST, 1)])
        self.assertIn("rejects these Stripe statuses: paused.", result["findings"][0]["actually"])
        self.assertEqual(self.migrated(first, "alter type subscription_status add value 'paused';\n")["outcome"],
                         "passed")
        self.assertEqual(self.migrated(first, "alter type public.subscription_status add value if not exists 'paused' "
                                              "after 'past_due';\n")["outcome"], "passed")
        self.assertEqual(where(self.migrated(first.replace("'unpaid', ", "").replace(", 'unpaid'", ""),
                                             "alter type subscription_status add value 'paused';\n")),
                         [(self.FIRST, 1)], "unpaid is still missing")
        self.assertEqual(self.migrated(first, "alter table subscriptions alter column status type text;\n")["outcome"],
                         "passed", "the column no longer uses the enum")
        commented = "-- alter type subscription_status add value 'paused';\n"
        self.assertEqual(self.migrated(first, commented)["outcome"], "failed")

    def test_only_the_table_the_status_is_written_to(self):
        """A reviewer's false positive: a payments table's own status check, with the status written to
        subscriptions."""
        sql = ("create table subscriptions (id text primary key, status text);\n"
               "create table payments (id text primary key, status text check (status in ('succeeded', 'canceled')));\n")
        self.assertEqual(self.migrated(sql)["outcome"], "passed")
        short = sql.replace("status text);", "status text check (status in ('active', 'canceled')));")
        self.assertEqual(where(self.migrated(short)), [(self.FIRST, 1)])
        for writer in ('await db.insert(subscriptions).values({ id: sub.id, status: sub.status });',
                       "await prisma.subscription.upsert({ where: { id: sub.id }, create: { id: sub.id, status: "
                       "sub.status }, update: { status: sub.status } });",
                       'await knex("subscriptions").insert({ id: sub.id, status: sub.status });'):
            with self.subTest(writer):
                code = self.UPSERT.replace(
                    '    await supabase.from("subscriptions").upsert({ id: sub.id, status: sub.status });', "    " + writer)
                self.assertEqual(self.migrated(sql, writer=code)["outcome"], "passed")
                self.assertEqual(where(self.migrated(short, writer=code)), [(self.FIRST, 1)])
        unknown = self.UPSERT.replace('supabase.from("subscriptions").upsert({ id: sub.id, status: sub.status })',
                                      "save({ id: sub.id, status: sub.status })")
        self.assertEqual(where(self.migrated(sql, writer=unknown)), [(self.FIRST, 2)], "no table named: any table")
        django = ("def handle(event):\n    if event['type'] == 'customer.subscription.updated':\n"
                  "        sub = event['data']['object']\n"
                  "        Subscription.objects.update_or_create(id=sub['id'], defaults={'status': sub['status']})\n")
        billing = sql.replace("subscriptions", "billing_subscription")
        self.assertEqual(self.check({self.FIRST: billing, "billing/hooks.py": django})["outcome"], "passed")
        self.assertEqual(where(self.check({self.FIRST: billing.replace("status text);", "status text check (status in "
                                                                       "('active')));"), "billing/hooks.py": django})),
                         [(self.FIRST, 1)])

    def test_subscription_events_handled_by_prefix(self):
        """Found in review: a handler that tests `event.type.startsWith("customer.subscription.")` was not read."""
        short = "create table subscriptions (id text, status text check (status in ('active', 'canceled')));\n"
        prefixed = self.UPSERT.replace('event.type === "customer.subscription.updated"',
                                       'event.type.startsWith("customer.subscription.")')
        self.assertEqual(where(self.migrated(short, writer=prefixed)), [(self.FIRST, 1)])
        invoices = self.UPSERT.replace('event.type === "customer.subscription.updated"', 'event.type.startsWith("invoice.")')
        self.assertEqual(self.migrated(short, writer=invoices)["outcome"], "passed", "not subscription events")
        python = ("def handle(event):\n    if event['type'].startswith('customer.subscription.'):\n"
                  "        save(event['data']['object']['status'])\n")
        self.assertEqual(where(self.check({"s.sql": SQL, "hook.py": python})), [("s.sql", 3)])

    def test_python_writer(self):
        writer = ("def handle(event):\n    if event['type'] == 'customer.subscription.updated':\n"
                  "        save(event['data']['object']['status'])\n")
        self.assertEqual(where(self.check({"s.sql": SQL, "hook.py": writer})), [("s.sql", 3)])


if __name__ == "__main__":
    unittest.main()
