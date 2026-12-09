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

    def test_python_writer(self):
        writer = ("def handle(event):\n    if event['type'] == 'customer.subscription.updated':\n"
                  "        save(event['data']['object']['status'])\n")
        self.assertEqual(where(self.check({"s.sql": SQL, "hook.py": writer})), [("s.sql", 3)])


if __name__ == "__main__":
    unittest.main()
