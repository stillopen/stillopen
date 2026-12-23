import unittest

import _path  # noqa: F401
from checks import db_001
from fixtures import TempProject, by_location, demo_app, line_text, run_check, steps, where
from lib import context, migrations

MIGRATION = "supabase/migrations/20260105090000_init.sql"


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(db_001, demo_app("vulnerable"))
        self.assertEqual(where(result), [(MIGRATION, 15), (MIGRATION, 31)])
        self.assertEqual({f["severity"] for f in result["findings"]}, {"critical"})

    def test_vulnerable_traces(self):
        app = demo_app("vulnerable")
        no_rls, policy = by_location(run_check(db_001, app))
        self.assertEqual(steps(no_rls), [("flaw", MIGRATION, 15), ("missing", MIGRATION, 22), ("impact", None, None)])
        self.assertEqual(no_rls["trace"][1]["mentions"], [22])
        self.assertTrue(line_text(app, MIGRATION, 22).startswith("-- alter table public.reports"))
        self.assertEqual(no_rls["headline"], "Your reports table is open to anyone on the internet")
        self.assertEqual(steps(policy), [("flaw", MIGRATION, 31), ("impact", None, None)])
        self.assertEqual(policy["headline"], "Anyone can change your report_previews table")

    def test_fixed_app(self):
        self.assertEqual(run_check(db_001, demo_app("fixed"))["outcome"], "passed")


class BlankSqlTest(unittest.TestCase):
    def test_keeps_lines_and_offsets(self):
        text = "a -- x\n/* y\n*/ 'it''s' $fn$ create table t $fn$ b"
        out = db_001.blank_sql(text)
        self.assertEqual(len(out), len(text))
        self.assertEqual(out.count("\n"), 2)
        self.assertNotIn("create", out)
        self.assertTrue(out.startswith("a ") and out.endswith(" b"))


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(db_001, root)

    def test_rls_enabled_in_a_later_migration_passes(self):
        result = self.check({"supabase/migrations/1_a.sql": "create table public.t (id int);\n",
                             "supabase/migrations/2_b.sql": "alter table t enable row level security;\n"})
        self.assertEqual(result["outcome"], "passed")

    def test_disabled_again_fires(self):
        result = self.check({"supabase/migrations/1_a.sql":
                             "create table t (id int);\nalter table t enable row level security;\n"
                             "alter table only public.t disable row level security;\n"})
        self.assertEqual(where(result), [("supabase/migrations/1_a.sql", 1)])

    def test_private_schema_and_function_bodies_are_ignored(self):
        result = self.check({"db/migrations/1.sql":
                             "create table private.audit (id int);\n"
                             "create function f() returns void as $$ create table public.x (id int); $$ language sql;\n"})
        self.assertEqual(result["outcome"], "passed")

    def test_select_true_for_anon_is_high_with_medium_confidence(self):
        result = self.check({"supabase/migrations/1.sql":
                             "create table t (id int, user_id uuid);\nalter table t enable row level security;\n"
                             'create policy "read" on t for select to anon using (true);\n'})
        finding = result["findings"][0]
        self.assertEqual((finding["severity"], finding["confidence"]), ("high", "medium"))

    def test_true_for_authenticated_only_passes(self):
        result = self.check({"supabase/migrations/1.sql":
                             "create table t (id int);\nalter table t enable row level security;\n"
                             'create policy "read" on t for select to authenticated using (true);\n'})
        self.assertEqual(result["outcome"], "passed")

    def test_no_migrations(self):
        self.assertEqual(self.check({"app.ts": ""})["outcome"], "not_applicable")


class OneFileTest(unittest.TestCase):
    """A project that keeps its Supabase migrations in one file, supabase/migrations.sql."""

    ONE = ("create table public.notes (id uuid primary key, owner_id uuid, body text);\n"
           "alter table public.notes enable row level security;\n"
           "create policy \"Anyone reads\" on public.notes for select to anon using (true);\n")

    def files_of(self, files):
        with TempProject(files) as root:
            ctx = context.Context(root)
            return migrations.files(ctx), migrations.read(ctx)

    def test_the_one_file_is_read(self):
        found, state = self.files_of({"supabase/migrations.sql": self.ONE, "supabase/config.toml": "[auth]\n"})
        self.assertEqual(found, ["supabase/migrations.sql"])
        self.assertTrue(state.tables[("public", "notes")].rls)
        self.assertEqual([(policy.name, policy.command) for policy in state.policies], [("Anyone reads", "select")])

    def test_one_source_in_order(self):
        """A migrations folder, else supabase/migrations.sql, else supabase/schema.sql: one source, never combined."""
        everything = {
            "supabase/migrations/20260101000000_init.sql": "create table public.a (id int);",
            "supabase/migrations.sql": "create table public.b (id int);",
            "supabase/schema.sql": "CREATE TABLE IF NOT EXISTS public.c (id int);",
            "supabase/policies.sql": "create policy p on public.a for select using (true);",
            "supabase/seed.sql": "create table public.d (id int); insert into public.d values (1);",
            "supabase/functions/x/schema.sql": "create table public.g (id int);",
            "db/schema.sql": "create table public.h (id int);",
            "tests/supabase/fixture.sql": "create table public.i (id int);"}
        found, _state = self.files_of(everything)
        self.assertEqual(found, ["supabase/migrations/20260101000000_init.sql"])
        del everything["supabase/migrations/20260101000000_init.sql"]
        self.assertEqual(self.files_of(everything)[0], ["supabase/migrations.sql"])
        del everything["supabase/migrations.sql"]
        self.assertEqual(self.files_of(everything)[0], ["supabase/schema.sql"])
        del everything["supabase/schema.sql"]
        self.assertEqual(self.files_of(everything)[0], [], "seed and policies files alone are not migrations")
        self.assertEqual(self.files_of({"backend/supabase/migrations.sql": "select 1;"})[0],
                         ["backend/supabase/migrations.sql"])
        self.assertEqual(self.files_of({"apps/a/supabase/schema.sql": "create table public.a (id int);",
                                        "apps/b/supabase/schema.sql": "create table public.b (id int);"})[0],
                         ["apps/a/supabase/schema.sql"], "one file, the first in name order, never both")

    def test_an_archive_inside_supabase_migrations_is_not_read(self):
        """Found on a held-out repository: supabase/migrations/old_migrations/ held the pre-consolidation files, which
        sort after the schema and turned row-level security back off. The Supabase CLI applies only the files
        directly in supabase/migrations; Prisma's folder per migration is still read."""
        found, _state = self.files_of({
            "supabase/migrations/00000000000000_schema.sql": "create table public.a (id int);",
            "supabase/migrations/old_migrations/20250101000000_init.sql": "alter table public.a disable row level security;",
            "prisma/migrations/20250101000000_init/migration.sql": "create table public.b (id int);"})
        self.assertEqual(found, ["prisma/migrations/20250101000000_init/migration.sql",
                                 "supabase/migrations/00000000000000_schema.sql"])

    def test_cloudflare_d1_migrations_are_not_read(self):
        """Found on a held-out repository: SQLite migrations for a Cloudflare D1 database, read as if they were Postgres,
        reported 36 tables without row-level security, which D1 does not have. The folders a wrangler config gives a
        D1 database (migrations_dir, or `migrations` beside the config when it names none) are left out."""
        supabase = {"supabase/migrations/20250101000000_init.sql": "create table public.a (id int);"}
        jsonc = ('{\n  // the app database\n  "d1_databases": [\n    { "binding": "APP_DB", '
                 '"migrations_dir": "cloudflare/migrations/data", },\n  ],\n}\n')
        found, _state = self.files_of(dict(supabase, **{
            "wrangler.jsonc": jsonc, "cloudflare/migrations/data/0001_init.sql": "create table users (id integer);"}))
        self.assertEqual(found, ["supabase/migrations/20250101000000_init.sql"])
        toml = '[[d1_databases]]\nbinding = "DB"\ndatabase_name = "app"\n\n[[env.production.d1_databases]]\n' \
               'binding = "DB"\nmigrations_dir = "db/d1" # SQLite\n\n[vars]\nX = "1"\n'
        found, _state = self.files_of(dict(supabase, **{
            "worker/wrangler.toml": toml, "worker/migrations/0001.sql": "create table t (id integer);",
            "worker/db/d1/0001.sql": "create table u (id integer);"}))
        self.assertEqual(found, ["supabase/migrations/20250101000000_init.sql"])
        self.assertEqual(self.files_of({"migrations/0001_init.sql": "create table public.a (id int);"})[0],
                         ["migrations/0001_init.sql"], "no wrangler config: a migrations folder is read")
        self.assertEqual(self.files_of({"migrations/0001_init.sql": "create table public.a (id int);",
                                        "wrangler.toml": 'name = "site"\n[vars]\nA = "1"\n'})[0],
                         ["migrations/0001_init.sql"], "a wrangler config without D1 leaves it alone")

    def test_a_stale_dump_does_not_mask_a_later_migration(self):
        """Found in review: a schema dump beside the folder was replayed after it and turned row-level security back
        on, which a later migration had turned off. Only the folder is read."""
        files = {
            "supabase/migrations/20260101000000_init.sql": "create table public.notes (id uuid primary key);\n"
                                                           "alter table public.notes enable row level security;\n",
            "supabase/migrations/20260301000000_open.sql": "alter table public.notes disable row level security;\n",
            "supabase/schema.sql": "CREATE TABLE IF NOT EXISTS \"public\".\"notes\" (id uuid primary key);\n"
                                   "ALTER TABLE \"public\".\"notes\" ENABLE ROW LEVEL SECURITY;\n"}
        with TempProject(files) as root:
            result = run_check(db_001, root)
        self.assertEqual(result["outcome"], "failed", result["reason"])

    def test_loose_files_are_never_combined(self):
        """Found in review: supabase/policies.sql, sorting before supabase/schema.sql, enabled row-level security on a
        table not made yet. Loose files are not combined, so their names cannot change what DB-001 reads."""
        schema = "create table public.notes (id uuid primary key, body text);\n"
        policies = ("alter table public.notes enable row level security;\n"
                    "create policy \"own notes\" on public.notes for select to authenticated using (auth.uid() = id);\n")
        results = []
        for name in ("policies.sql", "zz-policies.sql"):
            with TempProject({"supabase/schema.sql": schema, "supabase/" + name: policies}) as root:
                self.assertEqual(migrations.files(context.Context(root)), ["supabase/schema.sql"])
                result = run_check(db_001, root)
            results.append((result["outcome"], [made["title"] for made in result["findings"]]))
        self.assertEqual(results[0], results[1], "the policies file's name changes nothing")

    def test_recon_and_a_check_read_it(self):
        import recon
        with TempProject({"supabase/migrations.sql": self.ONE, "package.json": "{}"}) as root:
            mapped = recon.recon(context.Context(root))
            result = run_check(db_001, root)
        self.assertEqual(mapped["migrations"], ["supabase/migrations.sql"])
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual([(loc["path"], loc["line"]) for made in result["findings"] for loc in made["files"]],
                         [("supabase/migrations.sql", 3)])


INIT = "supabase/migrations/20260101000000_init.sql"
LATER = "supabase/migrations/20260201000000_fix.sql"
OPEN_TABLE = ("create table public.reports (id uuid, user_id uuid, body text);\n"
              "alter table public.reports enable row level security;\n")
OPEN_POLICY = "create policy open_access on public.reports for all to public using (true) with check (true);\n"


class FinalStateTest(unittest.TestCase):
    """DB-001 judges the final state the migrations leave (stage 5d, decision 4)."""

    def check(self, init, later=""):
        files = {INIT: init}
        if later:
            files[LATER] = later
        with TempProject(files) as root:
            return run_check(db_001, root)

    def state(self, sql):
        with TempProject({INIT: sql}) as root:
            return migrations.read(context.Context(root))

    def test_a_policy_dropped_later_is_not_reported(self):
        """The review's reproduction: an open policy a later migration dropped was still critical."""
        fixed = ("drop policy open_access on public.reports;\n"
                 "create policy owner_only on public.reports for all to authenticated using (auth.uid() = user_id) "
                 "with check (auth.uid() = user_id);\n")
        self.assertEqual(self.check(OPEN_TABLE + OPEN_POLICY, fixed)["outcome"], "passed")
        current = self.check(OPEN_TABLE + OPEN_POLICY)
        self.assertEqual([(made["severity"], made["files"][0]["line"]) for made in current["findings"]],
                         [("critical", 3)], "the control: a current open policy is still critical")
        self.assertIn("In the final state the migrations leave", current["findings"][0]["actually"])

    def test_policy_alter_rename_and_replace(self):
        altered = "alter policy open_access on public.reports using (auth.uid() = user_id) with check (false);\n"
        self.assertEqual(self.check(OPEN_TABLE + OPEN_POLICY, altered)["outcome"], "passed")
        renamed = ("alter policy open_access on public.reports rename to legacy;\n"
                   "drop policy legacy on public.reports;\n")
        self.assertEqual(self.check(OPEN_TABLE + OPEN_POLICY, renamed)["outcome"], "passed")
        narrowed_roles = "alter policy open_access on public.reports to authenticated;\n"
        self.assertEqual(self.check(OPEN_TABLE + OPEN_POLICY, narrowed_roles)["outcome"], "passed")
        reopened = "alter policy open_access on public.reports to anon;\n"
        self.assertEqual(self.check(OPEN_TABLE + "create policy open_access on public.reports for select to "
                                                 "authenticated using (true);\n", reopened)["outcome"], "failed")

    def test_a_table_dropped_and_made_again(self):
        replaced = ("drop table public.reports;\ncreate table public.reports (id uuid, user_id uuid);\n"
                    "alter table public.reports enable row level security;\n")
        self.assertEqual(self.check(OPEN_TABLE + OPEN_POLICY, replaced)["outcome"], "passed",
                         "a policy goes with its table")
        bare = "drop table public.reports;\ncreate table public.reports (id uuid);\n"
        result = self.check(OPEN_TABLE, bare)
        self.assertEqual([(made["files"][0]["path"], made["title"]) for made in result["findings"]],
                         [(LATER, "Public table without row-level security")], "the new table starts over")
        kept = "create table if not exists public.reports (id uuid);\n"
        self.assertEqual(self.check(OPEN_TABLE, kept)["outcome"], "passed", "if not exists changes nothing")

    def test_rls_turned_on_in_a_loop(self):
        bare = "create table public.reports (id uuid, user_id uuid);\n"
        loop = ("do $$ declare t text; begin\n"
                "  foreach t in array array['reports'] loop\n"
                "    execute format('alter table public.%I enable row level security', t);\n"
                "  end loop;\nend $$;\n")
        self.assertEqual(self.check(bare, loop)["outcome"], "passed")
        guarded = loop.replace("  foreach", "  if false then foreach").replace("end loop;", "end loop; end if;")
        self.assertEqual(self.check(bare, guarded)["outcome"], "failed", "a loop that may not run is not read")

    def test_a_renamed_table_keeps_its_policies(self):
        state = self.state(OPEN_TABLE + OPEN_POLICY + "alter table public.reports rename to archive;\n")
        self.assertEqual([(policy.table, policy.name) for policy in state.policies], [("archive", "open_access")])
        result = self.check(OPEN_TABLE + OPEN_POLICY, "alter table public.reports rename to archive;\n")
        self.assertEqual(result["findings"][0]["headline"], "Anyone can change your archive table")

    def test_grant_and_revoke(self):
        revoked = "revoke all on table public.reports from anon;\n"
        self.assertEqual(self.check(OPEN_TABLE + OPEN_POLICY, revoked)["outcome"], "passed")
        reads = "revoke insert, update, delete on public.reports from anon, authenticated;\n"
        made = self.check(OPEN_TABLE + OPEN_POLICY, reads)["findings"][0]
        self.assertEqual((made["severity"], made["title"]), ("high", "Policy lets anyone read every row"))
        regranted = revoked + "grant select on public.reports to public;\n"
        made = self.check(OPEN_TABLE + OPEN_POLICY, regranted)["findings"][0]
        self.assertEqual(made["severity"], "high")
        schema_wide = "revoke all on all tables in schema public from anon, authenticated;\n"
        self.assertEqual(self.check("create table public.notes (id int);\n", schema_wide)["outcome"], "passed",
                         "a table no client role may use is not open, row-level security or not")
        defaults = ("alter default privileges in schema public revoke all on tables from anon, authenticated;\n"
                    "create table public.notes (id int);\n")
        self.assertEqual(self.check(defaults)["outcome"], "passed")
        before = "create table public.notes (id int);\n" + defaults.splitlines()[0] + "\n"
        self.assertEqual(self.check(before)["outcome"], "failed", "default privileges change only later tables")
        state = self.state(OPEN_TABLE + "revoke update (body) on public.reports from anon;\n"
                                        "grant select (id) on public.reports to authenticated;\n")
        table = state.tables[("public", "reports")]
        self.assertEqual(table.privileges["anon"], set(migrations.COMMANDS), "a column revoke leaves the table's")
        self.assertEqual(table.column_privileges["authenticated"], {"select"})

    def test_grants_are_held_by_each_grantee_and_level(self):
        """The review of stage 5d: a revoke from public took anon's own grant away, and a column revoke the table's."""
        table = ("create table public.notes (id uuid, user_id uuid, body text);\n"
                 "alter table public.notes enable row level security;\n"
                 "create policy open_read on public.notes for select to anon using (true);\n")
        self.assertEqual(self.check(table)["outcome"], "failed", "the control")
        self.assertEqual(self.check(table, "revoke select on public.notes from anon;\n")["outcome"], "passed")
        self.assertEqual(self.check(table, "revoke select on public.notes from public;\n")["outcome"], "failed")
        self.assertEqual(self.check(table, "revoke select (body) on public.notes from anon;\n")["outcome"], "failed")
        only_columns = ("revoke select on public.notes from anon;\n"
                        "grant select (id) on public.notes to anon;\n")
        self.assertEqual(self.check(table, only_columns)["outcome"], "failed", "a column grant still reads every row")

    def test_dropping_two_tables_in_one_statement(self):
        other = OPEN_TABLE.replace("reports", "drafts")
        result = self.check(OPEN_TABLE + OPEN_POLICY + other, "drop table public.drafts, public.reports cascade;\n")
        self.assertEqual(result["outcome"], "passed")
        kept = self.check(OPEN_TABLE + OPEN_POLICY + other, "drop table if exists public.drafts;\n")
        self.assertEqual(kept["outcome"], "failed", "the control: the other table's open policy stays")

    def test_the_live_scan_reads_the_same_final_state(self):
        from lib import scan_supabase

        def left_open(init, later=""):
            files = {INIT: init, LATER: later} if later else {INIT: init}
            with TempProject(files) as root:
                return scan_supabase.left_open(context.Context(root), "reports")
        self.assertEqual(left_open(OPEN_TABLE + OPEN_POLICY), (INIT, 3, "a policy lets everyone read it"))
        self.assertIsNone(left_open(OPEN_TABLE + OPEN_POLICY, "drop policy open_access on public.reports;\n"))
        bare = "create table public.reports (id uuid);\n"
        self.assertEqual(left_open(bare), (INIT, 1, "its row-level security is off"))
        self.assertIsNone(left_open(bare, "revoke select on public.reports from anon;\n"))

    def test_mixed_policies_on_one_table(self):
        owner = ("create policy own on public.reports for select to authenticated using (auth.uid() = user_id);\n")
        made = self.check(OPEN_TABLE + owner + "create policy public_read on public.reports for select to anon "
                                               "using ((true));\n")["findings"]
        self.assertEqual([item["title"] for item in made], ["Policy lets anyone read every row"],
                         "a closed policy beside an open one leaves it open")
        narrowed = ("create policy only_published on public.reports as restrictive for select to anon "
                    "using (published);\n")
        self.assertEqual(self.check(OPEN_TABLE + OPEN_POLICY + narrowed)["findings"][0]["title"],
                         "Policy lets anyone change every row", "a restrictive policy narrows only what it covers")
        both = narrowed.replace("for select", "for all")
        self.assertEqual(self.check(OPEN_TABLE + OPEN_POLICY + both)["outcome"], "passed")
        restrictive_true = ("create policy r on public.reports as restrictive for all to anon using (true) "
                            "with check (true);\n")
        self.assertEqual(self.check(OPEN_TABLE + restrictive_true)["outcome"], "passed",
                         "a restrictive policy grants nothing")

    def test_a_table_moved_out_of_public(self):
        """The review's reproduction: a table moved to another schema was still reported as public."""
        audit = "create table public.audit_log (id bigint primary key, event text);\n"
        self.assertEqual(self.check(audit, "alter table public.audit_log set schema private;\n")["outcome"], "passed")
        self.assertEqual(self.check(audit, "alter table if exists public.audit_log set schema private;\n")["outcome"],
                         "passed")
        self.assertEqual(self.check(OPEN_TABLE + OPEN_POLICY, "alter table public.reports set schema private;\n")
                         ["outcome"], "passed", "its policies go with it")
        state = self.state(OPEN_TABLE + OPEN_POLICY + "alter table public.reports set schema private;\n")
        self.assertEqual([(policy.schema, policy.table) for policy in state.policies], [("private", "reports")])
        back = "alter table public.audit_log set schema private;\nalter table private.audit_log set schema public;\n"
        self.assertEqual(self.check(audit, back)["outcome"], "failed", "moved back, it is open again")
        self.assertEqual(self.check(audit, "-- alter table public.audit_log set schema private;\n")["outcome"],
                         "failed", "a statement in a comment never counts")
        self.assertEqual(self.check(audit, "alter table public.other set schema private;\n")["outcome"], "failed")

    def test_default_privileges_reach_only_what_they_can(self):
        made = "create table public.notes (id int);\n"
        for name, defaults, outcome in (
                ("postgres_per_schema", "alter default privileges for role postgres in schema public revoke all on "
                                        "tables from anon, authenticated;\n", "passed"),
                # Supabase grants anon and authenticated per schema, which a global revoke cannot take away
                ("global", "alter default privileges revoke all on tables from anon, authenticated;\n", "failed"),
                # another role's defaults do not reach the tables the migrations make as postgres
                ("other_role", "alter default privileges for role supabase_admin in schema public revoke all on "
                               "tables from anon, authenticated;\n", "failed"),
                ("granted_again", "alter default privileges in schema public revoke all on tables from anon, "
                                  "authenticated;\nalter default privileges in schema public grant select on tables "
                                  "to anon;\n", "failed")):
            with self.subTest(name):
                self.assertEqual(self.check(defaults + made)["outcome"], outcome)

    def test_comments_in_a_policy_never_count(self):
        """The review's reproduction: `-- was: using (true)` in a policy was read as its condition."""
        table = ("create table public.notes (id int primary key, owner uuid);\n"
                 "alter table public.notes enable row level security;\n")
        commented = {
            "line_comment": "create policy own on public.notes for select to anon\n  -- was: using (true)\n"
                            "  using (owner = auth.uid());\n",
            "block_comment": "create policy own on public.notes for select to anon /* using (true) */ "
                             "using (owner = auth.uid());\n",
            "inside": "create policy own on public.notes for select to anon using (\n  -- was: true\n"
                      "  owner = auth.uid() -- ) or (true\n);\n",
            "string": "create policy own on public.notes for select to anon using (owner = auth.uid() "
                      "and 'using (true)' <> '');\n",
            "altered": "create policy own on public.notes for select to anon using (owner = auth.uid());\n"
                       "alter policy own on public.notes -- using (true)\n  to anon;\n",
        }
        for name, sql in commented.items():
            with self.subTest(name):
                self.assertEqual(self.check(table + sql)["outcome"], "passed")
        still_open = {
            "comment_after": "create policy own on public.notes for select to anon using (true) -- was: using "
                             "(owner = auth.uid())\n;\n",
            "comment_inside": "create policy own on public.notes for select to anon using (\n  -- anyone\n  true\n);\n",
        }
        for name, sql in still_open.items():
            with self.subTest(name):
                self.assertEqual(self.check(table + sql)["outcome"], "failed")
        state = self.state(table + commented["inside"])
        self.assertEqual(state.policies[0].using.split(), ["owner", "=", "auth.uid()"])


CATALOGUE = (
    "create table products (\n  -- Product ID from Stripe, e.g. prod_1234.\n  id text primary key,\n  active boolean,\n"
    "  name text,\n  description text,\n  image text,\n  metadata jsonb\n);\n"
    "alter table products enable row level security;\n"
    'create policy "Allow public read-only access." on products for select using (true);\n'
    "create table prices (\n  id text primary key,\n  product_id text references products,\n  active boolean,\n"
    "  unit_amount bigint,\n  currency text check (char_length(currency) = 3),\n  metadata jsonb\n);\n"
    "alter table prices enable row level security;\n"
    'create policy "Allow public read-only access." on prices for select using (true);\n')


class CatalogueTest(unittest.TestCase):
    """Found on real projects: a Stripe price list that the pricing page shows to visitors, opened for reading on
    purpose, was reported high. A table that looks like a catalogue, under a policy whose name says it is public,
    is left out; one whose policy does not say so is reported low, to confirm."""

    def check(self, sql):
        with TempProject({MIGRATION: sql}) as root:
            return run_check(db_001, root)

    def test_a_price_list_read_by_everyone_on_purpose_passes(self):
        self.assertEqual(self.check(CATALOGUE)["outcome"], "passed")
        for name in ("Products are viewable by everyone", "Enable read access for all users", "anon_can_read",
                     "public_read"):
            with self.subTest(name):
                sql = CATALOGUE.replace("Allow public read-only access.", name)
                self.assertEqual(self.check(sql)["outcome"], "passed")

    def test_without_a_name_that_says_so_it_is_low(self):
        sql = CATALOGUE.replace('"Allow public read-only access."', "read_products")
        result = self.check(sql)
        self.assertEqual(where(result), [(MIGRATION, 11), (MIGRATION, 21)])
        found = result["findings"][0]
        self.assertEqual((found["severity"], found["confidence"]), ("low", "low"))
        self.assertIn("may be meant to be public", found["actually"])
        self.assertEqual([step[0] for step in steps(found)], ["flaw", "note", "impact"])

    def test_rows_tied_to_a_user_or_private_stay_high(self):
        cases = {
            "user_id": "user_id uuid", "camel_case": "userId uuid", "owner": "owner_id uuid",
            "author": "author_id uuid", "team": "team_id bigint", "created_by": "created_by uuid",
            "createdby": "createdBy uuid", "email": "email text", "useremail": "userEmail text",
            "api_key": "api_key text", "coupon_code": "code text", "ip": "ip_address inet",
            "references_auth_users": "seller_ref uuid references auth.users (id)", "quoted": '"ownerId" uuid',
        }
        for name, column in cases.items():
            with self.subTest(name):
                sql = CATALOGUE.replace("  image text,\n", "  image text,\n  %s,\n" % column)
                found = self.check(sql)["findings"]
                self.assertEqual([(item["severity"], item["confidence"]) for item in found],
                                 [("high", "medium")] * 2, "and the price list that references it")
        near = {"job_title": "job_title text", "hobby": "hobby text", "monkey": "monkey_name text",
                "currency_code_hint": "country text"}
        for name, column in near.items():
            with self.subTest(name):
                sql = CATALOGUE.replace("  image text,\n", "  image text,\n  %s,\n" % column)
                self.assertEqual(self.check(sql)["outcome"], "passed")

    def test_a_reference_to_a_tied_table_ties_it(self):
        sql = ("create table orders (id bigint primary key, user_id uuid references auth.users);\n"
               "alter table orders enable row level security;\n"
               "create table order_items (id bigint primary key, order_id bigint references public.orders (id), "
               "quantity int);\nalter table order_items enable row level security;\n"
               'create policy "Public read" on order_items for select using (true);\n')
        self.assertEqual([(item["severity"], item["confidence"]) for item in self.check(sql)["findings"]],
                         [("high", "medium")])
        sql = ("create table profiles (id uuid primary key references auth.users not null, full_name text);\n"
               "alter table profiles enable row level security;\n"
               'create policy "Public profiles" on profiles for select using (true);\n')
        self.assertEqual(self.check(sql)["findings"][0]["severity"], "high", "a table named for users is theirs")

    def test_a_column_added_later_ties_it(self):
        """The shape of a real project: items open to everyone, then given an owner, the open policy left as is."""
        sql = ("create table if not exists public.private_items (created_at timestamptz not null default now(),\n"
               "  id uuid not null default gen_random_uuid(), name varchar not null, description varchar not null);\n"
               "alter table public.private_items enable row level security;\n"
               "create policy select_all_policy on public.private_items for select using (true);\n"
               "alter table public.private_items add column if not exists owner_id uuid references auth.users (id);\n")
        found = self.check(sql)["findings"]
        self.assertEqual([(item["severity"], item["confidence"]) for item in found], [("high", "medium")])
        renamed = sql.replace("private_items", "items")
        renamed = renamed.replace("add column if not exists owner_id uuid", "add column if not exists seller uuid")
        self.assertEqual(self.check(renamed)["findings"][0]["severity"], "high", "a reference to auth.users ties it")

    def test_a_table_whose_columns_are_unknown_stays_high(self):
        sql = ("create table products as select * from staging_products;\n"
               "alter table products enable row level security;\n"
               'create policy "Allow public read-only access." on products for select using (true);\n')
        self.assertEqual(self.check(sql)["findings"][0]["severity"], "high")

    def test_writes_and_a_table_without_row_level_security_stay_critical(self):
        sql = CATALOGUE.replace("for select using (true)", "for all using (true)")
        self.assertEqual({item["severity"] for item in self.check(sql)["findings"]}, {"critical"})
        sql = CATALOGUE.replace("alter table products enable row level security;\n", "")
        self.assertEqual([(item["title"], item["severity"]) for item in self.check(sql)["findings"]],
                         [("Public table without row-level security", "critical")])

    def test_comments_and_strings_never_tie_a_table(self):
        sql = CATALOGUE.replace("  image text,\n", "  image text, -- user_id uuid references auth.users\n"
                                                     "  /* owner_id uuid */\n  kind text default 'email',\n")
        self.assertEqual(self.check(sql)["outcome"], "passed")
        sql = CATALOGUE.replace("product_id text references products", "product_id text -- references auth.users")
        self.assertEqual(self.check(sql)["outcome"], "passed")

    def test_the_live_scan_can_tell_it_apart(self):
        with TempProject({MIGRATION: CATALOGUE}) as root:
            ctx = context.Context(root)
            state = migrations.read(ctx)
            self.assertEqual([db_001.deliberately_public(ctx, state, policy) for policy in state.policies],
                             [True, True])


if __name__ == "__main__":
    unittest.main()
