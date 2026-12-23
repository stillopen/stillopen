"""The migrations reader: final state across files, in name order."""
import unittest

import _path  # noqa: F401
from fixtures import TempProject
from lib import context, migrations

FIRST = """\
-- create table public.ignored (id int);
create table public.profiles (
  id uuid primary key,
  plan text not null default 'free',
  constraint plan_known check (plan in ('free', 'pro'))
);
alter table public.profiles enable row level security;
create policy "Own row" on public.profiles for update to authenticated
  using (auth.uid() = id) with check (auth.uid() = id);
create function public.grant_pro(target uuid, note text default 'x;y') returns void
language plpgsql security definer as $$ begin update public.profiles set plan = 'pro'; end; $$;
create function public.touch() returns trigger language plpgsql as $$ begin return new; end $$;
insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true), ('exports', 'exports', false);
"""
SECOND = """\
alter table public.profiles add column display_name text, add column if not exists bio text;
revoke update on table public.profiles from authenticated;
grant update (display_name, bio) on public.profiles to authenticated;
create trigger guard before insert or update on public.profiles for each row execute function public.touch();
revoke execute on function public.grant_pro(uuid, text) from public, anon;
alter function public.grant_pro(uuid, text) set search_path = '';
update storage.buckets set public = false where id = 'avatars';
create policy "Read exports" on storage.objects for select using (bucket_id = 'exports');
drop policy "Own row" on public.profiles;
drop table if exists public.gone;
"""


class ReadTest(unittest.TestCase):
    def setUp(self):
        files = {"supabase/migrations/20260102000000_second.sql": SECOND,
                 "supabase/migrations/20260101000000_first.sql": FIRST,
                 "tests/migrations/20260103000000_fixture.sql": "create table public.fixture (id int);"}
        self.project = TempProject(files)
        root = self.project.__enter__()
        self.ctx = context.Context(root)
        self.state = migrations.read(self.ctx)

    def tearDown(self):
        self.project.__exit__(None, None, None)

    def test_files_in_order(self):
        self.assertEqual(migrations.files(self.ctx), ["supabase/migrations/20260101000000_first.sql",
                                                      "supabase/migrations/20260102000000_second.sql"])
        self.assertEqual(self.state.versions, ["20260101000000", "20260102000000"])
        self.assertEqual(migrations.version("x/20260325090000_notes.sql"), "20260325090000")

    def test_tables_columns_and_rls(self):
        self.assertEqual(sorted(self.state.tables), [("public", "profiles")])
        table = self.state.tables[("public", "profiles")]
        self.assertEqual(table.columns, ["id", "plan", "display_name", "bio"])
        self.assertTrue(table.rls)
        self.assertEqual((table.file, table.line, table.rls_place.line),
                         ("supabase/migrations/20260101000000_first.sql", 2, 7))

    def test_grants_triggers_and_policies(self):
        key = ("public", "profiles")
        self.assertEqual(self.state.update_revoked[key], {"authenticated"})
        self.assertEqual(self.state.update_columns[key]["authenticated"], {"display_name", "bio"})
        self.assertEqual([p.line for p in self.state.triggers[key]], [4])
        self.assertEqual([(p.schema, p.table, p.command, p.roles, p.using) for p in self.state.policies],
                         [("storage", "objects", "select", ["public"], "bucket_id = 'exports'")])

    def test_functions(self):
        grant = self.state.functions[("public", "grant_pro")]
        self.assertEqual((grant.definer, grant.search_path, grant.returns, grant.line), (True, True, "void", 10))
        self.assertEqual(grant.arguments, "target uuid, note text default 'x;y'")
        self.assertEqual(grant.executable, {"anon": False, "authenticated": True, "public": False})
        self.assertEqual(grant.callers(), ["authenticated"])
        self.assertEqual(self.state.functions[("public", "touch")].returns, "trigger")

    def test_buckets(self):
        self.assertEqual({b.id: (b.public, b.line) for b in self.state.buckets.values()},
                         {"avatars": (False, 13), "exports": (False, 13)})


def replay(sql, name="supabase/migrations/20260101000000_a.sql", extra=None):
    files = {name: sql}
    files.update(extra or {})
    with TempProject(files) as root:
        return migrations.read(context.Context(root))


LOOP_TABLES = "create table public.sales (id uuid, organization_id uuid);\n" \
              "create table public.commissions (id uuid, organization_id uuid);\n"


class LoopTest(unittest.TestCase):
    """A DO block's loop over a literal array runs its EXECUTE format() statements for each name."""

    def test_each_name_gets_each_statement(self):
        state = replay(LOOP_TABLES + """\
do $$
declare t text;
begin
  foreach t in array array['sales', 'commissions'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('drop policy if exists %I on public.%I', 'tenant_' || t || '_all', t);
    execute format($f$
      create policy tenant_%s_all on public.%I for all
        using (organization_id in (select public.my_orgs()))
    $f$, t, t);
    execute format('revoke all on public.%I from anon', t);
  end loop;
end $$;
""")
        for name in ("sales", "commissions"):
            table = state.tables[("public", name)]
            self.assertTrue(table.rls, name)
            self.assertEqual(table.privileges["anon"], set(), name)
            self.assertEqual(table.privileges["authenticated"], set(migrations.COMMANDS), name)
        self.assertEqual(sorted((policy.table, policy.name) for policy in state.policies),
                         [("commissions", "tenant_commissions_all"), ("sales", "tenant_sales_all")])
        self.assertEqual(state.tables[("public", "sales")].rls_place.line, 3, "placed at the DO block")

    def test_literals_quoted_names_and_percent(self):
        state = replay('create table public."Mixed" (id int);\n' + """\
do $$ declare t text; begin
  foreach t in array array['Mixed'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('comment on table public.%I is %L', t, '100%% sure');
  end loop;
end $$;
""")
        self.assertTrue(state.tables[("public", "Mixed")].rls)

    def test_a_loop_that_may_not_run_is_not_read(self):
        guarded = LOOP_TABLES + """\
do $$ declare t text; begin
  if to_regrole('anon') is not null then
    foreach t in array array['sales'] loop
      execute format('alter table public.%I enable row level security', t);
    end loop;
  end if;
end $$;
"""
        self.assertFalse(replay(guarded).tables[("public", "sales")].rls, "inside an if")
        mixed = LOOP_TABLES + """\
do $$ declare t text; begin
  foreach t in array array['sales'] loop
    perform 1;
    execute format('alter table public.%I enable row level security', t);
  end loop;
end $$;
"""
        self.assertFalse(replay(mixed).tables[("public", "sales")].rls, "something else in the loop")
        unknown = LOOP_TABLES + """\
do $$ declare t text; begin
  foreach t in array array['sales'] loop
    execute format('alter table public.%1$I enable row level security', t);
  end loop;
end $$;
"""
        self.assertFalse(replay(unknown).tables[("public", "sales")].rls, "a position it does not read")
        other = LOOP_TABLES + """\
do $$ declare t text; begin
  foreach t in array array['sales'] loop
    execute format('alter table public.%I enable row level security', upper(t));
  end loop;
end $$;
"""
        self.assertFalse(replay(other).tables[("public", "sales")].rls, "an argument it cannot work out")

    def test_a_disable_in_the_loop_counts_too(self):
        state = replay(LOOP_TABLES + "alter table public.sales enable row level security;\n" + """\
do $$ declare t text; begin
  foreach t in array array['sales'] loop
    execute format('alter table public.%I disable row level security', t);
  end loop;
end $$;
""")
        self.assertFalse(state.tables[("public", "sales")].rls)


class HardeningTest(unittest.TestCase):
    def test_odd_names_do_not_raise(self):
        state = replay('create table public."weird,name" (id int);\ngrant select on table "weird,name" to anon;\n'
                       "grant update on public.\"weird,name\", public.other to authenticated;\n")
        self.assertIn(("public", "weird,name"), state.tables)

    def test_replace_keeps_privileges(self):
        create = "create function public.f(x numeric(10,2)) returns void language sql security definer as $$ select 1 $$;\n"
        revoke = "revoke execute on function public.f(numeric(10,2)) from public, anon, authenticated;\n"
        later = {"supabase/migrations/20260201000000_b.sql": create.replace("create function", "create or replace function")}
        state = replay(create + revoke, extra=later)
        self.assertEqual(state.functions[("public", "f")].executable,
                         {"anon": False, "authenticated": False, "public": False})
        self.assertEqual(state.functions[("public", "f")].file, "supabase/migrations/20260201000000_b.sql")

    def test_search_path_and_default_privileges(self):
        dump = ('CREATE FUNCTION "public"."g"() RETURNS "void" LANGUAGE "sql" SECURITY DEFINER\n'
                '    SET "search_path" TO \'\'\n    AS $$ select 1 $$;\n')
        self.assertTrue(replay(dump).functions[("public", "g")].search_path)
        hardened = ("alter default privileges in schema public revoke execute on functions from anon, authenticated;\n"
                    + dump)
        self.assertEqual(replay(hardened).functions[("public", "g")].executable,
                         {"anon": False, "authenticated": False, "public": True})
        globally = "alter default privileges for role postgres revoke execute on functions from public;\n" + hardened
        self.assertEqual(replay(globally).functions[("public", "g")].callers(), [])
        before = dump + ("alter default privileges in schema public revoke execute on functions from anon, "
                         "authenticated;\n")
        self.assertEqual(replay(before).functions[("public", "g")].executable,
                         {"anon": True, "authenticated": True, "public": True})

    def test_all_tables_renames_and_other_creates(self):
        state = replay("create table public.a (id int, plan text);\n"
                       "revoke update on public.a from authenticated;\n"
                       "grant update on all tables in schema public to authenticated;\n"
                       "alter table public.a rename to b;\n"
                       "create table public.c as select 1;\n"
                       "create table public.d partition of public.b for values in (1);\n"
                       "create extension if not exists postgis;\n")
        self.assertEqual(state.update_revoked[("public", "b")], set(), "the grants follow the renamed table")
        self.assertNotIn(("public", "a"), state.update_revoked)
        self.assertEqual(sorted(state.tables), [("public", "b"), ("public", "c"), ("public", "d")])
        self.assertEqual(state.extension_tables(), {("public", "spatial_ref_sys")})

    def test_bucket_values_and_conflicts(self):
        state = replay("insert into storage.buckets (id, name, public, allowed_mime_types)\n"
                       "values ('kyc-docs', 'kyc-docs', true, '{\"image/png\",\"application/pdf\"}');\n"
                       "insert into storage.buckets (id, name, public) values ('files', 'files', false)\n"
                       "on conflict (id) do update set public = true;\n")
        self.assertEqual({b.id: b.public for b in state.buckets.values()}, {"kyc-docs": True, "files": True})

    def test_signatures(self):
        self.assertEqual(migrations.signature("p_user uuid, p_amount int default 0, out total bigint"),
                         ("uuid", "integer"))
        self.assertEqual(migrations.signature('in uuid, variadic ids int4[], x double precision, "At" timestamptz, '
                                              "z numeric(10,2), t public.my_type, c varchar(20) = 'a'"),
                         ("uuid", "integer[]", "double precision", "timestamp with time zone", "numeric", "my_type",
                          "character varying"))
        self.assertEqual(migrations.signature(""), ())

    def test_functions_dropped_moved_and_altered(self):
        made = ("create function public.f(p uuid) returns void language sql security definer as $$ select 1 $$;\n"
                "create function public.f(p uuid, n int) returns void language sql security definer as $$ select 1 $$;\n"
                "create function public.g() returns trigger language plpgsql as $$ begin return new; end $$;\n")
        state = replay(made + "drop function public.f(uuid, integer);\n")
        self.assertEqual([f.signature for f in state.definitions[("public", "f")].values()], [("uuid",)])
        self.assertEqual(state.functions[("public", "f")].signature, ("uuid",))
        state = replay(made + "drop function public.f;\n")
        self.assertEqual(len(state.definitions[("public", "f")]), 2, "a name with two definitions needs its arguments")
        state = replay(made + "drop function if exists public.f(text), public.g();\n")
        self.assertEqual((len(state.definitions[("public", "f")]), ("public", "g") in state.functions), (2, False))
        state = replay(made + "alter function public.f(uuid) set schema private;\n"
                              "alter function public.g() rename to h;\n"
                              "alter function public.f(uuid, int) security invoker reset all;\n")
        self.assertEqual(sorted(state.definitions), [("private", "f"), ("public", "f"), ("public", "h")])
        self.assertEqual(state.functions[("public", "f")].definer, False)
        moved = state.functions[("private", "f")]
        self.assertEqual((moved.schema, moved.definer), ("private", True))
        state = replay(made + "create trigger t before update on public.x for each row execute function public.g();\n"
                              "alter function public.g() rename to h;\n")
        self.assertEqual(state.triggers[("public", "x")][0].function, ("public", "h"), "the trigger runs it still")
        state = replay(made + "revoke all on function public.f(uuid), public.f(uuid, int4) from public, anon;\n"
                              "grant execute on function public.f to anon;\n")
        self.assertEqual([f.executable for f in state.definitions[("public", "f")].values()],
                         [{"anon": True, "authenticated": True, "public": False}] * 2,
                         "a grant that PostgreSQL could not resolve is read as reaching each definition")
        pinned = made + "alter function public.f(uuid) set search_path = '';\n"
        self.assertTrue(replay(pinned).definitions[("public", "f")]["p uuid"].search_path)
        reset = pinned + "alter function public.f(uuid) reset search_path;\n"
        self.assertFalse(replay(reset).definitions[("public", "f")]["p uuid"].search_path)

    def test_tables_moved_altered_and_their_triggers(self):
        state = replay("create table public.a (id int, plan text, old text);\n"
                       "alter table public.a add column credits int, add primary key (id), add constraint c check "
                       "(true), drop column old, drop constraint c, rename column plan to tier;\n"
                       "alter table public.a rename column credits to balance;\n"
                       "create trigger t before update on public.a for each row execute function public.g();\n"
                       "create trigger u before update on public.a for each row execute function public.g();\n"
                       "alter table public.a disable trigger t, enable row level security;\n"
                       "drop trigger u on public.a;\n"
                       "alter table public.a set schema private;\n")
        table = state.tables[("private", "a")]
        self.assertEqual((table.columns, table.rls), (["id", "plan", "balance"], True),
                         "a rename joined to other actions is not one PostgreSQL accepts")
        self.assertEqual([(t.name, t.enabled) for t in state.triggers[("private", "a")]], [("t", False)])
        self.assertNotIn(("public", "a"), state.tables)

    def test_default_privileges_per_schema_and_globally(self):
        sql = ("alter default privileges for role postgres in schema public revoke update, delete on tables from "
               "authenticated;\n"
               "alter default privileges grant select on tables to public;\n"
               "alter default privileges for role postgres revoke all on tables from anon;\n"
               "create table public.a (id int);\ncreate table private.b (id int);\n")
        state = replay(sql)
        self.assertEqual(state.tables[("public", "a")].privileges,
                         {"anon": set(migrations.COMMANDS), "authenticated": {"select", "insert"},
                          "public": {"select"}})
        self.assertEqual(state.update_revoked[("public", "a")], {"authenticated"})
        self.assertEqual(state.tables[("private", "b")].privileges["authenticated"], set(migrations.COMMANDS))
        state = replay("create table public.a (id int);\ncreate table api.b (id int);\n"
                       "revoke all on all tables in schema api, public from anon;\n"
                       "revoke grant option for select on all tables in schema public from authenticated;\n")
        self.assertEqual([state.tables[key].privileges["anon"] for key in (("public", "a"), ("api", "b"))],
                         [set(), set()])
        self.assertEqual(state.tables[("public", "a")].privileges["authenticated"], set(migrations.COMMANDS))

    def test_large_files_stay_quick(self):
        import time
        sql = "".join("create table public.t%d (id int);\nalter table public.t%d enable row level security;\n"
                      "create policy p%d on public.t%d for select using (true);\n" % (n, n, n, n)
                      for n in range(4000))
        started = time.time()
        state = replay(sql)
        self.assertEqual(len(state.tables), 4000)
        self.assertLess(time.time() - started, 5)


class BlankTest(unittest.TestCase):
    def test_comments_strings_and_bodies(self):
        text = "select 'a -- b'; -- c\n/* d */ $tag$ e; $tag$ x"
        blank = migrations.blank_sql(text)
        self.assertEqual(len(blank), len(text))
        self.assertNotIn("c", blank.split("\n")[0][16:])
        self.assertEqual(blank.split("\n")[1].strip(), "x")


if __name__ == "__main__":
    unittest.main()
