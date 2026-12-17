import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import db_005
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
from lib import jsonio

INIT = "supabase/migrations/20260101000000_init.sql"
LATER = "supabase/migrations/20260201000000_lock.sql"
DEFINER = ("create or replace function public.add_credits(target uuid, amount int)\nreturns void\n"
           "language sql\nsecurity definer\nas $$ update public.profiles set credits = credits + amount "
           "where id = target; $$;\n")


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(db_005, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("supabase/migrations/20260310090000_billing_tools.sql", 2)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "public.grant_pro(target uuid) is SECURITY DEFINER and anon and "
                                            "authenticated can still run it.")
        self.assertEqual(found["severity"], "high")
        self.assertEqual([step["kind"] for step in found["trace"]], ["flaw", "missing", "note", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(db_005, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class CodeTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(db_005, root)

    def test_callable_definers(self):
        cases = {
            "default": DEFINER,
            "public_only": DEFINER + "revoke execute on function public.add_credits(uuid, int) from public;\n",
            "regranted": DEFINER + "revoke execute on function public.add_credits(uuid, int) from anon, "
                         "authenticated;\ngrant execute on function public.add_credits(uuid, int) to anon;\n",
            "no_schema": DEFINER.replace("public.add_credits", "add_credits", 1),
            # public still holds EXECUTE, and anon and authenticated belong to it (Supabase: revoke from both)
            "roles_only": DEFINER + "revoke execute on function public.add_credits(uuid, int) from anon, "
                                    "authenticated;\n",
            "all_in_schema_roles_only": DEFINER + "revoke execute on all functions in schema public from anon, "
                                                  "authenticated;\n",
            "regranted_to_public": DEFINER + "revoke execute on function public.add_credits(uuid, int) from public, "
                                             "anon, authenticated;\ngrant execute on function public.add_credits(uuid, "
                                             "integer) to public;\n",
        }
        for name, sql in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({INIT: sql})["outcome"], "failed")

    def test_only_public_left_says_so(self):
        sql = DEFINER + "revoke execute on function public.add_credits(uuid, int) from anon, authenticated;\n"
        found = self.check({INIT: sql})["findings"][0]
        self.assertEqual(found["severity"], "high")
        self.assertEqual(found["trace"][1]["text"], "EXECUTE is revoked from anon and authenticated but not from "
                                                    "public, which every role belongs to")

    def test_signed_in_only_is_medium(self):
        sql = DEFINER + "revoke execute on function public.add_credits(uuid, int) from public, anon;\n"
        found = self.check({INIT: sql})["findings"][0]
        self.assertEqual(found["severity"], "medium")
        self.assertEqual(found["headline"], "Any signed-in user can run a database function that skips your access "
                                            "rules")

    def test_closed_or_harmless_pass(self):
        cases = {
            "revoked": DEFINER + "revoke execute on function public.add_credits(uuid, int) from public, anon, "
                                 "authenticated;\n",
            "all_in_schema": DEFINER + "revoke execute on all functions in schema public from public, anon, "
                                       "authenticated;\n",
            "all_in_two_schemas": DEFINER + "revoke execute on all functions in schema api, public from public, anon, "
                                            "authenticated;\n",
            "revoke_all": DEFINER + "revoke all on function public.add_credits from public, anon, authenticated;\n",
            "separately": DEFINER + "revoke execute on function public.add_credits(uuid, int) from public;\n"
                                    "revoke execute on function public.add_credits(uuid, int) from anon, "
                                    "authenticated;\n",
            "invoker": DEFINER.replace("security definer", "security invoker"),
            "made_invoker": DEFINER + "alter function public.add_credits(uuid, int) security invoker;\n",
            "private_schema": DEFINER.replace("public.add_credits", "private.add_credits", 1),
            "trigger": "create function public.touch() returns trigger language plpgsql security definer\n"
                       "as $$ begin new.updated_at = now(); return new; end $$;\n",
            "in_a_comment": "-- create function public.x() returns void security definer as $$ select 1 $$;\n",
        }
        for name, sql in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({INIT: sql})["outcome"], "passed")

    def test_review_shapes(self):
        replaced = {INIT: DEFINER + "revoke execute on function public.add_credits(uuid, int) from public, anon, "
                                    "authenticated;\n", LATER: DEFINER}
        self.assertEqual(self.check(replaced)["outcome"], "passed")
        typed = ("create function public.charge(amount numeric(10,2)) returns void language sql security definer\n"
                 "as $$ select 1 $$;\nrevoke execute on function public.charge(numeric(10,2)) from public, anon, "
                 "authenticated;\n")
        self.assertEqual(self.check({INIT: typed})["outcome"], "passed")
        # Supabase's documented pair: public's EXECUTE is a global default, anon's and authenticated's per schema
        hardened = ("alter default privileges for role postgres revoke execute on functions from public;\n"
                    "alter default privileges in schema public revoke execute on functions from anon, authenticated;\n"
                    + DEFINER)
        self.assertEqual(self.check({INIT: hardened})["outcome"], "passed")
        not_hardened = {
            "roles_only": "alter default privileges in schema public revoke execute on functions from anon, "
                          "authenticated;\n",
            # a per-schema revoke cannot take away a global default (PostgreSQL, ALTER DEFAULT PRIVILEGES)
            "public_per_schema": "alter default privileges in schema public revoke execute on functions from public, "
                                 "anon, authenticated;\n",
            # nor a global revoke a per-schema grant
            "roles_globally": "alter default privileges revoke execute on functions from public, anon, authenticated;\n",
            # another role's defaults never reach what the migrations create as postgres
            "other_role": "alter default privileges for role supabase_admin revoke execute on functions from public;\n"
                          "alter default privileges for role supabase_admin in schema public revoke execute on "
                          "functions from anon, authenticated;\n",
            "made_before": "",
        }
        for name, defaults in not_hardened.items():
            with self.subTest(name):
                sql = DEFINER + hardened if name == "made_before" else defaults + DEFINER
                self.assertEqual(self.check({INIT: sql})["outcome"], "failed")
        dump = ('CREATE FUNCTION "public"."f"() RETURNS "void" LANGUAGE "sql" SECURITY DEFINER\n'
                '    SET "search_path" TO \'\'\n    AS $$ select 1 $$;\n')
        found = self.check({INIT: dump})["findings"][0]
        self.assertNotIn("note", [step["kind"] for step in found["trace"]])

    def test_revoked_in_a_later_migration(self):
        lock = "revoke execute on function public.add_credits(uuid, int) from public, anon, authenticated;\n"
        self.assertEqual(self.check({INIT: DEFINER, LATER: lock})["outcome"], "passed")

    PINNED = ("create function public.add_credits(p_user uuid, p_amount int) returns void language plpgsql "
              "security definer set search_path = '' as $$ begin null; end; $$;\n")
    RESET = ("create function public.reset_usage(p_user uuid) returns void language plpgsql "
             "security definer set search_path = '' as $$ begin null; end; $$;\n")

    def test_dropped_moved_or_revoked_in_a_list(self):
        closed = {
            "dropped": "drop function if exists public.add_credits(uuid, int);\n",
            "dropped_by_name": "drop function public.add_credits;\n",
            "dropped_with_names": "drop function public.add_credits(p_user uuid, in p_amount integer) cascade;\n",
            "dropped_in_a_list": "drop function public.reset_usage(uuid), public.add_credits(uuid, int4);\n",
            "moved": "alter function public.add_credits(uuid, int) set schema private;\n",
            "revoked_in_a_list": "revoke execute on function public.add_credits(uuid, int), public.reset_usage(uuid) "
                                 "from public, anon, authenticated;\n",
        }
        for name, sql in closed.items():
            with self.subTest(name):
                result = self.check({INIT: self.PINNED, LATER: sql})
                self.assertEqual(result["outcome"], "passed")
        both = self.check({INIT: self.PINNED + self.RESET,
                           LATER: closed["revoked_in_a_list"] + "drop function if exists public.nothing();\n"})
        self.assertEqual(both["outcome"], "passed")

    def test_still_open_after_a_drop_or_move(self):
        still_open = {
            # drop function if exists of another signature drops nothing
            "other_signature": "drop function if exists public.add_credits(uuid);\n",
            "moved_back": "alter function public.add_credits(uuid, int) set schema private;\n"
                          "alter function private.add_credits(uuid, int) set schema public;\n",
            "renamed": "alter function public.add_credits(uuid, int) rename to grant_credits;\n",
            "list_names_one": "revoke execute on function public.reset_usage(uuid), public.reset_usage(text) "
                              "from public, anon, authenticated;\n",
            "dropped_and_made_again": "drop function public.add_credits(uuid, int);\n" + self.PINNED,
            "in_a_comment": "-- drop function public.add_credits(uuid, int);\n",
        }
        for name, sql in still_open.items():
            with self.subTest(name):
                result = self.check({INIT: self.PINNED, LATER: sql})
                self.assertEqual(result["outcome"], "failed")
                self.assertEqual(len(result["findings"]), 1)
        renamed = self.check({INIT: self.PINNED, LATER: still_open["renamed"]})["findings"][0]
        self.assertIn("public.grant_credits(", renamed["actually"])

    def test_each_overload_keeps_its_own_privileges(self):
        short = ("create function public.add_credits(p_user uuid) returns void language sql security definer\n"
                 "as $$ select 1 $$;\n")
        revoke_long = "revoke execute on function public.add_credits(uuid, int) from public, anon, authenticated;\n"
        result = self.check({INIT: short + self.PINNED + revoke_long})
        self.assertEqual(result["outcome"], "failed")
        self.assertIn("add_credits(p_user uuid)", result["findings"][0]["actually"])
        revoke_short = "revoke execute on function public.add_credits(uuid) from public, anon, authenticated;\n"
        self.assertEqual(self.check({INIT: short + self.PINNED + revoke_long + revoke_short})["outcome"], "passed")
        # a new overload made with create or replace starts with the default privileges, not the other one's
        replaced = short + revoke_short + self.PINNED.replace("create function", "create or replace function")
        self.assertEqual(self.check({INIT: replaced})["outcome"], "failed")
        # dropping one overload leaves the other
        dropped = short + self.PINNED + "drop function public.add_credits(uuid);\n"
        self.assertIn("add_credits(p_user uuid, p_amount int)",
                      self.check({INIT: dropped})["findings"][0]["actually"])


class RevokeLoopTest(unittest.TestCase):
    """A DO block that revokes EXECUTE from the functions of a schema one by one closes them, when its query only
    picks which functions it touches in ways that leave none callable."""

    LOOP = ("do $$\ndeclare\n  f regprocedure;\nbegin\n  for f in\n    select p.oid::regprocedure from pg_proc p\n"
            "    where %s\n  loop\n    execute format('revoke execute on function %%s from %s', f);\n"
            "  end loop;\nend $$;\n")
    WHERE = ("p.pronamespace = 'public'::regnamespace\n      and p.prokind in ('f', 'p')\n"
             "      and (has_function_privilege('anon', p.oid, 'EXECUTE')\n"
             "           or has_function_privilege('authenticated', p.oid, 'EXECUTE'))")
    ROLES = "PUBLIC, anon, authenticated"

    def outcome(self, lock, first=None):
        with TempProject({INIT: first or CodeTest.PINNED + CodeTest.RESET, LATER: lock}) as root:
            return run_check(db_005, root)

    def test_a_lockdown_loop_closes_them(self):
        cases = {
            "by its schema's oid": self.LOOP % (self.WHERE, self.ROLES),
            "joined to pg_namespace": self.LOOP.replace("from pg_proc p\n", "from pg_proc p join pg_namespace n on "
                                                        "n.oid = p.pronamespace\n") % (
                "n.nspname = 'public' and p.prosecdef", self.ROLES),
            "extensions left out": self.LOOP % (self.WHERE + " and not exists (select 1 from pg_depend d where "
                                                "d.objid = p.oid and d.deptype = 'e')", self.ROLES),
            "a record's column": self.LOOP.replace("f regprocedure", "r record").replace(
                "select p.oid::regprocedure from", "select p.oid::regprocedure as sig from").replace(
                "', f);", "', r.sig);").replace("for f in", "for r in") % (self.WHERE, self.ROLES),
        }
        for name, lock in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(lock)["outcome"], "passed")

    def test_what_a_loop_leaves_open(self):
        spared = self.outcome(self.LOOP % (self.WHERE + " and p.proname not in ('reset_usage')", self.ROLES))
        self.assertEqual(len(spared["findings"]), 1)
        self.assertIn("reset_usage", spared["findings"][0]["actually"])
        cases = {
            "public alone": self.LOOP % (self.WHERE, "PUBLIC"),
            "a condition not read": self.LOOP % (self.WHERE + " and p.proname like 'admin_%'", self.ROLES),
            "another schema": self.LOOP % ("p.pronamespace = 'private'::regnamespace", self.ROLES),
            "more in the loop": self.LOOP.replace("', f);", "', f);\n    raise notice 'x';") % (self.WHERE, self.ROLES),
            "another variable": self.LOOP.replace("', f);", "', g);") % (self.WHERE, self.ROLES),
            "a grant": self.LOOP.replace("revoke execute on function %%s from", "grant execute on function %%s to")
                       % (self.WHERE, self.ROLES),
            "in a comment": "-- " + (self.LOOP % (self.WHERE, self.ROLES)).replace("\n", "\n-- "),
        }
        for name, lock in cases.items():
            with self.subTest(name):
                self.assertEqual(len(self.outcome(lock)["findings"]), 2)

    def test_a_function_made_after_the_loop_stays_open(self):
        later = (self.LOOP % (self.WHERE, self.ROLES)) + CodeTest.RESET
        result = self.outcome(later, first=CodeTest.PINNED)
        self.assertEqual(len(result["findings"]), 1)
        self.assertIn("reset_usage", result["findings"][0]["actually"])

    def test_a_loop_over_named_functions_closes_those_alone(self):
        named = self.LOOP % ("p.pronamespace = 'public'::regnamespace and p.prosecdef\n"
                             "      and p.proname in ('add_credits', 'other_name')", self.ROLES)
        result = self.outcome(named)
        self.assertEqual(len(result["findings"]), 1)
        self.assertIn("reset_usage", result["findings"][0]["actually"])
        one = self.outcome(self.LOOP % (self.WHERE + " and p.proname = 'reset_usage'", self.ROLES))
        self.assertEqual(len(one["findings"]), 1)
        self.assertIn("add_credits", one["findings"][0]["actually"])

    def test_a_grant_to_the_service_role_beside_the_revoke(self):
        grant = "\n    execute format('grant execute on function %%s to service_role', f);"
        closed = self.LOOP.replace("', f);", "', f);" + grant, 1) % (self.WHERE, self.ROLES)
        self.assertEqual(self.outcome(closed)["outcome"], "passed")
        reopened = self.LOOP.replace("', f);", "', f);" + grant.replace("service_role", "authenticated, service_role"),
                                     1) % (self.WHERE, self.ROLES)
        self.assertEqual(len(self.outcome(reopened)["findings"]), 2)


class MigrationFoldersTest(unittest.TestCase):
    """A second migrations folder that locks down what supabase/migrations creates runs after it, whatever the paths'
    order; a file in supabase/migrations that PostgreSQL refuses makes nothing."""

    LOCK = ("do $$\ndeclare\n  f regprocedure;\nbegin\n  for f in\n    select p.oid::regprocedure from pg_proc p\n"
            "    where p.pronamespace = 'public'::regnamespace and p.proname in ('add_credits', 'reset_usage')\n"
            "  loop\n    execute format('revoke execute on function %s from PUBLIC, anon, authenticated', f);\n"
            "  end loop;\nend $$;\n")

    def check(self, files):
        with TempProject(files) as root:
            return run_check(db_005, root)

    def test_a_lockdown_folder_runs_after_the_one_it_names(self):
        made = {INIT: CodeTest.PINNED + CodeTest.RESET}
        self.assertEqual(self.check(dict(made, **{"scripts/migrations/003_lock_down.sql": self.LOCK}))["outcome"],
                         "passed")
        unrelated = "create table public.notes (id uuid primary key);\n"
        result = self.check(dict(made, **{"db/migrations/001_notes.sql": unrelated}))
        self.assertEqual(len(result["findings"]), 2)

    def test_a_folder_named_as_replaced_runs_first(self):
        current = {INIT: CodeTest.PINNED + CodeTest.RESET + self.LOCK}
        reopen = "grant execute on function public.add_credits(uuid, int) to anon;\n"
        self.assertEqual(self.check(dict(current, **{"supabase/legacy-migrations/001_old.sql": reopen}))["outcome"],
                         "passed")
        self.assertEqual(len(self.check(dict(current, **{"scripts/migrations/001_open.sql": reopen}))["findings"]), 1)

    def test_a_refused_file_makes_nothing(self):
        refused = (CodeTest.PINNED + "create function public.make_thing(p_user uuid, p_note text default null, "
                   "p_steps jsonb) returns void language sql security definer as $$ select 1 $$;\n")
        self.assertEqual(self.check({INIT: refused})["outcome"], "passed")
        fine = {
            "array default": "p_scopes text[] default array['read', 'write']::text[], p_more int default 1",
            "out after default": "p_note text default null, out p_id uuid",
            "variadic": "p_note text default null, variadic p_rest int[]",
        }
        for name, params in fine.items():
            with self.subTest(name):
                sql = CodeTest.PINNED + ("create function public.make_thing(p_user uuid, %s) returns void "
                                         "language sql security definer as $$ select 1 $$;\n" % params)
                self.assertEqual(len(self.check({INIT: sql})["findings"]), 2)
        outside = {"db/migrations/001_init.sql": refused}
        self.assertEqual(len(self.check(outside)["findings"]), 1)


class PolicyHelperTest(unittest.TestCase):
    """Found on a real chat app: read-only yes or no helpers that storage policies call were reported high, with a fix
    (revoke EXECUTE) that would break those policies, which run with the querying role's rights. They are reported
    low, with the fix Supabase gives (a schema the API does not expose). Definer functions that may write stay high."""

    HELPER = ("CREATE OR REPLACE FUNCTION public.non_private_file_exists(p_name text)\nRETURNS boolean\n"
              "LANGUAGE sql\nSECURITY DEFINER\nAS $$\n    SELECT EXISTS (\n        SELECT 1\n        FROM files\n"
              "        WHERE (id::text = (storage.foldername(p_name))[2]) AND sharing <> 'private'\n    );\n$$;\n")
    POLICY = ('CREATE POLICY "Allow public read access on non-private files"\n    ON storage.objects FOR SELECT TO '
              "public\n    USING (bucket_id = 'files' AND public.non_private_file_exists(name));\n")
    DELETER = ("CREATE OR REPLACE FUNCTION delete_storage_object(bucket TEXT, object TEXT, OUT status INT, OUT content "
               "TEXT)\nRETURNS RECORD\nLANGUAGE 'plpgsql'\nSECURITY DEFINER\nAS $$\nDECLARE\n  project_url TEXT := "
               "'http://kong.example:8000';\nBEGIN\n  SELECT INTO status, content result.status::INT, "
               "result.content::TEXT FROM extensions.http(('DELETE', project_url, NULL, NULL, NULL)"
               "::extensions.http_request) AS result;\nEND;\n$$;\n")

    def check(self, sql):
        with TempProject({INIT: sql}) as root:
            return run_check(db_005, root)

    def test_a_read_only_helper_of_a_policy_is_low(self):
        found = self.check(self.HELPER + self.POLICY)["findings"]
        self.assertEqual([(item["severity"], item["confidence"]) for item in found], [("low", "high")])
        self.assertIn("the policy \"Allow public read access on non-private files\" on storage.objects calls it",
                      found[0]["actually"])
        self.assertIn("schema the Data API does not expose", found[0]["fix_prompt"])
        self.assertNotIn("RLS", found[0]["headline"])
        self.assertLess(len(found[0]["headline"]), 80)
        self.assertEqual([step["kind"] for step in found[0]["trace"]], ["flaw", "missing", "note", "note", "impact"])
        unqualified = self.POLICY.replace("public.non_private_file_exists", '"non_private_file_exists"')
        self.assertEqual(self.check(self.HELPER + unqualified)["findings"][0]["severity"], "low")
        on_a_table = ("create table public.files (id uuid primary key, sharing text);\n"
                      "create policy shared on public.files for select\n"
                      "  using (public.non_private_file_exists(id::text));\n")
        self.assertEqual(self.check(self.HELPER + on_a_table)["findings"][0]["severity"], "low")

    def test_helpers_that_stay_high(self):
        cases = {
            "no policy calls it": self.HELPER,
            "only named in a string": self.HELPER + self.POLICY.replace("public.non_private_file_exists(name)",
                                                                        "'non_private_file_exists(name)' <> ''"),
            "another schema's function of that name": self.HELPER + self.POLICY.replace("public.non_private",
                                                                                        "private.non_private"),
            "it writes": self.HELPER.replace("SELECT EXISTS (", "UPDATE files SET sharing = 'x';\n    SELECT EXISTS (")
                         + self.POLICY,
            "it answers with data": self.HELPER.replace("RETURNS boolean", "RETURNS text").replace(
                "SELECT EXISTS (\n        SELECT 1", "SELECT (\n        SELECT sharing") + self.POLICY,
            "it calls another function": self.HELPER.replace("storage.foldername(p_name)", "public.lookup(p_name)")
                                         + self.POLICY,
        }
        for name, sql in cases.items():
            with self.subTest(name):
                self.assertEqual([item["severity"] for item in self.check(sql)["findings"]], ["high"])

    def test_definers_that_write_through_storage_stay_high(self):
        """The same project's real flaw: a definer that deletes any stored file over HTTP, and its wrapper."""
        wrapper = ("CREATE OR REPLACE FUNCTION delete_storage_object_from_bucket(bucket_name TEXT, object_path TEXT, "
                   "OUT status INT, OUT content TEXT)\nRETURNS RECORD\nLANGUAGE 'plpgsql'\nSECURITY DEFINER\nAS $$\n"
                   "BEGIN\n  SELECT INTO status, content result.status, result.content FROM "
                   "public.delete_storage_object(bucket_name, object_path) AS result;\nEND;\n$$;\n")
        found = self.check(self.DELETER + wrapper + self.HELPER + self.POLICY)["findings"]
        self.assertEqual(sorted((item["actually"].split("(")[0], item["severity"]) for item in found),
                         [("public.delete_storage_object", "high"),
                          ("public.delete_storage_object_from_bucket", "high"),
                          ("public.non_private_file_exists", "low")])


class LiveTest(unittest.TestCase):
    def check(self, functions, files=None):
        folder = tempfile.mkdtemp(prefix="stillopen-supabase-")
        database = {"tables": []} if functions is None else {"functions": functions}
        jsonio.dump({"provider": "supabase", "source": "fixture", "collected_at": "2026-12-05T00:00:00Z",
                     "operations": ["database"], "items": {"auth": {}, "database": database}},
                    os.path.join(folder, "supabase.json"))
        try:
            with TempProject(files or {"a.ts": ""}) as root:
                return run_check(db_005, root, folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    ROW = {"schema": "public", "name": "admin_reset", "arguments": "", "returns": "void", "security_definer": True,
           "executable_by": ["anon", "authenticated", "postgres", "service_role"], "search_path": None}

    def test_live_functions(self):
        result = self.check([self.ROW])
        self.assertEqual(where(result), [("supabase: database.functions.public.admin_reset", 1)])
        closed = dict(self.ROW, executable_by=["postgres", "service_role"])
        self.assertEqual(self.check([closed])["outcome"], "passed")
        invoker = dict(self.ROW, security_definer=False)
        self.assertEqual(self.check([invoker])["outcome"], "passed")

    def test_not_twice_and_unknown(self):
        row = dict(self.ROW, name="add_credits")
        self.assertEqual(where(self.check([row], {INIT: DEFINER})), [(INIT, 1)])
        self.assertEqual(self.check(None)["outcome"], "could_not_check")


if __name__ == "__main__":
    unittest.main()
