import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import db_003, db_005, db_006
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
        self.assertEqual(self.check({INIT: refused})["outcome"], "could_not_check")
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


class SignedInTest(unittest.TestCase):
    """A definer function signed-in users are meant to call: anon cannot run it, it is granted to authenticated by
    name, and its body compares who calls with something."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(db_005, root)

    @staticmethod
    def function(body, name="rename_team", language="plpgsql", grant=True, revoke="public, anon"):
        sql = ("create or replace function public.%s(p_team uuid, p_name text) returns void language %s "
               "security definer set search_path = ''\nas $$\n%s\n$$;\n" % (name, language, body))
        if revoke:
            sql += "revoke execute on function public.%s(uuid, text) from %s;\n" % (name, revoke)
        if grant:
            sql += "grant execute on function public.%s(uuid, text) to authenticated;\n" % name
        return sql

    MEMBER = ("begin\n  if not exists (select 1 from public.members m where m.team_id = p_team and m.user_id = "
              "auth.uid()) then\n    raise exception 'forbidden';\n  end if;\n  update public.teams set name = p_name "
              "where id = p_team;\nend")
    UPDATE = "  update public.teams set name = p_name where id = p_team;\n"
    IS_MEMBER = ("create function public.is_member(t uuid) returns boolean language sql stable\nas $$ select exists ("
                 "select 1 from public.members where team_id = t and user_id = auth.uid()) $$;\n")
    LOG = ("create function public.log_action(p_user uuid, p_team uuid) returns void language sql\nas $$ insert into "
           "public.audit (user_id, team_id) values (p_user, p_team) $$;\n")

    def test_a_function_that_compares_its_caller_is_not_reported(self):
        cases = {
            "member": self.MEMBER,
            "through_a_helper": "begin\n  if not public.is_member(p_team) then raise exception 'forbidden'; end if;\n"
                                + self.UPDATE + "end",
            "two_helpers_in": "begin\n  if not public.can_edit(p_team) then raise exception 'forbidden'; end if;\n"
                              + self.UPDATE + "end",
            "null_or_a_role": "begin\n  if auth.uid() is null or not public.is_member(p_team) then raise exception "
                              "'forbidden'; end if;\n" + self.UPDATE + "end",
            "variable": "declare v_user uuid := auth.uid();\nbegin\n  update public.teams set name = p_name where id = "
                        "p_team and owner_id = v_user;\nend",
            "assigned": "declare v_user uuid;\nbegin\n  v_user = auth.uid();\n  update public.teams set name = p_name "
                        "where id = p_team and owner_id = v_user;\nend",
            "select_into": "declare v_user uuid;\nbegin\n  select auth.uid() into v_user;\n  if v_user is distinct from "
                           "(select owner_id from public.teams where id = p_team) then raise exception 'no'; end if;\n"
                           + self.UPDATE + "end",
            "selected": "begin\n  update public.teams set name = p_name where id = p_team and owner_id = "
                        "(select auth.uid());\nend",
            "claim": "begin\n  update public.teams set name = p_name where id = p_team and owner_id::text = "
                     "auth.jwt() ->> 'sub';\nend",
            "cast_on_the_left": "begin\n  if auth.uid()::text <> (select owner_id::text from public.teams where id = "
                                "p_team) then raise exception 'no'; end if;\n" + self.UPDATE + "end",
            "not_equal": "begin\n  if (select owner_id from public.teams where id = p_team) != auth.uid() then "
                         "raise exception 'no'; end if;\n" + self.UPDATE + "end",
            "in_a_list": "begin\n  update public.teams set name = p_name where id = p_team and owner_id in "
                         "(auth.uid(), p_team);\nend",
            "in_a_query": "begin\n  if auth.uid() not in (select user_id from public.members where team_id = p_team) "
                          "then raise exception 'no'; end if;\n" + self.UPDATE + "end",
            "in_parentheses": "declare v_user uuid := auth.uid();\nbegin\n  if (v_user = (select owner_id from "
                              "public.teams where id = p_team)) then\n" + self.UPDATE + "  end if;\nend",
        }
        helpers = self.IS_MEMBER + ("create function public.can_edit(t uuid) returns boolean language sql stable\n"
                                    "as $$ select public.is_member(t) $$;\n")
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({INIT: helpers + self.function(body)})["outcome"], "passed")
        sql_body = ("update public.teams set name = p_name where id = p_team and owner_id = auth.uid()")
        self.assertEqual(self.check({INIT: self.function(sql_body, language="sql")})["outcome"], "passed")

    def test_what_is_no_check_of_the_caller(self):
        cases = {
            # signed in or not says nothing of whose team it is
            "null_test": "begin\n  if auth.uid() is null then raise exception 'sign in'; end if;\n" + self.UPDATE + "end",
            "not_null": "begin\n  if auth.uid() is not null then\n" + self.UPDATE + "  end if;\nend",
            "written_into_a_row": "begin\n  update public.teams set name = p_name, updated_by = auth.uid() where id = "
                                  "p_team;\nend",
            "set_list": "begin\n  update public.teams set updated_at = now(), updated_by = auth.uid() where id = "
                        "p_team;\nend",
            "inserted": "begin\n  insert into public.members (team_id, user_id) values (p_team, auth.uid());\nend",
            "handed_on": "begin\n  perform public.log_action(auth.uid(), p_team);\n" + self.UPDATE + "end",
            "named_argument": "begin\n  perform public.log_action(p_user => auth.uid(), p_team => p_team);\n"
                              + self.UPDATE + "end",
            # p_user here names the argument of log_action, not a variable of this body
            "old_named_argument": "begin\n  perform public.log_action(p_user := auth.uid(), p_team := p_team);\n"
                                  "  update public.teams set name = p_name where id = p_team and p_user = p_team;\nend",
            "variable_only_tested": "declare v_user uuid := auth.uid();\nbegin\n  if v_user is null then raise "
                                    "exception 'sign in'; end if;\n" + self.UPDATE + "end",
            "in_a_comment_or_string": "begin\n  -- where user_id = auth.uid()\n  raise notice 'user_id = auth.uid()';"
                                      "\n" + self.UPDATE + "end",
            "another_auth_function": "begin\n  if auth.role() <> 'authenticated' then raise exception 'no'; end if;\n"
                                     + self.UPDATE + "end",
        }
        for name, body in cases.items():
            with self.subTest(name):
                result = self.check({INIT: self.LOG + self.function(body)})
                self.assertEqual(where(result), [(INIT, 3)])
                self.assertEqual(result["findings"][0]["severity"], "medium")

    def test_what_is_no_grant_to_signed_in_users(self):
        cases = {
            # Supabase's default grant on the schema, not one naming the function
            "no_grant": dict(grant=False),
            "all_in_schema": dict(grant=False, extra="grant execute on all functions in schema public to "
                                                     "authenticated;\n"),
            "taken_back": dict(extra="revoke execute on function public.rename_team(uuid, text) from authenticated;\n"
                                     "grant execute on function public.rename_team(uuid, text) to public;\n"
                                     "revoke execute on function public.rename_team(uuid, text) from anon;\n"),
        }
        for name, case in cases.items():
            with self.subTest(name):
                sql = self.function(self.MEMBER, grant=case.get("grant", True)) + case.get("extra", "")
                self.assertEqual(where(self.check({INIT: sql})), [(INIT, 1)])
        # anon can still run it: public keeps EXECUTE
        result = self.check({INIT: self.function(self.MEMBER, revoke="anon")})
        self.assertEqual(where(result), [(INIT, 1)])
        self.assertEqual(result["findings"][0]["severity"], "high")
        # create or replace keeps the grant, as it keeps the privileges
        replaced = {INIT: self.function(self.MEMBER), LATER: self.function(self.MEMBER, grant=False, revoke=None)}
        self.assertEqual(self.check(replaced)["outcome"], "passed")

    def test_helpers_that_do_not_count(self):
        helpers = {
            # a helper that compares nothing, one that calls itself, and one in a language not read
            "plain": "create function public.helper(t uuid) returns boolean language sql stable\nas $$ select t is "
                     "not null $$;\n",
            "loop": "create function public.helper(t uuid) returns boolean language sql stable\nas $$ select "
                    "public.other(t) $$;\ncreate function public.other(t uuid) returns boolean language sql stable\n"
                    "as $$ select public.helper(t) $$;\n",
            "plv8": "create function public.helper(t uuid) returns boolean language plv8 stable\nas $$ return "
                    "plv8.execute('select 1 where user_id = auth.uid()').length > 0 $$;\n",
            # one of two overloads compares; which one is called cannot be told
            "overloads": "create function public.helper(t uuid) returns boolean language sql stable\nas $$ select "
                         "exists (select 1 from public.members where team_id = t and user_id = auth.uid()) $$;\n"
                         "create function public.helper(t text) returns boolean language sql stable\nas $$ select "
                         "t <> '' $$;\n",
        }
        body = "begin\n  if not public.helper(p_team) then raise exception 'no'; end if;\n" + self.UPDATE + "end"
        for name, sql in helpers.items():
            with self.subTest(name):
                found = self.check({INIT: sql + self.function(body)})["findings"]
                self.assertEqual([f["actually"].split("(")[0] for f in found], ["public.rename_team"])

    def test_live_function_left_out_with_the_code(self):
        folder = tempfile.mkdtemp(prefix="stillopen-supabase-")
        row = {"schema": "public", "name": "rename_team", "arguments": "p_team uuid, p_name text", "returns": "void",
               "security_definer": True, "executable_by": ["authenticated", "postgres"], "search_path": ""}
        try:
            for executable, outcome in ((["authenticated", "postgres"], "passed"), (["anon", "authenticated"], "failed")):
                jsonio.dump({"provider": "supabase", "source": "fixture", "collected_at": "2026-12-05T00:00:00Z",
                             "operations": ["database"],
                             "items": {"auth": {}, "database": {"functions": [dict(row, executable_by=executable)]}}},
                            os.path.join(folder, "supabase.json"))
                with self.subTest(executable):
                    with TempProject({INIT: self.function(self.MEMBER)}) as root:
                        self.assertEqual(run_check(db_005, root, folder)["outcome"], outcome)
        finally:
            shutil.rmtree(folder, ignore_errors=True)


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


class ReviewTest(unittest.TestCase):
    """False passes a review found."""

    def outcome(self, files):
        with TempProject(files) as root:
            return run_check(db_005, root)["outcome"]

    def test_a_set_list_after_a_case_or_an_and_only_writes_the_id(self):
        for value in ("case when p_name = '' then name else p_name end", "p_name || (select 'x')",
                      "p_name is distinct from 'x' and true"):
            body = "begin\n  update public.teams set name = %s, updated_by = auth.uid() where id = p_team;\nend" % value
            with self.subTest(value):
                self.assertEqual(self.outcome({INIT: SignedInTest.function(body)}), "failed")
                both = body.replace("id = p_team", "id = p_team and owner_id = auth.uid()")
                self.assertEqual(self.outcome({INIT: SignedInTest.function(both)}), "passed")

    def test_no_sql_and_no_snapshot_is_no_pass(self):
        for check in (db_003, db_005, db_006):
            with TempProject({"supabase/config.toml": "project_id = 'x'\n"}) as root:
                self.assertEqual(run_check(check, root)["outcome"], "could_not_check")


if __name__ == "__main__":
    unittest.main()
