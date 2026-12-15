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
