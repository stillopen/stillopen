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
        }
        for name, sql in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({INIT: sql})["outcome"], "failed")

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
            "all_in_schema": DEFINER + "revoke execute on all functions in schema public from anon, authenticated;\n",
            "revoke_all": DEFINER + "revoke all on function public.add_credits from anon, authenticated;\n",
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
        hardened = ("alter default privileges in schema public revoke execute on functions from anon, authenticated;\n"
                    + DEFINER)
        self.assertEqual(self.check({INIT: hardened})["outcome"], "passed")
        dump = ('CREATE FUNCTION "public"."f"() RETURNS "void" LANGUAGE "sql" SECURITY DEFINER\n'
                '    SET "search_path" TO \'\'\n    AS $$ select 1 $$;\n')
        found = self.check({INIT: dump})["findings"][0]
        self.assertNotIn("note", [step["kind"] for step in found["trace"]])

    def test_revoked_in_a_later_migration(self):
        lock = "revoke execute on function public.add_credits(uuid, int) from public, anon, authenticated;\n"
        self.assertEqual(self.check({INIT: DEFINER, LATER: lock})["outcome"], "passed")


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
