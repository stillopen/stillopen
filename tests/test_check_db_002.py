import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import db_002
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
from lib import jsonio

INIT = "supabase/migrations/20260101000000_init.sql"
LATER = "supabase/migrations/20260201000000_lock.sql"
NOTES = "create table public.notes (id int primary key);\nalter table public.notes enable row level security;\n"


def snapshot(database):
    folder = tempfile.mkdtemp(prefix="stillopen-supabase-")
    items = {"auth": {}}
    if database is not None:
        items["database"] = database
    jsonio.dump({"provider": "supabase", "source": "fixture", "collected_at": "2026-12-04T00:00:00Z",
                 "operations": ["database"], "items": items}, os.path.join(folder, "supabase.json"))
    return folder


def tables(*rows):
    return [{"schema": "public", "name": name, "rls_enabled": rls} for name, rls in rows]


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(db_002, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("supabase: database.tables.public.support_notes", 1)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "public.support_notes has row-level security off in the live database, "
                                            "but supabase/migrations/20260325090000_support_notes.sql enables it.")
        self.assertEqual(found["files"][1]["path"], "supabase/migrations/20260325090000_support_notes.sql")
        self.assertEqual([step["kind"] for step in found["trace"]], ["flaw", "setting", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(db_002, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files, database):
        folder = snapshot(database)
        try:
            with TempProject(files) as root:
                return run_check(db_002, root, folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_switched_off_live(self):
        result = self.check({INIT: NOTES}, {"tables": tables(("notes", False))})
        self.assertEqual(where(result), [("supabase: database.tables.public.notes", 1)])
        self.assertEqual(result["findings"][0]["severity"], "critical")

    def test_made_outside_migrations(self):
        result = self.check({INIT: NOTES}, {"tables": tables(("notes", True), ("scratch", False))})
        self.assertEqual(where(result), [("supabase: database.tables.public.scratch", 1)])
        self.assertIn("no migration creates it", result["findings"][0]["actually"])
        self.assertEqual(self.check({"a.ts": ""}, {"tables": tables(("scratch", False))})["outcome"], "failed")

    def test_left_to_db001_and_other_schemas(self):
        open_in_code = "create table public.open (id int);\n"
        self.assertEqual(self.check({INIT: open_in_code}, {"tables": tables(("open", False))})["outcome"], "passed")
        other = {"tables": [{"schema": "private", "name": "jobs", "rls_enabled": False}]}
        self.assertEqual(self.check({INIT: NOTES}, other)["outcome"], "passed")

    def test_unapplied_fixes(self):
        lock = "-- turn it on\nalter table public.notes enable row level security;\n"
        files = {INIT: "create table public.notes (id int primary key);\n", LATER: lock}
        live = {"tables": tables(("notes", False)), "remote_migrations": ["20260101000000"]}
        result = self.check(files, live)
        self.assertEqual(where(result), [(LATER, 2)])
        self.assertEqual(result["findings"][0]["severity"], "high")
        applied = {"tables": tables(("notes", True)), "remote_migrations": ["20260101000000", "20260201000000"]}
        self.assertEqual(self.check(files, applied)["outcome"], "passed")
        protected = {"tables": tables(("notes", True)), "remote_migrations": ["20260101000000"]}
        harmless = {INIT: NOTES, LATER: "alter table public.notes add column body text;\n"}
        self.assertEqual(self.check(harmless, protected)["outcome"], "passed")
        commented = {INIT: NOTES, LATER: "-- revoke all on public.notes from anon;\nselect 1;\n"}
        self.assertEqual(self.check(commented, protected)["outcome"], "passed")

    def test_pending_work_is_not_a_missing_fix(self):
        new_table = {INIT: NOTES, LATER: "create table public.tasks (id int primary key);\n"
                                         "alter table public.tasks enable row level security;\n"
                                         "create policy p on public.tasks for select using (auth.uid() is not null);\n"}
        live = {"tables": tables(("notes", True)), "remote_migrations": ["20260101000000"]}
        self.assertEqual(self.check(new_table, live)["outcome"], "passed")
        new_function = {INIT: NOTES, LATER: "create function public.f() returns void language sql security definer "
                                            "as $$ select 1 $$;\nrevoke execute on function public.f() from anon;\n"}
        self.assertEqual(self.check(new_function, dict(live, functions=[]))["outcome"], "passed")
        live_function = dict(live, functions=[{"schema": "public", "name": "f", "executable_by": ["anon"]}])
        self.assertEqual(where(self.check(new_function, live_function)), [(LATER, 2)])

    def test_a_pending_fix_is_reported_once(self):
        files = {INIT: "create table public.notes (id int primary key);\n",
                 LATER: "alter table public.notes enable row level security;\n"}
        live = {"tables": tables(("notes", False)), "remote_migrations": ["20260101000000"]}
        result = self.check(files, live)
        self.assertEqual(where(result), [(LATER, 1)])
        self.assertIn("enables row-level security on public.notes, which is off live", result["findings"][0]["actually"])

    def test_every_shape_of_a_pending_fix(self):
        """A revoke on a list or on a whole schema, and a drop, move or security invoker for a function, close too."""
        made = NOTES + "create function public.f() returns void language sql security definer as $$ select 1 $$;\n"
        live = {"tables": tables(("notes", True)), "remote_migrations": ["20260101000000"],
                "functions": [{"schema": "public", "name": "f", "executable_by": ["anon", "authenticated"]}]}
        fixes = {
            "tables_in_a_list": ("revoke select on public.other, public.notes from anon;\n",
                                 "revokes access to public.notes, which exists live"),
            "all_tables": ("revoke all on all tables in schema public from anon, authenticated;\n",
                           "revokes access to every table in schema public, which has tables live"),
            "all_functions": ("revoke execute on all functions in schema public from public, anon;\n",
                              "revokes access to every function in schema public"),
            "functions_in_a_list": ("revoke execute on function public.g(), public.f() from public, anon;\n",
                                    "revokes access to public.f, which the API roles can run live"),
            "dropped": ("drop function if exists public.f();\n", "drops public.f"),
            "moved": ("alter function public.f() set schema private;\n", "moves public.f out of its schema"),
            "invoker": ("alter function public.f() security invoker;\n", "makes public.f security invoker"),
            "multi_action": ("alter table public.off add column body text, enable row level security;\n",
                             "enables row-level security on public.off, which is off live"),
        }
        off = dict(live, tables=tables(("notes", True), ("off", False)))
        for name, (sql, what) in fixes.items():
            with self.subTest(name):
                result = self.check({INIT: made + "create table public.off (id int);\n", LATER: "\n" + sql}, off)
                self.assertEqual(where(result), [(LATER, 2)])
                self.assertIn(what, result["findings"][0]["actually"])
        not_fixes = {
            "grant_option_only": "revoke grant option for select on public.notes from anon;\n",
            "other_roles": "revoke all on public.notes from service_role;\n",
            "function_renamed": "alter function public.f() rename to g;\n",
            "function_not_live": "drop function public.h();\n",
            "same_schema": "alter function public.f() set schema public;\n",
            "in_a_comment": "-- drop function public.f();\n",
        }
        for name, sql in not_fixes.items():
            with self.subTest(name):
                self.assertEqual(self.check({INIT: made, LATER: sql}, live)["outcome"], "passed")

    def test_created_in_other_ways(self):
        files = {INIT: "create table public.old (id int);\nalter table public.old enable row level security;\n"
                       "alter table public.old rename to renamed;\ncreate table public.copied as select 1;\n"
                       "create extension if not exists postgis;\n"}
        live = {"tables": tables(("renamed", True), ("copied", False), ("spatial_ref_sys", False))}
        self.assertEqual(self.check(files, live)["outcome"], "passed")

    def test_what_it_cannot_check(self):
        self.assertEqual(self.check({INIT: NOTES}, None)["outcome"], "could_not_check")
        with TempProject({INIT: NOTES}) as root:
            self.assertEqual(run_check(db_002, root)["outcome"], "could_not_check")


if __name__ == "__main__":
    unittest.main()
