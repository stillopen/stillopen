import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import db_003
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
from lib import jsonio

INIT = "supabase/migrations/20260101000000_init.sql"
LATER = "supabase/migrations/20260201000000_edits.sql"
PROFILES = ("create table public.profiles (\n  id uuid primary key,\n  display_name text,\n"
            "  plan text not null default 'free'\n);\nalter table public.profiles enable row level security;\n")
OWN_ROW = ("create policy \"Own profile\" on public.profiles for update to authenticated\n"
           "  using (auth.uid() = id) with check (auth.uid() = id);\n")


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(db_003, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("supabase/migrations/20260301090000_profile_edits.sql", 4)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "public.profiles has plan, and the policy \"Users update their own "
                                            "profile\" lets authenticated update rows with nothing keeping it "
                                            "unchanged.")
        self.assertEqual(found["files"][1]["path"], "supabase/migrations/20260105090000_init.sql")

    def test_fixed_app(self):
        self.assertEqual(run_check(db_003, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class CodeTest(unittest.TestCase):
    def outcome(self, files):
        with TempProject(files) as root:
            return run_check(db_003, root)["outcome"]

    def test_columns(self):
        self.assertEqual(db_003.entitlement_columns(["id", "plan", "is_admin", "credits_left", "display_name",
                                                    "subscription_tier", "planet", "explanation", "job_role",
                                                    "meal_plan", "credit_card_last4", "user_role", "trial_ends_at"]),
                         ["plan", "is_admin", "credits_left", "subscription_tier", "user_role", "trial_ends_at"])

    def test_pins(self):
        self.assertTrue(db_003.pins("plan", "plan = (select plan from public.profiles where id = auth.uid())"))
        self.assertTrue(db_003.pins("plan", "(select p.plan from public.profiles p) = plan"))
        self.assertFalse(db_003.pins("role", "auth.role() = 'authenticated' and auth.uid() = id"))
        self.assertFalse(db_003.pins("credits", "auth.uid() = user_id and credits >= 0"))

    def test_checks_that_do_not_pin_and_triggers_that_do_not_guard(self):
        loose = PROFILES.replace("plan text", "role text") + (
            "create policy p on public.profiles for update to authenticated\n"
            "  using (auth.uid() = id) with check (auth.role() = 'authenticated' and auth.uid() = id);\n")
        self.assertEqual(self.outcome({INIT: loose}), "failed")
        stamp = PROFILES + OWN_ROW + ("create trigger handle_updated_at before update on public.profiles\n"
                                      "  for each row execute procedure moddatetime (updated_at);\n")
        with TempProject({INIT: stamp}) as root:
            found = run_check(db_003, root)["findings"][0]
        self.assertIn("handle_updated_at runs, but its function does not mention plan", found["trace"][3]["text"])

    def test_policies_that_open_entitlements(self):
        cases = {
            "own_row": PROFILES + OWN_ROW,
            "all": PROFILES + "create policy p on public.profiles for all using (auth.uid() = id);\n",
            "later_column": "create table public.profiles (id uuid primary key);\n"
                            "alter table public.profiles add column role text;\n" + OWN_ROW,
            "grant_includes": PROFILES + "revoke update on public.profiles from authenticated;\n"
                              "grant update (display_name, plan) on public.profiles to authenticated;\n" + OWN_ROW,
            "regranted": PROFILES + "revoke update on public.profiles from authenticated;\n"
                         "grant update on public.profiles to authenticated;\n" + OWN_ROW,
        }
        for name, sql in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome({INIT: sql}), "failed")

    def test_guarded_or_harmless_pass(self):
        cases = {
            "column_grants": PROFILES + "revoke update on table public.profiles from authenticated;\n"
                             "grant update (display_name) on table public.profiles to authenticated;\n" + OWN_ROW,
            "trigger": PROFILES + OWN_ROW + "create function private.keep_plan() returns trigger language plpgsql "
                       "as $$ begin new.plan := old.plan; return new; end $$;\n"
                       "create trigger keep_plan before update on public.profiles\n"
                       "  for each row execute function private.keep_plan();\n",
            "admins_only": "create table public.team_members (id uuid primary key, user_id uuid, role text);\n"
                           "create policy p on public.team_members for update to authenticated using (exists (\n"
                           "  select 1 from public.team_members m where m.user_id = auth.uid() and m.role = 'admin'));\n",
            "with_check": PROFILES + "create policy p on public.profiles for update to authenticated\n"
                          "  using (auth.uid() = id)\n  with check (plan = (select plan from public.profiles "
                          "where id = auth.uid()));\n",
            "select_only": PROFILES + "create policy p on public.profiles for select to authenticated using (true);\n",
            "service_role": PROFILES + "create policy p on public.profiles for update to service_role using (true);\n",
            "no_entitlement": "create table public.notes (id int primary key, body text);\n"
                              "create policy p on public.notes for update to authenticated using (true);\n",
            "dropped": PROFILES + OWN_ROW + "drop policy \"Own profile\" on public.profiles;\n",
        }
        for name, sql in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome({INIT: sql}), "passed")

    def test_across_files(self):
        files = {INIT: PROFILES + OWN_ROW,
                 LATER: "revoke update on public.profiles from authenticated;\n"
                        "grant update (display_name) on public.profiles to authenticated;\n"}
        self.assertEqual(self.outcome(files), "passed")


class LiveTest(unittest.TestCase):
    def check(self, database, files=None):
        folder = tempfile.mkdtemp(prefix="stillopen-supabase-")
        items = {"auth": {}}
        if database is not None:
            items["database"] = database
        jsonio.dump({"provider": "supabase", "source": "fixture", "collected_at": "2026-12-05T00:00:00Z",
                     "operations": ["database"], "items": items}, os.path.join(folder, "supabase.json"))
        try:
            with TempProject(files or {"a.ts": ""}) as root:
                return run_check(db_003, root, folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    POLICY = {"schema": "public", "table": "profiles", "name": "Own profile", "command": "UPDATE",
              "roles": ["authenticated"], "using": "(auth.uid() = id)", "with_check": "(auth.uid() = id)"}

    def test_live_columns(self):
        live = {"policies": [self.POLICY], "update_columns": [
            {"schema": "public", "table": "profiles", "role": "authenticated", "columns": ["display_name", "plan"]}]}
        result = self.check(live)
        self.assertEqual(where(result), [("supabase: database.policies.public.profiles", 1)])
        self.assertIn("may update plan on public.profiles", result["findings"][0]["actually"])
        narrow = dict(live, update_columns=[{"schema": "public", "table": "profiles", "role": "authenticated",
                                             "columns": ["display_name"]}])
        self.assertEqual(self.check(narrow)["outcome"], "passed")

    def test_not_twice_and_unknown(self):
        live = {"policies": [self.POLICY], "update_columns": [
            {"schema": "public", "table": "profiles", "role": "authenticated", "columns": ["plan"]}]}
        result = self.check(live, {INIT: PROFILES + OWN_ROW})
        self.assertEqual(where(result), [(INIT, 7)])
        guarded = PROFILES + OWN_ROW + ("create function private.keep_plan() returns trigger language plpgsql "
                                        "as $$ begin new.plan := old.plan; return new; end $$;\n"
                                        "create trigger keep_plan before update on public.profiles\n"
                                        "  for each row execute function private.keep_plan();\n")
        self.assertEqual(self.check(live, {INIT: guarded})["outcome"], "passed")
        self.assertEqual(self.check({"tables": []})["outcome"], "could_not_check")


if __name__ == "__main__":
    unittest.main()
