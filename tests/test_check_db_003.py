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
            "a service role condition": PROFILES + "create policy p on public.profiles for all\n"
                                        "  using (auth.role() = 'service_role');\n",
            "a service role condition in a select": PROFILES + "create policy p on public.profiles for update\n"
                                                    "  using ((select auth.role()) = 'service_role')\n"
                                                    "  with check ((select auth.role()) = 'service_role');\n",
            "no_entitlement": "create table public.notes (id int primary key, body text);\n"
                              "create policy p on public.notes for update to authenticated using (true);\n",
            "dropped": PROFILES + OWN_ROW + "drop policy \"Own profile\" on public.profiles;\n",
        }
        for name, sql in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome({INIT: sql}), "passed")

    def test_a_service_role_condition_beside_another_still_opens(self):
        for using in ("auth.role() = 'service_role' or auth.uid() = id", "auth.uid() = id"):
            with self.subTest(using):
                sql = PROFILES + "create policy p on public.profiles for update\n  using (%s);\n" % using
                self.assertEqual(self.outcome({INIT: sql}), "failed")

    def test_across_files(self):
        files = {INIT: PROFILES + OWN_ROW,
                 LATER: "revoke update on public.profiles from authenticated;\n"
                        "grant update (display_name) on public.profiles to authenticated;\n"}
        self.assertEqual(self.outcome(files), "passed")

    def test_a_restrictive_policy_lets_nobody_update(self):
        """A reviewer's false positive: Supabase's policy that requires a second factor counted as an update one."""
        restrictive = PROFILES + ("create policy \"Enforce MFA\" on public.profiles as restrictive to authenticated "
                                  "using ((select auth.jwt()->>'aal') = 'aal2');\n")
        self.assertEqual(self.outcome({INIT: restrictive}), "passed")
        permissive = PROFILES + ("create policy \"Own row\" on public.profiles for update to authenticated "
                                 "using ((select auth.uid()) = id);\n")
        self.assertEqual(self.outcome({INIT: permissive}), "failed")

    COLUMNS = "grant select, update (display_name) on public.profiles to authenticated;\n"
    DEFAULTS = ("alter default privileges for role postgres in schema public revoke all on tables from anon, "
                "authenticated;\n")

    def test_default_privileges_count_as_a_revoke(self):
        """The review's reproduction: UPDATE left out by default privileges was read as still granted."""
        self.assertEqual(self.outcome({INIT: self.DEFAULTS + PROFILES + self.COLUMNS + OWN_ROW}), "passed")
        explicit = PROFILES + "revoke update on public.profiles from anon, authenticated;\n" + self.COLUMNS + OWN_ROW
        self.assertEqual(self.outcome({INIT: explicit}), "passed", "the control")
        still_open = {
            "made_before": PROFILES + self.DEFAULTS + self.COLUMNS + OWN_ROW,
            "globally": self.DEFAULTS.replace(" in schema public", "") + PROFILES + self.COLUMNS + OWN_ROW,
            "other_role": self.DEFAULTS.replace("postgres", "supabase_admin") + PROFILES + self.COLUMNS + OWN_ROW,
            "granted_to_public": self.DEFAULTS + PROFILES + self.COLUMNS
            + "grant update on public.profiles to public;\n" + OWN_ROW,
            "column_granted": self.DEFAULTS + PROFILES + "grant update (plan) on public.profiles to authenticated;\n"
            + OWN_ROW,
            "grant_option_only": PROFILES + "revoke grant option for update on public.profiles from authenticated;\n"
            + OWN_ROW,
        }
        for name, sql in still_open.items():
            with self.subTest(name):
                self.assertEqual(self.outcome({INIT: sql}), "failed")

    def test_column_grants_follow_revokes_renames_and_drops(self):
        revoked = PROFILES + ("revoke update on public.profiles from authenticated;\n"
                              "grant update (display_name, plan) on public.profiles to authenticated;\n")
        cases = {
            "column_revoked": revoked + "revoke update (plan) on public.profiles from authenticated;\n",
            # a revoke on the table takes the privilege off each column too (PostgreSQL, REVOKE)
            "table_revoked_after": revoked + "revoke update on public.profiles from authenticated;\n",
            "column_dropped": PROFILES + "alter table public.profiles drop column if exists plan cascade;\n",
        }
        for name, sql in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome({INIT: sql + OWN_ROW}), "passed")
        renamed = PROFILES.replace("plan text", "tier_label text") + \
            "alter table public.profiles rename column tier_label to plan;\n"
        self.assertEqual(self.outcome({INIT: renamed + OWN_ROW}), "failed")
        other_column = revoked + "revoke update (display_name) on public.profiles from authenticated;\n"
        self.assertEqual(self.outcome({INIT: other_column + OWN_ROW}), "failed")

    GUARD = ("create function public.keep_plan() returns trigger language plpgsql\n"
             "as $$ begin new.plan := old.plan; return new; end $$;\n"
             "create trigger keep_plan before update on public.profiles\n"
             "  for each row execute function public.keep_plan();\n")

    def test_triggers_that_no_longer_run(self):
        self.assertEqual(self.outcome({INIT: PROFILES + self.GUARD + OWN_ROW}), "passed", "the control")
        gone = {
            "dropped": "drop trigger if exists keep_plan on public.profiles;\n",
            "disabled": "alter table public.profiles disable trigger keep_plan;\n",
            "all_disabled": "alter table only public.profiles disable trigger all;\n",
            # a replica trigger fires only while replicating, never for an API request
            "replica": "alter table public.profiles enable replica trigger keep_plan;\n",
            "replaced_by_an_after_trigger": "create or replace trigger keep_plan after update on public.profiles\n"
                                            "  for each row execute function public.keep_plan();\n",
            "table_made_again": "drop table public.profiles;\n" + PROFILES,
        }
        for name, sql in gone.items():
            with self.subTest(name):
                self.assertEqual(self.outcome({INIT: PROFILES + self.GUARD, LATER: sql + OWN_ROW}), "failed")
        still_runs = {
            "enabled_again": gone["disabled"] + "alter table public.profiles enable always trigger keep_plan;\n",
            "other_trigger_dropped": "drop trigger if exists stamp on public.profiles;\n",
            "table_renamed": "alter table public.profiles rename to accounts;\nalter table public.accounts rename to "
                             "profiles;\n",
            "function_renamed": "alter function public.keep_plan() rename to keep_plan_fixed;\n",
            "in_a_comment": "-- drop trigger keep_plan on public.profiles;\n",
        }
        for name, sql in still_runs.items():
            with self.subTest(name):
                self.assertEqual(self.outcome({INIT: PROFILES + self.GUARD, LATER: sql + OWN_ROW}), "passed")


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


class SpeakerRoleTest(unittest.TestCase):
    """Found on a real chat app: messages.role holds who spoke (user, assistant or system), and was read as a role
    that grants rights. A bare role on a table of chat or message content is the speaker's; a plan or credits there,
    and a role on a table of people or memberships, still count."""

    MESSAGES = ("CREATE TABLE IF NOT EXISTS messages (\n    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),\n"
                "    chat_id UUID NOT NULL,\n    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,\n"
                "    content TEXT NOT NULL CHECK (char_length(content) <= 1000000),\n"
                "    role TEXT NOT NULL CHECK (char_length(role) <= 1000)\n);\n"
                "ALTER TABLE messages ENABLE ROW LEVEL SECURITY;\n"
                'CREATE POLICY "Allow full access to own messages"\n    ON messages\n'
                "    USING (user_id = auth.uid())\n    WITH CHECK (user_id = auth.uid());\n")

    def check(self, sql):
        with TempProject({INIT: sql}) as root:
            return run_check(db_003, root)

    def test_a_chat_message_role_is_the_speaker(self):
        self.assertEqual(self.check(self.MESSAGES)["outcome"], "passed")
        for table in ("chat_messages", "conversation_turns", "chatMessages", "prompts"):
            with self.subTest(table):
                self.assertEqual(self.check(self.MESSAGES.replace("messages", table))["outcome"], "passed")
        self.assertEqual(db_003.entitlement_columns(["role", "roles", "plan"], "messages"), ["plan"])
        self.assertEqual(db_003.entitlement_columns(["role"]), ["role"], "without a table, a role counts")

    def test_roles_that_still_grant_rights(self):
        cases = {
            "a membership of a chat": self.MESSAGES.replace("messages", "chat_members"),
            "a chat's participants": self.MESSAGES.replace("messages", "conversation_participants"),
            "a chat's users": self.MESSAGES.replace("messages", "chat_users"),
            "run together": self.MESSAGES.replace("messages", "chatMembers"),
            "profiles": self.MESSAGES.replace("messages", "profiles"),
            "a plan beside the speaker": self.MESSAGES.replace("    role TEXT NOT NULL",
                                                               "    plan TEXT,\n    role TEXT"),
            "a user_role on messages": self.MESSAGES.replace("    role TEXT", "    user_role TEXT"),
        }
        for name, sql in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(sql)["outcome"], "failed")

    def test_the_live_database_reads_it_the_same_way(self):
        live = LiveTest()
        policy = dict(LiveTest.POLICY, table="messages")
        columns = [{"schema": "public", "table": "messages", "role": "authenticated", "columns": ["content", "role"]}]
        self.assertEqual(live.check({"policies": [policy], "update_columns": columns})["outcome"], "passed")
        columns[0]["columns"].append("credits")
        self.assertEqual(live.check({"policies": [policy], "update_columns": columns})["outcome"], "failed")


if __name__ == "__main__":
    unittest.main()
