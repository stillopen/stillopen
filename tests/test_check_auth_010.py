import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import auth_010
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
from lib import context, supabase_config

NOTES = "supabase/migrations/20260401090000_team_notes.sql"
MIGRATION = "supabase/migrations/20260101000000_init.sql"


def snapshot_dir(auth=None, policies=None):
    folder = tempfile.mkdtemp(prefix="stillopen-snap-")
    items = {"auth": dict(auth or {})}
    if policies is not None:
        items["database"] = {"policies": policies}
    with open(os.path.join(folder, "supabase.json"), "w", encoding="utf-8") as handle:
        json.dump({"provider": "supabase", "source": "fixture", "items": items}, handle)
    return folder


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(auth_010, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(where(result), [(NOTES, 11)])
        made = result["findings"][0]
        self.assertEqual(made["actually"], "Anonymous sign-ins are on, and 1 policy admits every signed-in user: "
                                           '"Members read team notes" on public.team_notes (for select, to '
                                           "authenticated).")
        self.assertEqual([loc["path"] for loc in made["files"]],
                         [NOTES, "supabase: auth.external_anonymous_users_enabled"])
        self.assertFalse(made["confirmed_live"])

    def test_fixed_app(self):
        self.assertEqual(run_check(auth_010, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def rule(self, roles, using=None, with_check=None):
        return auth_010.Rule("public", "t", "p", "select", roles, using, with_check, ("file", "a.sql", 1))

    def test_policies_that_admit_every_signed_in_user(self):
        admits = auth_010.admits_everyone_signed_in
        self.assertTrue(admits(self.rule(["authenticated"], "true")))
        self.assertTrue(admits(self.rule(["authenticated"], None, "true")))
        self.assertTrue(admits(self.rule(["authenticated"], "bucket_id = 'avatars'")))
        self.assertTrue(admits(self.rule(["public"], "auth.role() = 'authenticated'")))
        self.assertTrue(admits(self.rule(["public"], "(select auth.uid()) is not null")))
        self.assertFalse(admits(self.rule(["anon", "authenticated"], "true")), "open to everyone: DB-001's")

    def test_policies_that_do_not(self):
        admits = auth_010.admits_everyone_signed_in
        self.assertFalse(admits(self.rule(["authenticated"], "auth.uid() = user_id")))
        self.assertFalse(admits(self.rule(["authenticated"], "user_id = (select auth.uid())")))
        self.assertFalse(admits(self.rule(["authenticated"], "exists (select 1 from members m where m.team_id = "
                                                             "team_id and m.user_id = auth.uid())")))
        self.assertFalse(admits(self.rule(["authenticated"], "not (auth.jwt() ->> 'is_anonymous')::boolean")))
        self.assertFalse(admits(self.rule(["anon"], "true")), "DB-001's: open to everyone, not about sign-in")
        self.assertFalse(admits(self.rule(["public"], "true")))
        self.assertFalse(admits(self.rule(["service_role"], "true")))

    def test_clauses_found_in_review(self):
        admits = auth_010.admits_everyone_signed_in

        def rule(command, roles, using=None, with_check=None, permissive=True):
            return auth_010.Rule("public", "t", "p", command, roles, using, with_check, ("file", "a.sql", 1),
                                 permissive=permissive)

        self.assertTrue(admits(rule("all", ["authenticated"], "true", "auth.uid() = user_id")), "reads every row")
        self.assertTrue(admits(rule("update", ["authenticated"], "true", "auth.uid() = user_id")))
        self.assertTrue(admits(rule("insert", ["authenticated"], "auth.uid() = user_id", "true")))
        self.assertFalse(admits(rule("select", ["authenticated"], "auth.uid() = user_id", "true")))
        self.assertTrue(admits(rule("select", ["authenticated"], "(( SELECT auth.uid() AS uid) IS NOT NULL)")),
                        "Postgres's stored form of (select auth.uid()) is not null")
        self.assertTrue(admits(rule("select", ["public"], "(( SELECT auth.role() AS role) = 'authenticated'::text)")))
        self.assertTrue(admits(rule("select", ["public"], "'authenticated' = auth.role()")))
        self.assertTrue(admits(rule("select", ["authenticated"], "auth.uid() is not null or auth.uid() = user_id")))
        for owned in ("(select auth.jwt()->>'sub') = user_id::text", "(auth.jwt()->'app_metadata'->>'role') = 'admin'",
                      "private.is_member(team_id)", "( SELECT auth.uid() AS uid) = user_id"):
            self.assertFalse(admits(rule("select", ["authenticated"], owned)), owned)
        self.assertFalse(admits(rule("select", ["authenticated"], "true", permissive=False)), "restrictive grants nothing")

    def test_role_claims_and_functions_that_do_not_read_the_user(self):
        admits = auth_010.admits_everyone_signed_in
        for clause in ("(auth.jwt() ->> 'role'::text) = 'authenticated'::text",
                       "auth.jwt()->>'role' = 'authenticated'",
                       "bucket_id = 'public' and lower(storage.extension(name)) = 'jpg'",
                       "(storage.foldername(name))[1] = 'shared'", "coalesce(published, false)"):
            with self.subTest(clause):
                self.assertTrue(admits(self.rule(["authenticated"], clause)))
        for clause in ("auth.jwt()->>'role' = 'service_role'", "public.lower(team_id)", "private.lower_bound(team_id)",
                       "bucket_id = 'avatars' and (storage.foldername(name))[1] = auth.uid()::text",
                       "(auth.jwt() ->> 'role') = 'authenticated' and team_id in (select private.my_teams())"):
            with self.subTest(clause):
                self.assertFalse(admits(self.rule(["authenticated"], clause)))

    MFA = ("create policy \"mfa\" on public.notes as restrictive to authenticated "
           "using ((select auth.jwt()->>'aal') = 'aal2');\n")
    GUARD = ("create policy \"no anonymous\" on public.notes as restrictive for select to authenticated "
             "using ((select (auth.jwt() ->> 'is_anonymous')::boolean) is false);\n")

    def test_restrictive_policies(self):
        on = {auth_010.SNAPSHOT_KEY: True}
        self.assertEqual(self.check({MIGRATION: self.POLICY + self.GUARD}, auth=on)["outcome"], "passed",
                         "the fix AUTH-010.md gives clears it")
        self.assertEqual(self.check({MIGRATION: self.POLICY.replace("(true)", "(auth.uid() = id)") + self.MFA},
                                    auth=on)["outcome"], "passed", "an MFA restrictive policy grants nothing")
        altered = self.POLICY + "alter policy \"read\" on public.notes using (auth.uid() = id);\n"
        self.assertEqual(self.check({MIGRATION: altered}, auth=on)["outcome"], "passed", "ALTER POLICY is applied")
        policies = [{"schema": "public", "table": "notes", "name": "read", "command": "SELECT", "roles": ["authenticated"],
                     "using": "true", "with_check": None, "permissive": "PERMISSIVE"},
                    {"schema": "public", "table": "notes", "name": "guard", "command": "ALL",
                     "roles": ["authenticated"], "using": "((auth.jwt() ->> 'is_anonymous'::text))::boolean IS FALSE",
                     "with_check": None, "permissive": "RESTRICTIVE"}]
        self.assertEqual(self.check({"package.json": "{}"}, auth=on, policies=policies)["outcome"], "passed")

    def test_nothing_read_is_not_a_pass(self):
        result = self.check({"package.json": "{}"}, auth={auth_010.SNAPSHOT_KEY: True})
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("No row-level security policy was read", result["reason"])

    def test_the_cli_config_is_the_local_stack(self):
        off = self.check({MIGRATION: self.POLICY, "supabase/config.toml": "[auth]\nenable_anonymous_sign_ins = false\n"})
        self.assertEqual(off["outcome"], "could_not_check", "off is the CLI's default, not the hosted project")
        self.assertIn("which is its default for the local stack", off["reason"])
        on = self.check({MIGRATION: self.POLICY, "supabase/config.toml": "[auth]\nenable_anonymous_sign_ins = true\n",
                         "apps/admin/supabase/config.toml": "[auth]\nenable_anonymous_sign_ins = false\n"})
        self.assertEqual((on["outcome"], on["findings"][0]["confidence"]), ("failed", "medium"))
        self.assertEqual(on["findings"][0]["files"][1]["path"], "supabase/config.toml", "the shallowest file")

    def check(self, files, auth=None, policies=None):
        folder = snapshot_dir(auth, policies) if auth is not None or policies is not None else None
        try:
            with TempProject(files) as root:
                return run_check(auth_010, root, folder)
        finally:
            if folder:
                shutil.rmtree(folder)

    POLICY = ("create table public.notes (id uuid primary key, body text);\n"
              "alter table public.notes enable row level security;\n"
              "create policy \"read\" on public.notes for select to authenticated using (true);\n")

    def test_where_the_setting_comes_from(self):
        on = self.check({MIGRATION: self.POLICY}, auth={auth_010.SNAPSHOT_KEY: True})
        self.assertEqual((on["outcome"], where(on)), ("failed", [(MIGRATION, 3)]))
        toml = self.check({MIGRATION: self.POLICY,
                           "supabase/config.toml": "[auth]\n# local stack\nenable_anonymous_sign_ins = true\n"})
        self.assertEqual(toml["outcome"], "failed")
        self.assertEqual(toml["findings"][0]["files"][1]["path"], "supabase/config.toml")
        self.assertEqual(toml["findings"][0]["files"][1]["line"], 3)
        jsonc = self.check({MIGRATION: self.POLICY, "supabase/config.jsonc":
                            '{\n  // made by supabase init\n  "auth": {\n    "enable_anonymous_sign_ins": true,\n  },\n}\n'})
        self.assertEqual((jsonc["outcome"], jsonc["findings"][0]["files"][1]["line"]), ("failed", 4))
        snapshot_wins = self.check({MIGRATION: self.POLICY, "supabase/config.toml":
                                    "[auth]\nenable_anonymous_sign_ins = true\n"},
                                   auth={auth_010.SNAPSHOT_KEY: False})
        self.assertEqual(snapshot_wins["outcome"], "passed")
        self.assertIn("Anonymous sign-ins are off. 1 policy admits every signed-in user", snapshot_wins["reason"])

    def test_unknown_setting_could_not_be_checked(self):
        result = self.check({MIGRATION: self.POLICY})
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("whether anonymous sign-ins are on was not read", result["reason"])
        self.assertEqual(self.check({MIGRATION: self.POLICY.replace("(true)", "(auth.uid() = id)")})["outcome"],
                         "passed")

    def test_policies_from_the_snapshot(self):
        policies = [{"schema": "public", "table": "notes", "name": "read", "command": "SELECT",
                     "roles": ["authenticated"], "using": "true", "with_check": None}]
        result = self.check({"package.json": "{}"}, auth={auth_010.SNAPSHOT_KEY: True}, policies=policies)
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["findings"][0]["files"][0]["path"], "supabase: policy read on public.notes")

    def test_many_policies_show_ten(self):
        sql = "".join("create policy \"p%d\" on public.t%d for all to authenticated using (true);\n" % (n, n)
                      for n in range(14))
        result = self.check({MIGRATION: sql}, auth={auth_010.SNAPSHOT_KEY: True})
        made = result["findings"][0]
        self.assertEqual(len(made["files"]), auth_010.MAX_SHOWN + 1)
        self.assertTrue(made["actually"].startswith("Anonymous sign-ins are on, and 14 policies admit every "
                                                    'signed-in user: "p0" on public.t0'))
        self.assertTrue(made["actually"].endswith(" and 11 more."))


class ConfigFileTest(unittest.TestCase):
    def flag(self, files, *keys):
        with TempProject(files) as root:
            return supabase_config.flag(context.Context(root), *keys)

    def test_the_cli_reads_json_then_jsonc_then_toml(self):
        files = {"supabase/config.toml": "[auth]\nenable_anonymous_sign_ins = false\n",
                 "supabase/config.jsonc": '{"auth": {"enable_anonymous_sign_ins": true}}'}
        self.assertEqual(self.flag(files, "auth", "enable_anonymous_sign_ins"), (True, ("supabase/config.jsonc", 1)))
        files["supabase/config.json"] = '{"auth": {"enable_anonymous_sign_ins": false}}'
        self.assertEqual(self.flag(files, "auth", "enable_anonymous_sign_ins")[0], False)

    def test_toml_sections_and_comments(self):
        text = ("[auth]\nenable_signup = true # open\n\n[auth.email]\nenable_confirmations = false\n"
                "[auth.sms]\nenable_confirmations = true\n")
        files = {"apps/web/supabase/config.toml": text}
        self.assertEqual(self.flag(files, "auth", "email", "enable_confirmations"),
                         (False, ("apps/web/supabase/config.toml", 5)))
        self.assertEqual(self.flag(files, "auth", "sms", "enable_confirmations")[0], True)
        self.assertEqual(self.flag(files, "auth", "enable_signup")[0], True)
        self.assertEqual(self.flag(files, "auth", "enable_anonymous_sign_ins"), (None, None))
        self.assertEqual(self.flag({"supabase/config.toml": "[auth]\nenable_signup = \"yes\"\n"},
                                   "auth", "enable_signup"), (None, None))

    def test_jsonc_comments_and_strings(self):
        text = '{\n  /* block\n  comment */ "auth": {\n    "site_url": "http://x//y", // not a comment in a string\n' \
               '    "enable_signup": false,\n  },\n}\n'
        self.assertEqual(self.flag({"supabase/config.jsonc": text}, "auth", "enable_signup"),
                         (False, ("supabase/config.jsonc", 5)))
        self.assertEqual(self.flag({"supabase/config.jsonc": "{ not json"}, "auth", "enable_signup"), (None, None))
        commented = '{\n  // "enable_signup": true,\n  "auth": {\n    "site_url": "x",\n    "enable_signup": false\n  }\n}\n'
        self.assertEqual(self.flag({"supabase/config.jsonc": commented}, "auth", "enable_signup"),
                         (False, ("supabase/config.jsonc", 5)), "the line of the setting, not of a comment")
        self.assertEqual(self.flag({"package.json": "{}"}, "auth", "enable_signup"), (None, None))


if __name__ == "__main__":
    unittest.main()
