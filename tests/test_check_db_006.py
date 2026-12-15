import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import db_006
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
from lib import jsonio

MIGRATION = "supabase/migrations/20260101000000_storage.sql"
DEMO = "supabase/migrations/20260320090000_exports_bucket.sql"


def bucket(name, public):
    return "insert into storage.buckets (id, name, public)\nvalues ('%s', '%s', %s);\n" % (name, name, public)


def policy(using, to=""):
    return "create policy \"Read files\"\n  on storage.objects for select\n%s  using (%s);\n" % (
        "  to %s\n" % to if to else "", using)


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(db_006, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [(DEMO, 3), (DEMO, 5)])
        by_line = {f["files"][0]["line"]: f for f in result["findings"]}
        self.assertEqual(by_line[5]["actually"], "The policy \"Anyone can read exports\" lets anyone list every file "
                                                 "in exports.")
        self.assertEqual(by_line[5]["severity"], "medium")
        self.assertEqual(by_line[3]["headline"], "Private files are stored in a public bucket")

    def test_fixed_app(self):
        self.assertEqual(run_check(db_006, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class CodeTest(unittest.TestCase):
    def check(self, sql):
        with TempProject({MIGRATION: sql}) as root:
            return run_check(db_006, root)

    def test_helpers(self):
        self.assertTrue(db_006.private_name("customer-invoices"))
        self.assertFalse(db_006.private_name("avatars"))
        self.assertEqual(db_006.buckets_in("bucket_id = 'a'"), ["a"])
        self.assertEqual(db_006.buckets_in("bucket_id in ('a', 'b')"), ["a", "b"])
        self.assertIsNone(db_006.buckets_in("true"))
        self.assertFalse(db_006.whole_bucket("bucket_id = 'a' and (select auth.uid())::text = owner_id"))
        self.assertFalse(db_006.whole_bucket("bucket_id = 'a' and (storage.foldername(name))[1] = auth.uid()::text"))

    def test_whole_bucket_policies(self):
        private = self.check(bucket("files", "false") + policy("bucket_id = 'files'"))
        self.assertEqual(private["findings"][0]["severity"], "high")
        self.assertIn("list and download every file in files", private["findings"][0]["actually"])
        signed_in = self.check(bucket("files", "false") + policy("bucket_id = 'files'", "authenticated"))
        self.assertEqual(signed_in["findings"][0]["headline"], "Any signed-in user can list other people's stored "
                                                                "files")
        everything = self.check(bucket("files", "false") + policy("true", "anon"))
        self.assertEqual(where(everything), [(MIGRATION, 3)])
        public_listing = self.check(bucket("avatars", "true") + policy("bucket_id = 'avatars'"))
        self.assertEqual(public_listing["findings"][0]["severity"], "medium")

    def test_scoped_or_harmless_pass(self):
        cases = {
            "owner": bucket("files", "false") + policy("bucket_id = 'files' and owner_id = (select auth.uid())::text",
                                                       "authenticated"),
            "folder": bucket("files", "false") + policy("bucket_id = 'files' and (storage.foldername(name))[1] = "
                                                        "(select auth.uid())::text", "authenticated"),
            "public_avatars": bucket("avatars", "true"),
            "service_role": bucket("files", "false") + policy("bucket_id = 'files'", "service_role"),
            "insert_only": bucket("files", "false") + "create policy up on storage.objects for insert to "
                                                      "authenticated with check (bucket_id = 'files');\n",
            "made_private": bucket("invoices", "true") + "update storage.buckets set public = false where id = "
                                                         "'invoices';\n",
        }
        for name, sql in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(sql)["outcome"], "passed")

    def test_review_shapes(self):
        self.assertTrue(db_006.whole_bucket("bucket_id = 'invoices' and auth.uid() is not null"))
        self.assertTrue(db_006.whole_bucket("bucket_id = 'invoices' and owner_id is not null"))
        self.assertFalse(db_006.whole_bucket("bucket_id = 'team_docs' and private.can_read_object(name)"))
        self.assertFalse(db_006.whole_bucket("(select auth.uid()) = owner_id::uuid"))
        signed_in = self.check(bucket("invoices", "false") + policy("bucket_id = 'invoices' and auth.uid() is not null"))
        self.assertEqual(signed_in["findings"][0]["headline"], "Any signed-in user can list other people's stored "
                                                                "files")
        old_docs = self.check(bucket("invoices", "false")
                              + policy("bucket_id = 'invoices' and auth.role() = 'authenticated'"))
        self.assertEqual(old_docs["findings"][0]["severity"], "medium")
        helper = bucket("team_docs", "false") + policy("bucket_id = 'team_docs' and private.can_read_object(name)",
                                                       "authenticated")
        self.assertEqual(self.check(helper)["outcome"], "passed")

    def test_public_bucket_for_private_files(self):
        result = self.check(bucket("customer-invoices", "true"))
        self.assertEqual(where(result), [(MIGRATION, 2)])
        made_public = self.check(bucket("invoices", "false") + "update storage.buckets set public = true\n"
                                                               "where id in ('avatars', 'invoices');\n")
        self.assertEqual(made_public["outcome"], "failed", "where id in (...) names the bucket too")
        kept = self.check(bucket("invoices", "false") + "insert into storage.buckets (id, name, public)\n"
                                                        "values ('invoices', 'invoices', true) on conflict (id) do "
                                                        "nothing;\n")
        self.assertEqual(kept["outcome"], "passed", "on conflict do nothing leaves the bucket as it was")
        new = self.check("insert into storage.buckets (id, name, public)\nvalues ('invoices', 'invoices', true) "
                         "on conflict (id) do nothing;\n")
        self.assertEqual(new["outcome"], "failed", "the control: a new bucket is made public")
        commented = self.check("insert into storage.buckets (id, name, public)\nvalues ('invoices', 'invoices', false)"
                               "\n-- , ('receipts', 'receipts', true)\n;\n")
        self.assertEqual(commented["outcome"], "passed", "a row in a comment never counts")

    def test_a_restrictive_policy_lists_nothing(self):
        """A restrictive policy only narrows the permissive ones, so it never lets anyone list a bucket."""
        own = policy("bucket_id = 'invoices' and owner_id = (select auth.uid())::text", "authenticated")
        narrowed = ("create policy \"Only invoices\" on storage.objects as restrictive for select to public\n"
                    "  using (bucket_id = 'invoices');\n")
        self.assertEqual(self.check(bucket("invoices", "false") + own + narrowed)["outcome"], "passed")
        permissive = narrowed.replace("as restrictive ", "")
        self.assertEqual(self.check(bucket("invoices", "false") + own + permissive)["outcome"], "failed")

    def test_an_or_opens_the_bucket_it_names(self):
        """`bucket_id = 'a' or owner = auth.uid()` lets every file of a through, whatever the other part says."""
        self.assertEqual(db_006.disjuncts("((bucket_id = 'a') or (owner = auth.uid()))"),
                         ["bucket_id = 'a'", "owner = auth.uid()"])
        self.assertEqual(db_006.disjuncts("bucket_id = 'a or b' and owner = auth.uid()"),
                         ["bucket_id = 'a or b' and owner = auth.uid()"])
        self.assertEqual(db_006.disjuncts("(bucket_id = 'a' or x) or y"), ["bucket_id = 'a'", "x", "y"])
        opened = {
            "or_owner": "bucket_id = 'invoices' or owner = auth.uid()",
            "and_binds_tighter": "bucket_id = 'avatars' and owner = auth.uid() or bucket_id = 'invoices'",
            "nested": "((bucket_id = 'avatars' and owner_id = auth.uid()::text) or (bucket_id = 'invoices'))",
            "or_true": "bucket_id = 'avatars' and owner = auth.uid() or true",
        }
        for name, using in opened.items():
            with self.subTest(name):
                result = self.check(bucket("invoices", "false") + policy(using))
                self.assertEqual(result["outcome"], "failed")
                self.assertIn("every file in invoices", result["findings"][0]["actually"])
        scoped = {
            "or_inside_and": "bucket_id = 'invoices' and (owner = auth.uid() or owner_id = auth.uid()::text)",
            "or_admin": "bucket_id = 'invoices' and owner = auth.uid() or public.is_admin()",
            "or_service_role": "bucket_id = 'invoices' and owner = auth.uid() or auth.role() = 'service_role'",
            "two_scoped": "bucket_id = 'invoices' and owner = auth.uid() or bucket_id = 'avatars' and "
                          "(storage.foldername(name))[1] = auth.uid()::text",
            "or_in_a_name": "bucket_id = 'invoices' and owner = auth.uid() and orders_ok(name)",
        }
        for name, using in scoped.items():
            with self.subTest(name):
                self.assertEqual(self.check(bucket("invoices", "false") + policy(using))["outcome"], "passed")
        signed_in = self.check(bucket("invoices", "false") + policy("bucket_id = 'invoices' and auth.uid() is not "
                                                                    "null or owner = auth.uid()"))
        self.assertEqual(signed_in["findings"][0]["headline"], "Any signed-in user can list other people's stored "
                                                                "files")


class LiveTest(unittest.TestCase):
    def check(self, database, files=None):
        folder = tempfile.mkdtemp(prefix="stillopen-supabase-")
        jsonio.dump({"provider": "supabase", "source": "fixture", "collected_at": "2026-12-05T00:00:00Z",
                     "operations": ["database"], "items": {"auth": {}, "database": database}},
                    os.path.join(folder, "supabase.json"))
        try:
            with TempProject(files or {"a.ts": ""}) as root:
                return run_check(db_006, root, folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_live(self):
        live = {"buckets": [{"id": "statements", "public": True}, {"id": "avatars", "public": True}],
                "storage_policies": [{"name": "Browse", "command": "SELECT", "roles": ["public"],
                                      "using": "(bucket_id = 'avatars'::text)"}]}
        result = self.check(live)
        self.assertEqual(where(result), [("supabase: database.buckets.statements", 1),
                                         ("supabase: database.storage_policies.Browse", 1)])
        self.assertEqual(self.check({"tables": []})["outcome"], "could_not_check")
        restrictive = dict(live, buckets=[{"id": "avatars", "public": True}],
                           storage_policies=[dict(live["storage_policies"][0], permissive="RESTRICTIVE")])
        self.assertEqual(self.check(restrictive)["outcome"], "passed")

    def test_not_twice(self):
        live = {"buckets": [{"id": "files", "public": False}],
                "storage_policies": [{"name": "Read files", "command": "SELECT", "roles": ["public"],
                                      "using": "(bucket_id = 'files'::text)"}]}
        sql = bucket("files", "false") + policy("bucket_id = 'files'")
        self.assertEqual(where(self.check(live, {MIGRATION: sql})), [(MIGRATION, 3)])


if __name__ == "__main__":
    unittest.main()
