import unittest

import _path  # noqa: F401
from checks import auth_006
from fixtures import TempProject, demo_app, run_check, where

ADMIN_TS = "lib/admin.ts"
ADMIN_PY = "services/billing/app/admin.py"


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(auth_006, demo_app("vulnerable"))
        self.assertEqual(where(result), [(ADMIN_TS, 9), (ADMIN_PY, 17)])
        by_path = {f["files"][0]["path"]: f for f in result["findings"]}
        self.assertEqual(by_path[ADMIN_TS]["headline"], "Users can make themselves admins")
        self.assertEqual(by_path[ADMIN_PY]["headline"], "Admin checks let everyone in when a setting is missing")

    def test_fixed_app(self):
        self.assertEqual(run_check(auth_006, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(auth_006, root)

    def shapes(self, files):
        return [(f["files"][0]["line"], f["headline"]) for f in self.check(files)["findings"]]

    def test_metadata(self):
        for source in ('if (user.user_metadata.role === "admin") open();\n',
                       'const isAdmin = user?.user_metadata?.["is_admin"];\n',
                       'if (user.unsafeMetadata.plan === "pro") unlock();\n'):
            with self.subTest(source):
                self.assertEqual(where(self.check({"a.ts": source})), [("a.ts", 1)])
        python = "def is_admin(user):\n    return user.user_metadata.get('role') == 'admin'\n"
        self.assertEqual(where(self.check({"a.py": python})), [("a.py", 2)])
        sql = ("-- user_metadata->>'role' is not trusted here\n"
               "create policy admins on reports using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');\n"
               "create function is_admin() returns boolean as $$ select raw_user_meta_data->>'role' = 'admin' $$;\n")
        self.assertEqual([line for line, _h in self.shapes({"supabase/migrations/1.sql": sql})], [2, 3])

    def test_safe_metadata_and_display_names_pass(self):
        for source in ('if (user.app_metadata.role === "admin") open();\n',
                       'const name = user.user_metadata.full_name;\n',
                       'if (user.publicMetadata.role === "admin") open();\n',
                       "const userMetadata = user.publicMetadata;\nreturn userMetadata.role;\n"):
            with self.subTest(source):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "passed")

    def test_email_decides_admin(self):
        cases = {
            "equality": 'export function isAdmin(user) {\n  return user.email === "founder@acme.example";\n}\n',
            "domain": 'export const isStaff = (user) => user.email.endsWith("@acme.example");\n',
            "list": 'const ADMIN_EMAILS = ["a@acme.example"];\nif (ADMIN_EMAILS.includes(user.email)) open();\n',
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "failed")
        python = "ADMINS = {'a@acme.example'}\n\ndef can_refund(user):\n    return user.email in ADMINS\n"
        self.assertEqual(where(self.check({"a.py": python})), [("a.py", 4)])

    def test_emails_outside_admin_decisions_pass(self):
        source = ('export function sendInvite(user) {\n  if (user.email === "test@acme.example") return;\n'
                  '  return user.email.endsWith("@acme.example");\n}\n')
        self.assertEqual(self.check({"a.ts": source})["outcome"], "passed")

    def test_defaults_that_let_everyone_in(self):
        cases = ('const skip = process.env.SKIP_AUTH ?? "true";\n',
                 'const admins = process.env.ADMIN_EMAILS || "*";\n',
                 "if (!ADMINS.length || ADMINS.includes(user.id)) return true;\n",
                 "if (ADMINS.length === 0 || ADMINS.includes(user.id)) return true;\n")
        for source in cases:
            with self.subTest(source):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "failed")
        python = ("import os\nDEBUG_BYPASS = os.getenv('DISABLE_AUTH', '1')\n\ndef allowed(user):\n"
                  "    if not ADMINS:\n        return True\n    return user in ADMINS\n")
        self.assertEqual(where(self.check({"a.py": python})), [("a.py", 2), ("a.py", 5)])

    def test_checks_that_refuse_access_pass(self):
        python = ("def require_admin(admin):\n    if not admin or not admin.is_active:\n"
                  "        raise HTTPException(status_code=403)\n    return admin\n\n"
                  "def check(request, allowed):\n    if not allowed or request.user.is_anonymous:\n"
                  "        raise PermissionDenied\n")
        self.assertEqual(self.check({"a.py": python})["outcome"], "passed")
        js = 'if (!admins.length || !admins.includes(id)) throw new Error("Staff only");\n'
        self.assertEqual(self.check({"a.ts": js})["outcome"], "passed")
        denied = 'if (!ADMINS.length || ADMINS.includes(id) === false) {\n  return res.status(403).end();\n}\n'
        self.assertEqual(self.check({"b.ts": denied})["outcome"], "passed")

    def test_feature_flags_are_not_auth_bypasses(self):
        self.assertEqual(self.check({"a.ts": 'const show = process.env.NEXT_PUBLIC_SHOW_LOGIN ?? "true";\n'})["outcome"],
                         "passed")
        self.assertEqual(self.check({"a.py": "GOOGLE = os.environ.get('ALLOW_LOGIN_WITH_GOOGLE', 'true')\n"})["outcome"],
                         "passed")

    def test_safe_defaults_pass(self):
        for source in ('const skip = process.env.SKIP_AUTH ?? "false";\n',
                       'const region = process.env.REGION ?? "eu";\n',
                       "if (!items.length || items.includes(x)) return true;\n"):
            with self.subTest(source):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
