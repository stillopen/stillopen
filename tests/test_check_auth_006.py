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

    def test_metadata_destructured_or_kept_in_a_name(self):
        cases = {
            "destructured": ('const { role } = user.user_metadata;\nif (role === "admin") open();\n', 1),
            "default": ('const { role = "user", ...rest } = session?.user?.user_metadata ?? {};\n', 1),
            "alias": ('const meta = user.user_metadata;\nif (meta.role === "admin") open();\n', 2),
            "alias_destructured": ("const meta = user.user_metadata;\nconst { role } = meta;\n", 2),
        }
        for name, (source, line) in cases.items():
            with self.subTest(name):
                self.assertEqual(where(self.check({"a.ts": source})), [("a.ts", line)])
        python = "def is_admin(user):\n    meta = user.user_metadata or {}\n    return meta.get('role') == 'admin'\n"
        self.assertEqual(where(self.check({"a.py": python})), [("a.py", 3)])
        for source in ("const { full_name, avatar_url } = user.user_metadata;\n",
                       "const meta = user.user_metadata;\nconst name = meta.full_name;\n"):
            with self.subTest(source):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "passed")

    def test_migrations_that_move_the_role_out(self):
        moved = ("update auth.users set raw_app_meta_data = raw_app_meta_data\n"
                 "  || jsonb_build_object('role', raw_user_meta_data->>'role');\n"
                 "update auth.users set raw_user_meta_data = raw_user_meta_data - 'role';\n")
        self.assertEqual(self.check({"supabase/migrations/2.sql": moved})["outcome"], "passed")
        # The same copy in a trigger runs for every new sign-up, so the user still picks their role.
        trigger = ("create function public.handle_new_user() returns trigger as $$\nbegin\n"
                   "  insert into public.profiles (id, role) values (new.id, new.raw_user_meta_data->>'role');\n"
                   "  return new;\nend;\n$$ language plpgsql security definer;\n")
        self.assertEqual(where(self.check({"supabase/migrations/1.sql": trigger})), [("supabase/migrations/1.sql", 3)])
        view = "create view admins as select id from auth.users where raw_user_meta_data->>'role' = 'admin';\n"
        self.assertEqual(where(self.check({"supabase/migrations/3.sql": view + moved})),
                         [("supabase/migrations/3.sql", 1)])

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

    def test_email_compared_with_the_admin_address_setting(self):
        for source in ("export function isAdmin(user) {\n  return user.email === process.env.ADMIN_EMAIL;\n}\n",
                       "if (user.email.toLowerCase() === ADMIN_EMAIL.toLowerCase()) open();\n",
                       'if (process.env.ADMIN_EMAILS?.split(",").includes(session.user.email)) open();\n'):
            with self.subTest(source):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "failed")
        for source in ("def is_admin(user):\n    return user.email == os.environ['ADMIN_EMAIL']\n",
                       "def can(user):\n    return user.email in settings.ADMIN_EMAILS\n",
                       "def can(user):\n    return user.email in os.getenv('ADMIN_EMAILS', '').split(',')\n"):
            with self.subTest(source):
                self.assertEqual(where(self.check({"a.py": source})), [("a.py", 2)])
        for files in ({"a.ts": "if (user.email === process.env.SUPPORT_EMAIL) notify();\n"},
                      {"a.ts": "if (user.email === org.owner_email) showBadge();\n"},
                      {"a.py": "def notify(user):\n    return user.email == settings.SUPPORT_EMAIL\n"}):
            with self.subTest(files):
                self.assertEqual(self.check(files)["outcome"], "passed")

    def test_seed_scripts_are_left_out(self):
        """A real-world false positive: prisma/seed.ts gave the seeded admin@example.com user the owner role in
        sample data, which no request reaches."""
        seed = ('const ADMIN_EMAIL = "admin@example.com";\nasync function seedMembers(users) {\n'
                "  return users.map((user) => ({ role: user.email === ADMIN_EMAIL ? \"OWNER\" : \"MEMBER\" }));\n}\n")
        for path in ("prisma/seed.ts", "prisma/seeds/members.ts", "db/fixtures/users.ts", "scripts/seeder.py"):
            with self.subTest(path):
                source = seed if path.endswith(".ts") else "def admins(user):\n    return user.email in ADMINS\n"
                self.assertEqual(self.check({path: source})["outcome"], "passed")
        self.assertEqual(where(self.check({"lib/members.ts": seed})), [("lib/members.ts", 3)])

    def test_an_address_shown_verified_first(self):
        """A real-world false positive: Wasp's open-saas gives admin rights at sign-up to addresses in ADMIN_EMAILS,
        only once the provider says the address is verified, and Wasp's email sign-in requires a verified address
        before the user can log in (Wasp's docs, Email auth)."""
        fields = ('import { env } from "wasp/server";\nfunction isAdminEmail(email: string): boolean {\n'
                  "  return env.ADMIN_EMAILS.includes(email);\n}\n"
                  "export const getGoogleUserFields = defineUserSignupFields({\n  isAdmin: (data) => {\n"
                  "    if (!data.profile.email_verified) {\n      return false;\n    }\n"
                  "    return isAdminEmail(data.profile.email);\n  },\n});\n%s")
        email = ("export const getEmailUserFields = defineUserSignupFields({\n"
                 "  isAdmin: (data) => isAdminEmail(data.email),\n});\n")
        self.assertEqual(self.check({"src/auth/userSignupFields.ts": fields % ""})["outcome"], "passed")
        unverified = fields.replace("    if (!data.profile.email_verified) {\n      return false;\n    }\n", "")
        self.assertEqual(where(self.check({"src/auth/userSignupFields.ts": unverified % ""})),
                         [("src/auth/userSignupFields.ts", 3)])
        config = ("const emailAuthMethod: EmailAuthConfig = {\n  emailVerification: { clientRoute: \"Verify\" },\n"
                  "  userSignupFields: getEmailUserFields,\n};\n")
        wasp = {"src/auth/userSignupFields.ts": fields % email, "src/auth/auth.wasp.ts": config}
        self.assertEqual(self.check(wasp)["outcome"], "passed")
        dsl = {"src/auth/userSignupFields.ts": fields % email,
               "main.wasp": "app A {\n  auth: {\n    methods: {\n      email: {\n        emailVerification: {},\n"
                            "        userSignupFields: import { getEmailUserFields } from \"@src/auth/userSignupFields\",\n"
                            "      },\n    },\n  },\n}\n"}
        self.assertEqual(self.check(dsl)["outcome"], "passed")
        unknown = {"src/auth/userSignupFields.ts": fields % email}
        self.assertEqual(where(self.check(unknown)), [("src/auth/userSignupFields.ts", 3)])
        social = {"src/auth/userSignupFields.ts": fields % email,
                  "src/auth/auth.wasp.ts": config.replace("  emailVerification: { clientRoute: \"Verify\" },\n", "")}
        self.assertEqual(where(self.check(social)), [("src/auth/userSignupFields.ts", 3)])
        python = ("def is_admin(user):\n    if not user.email_verified:\n        return False\n"
                  "    return user.email in settings.ADMIN_EMAILS\n")
        self.assertEqual(self.check({"a.py": python})["outcome"], "passed")
        self.assertEqual(where(self.check({"a.py": python.replace("not user.email_verified", "user.banned")})),
                         [("a.py", 4)])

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
        for source in ('if (!ADMIN_IDS.length || ADMIN_IDS.indexOf(user.id) === -1) redirect("/");\n',
                       'if (!ADMINS.length || ADMINS.indexOf(id) < 0) notFound();\n',
                       'if (ADMINS.length === 0 || ADMINS.includes(id) === false) {\n  redirect("/");\n}\n'):
            with self.subTest(source):
                self.assertEqual(self.check({"c.ts": source})["outcome"], "passed")
        for source in ('if (!ADMIN_IDS.length || ADMIN_IDS.indexOf(user.id) !== -1) return true;\n',
                       'if (!ADMINS.length || ADMINS.includes(id) === true) return true;\n'):
            with self.subTest(source):
                self.assertEqual(where(self.check({"c.ts": source})), [("c.ts", 1)])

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
