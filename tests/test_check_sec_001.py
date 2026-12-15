import json
import unittest

import _path  # noqa: F401
from checks import sec_001
from fixtures import TempProject, by_location, demo_app, line_text, run_check, steps, where
import plant

STRIPE = plant.PLANTS["__PLANT_STRIPE_SECRET__"]
SERVICE = plant.PLANTS["__PLANT_SUPABASE_SERVICE_JWT__"]
ANON = plant.PLANTS["__PLANT_SUPABASE_ANON_JWT__"]


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(sec_001, demo_app("vulnerable"))
        self.assertEqual(where(result), [(".env", 2), (".env", 7), ("components/PricingTable.tsx", 5)])
        text = json.dumps(result)
        for value in plant.PLANTS.values():
            self.assertNotIn(value, text)

    def test_vulnerable_traces_and_plain_copy(self):
        app = demo_app("vulnerable")
        env_file, public_name, client = by_location(run_check(sec_001, app))
        self.assertEqual(steps(env_file), [("flaw", ".env", 2), ("missing", ".gitignore", 1), ("impact", None, None)])
        self.assertEqual(env_file["headline"], "Secret keys are saved in your code repository")
        self.assertIn("Stripe secret key", env_file["risk"])
        self.assertEqual(steps(public_name), [("flaw", ".env", 7), ("impact", None, None)])
        self.assertEqual(public_name["headline"], "Your database master key is sent to every visitor")
        self.assertIn("NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", public_name["fix_prompt"])
        self.assertEqual(steps(client), [("entry", "components/PricingTable.tsx", 1),
                                         ("flaw", "components/PricingTable.tsx", 5), ("impact", None, None)])
        self.assertEqual(client["headline"], "Your Stripe secret key is visible to every visitor")
        self.assertIn("use client", line_text(app, "components/PricingTable.tsx", 1))
        self.assertTrue(client["fix_prompt"].startswith(
            "Fix SEC-001: remove the secret from components/PricingTable.tsx at line 5"))

    def test_fixed_app(self):
        self.assertEqual(run_check(sec_001, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(sec_001, root)

    def test_ignored_env_file_passes_but_public_name_does_not(self):
        result = self.check({
            ".gitignore": ".env*\n",
            ".env.local": "STRIPE_SECRET_KEY=%s\nNEXT_PUBLIC_STRIPE_SECRET=%s\n" % (STRIPE, STRIPE),
        })
        self.assertEqual(where(result), [(".env.local", 2)])
        self.assertEqual(result["findings"][0]["confidence"], "high")

    def test_example_files_with_placeholders_and_anon_keys_pass(self):
        result = self.check({
            ".env.example": "STRIPE_SECRET_KEY=\nSTRIPE_WEBHOOK_SECRET=whsec_%s\nNEXT_PUBLIC_STRIPE_SECRET=\n"
                            "SUPABASE_SERVICE_ROLE_KEY=your-service-role-key\n" % ("x" * 24),
            ".env": "NEXT_PUBLIC_SUPABASE_ANON_KEY=%s\n" % ANON,
        })
        self.assertEqual(result["outcome"], "passed")

    def test_a_real_key_in_an_example_file_is_reported(self):
        """A reviewer's false negative: example files were skipped whole, so a real key left in one was missed."""
        result = self.check({".gitignore": ".env*\n!.env.example\n",
                             ".env.example": "# Copy to .env.local\nSTRIPE_SECRET_KEY=%s\nAPP_URL=\n" % STRIPE})
        self.assertEqual(where(result), [(".env.example", 2)])
        found = result["findings"][0]
        self.assertEqual(found["headline"], "A real secret key is saved in your example settings file")
        self.assertEqual(found["actually"], ".env.example, an example file meant to be committed, holds 1 real "
                                            "secret value (Stripe live secret key).")
        self.assertTrue(found["fix_prompt"].startswith("Fix SEC-001: in .env.example line 2, replace the real key"))
        self.assertNotIn(STRIPE, json.dumps(result))
        sample = self.check({"config/.env.sample": "SUPABASE_SERVICE_ROLE_KEY=%s\n" % SERVICE})
        self.assertEqual(where(sample), [("config/.env.sample", 1)])

    def test_example_files_kept_out_of_git_or_holding_test_keys_pass(self):
        ignored = self.check({".gitignore": ".env*\n", ".env.example": "STRIPE_SECRET_KEY=%s\n" % STRIPE})
        self.assertEqual(ignored["outcome"], "passed")
        test_key = "sk_" + "test_" + STRIPE.split("_", 2)[2]
        self.assertEqual(self.check({".env.example": "STRIPE_SECRET_KEY=%s\n" % test_key})["outcome"], "passed")

    def test_comments_and_server_code_do_not_fire(self):
        result = self.check({
            "components/A.tsx": '"use client";\n// const k = "%s";\nconst ok = 1;\n' % STRIPE,
            "app/api/x/route.ts": 'const k = "%s";\n' % SERVICE,
        })
        self.assertEqual(result["outcome"], "passed")

    def test_public_name_in_code_is_reported_once(self):
        result = self.check({
            "lib/a.ts": "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n",
            "lib/b.ts": "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n"
                        "const s = 'NEXT_PUBLIC_STRIPE_SECRET';\n",
        })
        self.assertEqual(where(result), [("lib/a.ts", 1)])
        self.assertEqual(result["findings"][0]["confidence"], "medium")

    def test_switches_and_declarations_are_not_secrets(self):
        """Reported: NEXT_PUBLIC_DISABLE_EMAIL_PASSWORD_SIGNUP (a switch for signing up with an email and a
        password), declared in a .d.ts file and read in code."""
        declared = ("declare namespace NodeJS {\n  interface ProcessEnv {\n"
                    "    NEXT_PUBLIC_DISABLE_EMAIL_PASSWORD_SIGNUP?: string;\n"
                    "    NEXT_PUBLIC_STRIPE_SECRET?: string;\n  }\n}\n")
        self.assertEqual(self.check({"types/process-env.d.ts": declared})["outcome"], "passed")
        names = ("NEXT_PUBLIC_DISABLE_EMAIL_PASSWORD_SIGNUP", "NEXT_PUBLIC_DISABLE_EMAIL_PASSWORD_SIGNIN",
                 "NEXT_PUBLIC_ENABLE_PASSWORD_RESET", "VITE_PASSWORD_LOGIN_ENABLED",
                 "NEXT_PUBLIC_SECRET_LINKS_DISABLED")
        for name in names:
            with self.subTest(name):
                code = "export const off = process.env.%s === \"true\";\n" % name
                self.assertEqual(self.check({"lib/auth.ts": code})["outcome"], "passed")
                self.assertEqual(self.check({".gitignore": ".env*\n", ".env": "%s=true\n" % name})["outcome"],
                                 "passed")
        still = ("NEXT_PUBLIC_ENABLE_ADMIN_PASSWORD", "NEXT_PUBLIC_DISABLE_SIGNUP_SECRET",
                 "NEXT_PUBLIC_SIGNUP_PASSWORD", "NEXT_PUBLIC_ENABLED_PRIVATE_KEY",
                 "NEXT_PUBLIC_SIGNUP_SERVICE_ROLE_KEY")
        for name in still:
            with self.subTest(name):
                code = "export const k = process.env.%s;\n" % name
                self.assertEqual(where(self.check({"lib/auth.ts": code})), [("lib/auth.ts", 1)])
        both = {"types/env.d.ts": declared, "lib/pay.ts": "const k = process.env.NEXT_PUBLIC_STRIPE_SECRET;\n"}
        self.assertEqual(where(self.check(both)), [("lib/pay.ts", 1)])

    def test_pages_and_vite_sources_are_client_code(self):
        literal = 'export const k = "%s";\n' % STRIPE
        result = self.check({
            "pages/index.tsx": literal, "pages/api/x.ts": literal,
            "vite.config.ts": "export default {};\n", "src/main.ts": literal,
        })
        self.assertEqual(where(result), [("pages/index.tsx", 1), ("src/main.ts", 1)])


class PlaceholderTest(unittest.TestCase):
    """A reviewer's false positive: keys that are not real were reported as committed secrets."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(sec_001, root)["outcome"]

    def test_values_that_are_not_keys(self):
        demo = ".".join((plant._b64({"alg": "HS256", "typ": "JWT"}),
                         plant._b64({"iss": "supabase-demo", "role": "service" + "_role", "exp": 1983812996}),
                         "c2FtcGxlLXNpZ25hdHVyZS1ub3QtcmVhbA"))
        placeholder = "sk_test_" + "X" * 24
        self.assertEqual(self.check({".gitignore": "node_modules\n", ".env": "STRIPE_SECRET_KEY=%s\n" % placeholder}),
                         "passed")
        self.assertEqual(self.check({".gitignore": "node_modules\n", ".env": "STRIPE_SECRET_KEY=%s\n" % STRIPE}),
                         "failed")
        self.assertEqual(self.check({".gitignore": "node_modules\n",
                                     ".env.test": "SUPABASE_SERVICE_ROLE_KEY=%s\n" % demo}), "passed")
        self.assertEqual(self.check({".gitignore": "node_modules\n",
                                     ".env.test": "SUPABASE_SERVICE_ROLE_KEY=%s\n" % SERVICE}), "failed")
        self.assertTrue(sec_001.placeholder("AKIA" + "IOSFODNN7EXAMPLE"))     # AWS's documented example key
        self.assertFalse(sec_001.placeholder(STRIPE))
        self.assertFalse(sec_001.placeholder(SERVICE))

if __name__ == "__main__":
    unittest.main()
