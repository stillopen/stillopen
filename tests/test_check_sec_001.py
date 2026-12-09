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

    def test_example_files_and_anon_keys_pass(self):
        result = self.check({
            ".env.example": "STRIPE_SECRET_KEY=%s\n" % STRIPE,
            ".env": "NEXT_PUBLIC_SUPABASE_ANON_KEY=%s\n" % ANON,
        })
        self.assertEqual(result["outcome"], "passed")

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

    def test_pages_and_vite_sources_are_client_code(self):
        literal = 'export const k = "%s";\n' % STRIPE
        result = self.check({
            "pages/index.tsx": literal, "pages/api/x.ts": literal,
            "vite.config.ts": "export default {};\n", "src/main.ts": literal,
        })
        self.assertEqual(where(result), [("pages/index.tsx", 1), ("src/main.ts", 1)])


if __name__ == "__main__":
    unittest.main()
