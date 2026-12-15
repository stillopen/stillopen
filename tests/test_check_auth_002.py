import json
import unittest

import _path  # noqa: F401
from checks import auth_002
from fixtures import TempProject, demo_app, demo_snapshots, run_check, steps, where


def snapshot(auth):
    return json.dumps({"provider": "supabase", "source": "cli", "items": {"auth": auth}})


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_snapshot(self):
        result = run_check(auth_002, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("supabase: auth.uri_allow_list", 2)])
        self.assertEqual(result["findings"][0]["files"][0]["source"], "config")

    def test_vulnerable_trace(self):
        found = run_check(auth_002, demo_app("vulnerable"), demo_snapshots("vulnerable"))["findings"][0]
        self.assertEqual(steps(found), [("setting", "supabase: auth.uri_allow_list", 2), ("impact", None, None)])
        self.assertEqual(found["trace"][0]["text"], "Your login settings accept any site on vercel.app")
        self.assertEqual(found["headline"], "Accounts can be taken over through a fake preview site")
        self.assertFalse(found["confirmed_live"])

    def test_fixed_snapshot(self):
        result = run_check(auth_002, demo_app("fixed"), demo_snapshots("fixed"))
        self.assertEqual(result["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, snap_text):
        files = {"app/x.ts": ""}
        if snap_text is not None:
            files["snaps/supabase.json"] = snap_text
        with TempProject(files) as root:
            return run_check(auth_002, root + "/app", root + "/snaps")

    def test_no_snapshot(self):
        self.assertEqual(self.check(None)["outcome"], "could_not_check")

    def test_snapshot_without_allowlist(self):
        self.assertEqual(self.check(snapshot({"site_url": "https://a.example"}))["outcome"], "could_not_check")

    def test_comma_separated_string_and_bare_wildcard(self):
        result = self.check(snapshot({"uri_allow_list": "https://app.example/**, https://*"}))
        self.assertEqual(where(result), [("supabase: auth.uri_allow_list", 2)])
        self.assertIn("any host at all", result["findings"][0]["actually"])

    def test_own_domain_wildcard_passes(self):
        result = self.check(snapshot({"uri_allow_list": ["https://*.acme.example/**"]}))
        self.assertEqual(result["outcome"], "passed")


class SchemeTest(unittest.TestCase):
    def check(self, entries):
        with TempProject({"app/x.ts": "", "snaps/supabase.json": snapshot({"uri_allow_list": entries})}) as root:
            return run_check(auth_002, root + "/app", root + "/snaps")

    def test_an_apps_own_scheme_is_no_website(self):
        """A reviewer's false positive: a mobile app's deep link was reported as matching any host."""
        self.assertEqual(self.check(["https://app.acme.example/**", "com.acme.app://**", "exp://**"])["outcome"],
                         "passed")
        self.assertEqual(self.check(["**"])["outcome"], "failed")
        self.assertEqual(self.check(["*://*.vercel.app/**"])["outcome"], "failed")
        self.assertEqual(self.check(["https://*.vercel.app/**"])["outcome"], "failed")

if __name__ == "__main__":
    unittest.main()
