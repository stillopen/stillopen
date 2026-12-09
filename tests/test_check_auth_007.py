import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import auth_007
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
from lib import jsonio

SETTING = "supabase: auth.security_captcha_enabled"


def snapshot_dir(auth):
    folder = tempfile.mkdtemp(prefix="stillopen-supabase-")
    jsonio.dump({"provider": "supabase", "source": "fixture", "collected_at": "2026-12-04T00:00:00Z",
                 "operations": ["auth config"], "items": {"auth": auth}}, os.path.join(folder, "supabase.json"))
    return folder


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(auth_007, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [(SETTING, 1)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "Supabase captcha is off while email sign-in is on.")
        self.assertEqual([s["kind"] for s in found["trace"]], ["setting", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(auth_007, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, auth):
        folder = snapshot_dir(auth)
        try:
            with TempProject({"a.ts": ""}) as root:
                return run_check(auth_007, root, folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_settings(self):
        self.assertEqual(self.check({"security_captcha_enabled": False})["outcome"], "failed")
        phone = self.check({"security_captcha_enabled": False, "external_email_enabled": False,
                            "external_phone_enabled": True})
        self.assertEqual(phone["findings"][0]["actually"], "Supabase captcha is off while phone sign-in is on.")
        social_only = {"security_captcha_enabled": False, "external_email_enabled": False,
                       "external_phone_enabled": False}
        self.assertEqual(self.check(social_only)["outcome"], "passed")
        self.assertEqual(self.check({"security_captcha_enabled": True})["outcome"], "passed")

    def test_could_not_check(self):
        self.assertEqual(self.check({"external_email_enabled": True})["outcome"], "could_not_check")
        with TempProject({"a.ts": ""}) as root:
            self.assertEqual(run_check(auth_007, root)["outcome"], "could_not_check")


if __name__ == "__main__":
    unittest.main()
