import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import auth_009
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(auth_009, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("supabase: auth.mailer_autoconfirm", 1)])
        made = result["findings"][0]
        self.assertEqual(made["actually"], "Sign-up is open, and new accounts work without confirming their email "
                                           "addresses.")
        self.assertIn("mailer_autoconfirm: true", made["files"][0]["snippet"])

    def test_fixed_app(self):
        self.assertEqual(run_check(auth_009, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, auth):
        folder = tempfile.mkdtemp(prefix="stillopen-snap-")
        try:
            with open(os.path.join(folder, "supabase.json"), "w", encoding="utf-8") as handle:
                json.dump({"provider": "supabase", "source": "fixture", "items": {"auth": auth}}, handle)
            with TempProject({"package.json": "{}"}) as root:
                return run_check(auth_009, root, folder)
        finally:
            shutil.rmtree(folder)

    def test_channels(self):
        self.assertEqual(auth_009.unconfirmed(True, True, True, False, None), ["email"])
        self.assertEqual(auth_009.unconfirmed(True, True, False, True, True), ["phone"])
        self.assertEqual(auth_009.unconfirmed(True, True, True, True, True), ["email", "phone"])
        self.assertEqual(auth_009.unconfirmed(False, True, True, True, True), [], "sign-up closed")
        self.assertEqual(auth_009.unconfirmed(True, False, True, False, True), [], "neither channel on")

    def test_settings(self):
        self.assertEqual(self.check({"mailer_autoconfirm": True})["outcome"], "failed", "email is on unless off")
        closed = self.check({"mailer_autoconfirm": True, "disable_signup": True})
        self.assertEqual((closed["outcome"], closed["reason"]), ("passed", "Sign-up is closed."))
        phone = self.check({"mailer_autoconfirm": False, "external_phone_enabled": True, "sms_autoconfirm": True})
        self.assertEqual(where(phone), [("supabase: auth.sms_autoconfirm", 1)])
        self.assertEqual(phone["findings"][0]["actually"], "Sign-up is open, and new accounts work without "
                                                           "confirming their phone numbers.")
        self.assertEqual(self.check({"mailer_autoconfirm": False})["outcome"], "passed")

    def test_unknown(self):
        self.assertEqual(self.check({"external_email_enabled": True})["outcome"], "could_not_check")
        self.assertEqual(self.check({"mailer_autoconfirm": None})["outcome"], "could_not_check",
                         "found in review: the collector records a missing setting as null")
        with TempProject({"package.json": "{}", "supabase/config.toml":
                          "[auth.email]\nenable_confirmations = false\n"}) as root:
            result = run_check(auth_009, root)
        self.assertEqual(result["outcome"], "could_not_check", "the local config is not the hosted project")
        self.assertIn("P-02", result["reason"])


if __name__ == "__main__":
    unittest.main()
