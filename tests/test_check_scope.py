"""Code checks read the app: test files and editor or assistant tooling are left out.

Each case copies a vulnerable demo file, shows the check finds it where the app keeps it,
then moves the same file into a test folder and a tooling folder, where it must not.
"""
import os
import unittest

import _path  # noqa: F401
from checks import auth_001, pay_001, sec_004, wh_001
from fixtures import TempProject, demo_app, run_check
from lib import events

CASES = (
    (wh_001, "services/billing/app/webhooks.py", "webhooks.py"),
    (pay_001, "app/api/checkout/route.ts", "checkout.ts"),
    (auth_001, "lib/supabaseBrowser.ts", "supabaseBrowser.ts"),
    (sec_004, "scripts/backfill-plans.ts", "backfill.ts"),
)


def demo_text(rel):
    with open(os.path.join(demo_app("vulnerable"), *rel.split("/")), encoding="utf-8") as handle:
        return handle.read()


class ScopeTest(unittest.TestCase):
    def test_paths(self):
        self.assertTrue(events.is_tooling(".claude/skills/example/scripts/server.cjs"))
        self.assertTrue(events.is_tooling(".vscode/tasks.js"))
        self.assertFalse(events.is_tooling("src/claude/client.ts"))
        self.assertTrue(events.is_test("server/tests/test_webhook_fakes.py"))

    def test_tests_and_tooling_are_left_out(self):
        for module, rel, name in CASES:
            text = demo_text(rel)
            with self.subTest(module.CHECK_ID):
                with TempProject({rel: text}) as root:
                    self.assertEqual(run_check(module, root)["outcome"], "failed")
                for elsewhere in ("tests/" + name, "backend/tests/test_" + name.replace(".ts", ".py")
                                  if name.endswith(".py") else "src/__tests__/" + name, ".claude/scripts/" + name):
                    with TempProject({elsewhere: text}) as root:
                        self.assertNotEqual(run_check(module, root)["outcome"], "failed", elsewhere)


if __name__ == "__main__":
    unittest.main()
