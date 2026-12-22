import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import ci_006
from fixtures import TempProject, demo_app, demo_snapshots, run_check
from lib import jsonio


def alert(package="next", severity="high", scope="runtime", ghsa="GHSA-aaaa-bbbb-cccc", fixed="14.2.25",
          manifest="package-lock.json"):
    return {"package": package, "ecosystem": "npm", "manifest": manifest, "scope": scope, "severity": severity,
            "ghsa": ghsa, "cve": None, "fixed": fixed}


class DemoTest(unittest.TestCase):
    def test_vulnerable_app(self):
        found = run_check(ci_006, demo_app("vulnerable"), demo_snapshots("vulnerable"))["findings"]
        self.assertEqual([(f["files"][0]["path"], f["severity"]) for f in found],
                         [("github: dependabot alert next", "critical"), ("github: dependabot alert @babel/helpers", "low")])

    def test_fixed_app(self):
        result = run_check(ci_006, demo_app("fixed"), demo_snapshots("fixed"))
        self.assertEqual((result["outcome"], result["reason"]), ("passed", "GitHub reports no open Dependabot alert for the repository."))


class RuleTest(unittest.TestCase):
    def check(self, items, files=None):
        folder = tempfile.mkdtemp(prefix="stillopen-github-")
        try:
            if items is not None:
                jsonio.dump({"provider": "github", "source": "fixture", "collected_at": "2026-12-04T00:00:00Z",
                             "operations": ["dependabot_alerts"], "items": items}, os.path.join(folder, "github.json"))
            with TempProject(files or {"a.ts": ""}) as root:
                return run_check(ci_006, root, folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_one_finding_for_each_package(self):
        found = self.check({"dependabot_alerts": [alert(), alert(severity="critical", ghsa="GHSA-dddd-eeee-ffff", fixed="14.2.30"),
                                                  alert(package="vite", severity="high", scope="development", fixed=None)]})["findings"]
        self.assertEqual([(f["severity"], f["actually"]) for f in found], [
            ("critical", "npm next has 2 open Dependabot alerts (critical, GHSA-aaaa-bbbb-cccc, GHSA-dddd-eeee-ffff), and ships "
                         "with the app; 14.2.30 fixes them."),
            ("medium", "npm vite has 1 open Dependabot alert (high, GHSA-aaaa-bbbb-cccc), and only builds or tests the app; "
                       "no fixed version yet.")])

    def test_points_at_the_manifest_when_the_repository_holds_it(self):
        manifest = '{\n  "dependencies": {\n    "next": "14.2.3"\n  }\n}\n'
        found = self.check({"dependabot_alerts": [alert(manifest="package.json")]}, {"package.json": manifest})["findings"][0]
        self.assertEqual((found["files"][0]["path"], found["files"][0]["line"]), ("package.json", 3))

    def test_alerts_off(self):
        found = self.check({"dependabot_alerts_unavailable": "off"})["findings"]
        self.assertEqual([(f["severity"], f["headline"]) for f in found], [("low", "GitHub is not telling you about vulnerable dependencies")])

    def test_not_read_is_never_a_pass(self):
        self.assertEqual(self.check(None)["outcome"], "could_not_check")
        result = self.check({"repository": {"full_name": "acme/app", "default_branch": "main"}})
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("security_events", result["reason"])
        self.assertEqual(self.check({"dependabot_alerts": []})["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
