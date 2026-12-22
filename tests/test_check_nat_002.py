import unittest

import _path  # noqa: F401
from checks import nat_002
from fixtures import TempProject, demo_app, run_check

PACKAGE = '{"dependencies": {"@capacitor/core": "^6.1.0", "@capacitor/preferences": "^6.0.0"}}\n'
MANIFEST = "<plist><dict><key>NSPrivacyAccessedAPITypes</key><array><dict><string>NSPrivacyAccessedAPICategoryUserDefaults</string></dict></array></dict></plist>\n"
LISTED = ("/* PrivacyInfo.xcprivacy in Resources */ = {isa = PBXBuildFile; };\n"
          "/* PrivacyInfo.xcprivacy */ = {isa = PBXFileReference; path = PrivacyInfo.xcprivacy; };\n")


def app(project="// project\n", manifest=None, package=PACKAGE, extra=None):
    files = {"capacitor.config.ts": "export default {};\n", "package.json": package, "ios/App/App.xcodeproj/project.pbxproj": project}
    if manifest is not None:
        files["ios/App/App/PrivacyInfo.xcprivacy"] = manifest
    return dict(files, **(extra or {}))


class DemoTest(unittest.TestCase):
    def test_vulnerable_app(self):
        found = run_check(nat_002, demo_app("vulnerable"))["findings"]
        self.assertEqual([(f["files"][0]["path"], f["severity"]) for f in found], [("mobile/ios/App/App/PrivacyInfo.xcprivacy", "low")])

    def test_fixed_app(self):
        self.assertEqual(run_check(nat_002, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def said(self, files):
        with TempProject(files) as root:
            return [f["actually"] for f in run_check(nat_002, root)["findings"]]

    def test_capacitor(self):
        self.assertEqual(self.said(app()), ["The iOS app in ios/App uses Capacitor's Preferences, which keeps its values in UserDefaults, "
                                            "and has no PrivacyInfo.xcprivacy that says why."])
        self.assertEqual(self.said(app(LISTED, "<plist><dict/></plist>\n")),
                         ["ios/App/App/PrivacyInfo.xcprivacy does not declare NSPrivacyAccessedAPICategoryUserDefaults, which "
                          "Capacitor's Preferences uses."])
        self.assertEqual(self.said(app(LISTED, MANIFEST)), [])
        self.assertEqual(self.said(app(package='{"dependencies": {"@capacitor/core": "^6.1.0"}}\n')), [], "no Preferences")
        self.assertEqual(self.said({"capacitor.config.ts": "export default {};\n", "package.json": PACKAGE}), [], "no iOS project yet")

    def test_not_built_in(self):
        named = "/* PrivacyInfo.xcprivacy */ = {isa = PBXFileReference; path = PrivacyInfo.xcprivacy; };\n"
        self.assertEqual(self.said(app(named, MANIFEST)),
                         ["ios/App/App.xcodeproj/project.pbxproj names PrivacyInfo.xcprivacy but does not copy it into the app "
                          "(no Copy Bundle Resources entry)."])
        self.assertEqual(self.said({"ios/Runner.xcodeproj/project.pbxproj": LISTED}),
                         ["ios/Runner.xcodeproj/project.pbxproj names PrivacyInfo.xcprivacy, which the repository does not hold, so "
                          "a fresh clone does not build."])
        ignored = {".gitignore": "PrivacyInfo.xcprivacy\n", "ios/Runner/PrivacyInfo.xcprivacy": MANIFEST,
                   "ios/Runner.xcodeproj/project.pbxproj": LISTED}
        self.assertEqual(self.said(ignored), ["git ignores ios/Runner/PrivacyInfo.xcprivacy, so a fresh clone builds without it."])
        self.assertEqual(self.said({"ios/Pods/Pods.xcodeproj/project.pbxproj": named}), [], "a dependency's project")


if __name__ == "__main__":
    unittest.main()
