import unittest

import _path  # noqa: F401
from checks import ci_007
from fixtures import TempProject, demo_app, run_check

LOCKS = {"package.json": "{}\n", "package-lock.json": "{}\n"}
STEP = "name: Release\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: %s\n"


class DemoTest(unittest.TestCase):
    def test_vulnerable_app(self):
        found = run_check(ci_007, demo_app("vulnerable"))["findings"]
        self.assertEqual([(f["files"][0]["path"], f["files"][0]["line"], f["severity"]) for f in found], [("audit-ci.jsonc", 6, "low")])

    def test_fixed_app(self):
        self.assertEqual(run_check(ci_007, demo_app("fixed"))["outcome"], "passed")


class Case(unittest.TestCase):
    def said(self, files):
        with TempProject(files) as root:
            return [(f["files"][0]["path"], f["files"][0]["line"], f["actually"]) for f in run_check(ci_007, root)["findings"]]


class LockfileTest(Case):
    def test_ci_installs(self):
        cases = [("npm install", LOCKS), ("npm i --no-audit", LOCKS), ("yarn", {"yarn.lock": ""}), ("yarn install", {"yarn.lock": ""}),
                 ("pnpm install --no-frozen-lockfile", {"pnpm-lock.yaml": ""})]
        for command, locks in cases:
            with self.subTest(command):
                said = self.said(dict(locks, **{".github/workflows/release.yml": STEP % command}))
                self.assertEqual([item[:2] for item in said], [(".github/workflows/release.yml", 8)])
        self.assertIn("which may install versions the committed lockfile does not hold",
                      self.said(dict(LOCKS, **{".github/workflows/release.yml": STEP % "npm install"}))[0][2])

    def test_ci_left_alone(self):
        cases = [("npm ci", LOCKS), ("npm install -g pnpm", LOCKS), ("npm install left-pad", LOCKS), ("npm install", {"package.json": "{}"}),
                 ("yarn install --frozen-lockfile", {"yarn.lock": ""}), ("yarn install --pure-lockfile", {"yarn.lock": ""}),
                 ("yarn install", {"yarn.lock": "", ".yarnrc.yml": ""}), ("pnpm install", {"pnpm-lock.yaml": ""}),
                 ("pnpm install --lockfile-only --no-frozen-lockfile", {"pnpm-lock.yaml": ""})]
        for command, locks in cases:
            with self.subTest(command):
                self.assertEqual(self.said(dict(locks, **{".github/workflows/release.yml": STEP % command})), [])
        both = STEP % "pnpm install --frozen-lockfile" + "      - run: pnpm install --no-frozen-lockfile\n"
        self.assertEqual(self.said({"pnpm-lock.yaml": "", ".github/workflows/prune.yml": both}), [], "the file knows the difference")

    def test_the_working_directory_decides_the_lockfile(self):
        workflow = STEP.replace("      - run: %s\n", "      - working-directory: sdk\n        run: npm install\n")
        self.assertEqual(len(self.said({"sdk/package-lock.json": "{}", ".github/workflows/publish.yml": workflow})), 1)
        self.assertEqual(self.said({"package-lock.json": "{}", ".github/workflows/publish.yml": workflow}), [])

    def test_dockerfiles(self):
        dockerfile = "FROM node:22\nWORKDIR /app\nCOPY . .\nRUN %s\n"
        for command, lock in (("pnpm install --prod", "pnpm-lock.yaml"), ("yarn install", "yarn.lock"), ("npm install", "package-lock.json")):
            with self.subTest(command):
                self.assertEqual([item[:2] for item in self.said({lock: "", "Dockerfile": dockerfile % command})], [("Dockerfile", 4)])
        self.assertEqual(self.said({"pnpm-lock.yaml": "", "Dockerfile": dockerfile % "pnpm install --frozen-lockfile"}), [])
        self.assertEqual(self.said({"other/package-lock.json": "", "api/Dockerfile": dockerfile % "npm install"}), [],
                         "a lockfile the Dockerfile does not build from")


class ExceptionTest(Case):
    def test_files_with_no_end(self):
        cases = {
            "audit-ci.jsonc": '{\n  "allowlist": [\n    "GHSA-968p-4wvh-cqc8"\n  ]\n}\n',
            ".nsprc": '{\n  "1096460": {"notes": "dev only"}\n}\n',
            "osv-scanner.toml": '[[IgnoredVulns]]\nid = "GO-2022-0968"\nreason = "not reachable"\n',
            ".trivyignore": "# fine\nCVE-2019-14697\n",
            ".trivyignore.yaml": "vulnerabilities:\n  - id: CVE-2022-40897\n    statement: not used\n",
            ".yarnrc.yml": "npmAuditIgnoreAdvisories:\n  - GHSA-968p-4wvh-cqc8\n",
            "pnpm-workspace.yaml": "audit:\n  ignore:\n    - GHSA-968p-4wvh-cqc8\n",
            ".github/workflows/audit.yml": "jobs:\n  a:\n    steps:\n      - run: pip-audit --ignore-vuln PYSEC-2023-1\n",
        }
        for path, text in cases.items():
            with self.subTest(path):
                said = self.said({path: text})
                self.assertEqual(len(said), 1)
                self.assertIn("with nothing that ends it", said[0][2])

    def test_left_alone(self):
        cases = {
            "audit-ci.jsonc": '{\n  "allowlist": [\n    {"GHSA-968p-4wvh-cqc8": {"active": true, "expiry": "1 January 2027"}}\n  ]\n}\n',
            ".nsprc": '{\n  "1096460": {"notes": "dev only", "expiry": "2027-01-01"}\n}\n',
            "osv-scanner.toml": '[[IgnoredVulns]]\nid = "GO-2022-0968"\neffectiveUntil = 2027-01-01\n',
            ".trivyignore": "CVE-2019-14697 exp:2027-01-01\n",
            ".trivyignore.yaml": "vulnerabilities:\n  - id: CVE-2022-40897\n    expired_at: 2027-01-01\n",
            ".yarnrc.yml": "npmAuditIgnoreAdvisories:\n  # reviewed 2026-12-01: dev only\n  - GHSA-968p-4wvh-cqc8\n",
        }
        for path, text in cases.items():
            with self.subTest(path):
                self.assertEqual(self.said({path: text}), [])


if __name__ == "__main__":
    unittest.main()
