import unittest

import _path  # noqa: F401
from checks import sec_003
from fixtures import TempProject, demo_app, run_check, where

BS = chr(92)
CONFIG = ".gitleaks.toml"
SCAN = ".github/workflows/secret-scan.yml"


def config(entries, table="[allowlist]"):
    return 'title = "scan"\n\n%s\npaths = [\n%s]\n' % (table, "".join("  '''%s''',\n" % e for e in entries))


def scan(step):
    return "name: scan\non: push\njobs:\n  secrets:\n    runs-on: ubuntu-latest\n    steps:\n" + step


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(sec_003, demo_app("vulnerable"))
        self.assertEqual(where(result), [(SCAN, 11), (CONFIG, 9)])
        by_path = {f["files"][0]["path"]: f for f in result["findings"]}
        self.assertEqual(by_path[CONFIG]["actually"],
                         "The gitleaks allowlist entry " + BS + ".env in .gitleaks.toml also hides .env.")
        self.assertIn("continue-on-error is set", by_path[SCAN]["actually"])

    def test_fixed_app(self):
        self.assertEqual(run_check(sec_003, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(sec_003, root)

    def test_allowlist_entries_that_hide_real_files(self):
        files = {CONFIG: config(["test", "^docs/", BS + ".md$"]), "lib/latest.ts": "x", "docs/a.md": "x",
                 "tests/test_a.py": "x", "README.md": "x"}
        result = self.check(files)
        self.assertEqual(where(result), [(CONFIG, 5)])
        self.assertIn("also hides lib/latest.ts", result["findings"][0]["actually"])

    def test_newer_tables_and_entries_that_match_everything(self):
        files = {CONFIG: config([".*"], "[[allowlists]]"), "lib/a.ts": "x"}
        result = self.check(files)
        self.assertIn("also hides every file", result["findings"][0]["actually"])
        rule = ('[[rules]]\nid = "custom"\nregex = """x"""\n[rules.allowlist]\npaths = ["' + BS + BS
                + '.ts$"]\n')
        self.assertEqual(where(self.check({CONFIG: rule, "lib/a.ts": "x"})), [(CONFIG, 5)])

    def test_test_data_and_env_templates_are_not_real_files(self):
        files = {CONFIG: config(["__snapshots__", "testdata", BS + ".env" + BS + ".example$"]),
                 "src/__snapshots__/a.snap": "x", "pkg/testdata/key.txt": "x", ".env.example": "KEY=\n"}
        self.assertEqual(self.check(files)["outcome"], "passed")

    def test_anchored_entries_pass(self):
        files = {CONFIG: config(["^docs/", "(^|/)package-lock" + BS + ".json$"]), "lib/a.ts": "x",
                 "docs/guide.md": "x", "package-lock.json": "{}"}
        self.assertEqual(self.check(files)["outcome"], "passed")

    def test_ci_steps_that_cannot_fail(self):
        cases = {
            "continue": "      - uses: gitleaks/gitleaks-action@v2\n        continue-on-error: true\n",
            "or_true": "      - run: gitleaks detect --source . || true\n",
            "exit_code": "      - run: gitleaks detect --source . --exit-code 0\n",
            "trufflehog": "      - run: trufflehog git file://. --only-verified\n",
            "fail_on_errors": "      - run: trufflehog git file://. --fail-on-scan-errors\n",
            "disabled": "      - uses: gitleaks/gitleaks-action@v2\n        if: false\n",
        }
        for name, step in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({SCAN: scan(step)})["outcome"], "failed")

    def test_ci_steps_that_can_fail_pass(self):
        for step in ("      - uses: gitleaks/gitleaks-action@v2\n",
                     "      - run: trufflehog git file://. --fail\n",
                     "      - uses: trufflesecurity/trufflehog@main\n",
                     "      - run: npm test || true\n",
                     "      - run: |\n          rm -f report.json || true\n          gitleaks detect --source .\n"):
            with self.subTest(step):
                self.assertEqual(self.check({SCAN: scan(step)})["outcome"], "passed")

    def test_a_pipe_without_pipefail_hides_the_exit_code(self):
        """A reviewer's false negative: `gitleaks detect | tee log` under GitHub's default shell, bash -e {0}, which
        runs without pipefail, so the step gets tee's exit code."""
        piped = "gitleaks detect --source . | tee gitleaks.log"
        cases = {
            "default_shell": "      - run: %s\n" % piped,
            "sh": "      - run: %s\n        shell: sh\n" % piped,
            "custom_bash": "      - run: %s\n        shell: bash -e {0}\n" % piped,
            "next_line": "      - run: |\n          gitleaks detect --source . |\n            tee gitleaks.log\n",
            "trufflehog": "      - run: trufflehog git file://. --fail --json | jq .\n",
        }
        for name, step in cases.items():
            with self.subTest(name):
                result = self.check({SCAN: scan(step)})
                self.assertEqual(where(result), [(SCAN, 7)])
                self.assertIn("runs without pipefail", result["findings"][0]["actually"])
                self.assertTrue(result["findings"][0]["fix_prompt"].startswith(
                    "Fix SEC-003: in %s line 7, let the scan step fail the build: set `shell: bash`" % SCAN))

    def test_pipes_that_keep_the_exit_code_pass(self):
        piped = "gitleaks detect --source . | tee gitleaks.log"
        steps = {
            "bash": "      - run: %s\n        shell: bash\n" % piped,
            "custom_pipefail": "      - run: %s\n        shell: bash -eo pipefail {0}\n" % piped,
            "set_pipefail": "      - run: |\n          set -o pipefail\n          %s\n" % piped,
            "pipestatus": "      - run: |\n          %s\n          exit ${PIPESTATUS[0]}\n" % piped,
            "scanner_last": "      - run: git diff | gitleaks stdin\n",
            "quoted": "      - run: gitleaks detect --source . --log-opts='main|dev'\n",
            "pwsh": "      - run: %s\n        shell: pwsh\n" % piped,
        }
        for name, step in steps.items():
            with self.subTest(name):
                self.assertEqual(self.check({SCAN: scan(step)})["outcome"], "passed")
        plain = scan("      - run: %s\n" % piped)
        job_default = plain.replace("    runs-on: ubuntu-latest\n",
                                    "    runs-on: ubuntu-latest\n    defaults:\n      run:\n        shell: bash\n")
        workflow_default = plain.replace("jobs:\n", "defaults:\n  run:\n    shell: bash\njobs:\n")
        windows = plain.replace("ubuntu-latest", "windows-latest")
        for name, text in (("job_default", job_default), ("workflow_default", workflow_default),
                           ("windows", windows)):
            with self.subTest(name):
                self.assertEqual(self.check({SCAN: text})["outcome"], "passed")

    def test_allowlist_paths_reader(self):
        text = ('[allowlist]\npaths = [\n  """a""",\n  "b' + BS + BS + '.c",\n  \'d\',\n]\n'
                '[other]\npaths = ["not an allowlist"]\n')
        self.assertEqual(sec_003.allowlist_paths(text), [("a", 3), ("b" + BS + ".c", 4), ("d", 5)])


if __name__ == "__main__":
    unittest.main()
