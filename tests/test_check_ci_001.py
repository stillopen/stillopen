import unittest

import _path  # noqa: F401
from checks import ci_001
from fixtures import TempProject, demo_app, run_check, where

FLOW = ".github/workflows/pr.yml"
SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"
HEAD = "${{ github.event.pull_request.head.sha }}"


def workflow(trigger, steps, job_extra=""):
    return ("name: pr\non:\n  %s:\njobs:\n  build:\n    runs-on: ubuntu-latest\n%s    steps:\n%s"
            % (trigger, job_extra, steps))


def checkout(ref=HEAD, version="v4", extra=""):
    return "      - uses: actions/checkout@%s\n        with:\n          ref: %s\n%s" % (version, ref, extra)


INSTALL = "      - run: npm ci\n"


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(ci_001, demo_app("vulnerable"))
        self.assertEqual(where(result), [(".github/workflows/pr-preview.yml", 11)])
        item = result["findings"][0]
        self.assertIn("runs it (npm ci && npm run build)", item["actually"])
        self.assertIn("VERCEL_TOKEN", item["actually"])
        self.assertEqual([step["kind"] for step in item["trace"]], ["entry", "flaw", "flaw", "impact"])
        self.assertEqual(item["trace"][2]["location"]["line"], 15)

    def test_fixed_app(self):
        self.assertEqual(run_check(ci_001, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ci_001, root)

    def outcome(self, text):
        return self.check({FLOW: text})["outcome"]

    def test_pull_request_code_run_on_privileged_triggers(self):
        cases = {
            "head_sha": workflow("pull_request_target", checkout() + INSTALL),
            "merge_ref": workflow("pull_request_target",
                                  checkout("refs/pull/${{ github.event.pull_request.number }}/merge") + INSTALL),
            "fork_repo": workflow("pull_request_target", "      - uses: actions/checkout@v4\n        with:\n"
                                  "          repository: ${{ github.event.pull_request.head.repo.full_name }}\n"
                                  "      - run: make test\n"),
            "workflow_run": workflow("workflow_run", checkout("${{ github.event.workflow_run.head_sha }}")
                                     + "      - run: ./scripts/test.sh\n"),
            "comment_gh": workflow("issue_comment", "      - uses: actions/checkout@v4\n      - run: gh pr checkout "
                                   "${{ github.event.issue.number }}\n      - run: python -m pytest\n"),
            "git_fetch": workflow("pull_request_target", "      - uses: actions/checkout@v4\n      - run: |\n"
                                  "          git fetch origin pull/${{ github.event.number }}/head:pr\n"
                                  "          git checkout pr\n          bash scripts/build.sh\n"),
            "local_action": workflow("pull_request_target", checkout() + "      - uses: ./.github/actions/setup\n"),
            "docker": workflow("pull_request_target", checkout() + "      - uses: docker/build-push-action@v6\n"),
            "actor_not_a_guard": workflow("pull_request_target", checkout() + INSTALL,
                                          "    if: github.actor != 'dependabot[bot]'\n"),
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(text), "failed")

    def test_where_it_points(self):
        result = self.check({FLOW: workflow("pull_request_target", checkout() + INSTALL)})
        self.assertEqual(where(result), [(FLOW, 10)])
        self.assertIn("with the repository's token", result["findings"][0]["actually"])

    def test_safe_shapes_pass(self):
        cases = {
            "pull_request": workflow("pull_request", checkout() + INSTALL),
            "base_checkout": workflow("pull_request_target", "      - uses: actions/checkout@v4\n" + INSTALL),
            "nothing_runs": workflow("pull_request_target", checkout() + "      - run: |\n          cat README.md\n"
                                     "          echo \"make sure it builds\"\n          node --version\n"),
            "label_gate": workflow("pull_request_target", checkout() + INSTALL,
                                   "    if: contains(github.event.pull_request.labels.*.name, 'safe to test')\n"),
            "maintainers": workflow("issue_comment", "      - run: gh pr checkout 1\n" + INSTALL,
                                    "    if: github.event.comment.author_association == 'MEMBER'\n"),
            "same_repo": workflow("pull_request_target", checkout() + INSTALL,
                                  "    if: github.event.pull_request.head.repo.full_name == github.repository\n"),
            "environment": workflow("pull_request_target", checkout() + INSTALL, "    environment: pr-builds\n"),
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(text), "passed")

    def test_checkout_v7_refuses_fork_code(self):
        self.assertEqual(self.outcome(workflow("pull_request_target", checkout(version="v7") + INSTALL)), "passed")
        unsafe = checkout(version="v7", extra="          allow-unsafe-pr-checkout: true\n")
        self.assertEqual(self.outcome(workflow("pull_request_target", unsafe + INSTALL)), "failed")
        pinned = checkout(version=SHA + " # v7.0.0")
        self.assertEqual(self.outcome(workflow("pull_request_target", pinned + INSTALL)), "passed")
        self.assertEqual(self.outcome(workflow("pull_request_target", checkout(version=SHA) + INSTALL)), "failed")
        comment = workflow("issue_comment", checkout("refs/pull/${{ github.event.issue.number }}/head", "v7") + INSTALL)
        self.assertEqual(self.outcome(comment), "failed")

    def test_checkout_into_a_folder(self):
        into = checkout(extra="          path: pr\n")
        self.assertEqual(self.outcome(workflow("pull_request_target", into + INSTALL)), "passed")
        inside = into + "      - run: npm ci\n        working-directory: pr\n"
        self.assertEqual(self.outcome(workflow("pull_request_target", inside)), "failed")
        self.assertEqual(self.outcome(workflow("pull_request_target", into + "      - run: cd pr && npm ci\n")),
                         "failed")

    def test_local_reusable_workflows_are_followed(self):
        caller = ("name: pr\non: pull_request_target\njobs:\n  call:\n    uses: ./.github/workflows/build.yml\n"
                  "    with:\n      sha: ${{ github.event.pull_request.head.sha }}\n    secrets: inherit\n")
        called = ("name: build\non:\n  workflow_call:\n    inputs:\n      sha:\n        type: string\njobs:\n"
                  "  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
                  "        with:\n          ref: ${{ inputs.sha }}\n      - run: npm ci\n")
        result = self.check({FLOW: caller, ".github/workflows/build.yml": called})
        self.assertEqual(where(result), [(".github/workflows/build.yml", 13)])
        item = result["findings"][0]
        self.assertIn("calls .github/workflows/build.yml", item["trace"][1]["text"])
        self.assertIn("the secrets passed to it", item["actually"])
        alone = self.check({".github/workflows/build.yml": called})
        self.assertEqual(alone["outcome"], "passed")

    def test_unreadable_workflow(self):
        self.assertEqual(self.outcome("jobs:\n\tbuild: x\n"), "could_not_check")


class ApprovalTest(unittest.TestCase):
    def outcome(self, text, extra=None):
        files = {FLOW: text}
        files.update(extra or {})
        with TempProject(files) as root:
            return run_check(ci_001, root)["outcome"]

    def test_trusted_runs_pass(self):
        cases = {
            "pushed_run": workflow("workflow_run", checkout("${{ github.event.workflow_run.head_sha }}") + INSTALL,
                                   "    if: github.event.workflow_run.conclusion == 'success' && "
                                   "github.event.workflow_run.event == 'push'\n"),
            "merged": workflow("pull_request_target", checkout("${{ github.event.pull_request.merge_commit_sha }}")
                               + "      - run: npm publish\n", "    if: github.event.pull_request.merged == true\n"),
            "not_a_fork": workflow("pull_request_target", checkout() + INSTALL,
                                   "    if: ${{ !github.event.pull_request.head.repo.fork }}\n"),
            "member_list": workflow("issue_comment", "      - run: gh pr checkout 1\n" + INSTALL,
                                    "    if: contains(fromJSON('[\"OWNER\", \"MEMBER\"]'), "
                                    "github.event.comment.author_association)\n"),
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(text), "passed")

    def test_gates_on_a_needed_job(self):
        text = ("name: pr\non: pull_request_target\njobs:\n  authorize:\n    environment: external\n"
                "    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n  build:\n    needs: [authorize]\n"
                "    runs-on: ubuntu-latest\n    steps:\n" + checkout() + INSTALL)
        self.assertEqual(self.outcome(text), "passed")
        self.assertEqual(self.outcome(text.replace("    environment: external\n", "")), "failed")

    def test_negated_or_loose_tests_are_not_approval(self):
        cases = {
            "skip_label": workflow("pull_request_target", checkout() + INSTALL,
                                   "    if: ${{ !contains(github.event.pull_request.labels.*.name, 'skip-ci') }}\n"),
            "forks_only": workflow("pull_request_target", checkout() + INSTALL,
                                   "    if: github.event.pull_request.head.repo.fork\n"),
            "not_none": workflow("pull_request_target", checkout() + INSTALL,
                                 "    if: github.event.pull_request.author_association != 'NONE'\n"),
            "not_merged": workflow("pull_request_target", checkout() + INSTALL,
                                   "    if: github.event.pull_request.merged == false\n"),
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(text), "failed")

    def test_a_folder_named_as_an_argument_is_not_run(self):
        into = checkout(extra="          path: pr\n")
        compare = into + "      - run: node scripts/compare-sizes.js pr\n"
        self.assertEqual(self.outcome(workflow("pull_request_target", compare)), "passed")
        for command in ("npm --prefix pr ci", "make -C pr test", "./pr/scripts/build.sh"):
            with self.subTest(command):
                self.assertEqual(self.outcome(workflow("pull_request_target", into + "      - run: %s\n" % command)),
                                 "failed")

    def test_comment_bots_and_loaded_scripts(self):
        bot = ("      - uses: xt0rted/pull-request-comment-branch@v2\n        id: comment-branch\n"
               "      - uses: actions/checkout@v4\n        with:\n"
               "          ref: ${{ steps.comment-branch.outputs.head_ref }}\n      - run: npm test\n")
        self.assertEqual(self.outcome(workflow("issue_comment", bot)), "failed")
        script = checkout() + ("      - uses: actions/github-script@v7\n        with:\n          script: |\n"
                               "            const run = require('./.github/scripts/comment.js')\n"
                               "            await run({ github, context })\n")
        self.assertEqual(self.outcome(workflow("pull_request_target", script)), "failed")
        inline = checkout() + ("      - uses: actions/github-script@v7\n        with:\n"
                               "          script: console.log(context.payload.pull_request.number)\n")
        self.assertEqual(self.outcome(workflow("pull_request_target", inline)), "passed")

    def test_flow_style(self):
        text = ("name: pr\non: { pull_request_target: { types: [opened] } }\njobs:\n  build:\n"
                "    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "        with: { ref: \"${{ github.event.pull_request.head.sha }}\" }\n" + INSTALL)
        with TempProject({FLOW: text}) as root:
            self.assertEqual(where(run_check(ci_001, root)), [(FLOW, 8)])


if __name__ == "__main__":
    unittest.main()
