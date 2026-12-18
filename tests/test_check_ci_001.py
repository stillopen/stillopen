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


def typed(text, types):
    """A pull_request_target workflow run only on these activity types."""
    return text.replace("  pull_request_target:\n", "  pull_request_target:\n    types: %s\n" % types, 1)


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
            "label_gate": typed(workflow("pull_request_target", checkout() + INSTALL, "    if: contains("
                                         "github.event.pull_request.labels.*.name, 'safe to test')\n"), "[labeled]"),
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


GATE = """\
      - uses: actions/github-script@v7
        with:
          script: |
            const { data } = await github.rest.repos.getCollaboratorPermissionLevel({
              owner: context.repo.owner, repo: context.repo.repo,
              username: context.payload.pull_request.user.login })
            if (!['admin', 'maintain', 'write'].includes(data.permission)) {
              core.setFailed('only people who can write may build this')
            }
"""
AUTHORIZE = "  authorize:\n    runs-on: ubuntu-latest\n    steps:\n" + GATE


def jobs(trigger, build_steps, build_extra="", before=""):
    """A workflow whose build job comes after the jobs in before."""
    return ("name: pr\non:\n  %s:\njobs:\n%s  build:\n    runs-on: ubuntu-latest\n%s    steps:\n%s"
            % (trigger, before, build_extra, build_steps))


class PermissionStepTest(unittest.TestCase):
    """A github-script step that fails the job unless the user may write: core.setFailed or a throw marks the step
    failed, and later steps run only by default on success() (GitHub Docs, expressions: status check functions)."""

    def outcome(self, text):
        with TempProject({FLOW: text}) as root:
            return run_check(ci_001, root)["outcome"]

    def test_a_failing_permission_check_before_the_build_passes(self):
        self.assertEqual(self.outcome(workflow("pull_request_target", GATE + checkout() + INSTALL)), "passed")
        thrown = GATE.replace("core.setFailed('only people who can write may build this')", "throw new Error('no')")
        self.assertEqual(self.outcome(workflow("pull_request_target", thrown + checkout() + INSTALL)), "passed")
        association = ("      - uses: actions/github-script@v7\n        with:\n          script: |\n"
                       "            const association = context.payload.comment.author_association\n"
                       "            if (!['OWNER', 'MEMBER'].includes(association)) core.setFailed('no')\n")
        comment = workflow("issue_comment", association + "      - run: gh pr checkout 1\n" + INSTALL)
        self.assertEqual(self.outcome(comment), "passed")

    def test_a_needed_job_that_fails_passes(self):
        self.assertEqual(self.outcome(jobs("pull_request_target", checkout() + INSTALL, "    needs: authorize\n",
                                           AUTHORIZE)), "passed")
        both = "    needs: authorize\n    if: always() && needs.authorize.result == 'success'\n"
        self.assertEqual(self.outcome(jobs("pull_request_target", checkout() + INSTALL, both, AUTHORIZE)), "passed")

    def test_a_permission_check_action(self):
        """Reported: lannonbr/repo-permission-check-action with `permission: write` before the build. Its index.js
        exits 1 when the user's level ranks below the input's; 2.0.0 reads the input as "permision" (fixed in
        2.0.1), so there `permission:` is ignored and everyone passes."""
        def gate(ref="2.0.2", level="write", extra="", env="        env:\n          GITHUB_TOKEN: "
                                                         "${{ secrets.GITHUB_TOKEN }}\n"):
            return ("      - uses: lannonbr/repo-permission-check-action@%s\n%s        with:\n"
                    "          permission: %s\n%s" % (ref, extra, level, env))

        def run_after(step, trigger="pull_request_target"):
            return workflow(trigger, step + checkout() + INSTALL)

        passing = {
            "2.0.2": gate(),
            "2.0.1, quoted": gate("2.0.1", "'write'"),
            "admin": gate(level="admin"),
            "a release's commit": gate("2bb8c89ba8bf115c4bfab344d6a6f442b24c9a1f"),
            "the default branch": gate("master"),
        }
        for name, step in passing.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(run_after(step)), "passed")
        authorize = "  authorize:\n    runs-on: ubuntu-latest\n    steps:\n" + gate()
        self.assertEqual(self.outcome(jobs("pull_request_target", checkout() + INSTALL, "    needs: authorize\n",
                                           authorize)), "passed")
        failing = {
            "2.0.0 ignores the input": gate("2.0.0"),
            "an older release": gate("1.2.0"),
            "an unknown commit": gate(SHA),
            "another branch": gate("develop"),
            "read is no gate": gate(level="read"),
            "a level outside its list": gate(level="maintain"),
            "a level from an expression": gate(level="${{ inputs.level }}"),
            "no level": gate().replace("        with:\n          permission: write\n", ""),
            "no token": gate(env=""),
            "skippable": gate(extra="        if: github.event.action == 'opened'\n"),
            "continue on error": gate(extra="        continue-on-error: true\n"),
            "another action": gate().replace("lannonbr/repo-permission-check-action", "someone/permission-check"),
        }
        for name, step in failing.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(run_after(step)), "failed")
        self.assertEqual(self.outcome(workflow("pull_request_target", checkout() + INSTALL + gate())), "failed")

    def test_checks_that_do_not_stop_the_build_are_reported(self):
        cases = {
            "after_the_build": workflow("pull_request_target", checkout() + INSTALL + GATE),
            "continue_on_error": workflow("pull_request_target", GATE.replace(
                "        with:", "        continue-on-error: true\n        with:", 1) + checkout() + INSTALL),
            "skippable": workflow("pull_request_target", GATE.replace(
                "        with:", "        if: github.event.action == 'opened'\n        with:", 1) + checkout() + INSTALL),
            "build_runs_always": workflow("pull_request_target", GATE + checkout()
                                          + "      - run: npm ci\n        if: always()\n"),
            "needed_job_ignored": jobs("pull_request_target", checkout() + INSTALL,
                                       "    needs: authorize\n    if: always()\n", AUTHORIZE),
            "only_logged": workflow("pull_request_target", GATE.replace(
                "core.setFailed('only people who can write may build this')", "console.log(data.permission)")
                + checkout() + INSTALL),
            "unrelated_failure": workflow("pull_request_target", GATE.replace(
                "!['admin', 'maintain', 'write'].includes(data.permission)", "context.payload.pull_request.draft")
                + checkout() + INSTALL),
            "in_a_comment": workflow("pull_request_target", GATE.replace(
                "              core.setFailed", "              // core.setFailed") + checkout() + INSTALL),
            "output_only": workflow("pull_request_target", GATE.replace(
                "core.setFailed('only people who can write may build this')", "core.setOutput('ok', false)")
                + checkout() + INSTALL),
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(text), "failed")


class ConditionTest(unittest.TestCase):
    def outcome(self, text):
        with TempProject({FLOW: text}) as root:
            return run_check(ci_001, root)["outcome"]

    def test_bot_actors_are_not_approval(self):
        """Dependabot can be made the actor of an outsider's pull request (Synacktiv, GitHub Actions exploitation:
        Dependabot; BoostSecurity, Weaponizing Dependabot): its author is not."""
        for condition in ("github.actor == 'dependabot[bot]'", "github.triggering_actor == 'dependabot[bot]'",
                          "contains(fromJSON('[\"octocat\", \"dependabot[bot]\"]'), github.actor)",
                          "github.actor == 'dependabot[bot]' || github.event.pull_request.user.login == 'dependabot[bot]'"):
            with self.subTest(condition):
                self.assertEqual(self.outcome(workflow("pull_request_target", checkout() + INSTALL,
                                                       "    if: %s\n" % condition)), "failed")
        for condition in ("github.event.pull_request.user.login == 'dependabot[bot]'",
                          "github.actor == 'dependabot[bot]' && github.event.pull_request.user.login == 'dependabot[bot]'",
                          "github.actor == 'octocat'"):
            with self.subTest(condition):
                self.assertEqual(self.outcome(workflow("pull_request_target", checkout() + INSTALL,
                                                       "    if: %s\n" % condition)), "passed")

    def test_every_or_branch_must_be_an_approval(self):
        same_repo = "github.event.pull_request.head.repo.full_name == github.repository"
        reported = (same_repo + " || github.event.action == 'opened'",
                    "(github.event.pull_request.merged == true || github.event.action == 'opened') && "
                    "github.event.action != 'x'")
        for condition in reported:
            with self.subTest(condition):
                self.assertEqual(self.outcome(workflow("pull_request_target", checkout() + INSTALL,
                                                       "    if: %s\n" % condition)), "failed")
        both = "(github.event.pull_request.merged == true && github.event.action == 'closed') || " + same_repo
        self.assertEqual(self.outcome(workflow("pull_request_target", checkout() + INSTALL, "    if: %s\n" % both)),
                         "passed")

    def test_an_if_with_text_around_its_expression_is_always_true(self):
        """GitHub reads it as a non-empty string (CodeQL, actions/if-expression-always-true)."""
        same_repo = "github.event.pull_request.head.repo.full_name == github.repository"
        for value in ("|\n      ${{ %s }}" % same_repo, ">\n      ${{ %s }}" % same_repo,
                      "\" ${{ %s }}\"" % same_repo, "${{ github.event.pull_request.head.repo.fork }} == false"):
            with self.subTest(value):
                self.assertEqual(self.outcome(workflow("pull_request_target", checkout() + INSTALL,
                                                       "    if: %s\n" % value)), "failed")
        for value in ("|-\n      ${{ %s }}" % same_repo, "${{ %s }}" % same_repo, "|\n      %s" % same_repo):
            with self.subTest(value):
                self.assertEqual(self.outcome(workflow("pull_request_target", checkout() + INSTALL,
                                                       "    if: %s\n" % value)), "passed")

    def test_labels_count_only_on_labeled_runs(self):
        """pull_request_target runs on opened, synchronize and reopened by default, so a label added once stands for
        every later push (CodeQL, actions/improper-access-control)."""
        label = "    if: contains(github.event.pull_request.labels.*.name, 'safe to test')\n"
        text = workflow("pull_request_target", checkout() + INSTALL, label)
        self.assertEqual(self.outcome(text), "failed")
        self.assertEqual(self.outcome(typed(text, "[labeled, synchronize]")), "failed")
        self.assertEqual(self.outcome(typed(text, "[labeled]")), "passed")
        self.assertEqual(self.outcome(workflow("pull_request_target", checkout() + INSTALL,
                                               "    if: github.event.label.name == 'safe to test'\n")), "passed")

    def test_other_events_in_the_same_workflow(self):
        both = "pull_request:\n  pull_request_target"
        self.assertEqual(self.outcome(workflow(both, checkout() + INSTALL,
                                               "    if: github.event_name == 'pull_request'\n")), "passed")
        self.assertEqual(self.outcome(workflow(both, checkout() + INSTALL,
                                               "    if: github.event_name != 'pull_request_target'\n")), "passed")
        self.assertEqual(self.outcome(workflow(both, checkout() + INSTALL,
                                               "    if: github.event_name == 'pull_request_target'\n")), "failed")
        self.assertEqual(self.outcome(workflow("workflow_run:\n  pull_request_target", checkout() + INSTALL,
                                               "    if: github.event_name != 'pull_request_target'\n")), "failed")

    def test_a_job_that_runs_after_its_gate_fails(self):
        gate = "  authorize:\n    environment: external\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
        for condition in ("always()", "${{ !cancelled() }}", "failure()"):
            with self.subTest(condition):
                self.assertEqual(self.outcome(jobs("pull_request_target", checkout() + INSTALL,
                                                   "    needs: authorize\n    if: %s\n" % condition, gate)), "failed")


class FollowTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ci_001, root)

    CALLER = ("name: pr\non: pull_request_target\njobs:\n  call:\n    uses: %s\n"
              "    with:\n      sha: ${{ github.event.pull_request.head.sha }}\n    secrets: inherit\n")
    BUILD = ("name: build\non:\n  workflow_call:\n    inputs:\n      ref:\n        type: string\njobs:\n"
             "  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
             "        with:\n          ref: ${{ inputs.ref }}\n      - run: npm ci\n")

    def test_reusable_workflows_are_followed_more_than_one_hop(self):
        middle = ("name: mid\non:\n  workflow_call:\n    inputs:\n      sha:\n        type: string\njobs:\n"
                  "  go:\n    uses: ./.github/workflows/build.yml\n    with:\n      ref: ${{ inputs.sha }}\n")
        result = self.check({FLOW: self.CALLER % "./.github/workflows/mid.yml", ".github/workflows/mid.yml": middle,
                             ".github/workflows/build.yml": self.BUILD})
        self.assertEqual(where(result), [(".github/workflows/build.yml", 13)])
        loop = "name: loop\non:\n  workflow_call:\njobs:\n  again:\n    uses: ./.github/workflows/loop.yml\n"
        self.assertEqual(self.check({FLOW: self.CALLER % "./.github/workflows/loop.yml",
                                     ".github/workflows/loop.yml": loop})["outcome"], "passed")

    def test_a_workflow_it_cannot_read_is_could_not_check(self):
        for uses in ("octo-org/shared/.github/workflows/build.yml@v1", "./.github/workflows/missing.yml"):
            with self.subTest(uses):
                result = self.check({FLOW: self.CALLER % uses})
                self.assertEqual(result["outcome"], "could_not_check")
                self.assertIn(uses, result["reason"])
        gated = (self.CALLER % "octo-org/shared/.github/workflows/build.yml@v1").replace(
            "    uses:", "    environment: external\n    uses:")
        self.assertEqual(self.check({FLOW: gated})["outcome"], "passed")
        plain = (self.CALLER % "octo-org/shared/.github/workflows/build.yml@v1").replace(
            "pull_request_target", "pull_request")
        self.assertEqual(self.check({FLOW: plain})["outcome"], "passed")

    def test_local_composite_actions_are_followed(self):
        flow = ("name: pr\non: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: actions/checkout@v4\n      - uses: ./.github/actions/pr-build\n%s")
        action = ("name: pr build\nruns:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n"
                  "      with:\n        ref: %s\n    - run: npm ci\n      shell: bash\n")
        path = ".github/actions/pr-build/action.yml"
        result = self.check({FLOW: flow % "", path: action % HEAD})
        self.assertEqual(where(result), [(path, 7)])
        self.assertIn("runs the local action %s" % path, result["findings"][0]["trace"][1]["text"])
        given = flow % "        with:\n          sha: ${{ github.event.pull_request.head.sha }}\n"
        self.assertEqual(where(self.check({FLOW: given, path: action % "${{ inputs.sha }}"})), [(path, 7)])
        self.assertEqual(self.check({FLOW: flow % "", path: action % "main"})["outcome"], "passed")
        self.assertEqual(self.check({FLOW: (flow % "").replace("pull_request_target", "pull_request"),
                                     path: action % HEAD})["outcome"], "passed")

    def test_self_repository_actions_and_workflows(self):
        """`$/path`, GitHub's self-repository syntax, names an action or workflow in the workflow's own commit. It is
        followed like `./path`, but after a checkout of the pull request it runs that code only through its steps,
        which run in the workspace; a `./path` action there comes from the checkout itself."""
        path = ".github/actions/pr-build/action.yml"
        flow = ("name: pr\non: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: actions/checkout@v4\n      - uses: $/.github/actions/pr-build\n")
        action = ("name: pr build\nruns:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n"
                  "      with:\n        ref: %s\n    - run: npm ci\n      shell: bash\n")
        result = self.check({FLOW: flow, path: action % HEAD})
        self.assertEqual(where(result), [(path, 7)])
        self.assertIn("runs the local action %s" % path, result["findings"][0]["trace"][1]["text"])
        called = self.BUILD.replace("ref:\n        type", "sha:\n        type").replace("inputs.ref", "inputs.sha")
        result = self.check({FLOW: self.CALLER % "$/.github/workflows/build.yml", ".github/workflows/build.yml": called})
        self.assertEqual(where(result), [(".github/workflows/build.yml", 13)])
        self.assertEqual(self.check({FLOW: self.CALLER % "$/.github/workflows/missing.yml"})["outcome"],
                         "could_not_check")
        notify = ".github/actions/notify/action.yml"
        after = workflow("pull_request_target", checkout() + "      - uses: %s/.github/actions/notify\n")
        echo = "name: notify\nruns:\n  using: composite\n  steps:\n    - run: echo built\n      shell: bash\n"
        install = "name: notify\nruns:\n  using: composite\n  steps:\n    - run: pnpm install\n      shell: bash\n"
        self.assertEqual(self.check({FLOW: after % "$", notify: echo})["outcome"], "passed")
        self.assertEqual(self.check({FLOW: after % ".", notify: echo})["outcome"], "failed")
        result = self.check({FLOW: after % "$", notify: install})
        self.assertEqual(where(result), [(FLOW, 10)])
        self.assertIn("$/.github/actions/notify, whose step runs pnpm install", result["findings"][0]["actually"])
        self.assertEqual(result["findings"][0]["trace"][2]["location"]["line"], 11)
        outer = ("name: outer\nruns:\n  using: composite\n  steps:\n    - uses: $/.github/actions/notify\n")
        nested = {FLOW: after.replace("notify\n", "outer\n") % "$", ".github/actions/outer/action.yml": outer}
        self.assertEqual(self.check(dict(nested, **{notify: install}))["outcome"], "failed")
        self.assertEqual(self.check(dict(nested, **{notify: echo}))["outcome"], "passed")
        self.assertEqual(self.check({FLOW: after % "$"})["outcome"], "passed", "an action the project lacks")


class MoreShapesTest(unittest.TestCase):
    def outcome(self, text):
        with TempProject({FLOW: text}) as root:
            return run_check(ci_001, root)["outcome"]

    def test_tools_and_actions_that_run_the_checkout(self):
        """GitHub's CodeQL list of poisonable commands and actions (poisonable_steps.json)."""
        for step in ("      - run: pre-commit run --all-files\n", "      - run: terraform plan\n",
                     "      - run: java -jar build/tool.jar\n", "      - run: sed -f fix.sed out.txt\n",
                     "      - uses: pre-commit/action@v3.0.1\n",
                     "      - uses: ruby/setup-ruby@v1\n        with:\n          bundler-cache: true\n"):
            with self.subTest(step):
                self.assertEqual(self.outcome(workflow("pull_request_target", checkout() + step)), "failed")
        for step in ("      - run: java -version\n", "      - run: sed -i s/a/b/ out.txt\n",
                     "      - uses: ruby/setup-ruby@v1\n"):
            with self.subTest(step):
                self.assertEqual(self.outcome(workflow("pull_request_target", checkout() + step)), "passed")
        into = checkout(extra="          path: pr\n")
        self.assertEqual(self.outcome(workflow("pull_request_target", into + "      - uses: pre-commit/action@v3.0.1\n")),
                         "passed")

    def test_refs_passed_through_env(self):
        shell = ("      - uses: actions/checkout@v4\n      - run: |\n          git fetch origin \"$HEAD_SHA\"\n"
                 "          git checkout \"$HEAD_SHA\"\n          npm ci\n        env:\n"
                 "          HEAD_SHA: ${{ github.event.pull_request.head.sha }}\n")
        self.assertEqual(self.outcome(workflow("pull_request_target", shell)), "failed")
        job_env = "    env:\n      SHA: %s\n"
        by_env = checkout("${{ env.SHA }}") + INSTALL
        self.assertEqual(self.outcome(workflow("pull_request_target", by_env, job_env % HEAD)), "failed")
        self.assertEqual(self.outcome(workflow("pull_request_target", by_env, job_env % "${{ github.sha }}")), "passed")

    def test_more_workflow_run_refs(self):
        for ref in ("${{ github.event.workflow_run.head_commit.id }}",
                    "${{ github.event.workflow_run.pull_requests[0].head.sha }}"):
            with self.subTest(ref):
                self.assertEqual(self.outcome(workflow("workflow_run", checkout(ref) + INSTALL)), "failed")


if __name__ == "__main__":
    unittest.main()
