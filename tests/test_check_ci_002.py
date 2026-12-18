import unittest

import _path  # noqa: F401
from checks import ci_002
from fixtures import TempProject, demo_app, run_check, where

FLOW = ".github/workflows/bot.yml"


def workflow(step, trigger="issues"):
    return "name: bot\non: %s\njobs:\n  bot:\n    runs-on: ubuntu-latest\n    steps:\n%s" % (trigger, step)


def run_step(expression):
    return "      - run: echo \"${{ %s }}\"\n" % expression


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(ci_002, demo_app("vulnerable"))
        self.assertEqual(where(result), [(".github/workflows/triage.yml", 12)])
        self.assertEqual(result["findings"][0]["actually"],
                         ".github/workflows/triage.yml writes github.event.issue.title straight into a script in job label.")

    def test_fixed_app(self):
        self.assertEqual(run_check(ci_002, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ci_002, root)

    def outcome(self, text):
        return self.check({FLOW: text})["outcome"]

    def test_outsider_text_in_scripts(self):
        for expression in ("github.event.issue.title", "github.event.pull_request.body", "github.event.comment.body",
                           "github.event.pull_request.head.ref", "github.head_ref", "github.event.commits[0].message",
                           "github.event.head_commit.author.email", "github.event.discussion.title",
                           "github.event.workflow_run.head_branch", "toJSON(github.event)",
                           "toJSON( github.event.issue )"):
            with self.subTest(expression):
                self.assertEqual(self.outcome(workflow(run_step(expression))), "failed")

    def test_the_line_inside_a_block(self):
        step = ("      - name: Greet\n        run: |\n          set -e\n"
                "          echo \"Thanks for ${{ github.event.pull_request.title }}\"\n")
        self.assertEqual(where(self.check({FLOW: workflow(step)})), [(FLOW, 10)])

    def test_github_script_and_composite_actions(self):
        script = ("      - uses: actions/github-script@v7\n        with:\n          script: |\n"
                  "            const title = \"${{ github.event.issue.title }}\"\n")
        self.assertEqual(where(self.check({FLOW: workflow(script)})), [(FLOW, 10)])
        action = ("name: greet\nruns:\n  using: composite\n  steps:\n    - shell: bash\n"
                  "      run: echo \"${{ github.event.issue.body }}\"\n")
        result = self.check({".github/actions/greet/action.yml": action})
        self.assertEqual(where(result), [(".github/actions/greet/action.yml", 6)])
        self.assertIn("in a composite action", result["findings"][0]["actually"])

    def test_safe_uses_pass(self):
        cases = {
            "env": "      - run: echo \"$TITLE\"\n        env:\n          TITLE: ${{ github.event.issue.title }}\n",
            "trusted": run_step("github.event.issue.number") + run_step("github.repository") + run_step("github.sha"),
            "if": "      - if: contains(github.event.issue.title, 'bug')\n        run: echo bug\n",
            "with": "      - uses: some-org/labeler@v1\n        with:\n          title: ${{ github.event.issue.title }}\n",
            "not_an_expression": "      - run: echo 'github.event.issue.title'\n",
            "longer_name": run_step("github.event.issue.title_length"),
        }
        for name, step in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(workflow(step)), "passed")

    def test_outsider_text_through_env_expressions(self):
        text = ("name: bot\non: issues\nenv:\n  BODY: ${{ github.event.issue.body }}\njobs:\n  bot:\n"
                "    runs-on: ubuntu-latest\n    env:\n      TITLE: ${{ github.event.issue.title }}\n    steps:\n"
                "      - run: echo \"${{ env.TITLE }}\"\n      - run: echo \"${{ env.BODY }}\"\n"
                "      - run: echo \"$TITLE\"\n      - run: echo \"${{ env.SAFE }}\"\n        env:\n          SAFE: ok\n")
        result = self.check({FLOW: text})
        self.assertEqual(where(result), [(FLOW, 11), (FLOW, 12)])
        self.assertIn("env.TITLE (which holds github.event.issue.title)", result["findings"][0]["actually"])
        cleared = text.replace("      - run: echo \"${{ env.TITLE }}\"\n",
                               "      - run: echo \"${{ env.TITLE }}\"\n        env:\n          TITLE: fixed\n")
        self.assertEqual(len(self.check({FLOW: cleared})["findings"]), 1)

    def test_unreadable_workflow(self):
        self.assertEqual(self.outcome("jobs:\n\tbuild: x\n"), "could_not_check")


class BooleanTest(unittest.TestCase):
    """A reviewer's false positive: an expression that can only expand to true or false pastes no text."""

    def outcome(self, expression):
        with TempProject({FLOW: workflow(run_step(expression), "pull_request")}) as root:
            return run_check(ci_002, root)["outcome"]

    def test_true_or_false_only(self):
        for expression in ("contains(github.event.pull_request.title, '[skip e2e]')",
                           "startsWith(github.head_ref, 'release/')",
                           "github.event.pull_request.head.ref == 'main'",
                           "!github.event.pull_request.draft && contains(github.event.pull_request.body, 'x')",
                           "(github.event.pull_request.title != '')"):
            with self.subTest(expression):
                self.assertEqual(self.outcome(expression), "passed")

    def test_text_still_counts(self):
        for expression in ("github.event.pull_request.title",
                           "github.event.pull_request.title || 'untitled'",
                           "contains(github.head_ref, 'x') && github.head_ref",
                           "format('{0}', github.event.pull_request.title)",
                           "toJSON(github.event.pull_request)"):
            with self.subTest(expression):
                self.assertEqual(self.outcome(expression), "failed")


class SourcesTest(unittest.TestCase):
    """Outsider fields from GitHub's CodeQL list (untrusted_event_properties.json), in either syntax."""

    def outcome(self, step, trigger="issues"):
        with TempProject({FLOW: workflow(step, trigger)}) as root:
            return run_check(ci_002, root)["outcome"]

    def test_more_outsider_fields(self):
        for expression, trigger in (("github.event.workflow_run.display_title", "workflow_run"),
                                    ("github.event.workflow_run.pull_requests[0].head.ref", "workflow_run"),
                                    ("github.event.head_commit.committer.name", "push"),
                                    ("github.event.commits[0].committer.email", "push"),
                                    ("github.event.changes.title.from", "issues"),
                                    ("github.event.pull_request.head.repo.homepage", "pull_request_target"),
                                    ("github.event.pages[0].title", "gollum"),
                                    ("toJSON(github)", "issues"),
                                    ("toJSON(github.event.pull_request.head)", "pull_request_target")):
            with self.subTest(expression):
                self.assertEqual(self.outcome(run_step(expression), trigger), "failed")

    def test_index_syntax(self):
        self.assertEqual(self.outcome(run_step("github.event['issue']['title']")), "failed")
        self.assertEqual(self.outcome(run_step("github['head_ref']"), "pull_request"), "failed")
        self.assertEqual(self.outcome(run_step("github.event['issue']['number']")), "passed")
        self.assertEqual(self.outcome(run_step("github.event.inputs.name"), "workflow_dispatch"), "passed")


class ReferenceTest(unittest.TestCase):
    """Outsider text that reaches a script through a matrix value, a local action's input or a YAML alias."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(ci_002, root)

    def test_matrix_values(self):
        listed = ("    strategy:\n      matrix:\n        title: ['${{ github.event.issue.title }}']\n")
        text = workflow(run_step("matrix.title")).replace("    steps:", listed + "    steps:")
        result = self.check({FLOW: text})
        self.assertEqual(where(result), [(FLOW, 10)])
        self.assertIn("matrix.title (which holds github.event.issue.title)", result["findings"][0]["actually"])
        included = "    strategy:\n      matrix:\n        include:\n          - t: ${{ github.event.issue.body }}\n"
        self.assertEqual(self.check({FLOW: workflow(run_step("matrix.t")).replace("    steps:", included + "    steps:")})
                         ["outcome"], "failed")
        plain = "    strategy:\n      matrix:\n        os: [ubuntu-latest]\n"
        self.assertEqual(self.check({FLOW: workflow(run_step("matrix.os")).replace("    steps:", plain + "    steps:")})
                         ["outcome"], "passed")

    ACTION = ".github/actions/greet/action.yml"
    GREET = ("name: greet\ninputs:\n  title:\n    required: true\nruns:\n  using: composite\n  steps:\n"
             "    - shell: bash\n      run: echo \"${{ inputs.title }}\"\n")

    def test_inputs_of_local_actions_and_workflows(self):
        call = "      - uses: ./.github/actions/greet\n        with:\n          title: %s\n"
        result = self.check({FLOW: workflow(call % "${{ github.event.issue.title }}"), self.ACTION: self.GREET})
        self.assertEqual(where(result), [(self.ACTION, 9)])
        self.assertIn("inputs.title (which holds github.event.issue.title)", result["findings"][0]["actually"])
        through_env = (call % "${{ env.T }}") + "        env:\n          T: ${{ github.event.issue.title }}\n"
        self.assertEqual(self.check({FLOW: workflow(through_env), self.ACTION: self.GREET})["outcome"], "failed")
        self.assertEqual(self.check({FLOW: workflow(call % "${{ github.event.issue.number }}"),
                                     self.ACTION: self.GREET})["outcome"], "passed")
        self.assertEqual(self.check({self.ACTION: self.GREET})["outcome"], "passed")
        caller = ("name: bot\non: issues\njobs:\n  call:\n    uses: ./.github/workflows/greet.yml\n    with:\n"
                  "      title: ${{ github.event.issue.title }}\n")
        called = ("name: greet\non:\n  workflow_call:\n    inputs:\n      title:\n        type: string\njobs:\n"
                  "  greet:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ inputs.title }}\"\n")
        self.assertEqual(where(self.check({FLOW: caller, ".github/workflows/greet.yml": called})),
                         [(".github/workflows/greet.yml", 11)])

    def test_inputs_passed_on_by_another_action(self):
        outer = ("name: outer\nruns:\n  using: composite\n  steps:\n    - uses: ./.github/actions/greet\n"
                 "      with:\n        title: ${{ inputs.text }}\n")
        call = "      - uses: ./.github/actions/outer\n        with:\n          text: ${{ github.event.issue.body }}\n"
        result = self.check({FLOW: workflow(call), ".github/actions/outer/action.yml": outer, self.ACTION: self.GREET})
        self.assertEqual(where(result), [(self.ACTION, 9)])
        self.assertIn("which holds github.event.issue.body", result["findings"][0]["actually"])

    def test_self_repository_actions_and_workflows(self):
        """`$/path`, GitHub's self-repository syntax, is followed like `./path`."""
        call = "      - uses: $/.github/actions/greet\n        with:\n          title: ${{ github.event.issue.title }}\n"
        result = self.check({FLOW: workflow(call), self.ACTION: self.GREET})
        self.assertEqual(where(result), [(self.ACTION, 9)])
        self.assertIn("inputs.title (which holds github.event.issue.title)", result["findings"][0]["actually"])
        outside = call.replace("$/.github/actions/greet", "$/apps/greet")
        self.assertEqual(where(self.check({FLOW: workflow(outside), "apps/greet/action.yml": self.GREET})),
                         [("apps/greet/action.yml", 9)])
        caller = ("name: bot\non: issues\njobs:\n  call:\n    uses: $/.github/workflows/greet.yml\n    with:\n"
                  "      title: ${{ github.event.issue.title }}\n")
        called = ("name: greet\non:\n  workflow_call:\n    inputs:\n      title:\n        type: string\njobs:\n"
                  "  greet:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ inputs.title }}\"\n")
        self.assertEqual(where(self.check({FLOW: caller, ".github/workflows/greet.yml": called})),
                         [(".github/workflows/greet.yml", 11)])

    def test_a_composite_action_outside_github_actions(self):
        call = "      - uses: ./actions/greet\n        with:\n          title: ${{ github.event.issue.title }}\n"
        result = self.check({FLOW: workflow(call), "actions/greet/action.yml": self.GREET})
        self.assertEqual(where(result), [("actions/greet/action.yml", 9)])
        self.assertEqual(self.check({"actions/greet/action.yml": self.GREET})["outcome"], "passed",
                         "read only when something runs it")

    def test_yaml_aliases(self):
        """A reviewer's false negative: steps reused through an alias passed silently."""
        text = ("name: greet\non: issues\njobs:\n  one:\n    runs-on: ubuntu-latest\n    steps: &greet\n"
                "      - run: echo \"${{ github.event.issue.title }}\"\n  two:\n    runs-on: ubuntu-latest\n"
                "    steps: *greet\n")
        result = self.check({FLOW: text})
        self.assertEqual(sorted(item["actually"][-8:] for item in result["findings"]), ["job one.", "job two."])
        alone = text.replace("    steps: &greet\n      - run: echo \"${{ github.event.issue.title }}\"\n",
                             "    steps:\n      - run: echo hi\n")
        self.assertEqual(self.check({FLOW: alone})["outcome"], "could_not_check")
        env = ("name: greet\non: issues\njobs:\n  one:\n    runs-on: ubuntu-latest\n    env: &env\n"
               "      T: ${{ github.event.issue.title }}\n    steps:\n      - run: echo \"$T\"\n  two:\n"
               "    runs-on: ubuntu-latest\n    env: *env\n    steps:\n      - run: echo \"${{ env.T }}\"\n")
        self.assertEqual(where(self.check({FLOW: env})), [(FLOW, 14)])
        merge = ("name: greet\non: issues\njobs:\n  one: &base\n    runs-on: ubuntu-latest\n    steps:\n"
                 "      - run: echo hi\n  two:\n    <<: *base\n    runs-on: windows-latest\n")
        self.assertEqual(self.check({FLOW: merge})["outcome"], "could_not_check")


if __name__ == "__main__":
    unittest.main()
