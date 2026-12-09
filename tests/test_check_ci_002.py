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


if __name__ == "__main__":
    unittest.main()
