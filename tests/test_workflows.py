"""The line-numbered GitHub Actions workflow reader."""
import unittest

import _path  # noqa: F401
from lib import workflows

WORKFLOW = """\
name: Nightly report   # runs at 2am
on:
  schedule:
    - cron: "0 2 * * *"
  workflow_dispatch:
env:
  SUPABASE_SERVICE_ROLE_KEY: ${{ secrets.SUPABASE_SERVICE_ROLE_KEY }}
jobs:
  report:
    runs-on: ubuntu-latest
    permissions: { contents: read }
    steps:
      - uses: actions/checkout@v4
      - name: Build
        run: |
          npm ci
          # this comment is part of the script
          npm run report -- --since "2 days: ago"
        env:
          TZ: UTC
      - uses: some-vendor/upload-action@v2
        with:
          path: out/
        continue-on-error: true
  other:
    runs-on: ubuntu-latest
    steps:
    - run: echo 'hi: there'
"""


class ReaderTest(unittest.TestCase):
    def setUp(self):
        self.doc = workflows.load(WORKFLOW)

    def test_top_level_keys_lines_and_comments(self):
        self.assertEqual([key for key, _node, _line in self.doc.value], ["name", "on", "env", "jobs"])
        self.assertEqual(self.doc.get("name").text(), "Nightly report")
        self.assertEqual(workflows.env_entries(self.doc),
                         [("SUPABASE_SERVICE_ROLE_KEY", "${{ secrets.SUPABASE_SERVICE_ROLE_KEY }}", 7)])

    def test_jobs_and_steps(self):
        found = workflows.jobs(self.doc)
        self.assertEqual([job_id for job_id, _job in found], ["report", "other"])
        report = found[0][1]
        self.assertEqual(report.get("permissions").text(), "{ contents: read }")
        steps = workflows.steps(report)
        self.assertEqual([step.get("uses").text() if step.get("uses") else None for step in steps],
                         ["actions/checkout@v4", None, "some-vendor/upload-action@v2"])
        self.assertEqual(steps[1].get("run").text(),
                         'npm ci\n# this comment is part of the script\nnpm run report -- --since "2 days: ago"')
        self.assertEqual(workflows.env_entries(steps[1]), [("TZ", "UTC", 20)])
        self.assertEqual((steps[2].get("continue-on-error").text(), steps[2].key_line("continue-on-error")),
                         ("true", 24))
        self.assertEqual(steps[2].get("with").get("path").text(), "out/")
        other = workflows.steps(found[1][1])
        self.assertEqual((other[0].get("run").text(), other[0].line), ("echo 'hi: there'", 28))

    def test_helpers(self):
        self.assertEqual(workflows.secret_names("${{ secrets.A }} and ${{secrets.B_2}}"), ["A", "B_2"])
        self.assertEqual([workflows.action_owner(u) for u in ("actions/checkout@v4", "Vendor/x@v1", "./local",
                                                              "docker://alpine", "")],
                         ["actions", "vendor", None, None, None])

    def test_plain_values_over_several_lines(self):
        doc = workflows.load("jobs:\n  deploy:\n    if: github.event_name == 'push' &&\n"
                             "      github.ref == 'refs/heads/main'\n    runs-on: ubuntu-latest\n")
        job = workflows.jobs(doc)[0][1]
        self.assertEqual(job.get("if").text(), "github.event_name == 'push' && github.ref == 'refs/heads/main'")
        self.assertEqual(job.get("runs-on").text(), "ubuntu-latest")

    def test_triggers_in_every_shape(self):
        self.assertEqual(list(workflows.triggers(workflows.load("on: push\njobs: {}\n"))), ["push"])
        self.assertEqual(list(workflows.triggers(workflows.load("on: [push, pull_request_target]\n"))),
                         ["push", "pull_request_target"])
        self.assertEqual(list(workflows.triggers(workflows.load("on:\n  - issues\n  - push\n"))), ["issues", "push"])
        found = workflows.triggers(self.doc)
        self.assertEqual(list(found), ["schedule", "workflow_dispatch"])
        doc = workflows.load("on:\n  push:\n    branches: [main, 'release/*']\n  pull_request:\n"
                             "    branches-ignore:\n      - docs\n")
        events = workflows.triggers(doc)
        self.assertEqual(workflows.branches(events["push"]), (["main", "release/*"], None))
        self.assertEqual(workflows.branches(events["pull_request"]), (None, ["docs"]))
        self.assertEqual(workflows.branches(None), (None, None))

    def test_references_and_versions(self):
        self.assertEqual(workflows.uses_ref("actions/checkout@v4"), ("actions/checkout", "v4"))
        self.assertEqual(workflows.uses_ref("./.github/actions/build"), ("./.github/actions/build", ""))
        sha = "11bd71901bbe5b1630ceea73d27597364c9af683"
        self.assertTrue(workflows.is_sha(sha))
        self.assertFalse(workflows.is_sha("v4"))
        self.assertEqual([workflows.major_version(ref) for ref in ("v4", "v7.0.1", "6", "main", "releases/v2")],
                         [4, 7, 6, None, None])
        self.assertEqual(workflows.major_version(sha, "v7.0.0"), 7)
        self.assertEqual(workflows.major_version(sha, "ratchet:actions/checkout@v6"), 6)
        self.assertEqual(workflows.major_version(sha, "see the dev7 notes"), None)
        self.assertEqual(workflows.major_version(sha, ""), None)
        text = "steps:\n  - uses: actions/checkout@%s # v7.0.0\n  - run: echo '#not a comment'\n" % sha
        self.assertEqual(workflows.comment_at(text, 2), "v7.0.0")
        self.assertEqual(workflows.comment_at(text, 3), "")
        self.assertEqual(workflows.comment_at(text, 9), "")

    def test_commands_in_a_script(self):
        script = ("# install\nCI=1 npm ci && npm run build\nif ./scripts/check.sh; then\n  sudo make install\nfi\n"
                  "echo \"$(git rev-parse HEAD)\" | tee out.txt\nnpx vercel deploy \\\n  --prod\n")
        self.assertEqual([words[0] for words in workflows.commands(script)],
                         ["npm", "npm", "./scripts/check.sh", "make", "fi", "echo", "git", "tee", "npx"])
        self.assertEqual(workflows.commands(script)[-1], ["npx", "vercel", "deploy", "--prod"])

    def test_flow_collections(self):
        node = workflows.parse_flow('{ ref: "${{ github.event.pull_request.head.sha }}", fetch-depth: 0, '
                                    "list: [a, 'b, c'], nested: { x: ${{ inputs.y }} } }", 4)
        self.assertEqual(node.get("ref").text(), "${{ github.event.pull_request.head.sha }}")
        self.assertEqual(node.get("fetch-depth").text(), "0")
        self.assertEqual([item.text() for item in node.get("list").value], ["a", "b, c"])
        self.assertEqual(node.get("nested").get("x").text(), "${{ inputs.y }}")
        self.assertEqual(node.line, 4)
        self.assertIsNone(workflows.parse_flow("{ broken: [a, b }"))
        self.assertIsNone(workflows.parse_flow("plain"))
        doc = workflows.load("on: { pull_request_target: { types: [opened] }, push: { branches: [main] } }\n"
                             "jobs:\n  b:\n    steps:\n      - { uses: actions/checkout@v4, with: { ref: x } }\n")
        found = workflows.triggers(doc)
        self.assertEqual(list(found), ["pull_request_target", "push"])
        self.assertEqual(workflows.branches(found["push"]), (["main"], None))
        step = workflows.steps(workflows.jobs(doc)[0][1])[0]
        self.assertEqual(workflows.as_map(step.get("with")).get("ref").text(), "x")
        self.assertEqual(workflows.as_map(workflows.load("with:\n  ref: y\n").get("with")).get("ref").text(), "y")
        self.assertIsNone(workflows.as_map(None))

    def test_tabs_inside_scripts_are_text(self):
        doc = workflows.load("jobs:\n  b:\n    steps:\n      - run: |\n          cat > Makefile <<'EOF'\n"
                             "          all:\n          \tgcc main.c\n          EOF\n")
        script = workflows.steps(workflows.jobs(doc)[0][1])[0].get("run").text()
        self.assertIn("\tgcc main.c", script)

    def test_what_it_cannot_read(self):
        with self.assertRaises(workflows.WorkflowError) as caught:
            workflows.load("jobs:\n\tbuild: x\n")
        self.assertEqual(caught.exception.line, 2)
        with self.assertRaises(workflows.WorkflowError):
            workflows.load("jobs:\n  build:\n    runs-on: x\n   bad: y\n")
        self.assertEqual(workflows.load("").kind, "map")


if __name__ == "__main__":
    unittest.main()
