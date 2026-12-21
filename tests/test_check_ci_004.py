import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import ci_004
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
from lib import jsonio

SCANNING = "github: security_and_analysis.secret_scanning"
PUSH = "github: security_and_analysis.secret_scanning_push_protection"
BRANCH = "github: branches.main"


def items(scanning="enabled", push="enabled", protected=True, rules=(), analysis=True):
    repo = {"full_name": "acme/app", "default_branch": "main"}
    if analysis:
        repo["security_and_analysis"] = {"secret_scanning": {"status": scanning},
                                         "secret_scanning_push_protection": {"status": push}}
    return {"repository": repo, "default_branch": {"name": "main", "protected": protected},
            "branch_rules": list(rules)}


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(ci_004, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [(BRANCH, 1), (SCANNING, 1), (PUSH, 1)])
        by_path = {f["files"][0]["path"]: f for f in result["findings"]}
        self.assertEqual(by_path[SCANNING]["actually"], "Secret scanning is off for acme-insights/app.")
        self.assertEqual((by_path[BRANCH]["headline"], by_path[BRANCH]["severity"]),
                         ("Changes can go live from your main branch without review", "medium"),
                         "deploy.yml deploys on every push")

    def test_fixed_app(self):
        self.assertEqual(run_check(ci_004, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, recorded, files=None):
        folder = tempfile.mkdtemp(prefix="stillopen-github-")
        try:
            if recorded is not None:
                jsonio.dump({"provider": "github", "source": "fixture", "collected_at": "2026-12-04T00:00:00Z",
                             "operations": ["repository"], "items": recorded}, os.path.join(folder, "github.json"))
            with TempProject(files or {"a.ts": ""}) as root:
                return run_check(ci_004, root, folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_each_setting(self):
        self.assertEqual(where(self.check(items(scanning="disabled"))), [(SCANNING, 1)])
        self.assertEqual(where(self.check(items(push="disabled"))), [(PUSH, 1)])
        self.assertEqual(where(self.check(items(protected=False))), [(BRANCH, 1)])

    def test_rulesets_count_as_protection(self):
        rule = {"type": "pull_request", "ruleset_source_type": "Organization", "ruleset_id": 7}
        self.assertEqual(self.check(items(protected=False, rules=[rule]))["outcome"], "passed")

    def test_a_plan_without_rules_leaves_the_branch_open(self):
        """GitHub says the plan has no rules for a private repository: nothing can protect the branch, so it is
        reported, with a way that needs no paid plan. On a public repository the record is stale."""
        def recorded(private, protected=False):
            found = items(protected=protected)
            del found["branch_rules"]
            found["repository"]["private"] = private
            return dict(found, branch_rules_unavailable="plan")
        result = self.check(recorded(True))
        self.assertEqual(where(result), [(BRANCH, 1)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "The default branch main has no branch protection and GitHub offers no "
                                            "rules for it on this plan.")
        self.assertEqual(found["severity"], "low")
        self.assertIn("needs the test job", found["fix"]["explanation"])
        self.assertIn("Ask me whether to upgrade", found["fix_prompt"])
        self.assertEqual(self.check(recorded(True, protected=True))["outcome"], "passed")
        self.assertEqual(self.check(recorded(False))["outcome"], "could_not_check")

    def test_a_branch_that_deploys_itself_is_worse(self):
        job = "jobs:\n  ship:\n%s    steps:\n      - run: npx vercel deploy --prod --token=$TOKEN\n"
        flow = "on:\n  push:\n    branches: [%s]\n"
        name = ".github/workflows/ship.yml"
        cases = (
            ("this branch", flow % "main" + job % "", "medium"),
            ("every push", "on: push\n" + job % "", "medium"),
            ("a pattern", flow % "'ma*'" + job % "", "medium"),
            ("a condition that names it", "on: push\n" + job % "    if: github.ref == 'refs/heads/main'\n", "medium"),
            ("another branch", flow % "release" + job % "", "low"),
            ("tags only", "on:\n  push:\n    tags: ['v*']\n" + job % "", "low"),
            ("not on push", "on: workflow_dispatch\n" + job % "", "low"),
            ("an environment, which may wait for a reviewer", flow % "main" + job % "    environment: production\n", "low"),
            ("a condition that may not hold", "on: push\n" + job % "    if: github.ref == 'refs/heads/live'\n", "low"),
            ("no deploy", flow % "main" + "jobs:\n  test:\n    steps:\n      - run: npm test\n", "low"),
        )
        for case, text, severity in cases:
            with self.subTest(case):
                found = self.check(items(protected=False), {name: text})["findings"][0]
                self.assertEqual(found["severity"], severity)
                told = [s for s in found["trace"] if s["location"] and s["location"]["path"] == name]
                self.assertEqual([s["text"] for s in told],
                                 ["Every push to main runs vercel deploy"] if severity == "medium" else [])

    def test_security_settings_only_admins_see(self):
        result = self.check(items(protected=False, analysis=False))
        self.assertEqual(where(result), [(BRANCH, 1)])
        self.assertIn("only to repository admins", result["findings"][0]["trace"][-1]["text"])
        unknown = self.check(items(analysis=False))
        self.assertEqual(unknown["outcome"], "could_not_check")
        self.assertIn("secret scanning", unknown["reason"])

    def test_each_unknown_has_its_own_reason(self):
        no_rules = items(protected=False, analysis=False)
        del no_rules["branch_rules"]
        reason = self.check(no_rules)["reason"]
        self.assertIn("does not record secret scanning or secret scanning push protection. GitHub did not return "
                      "them", reason)
        self.assertIn("not every plan offers them", reason)
        self.assertIn("The default branch has no branch protection, but its rules were not read", reason)
        rules_only = items(protected=False)
        del rules_only["branch_rules"]
        reason = self.check(rules_only)["reason"]
        self.assertNotIn("admins", reason)
        self.assertEqual(reason, "The default branch has no branch protection, but its rules were not read, so "
                                 "whether a ruleset covers it is not known.")

    def test_reasons_follow_what_is_there(self):
        protected = items()
        del protected["branch_rules"]
        self.assertEqual(self.check(protected)["outcome"], "passed")
        rule = {"type": "pull_request", "ruleset_source_type": "Repository", "ruleset_id": 1}
        covered = items(rules=[rule])
        del covered["default_branch"]
        self.assertEqual(self.check(covered)["outcome"], "passed")
        no_branch = items()
        del no_branch["default_branch"]
        self.assertEqual(self.check(no_branch)["reason"], "The default branch was not read and no active rule covers "
                                                          "it, so whether it is protected is not known.")
        nothing = items()
        del nothing["default_branch"], nothing["branch_rules"]
        self.assertEqual(self.check(nothing)["reason"], "Neither the default branch nor its rules were read.")
        one_missing = items()
        del one_missing["repository"]["security_and_analysis"]["secret_scanning_push_protection"]
        result = self.check(one_missing)
        self.assertEqual(result["reason"], "GitHub returned the security settings without secret scanning push "
                                           "protection.")
        paused = items(scanning="paused")
        self.assertEqual(self.check(paused)["reason"], "Secret scanning has a status this check does not know "
                                                       "(paused).")

    def test_unknowns_are_named_beside_findings(self):
        mixed = items(scanning="disabled", protected=False)
        del mixed["branch_rules"]
        result = self.check(mixed)
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["reason"], "Also not checked: The default branch has no branch protection, but its "
                                           "rules were not read, so whether a ruleset covers it is not known.")
        push_missing = items(protected=False)
        del push_missing["repository"]["security_and_analysis"]["secret_scanning_push_protection"]
        notes = [step["text"] for step in self.check(push_missing)["findings"][0]["trace"] if step["kind"] == "note"]
        self.assertEqual(notes, ["Not checked: GitHub returned the security settings without secret scanning push "
                                 "protection."])

    def test_shapes_that_are_not_githubs(self):
        odd = items()
        odd["repository"]["security_and_analysis"] = {"secret_scanning": "disabled",
                                                      "secret_scanning_push_protection": ["disabled"]}
        self.assertEqual(self.check(odd)["outcome"], "could_not_check")
        self.assertEqual(self.check({"repository": "acme/app", "default_branch": "main"})["outcome"],
                         "could_not_check")

    def test_no_snapshot(self):
        self.assertEqual(self.check(None)["outcome"], "could_not_check")
        self.assertEqual(self.check({})["outcome"], "could_not_check")


if __name__ == "__main__":
    unittest.main()
