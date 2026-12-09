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
        self.assertEqual(by_path[BRANCH]["headline"], "Changes can land on your main branch without review")

    def test_fixed_app(self):
        self.assertEqual(run_check(ci_004, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, recorded):
        folder = tempfile.mkdtemp(prefix="stillopen-github-")
        try:
            if recorded is not None:
                jsonio.dump({"provider": "github", "source": "fixture", "collected_at": "2026-12-04T00:00:00Z",
                             "operations": ["repository"], "items": recorded}, os.path.join(folder, "github.json"))
            with TempProject({"a.ts": ""}) as root:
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
