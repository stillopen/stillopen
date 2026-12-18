"""sarif.py: findings.json as SARIF 2.1.0 for code scanning, a baseline of known findings, and the repository's
GitHub Action that runs it."""
import json
import os
import re
import tempfile
import unittest

import _path  # noqa: F401
import sarif
from lib import paths, workflows
from lib import spec as speclib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPECS = speclib.load_all(paths.CHECKS_DIR)


def loc(path, line, snippet, start=1, source="file"):
    return {"source": source, "path": path, "line": line, "snippet": snippet, "snippet_start": start}


def finding(fid, check_id, severity, files, trace=(), **extra):
    item = {"id": fid, "check_id": check_id, "severity": severity, "confidence": "high", "files": list(files),
            "headline": "Headline of %s" % fid, "title": "Instance title", "risk": "Risk naming the reports table",
            "actually": "It does the thing.", "cwe": [862], "trace": list(trace)}
    item.update(extra)
    return item


CODE = "line one\nconst secret = process.env.KEY;\nline three\n"


def report(*findings):
    return {"findings": list(findings), "version": "9.9.9", "tool": "stillopen"}


class BuildTest(unittest.TestCase):
    def test_results_rules_and_levels(self):
        doc, kept = sarif.build(report(
            finding("a", "DB-001", "critical", [loc("db/init.sql", 2, CODE)]),
            finding("b", "DB-001", "medium", [loc("db/other.sql", 1, CODE)]),
            finding("c", "PW-001", "low", [loc("app/page.tsx", 3, CODE)]),
            finding("d", "AUTH-002", "critical", [loc("supabase: auth.uri_allow_list", 2, "x\ny", source="config")]),
        ), specs=SPECS)
        run = doc["runs"][0]
        self.assertEqual((doc["version"], run["tool"]["driver"]["name"], run["tool"]["driver"]["version"]),
                         ("2.1.0", "stillopen", "9.9.9"))
        self.assertEqual([r["level"] for r in run["results"]], ["error", "warning", "note"])
        self.assertEqual([k["id"] for k in kept], ["a", "b", "c"])
        self.assertEqual(run["properties"]["leftOut"], {"no_file_location": 1, "in_baseline": 0})
        rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
        self.assertEqual(sorted(rules), ["DB-001", "PW-001"])
        self.assertEqual([r["ruleIndex"] for r in run["results"]], [0, 0, 1])
        location = run["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"], {"uri": "db/init.sql", "uriBaseId": "%SRCROOT%"})
        self.assertEqual(location["region"], {"startLine": 2, "snippet": {"text": "const secret = process.env.KEY;"}})
        self.assertIn("It does the thing.", run["results"][0]["message"]["text"])

    def test_a_rule_says_what_its_check_is_about_not_one_instance(self):
        doc, _kept = sarif.build(report(finding("a", "DB-001", "critical", [loc("db/init.sql", 2, CODE)])),
                                 specs=SPECS)
        rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["shortDescription"]["text"], SPECS["DB-001"]["title"])
        self.assertNotIn("reports table", json.dumps(rule))
        self.assertEqual(rule["helpUri"], sarif.DOCS % "DB-001")
        self.assertIn("security", rule["properties"]["tags"])
        self.assertIn("external/cwe/cwe-862", rule["properties"]["tags"])
        self.assertEqual(rule["properties"]["security-severity"], sarif.SECURITY_SEVERITY[SPECS["DB-001"]["severity"]])
        self.assertTrue(rule["help"]["markdown"].endswith("[DB-001 on GitHub](%s)" % (sarif.DOCS % "DB-001")))

    def test_fingerprints_follow_the_code(self):
        def mark(path, line, snippet, start=1):
            return sarif.fingerprints([finding("x", "SEC-001", "high", [loc(path, line, snippet, start)])])["x"]
        here = mark("app/a.ts", 2, CODE)
        moved = mark("app/a.ts", 42, CODE, start=41)
        self.assertEqual(here, moved, "lines added above the finding keep it")
        self.assertEqual(here, mark("app/a.ts", 2, CODE.replace("const secret", "const   secret")), "spaces squeezed")
        self.assertNotEqual(here, mark("app/a.ts", 2, CODE.replace("KEY", "OTHER")))
        self.assertNotEqual(here, mark("app/b.ts", 2, CODE))
        twins = sarif.fingerprints([finding("x", "SEC-001", "high", [loc("app/a.ts", 2, CODE)]),
                                    finding("y", "SEC-001", "high", [loc("app/a.ts", 9, CODE, start=8)])])
        self.assertNotEqual(twins["x"], twins["y"], "two findings on identical lines stay apart")

    def test_the_trace_as_a_code_flow(self):
        trace = [{"kind": "entry", "text": "The route", "location": loc("app/r.ts", 1, CODE)},
                 {"kind": "flaw", "text": "Reads the key", "location": loc("app/r.ts", 2, CODE)},
                 {"kind": "impact", "text": "Anyone", "location": None}]
        doc, _kept = sarif.build(report(finding("a", "SEC-001", "high", [loc("app/r.ts", 2, CODE)], trace)))
        flow = doc["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual([step["location"]["message"]["text"] for step in flow], ["The route", "Reads the key"])
        single = report(finding("a", "SEC-001", "high", [loc("app/r.ts", 2, CODE)], trace[1:]))
        self.assertNotIn("codeFlows", sarif.build(single)[0]["runs"][0]["results"][0], "one place is no flow")

    def test_baseline_and_fail_on(self):
        known = finding("a", "DB-001", "critical", [loc("db/init.sql", 2, CODE)])
        new = finding("b", "PW-001", "medium", [loc("app/page.tsx", 3, CODE)])
        baseline = frozenset(sarif.baseline_document(report(known))["fingerprints"])
        doc, kept = sarif.build(report(known, new), baseline)
        self.assertEqual([k["id"] for k in kept], ["b"])
        self.assertEqual(doc["runs"][0]["properties"]["leftOut"]["in_baseline"], 1)
        self.assertEqual(sarif.failing(kept, "high"), [])
        self.assertEqual([k["id"] for k in sarif.failing(kept, "medium")], ["b"])


class CommandTest(unittest.TestCase):
    def test_exit_codes_and_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = os.path.join(tmp, "findings.json")
            with open(findings, "w", encoding="utf-8") as handle:
                json.dump(report(finding("a", "DB-001", "critical", [loc("db/init.sql", 2, CODE)])), handle)
            out, base = os.path.join(tmp, "out.sarif"), os.path.join(tmp, "base.json")
            self.assertEqual(sarif.main([findings, "--out", out, "--write-baseline", base]), 0)
            with open(out, encoding="utf-8") as handle:
                self.assertEqual(len(json.load(handle)["runs"][0]["results"]), 1)
            self.assertEqual(sarif.main([findings, "--fail-on", "critical"]), 1)
            self.assertEqual(sarif.main([findings, "--fail-on", "critical", "--baseline", base]), 0, "known only")
            self.assertEqual(sarif.main([base, "--out", out]), 2, "not findings.json")
            self.assertEqual(sarif.main([findings, "--baseline", findings]), 2, "not a baseline")
            self.assertEqual(sarif.main([os.path.join(tmp, "missing.json")]), 2)


class ActionTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as handle:
            self.text = handle.read()
        self.doc = workflows.load(self.text)

    def test_inputs_reach_scripts_through_the_environment(self):
        steps = workflows.steps(self.doc.get("runs"))
        runs = [step.get("run").text() for step in steps if step.get("run") is not None]
        self.assertEqual(len(runs), 2)
        for script in runs:
            self.assertNotIn("${{", script, "an input pasted into a script runs as code (CI-002)")

    def test_the_upload_is_pinned_and_skipped_where_it_cannot_work(self):
        upload = [step for step in workflows.steps(self.doc.get("runs")) if step.get("uses") is not None]
        self.assertEqual(len(upload), 1)
        name, ref = workflows.uses_ref(upload[0].get("uses").text())
        self.assertEqual(name, "github/codeql-action/upload-sarif")
        self.assertTrue(workflows.is_sha(ref), "pinned to a commit")
        self.assertIn("head.repo.fork", upload[0].get("if").text())

    def test_it_runs_the_scripts_that_exist(self):
        for script in re.findall(r"skills/stillopen/scripts/(\w+\.py)", self.text):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, "skills", "stillopen", "scripts", script)), script)
        self.assertEqual(set(re.findall(r"inputs\.([a-z-]+)", self.text)),
                         {key for key, _value, _line in self.doc.get("inputs").value})


if __name__ == "__main__":
    unittest.main()
