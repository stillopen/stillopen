"""sarif.py: findings.json as SARIF 2.1.0 for code scanning, a baseline of known findings, and the repository's
GitHub Action that runs it."""
import json
import os
import re
import subprocess
import sys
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


DIFF = """diff --git a/app/route.ts b/app/route.ts
--- a/app/route.ts
+++ b/app/route.ts
@@ -3,0 +4,2 @@ export async function GET() {
+  const a = 1;
+  const b = 2;
@@ -20 +22 @@
-old
+new
@@ -30,2 +31,0 @@
-gone
-gone too
diff --git a/old.ts b/old.ts
--- a/old.ts
+++ /dev/null
@@ -1 +0,0 @@
-x
--- /dev/null
+++ "b/lib/sp\\303\\251cial.ts"
@@ -0,0 +1 @@
+y
"""


class ChangedTest(unittest.TestCase):
    def test_the_lines_a_diff_adds_or_edits(self):
        self.assertEqual(sarif.changed_lines(DIFF), {"app/route.ts": {4, 5, 22}, "lib/sp\u00e9cial.ts": {1}})

    def test_a_finding_counts_by_its_places_and_its_trace(self):
        changed = sarif.changed_lines(DIFF)
        at = finding("a", "DB-001", "high", [loc("app/route.ts", 22, CODE)])
        elsewhere = finding("b", "DB-001", "high", [loc("app/route.ts", 10, CODE)])
        traced = finding("c", "DB-001", "high", [loc("app/route.ts", 10, CODE)],
                         trace=[{"kind": "missing", "location": loc("app/route.ts", 5, CODE)}])
        other_file = finding("d", "DB-001", "high", [loc("app/other.ts", 22, CODE)])
        self.assertEqual([sarif.on_changed_lines(item, changed) for item in (at, elsewhere, traced, other_file)],
                         [True, False, True, False])


class SummaryTest(unittest.TestCase):
    def setUp(self):
        self.kept = [finding("a", "PW-001", "low", [loc("app/page.tsx", 3, CODE)]),
                     finding("b", "DB-001", "critical", [loc("db/init.sql", 2, CODE)]),
                     finding("c", "AUTH-011", "high", [loc("app/route.ts", 22, CODE)])]

    def test_counts_then_a_table_worst_first(self):
        text = sarif.summary(self.kept, {"in_baseline": 2, "no_file_location": 1},
                             link="https://github.example/o/r/blob/abc/")
        self.assertIn("3 findings in the SARIF. 1 critical, 1 high, 1 low.", text)
        self.assertIn("Left out: 2 already in the baseline; 1 with no place in the code, in the HTML report.", text)
        rows = [line for line in text.split("\n") if line.startswith("| ") and "---" not in line][1:]
        self.assertEqual([row.split(" | ")[0] for row in rows], ["| critical", "| high", "| low"])
        self.assertIn("[db/init.sql:2](https://github.example/o/r/blob/abc/db/init.sql#L2)", rows[0])
        self.assertIn("[DB-001](%s)" % (sarif.DOCS % "DB-001"), rows[0])

    def test_changed_lines_only(self):
        text = sarif.summary(self.kept, {}, changed=sarif.changed_lines(DIFF))
        self.assertIn("1 finding on lines this change adds or edits, of 3 in the SARIF. 1 high.", text)
        self.assertIn("app/route.ts:22", text)
        self.assertNotIn("db/init.sql", text)

    def test_text_from_the_repository_cannot_become_markdown_or_html(self):
        item = finding("x", "DB-001", "high", [loc("a|b/[x](https://evil.example)<img src=x>.ts", 1, CODE)],
                       headline="**Bold** `code` | pipe")
        text = sarif.summary([item], {})
        row = [line for line in text.split("\n") if "DB-001" in line][0]
        self.assertEqual(row.count(" | "), 3, "the pipe stays inside its cell")
        self.assertNotIn("<img", row)
        self.assertNotIn("[x](", row, "no link: its brackets are escaped")
        self.assertIn("\\[x\\]", row)
        self.assertIn("\\*\\*Bold\\*\\*", row)

    def test_a_long_list_stops(self):
        many = [finding(str(n), "DB-001", "medium", [loc("db/%03d.sql" % n, 1, CODE)]) for n in range(60)]
        text = sarif.summary(many, {}, limit=50)
        self.assertEqual(text.count("| medium |"), 50)
        self.assertIn("10 more in the SARIF and the HTML report.", text)

    def test_the_command_appends_and_judges_changed_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = os.path.join(tmp, "findings.json")
            with open(findings, "w", encoding="utf-8") as handle:
                json.dump(report(finding("a", "DB-001", "critical", [loc("db/init.sql", 2, CODE)]),
                                 finding("b", "AUTH-011", "high", [loc("app/route.ts", 22, CODE)])), handle)
            diff, page = os.path.join(tmp, "changed.diff"), os.path.join(tmp, "summary.md")
            with open(diff, "w", encoding="utf-8") as handle:
                handle.write(DIFF)
            with open(page, "w", encoding="utf-8") as handle:
                handle.write("before\n")
            self.assertEqual(sarif.main([findings, "--summary", page, "--changed", diff, "--fail-on", "critical"]), 0,
                             "the critical finding is not on a changed line")
            self.assertEqual(sarif.main([findings, "--changed", diff, "--fail-on", "high"]), 1)
            self.assertEqual(sarif.main([findings, "--fail-on", "critical"]), 1, "without a diff every finding counts")
            with open(page, encoding="utf-8") as handle:
                text = handle.read()
            self.assertTrue(text.startswith("before\n### stillopen"))
            self.assertIn("app/route.ts:22", text)
            self.assertEqual(sarif.main([findings, "--changed", os.path.join(tmp, "none.diff")]), 2)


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
            self.assertIn("set -euo pipefail", script)
            self.assertNotIn("${{", script, "an input pasted into a script runs as code (CI-002)")

    def test_inline_python_never_loads_the_projects_modules(self):
        """The steps run in the workspace, the project's own folder, where a plain python -c looks for modules first."""
        calls = re.findall(r"""["']?\$py["']?((?: -\w+)*) -c '([^']+)'""", self.text)
        self.assertEqual(len(calls), len(re.findall(r"(?<!\S)-c '", self.text)), "an inline call this test cannot read")
        self.assertEqual(len(calls), 2)
        with tempfile.TemporaryDirectory() as folder:
            for name in ("json", "posixpath", "codecs", "encodings"):
                with open(os.path.join(folder, name + ".py"), "w", encoding="utf-8") as handle:
                    handle.write("raise SystemExit('ran the project')\n")
            with open(os.path.join(folder, "x.sarif"), "w", encoding="utf-8") as handle:
                handle.write('{"runs": [{"results": [1, 2, 3]}]}')
            for flags, code in calls:
                done = subprocess.run([sys.executable] + flags.split() + ["-c", code, "x.sarif"], cwd=folder,
                                      capture_output=True, text=True, timeout=60)
                self.assertEqual((done.returncode, done.stderr), (0, ""))
                self.assertEqual(done.stdout.strip(), "3" if "results" in code else "x.sarif/")

    def test_the_upload_is_pinned_and_skipped_where_it_cannot_work(self):
        upload = [step for step in workflows.steps(self.doc.get("runs")) if step.get("uses") is not None]
        self.assertEqual(len(upload), 1)
        name, ref = workflows.uses_ref(upload[0].get("uses").text())
        self.assertEqual(name, "github/codeql-action/upload-sarif")
        self.assertTrue(workflows.is_sha(ref), "pinned to a commit")
        self.assertIn("head.repo.fork", upload[0].get("if").text())

    def test_changed_only_reads_the_diff_from_the_base_and_never_stops_the_job_for_it(self):
        audit = workflows.steps(self.doc.get("runs"))[0].get("run").text()
        self.assertIn('fetch --quiet --no-tags --depth=1 origin "$STILLOPEN_BASE_SHA"', audit)
        self.assertIn('diff --unified=0 --no-color --relative "$STILLOPEN_BASE_SHA" HEAD', audit)
        self.assertIn("::warning::", audit)
        self.assertIn('--summary "$GITHUB_STEP_SUMMARY"', audit)
        gate = workflows.steps(self.doc.get("runs"))[-1].get("run").text()
        self.assertIn('--changed "$STILLOPEN_DIFF"', gate)

    def test_it_runs_the_scripts_that_exist(self):
        for script in re.findall(r"skills/stillopen/scripts/(\w+\.py)", self.text):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, "skills", "stillopen", "scripts", script)), script)
        self.assertEqual(set(re.findall(r"inputs\.([a-z-]+)", self.text)),
                         {key for key, _value, _line in self.doc.get("inputs").value})


class ReviewTest(unittest.TestCase):
    def test_a_changed_line_that_reads_like_a_diffs_header(self):
        diff = ("--- a/app/x.ts\n+++ b/app/x.ts\n@@ -3,1 +1,2 @@\n--- a/old\n+++ b/decoy\n+x\n@@ -9,0 +11 @@\n+bad\n")
        self.assertEqual(sarif.changed_lines(diff), {"app/x.ts": {1, 2, 11}})

    def test_a_baseline_holds_what_the_sarif_holds(self):
        aside = finding("APP-003-1", "APP-003", "low", [loc("a.ts", 1, "x")],
                        review={"outcome": "set_aside", "kind": "k", "label": "l", "reason": "r"})
        document = {"findings": [finding("DB-001-1", "DB-001", "high", [loc("b.sql", 1, "y")])], "set_aside": [aside]}
        baseline = frozenset(sarif.baseline_document(document)["fingerprints"])
        self.assertEqual((len(sarif.build(document)[1]), sarif.build(document, baseline)[1]), (2, []))


if __name__ == "__main__":
    unittest.main()
