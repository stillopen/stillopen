"""review.py and audit.py --review: what a review of the code sets aside, and the guard rails that keep it from
dropping a real finding."""
import contextlib
import copy
import io
import json
import os
import re
import shutil
import tempfile
import unittest

import _path  # noqa: F401
import audit
import review
import sarif
from browser import BROWSER, demo_report, dump
from fixtures import demo_app
from lib import jsonio, paths, schema_check, viewmodel
from test_report_security import by_id, selftests

ROOT = demo_app("vulnerable")
SCHEMA = jsonio.load(paths.SCHEMA_PATH)
VIEW_SCHEMA = jsonio.load(os.path.join(paths.SKILL_DIR, "schema", "view.schema.json"))
REASON = "The handler only ever sends the app's own fixed messages, so nothing internal reaches the visitor."


def cited(finding):
    """A citation of the finding's own first line, quoting text that is on it."""
    place = finding["files"][0]
    with open(os.path.join(ROOT, place["path"]), encoding="utf-8") as handle:
        text = handle.read().split("\n")[place["line"] - 1]
    return {"path": place["path"], "line": place["line"], "expect": text.strip()[:30]}


def entry(finding, **changes):
    return dict({"finding": finding["id"], "kind": "guarded", "reason": REASON, "evidence": [cited(finding)]}, **changes)


def first(report, severity):
    """The first finding of that severity cited at a line of a file."""
    return next(f for f in report["findings"] if f["severity"] == severity and f["files"]
                and f["files"][0]["source"] == "file" and f["files"][0].get("line") and not f["confirmed_live"])


class ApplyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report()

    def apply(self, *entries, reviewed=None, report=None):
        data = {"set_aside": list(entries)}
        if reviewed is not None:
            data["reviewed"] = reviewed
        return review.apply(report or self.report, data, ROOT)

    def test_a_medium_finding_is_set_aside(self):
        medium = first(self.report, "medium")
        before = len(self.report["findings"])
        result = self.apply(entry(medium), reviewed=[medium["id"], self.report["findings"][0]["id"]])
        self.assertNotIn(medium["id"], [f["id"] for f in result["findings"]])
        self.assertEqual([f["id"] for f in result["set_aside"]], [medium["id"]])
        made = result["set_aside"][0]["review"]
        self.assertEqual((made["outcome"], made["kind"], made["label"], made["reason"], made["kept_because"]),
                         ("set_aside", "guarded", review.KINDS["guarded"], REASON, ""))
        self.assertEqual(made["evidence"][0]["path"], medium["files"][0]["path"])
        self.assertEqual(result["reviewed"], 2)
        check = next(c for c in result["coverage"]["checks"] if c["id"] == medium["check_id"])
        old = next(c for c in self.report["coverage"]["checks"] if c["id"] == medium["check_id"])
        self.assertEqual((check["findings"], check["set_aside"], check["outcome"]), (old["findings"] - 1, 1, "failed"))
        self.assertEqual(schema_check.validate(result, SCHEMA), [])
        self.assertEqual(len(self.report["findings"]), before, "the report it was given is left as it was")
        self.assertNotIn("set_aside", old)

    def test_high_and_critical_findings_stay_with_a_note(self):
        for severity in ("high", "critical"):
            with self.subTest(severity):
                found = first(self.report, severity)
                result = self.apply(entry(found))
                self.assertEqual(result["set_aside"], [])
                kept = next(f for f in result["findings"] if f["id"] == found["id"])
                self.assertEqual(kept["review"]["outcome"], "kept")
                self.assertIn(severity, kept["review"]["kept_because"])
                self.assertEqual(schema_check.validate(result, SCHEMA), [])

    def test_a_finding_with_signs_in_the_logs_stays(self):
        report = copy.deepcopy(self.report)
        medium = first(report, "medium")
        medium["hunt"] = {"status": "signs"}
        result = self.apply(entry(medium), report=report)
        self.assertEqual(result["set_aside"], [])
        self.assertEqual(next(f for f in result["findings"] if f["id"] == medium["id"])["review"]["kept_because"],
                         "your logs show signs of it being used")

    def test_a_finding_confirmed_live_cannot_be_named(self):
        report = demo_report(with_probe=True)
        live = next(f for f in report["findings"] if f["confirmed_live"] and f["files"][0].get("line")
                    and f["files"][0]["source"] == "file")
        with self.assertRaisesRegex(ValueError, "confirmed live by a probe"):
            self.apply(entry(live), report=report)

    def test_what_it_refuses(self):
        medium = first(self.report, "medium")
        other = [f for f in self.report["findings"] if f["severity"] == "low"][0]
        good = entry(medium)
        quote = dict(good["evidence"][0], expect="text that is not on this line")
        cases = (
            ("an unknown finding", [dict(good, finding="APP-003-00000000")], "no finding 'APP-003-00000000'"),
            ("an unknown kind", [dict(good, kind="low_impact")], "kind must be one of"),
            ("a reason that says nothing", [dict(good, reason="fine")], "the reason must say"),
            ("no evidence", [dict(good, evidence=[])], "cite 1 to 6 lines"),
            ("too much evidence", [dict(good, evidence=[good["evidence"][0]] * 7)], "cite 1 to 6 lines"),
            ("a quote not on its line", [dict(good, evidence=[quote])], "does not contain"),
            ("a path out of the project", [dict(good, evidence=[dict(quote, path="../outside.ts")])],
             "relative and inside the project"),
            ("a key it does not know", [dict(good, severity="low")], "unknown keys severity"),
            ("the same finding twice", [good, dict(good)], "named twice"),
            ("an entry that is no object", ["CFG-004"], "must be an object"),
        )
        for name, entries, message in cases:
            with self.subTest(name):
                with self.assertRaisesRegex(ValueError, message):
                    self.apply(*entries)
        with self.assertRaisesRegex(ValueError, "reviewed names no finding"):
            self.apply(entry(other), reviewed=["nope"])
        for data, message in (([], "a JSON object"), ({"set_aside": {}}, "must be a list"),
                              ({"reviewed": "x"}, "list of finding ids"), ({"notes": []}, "unknown keys")):
            with self.subTest(data):
                with self.assertRaisesRegex(ValueError, message):
                    review.apply(self.report, data, ROOT)

    def test_errors_are_named_together(self):
        """Every problem in the file is named at once, so one run shows all there is to fix."""
        medium = first(self.report, "medium")
        with self.assertRaises(ValueError) as caught:
            self.apply(dict(entry(medium), kind="nope"), dict(entry(medium), finding="X-1"))
        self.assertIn("set_aside 1:", str(caught.exception))
        self.assertIn("set_aside 2:", str(caught.exception))

    def test_a_secret_in_the_review_is_redacted(self):
        medium = first(self.report, "medium")
        secret = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc" + "Q1x2"
        result = self.apply(entry(medium, reason="The key %s is a test key the app never uses." % secret))
        self.assertNotIn(secret, json.dumps(result))

    def test_sarif_keeps_what_was_set_aside(self):
        medium = first(self.report, "medium")
        result = self.apply(entry(medium))
        document, _kept = sarif.build(result)
        found = [r for r in document["runs"][0]["results"] if r["properties"]["stillopenId"] == medium["id"]]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["properties"]["review"], {"outcome": "set_aside", "kind": "guarded", "reason": REASON})
        self.assertIn("A review of the code set this aside: %s. %s" % (review.KINDS["guarded"], REASON),
                      found[0]["message"]["text"])


class ViewTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report()
        counts = {}
        for f in cls.report["findings"]:
            counts[f["check_id"]] = counts.get(f["check_id"], 0) + 1
        cls.alone = next(f for f in cls.report["findings"] if f["severity"] in ("medium", "low")
                         and counts[f["check_id"]] == 1 and f["files"][0]["source"] == "file")
        cls.high = first(cls.report, "high")
        cls.result = review.apply(cls.report, {"set_aside": [entry(cls.alone), entry(cls.high)]}, ROOT)
        cls.view = viewmodel.build(cls.result)

    def test_the_view_says_what_was_set_aside(self):
        self.assertEqual(schema_check.validate(self.view, VIEW_SCHEMA), [])
        aside = self.view["security"]["aside"]
        self.assertEqual(aside["title"], "Set aside by the review (1)")
        self.assertIn("kept here, not deleted", aside["note"])
        self.assertEqual(aside["kept_note"], viewmodel.KEPT_NOTE)
        self.assertIn("1 finding was set aside by a review of the code", self.view["security"]["left_out"])
        gap = [item for item in self.view["plain"]["not_covered"] if item["kind"] == "set_aside"]
        self.assertEqual(len(gap), 1)
        self.assertIn("the Security view lists it under Findings", gap[0]["text"])
        rows = [row for area in self.view["coverage"] for row in area["checks"] if row["id"] == self.alone["check_id"]]
        self.assertEqual(rows[0]["outcome"], "failed", "a check whose finding was set aside never reads as fine")
        self.assertIn("Its finding was set aside by the review", rows[0]["text"])

    def test_no_review_says_nothing(self):
        view = viewmodel.build(self.report)
        self.assertEqual(view["security"]["aside"], {"title": "", "note": "", "kept_note": ""})
        self.assertFalse([item for item in view["plain"]["not_covered"] if item["kind"] == "set_aside"])

    @unittest.skipUnless(BROWSER, "no headless Chrome or Edge found")
    def test_the_page_lists_them_and_keeps_the_note_after_the_evidence(self):
        page = by_id(dump(self.result, "#security/findings"), "view-findings")
        aside = by_id(page, "fx-aside")
        self.assertEqual(len(re.findall(r'class="vx-aside-item"', aside)), 1)
        self.assertIn(self.alone["check_id"], aside)
        detail = by_id(by_id(dump(self.result, "#security/findings/%s" % self.high["id"]), "view-findings"),
                       "fx-detail")
        heads = re.findall(r'<h3 class="vx-label">([^<]+)</h3>', detail)
        self.assertTrue(heads[heads.index("Trace") + 1].startswith("Reviewer"), heads)
        self.assertIn("It stays in the list because it is high", detail)
        results = selftests(self.result)
        self.assertEqual({k: v for k, v in results.items() if v != "pass"}, {})


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="stillopen-review-")
        self.addCleanup(shutil.rmtree, self.out, ignore_errors=True)

    def run_audit(self, *extra):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = audit.main(["--root", ROOT, "--out", os.path.join(self.out, "o"), "--date",
                               "2026-12-20T00:00:00Z"] + list(extra))
        return code, stdout.getvalue(), stderr.getvalue()

    def write(self, data):
        path = os.path.join(self.out, "review.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        return path

    def test_audit_applies_the_review(self):
        code, _out, _err = self.run_audit()
        self.assertEqual(code, 0)
        report = jsonio.load(os.path.join(self.out, "o", "findings.json"))
        medium, high = first(report, "medium"), first(report, "high")
        path = self.write({"reviewed": [medium["id"], high["id"]], "set_aside": [entry(medium), entry(high)]})
        code, out, _err = self.run_audit("--review", path)
        self.assertEqual(code, 0)
        self.assertIn("Review: read 2, set 1 aside as safe (the report lists each with its reason).", out)
        self.assertIn("Kept 1 the review doubted: high, critical or seen in the logs, so a person should judge it.", out)
        self.assertIn("%d problems found" % (len(report["findings"]) - 1), out)
        written = jsonio.load(os.path.join(self.out, "o", "findings.json"))
        self.assertEqual([f["id"] for f in written["set_aside"]], [medium["id"]])
        self.assertEqual(written["schema_version"], "1.3")

    def test_a_review_it_cannot_apply_stops_the_run(self):
        code, _out, _err = self.run_audit()
        report = jsonio.load(os.path.join(self.out, "o", "findings.json"))
        medium = first(report, "medium")
        path = self.write({"set_aside": [entry(medium, evidence=[dict(cited(medium), expect="not on the line")])]})
        code, _out, err = self.run_audit("--review", path)
        self.assertEqual(code, 2)
        self.assertIn("Audit stopped: set_aside 1: %s: line" % medium["id"], err)


if __name__ == "__main__":
    unittest.main()
