import copy
import os
import re
import unittest

import _path  # noqa: F401
from browser import demo_report
from checks import auth_009
from fixtures import specs
from lib import finding as findinglib
from lib import jsonio, paths, schema_check, timeparse, trace, viewmodel

SCHEMA = jsonio.load(os.path.join(paths.SKILL_DIR, "schema", "view.schema.json"))
BANNED = re.compile(r"(?i)\b(webhook|RLS|row-level|JWT|CSRF|PKCE|allowlist|endpoint|token|CWE)s?\b")
FILE = {"source": "file", "path": "app/api/x.ts", "line": 3, "snippet": "a\nb\n  const leak = secret;\nd",
        "snippet_start": 1}


def lede_of(view):
    return " ".join(part["text"] for part in view["plain"]["lede"])


def finding(fid, severity="critical", category="auth", kind="code", confidence="high", loc=None, hunt=None,
            check=None):
    return {"id": fid, "check_id": check or fid.split("-", 2)[0] + "-" + fid.split("-", 2)[1],
            "severity": severity, "category": category, "kind": kind, "confidence": confidence,
            "files": [dict(loc or FILE)], "headline": "Headline of " + fid, "hunt": hunt}


def report(findings, checks=None, hunt=None):
    checks = checks if checks is not None else [
        {"id": f["check_id"], "category": f["category"], "kinds": [f["kind"]], "outcome": "failed",
         "passed_note": "All fine.", "reason": "", "title": "Title"} for f in findings]
    counts = {outcome: sum(1 for c in checks if c["outcome"] == outcome)
              for outcome in ("passed", "failed", "could_not_check", "not_applicable")}
    return {"findings": findings, "coverage": {"checks": checks, "counts": counts, "total": len(checks)}, "hunt": hunt}


def check(cid, outcome, reason=""):
    return {"id": cid, "category": "auth", "kinds": ["code"], "outcome": outcome, "reason": reason,
            "passed_note": "Fine note.", "title": "T"}


class DemoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report("vulnerable", with_hunt=True)
        cls.view = viewmodel.build(cls.report)

    def test_counts_add_up(self):
        counts = self.view["counts"]
        self.assertEqual(sum(row["count"] for row in counts["severity"]), len(self.report["findings"]))
        self.assertEqual(sum(row["count"] for row in counts["areas"]), len(self.report["findings"]))
        self.assertEqual(sum(counts["found_by"].values()), len(self.report["findings"]))
        self.assertEqual(sum(counts["outcomes"].values()), self.report["coverage"]["total"])
        self.assertEqual([row["count"] for row in counts["areas"]],
                         sorted((row["count"] for row in counts["areas"]), reverse=True))

    def test_plain_home(self):
        plain = self.view["plain"]
        critical = [f["id"] for f in self.report["findings"] if f["severity"] == "critical"]
        self.assertEqual(plain["case"], "now")
        self.assertEqual(plain["headline"], "%d problems need fixing now." % len(critical))
        self.assertEqual(plain["urgent"], critical)
        self.assertEqual(plain["first"], critical[:5])
        self.assertEqual(plain["more"], "%d more to fix now" % (len(critical) - 5))
        self.assertEqual(plain["copy_label"], "Copy all %d urgent fixes" % len(critical))
        self.assertTrue(lede_of(self.view).startswith("People could take over accounts"))
        self.assertIn({"text": "Your logs show signs that someone may have tried 6 of these.", "hot": True},
                      plain["lede"])
        self.assertEqual(sorted(plain["cards"]), sorted(f["id"] for f in self.report["findings"]))
        self.assertEqual([row["label"] for row in plain["counts"]], ["Fix now", "Fix soon", "Worth fixing", "Minor"])

    def test_cards_say_where_in_words(self):
        cards = self.view["plain"]["cards"]
        places = {cards[f["id"]]["place"] for f in self.report["findings"]}
        self.assertIn("your Supabase sign-in settings", places)
        self.assertIn("your Vercel project settings", places)
        self.assertIn("your GitHub repository settings", places)
        webhook = next(f for f in self.report["findings"] if f["check_id"] == "WH-001")
        self.assertEqual(cards[webhook["id"]]["place"], "%s, line %d" % (webhook["files"][0]["path"],
                                                                        webhook["files"][0]["line"]))
        self.assertEqual(cards[webhook["id"]]["signs"], 15)

    def test_signs_logs_and_rules(self):
        signs = self.view["signs"]
        self.assertEqual(len([s for s in signs if s["severity"] == "critical"]), 6)
        self.assertEqual(signs[0]["hits"], max(s["hits"] for s in signs if s["severity"] == "critical"))
        logs = self.view["logs"]
        self.assertTrue(logs["hunted"])
        self.assertEqual(len(logs["buckets"]), viewmodel.BUCKETS)
        matched = sum(hit["count"] for hit in self.report["hunt"]["hits"])
        self.assertEqual(sum(bucket["total"] for bucket in logs["buckets"]), matched)
        self.assertLessEqual(logs["start"], min(hit["first"] for hit in self.report["hunt"]["hits"]))
        ran = [rule for rule in self.report["hunt"]["rules"] if rule["status"] == "ran"]
        self.assertEqual(len(self.view["rules"]), len(ran))
        db = next(rule for rule in self.view["rules"] if rule["id"] == "DB-001")
        self.assertEqual(len(db["findings"]), 2)
        self.assertEqual([r["hits"] for r in self.view["rules"]], sorted((r["hits"] for r in self.view["rules"]),
                                                                        reverse=True))

    def test_coverage_in_plain_words(self):
        checks = sum(len(area["checks"]) for area in self.view["coverage"])
        self.assertEqual(checks, self.report["coverage"]["total"])
        auth = next(area for area in self.view["coverage"] if area["area"] == "auth")
        self.assertEqual(auth["name"], "Logins and sessions")
        self.assertTrue(all(row["text"] for area in self.view["coverage"] for row in area["checks"]))

    def test_schema_and_determinism(self):
        self.assertEqual(schema_check.validate(self.view, SCHEMA), [])
        self.assertEqual(jsonio.dumps(viewmodel.build(copy.deepcopy(self.report))), jsonio.dumps(self.view))
        fixed = viewmodel.build(demo_report("fixed"))
        self.assertEqual(schema_check.validate(fixed, SCHEMA), [])
        self.assertEqual(fixed["plain"]["case"], "none")


class HeadlineTest(unittest.TestCase):
    def test_each_case(self):
        cases = (
            ([finding("AUTH-001-a")], "now", "1 problem needs fixing now.", "Copy the fix for Claude"),
            ([finding("AUTH-001-a"), finding("DB-001-b", category="database")], "now",
             "2 problems need fixing now.", "Copy all 2 urgent fixes"),
            ([finding("AUTH-001-a", severity="high")], "soon", "1 problem needs fixing soon.",
             "Copy the fix for Claude"),
            ([finding("AUTH-001-a", severity="high"), finding("AUTH-002-b", severity="high")], "soon",
             "2 problems need fixing soon.", "Copy all 2 fixes"),
            ([finding("AUTH-001-a", severity="medium"), finding("AUTH-002-b", severity="low")], "worth",
             "Nothing urgent. 1 smaller problem is worth a look.", "Copy the fix for Claude"),
            ([], "unchecked", "Nothing could be checked.", ""),
        )
        for findings, case, headline, copy_label in cases:
            with self.subTest(headline):
                plain = viewmodel.build(report(findings))["plain"]
                self.assertEqual((plain["case"], plain["headline"], plain["copy_label"]), (case, headline, copy_label))
                self.assertEqual(plain["more"], "")

    def test_more_follows_the_case(self):
        for severity, more in (("critical", "2 more to fix now"), ("high", "2 more to fix soon"),
                               ("low", "2 more worth a look")):
            with self.subTest(severity):
                seven = [finding("AUTH-00%d-x" % i, severity=severity) for i in range(1, 8)]
                self.assertEqual(viewmodel.build(report(seven))["plain"]["more"], more)

    def test_lede(self):
        many = [finding("AUTH-001-a"), finding("DB-001-b", category="database"),
                finding("PAY-001-c", category="payments"), finding("PW-001-d", category="paywall"),
                finding("SEC-001-e", category="secrets")]
        lede = lede_of(viewmodel.build(report(many)))
        self.assertTrue(lede.startswith("People could take over accounts, read or change private data and get paid "
                                        "features for free."))
        self.assertNotIn("secret keys", lede)
        self.assertNotIn("Your logs", lede)
        signs = {"status": "signs", "hits": 3, "first": "2026-12-02T09:00:00.000Z", "last": "2026-12-02T09:05:00.000Z"}
        one = lede_of(viewmodel.build(report([finding("AUTH-001-a", hunt=signs), finding("AUTH-002-b")])))
        self.assertIn("Your logs show signs that someone may have tried one of these.", one)
        alone = lede_of(viewmodel.build(report([finding("AUTH-001-a", hunt=signs)])))
        self.assertIn("may have tried this.", alone)
        self.assertTrue(alone.endswith("It has a fix you can paste to Claude."))

    def test_a_clean_report_says_what_could_not_run(self):
        checks = [{"id": "AUTH-002", "category": "auth", "kinds": ["config"], "outcome": "could_not_check",
                   "reason": "No Supabase snapshot was collected.", "passed_note": "", "title": "T"},
                  {"id": "AUTH-001", "category": "auth", "kinds": ["code"], "outcome": "passed",
                   "reason": "", "passed_note": "Sign-in links only work where they started.", "title": "T"}]
        view = viewmodel.build(report([], checks))
        self.assertEqual(lede_of(view), "1 check ran and found nothing to fix. A clean result is not proof that the "
                                        "app is safe.")
        self.assertIn({"kind": "checks", "text": "1 check could not run: Checked says why."},
                      view["plain"]["not_covered"], "said beside the headline, not twice")
        texts = {row["id"]: row["text"] for row in view["coverage"][0]["checks"]}
        self.assertEqual(texts, {"AUTH-002": "No Supabase snapshot was collected.",
                                 "AUTH-001": "Sign-in links only work where they started."})


class DoorTest(unittest.TestCase):
    def test_door(self):
        demo = viewmodel.build(demo_report("vulnerable"))["door"]
        self.assertEqual(demo, {"headline": "We found 91 problems in Acme Insights (demo).",
                                "sub": "How should we show them to you?", "app": ""})
        one = viewmodel.build(dict(report([finding("AUTH-001-a")]), run={"app_name": "Shop"}))["door"]
        self.assertEqual(one, {"headline": "We found 1 problem in Shop.", "sub": "How should we show it to you?",
                               "app": ""})
        none = viewmodel.build(dict(report([], [check("AUTH-001", "passed")]), run={"app_name": "Shop"}))["door"]
        self.assertEqual(none, {"headline": "We found no problems in Shop.", "sub": "How should we show the results?",
                                "app": ""})
        long_name = viewmodel.build(dict(report([], [check("AUTH-001", "passed")]), run={"app_name": "x" * 60}))["door"]
        self.assertEqual(long_name["headline"], "We found no problems.")
        self.assertEqual(long_name["app"], "x" * 60)


class PartsTest(unittest.TestCase):
    def test_place(self):
        cases = (
            (dict(FILE), "app/api/x.ts, line 3"),
            (dict(FILE, line=None), "app/api/x.ts"),
            ({"source": "http", "path": "GET /auth/v1/verify"}, "a live test of your site"),
            ({"source": "config", "path": "supabase: auth.uri_allow_list"}, "your Supabase sign-in settings"),
            ({"source": "config", "path": "supabase: database.tables.public.notes"}, "your live Supabase database"),
            ({"source": "config", "path": "stripe: webhook_endpoints"}, "your Stripe webhook settings"),
            ({"source": "config", "path": "vercel: project.ssoProtection"}, "your Vercel project settings"),
            ({"source": "config", "path": "github: branches.main"}, "your GitHub repository settings"),
            ({"source": "config", "path": "mystery: thing"}, "your provider settings"),
            (None, "your project"),
        )
        for loc, words in cases:
            with self.subTest(words):
                self.assertEqual(viewmodel.place(loc), words)

    def test_cited_line(self):
        self.assertEqual(viewmodel.cited_line(FILE), "const leak = secret;")
        long_line = dict(FILE, snippet="x" * 400, line=1, snippet_start=1)
        trimmed = viewmodel.cited_line(long_line)
        self.assertEqual(len(trimmed), viewmodel.LINE_MAX)
        self.assertTrue(trimmed.endswith(viewmodel.ELLIPSIS))
        self.assertEqual(viewmodel.cited_line(dict(FILE, snippet="")), "")
        self.assertEqual(viewmodel.cited_line({"source": "config", "path": "p", "snippet": "\nfirst setting: true"}),
                         "first setting: true")

    def test_logs_without_and_with_a_quiet_hunt(self):
        self.assertEqual(viewmodel.build(report([]))["logs"], {"hunted": False, "buckets": []})
        quiet = {"hits": [], "rules": [], "sources": [{"source": "webserver", "events": 10,
                                                       "first": "2026-12-01T00:30:00.000Z",
                                                       "last": "2026-12-03T23:10:00.000Z"}]}
        logs = viewmodel.build(report([], hunt=quiet))["logs"]
        self.assertTrue(logs["hunted"])
        self.assertEqual(len(logs["buckets"]), viewmodel.BUCKETS)
        self.assertEqual(sum(bucket["total"] for bucket in logs["buckets"]), 0)
        self.assertEqual(logs["start"], "2026-12-01T00:00:00.000Z")
        self.assertEqual(viewmodel.build(report([], hunt={"hits": [], "rules": [], "sources": []}))["logs"],
                         {"hunted": True, "buckets": [], "not_drawn": 0})


class CheckedTest(unittest.TestCase):
    def test_headline_and_lede(self):
        mixed = [check("AUTH-001", "failed"), check("AUTH-002", "passed"), check("AUTH-003", "passed"),
                 check("AUTH-004", "could_not_check", "Not read."), check("AUTH-005", "not_applicable")]
        checked = viewmodel.build(report([], mixed))["checked"]
        self.assertEqual(checked["headline"], "1 of 5 checks found a problem.")
        self.assertEqual([part["text"] for part in checked["lede"]],
                         ["2 were fine.", "1 could not run, and it says why.", "1 did not apply to this app."])
        self.assertEqual([(row["outcome"], row["label"], row["count"]) for row in checked["counts"]],
                         [("failed", "Found a problem", 1), ("could_not_check", "Couldn't check", 1),
                          ("passed", "Fine", 2), ("not_applicable", "Doesn't apply", 1)])
        self.assertEqual(checked["tags"]["failed"], "Problem")
        many = [check("AUTH-00%d" % i, outcome) for i, outcome in
                enumerate(("passed", "could_not_check", "could_not_check", "not_applicable", "not_applicable"))]
        lede = [part["text"] for part in viewmodel.build(report([], many))["checked"]["lede"]]
        self.assertEqual(lede, ["1 was fine.", "2 could not run, and each says why.", "2 did not apply to this app."])
        self.assertEqual(viewmodel.build(report([], many))["checked"]["headline"], "No check found a problem.")
        self.assertEqual(viewmodel.build(report([], []))["checked"]["headline"], "No checks ran.")
        self.assertEqual(viewmodel.build(report([], [check("AUTH-001", "failed")]))["checked"]["headline"],
                         "1 of 1 check found a problem.")

    def test_limits_follow_what_ran(self):
        plain = viewmodel.build(report([]))["checked"]["limits"]
        self.assertEqual(plain[:len(viewmodel.LIMITS)], list(viewmodel.LIMITS))
        self.assertEqual(plain[-1], viewmodel.NO_LOGS_LIMIT)
        self.assertNotIn(viewmodel.REASONING_LIMIT, plain)
        both = viewmodel.build(dict(report([], hunt={"hits": [], "rules": [], "sources": []}),
                                    run={"reasoning": True}))["checked"]["limits"]
        self.assertEqual(both[-2:], [viewmodel.REASONING_LIMIT, viewmodel.LOGS_LIMIT])


class CopyTest(unittest.TestCase):
    def sentences(self):
        reports = [demo_report("vulnerable", with_hunt=True), demo_report("fixed")]
        for severity in ("critical", "high", "medium", "low"):
            for n in (1, 2):
                reports.append(report([finding("AUTH-00%d-x" % i, severity=severity, category=category)
                                       for i, category in zip(range(1, n + 1), ("auth", "webhooks"))]))
        for item in reports:
            built = viewmodel.build(item)
            plain = built["plain"]
            yield "headline", built["door"]["headline"]
            yield "lede", built["door"]["sub"]
            yield "headline", plain["headline"]
            yield "lede", lede_of(built)
            yield "copy", plain["copy_label"]
            yield "copy", plain["more"]
            yield "headline", built["checked"]["headline"]
            for part in built["checked"]["lede"]:
                yield "lede", part["text"]
            for limit in built["checked"]["limits"]:
                yield "lede", limit
            yield "headline", built["security"]["headline"]
            yield "lede", built["security"]["sub"]
            yield "lede", built["hunt"]["note"]
        for table in (viewmodel.URGENCY, viewmodel.AREAS, viewmodel.PHRASES, viewmodel.SURE,
                      viewmodel.OUTCOME_LABELS, viewmodel.OUTCOME_TAGS):
            for value in table.values():
                yield "table", value
        for _prefix, words in viewmodel.PLACES:
            yield "place", words

    def test_copy_rules(self):
        for kind, text in self.sentences():
            with self.subTest(text):
                self.assertNotIn(chr(0x2014), text)
                self.assertNotIn("AI-powered", text)
                if kind == "headline":
                    self.assertLess(len(text), 80)
                if kind in ("headline", "lede", "copy"):
                    self.assertIsNone(BANNED.search(text), text)


def hit(when, level="high", rule="R-1", more=0):
    return {"rule": rule, "level": level, "time": when, "first": when, "last": when, "count": 1 + more,
            "events": [{"time": when}], "more_events": more}


class ReviewTest(unittest.TestCase):
    """Fixes from the independent review of the first draft."""

    def test_cards_say_only_what_the_logs_could_show(self):
        rows = (("signs", 3, "3 signs in your logs"), ("signs", 1, "1 sign in your logs"),
                ("none_seen", 0, "No signs in your logs"), ("blind", 0, "Your logs can't show this"),
                ("not_run", 0, ""), ("no_logs", 0, ""))
        findings = [finding("AUTH-00%d-x" % i, hunt={"status": status, "hits": hits, "rule": "R-1"})
                    for i, (status, hits, _words) in enumerate(rows, 1)]
        findings.append(finding("AUTH-009-x"))
        cards = viewmodel.build(report(findings))["plain"]["cards"]
        self.assertEqual([cards[f["id"]]["logs"] for f in findings], [row[2] for row in rows] + [""])
        self.assertEqual([cards[f["id"]]["signs"] for f in findings], [3, 1, 0, 0, 0, 0, 0])
        for words in viewmodel.LOG_WORDS.values():
            self.assertIsNone(BANNED.search(words))
            self.assertNotIn(chr(0x2014), words)

    def test_the_clean_lede_counts_only_checks_that_ran(self):
        def lede(checks):
            return lede_of(viewmodel.build(report([], checks)))
        tail = " A clean result is not proof that the app is safe."
        self.assertEqual(lede([check("AUTH-001", "passed"), check("AUTH-002", "not_applicable"),
                               check("AUTH-003", "not_applicable")]),
                         "1 check ran and found nothing to fix." + tail)
        self.assertEqual(lede([check("AUTH-001", "could_not_check", "Not read."),
                               check("AUTH-002", "could_not_check", "Not read.")]),
                         "No check that applies could run.")
        self.assertEqual(lede([check("AUTH-001", "not_applicable")]), "No check applied to this app.")
        self.assertEqual(lede([]), "No checks ran.")

    def test_good_to_know_names_no_threat(self):
        notes = [finding("AUTH-001-a", severity="info"), finding("AUTH-002-b", severity="info")]
        self.assertEqual(lede_of(viewmodel.build(report(notes))),
                         "Start at the top: each one has a fix you can paste to Claude.")

    def test_logs_cover_the_hunt_window_in_round_buckets(self):
        hunt = {"hits": [hit("2026-11-29T10:15:00.000Z")], "rules": [], "sources": [],
                "window": {"from": "2026-11-01T00:00:00.000Z", "to": "2026-11-30T23:59:59.000Z"}}
        logs = viewmodel.build(report([], hunt=hunt))["logs"]
        self.assertEqual(logs["start"], "2026-11-01T00:00:00.000Z")
        self.assertEqual(logs["bucket_seconds"], 86400)
        self.assertGreaterEqual(timeparse.parse_time(logs["end"]), timeparse.parse_time("2026-11-30T23:59:59.000Z"))
        self.assertEqual(sum(bucket["total"] for bucket in logs["buckets"]), 1)
        for span, size in ((3600, 120), (36 * 3600, 7200), (71 * 3600, 7200), (40 * 86400, 2 * 86400)):
            with self.subTest(span):
                last = timeparse.iso(timeparse.parse_time("2026-11-01T00:00:00.000Z") + span)
                built = viewmodel.build(report([], hunt={"hits": [hit("2026-11-01T00:00:00.000Z"), hit(last)],
                                                         "rules": [], "sources": []}))["logs"]
                self.assertEqual(built["bucket_seconds"], size)
                self.assertGreaterEqual(timeparse.parse_time(built["end"]), timeparse.parse_time(last))
                self.assertEqual(sum(bucket["total"] for bucket in built["buckets"]), 2)
                self.assertEqual(built["buckets"][0]["total"], 1)

    def test_standing_settings_do_not_stretch_the_chart(self):
        """GitHub's oldest setting, last changed in March, is not where the chart starts."""
        hunt = {"hits": [hit("2026-12-04T10:00:00.000Z"), dict(hit("2026-06-15T00:00:00.000Z"), standing=True)],
                "rules": [], "sources": [
                    {"source": "supabase-api", "events": 10, "first": "2026-12-01T00:00:00.000Z",
                     "last": "2026-12-05T00:00:00.000Z"},
                    {"source": "github-events", "events": 4, "first": "2026-03-15T12:00:00.000Z",
                     "last": "2026-12-04T08:00:00.000Z"}]}
        logs = viewmodel.build(report([], hunt=hunt))["logs"]
        self.assertEqual(logs["start"], "2026-12-01T00:00:00.000Z")
        self.assertEqual(sum(bucket["total"] for bucket in logs["buckets"]), 1)
        alone = dict(hunt, sources=[dict(hunt["sources"][1], source="vercel-activity")])
        self.assertEqual(viewmodel.build(report([], hunt=alone))["logs"]["start"], "2026-03-15T12:00:00.000Z",
                         "positive control: a source without settings still bounds the chart by its first event")

    def test_a_truncated_rule_keeps_its_full_span(self):
        demo = demo_report(with_hunt=True)
        view = viewmodel.build(demo)
        truncated = demo["hunt"]["truncated"]
        self.assertTrue(truncated)
        self.assertEqual(view["logs"]["not_drawn"], sum(truncated.values()))
        drawn = sum(bucket["total"] for bucket in view["logs"]["buckets"])
        self.assertEqual(drawn, sum(h["count"] for h in demo["hunt"]["hits"]))
        for rule_id in truncated:
            row = next(row for row in view["rules"] if row["id"] == rule_id)
            linked = [f["hunt"] for f in demo["findings"]
                      if (f.get("hunt") or {}).get("rule") == rule_id and f["hunt"]["status"] == "signs"]
            self.assertTrue(linked)
            self.assertEqual(timeparse.parse_time(row["last"]), max(timeparse.parse_time(h["last"]) for h in linked))
            self.assertEqual(timeparse.parse_time(row["first"]),
                             min(timeparse.parse_time(h["first"]) for h in linked))

    def test_the_schema_checker_reads_every_keyword_the_view_schema_uses(self):
        view = viewmodel.build(report([], hunt={"hits": [], "rules": [], "sources": []}))
        view["logs"]["not_drawn"] = -7
        self.assertIn("$.logs.not_drawn: less than 0", schema_check.validate(view, SCHEMA))
        self.assertEqual(schema_check.validate([1, 2, 3], {"type": "array", "maxItems": 2}), ["$: more than 2 items"])
        self.assertEqual(schema_check.validate(5, {"type": "integer", "maximum": 4}), ["$: more than 4"])


class EvidenceTest(unittest.TestCase):
    """How sure a finding is and what it rests on, each in words of its own; never more than the evidence shows."""

    def test_confidence_in_words(self):
        cards = viewmodel.build(report([finding("AUTH-001-a", confidence="high"),
                                        finding("AUTH-002-b", confidence="medium"),
                                        finding("AUTH-003-c", confidence="low"),
                                        finding("AUTH-004-d", confidence="odd")]))["plain"]["cards"]
        self.assertEqual([cards[fid]["sure"] for fid in ("AUTH-001-a", "AUTH-002-b", "AUTH-003-c", "AUTH-004-d")],
                         ["Strong evidence", "Likely", "Possible", "Possible"])
        for words in list(viewmodel.SURE.values()) + [label for _kind, label in viewmodel.EVIDENCE]:
            self.assertNotIn("sure", words.lower())
            self.assertIsNone(BANNED.search(words))

    def test_each_kind_of_evidence_is_a_label_of_its_own(self):
        signs = {"status": "signs", "hits": 2, "rule": "R"}

        def kinds(**fields):
            made = finding("AUTH-001-a", kind=fields.pop("kind", "code"), hunt=fields.pop("hunt", None))
            made.update(fields)
            return [item["kind"] for item in viewmodel.evidence(made)]
        self.assertEqual(kinds(), ["code"])
        self.assertEqual(kinds(kind="config"), ["settings"])
        self.assertEqual(kinds(kind="reasoning"), ["reasoning"])
        self.assertEqual(kinds(confirmed_live=True), ["code", "confirmed_live"])
        self.assertEqual(kinds(observed_live=True, confirmed_live=False), ["code", "seen_live"])
        self.assertEqual(kinds(observed_live=True, confirmed_live=True), ["code", "confirmed_live"])
        self.assertEqual(kinds(hunt=signs), ["code", "logs"])
        self.assertEqual(kinds(kind="probe", confirmed_live=False), ["seen_live"])
        self.assertEqual(kinds(kind="probe", observed_live=True, confirmed_live=False, hunt=signs),
                         ["seen_live", "logs"])
        self.assertEqual(kinds(kind="probe", confirmed_live=True), ["confirmed_live"])
        self.assertEqual(kinds(hunt={"status": "none_seen", "rule": "R"}), ["code"], "a quiet search is no evidence")
        card = viewmodel.build(report([dict(finding("AUTH-001-a"), observed_live=True, confirmed_live=False)]))
        self.assertEqual(card["plain"]["cards"]["AUTH-001-a"]["evidence"],
                         [{"kind": "code", "label": "Found in the code"}, {"kind": "seen_live", "label": "Seen live"}])
        self.assertEqual(schema_check.validate(card, SCHEMA), [])

    def test_a_settings_read_is_confirmed_not_reproduced(self):
        """The review: P-02 makes one GET of the auth settings and nobody signs up, so the label says what the scan
        did, confirmed live, never reproduced."""
        live = {"location": findinglib.location("http", "GET /auth/v1/settings answered 200", 2,
                                             "mailer_autoconfirm: true", 1),
                "step": trace.step("request", "The auth settings say new accounts work unconfirmed")}
        made = auth_009.make(specs()["AUTH-009"], ["email"], None, live=live)
        self.assertTrue(made["confirmed_live"])
        labels = [item["label"] for item in viewmodel.evidence(made)]
        self.assertIn("Confirmed live", labels)
        for words in labels + [label for _kind, label in viewmodel.EVIDENCE]:
            self.assertNotIn("reproduc", words.lower())

    def test_a_report_made_before_observed_live(self):
        old = finding("AUTH-001-a")
        self.assertNotIn("observed_live", old)
        self.assertEqual([item["label"] for item in viewmodel.evidence(old)], ["Found in the code"])

    def test_signs_in_the_logs_are_never_nothing_urgent(self):
        signs = {"status": "signs", "hits": 3, "rule": "r", "first": None, "last": None}
        for findings in ([finding("AUTH-001-a", severity="medium", hunt=signs)],
                         [finding("AUTH-001-a", severity="medium"), finding("AUTH-002-b", severity="low", hunt=signs)]):
            with self.subTest(len(findings)):
                plain = viewmodel.build(report(findings))["plain"]
                self.assertNotIn("Nothing urgent", plain["headline"])
                self.assertTrue(plain["headline"].endswith("worth a look."), plain["headline"])
        self.assertIn("Your logs show signs", lede_of(viewmodel.build(report(
            [finding("AUTH-001-a", severity="medium", hunt=signs)]))))

    def test_nothing_checked_is_never_no_problems(self):
        """The review: every check could not run, and Home and the door said no problems were found."""
        for checks in ([check("AUTH-001", "could_not_check", "Not read."), check("AUTH-002", "could_not_check", "x")],
                       [check("AUTH-001", "not_applicable"), check("AUTH-002", "could_not_check", "Not read.")],
                       [check("AUTH-001", "not_applicable")], []):
            with self.subTest(len(checks)):
                built = viewmodel.build(dict(report([], checks), run={"probes": [], "app_name": "Shop"}))
                self.assertEqual((built["plain"]["case"], built["plain"]["headline"]),
                                 ("unchecked", "Nothing could be checked."))
                self.assertEqual(built["door"]["headline"], "Nothing could be checked in Shop.")
                self.assertNotIn("no problems", built["plain"]["headline"] + built["door"]["headline"])
                self.assertNotIn("A clean result", lede_of(built))
                self.assertTrue(built["plain"]["not_covered"])
                self.assertEqual(schema_check.validate(built, SCHEMA), [])

    def test_a_gap_is_named_beside_a_clean_result(self):
        checks = [check("AUTH-001", "passed"), check("AUTH-002", "could_not_check", "Not read."),
                  check("AUTH-003", "could_not_check", "Not read.")]
        built = viewmodel.build(dict(report([], checks), run={"app_name": "Shop"}))
        self.assertEqual(built["plain"]["headline"], "No problems found, but 2 checks could not run.")
        self.assertEqual(built["door"], {"headline": "We found no problems in Shop.",
                                         "sub": "2 checks could not run. How should we show the results?",
                                         "app": ""})
        whole = viewmodel.build(dict(report([], [check("AUTH-001", "passed")]), run={"app_name": "Shop"}))
        self.assertEqual(whole["plain"]["headline"], "These checks found no problems.")
        self.assertEqual(whole["door"]["sub"], "How should we show the results?")
        # A check that failed ran, though its only finding, with little evidence, was left out.
        hidden = viewmodel.build(dict(report([], [check("AUTH-001", "failed")]), hidden_low_confidence=1))
        self.assertEqual(hidden["plain"]["case"], "none")
        self.assertEqual(hidden["door"]["headline"], "We found no problems.")
        self.assertIn("hidden", [item["kind"] for item in hidden["plain"]["not_covered"]])

    def test_a_high_finding_is_never_nothing_urgent(self):
        for findings in ([finding("AUTH-001-a", severity="high")],
                         [finding("AUTH-001-a", severity="high"), finding("AUTH-002-b", severity="medium")],
                         [finding("AUTH-001-a", severity="critical"), finding("AUTH-002-b", severity="high")]):
            with self.subTest(len(findings)):
                self.assertNotIn("Nothing urgent", viewmodel.build(report(findings))["plain"]["headline"])
        medium = viewmodel.build(report([finding("AUTH-001-a", severity="medium")]))["plain"]["headline"]
        self.assertTrue(medium.startswith("Nothing urgent."), "control: with nothing high, it still may")


class MergedTest(unittest.TestCase):
    """Through a real merge: builder A's run.scan.routes and observed_live reach Home and the evidence labels."""

    def test_routes_left_out_reach_home(self):
        import merge
        from test_merge import DATE, frag
        routes = {"reads": 3, "asked": 3,
                  "writes": [{"path": "/api/sync", "file": "app/api/sync/route.ts", "line": 4,
                              "reason": "its code changes data on a GET (a Supabase update on reports)"}],
                  "unresolved": [{"path": "/api/feed", "file": "app/api/feed/route.ts", "line": 2,
                                  "reason": "it calls sync, which the project does not define", "asked": False},
                                 {"path": "/api/news", "file": "app/api/news/route.ts", "line": 2,
                                  "reason": "a call through a variable", "asked": True}]}
        report = merge.merge([frag("probe", [findinglib.result("AUTH-002", "passed", "P-01 refused all.")],
                                   {"probes": ["P-05"], "targets": ["site.example"], "routes": routes})],
                             specs(), "App", DATE)
        self.assertEqual(report["run"]["scan"]["routes"]["reads"], 3)
        (left,) = [item for item in viewmodel.build(report)["plain"]["not_covered"] if item["kind"] == "routes"]
        self.assertEqual(left["text"], "The live scan left out 1 route whose code changes data and 1 route whose code "
                                       "it could not follow to the end.")
        self.assertEqual(left["details"], [
            "/api/sync (app/api/sync/route.ts, line 4): its code changes data on a GET (a Supabase update on reports).",
            "/api/feed (app/api/feed/route.ts, line 2): it calls sync, which the project does not define."])

    def test_seen_live_reaches_the_labels(self):
        import merge
        from test_merge import DATE, config_finding, event, frag, probe_finding
        schema = jsonio.load(paths.SCHEMA_PATH)
        self.assertIn("observed_live", schema["$defs"]["finding"]["properties"])
        report = merge.merge([
            frag("run_checks", [findinglib.result("AUTH-002", "failed", "", [config_finding()])]),
            frag("probe", [findinglib.result("AUTH-002", "failed", "", [probe_finding(confirmed=False)])],
                 {"activity": [event("probe:2", "2026-01-01T00:00:01.000Z")]})],
            specs(), "App", DATE)
        (made,) = report["findings"]
        self.assertEqual((made["observed_live"], made["confirmed_live"]), (True, False))
        self.assertEqual([item["label"] for item in viewmodel.evidence(made)],
                         ["Found in your settings", "Seen live"])


class NotCoveredTest(unittest.TestCase):
    """What the run could not see, beside the Home headline."""

    def kinds(self, built):
        return [item["kind"] for item in built["plain"]["not_covered"]]

    def test_a_full_run_lists_nothing(self):
        run = {"stack": ["Next.js", "Supabase", "Stripe"], "providers_read": [{"name": "supabase"}, {"name": "stripe"}],
               "probes": ["P-04", "P-05"],
               "scan": {"routes": {"reads": 9, "asked": 9, "writes": [], "unresolved": [
                   {"path": "/api/feed", "file": "app/api/feed/route.ts", "line": 3, "reason": "a call through a "
                    "variable", "asked": True}]}}}
        hunt = {"hits": [], "rules": [], "sources": [{"source": "supabase-auth", "label": "Supabase auth"}]}
        self.assertEqual(self.kinds(viewmodel.build(dict(report([finding("AUTH-001-a")], hunt=hunt), run=run))), [])

    def test_each_gap(self):
        run = {"stack": ["Next.js", "Supabase", "Stripe", "Firebase"], "providers_read": [{"name": "supabase"}],
               "probes": ["P-01"], "scan": {"routes": {"reads": 4, "asked": 4, "writes": [
                   {"path": "/api/sync", "file": "app/api/sync/route.ts", "line": 12,
                    "reason": "it updates the reports table"}],
                   "unresolved": [
                       {"path": "/api/feed", "file": "app/api/feed/route.ts", "line": 3,
                        "reason": "a helper imported from a package", "asked": False},
                       {"path": "/api/news", "file": "app/api/news/route.ts", "line": 5,
                        "reason": "a call through a variable", "asked": False},
                       {"path": "/api/asked", "file": "app/api/asked/route.ts", "line": 2,
                        "reason": "a call through a variable", "asked": True}]}}}
        hunt = {"hits": [], "rules": [], "files_not_read": [{"path": "x.bin", "reason": "not text"}],
                "sources": [{"source": "supabase-auth", "label": "Supabase auth",
                             "collected": {"partial": True, "reason": "rate limited"}}]}
        checks = [check("AUTH-001", "failed"), check("AUTH-002", "could_not_check", "Not read."),
                  check("AUTH-003", "could_not_check", "Not read.")]
        built = viewmodel.build(dict(report([finding("AUTH-001-a")], checks, hunt), run=run, hidden_low_confidence=1))
        self.assertEqual(built["plain"]["not_covered"], [
            {"kind": "settings", "text": "Your Stripe settings were not read."},
            {"kind": "scan", "text": "The live scan was not run, so nothing was tried on your running site."},
            {"kind": "routes", "text": "The live scan left out 1 route whose code changes data and 2 routes whose "
                                       "code it could not follow to the end.",
             "details": ["/api/sync (app/api/sync/route.ts, line 12): it updates the reports table.",
                         "/api/feed (app/api/feed/route.ts, line 3): a helper imported from a package.",
                         "/api/news (app/api/news/route.ts, line 5): a call through a variable."]},
            {"kind": "logs", "text": "Some logs were only partly read: Supabase auth."},
            {"kind": "logs", "text": "1 file of logs could not be read."},
            {"kind": "checks", "text": "2 checks could not run: Checked says why."},
            {"kind": "hidden", "text": "1 finding with little evidence was left out of this report."}])
        self.assertEqual(schema_check.validate(built, SCHEMA), [])
        for item in built["plain"]["not_covered"]:
            self.assertIsNone(BANNED.search(item["text"]))
        for scan in ({"routes": {"unresolved": True}}, {"routes": None}, "scan", {"routes": {"writes": ["x"]}}):
            with self.subTest(scan):
                no_logs = viewmodel.build(dict(report([]), run={"probes": ["P-05"], "scan": scan}))
                self.assertEqual(no_logs["plain"]["not_covered"],
                                 [{"kind": "logs", "text": "Your logs were not searched."}])

    def test_a_few_routes_are_named(self):
        writes = [{"path": "/api/w%d" % n, "file": "app/api/w%d/route.ts" % n, "line": n, "reason": "it writes"}
                  for n in range(1, 5)]
        unresolved = [{"path": "/api/u", "file": "app/api/u/route.ts", "reason": "", "asked": False}]
        built = viewmodel.build(dict(report([]), run={"probes": ["P-05"], "scan": {"routes": {
            "reads": 0, "asked": 0, "writes": writes, "unresolved": unresolved}}}))
        (routes,) = [item for item in built["plain"]["not_covered"] if item["kind"] == "routes"]
        self.assertEqual(routes["text"], "The live scan left out 4 routes whose code changes data and 1 route whose "
                                         "code it could not follow to the end.")
        self.assertEqual(routes["details"], ["/api/w1 (app/api/w1/route.ts, line 1): it writes.",
                                             "/api/w2 (app/api/w2/route.ts, line 2): it writes.",
                                             "/api/w3 (app/api/w3/route.ts, line 3): it writes.", "And 2 more."])
        self.assertEqual(viewmodel._route({"path": "/api/u", "file": "app/api/u/route.ts"}),
                         "/api/u (app/api/u/route.ts).")
        self.assertEqual(schema_check.validate(built, SCHEMA), [])

    def test_the_demo(self):
        view = viewmodel.build(demo_report("vulnerable", with_hunt=True))
        self.assertEqual(self.kinds(view), ["scan", "checks"])
        scanned = viewmodel.build(demo_report("vulnerable", with_probe=True))
        self.assertNotIn("scan", self.kinds(scanned))
        fixed = viewmodel.build(demo_report("fixed"))
        self.assertEqual(self.kinds(fixed), ["scan", "logs", "checks"])


class SecurityTest(unittest.TestCase):
    """The security path: its headline, the most severe findings, the hunt strip and the rules."""

    @classmethod
    def setUpClass(cls):
        cls.report = demo_report(with_hunt=True)
        cls.view = viewmodel.build(cls.report)

    def test_headline_top_and_confidence(self):
        security = self.view["security"]
        self.assertEqual(security["headline"], "91 findings across 72 checks.")
        self.assertEqual(security["sub"], "13 critical, 28 high, 37 medium and 13 low. 23 have signs in the logs.")
        self.assertEqual(security["top"], [f["id"] for f in self.report["findings"][:viewmodel.TOP]])
        self.assertEqual(security["signs"], 23)
        self.assertEqual([(row["confidence"], row["label"]) for row in security["confidence"]],
                         [("high", "Strong evidence"), ("medium", "Likely"), ("low", "Possible")])
        self.assertEqual(sum(row["count"] for row in security["confidence"]), len(self.report["findings"]))
        clean = viewmodel.build(demo_report("fixed"))["security"]
        self.assertEqual((clean["headline"], clean["sub"], clean["top"], clean["signs"]),
                         ("No findings across 72 checks.", "A clean result is not proof that the app is safe.", [], 0))
        one = viewmodel.build(report([finding("AUTH-001-a", hunt={"status": "signs", "hits": 2, "rule": "R"})]))
        self.assertEqual(one["security"]["headline"], "1 finding across 1 check.")
        self.assertEqual(one["security"]["sub"], "1 critical. 1 has signs in the logs.")

    def test_the_hunt_strip(self):
        hunt, raw = self.view["hunt"], self.report["hunt"]
        self.assertTrue(hunt["hunted"])
        self.assertEqual((hunt["hits"], hunt["events"]), (raw["summary"]["hits"], raw["summary"]["events"]))
        self.assertEqual((hunt["rules_ran"], hunt["rules_not_run"]), (131, 89))
        matched = len([r for r in raw["rules"] if r["status"] == "ran" and r["hits"]])
        self.assertEqual(hunt["note"], "%d hits from %d rules. A hit is a sign to look into, not proof of an attack."
                         % (raw["summary"]["hits"], matched))
        self.assertEqual([row["id"] for row in hunt["not_run"]],
                         [r["id"] for r in raw["rules"] if r["status"] != "ran"])
        self.assertTrue(all(row["reason"] for row in hunt["not_run"]))
        read = [s for s in raw["sources"] if s["events"]]
        self.assertEqual(timeparse.parse_time(hunt["start"]), min(timeparse.parse_time(s["first"]) for s in read))
        self.assertEqual(timeparse.parse_time(hunt["end"]), max(timeparse.parse_time(s["last"]) for s in read))
        self.assertEqual([s["label"] for s in hunt["sources"]], [s["label"] for s in raw["sources"]])
        self.assertTrue(hunt["pseudonyms"])
        self.assertEqual(viewmodel.build(report([]))["hunt"], {"hunted": False, "note": viewmodel.NO_HUNT})
        quiet = viewmodel.build(report([], hunt={"hits": [], "rules": [], "sources": [], "summary": {"hits": 0}}))
        self.assertEqual(quiet["hunt"]["note"], viewmodel.QUIET_HUNT)
        self.assertEqual((quiet["hunt"]["start"], quiet["hunt"]["end"]), (None, None))

    def test_rules_name_their_sources_and_their_yaml(self):
        rules = {row["id"]: row for row in self.view["rules"]}
        db = rules["DB-001"]
        owner = next(f for f in self.report["findings"] if f["id"] == db["yaml"])
        self.assertEqual(owner["check_id"], "DB-001")
        self.assertIn("logsource:", owner["detection"]["sigma_rule"])
        self.assertEqual(db["file"], "")
        labels = {s["source"]: s["label"] for s in self.report["hunt"]["sources"]}
        raw = next(r for r in self.report["hunt"]["rules"] if r["id"] == "DB-001")
        self.assertEqual(db["sources"], [labels.get(s, s) for s in raw["sources"]])
        pack = next(row for row in self.view["rules"] if row["origin"] == "pack")
        self.assertEqual((pack["yaml"], pack["file"]), ("", viewmodel.RULE_FILES["pack"]))
        self.assertEqual(schema_check.validate(self.view, SCHEMA), [])

    def test_a_rule_finds_its_yaml_in_any_document_of_a_sigma_text(self):
        # AUTH-001's Sigma text holds a helper rule first and the reported rule second.
        finding = next(f for f in self.report["findings"] if f["check_id"] == "AUTH-001")
        ids = viewmodel.RULE_ID.findall(finding["detection"]["sigma_rule"])
        raw = next(r for r in self.report["hunt"]["rules"] if r["id"] == "AUTH-001")
        self.assertEqual(ids.index(raw["uuid"]), 1)
        row = next(r for r in self.view["rules"] if r["id"] == "AUTH-001")
        self.assertEqual((row["yaml"], row["file"]), (finding["id"], ""))

    def test_where_a_rule_without_yaml_lives(self):
        def rule(rid, origin, check_id):
            return {"id": rid, "uuid": "u-" + rid, "title": "T", "level": "low", "origin": origin, "check_id": check_id,
                    "status": "ran", "hits": 0, "sources": [], "blind_fields": []}
        hunt = {"hits": [], "sources": [], "rules": [rule("AUTH-009", "check", "AUTH-009"), rule("X-1", "check", None),
                                                    rule("HUNT-1", "pack", None), rule("MINE-1", "user", None)]}
        files = {row["id"]: row["file"] for row in viewmodel.build(report([], hunt=hunt))["rules"]}
        self.assertEqual(files, {"AUTH-009": "checks/AUTH-009.md in the skill", "X-1": "checks/X-1.md in the skill",
                                 "HUNT-1": viewmodel.RULE_FILES["pack"], "MINE-1": viewmodel.RULE_FILES["user"]})

    def test_findings_left_out_are_mentioned(self):
        self.assertEqual(self.view["security"]["left_out"], "")
        three = viewmodel.build(dict(report([]), hidden_low_confidence=3))["security"]["left_out"]
        self.assertEqual(three, "3 low-confidence findings were left out. Run merge.py with --all to include them.")
        one = viewmodel.build(dict(report([]), hidden_low_confidence=1))["security"]["left_out"]
        self.assertEqual(one, "1 low-confidence finding was left out. Run merge.py with --all to include it.")

    def test_a_hunt_without_a_summary_still_counts(self):
        hunt = {"hits": [{"rule": "R", "level": "high", "time": "2026-12-01T00:00:00.000Z", "count": 1, "events": [],
                          "more_events": 0}], "truncated": {"R": 4}, "rules": [],
                "sources": [{"source": "web", "label": "Web", "events": 9, "first": None, "last": None,
                             "files": [{"path": "a.log", "skipped": 2}, {"path": "b.log", "skipped": 1}]}]}
        built = viewmodel.build(report([], hunt=hunt))["hunt"]
        self.assertEqual((built["hits"], built["events"]), (5, 9))
        self.assertEqual((built["sources"][0]["files"], built["sources"][0]["skipped"]), (2, 3))
        self.assertEqual(schema_check.validate(viewmodel.build(report([], hunt=hunt)), SCHEMA), [])

    def test_the_schema_holds_a_hunted_view_to_its_whole_shape(self):
        view = viewmodel.build(report([], hunt={"hits": [], "rules": [], "sources": []}))
        view["hunt"] = {"hunted": True, "note": "x"}
        self.assertTrue(schema_check.validate(view, SCHEMA))
        view["hunt"] = {"hunted": False, "note": "x"}
        self.assertEqual(schema_check.validate(view, SCHEMA), [])


if __name__ == "__main__":
    unittest.main()
