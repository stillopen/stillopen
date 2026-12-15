import json
import sys
import unittest

import _path  # noqa: F401
from _path import DEMO
from fixtures import TempProject, demo_app, specs
from lib import context, finding, probing, scan, trace
from mock_site import MockSite, env_for
import merge

sys.path.insert(0, DEMO)
import render_demo  # noqa: E402

DATE = "2026-12-06T09:00:00Z"
NEXT_ROUTE = '''import { NextResponse } from "next/server";
const getUser = async (req: Request) => null;     // the project's own helper (decision 1: followed)

export async function GET(req: Request) {
  const user = await getUser(req);
  return NextResponse.json(await load(user));
}

async function load(user: unknown) {
  return { user };
}
'''


def accounts(*names):
    return probing.accounts_from_env(env_for(*names))


def run_scan(mode, names=("p11",), **kwargs):
    kwargs.setdefault("accounts", accounts("free", "paid", "second"))
    with MockSite(mode) as site:
        fragment = scan.Scan(context.Context(demo_app(mode)), site.base_url, specs=specs(), **kwargs).run(list(names))
    return fragment, site


def results(fragment):
    return {result["id"]: result for result in fragment["checks"]}


class PlanFieldsTest(unittest.TestCase):
    def test_same_and_paid_only(self):
        same, paid_only = scan.plan_fields({"plan": "free", "headline": "h", "forecast": "f"},
                                           {"plan": "pro", "headline": "h", "forecast": "f"})
        self.assertEqual((same, paid_only), (["forecast", "headline"], []))
        same, paid_only = scan.plan_fields({"headline": "h", "forecast": None},
                                           {"headline": "h", "forecast": [1, 2], "drivers": ["x"]})
        self.assertEqual((same, paid_only), (["headline"], ["drivers[]", "forecast[]"]))

    def test_different_records_and_times_are_not_the_same(self):
        same, _paid_only = scan.plan_fields([{"id": "in-1", "amount": 900}], [{"id": "in-2", "amount": 900}])
        self.assertEqual(same, [])
        same, _paid_only = scan.plan_fields({"report": {"id": "r-1", "title": "t"}, "at": "1"},
                                            {"report": {"id": "r-1", "title": "t"}, "at": "1"})
        self.assertEqual(same, ["report.id", "report.title"])

    def test_list_ids(self):
        self.assertEqual(scan.list_ids({"reports": [{"id": "r-1"}, {"id": "r-2"}, {"id": "r-1"}]}), ["r-1", "r-2"])
        self.assertEqual(scan.list_ids([{"uuid": 7}, {"id": True}, "x", {"id": 9}, {"id": 10}, {"id": 11}]),
                         ["7", "9", "10"])
        self.assertEqual(scan.list_ids({"count": 2, "items": [{"name": "x"}]}), [])
        self.assertEqual(scan.list_ids("text"), [])


class P11Test(unittest.TestCase):
    def test_vulnerable_twin(self):
        fragment, site = run_scan("vulnerable")
        found = results(fragment)
        self.assertEqual(found["PW-001"]["outcome"], "could_not_check")
        self.assertIn("0 sent the paid account fields the free one did not get", found["PW-001"]["reason"])
        pw004 = found["PW-004"]
        self.assertEqual(pw004["outcome"], "failed")
        made = pw004["findings"][0]
        self.assertTrue(made["confirmed_live"])
        self.assertEqual(made["title"], "GET /api/reports/[id] serves the free account what its list route refuses "
                                        "(confirmed live)")
        self.assertEqual([(step["kind"], step["verdict"]) for step in made["trace"]],
                         [("entry", None), ("request", "safe"), ("request", "unsafe"), ("impact", None)])
        self.assertEqual([(loc["source"], loc["path"]) for loc in made["files"]],
                         [("file", "app/api/reports/[id]/route.ts"),
                          ("http", "GET /api/reports/r-1 as the free account"),
                          ("http", "GET /api/reports as the free account")])
        leads = {lead["route"]: lead for lead in fragment["meta"]["leads"]}
        self.assertEqual(leads["GET /api/dashboard"]["same"], ["forecast", "headline"])
        self.assertEqual(leads["GET /api/dashboard"]["file"], "app/api/dashboard/route.ts")
        events = {event["id"] for event in fragment["meta"]["activity"]}
        self.assertIn(leads["GET /api/dashboard"]["event"], events)
        self.assertNotIn("GET /api/invoices", leads)
        asked = [(path, signed) for _method, path, signed, _origin in site.requests]
        self.assertIn(("/api/reports/r-1", True), asked)
        self.assertNotIn("/api/reports/r-2", [path for path, _signed in asked])   # one is enough

    def test_fixed_twin(self):
        fragment, _site = run_scan("fixed")
        found = results(fragment)
        self.assertEqual(found["PW-004"]["outcome"], "passed")
        self.assertIn("2 sent the paid account fields the free one did not get", found["PW-001"]["reason"])
        leads = {lead["route"]: lead for lead in fragment["meta"]["leads"]}
        self.assertEqual((leads["GET /api/dashboard"]["same"], leads["GET /api/dashboard"]["paid_only"]),
                         (["headline"], ["forecast"]))
        self.assertNotIn("GET /api/reports/[id]", leads)

    def test_needs_both_accounts(self):
        fragment, site = run_scan("vulnerable", accounts=accounts("free"))
        for check_id in ("PW-001", "PW-004"):
            self.assertEqual(results(fragment)[check_id]["outcome"], "could_not_check")
            self.assertIn("STILLOPEN_PAID_TOKEN", results(fragment)[check_id]["reason"])
        self.assertEqual(site.requests, [])
        with MockSite("vulnerable") as site:
            lines, total = scan.Scan(context.Context(demo_app("vulnerable")), site.base_url, specs=specs(),
                                     accounts=accounts("paid")).plan(["p11"])
        self.assertEqual(total, 0)
        self.assertIn("skipped: needs a free and a paid test account", lines[0])

    def test_plan_names_where_ids_come_from(self):
        with MockSite("vulnerable") as site:
            lines, total = scan.Scan(context.Context(demo_app("vulnerable")), site.base_url, specs=specs(),
                                     accounts=accounts("free", "paid")).plan(["p11"])
        self.assertIn("GET /api/reports/[id]: ids from GET /api/reports", lines[0])
        self.assertIn("GET /api/billing/subscriptions/[id] not tried", lines[0])
        self.assertEqual(total, 2 * 6 + 8)

    def test_a_list_that_serves_the_free_account_is_no_pw004(self):
        """The per-id route serving the free account is a PW-004 finding only when its list route refuses it."""
        files = {"package.json": '{"dependencies": {"next": "14.2.0"}}\n', "app/api/notes/route.ts": NEXT_ROUTE,
                 "app/api/notes/[id]/route.ts": NEXT_ROUTE}
        routes = {"/api/notes": lambda user, query: (200, {"notes": [{"id": "n-1", "title": "Plan"}]}),
                  "/api/notes/n-1": lambda user, query: (200, {"note": {"id": "n-1", "title": "Plan"}})}
        with TempProject(files) as root, MockSite("vulnerable", routes=routes) as site:
            fragment = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                                 accounts=accounts("free", "paid")).run(["p11"])
        found = results(fragment)
        self.assertEqual(found["PW-004"]["outcome"], "could_not_check")
        self.assertIn("no per-id route whose list route refuses the free account", found["PW-004"]["reason"])

    def test_a_locked_teaser_is_the_gate_working(self):
        """A per-id route that gives the free account a locked teaser, and the paid one the record, is no PW-004."""
        files = {"package.json": '{"dependencies": {"next": "14.2.0"}}\n', "app/api/notes/route.ts": NEXT_ROUTE,
                 "app/api/notes/[id]/route.ts": NEXT_ROUTE}

        def listing(user, _query):
            return (200, {"notes": [{"id": "n-1"}]}) if user["plan"] == "pro" else (403, {"error": "pro_required"})

        def note(user, _query):
            if user["plan"] == "pro":
                return 200, {"note": {"id": "n-1", "title": "Plan", "body": "Full text"}}
            return 200, {"note": {"id": "n-1", "title": "Plan", "locked": True, "upgrade_url": "/pricing"}}
        with TempProject(files) as root, MockSite("vulnerable", routes={"/api/notes": listing,
                                                                        "/api/notes/n-1": note}) as site:
            fragment = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                                 accounts=accounts("free", "paid")).run(["p11"])
        found = results(fragment)
        self.assertEqual(found["PW-004"]["outcome"], "passed")
        self.assertIn("kept the paid content from it too", found["PW-004"]["reason"])
        lead = fragment["meta"]["leads"][0]
        self.assertEqual((lead["same"], lead["paid_only"], lead["end"]), (["note.id", "note.title"], ["note.body"], 11))

    def test_budget_stop(self):
        fragment, site = run_scan("vulnerable", budget=3)
        found = results(fragment)
        self.assertIn("budget of 3", found["PW-001"]["reason"])
        self.assertEqual(found["PW-004"]["outcome"], "could_not_check")
        self.assertEqual(len(site.requests), 3)

    def test_probes_share_answers(self):
        fragment, site = run_scan("fixed", names=("p05", "p11"))
        insights = [signed for _method, path, signed, _origin in site.requests if path == "/api/insights"]
        self.assertEqual(sorted(insights), [False, False, True, True])    # visitor twice, free (once), paid
        self.assertEqual(fragment["meta"]["probes"], ["P-05", "P-11"])
        self.assertTrue(all(event["id"].startswith("scan:") for event in fragment["meta"]["activity"]))


def code_finding(check_id, path, line, snippet="x", key=None):
    spec = specs()[check_id]
    loc = finding.location("file", path, line, snippet, line)
    return finding.make_finding(spec, [loc], "code" if "code" in spec["kinds"] else "reasoning", key=key or path)


def probe_with(check_id, path=None, line=1, severity=None, confidence="high"):
    spec = specs()[check_id]
    live = finding.location("http", "GET /x as the free account", 2, "HTTP 200\nkeys: a", 1)
    locations = ([finding.location("file", path, line, "x", line)] if path else []) + [live]
    steps = [trace.step("request", "It answered", live, verdict="unsafe", event="scan:1"), trace.step("impact", "Bad")]
    return finding.make_finding(spec, locations, "probe", key="%s:%d" % (path, line), confirmed_live=True,
                                trace_steps=steps, severity=severity or spec["severity"], confidence=confidence)


def lead(path, same, event="scan:1", line=1, end=20):
    return {"check_id": "PW-001", "route": "GET /api/x", "path": "/api/x", "file": path, "line": line, "end": end,
            "same": same,
            "paid_only": [], "event": event,
            "evidence": finding.location("http", "GET /api/x as the free account", 2, "HTTP 200\nthe same", 1)}


class FoldTest(unittest.TestCase):
    def test_probe_joins_the_finding_in_its_route(self):
        first, second = code_finding("PW-004", "a/route.ts", 3), code_finding("PW-004", "b/route.ts", 4)
        out = merge.attach_live([first, second, probe_with("PW-004", "b/route.ts")], {("b/route.ts", 1): 9})
        self.assertEqual(len(out), 2)
        joined = next(item for item in out if item["files"][0]["path"] == "b/route.ts")
        self.assertTrue(joined["confirmed_live"])
        self.assertEqual(joined["confidence"], "high")
        self.assertEqual([loc["source"] for loc in joined["files"]], ["file", "http"])
        self.assertFalse(next(item for item in out if item is not joined)["confirmed_live"])

    def test_two_routes_in_one_file(self):
        reports = code_finding("PW-011", "api/main.py", 12, key="reports")
        users = code_finding("PW-011", "api/main.py", 30, key="users")
        spans = {("api/main.py", 10): 24, ("api/main.py", 25): 40}
        out = merge.attach_live([reports, users, probe_with("PW-011", "api/main.py", line=25)], spans)
        self.assertEqual([(item["files"][0]["line"], item["confirmed_live"]) for item in out],
                         [(12, False), (30, True)])
        out = merge.attach_live([reports, probe_with("PW-011", "api/main.py", line=25)], spans)
        self.assertEqual([item["kind"] for item in out], ["code", "probe"])

    def test_the_worse_severity_and_an_honest_confidence(self):
        item = code_finding("PW-004", "a/route.ts", 3)
        probe = probe_with("PW-004", "a/route.ts", line=3, severity="critical", confidence="medium")
        out = merge.attach_live([item, probe], {("a/route.ts", 3): 9})
        self.assertEqual((out[0]["severity"], out[0]["confidence"]), ("critical", "medium"))

    def test_probe_with_no_partner_stays(self):
        out = merge.attach_live([code_finding("PW-004", "a/route.ts", 3), probe_with("PW-004", "c/route.ts")])
        self.assertEqual([item["kind"] for item in out], ["code", "probe"])
        self.assertFalse(out[0]["confirmed_live"])
        out = merge.attach_live([code_finding("PW-004", "a/route.ts", 3), code_finding("PW-004", "b/route.ts", 3),
                                 probe_with("PW-004")])
        self.assertEqual([item["kind"] for item in out], ["code", "code", "probe"])
        out = merge.attach_live([code_finding("PW-004", "a/route.ts", 3), probe_with("PW-004")])
        self.assertEqual([item["kind"] for item in out], ["code", "probe"])     # a lone code finding is no partner
        self.assertFalse(out[0]["confirmed_live"])

    def test_leads_confirm_the_field_they_saw(self):
        item = code_finding("PW-001", "app/api/x/route.ts", 5, "  forecast: latest.body,")
        out = merge.confirm_by_leads([item], [lead("app/api/x/route.ts", ["forecast", "headline"])])
        self.assertTrue(out[0]["confirmed_live"])
        self.assertFalse(item["confirmed_live"])
        step = [step for step in out[0]["trace"] if step["kind"] == "request"][0]
        self.assertEqual(step["text"], "As the free account, /api/x answered with forecast, the same as the paid "
                                       "account got")
        self.assertEqual(step["event"], "scan:1")
        for leads in ([lead("app/api/y/route.ts", ["forecast"])], [lead("app/api/x/route.ts", ["headline"])],
                      [lead("app/api/x/route.ts", ["reports[].id"])], []):
            self.assertFalse(merge.confirm_by_leads([item], leads)[0]["confirmed_live"], leads)

    def test_a_lead_confirms_only_code_in_its_route(self):
        """Two routes in one file: the lead from GET /me names status, the finding is about /forecast."""
        item = code_finding("PW-001", "server/api.js", 30, "  res.json({ status, forecast });")
        me = lead("server/api.js", ["status"], line=10, end=14)
        self.assertFalse(merge.confirm_by_leads([item], [me])[0]["confirmed_live"])
        forecast = lead("server/api.js", ["status"], line=25, end=40)
        self.assertTrue(merge.confirm_by_leads([item], [forecast])[0]["confirmed_live"])
        named_in_the_title_only = code_finding("PW-001", "server/api.js", 30, "  res.json(data);")
        self.assertFalse(merge.confirm_by_leads([named_in_the_title_only], [forecast])[0]["confirmed_live"])

    def test_only_the_lit_line_is_searched(self):
        spec = specs()["PW-001"]
        loc = finding.location("file", "app/api/x/route.ts", 2, "headline: h,\n  forecast: f,\n", 1)
        item = finding.make_finding(spec, [loc], "reasoning", key="k", title="Premium data sent",
                                    actually="The server sends it.")
        self.assertTrue(merge.confirm_by_leads([item], [lead("app/api/x/route.ts", ["forecast"])])[0]["confirmed_live"])
        out = merge.confirm_by_leads([item], [lead("app/api/x/route.ts", ["headline"])])
        self.assertFalse(out[0]["confirmed_live"])


class PipelineTest(unittest.TestCase):
    def report(self, mode):
        app = demo_app(mode)
        fragments = render_demo.fragments_for(mode, app, specs(), with_scan=False)
        fragments.append(run_scan(mode, names=("p05", "p11"))[0])
        return merge.merge(fragments, specs(), "Acme Insights", DATE)

    def test_vulnerable_demo_confirms_paywall_findings(self):
        report = self.report("vulnerable")
        live = {item["check_id"]: item for item in report["findings"] if item["confirmed_live"]}
        self.assertEqual(sorted(live), ["AUTH-002", "PW-001", "PW-004"])
        self.assertEqual(live["PW-001"]["kind"], "reasoning")
        self.assertEqual(live["PW-004"]["kind"], "code")
        self.assertFalse(any(item["kind"] == "probe" for item in report["findings"]))
        ids = [event["id"] for event in report["run"]["activity"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("P-11", report["run"]["probes"])
        self.assertFalse("paid-token" in json.dumps(report))

    def test_fixed_demo_stays_clean(self):
        report = self.report("fixed")
        self.assertEqual(report["findings"], [])
        coverage = {row["id"]: row for row in report["coverage"]["checks"]}
        self.assertEqual(coverage["PW-004"]["outcome"], "passed")
        self.assertEqual(coverage["AUTH-008"]["outcome"], "passed")


class RedactedFragmentTest(unittest.TestCase):
    def test_a_secret_the_target_sent_as_a_key_is_redacted_in_the_fragment(self):
        """The fragment probe.py writes is a file the tool makes: a key of the target's answers (P-11's leads name the
        fields both accounts got) is redacted there, not only once merge.py reads it."""
        import plant
        stripe = plant.PLANTS["__PLANT_STRIPE_SECRET__"]
        files = {"package.json": '{"dependencies": {"next": "14.2.0"}}\n', "app/api/keys/route.ts": NEXT_ROUTE}
        routes = {"/api/keys": lambda user, _query: (401, {}) if user is None else (200, {stripe: {"active": True}})}
        with TempProject(files) as root, MockSite("fixed", routes=routes) as site:
            fragment = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                                 accounts=accounts("free", "paid")).run(["p11"])
        self.assertTrue(fragment["meta"].get("leads"), "the positive control: the field was a lead")
        self.assertFalse(stripe in json.dumps(fragment), "the key reached the fragment")
        self.assertIn("sk_live_\u2026" + stripe[-4:] + ".active", fragment["meta"]["leads"][0]["same"])


if __name__ == "__main__":
    unittest.main()
