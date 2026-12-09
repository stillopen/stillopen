import json
import unittest

import _path  # noqa: F401
from checks import ab_002
from fixtures import TempProject, demo_app, demo_snapshots, specs
from lib import context, probing, scan, scan_limits
from mock_site import TOKENS, MockSite, env_for
import merge
import run_checks

LIMITS = "services/billing/app/limits.py"
FORGED_NAMES = [name for name, _value in scan_limits.FORGED]


def run_p07(mode, accounts=("free",), limiter=None, routes=None, **kwargs):
    with MockSite(mode, routes=routes) as site:
        if limiter is not None:
            site.limit_headers = limiter
        run = scan.Scan(context.Context(demo_app(mode)), site.base_url, specs=specs(),
                        accounts=probing.accounts_from_env(env_for(*accounts)), **kwargs)
        fragment = run.run(["p07"])
    return fragment["checks"][0], fragment, site


def forged(headers):
    return any(headers.get(name) for name in FORGED_NAMES)


class CountsTest(unittest.TestCase):
    def test_every_header_form(self):
        cases = ({"x-ratelimit-remaining": "41"}, {"ratelimit-remaining": "41"}, {"x-rate-limit-remaining": " 41"},
                 {"ratelimit": "limit=100, remaining=41, reset=30"}, {"ratelimit": '"default";r=41;t=30'},
                 {"ratelimit": "default;a=41;w=30"})
        for headers in cases:
            with self.subTest(headers):
                self.assertEqual(scan_limits.remaining(headers), 41)
        self.assertIsNone(scan_limits.remaining({}))
        self.assertIsNone(scan_limits.remaining({"x-ratelimit-limit": "60", "ratelimit-policy": "60;w=60"}))

    def test_a_policy_name_is_not_a_count(self):
        """Found in review: a draft-8 policy name holding ";r=5" was read as the count."""
        self.assertEqual(scan_limits.counts({"ratelimit": '"api;r=5";r=59;t=60'}), {"ratelimit": 59})
        self.assertEqual(scan_limits.counts({"x-ratelimit-remaining": "9", "ratelimit": "default;a=41;w=30"}),
                         {"x-ratelimit-remaining": 9, "ratelimit": 41})

    def test_forged_addresses_are_for_documentation(self):
        self.assertTrue(all("198.51.100." in value for _name, value in scan_limits.FORGED))
        self.assertNotIn("CF-Connecting-IP", FORGED_NAMES)
        self.assertIn("X_Forwarded_For", FORGED_NAMES, "slowapi's get_ipaddr")


class P07Test(unittest.TestCase):
    def test_vulnerable_twin(self):
        result, fragment, site = run_p07("vulnerable")
        self.assertEqual(result["outcome"], "failed")
        made = result["findings"][0]
        self.assertEqual(made["title"], "The rate limit on GET /invoices counts visitors by the X-Forwarded-For header "
                                        "they write (confirmed live)")
        self.assertEqual(made["files"][1]["snippet"], "Plain: 59, then 58\nForged: 59\nPlain: 57\nForged again: 58")
        self.assertEqual((made["files"][0]["path"], made["files"][0]["line"]), (LIMITS, 7))
        self.assertEqual(made["headline"], ab_002.SPOOF_HEADLINE)
        self.assertEqual([request[:3] for request in site.requests], [("GET", "/invoices", True)] * 5)
        self.assertNotIn(TOKENS["free"], json.dumps(fragment))
        self.assertEqual(fragment["meta"]["probes"], ["P-07"])

    def test_fixed_twin(self):
        result, _fragment, site = run_p07("fixed")
        self.assertEqual(result["outcome"], "passed")
        self.assertEqual(result["reason"], "P-07: the rate limit on GET /invoices kept counting the same visitor when "
                                           "X-Forwarded-For, X-Real-IP, X-Client-IP, True-Client-IP, Forwarded and "
                                           "X_Forwarded_For were forged.")
        self.assertEqual(len(site.requests), 2 + len(scan_limits.FORGED))

    def test_counts_that_move_together_are_not_a_finding(self):
        """Found in review: a window that rolled over, or a refilled bucket, read as a fresh count for the header."""
        state = {"n": 0}

        def rollover(headers, address):          # one shared count that starts again after the second request
            state["n"] += 1
            used = state["n"] if state["n"] <= 2 else state["n"] - 2
            return {"X-RateLimit-Remaining": str(60 - used)}
        result, _fragment, _site = run_p07("fixed", limiter=rollover)
        self.assertNotEqual(result["outcome"], "failed")
        self.assertIn("did not keep apart", result["reason"])
        self.assertIn("was not tested with X-Forwarded-For", result["reason"])

    def test_what_cannot_be_judged(self):
        result, _fragment, site = run_p07("vulnerable", accounts=())
        self.assertEqual(result["outcome"], "could_not_check", "signed out, the limiter never counts")
        self.assertIn("GET /invoices sends no rate-limit header", result["reason"])
        self.assertEqual(len(site.requests), 1)
        result, _fragment, _site = run_p07("vulnerable", limiter=lambda headers, address: {"X-RateLimit-Remaining": "60"})
        self.assertIn("GET /invoices did not count the two plain requests one by one", result["reason"])
        result, _fragment, site = run_p07("vulnerable", limiter=lambda headers, address: {"X-RateLimit-Remaining": "5"})
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("has too few requests left in its window (5)", result["reason"])
        self.assertEqual(len(site.requests), 1, "found in review: a small limit was run into")

    def test_a_429_stops_the_route(self):
        state = {"n": 0}

        def invoices(user, query):               # the limit is reached on the first forged request
            state["n"] += 1
            return (429, {"detail": "Rate limit exceeded"}) if state["n"] == 3 else (200, [])
        result, _fragment, site = run_p07("fixed", routes={"/invoices": invoices})
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("GET /invoices answered 429, so P-07 stopped asking it", result["reason"])
        self.assertEqual(len(site.requests), 3)

    def test_every_route_is_judged_before_a_pass(self):
        result, _fragment, _site = run_p07("fixed", limit_routes=["/invoices", "/health"])
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("P-07 judged GET /invoices fully", result["reason"])
        self.assertIn("GET /health sends no rate-limit header", result["reason"])

    def test_forged_answers_without_a_count_are_not_a_pass(self):
        """Found in review: P-07 passed every header though no forged answer carried a count."""
        state = {"n": 0}

        def plain_only(headers, address):
            state["n"] += 1
            return {} if forged(headers) else {"X-RateLimit-Remaining": str(60 - state["n"])}
        result, _fragment, _site = run_p07("fixed", limiter=plain_only)
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("GET /invoices was not tested with X-Forwarded-For, X-Real-IP", result["reason"])

    def test_each_header_family_on_its_own(self):
        """Found in review: a gateway counting per account in one header hid the app's limiter in another."""
        state = {"account": 0, "keys": {}}

        def two_limiters(headers, address):
            state["account"] += 1
            key = (headers.get("X-Forwarded-For") or "").split(",")[0].strip() or address
            state["keys"][key] = state["keys"].get(key, 0) + 1
            return {"X-RateLimit-Remaining": str(1000 - state["account"]),
                    "RateLimit-Remaining": str(60 - state["keys"][key])}
        result, _fragment, _site = run_p07("fixed", limiter=two_limiters)
        self.assertEqual(result["outcome"], "failed")

    def test_the_routes_asked(self):
        run = scan.Scan(context.Context(demo_app("vulnerable")), "http://127.0.0.1:9", specs=specs())
        self.assertEqual([route.path for route, _path in scan_limits.candidates(run)], ["/invoices"])
        self.assertEqual(run.plan(["p07"])[1], 2 + 3 * len(scan_limits.FORGED))
        named = scan.Scan(context.Context(demo_app("vulnerable")), "http://127.0.0.1:9", specs=specs(),
                          limit_routes=["/health", "/api/items/123"])
        self.assertEqual([route.path for route, _path in scan_limits.candidates(named)], ["/health"])
        with TempProject({"app/api/a/route.ts": "export async function GET() { return Response.json({}); }\n"}) as root:
            bare = scan.Scan(context.Context(root), "http://127.0.0.1:9", specs=specs(), limit_routes=["/api/b"])
            self.assertEqual(bare.run(["p07"])["checks"][0]["reason"],
                             "P-07 found no GET route under a rate limit to ask (--limit-route names one). No route "
                             "in the code matches --limit-route /api/b.")

    def test_the_live_finding_joins_the_forwarded_for_code(self):
        code = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"), specs=specs())
        _result, live, _site = run_p07("vulnerable")
        report = merge.merge([code, live], specs(), "Demo", "2026-12-06")
        rows = [item for item in report["findings"] if item["check_id"] == "AB-002"]
        self.assertEqual(sorted((item["files"][0]["path"], item["files"][0]["line"], item["confirmed_live"])
                                for item in rows), [(LIMITS, 7, True), (LIMITS, 11, False)])

    def test_two_findings_on_one_line(self):
        """Found in review: a key anyone can fake and counts kept per worker on one line; the live finding joins the
        one about the same thing."""
        def item(headline):
            return {"headline": headline, "files": [{"source": "file", "path": "limits.py", "line": 4}]}
        live = item(ab_002.SPOOF_HEADLINE)
        workers, spoof = item("Your rate limits are several times looser than you set"), item(ab_002.SPOOF_HEADLINE)
        self.assertIs(merge._partner(live, [workers, spoof], {}), spoof)

    def test_the_code_finding_nearest_the_route(self):
        """Found in review: the live finding carried any forwarding-header finding, not the one by the route."""
        def item(path):
            return {"files": [{"path": path, "line": 3}]}
        api, web = item("services/api/limits.py"), item("apps/web/lib/limit.ts")
        self.assertIs(scan_limits.nearest([web, api], "services/api/routes/items.py"), api)
        self.assertIs(scan_limits.nearest([web, api], "apps/web/app/api/items/route.ts"), web)
        self.assertIsNone(scan_limits.nearest([], "services/api/routes/items.py"))


if __name__ == "__main__":
    unittest.main()
