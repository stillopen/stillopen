"""Stage 5e, decision 1: a refused route is skipped, never the end of a probe.

The HTTP client refuses a request to a route the scan has not shown to only read, and to any path that route's pattern
fits. A probe that walks routes skips the refused one, lists it as not asked with the client's reason, and goes on;
only the budget, a server error and an unreachable target stop a probe. A probe that needs one particular path (the
entry page) says it could not check, with the reason, as before.
"""
import unittest

import _path  # noqa: F401
import cert_fixtures
from fixtures import TempProject, demo_app, specs
from lib import context, probing, scan, scan_routes, viewmodel
from mock_site import APP_CHUNK, CHUNK, PLATFORM_PAGE, MockSite, env_for
import merge

USER_ROUTE = '''import { NextResponse } from "next/server";
const getUser = async (req: Request) => null;     // the project's own helper

export async function GET(req: Request) {
  const user = await getUser(req);
  return NextResponse.json({ user });
}
'''
REDIRECT_ROUTE = '''export async function GET(req: Request) {
  const u = new URL(req.url);
  return Response.redirect(u.searchParams.get("next") || "/");
}
'''
UNFOLLOWED = "not asked: its code could not be followed to the end to show it only reads (it calls sync, imported " \
             "from @acme/sdk, whose code is not in the project)"
SKIPPED = "skipped 1 route the HTTP client refused: GET /api/b not asked: its path fits GET /api/[name], whose code " \
          "could not be followed to the end to show it only reads (it calls sync, imported from @acme/sdk, whose " \
          "code is not in the project)"


def three(route=USER_ROUTE, per_id=False):
    """Three GET routes, /api/a, /api/b and /api/c (each with [id] below it when per_id), in the order probes walk them."""
    tail = "/[id]" if per_id else ""
    return dict({"package.json": '{"dependencies": {"next": "14.2.0"}}\n'},
                **{"app/api/%s%s/route.ts" % (name, tail): route for name in "abc"})


def answers(*paths, body=None):
    """MockSite routes: each path answers a signed-in account with data, and a visitor with 401."""
    def answer(user, _query):
        if user is None:
            return 401, {"error": "Sign in first"}
        return 200, body if body is not None else {"items": [{"title": "Release notes"}], "plan": user["plan"]}
    return {path: answer for path in paths}


def refuse_middle(run, path="/api/b", label="GET /api/[name]"):
    """The client refuses one path for GET and HEAD, as it does a route that reads when a sibling GET route the scan
    may not ask has a pattern that also fits it."""
    for client in [run.site, run.api] + run.previews:
        client.refuse([(scan_routes.pattern(path), label, UNFOLLOWED, ("GET", "HEAD"))])


def asked(site, account=None, method=None):
    """The paths the site was asked, without their query, signed in or not as `account` says, by `method` (None:
    either, any)."""
    return [path.split("?")[0] for sent, path, signed, _origin in site.requests
            if (account is None or signed == account) and (method is None or sent == method)]


def results(fragment):
    return {result["id"]: result for result in fragment["checks"]}


class RefusedIsNoStopTest(unittest.TestCase):
    def test_a_refusal_is_not_a_probe_stop(self):
        self.assertFalse(issubclass(probing.Refused, probing.ProbeStop))
        client = probing.Client("http://127.0.0.1:9")
        client.refuse([(scan_routes.pattern("/api/[name]"), "GET /api/[name]", UNFOLLOWED)])
        with self.assertRaises(probing.Refused) as caught:
            client.fetch("GET", "/api/b?x=1")
        self.assertEqual(str(caught.exception), "GET /api/b not asked: its path fits GET /api/[name], whose code could "
                                                "not be followed to the end to show it only reads (it calls sync, "
                                                "imported from @acme/sdk, whose code is not in the project)")
        with self.assertRaises(probing.Refused) as caught:
            client.fetch("GET", "/api/[name]")
        self.assertEqual(str(caught.exception), "GET /api/[name] " + UNFOLLOWED, "its own path: its own reason")
        self.assertEqual(client.budget.used, 0)


class WalkingProbesTest(unittest.TestCase):
    """A probe walking three routes, the middle one refused, asks the first and the third and lists the second as
    not asked."""

    def scan(self, site, root, **kwargs):
        run = scan.Scan(context.Context(root), site.base_url, specs=specs(), **kwargs)
        refuse_middle(run)
        return run

    def test_p05(self):
        with TempProject(three()) as root, MockSite("fixed", routes=answers("/api/a", "/api/b", "/api/c")) as site:
            fragment = self.scan(site, root).run(["p05"])
        self.assertEqual(sorted(set(asked(site))), ["/api/a", "/api/c"])
        result = results(fragment)["AUTH-008"]
        self.assertEqual(result["outcome"], "passed")
        self.assertIn("2 routes that serve a signed-in user refused a visitor", result["reason"])
        self.assertIn("P-05 " + SKIPPED, result["reason"])
        self.assertNotIn("stopped", result["reason"])

    def test_p11(self):
        with TempProject(three()) as root, MockSite("fixed", routes=answers("/api/a", "/api/b", "/api/c")) as site:
            run = self.scan(site, root, accounts=probing.accounts_from_env(env_for("free", "paid")))
            fragment = run.run(["p11"])
        self.assertEqual(sorted(set(asked(site, True))), ["/api/a", "/api/c"])
        self.assertEqual(len(asked(site, True)), 4, "each route as the free and the paid account")
        pw001 = results(fragment)["PW-001"]
        self.assertIn("P-11 compared the free and paid accounts' answers on 2 routes", pw001["reason"])
        self.assertIn("P-11 " + SKIPPED, pw001["reason"])
        self.assertNotIn("stopped", pw001["reason"])
        self.assertNotIn("stopped", results(fragment)["PW-004"]["reason"])

    def test_p12(self):
        routes = {"/api/%s/n-1" % name: answer for name, answer in
                  answers("a", "b", "c", body={"note": {"id": "n-1", "title": "Note", "body": "text"}}).items()}
        with TempProject(three(per_id=True)) as root, MockSite("fixed", routes=routes) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(), params={"id": "n-1"},
                            accounts=probing.accounts_from_env(env_for("free", "second")))
            refuse_middle(run, "/api/b/[id]", "GET /api/[name]/[id]")
            fragment = run.run(["p12"])
        self.assertEqual(sorted(set(asked(site, True))), ["/api/a/n-1", "/api/c/n-1"])
        result = results(fragment)["PW-011"]
        self.assertIn("GET /api/a/[id], GET /api/c/[id] answered with records", result["reason"])
        self.assertIn("P-12 skipped 1 route the HTTP client refused: GET /api/b/n-1 not asked: its path fits GET "
                      "/api/[name]/[id], whose code", result["reason"])
        self.assertNotIn("stopped", result["reason"])

    def test_p06_origins(self):
        with TempProject(three()) as root, MockSite("fixed", routes=answers("/api/a", "/api/b", "/api/c")) as site:
            fragment = self.scan(site, root).run(["p06"])
        self.assertEqual(sorted(set(path for path in asked(site, method="GET") if path != "/")), ["/api/a", "/api/c"])
        cfg001 = results(fragment)["CFG-001"]
        self.assertEqual(cfg001["outcome"], "passed")
        self.assertIn("P-06: 2 routes refused to share answers", cfg001["reason"])
        self.assertIn("P-06 " + SKIPPED, cfg001["reason"])

    def test_p07(self):
        with TempProject(three()) as root, MockSite("fixed", routes=answers("/api/a", "/api/b", "/api/c")) as site:
            run = self.scan(site, root, limit_routes={"/api/a", "/api/b", "/api/c"})
            fragment = run.run(["p07"])
        self.assertEqual(asked(site), ["/api/a", "/api/c"])
        result = results(fragment)["AB-002"]
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("GET /api/a sends no rate-limit header; GET /api/c sends no rate-limit header", result["reason"])
        self.assertIn("P-07 " + SKIPPED, result["reason"])
        self.assertNotIn("stopped", result["reason"])

    def test_p09(self):
        with TempProject(three(REDIRECT_ROUTE)) as root, MockSite("fixed") as site:
            fragment = self.scan(site, root).run(["p09"])
        self.assertEqual(sorted(set(asked(site))), ["/api/a", "/api/c"])
        result = results(fragment)["AUTH-003"]
        self.assertEqual(result["outcome"], "passed")
        self.assertIn("P-09 asked 2 routes 8 times", result["reason"])
        self.assertIn("P-09 " + SKIPPED, result["reason"])


class FixedPathsTest(unittest.TestCase):
    """A probe that needs one particular path says it could not check, with the reason; paths it walks are skipped."""

    def test_a_refused_entry_page_could_not_be_checked_and_the_fixed_paths_are_still_asked(self):
        with TempProject(three()) as root, MockSite("fixed") as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs())
            refuse_middle(run, "/", "GET /")
            fragment = run.run(["p04", "p06"])
        found = results(fragment)
        self.assertNotIn("/", asked(site))
        self.assertIn("/api-docs", asked(site), "P-04's fixed paths do not need the entry page")
        for check_id in ("SEC-001", "CFG-002"):
            self.assertEqual(found[check_id]["outcome"], "could_not_check", check_id)
            self.assertIn("GET / not asked: its code could not be followed", found[check_id]["reason"], check_id)

    def test_a_refused_script_is_skipped_and_the_rest_read(self):
        with TempProject(three()) as root, MockSite("vulnerable") as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs())
            refuse_middle(run, APP_CHUNK, "GET /_next/[...path]")
            fragment = run.run(["p04"])
        self.assertIn(CHUNK, asked(site))
        self.assertNotIn(APP_CHUNK, asked(site))
        self.assertIn("/api-docs", asked(site))
        sec001 = results(fragment)["SEC-001"]
        self.assertEqual(sec001["outcome"], "failed", "the script it read holds the planted key")
        self.assertIn("P-04 skipped 1 path the HTTP client refused: GET %s not asked: its path fits GET "
                      "/_next/[...path], whose code" % APP_CHUNK, sec001["reason"])
        self.assertNotIn("stopped", sec001["reason"])

    def test_a_refused_preview_is_not_judged_and_the_next_one_is_asked(self):
        with TempProject(three()) as root, MockSite("vulnerable") as site, MockSite("fixed") as other:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                            preview_urls=[site.base_url + "/__preview", other.base_url + "/__preview"])
            run.previews[0].refuse([(scan_routes.pattern("/"), "GET /", UNFOLLOWED)])
            fragment = run.run(["p10"])
        self.assertEqual(asked(site), [])
        self.assertEqual(asked(other), ["/__preview/"])
        result = results(fragment)["CFG-005"]
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("/__preview GET / " + UNFOLLOWED, result["reason"])
        self.assertIn("sends visitors to vercel.com to sign in", result["reason"])

    def test_a_refused_page_of_another_host_is_not_read(self):
        host = "preview.acme-insights.example"
        with MockSite("vulnerable") as site:
            run = scan.Scan(context.Context(demo_app("vulnerable")), site.base_url, specs=specs(), extra_hosts=[host],
                            resolver_url=site.base_url + "/dns-query",
                            tls_reader=cert_fixtures.demo_reader("vulnerable"), clock=lambda: cert_fixtures.DEMO_NOW,
                            addresses={host: site.base_url + PLATFORM_PAGE})
            run.refused.append((scan_routes.pattern("/"), "GET /", UNFOLLOWED, probing.ALLOWED_METHODS))
            fragment = run.run(["p08"])
        self.assertFalse([path for path in asked(site) if path.startswith(PLATFORM_PAGE)])
        self.assertIn("the page of %s was not read (GET / %s)" % (host, UNFOLLOWED), results(fragment)["MAIL-002"]["reason"])


def lists(*names):
    """MockSite routes: for each name a list route (x1 for a signed-in account, none for the second) and its record."""
    def listing(user, _query):
        if user is None:
            return 401, {"error": "Sign in first"}
        return 200, {"items": [] if user["id"] == "u-second" else [{"id": "x1", "title": "Item"}]}

    def record(user, _query):
        if user is None:
            return 401, {"error": "Sign in first"}
        return 200, {"item": {"id": "x1", "title": "Item", "body": "text"}}
    routes = {}
    for name in names:
        routes.update({"/api/%s" % name: listing, "/api/%s/x1" % name: record})
    return routes


class ListedRoutesTest(unittest.TestCase):
    """P-11 and P-12 ask per-id routes with ids from their list routes: a refused list route, record or lookup is
    skipped, and the routes after it are asked."""

    def test_p11_a_refused_list_route_or_record(self):
        with TempProject(dict(three(), **three(per_id=True))) as root, \
                MockSite("fixed", routes=lists("a", "b", "c")) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                            accounts=probing.accounts_from_env(env_for("free", "paid")))
            refuse_middle(run)
            run.site.refuse([(scan_routes.pattern("/api/c/x1"), "GET /api/c/[key]", UNFOLLOWED, ("GET", "HEAD"))])
            fragment = run.run(["p11"])
        signed = asked(site, True)
        self.assertIn("/api/a/x1", signed)
        self.assertNotIn("/api/b", signed)
        self.assertNotIn("/api/c/x1", signed)
        reason = results(fragment)["PW-001"]["reason"]
        self.assertIn("P-11 skipped 3 routes the HTTP client refused: GET /api/b not asked: its path fits GET "
                      "/api/[name], whose code", reason)
        self.assertIn("GET /api/c/x1 not asked: its path fits GET /api/c/[key], whose code", reason)
        self.assertNotIn("stopped", reason)

    def test_p11_a_refused_list_route_of_a_route_filled_by_param(self):
        files = {"package.json": '{"dependencies": {"next": "14.2.0"}}\n',
                 "app/api/t/[team]/n/route.ts": USER_ROUTE, "app/api/t/[team]/n/[id]/route.ts": USER_ROUTE}
        routes = {"/api/t/t1/n": lists("x")["/api/x"], "/api/t/t1/n/n1": lists("x")["/api/x/x1"]}
        with TempProject(files) as root, MockSite("fixed", routes=routes) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(), params={"team": "t1", "id": "n1"},
                            accounts=probing.accounts_from_env(env_for("free", "paid")))
            refuse_middle(run, "/api/t/t1/n", "GET /api/t/[team]/[name]")
            fragment = run.run(["p11"])
        self.assertEqual(sorted(set(asked(site, True))), ["/api/t/t1/n/n1"])
        self.assertIn("P-11 skipped 1 route the HTTP client refused: GET /api/t/t1/n not asked: its path fits GET "
                      "/api/t/[team]/[name], whose code", results(fragment)["PW-001"]["reason"])

    def test_p12_a_refused_list_route_and_lookup(self):
        files = dict(three(), **three(per_id=True))
        files["app/api/w/[id]/route.ts"] = USER_ROUTE      # no list route: its ids are looked up in other answers
        with TempProject(files) as root, MockSite("fixed", routes=lists("a", "b", "c")) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                            accounts=probing.accounts_from_env(env_for("free", "second")))
            refuse_middle(run)
            fragment = run.run(["p12"])
        signed = asked(site, True)
        self.assertIn("/api/a/x1", signed)
        self.assertIn("/api/c/x1", signed)
        self.assertNotIn("/api/b", signed)
        reason = results(fragment)["PW-011"]["reason"]
        self.assertIn("P-12 skipped 2 routes the HTTP client refused: GET /api/b not asked: its path fits GET "
                      "/api/[name], whose code", reason)
        self.assertNotIn("stopped", reason)


class CoverageTest(unittest.TestCase):
    """The report's coverage counts a route a probe skipped as not asked."""

    def test_the_fragment_and_the_report_list_the_skipped_route(self):
        with TempProject(three()) as root, MockSite("fixed", routes=answers("/api/a", "/api/b", "/api/c")) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs())
            refuse_middle(run)
            fragment = run.run(["p05", "p06"])
        routes = fragment["meta"]["routes"]
        self.assertEqual((routes["reads"], routes["asked"]), (3, 2))
        self.assertEqual(routes["refused"], [{
            "path": "/api/b", "file": "app/api/b/route.ts", "line": 4,
            "reason": "GET /api/b not asked: its path fits GET /api/[name], whose code could not be followed to the end "
                      "to show it only reads (it calls sync, imported from @acme/sdk, whose code is not in the "
                      "project)"}])
        report = merge.merge([fragment], specs(), "Acme", "2026-12-09T00:00:00Z")
        self.assertEqual(report["run"]["scan"]["routes"]["refused"], routes["refused"])
        self.assertEqual(report["run"]["scan"]["routes"]["asked"], 2)
        (left,) = [item for item in viewmodel.build(report)["plain"]["not_covered"] if item["kind"] == "routes"]
        self.assertEqual(left["text"], "The live scan left out 1 route whose path fits a route it may not ask.")
        self.assertEqual(left["details"], ["/api/b (app/api/b/route.ts, line 4): GET /api/b not asked: its path fits "
                                           "GET /api/[name], whose code could not be followed to the end to show it "
                                           "only reads (it calls sync, imported from @acme/sdk, whose code is not in "
                                           "the project)."])


if __name__ == "__main__":
    unittest.main()
