import unittest

import _path  # noqa: F401
from fixtures import TempProject, demo_app, demo_snapshots, specs
from lib import context, probing, scan, scan_redirects, scan_routes
from mock_site import MockSite
import merge
import run_checks

CALLBACK = "app/auth/callback/route.ts"


def run_p09(mode, allow=("/auth/callback",), **kwargs):
    """P-09 on a demo twin. Its sign-in callback calls Supabase's exchangeCodeForSession, which the scan cannot show
    only reads, so it is asked only when named, as the demo names it after reading its code."""
    with MockSite(mode, **kwargs) as site:
        run = scan.Scan(context.Context(demo_app(mode)), site.base_url, specs=specs(), allow_unresolved=allow)
        fragment = run.run(["p09"])
    return {result["id"]: result for result in fragment["checks"]}, fragment, site


class Answer:
    def __init__(self, status, location=None):
        self.status = status
        self.headers = {"location": location} if location is not None else {}


class RuleTest(unittest.TestCase):
    def test_targets_go_from_plain_to_clever(self):
        self.assertEqual(scan_redirects.targets("app.example"), [
            "//stillopen.invalid/", "/\\stillopen.invalid/", "https://stillopen.invalid/",
            "https://app.example.stillopen.invalid/"])

    def test_elsewhere(self):
        client = probing.Client("https://app.example")
        where = scan_redirects.elsewhere
        target = scan_redirects.TARGET_HOST
        for location in ("//stillopen.invalid/", "/\\stillopen.invalid/", "https://stillopen.invalid/x",
                         "///stillopen.invalid/", "/\\/stillopen.invalid/", "\t//stillopen.invalid/",
                         "//still\nopen.invalid/", "https:///stillopen.invalid/"):
            self.assertEqual(where(client, "/cb?next=x", Answer(302, location)), target, repr(location))
        self.assertEqual(where(client, "/cb?next=x", Answer(302, "https://app.example.stillopen.invalid/")),
                         "app.example.stillopen.invalid")
        self.assertIsNone(where(client, "/cb?next=x", Answer(302, "/dashboard")))
        self.assertIsNone(where(client, "/cb?next=x", Answer(302, "https://APP.example/home")))
        self.assertIsNone(where(client, "/cb?next=x", Answer(200, "//stillopen.invalid/")))
        self.assertIsNone(where(client, "/cb?next=x", Answer(302)))

    def test_only_the_probes_own_host_counts(self):
        """Found in review: a login route that sends everyone to its sign-in provider, or a site that sends
        visitors to its canonical host, was reported as an open redirect."""
        client = probing.Client("https://app.example")
        for location in ("https://tenant.auth0.example/authorize?client_id=x", "https://www.app.example/login",
                         "//evil.example/", "https://stillopen.invalid.evil.example/"):
            self.assertIsNone(scan_redirects.elsewhere(client, "/login?next=x", Answer(302, location)), location)

    def test_a_stopped_run_does_not_pass(self):
        files = {"app/go/route.ts": 'export async function GET(req) {\n  const u = new URL(req.url);\n'
                                    '  return Response.redirect(u.searchParams.get("next") || "/");\n}\n'}
        with TempProject(files) as root, MockSite("fixed", routes={"/go": lambda user, query: (500, "")}) as site:
            result = scan.Scan(context.Context(root), site.base_url, specs=specs()).run(["p09"])["checks"][0]
        self.assertEqual((result["outcome"], result["reason"].split(":")[0]),
                         ("could_not_check", "P-09 stopped after 1 request to 1 route"))

    def test_the_parameters_a_route_reads(self):
        files = {"app/a/route.ts": 'export async function GET(req) {\n  const u = new URL(req.url);\n'
                                   '  const to = u.searchParams.get("returnTo") || "/";\n  const id = u.searchParams.get("id");\n'
                                   '  return Response.redirect(to);\n}\n',
                 "server.js": 'const express = require("express");\nconst app = express();\n'
                              'app.get("/go", (req, res) => res.redirect(req.query.url || req.query.next));\n'}
        with TempProject(files) as root:
            ctx = context.Context(root)
            found = {route.path: scan_redirects.redirect_params(ctx, route) for route in scan_routes.routes(ctx)}
        self.assertEqual(found, {"/a": ["returnTo"], "/go": ["next"]})


class P09Test(unittest.TestCase):
    def test_vulnerable_twin(self):
        found, fragment, site = run_p09("vulnerable")
        self.assertEqual([request[:3] for request in site.requests],
                         [("GET", "/auth/callback?next=%2F%2Fstillopen.invalid%2F", False)])
        made = found["AUTH-003"]["findings"][0]
        self.assertEqual(made["title"], "GET /auth/callback redirects to any site its next parameter names (confirmed "
                                        "live)")
        self.assertEqual(made["actually"], "GET /auth/callback answered next=//stillopen.invalid/ with a redirect "
                                           "to stillopen.invalid.")
        self.assertEqual([(loc["path"], loc["line"]) for loc in made["files"]],
                         [(CALLBACK, 5), ("GET /auth/callback?next=%2F%2Fstillopen.invalid%2F signed out", 2)])
        self.assertEqual(fragment["meta"]["probes"], ["P-09"])

    def test_fixed_twin(self):
        found, _fragment, site = run_p09("fixed")
        self.assertEqual(found["AUTH-003"]["outcome"], "passed")
        self.assertTrue(found["AUTH-003"]["reason"].startswith("P-09 asked 1 route 4 times; none sent a visitor to "
                                                               "another site."))
        self.assertEqual(len(site.requests), 4)
        self.assertIn("/auth/callback?next=https%3A%2F%2F127.0.0.1.stillopen.invalid%2F", site.requests[-1][1])

    def test_the_live_finding_joins_the_code(self):
        code = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"), specs=specs())
        _found, live, _site = run_p09("vulnerable")
        report = merge.merge([code, live], specs(), "Demo", "2026-12-06")
        made = [item for item in report["findings"] if item["check_id"] == "AUTH-003"]
        self.assertEqual(len(made), 1)
        self.assertTrue(made[0]["confirmed_live"])
        self.assertEqual(made[0]["files"][0]["path"], CALLBACK)

    def test_an_unresolved_callback_is_asked_only_when_named(self):
        found, _fragment, site = run_p09("vulnerable", allow=())
        self.assertEqual(site.requests, [])
        self.assertEqual(found["AUTH-003"]["outcome"], "could_not_check")
        self.assertIn("GET /auth/callback not asked: its code could not be followed to the end to show it only reads "
                      "(it calls supabase.auth.exchangeCodeForSession, a method of an object from @supabase/supabase-js that is not known to only read)",
                      found["AUTH-003"]["reason"])

    def test_no_route_to_ask(self):
        with TempProject({"app/api/a/route.ts": "export async function GET() { return Response.json({}); }\n"}) as root:
            run = scan.Scan(context.Context(root), "http://127.0.0.1:9", specs=specs())
            self.assertEqual(run.plan(["p09"])[1], 0)
            result = run.run(["p09"])["checks"][0]
        self.assertEqual((result["outcome"], result["reason"]),
                         ("could_not_check", "P-09 found no route whose code reads a redirect parameter it could fill."))


if __name__ == "__main__":
    unittest.main()
