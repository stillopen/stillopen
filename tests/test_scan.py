import base64
import contextlib
import io
import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

import _path  # noqa: F401
from fixtures import TempProject, demo_app, specs
from lib import context, jsonio, probing, scan, scan_routes
from mock_site import TOKENS, USERS, MockSite, env_for
import probe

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
LEAKY = {
    "package.json": '{"dependencies": {"next": "14.2.0"}}\n',
    "lib/auth.ts": "export async function getUser(req: Request) { return null; }\n",
    "app/api/team/route.ts": NEXT_ROUTE,
    "app/api/news/route.ts": NEXT_ROUTE,
    "app/api/admin/users/route.ts": NEXT_ROUTE,
}
MEMBERS = [{"id": "u-free", "email": "f@example.com"}, {"id": "u-paid", "email": "p@example.com"}]


def team(user, _query):
    """Every member to a visitor (the leak); the caller's own row to an account."""
    if user is None:
        return 200, {"members": MEMBERS}
    return 200, {"members": [row for row in MEMBERS if row["id"] == user["id"]] or [{"id": user["id"]}]}


def news(_user, _query):
    return 200, {"items": [{"title": "Release notes"}], "generated_at": "2026-12-06T00:00:00Z"}


def admin_users(_user, _query):
    return 200, {"users": MEMBERS}


def broken(_user, _query):
    return 500, {"error": "boom"}


LEAKY_ROUTES = {"/api/team": team, "/api/news": news, "/api/admin/users": admin_users}


def accounts(*names):
    return probing.accounts_from_env(env_for(*names))


class ComparisonTest(unittest.TestCase):
    def test_leaves_shape_and_volatile(self):
        got = scan.leaves({"a": {"b": [1, {"c": None}]}, "d": [], "e": "x"})
        self.assertEqual(got, {"a.b[0]": "1", "a.b[1].c": "null", "d": "[]", "e": '"x"'})
        self.assertEqual(len(scan.leaves({"rows": list(range(50))})), scan.LIST_ITEMS)
        deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": 1}}}}}}}
        self.assertEqual(list(scan.leaves(deep)), ["a.b.c.d.e.f"])
        self.assertEqual(scan.shape("rows[3].items[12].title"), "rows[].items[].title")
        self.assertTrue(scan.volatile("meta.generated_at"))
        self.assertTrue(scan.volatile("rows[0].requestId"))
        self.assertFalse(scan.volatile("rows[0].format"))
        self.assertFalse(scan.volatile("forecast"))
        for name in ("meta.generatedAt", "serverTime", "rows[0].updatedAt", "fetchedAt", "elapsed_ms"):
            self.assertTrue(scan.volatile(name), name)
        self.assertEqual(scan.compare({"generatedAt": "1", "items": [1]}, {"generatedAt": "2", "items": [1]}), ([], []))
        self.assertEqual(scan.compare({"cart_count": 0, "items": [1]}, {"cart_count": 2, "items": [1]}), ([], []))

    def test_compare(self):
        self.assertEqual(scan.compare({"headline": "x"}, {"headline": "x", "forecast": [1]}), ([], []))
        self.assertEqual(scan.compare({"headline": "x", "forecast": [1]}, {"headline": "x"}), (["forecast[]"], []))
        self.assertEqual(scan.compare({"user": "a"}, {"user": "b"}), ([], ["user"]))
        self.assertEqual(scan.compare({"user": None, "plan": ""}, {"user": "b"}), ([], []))
        self.assertEqual(scan.compare({"at": "1", "x": 1}, {"at": "2", "x": 1}), ([], []))
        self.assertEqual(scan.compare({"rows": [{"id": 1}, {"id": 2}]}, {"rows": [{"id": 1}]}), ([], ["rows[].id"]))
        self.assertEqual(scan.compare([1], None), (["[]"], []))

    def test_json_keys_and_holds_data(self):
        self.assertEqual(scan.json_keys({"b": 1, "a": 2}), "a, b")
        self.assertEqual(scan.json_keys([{"id": 1}, {"id": 2}]), "2 items of id")
        self.assertEqual(scan.json_keys("text"), "str")
        self.assertTrue(scan.holds_data({"plan": "free"}))
        self.assertTrue(scan.holds_data([{"id": 1}]))
        self.assertFalse(scan.holds_data([0, None]))
        self.assertFalse(scan.holds_data({"data": None, "errors": [{"message": "boom"}]}))
        self.assertFalse(scan.holds_data({"count": 0, "success": True}))
        self.assertFalse(scan.holds_data({"error": "Sign in first"}))
        self.assertFalse(scan.holds_data({"detail": "Not authenticated", "ok": False}))
        self.assertFalse(scan.holds_data([]))
        self.assertFalse(scan.holds_data(None))


class RouteListTest(unittest.TestCase):
    def test_segment_params(self):
        for segment, name in (("[id]", "id"), ("[...slug]", "slug"), ("[[...slug]]", "slug"), ("{id}", "id"),
                              ("{id:int}", "id"), (":id", "id"), (":id?", "id"), ("reports", None), ("[", None)):
            self.assertEqual(scan_routes.segment_param(segment), name, segment)

    def test_fill_and_singular(self):
        route = scan_routes.Route("/api/teams/{team_id}/members/:id", "x.py", 1, "py", True, False)
        self.assertEqual(route.params, ["team_id", "id"])
        self.assertEqual(route.fill({"team_id": "t1", "id": "m2"}), "/api/teams/t1/members/m2")
        self.assertIsNone(route.fill({"team_id": "t1"}))
        self.assertIsNone(route.fill({"team_id": "t1", "id": ""}))
        self.assertEqual(route.last_param, "id")
        self.assertEqual(route.label, "GET /api/teams/{team_id}/members/:id")
        self.assertEqual([scan_routes.singular(word) for word in ("subscriptions", "categories", "access", "data")],
                         ["subscription", "category", "access", "data"])

    def test_demo_routes(self):
        found = {route.path: route for route in scan_routes.routes(context.Context(demo_app("vulnerable")))}
        self.assertEqual(found["/api/reports/[id]"].parent, found["/api/reports"])
        self.assertIsNone(found["/api/billing/subscriptions/[id]"].parent)
        self.assertTrue(found["/api/admin/reports"].admin)
        self.assertEqual(found["/invoices"].language, "py")
        self.assertTrue(found["/invoices"].serves_user)
        self.assertFalse(found["/health"].serves_user)
        self.assertNotIn("/api/admin/refunds", found)    # POST only
        self.assertEqual(list(found), sorted(found))


MIXED = {
    "app/api/account/route.ts": 'export async function GET() { const user = await getUser(); '
                                'return Response.json({source: "next"}); }\nasync function getUser() { return null; }\n',
    "service.py": 'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/api/account")\nasync def account():\n'
                  ' return {"source": "fastapi"}\n',
}


class RouteIdentityTest(unittest.TestCase):
    """A route is its origin, method and path, and so is an answer the scan keeps (stage 5d, decision 5)."""

    def test_the_same_path_on_two_targets_is_two_routes(self):
        """The review's reproduction: discovery kept only the JavaScript route of a path FastAPI serves too."""
        with TempProject(MIXED) as root:
            ctx = context.Context(root)
            found = [(route.language, route.path, route.key) for route in scan_routes.routes(ctx)]
            merged = [(route.language, route.path) for route in scan_routes.routes(ctx, apart=False)]
        self.assertEqual(found, [("py", "/api/account", ("api", "GET", "/api/account")),
                                 ("js", "/api/account", ("site", "GET", "/api/account"))])
        self.assertEqual(merged, [("js", "/api/account")], "one address: one route")

    def test_each_is_asked_on_its_own_host(self):
        with TempProject(MIXED) as root, MockSite("vulnerable") as site, MockSite("vulnerable") as api:
            run = scan.Scan(context.Context(root), site.base_url, api.base_url, specs=specs())
            self.assertEqual([(route.target, route.path) for route in run.routes],
                             [("api", "/api/account"), ("site", "/api/account")])
            run.run(["p06"])
            alone = scan.Scan(context.Context(root), site.base_url, specs=specs())
            self.assertEqual(len(alone.routes), 1)
        self.assertIn("/api/account", [path for _m, path, _s, _o in site.requests])
        self.assertIn("/api/account", [path for _m, path, _s, _o in api.requests])

    def test_a_list_route_is_on_the_same_target(self):
        files = {"app/api/items/route.ts": "export async function GET() { return Response.json({ items: [] }); }",
                 "service.py": 'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/api/items/{id}")\n'
                               'async def item(id: str):\n return {}\n'}
        with TempProject(files) as root:
            ctx = context.Context(root)
            self.assertIsNone(next(r for r in scan_routes.routes(ctx) if r.last_param).parent)
            self.assertIsNotNone(next(r for r in scan_routes.routes(ctx, apart=False) if r.last_param).parent)

    def test_a_refusal_is_its_origin_s(self):
        """The review of stage 5d: a writing FastAPI route refused the site's route at the same path, which stopped
        P-05. With the API apart each client refuses its own routes; on one address, both."""
        files = {"app/api/account/route.ts": 'import { getUser } from "@/lib/auth";\n'
                                             "export async function GET(req: Request) {\n"
                                             "  const user = await getUser(req);\n  return Response.json({ user });\n}\n",
                 "lib/auth.ts": "export async function getUser(req: Request) { return null; }\n",
                 "service.py": "from fastapi import FastAPI\napp = FastAPI()\n\n\n@app.get('/api/account')\n"
                               "async def account():\n    session.add(Visit())\n    session.commit()\n"
                               "    return {}\n"}
        with TempProject(files) as root:
            run = scan.Scan(context.Context(root), "https://site.example", "https://api.example", specs=specs())
            self.assertEqual([(route.target, route.path) for route in run.routes], [("site", "/api/account")])
            self.assertIsNone(run.site.refusal("/api/account"))
            self.assertEqual(run.api.refusal("/api/account"), "GET /api/account")

            def fetch(method, path, **kwargs):
                return probing.Response(method, path, "https://site.example" + path, 401, {}, b"{}", "scan:1", None)
            run.site.fetch = fetch
            result = scan.p05(run)[0]
            self.assertEqual(result["outcome"], "passed", result["reason"])
            together = scan.Scan(context.Context(root), "https://site.example", specs=specs())
            self.assertEqual(together.site.refusal("/api/account"), "GET /api/account", "one address: refused")

    def test_two_origins_never_share_an_answer(self):
        """The review's reproduction: the API's answer for a path was the site's cached one, and the API was never
        asked."""
        with TempProject({}) as root:
            run = scan.Scan(context.Context(root), "https://site.example", "https://api.example", specs=specs())
            run.site.fetch = mock.Mock(return_value="SITE_RESPONSE")
            run.api.fetch = mock.Mock(return_value="API_RESPONSE")
            js, py = scan_routes.Route("/x", "a.ts", 1, "js", True, False), scan_routes.Route("/x", "b.py", 1, "py",
                                                                                            True, False)
            first = run.ask(js, "/api/account", probing.NOBODY, "AUTH-008")
            second = run.ask(py, "/api/account", probing.NOBODY, "AUTH-008")
            self.assertEqual((first, second), ("SITE_RESPONSE", "API_RESPONSE"))
            self.assertEqual((run.site.fetch.call_count, run.api.fetch.call_count), (1, 1))
            run.ask(js, "/api/account", probing.NOBODY, "AUTH-008")
            self.assertEqual(run.site.fetch.call_count, 1, "the control: one origin's answer is kept")
            run.ask(js, "/api/account?page=2", probing.NOBODY, "AUTH-008")
            run.ask(js, "/api/account", probing.Account("free"), "AUTH-008")
            run.ask(js, "/api/account", probing.NOBODY, "AUTH-008", repeat=1)
            self.assertEqual(run.site.fetch.call_count, 4, "a query, an account and a repeat are each asked")
            self.assertEqual(sorted({key[0] for key in run.answers}), ["https://api.example", "https://site.example"])
        with TempProject({}) as root:
            prefixed = scan.Scan(context.Context(root), "https://site.example/app", "https://site.example/api",
                                 specs=specs())
            self.assertNotEqual(prefixed.site.base, prefixed.api.base, "the base path is part of the origin")


class P05Test(unittest.TestCase):
    def scan(self, site, root, **kwargs):
        kwargs.setdefault("specs", specs())
        return scan.Scan(context.Context(root), site.base_url, **kwargs)

    def test_demo_twins_pass(self):
        for mode in ("vulnerable", "fixed"):
            with MockSite(mode) as site:
                fragment = self.scan(site, demo_app(mode), accounts=accounts("free", "paid", "second"),
                                     params={"id": "r-1"}).run(["p05"])
            result = fragment["checks"][0]
            self.assertEqual((result["id"], result["outcome"]), ("AUTH-008", "passed"), mode)
            self.assertIn("8 routes that serve a signed-in user refused", result["reason"])
            asked = [(method, path, signed) for method, path, signed, _origin in site.requests]
            self.assertIn(("GET", "/api/dashboard", False), asked)
            self.assertIn(("GET", "/invoices", False), asked)
            if mode == "fixed":
                self.assertIn("1 route gave a visitor no more than the free account gets", result["reason"])
                self.assertIn(("GET", "/api/insights", True), asked)
            self.assertEqual({method for method, _path, _signed in asked}, {"GET"})
            self.assertEqual(fragment["meta"]["probes"], ["P-05"])
            self.assertEqual(fragment["meta"]["requests"], len(site.requests))

    def test_visitor_gets_more_than_an_account(self):
        with TempProject(LEAKY) as root, MockSite("vulnerable", routes=LEAKY_ROUTES) as site:
            fragment = self.scan(site, root, accounts=accounts("free")).run(["p05"])
        result = fragment["checks"][0]
        self.assertEqual(result["outcome"], "failed")
        by_key = {made["title"].split(" answers")[0]: made for made in result["findings"]}
        self.assertEqual(sorted(by_key), ["GET /api/admin/users", "GET /api/team"])
        made = by_key["GET /api/team"]
        self.assertEqual((made["kind"], made["severity"], made["confidence"]), ("probe", "high", "medium"))
        self.assertEqual((made["confirmed_live"], made["observed_live"]), (False, True),
                         "a token that names no user leaves the difference unproven")
        self.assertIn("other values in members[].email, members[].id", made["actually"])
        self.assertEqual([step["kind"] for step in made["trace"]], ["entry", "request", "request", "impact"])
        self.assertEqual([loc["source"] for loc in made["files"]], ["file", "http", "http"])
        self.assertIn("signed out", made["files"][1]["path"])
        self.assertIn("as the free account", made["files"][2]["path"])
        self.assertEqual(made["files"][0]["path"], "app/api/team/route.ts")
        self.assertIn("app/api/team/route.ts line", made["fix_prompt"])
        admin = by_key["GET /api/admin/users"]
        self.assertEqual((admin["severity"], admin["confidence"], admin["confirmed_live"]), ("critical", "medium",
                                                                                            False))
        self.assertEqual(len(admin["trace"]), 3)
        evidence = json.dumps(fragment)
        self.assertFalse("f@example.com" in evidence)
        self.assertFalse("free-token" in evidence)

    def test_visitor_gets_fields_an_account_does_not(self):
        def report(user, _query):
            return 200, {"title": "Q1"} if user else {"title": "Q1", "draft_notes": "internal"}

        files = {"package.json": LEAKY["package.json"], "app/api/report/route.ts": NEXT_ROUTE}
        with TempProject(files) as root, MockSite("vulnerable", routes={"/api/report": report}) as site:
            made = self.scan(site, root, accounts=accounts("second")).run(["p05"])["checks"][0]["findings"][0]
        self.assertEqual((made["confidence"], made["observed_live"], made["confirmed_live"]), ("medium", True, False))
        self.assertIn("fields the second account does not get (draft_notes)", made["actually"])

    def test_without_an_account_any_data_is_reported(self):
        with TempProject(LEAKY) as root, MockSite("vulnerable", routes=LEAKY_ROUTES) as site:
            run = self.scan(site, root)
            lines, total = run.plan(["p05"])
            result = run.run(["p05"])["checks"][0]
        self.assertEqual(total, 3)
        self.assertIn("no test account to compare answers with", lines[0])
        by_key = {made["title"].split(" answers")[0]: made for made in result["findings"]}
        self.assertEqual(len(by_key), 3)
        self.assertEqual(by_key["GET /api/news"]["confidence"], "medium")
        self.assertIn("No test account was given", by_key["GET /api/news"]["actually"])
        self.assertEqual(len(site.requests), 3)

    def test_route_and_param_limits(self):
        with MockSite("vulnerable") as site:
            run = self.scan(site, demo_app("vulnerable"), accounts=accounts("free"), only={"/api/reports/[id]"})
            lines, total = run.plan(["p05"])
            self.assertEqual(total, 0)
            self.assertIn("GET /api/reports/[id] not tried: no value for id (give --param id=VALUE)", lines[0])
            result = run.run(["p05"])["checks"][0]
            self.assertEqual(result["outcome"], "could_not_check")
            self.assertEqual(site.requests, [])

    def test_budget_and_server_errors_stop(self):
        with TempProject(LEAKY) as root, MockSite("vulnerable", routes=LEAKY_ROUTES) as site:
            result = self.scan(site, root, accounts=accounts("free"), budget=1, only={"/api/team"}).run(["p05"])
        self.assertEqual(result["checks"][0]["outcome"], "could_not_check")
        self.assertIn("budget of 1", result["checks"][0]["reason"])
        self.assertEqual(len(site.requests), 1)
        with TempProject(LEAKY) as root, MockSite("vulnerable", routes={"/api/admin/users": admin_users,
                                                                         "/api/news": broken}) as site:
            result = self.scan(site, root).run(["p05"])["checks"][0]
        self.assertEqual(result["outcome"], "failed")
        self.assertIn("stopped early: the target answered 500", result["reason"])
        self.assertEqual([path for _m, path, _s, _o in site.requests], ["/api/admin/users", "/api/news"])

    def test_python_routes_go_to_the_api(self):
        with MockSite("vulnerable") as site, MockSite("vulnerable") as api:
            run = scan.Scan(context.Context(demo_app("vulnerable")), site.base_url, api.base_url,
                            accounts=accounts("free"), specs=specs())
            self.assertEqual(run.hosts, ["127.0.0.1"])
            run.run(["p05"])
        self.assertEqual([path for _m, path, _s, _o in api.requests], ["/invoices"])
        self.assertNotIn("/invoices", [path for _m, path, _s, _o in site.requests])

    def test_activity_names_the_account_never_its_token(self):
        with MockSite("fixed") as site:
            fragment = self.scan(site, demo_app("fixed"), accounts=accounts("free")).run(["p05"])
        texts = [event["text"] for event in fragment["meta"]["activity"]]
        self.assertIn("GET /api/insights as the free account answered 200", texts)
        self.assertIn("GET /api/dashboard signed out answered 401", texts)
        dumped = json.dumps(fragment)
        for token in TOKENS.values():
            self.assertFalse(token in dumped, token)
        self.assertFalse("Bearer" in dumped)


def signed_token(**claims):
    """A test account's token as a JWT whose claims name its user, put together here so no token-shaped text is
    committed (test_layout)."""
    part = lambda value: base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")  # noqa: E731
    return ".".join((part({"alg": "HS256", "typ": "JWT"}), part(claims), "c2lnbmF0dXJlLW5vdC1yZWFs"))


SIGNED_FREE = signed_token(sub="u-free", email="f@example.com", role="authenticated")
USERS[SIGNED_FREE] = {"id": "u-free", "plan": "free"}


def signed_free():
    return probing.accounts_from_env({"STILLOPEN_FREE_TOKEN": SIGNED_FREE})


class P05EvidenceTest(unittest.TestCase):
    """What P-05 saw is not what it proved (stage 5d, decision 6)."""

    def test_public_changing_data_is_seen_not_confirmed(self):
        """The review's reproduction: a route serving a random quote, different for the account, was confirmed live
        with medium confidence."""
        source = ("export async function GET() {\n const user = await getUser();\n"
                  " return Response.json({quote: Math.random()});\n}\nasync function getUser() { return null; }\n")
        with TempProject({"app/api/quote/route.ts": source}) as root:
            run = scan.Scan(context.Context(root), "http://127.0.0.1:9", accounts={"free": probing.Account("free")},
                            specs=specs())

            def answer(method, path, account=None, **kwargs):
                value = 1 if account.name == "nobody" else 2
                return probing.Response(method, path, "http://127.0.0.1:9" + path, 200, {},
                                        json.dumps({"quote": value}).encode(), "scan:1", account)
            run.site.fetch = mock.Mock(side_effect=answer)
            result = scan.p05(run)[0]
        made = result["findings"][0]
        self.assertEqual((result["outcome"], made["confidence"], made["confirmed_live"], made["observed_live"]),
                         ("failed", "medium", False, True))
        self.assertIn("(seen live)", made["title"])
        self.assertIn("This was seen, not proven", made["actually"])
        self.assertEqual(run.site.fetch.call_count, 3, "the visitor is asked twice")

    def test_a_value_that_changes_by_itself_is_never_evidence(self):
        draws = iter(range(1, 100))     # from 1: a 0 holds nothing, so it would be no evidence anyway

        def quote(user, _query):
            return 200, {"quote": next(draws), "author": "A"}
        files = {"package.json": LEAKY["package.json"], "app/api/quote/route.ts": NEXT_ROUTE}
        with TempProject(files) as root, MockSite("vulnerable", routes={"/api/quote": quote}) as site:
            result = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                               accounts=accounts("free")).run(["p05"])["checks"][0]
        self.assertEqual(result["outcome"], "passed")
        self.assertIn("1 route gave a visitor no more than the free account gets", result["reason"])

    def test_the_account_s_own_data_confirms_it(self):
        with TempProject(LEAKY) as root, MockSite("vulnerable", routes=LEAKY_ROUTES) as site:
            result = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                               accounts=signed_free()).run(["p05"])["checks"][0]
        by_key = {made["title"].split(" answers")[0]: made for made in result["findings"]}
        team = by_key["GET /api/team"]
        self.assertEqual((team["confidence"], team["confirmed_live"], team["observed_live"]), ("high", True, True))
        self.assertIn("Confirmed: the visitor's answer holds the free account's own user id or email, in "
                      "members[0].", team["actually"])
        self.assertIn("(confirmed live)", team["title"])
        admin = by_key["GET /api/admin/users"]
        self.assertEqual((admin["severity"], admin["confidence"], admin["confirmed_live"]), ("critical", "high", True))
        dumped = json.dumps(result)
        self.assertNotIn("f@example.com", dumped)
        self.assertNotIn(SIGNED_FREE, dumped)

    def p05_with(self, files, routes, token, user_id):
        USERS[token] = {"id": user_id, "plan": "free"}
        with TempProject(dict({"package.json": LEAKY["package.json"]}, **files)) as root, \
                MockSite("vulnerable", routes=routes) as site:
            return scan.Scan(context.Context(root), site.base_url, specs=specs(),
                             accounts=probing.accounts_from_env({"STILLOPEN_FREE_TOKEN": token})).run(["p05"])[
                "checks"][0]

    def test_a_constant_field_proves_nothing(self):
        """The review of stage 5d: on a route AUTH-008 reports, ok: true (the same for everyone) confirmed the leak."""
        route = ('export async function GET(req: Request) {\n  const uid = await getUserId(req);\n'
                 '  return Response.json(await load(uid));\n}\n\nasync function load(uid: unknown) {\n'
                 '  return { uid };\n}\nasync function getUserId(req: Request) { return null; }\n')

        def stats(user, _query):
            return 200, {"ok": True, "seats": 3} if user is None else {"ok": True, "seats": 4}
        made = self.p05_with({"app/api/internal/stats/route.ts": route}, {"/api/internal/stats": stats},
                             signed_token(sub="u-free-2000", email="f2@example.com"), "u-free-2000")["findings"][0]
        self.assertEqual((made["confirmed_live"], made["confidence"]), (False, "medium"))

    def test_a_short_subject_is_matched_by_no_number(self):
        for page in (1, "1"):
            def news(user, _query, page=page):
                return 200, {"page": page, "items": ["a", "b"]} if user is None else {"page": page, "items": ["a"]}
            made = self.p05_with({"app/api/news/route.ts": NEXT_ROUTE}, {"/api/news": news},
                                 signed_token(sub="1", email="one@example.com"), "1")["findings"][0]
            self.assertFalse(made["confirmed_live"], (page, made["actually"]))
        long_id = "4f9c2a1e-8b7d-4c3a-9e2f-1a2b3c4d5e6f"

        def users(user, _query):
            return 200, {"users": [{"id": long_id}]} if user is None else {"users": []}
        made = self.p05_with({"app/api/users/route.ts": NEXT_ROUTE}, {"/api/users": users},
                             signed_token(sub=long_id), long_id)["findings"][0]
        self.assertTrue(made["confirmed_live"], "the control: a subject shaped like a uuid")

    def test_a_reordered_list_does_not_hide_the_account_s_email(self):
        """The review of stage 5d: a list in another order on the second visitor answer made every field of its items
        volatile, the account's own email too, and the leak passed."""
        rows = [{"id": "u-a", "email": "a@example.com"}, {"id": "u-b", "email": "b@example.com"}]
        calls = {"n": 0}

        def team(user, _query):
            if user is None:
                calls["n"] += 1
                return 200, {"members": rows if calls["n"] % 2 else list(reversed(rows))}
            return 200, {"members": [rows[0]]}
        token = signed_token(sub="u-a", email="a@example.com")
        steady = self.p05_with({"app/api/team/route.ts": NEXT_ROUTE}, {"/api/team": lambda user, _q: (
            200, {"members": rows} if user is None else {"members": [rows[0]]})}, token, "u-a")
        self.assertTrue(steady["findings"][0]["confirmed_live"], "the control: the same list in a steady order")
        result = self.p05_with({"app/api/team/route.ts": NEXT_ROUTE}, {"/api/team": team}, token, "u-a")
        self.assertEqual(result["outcome"], "failed", result["reason"])
        self.assertTrue(result["findings"][0]["confirmed_live"])
        self.assertEqual(scan.unsteady({"a": [1, 2]}, {"a": [2, 1]}), set())
        self.assertEqual(scan.unsteady({"a": [1, 2]}, {"a": [1, 3]}), {"a[]"})

    def test_the_account_s_own_email_is_never_volatile(self):
        """Another member's changing email moves the account's own to another place in the sorted list, so that field
        differs between the two answers; the account's own email in it is still evidence."""
        calls = {"n": 0}

        def team(user, _query):
            if user is None:
                calls["n"] += 1
                other = "0-new@example.com" if calls["n"] % 2 else "z-new@example.com"
                return 200, {"members": [{"email": "a@example.com"}, {"email": other}]}
            return 200, {"members": [{"email": "a@example.com"}]}
        result = self.p05_with({"app/api/team/route.ts": NEXT_ROUTE}, {"/api/team": team},
                               signed_token(sub="u-a", email="a@example.com"), "u-a")
        self.assertEqual(calls["n"], 2, "the visitor is asked twice")
        self.assertEqual(result["outcome"], "failed", result["reason"])
        self.assertTrue(result["findings"][0]["confirmed_live"])


class P05OutcomesTest(unittest.TestCase):
    def outcome(self, routes, names=("free",)):
        with TempProject(LEAKY) as root, MockSite("vulnerable", routes=routes) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(), accounts=accounts(*names))
            return run.run(["p05"])["checks"][0]

    def test_a_site_that_answers_every_path_with_a_page_is_not_a_pass(self):
        def page(user, _query):
            return 200, "<!doctype html><title>App</title><div id=root></div>"
        result = self.outcome({path: page for path in LEAKY_ROUTES})
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("P-05 got no answer it could judge: 3 routes answered with a web page", result["reason"])

    def test_a_refused_test_account_leaves_the_route_unjudged(self):
        def visitor_only(user, _query):
            return (200, {"posts": [{"id": 1}]}) if user is None else (401, {"error": "expired"})
        result = self.outcome({"/api/team": visitor_only, "/api/news": news,
                               "/api/admin/users": lambda u, q: (403, {})})
        self.assertEqual(result["outcome"], "passed")
        self.assertIn("1 route gave a visitor data while the free account was refused, so they were not judged",
                      result["reason"])
        self.assertIn("1 route gave a visitor no more than the free account gets", result["reason"])

    def test_refusals_come_in_several_forms(self):
        def envelope(user, _query):
            return 200, {"data": None, "errors": [{"message": "Sign in first"}]}
        result = self.outcome({"/api/team": envelope, "/api/news": lambda u, q: (302, {"location": "/login"}),
                               "/api/admin/users": lambda u, q: (401, {"error": "sign in"})})
        self.assertEqual(result["outcome"], "passed")
        self.assertEqual(result["reason"], "P-05: 2 routes that serve a signed-in user refused a visitor who was not "
                                           "signed in; 1 route gave a visitor no data.")


CHANGING = dict(LEAKY, **{
    "app/api/track/route.ts": 'import { getUser } from "@/lib/auth";\n'
                              "export async function GET(req: Request) {\n"
                              "  const user = await getUser(req);\n"
                              "  await prisma.visit.create({ data: { userId: user.id } });\n"
                              "  return Response.json({ ok: true });\n}\n",
    "app/api/leave/route.ts": "export async function GET(req: Request) {\n"
                              '  const next = new URL(req.url).searchParams.get("next") ?? "/";\n'
                              "  await prisma.session.deleteMany({ where: { token: req.headers.get(\"cookie\") } });\n"
                              "  return Response.redirect(next);\n}\n",
})
NOT_ASKED = "not asked: its code changes data on a GET"


class ChangingRoutesTest(unittest.TestCase):
    """A GET route whose code changes data is never asked: each probe that would have asked it says so."""

    ROUTE_PROBES = ["p05", "p06", "p07", "p09", "p11", "p12"]

    def scan(self, site, root, **kwargs):
        return scan.Scan(context.Context(root), site.base_url, specs=specs(),
                         accounts=accounts("free", "paid", "second"), **kwargs)

    def test_the_plan_lists_them_as_not_asked(self):
        with TempProject(CHANGING) as root, MockSite("vulnerable", routes=LEAKY_ROUTES) as site:
            run = self.scan(site, root, limit_routes=["/api/track"])
            lines, _total = run.plan(self.ROUTE_PROBES)
        self.assertEqual(sorted(route.path for route in run.unasked), ["/api/leave", "/api/track"])
        self.assertNotIn("/api/track", [route.path for route in run.routes])
        plan = dict(zip(self.ROUTE_PROBES, lines))
        for name in ("p05", "p06", "p11"):
            self.assertIn("GET /api/track " + NOT_ASKED, plan[name], name)
        self.assertIn("GET /api/leave " + NOT_ASKED, plan["p06"], "P-06 may ask any route")
        self.assertNotIn("/api/leave", plan["p05"] + plan["p11"], "it serves no signed-in user")
        self.assertIn("GET /api/track " + NOT_ASKED, plan["p07"], "a route named with --limit-route")
        self.assertNotIn("/api/leave", plan["p07"])
        self.assertIn("GET /api/leave " + NOT_ASKED, plan["p09"], "it reads a redirect parameter")
        self.assertNotIn("/api/track", plan["p09"])
        self.assertNotIn(NOT_ASKED, plan["p12"], "neither route takes an id")

    def test_no_probe_asks_them(self):
        with TempProject(CHANGING) as root, MockSite("vulnerable", routes=LEAKY_ROUTES) as site:
            fragment = self.scan(site, root, limit_routes=["/api/track"]).run(self.ROUTE_PROBES)
        asked = [path for _method, path, _signed, _origin in site.requests]
        self.assertTrue(asked, "the positive control: the scan asked the other routes")
        self.assertFalse([path for path in asked if path.startswith(("/api/track", "/api/leave"))], asked)
        reasons = {result["id"]: result["reason"] for result in fragment["checks"]}
        self.assertIn("GET /api/track " + NOT_ASKED, reasons["AUTH-008"])
        self.assertIn("GET /api/leave " + NOT_ASKED, reasons["AUTH-003"])
        self.assertIn("GET /api/track " + NOT_ASKED, reasons["AB-002"])
        self.assertNotIn("no route in the code matches --limit-route", reasons["AB-002"])
        self.assertIn("GET /api/leave " + NOT_ASKED, reasons["CFG-001"])
        self.assertNotIn(NOT_ASKED, reasons["CFG-002"], "the entry page's headers ask no route")

    def test_a_list_route_that_changes_data_gives_no_ids(self):
        files = dict(LEAKY, **{
            "app/api/items/route.ts": 'import { getUser } from "@/lib/auth";\n'
                                      "export async function GET(req: Request) {\n"
                                      "  const user = await getUser(req);\n"
                                      "  await prisma.view.create({ data: { userId: user.id } });\n"
                                      "  return Response.json(await load(user));\n}\n",
            "app/api/items/[id]/route.ts": NEXT_ROUTE,
        })
        routes = dict(LEAKY_ROUTES, **{"/api/items": lambda _user, _query: (200, {"items": [{"id": "i-1"}]}),
                                       "/api/items/i-1": lambda _user, _query: (200, {"id": "i-1", "title": "A"})})
        with TempProject(files) as root, MockSite("vulnerable", routes=routes) as site:
            self.scan(site, root, params={"id": "i-1"}).run(["p11", "p12"])
        asked = [path for _method, path, _signed, _origin in site.requests]
        self.assertIn("/api/items/i-1", asked, "the positive control: the per-id route was asked with --param")
        self.assertNotIn("/api/items", asked)

    def test_routes_that_only_read_are_still_asked(self):
        with TempProject(LEAKY) as root, MockSite("vulnerable", routes=LEAKY_ROUTES) as site:
            run = self.scan(site, root)
            lines, _total = run.plan(["p05"])
        self.assertEqual(run.unasked, [])
        self.assertNotIn(NOT_ASKED, lines[0])
        self.assertEqual(sorted(route.path for route in run.routes), ["/api/admin/users", "/api/news", "/api/team"])


class RefusedPathsTest(unittest.TestCase):
    """The rule is enforced in the HTTP client: no probe can ask a route whose code changes data on a GET, even a path
    it asks on its own (P-04's entry page and fixed paths, P-06's entry page, P-08's pages, P-10's previews)."""

    WRITE = "  await prisma.visit.create({ data: {} });\n  return Response.json({});\n}\n"

    def test_the_client_refuses_every_spelling_of_the_path(self):
        client = probing.Client("http://127.0.0.1:9")
        client.refuse([(scan_routes.pattern("/api/items/[id]/archive"), "GET /api/items/[id]/archive"),
                       (scan_routes.pattern("/"), "GET /")])
        for path in ("/api/items/7/archive", "/API/Items/7/Archive/", "/api/items/7/%61rchive?x=1", "/", "/?ref=a"):
            with self.subTest(path):
                with self.assertRaises(probing.Refused):
                    client.fetch("GET", path)
        self.assertEqual(client.budget.used, 0, "nothing was sent")
        self.assertIsNone(client.refusal("/api/items/7"))

    def test_no_probe_asks_the_entry_page_or_a_fixed_path_that_changes_data(self):
        files = {"package.json": '{"dependencies": {"next": "14.2.0", "@prisma/client": "5.0.0"}}\n',
                 "app/route.ts": "export async function GET(req: Request) {\n" + self.WRITE,
                 "app/docs/route.ts": "export async function GET(req: Request) {\n" + self.WRITE}
        with TempProject(files) as root, MockSite("vulnerable") as site, MockSite("vulnerable") as preview:
            fragment = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                                 preview_urls=[preview.base_url + "/"]).run(["p04", "p06", "p10"])
        asked = [path for _method, path, _signed, _origin in site.requests + preview.requests]
        self.assertFalse([path for path in asked if path.split("?")[0] in ("/", "/docs")], asked)
        reasons = {result["id"]: (result["outcome"], result["reason"]) for result in fragment["checks"]}
        self.assertEqual(reasons["SEC-001"][0], "could_not_check")
        self.assertIn("GET / not asked: its code changes data on a GET", reasons["SEC-001"][1])
        self.assertEqual(reasons["CFG-002"][0], "could_not_check")

    def test_a_fixed_path_is_skipped_and_the_rest_asked(self):
        files = {"package.json": '{"dependencies": {"next": "14.2.0", "@prisma/client": "5.0.0"}}\n',
                 "app/docs/route.ts": "export async function GET(req: Request) {\n" + self.WRITE}
        with TempProject(files) as root, MockSite("fixed") as site:
            fragment = scan.Scan(context.Context(root), site.base_url, specs=specs()).run(["p04"])
        asked = [path.split("?")[0] for _method, path, _signed, _origin in site.requests]
        self.assertIn("/", asked)
        self.assertNotIn("/docs", asked)
        self.assertIn("/api-docs", asked, "the fixed paths after it are still asked")
        for result in fragment["checks"]:
            self.assertIn("GET /docs not asked", result["reason"])
            self.assertNotIn("stopped", result["reason"])

    def test_a_handler_exported_under_a_method_name_is_refused(self):
        files = {"package.json": '{"dependencies": {"next": "14.2.0"}}\n',
                 "app/api/optout/route.ts": "async function handler(req: Request) {\n"
                                            "  await supabase.from('subs').delete().eq('id', 1);\n"
                                            "  return Response.json({});\n}\nexport { handler as GET, handler as POST };\n"}
        with TempProject(files) as root, MockSite("vulnerable") as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs())
        self.assertEqual([route.path for route in run.unasked], ["/api/optout"])
        self.assertEqual(run.site.refusal("/api/optout/"), "GET /api/optout")

    def test_another_host_of_the_app_refuses_the_route_too(self):
        files = {"package.json": '{"dependencies": {"next": "14.2.0", "@prisma/client": "5.0.0"}}\n',
                 "app/route.ts": "export async function GET(req: Request) {\n" + self.WRITE}
        with TempProject(files) as root:
            run = scan.Scan(context.Context(root), "http://127.0.0.1:9", specs=specs(), extra_hosts=["www.example"],
                            addresses={"www.example": "http://127.0.0.1:9"})
        client = run.client_for_host("www.example")
        with self.assertRaises(probing.Refused):
            client.fetch("GET", "/")
        self.assertEqual(run.budget.used, 0, "nothing was sent")

    def test_two_handlers_on_one_path_change_data_if_either_does(self):
        files = {"package.json": '{"dependencies": {"next": "14.2.0", "express": "4.21.0"}}\n',
                 "app/api/track/route.ts": NEXT_ROUTE,
                 "server.js": "const express = require('express');\nconst app = express();\n"
                              "app.get('/api/track', async (req, res) => {\n"
                              "  await prisma.visit.create({ data: {} });\n  res.json({});\n});\n"}
        with TempProject(files) as root, MockSite("vulnerable", routes=LEAKY_ROUTES) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs())
        self.assertEqual([route.path for route in run.unasked], ["/api/track"])
        self.assertNotIn("/api/track", [route.path for route in run.routes])


UNFOLLOWED = "not asked: its code could not be followed to the end to show it only reads"
SYNC = ('import { syncAccount } from "@acme/sdk";\n'
        "export async function GET(req: Request) {\n  await syncAccount(req);\n  return Response.json({ ok: true });\n}\n")


def review_hops(depth):
    """The review's reproduction: a GET route whose write sits `depth` helpers in."""
    helpers = "\n".join("async function hop%d() { return hop%d(); }" % (i, i + 1) for i in range(1, depth))
    return ("export async function GET(request: Request) {\n const user = await getUser();\n await hop1();\n"
            " return Response.json({ok: true});\n}\n" + helpers +
            '\nasync function hop%d() { return supabase.from("profiles").update({plan: "pro"}); }' % depth
            + "\nasync function getUser() { return null; }\n")


class UnresolvedRoutesTest(unittest.TestCase):
    """Only a route whose code was followed to the end and only reads is asked; one that could not be followed is
    asked only when the user names it (stage 5d, decision 1)."""

    def test_a_write_at_any_helper_depth_is_never_asked(self):
        """The review's reproduction: at helper depth 4 and 5 the write was not seen and the route was asked."""
        for depth in (2, 3, 8, 9):
            with self.subTest(depth=depth):
                files = {"app/api/dashboard/route.ts": review_hops(depth), "app/api/news/route.ts": NEXT_ROUTE}
                with TempProject(files) as root:
                    run = scan.Scan(context.Context(root), "http://127.0.0.1:9", specs=specs())
                self.assertEqual([route.path for route in run.routes], ["/api/news"], "the positive control")
                self.assertEqual([route.path for route in run.unasked], ["/api/dashboard"])
                self.assertEqual(run.site.refusal("/api/dashboard"), "GET /api/dashboard")
                state = run.unasked[0].state
                self.assertEqual(state, "writes" if depth <= 8 else "unresolved")
                with self.assertRaises(probing.Refused) as caught:
                    run.site.fetch("GET", "/api/dashboard")
                self.assertIn(NOT_ASKED if depth <= 8 else UNFOLLOWED, str(caught.exception))
                self.assertEqual(run.budget.used, 0)

    def test_the_plan_counts_the_states_and_names_each_unresolved_route(self):
        files = dict(CHANGING, **{"app/api/sync/route.ts": SYNC})
        with TempProject(files) as root, MockSite("vulnerable", routes=LEAKY_ROUTES) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(), accounts=accounts("free"))
            lines, _total = run.plan(["p06"])
            fragment = run.run(["p06"])
        self.assertEqual(run.route_lines(), [
            "  Safety    3 only read, 2 change data on a GET, 1 could not be followed to the end; only 3 are asked",
            "    GET /api/sync not asked: it calls syncAccount, imported from @acme/sdk, whose code is not in the project "
            "(read its code; to ask it, give --route /api/sync --allow-unresolved)"])
        self.assertIn("GET /api/sync %s (it calls syncAccount, imported from @acme/sdk, whose code is not in the "
                      "project)" % UNFOLLOWED, lines[0])
        self.assertIn("GET /api/track " + NOT_ASKED, lines[0])
        self.assertNotIn("/api/sync", [path for _method, path, _signed, _origin in site.requests])
        routes = fragment["meta"]["routes"]
        self.assertEqual((routes["reads"], routes["asked"]), (3, 3))
        self.assertEqual([(item["path"], item["file"], item["line"]) for item in routes["writes"]],
                         [("/api/leave", "app/api/leave/route.ts", 1), ("/api/track", "app/api/track/route.ts", 2)])
        self.assertEqual(routes["writes"][1]["reason"], "its code changes data on a GET (a Prisma create on visit)")
        self.assertEqual(routes["unresolved"], [{
            "path": "/api/sync", "file": "app/api/sync/route.ts", "line": 2, "asked": False,
            "reason": "it calls syncAccount, imported from @acme/sdk, whose code is not in the project"}])

    def test_code_every_request_runs_is_listed_not_refused(self):
        """Decision 1 as redesigned: app-wide middleware that writes runs on any visit too, so it does not stop the
        scan; the plan says it writes on every request, and the route, whose own code reads, is asked."""
        files = {"server.js": 'const express = require("express");\nconst app = express();\n'
                              "async function recordVisit(req, res, next) {\n  await prisma.visit.create({ data: {} });\n"
                              "  next();\n}\napp.use(recordVisit);\n"
                              'app.get("/x", (req, res) => { res.json({ ok: true }); });\n'}
        with TempProject(files) as root:
            run = scan.Scan(context.Context(root), "http://127.0.0.1:9", specs=specs())
            lines = run.route_lines()
            report = run.route_report()
        self.assertEqual([route.path for route in run.routes], ["/x"])
        self.assertIsNone(run.site.refusal("/x"))
        self.assertIn("    Every request runs app.use(recordVisit) (server.js line 7), which writes on every request: it "
                      "calls recordVisit, which changes data (a Prisma create on visit); a visit runs it too, so it "
                      "does not stop the scan", lines)
        self.assertEqual(report["app_wide"], [{"what": "app.use(recordVisit)", "file": "server.js", "line": 7,
                                               "state": "writes", "reason": "it calls recordVisit, which changes "
                                                                            "data (a Prisma create on visit)"}])

    def test_a_named_unresolved_route_is_asked_and_a_write_never(self):
        files = dict(CHANGING, **{"app/api/sync/route.ts": SYNC})
        with TempProject(files) as root, MockSite("vulnerable", routes=LEAKY_ROUTES) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(), only={"/api/sync", "/api/track"},
                            allow_unresolved={"/api/sync", "/api/track"})
            self.assertEqual([route.path for route in run.routes], ["/api/sync"])
            self.assertEqual([route.path for route in run.unasked], ["/api/track"])
            self.assertIsNone(run.site.refusal("/api/sync"))
            self.assertEqual(run.site.refusal("/api/track"), "GET /api/track")
            self.assertIn("    GET /api/sync is asked because you named it with --allow-unresolved: it calls "
                          "syncAccount, imported from @acme/sdk, whose code is not in the project", run.route_lines())
            fragment = run.run(["p06"])
        self.assertIn("/api/sync", [path for _method, path, _signed, _origin in site.requests])
        self.assertEqual(fragment["meta"]["routes"]["unresolved"][0]["asked"], True)
        self.assertEqual(fragment["meta"]["routes"]["asked"], 1)

    def test_each_method_the_scan_sends_is_judged_and_refused_by_itself(self):
        """P-06 sends OPTIONS: a route whose OPTIONS handler writes is refused for OPTIONS, and its GET still asked."""
        files = {"app/api/x/route.ts": "export async function GET() { return Response.json({}); }\n"
                                       "export async function OPTIONS() {\n  await prisma.user.deleteMany();\n"
                                       "  return new Response(null);\n}\n",
                 "app/api/sync/route.ts": SYNC}
        with TempProject(files) as root:
            refused = scan_routes.refusals(context.Context(root))
            run = scan.Scan(context.Context(root), "http://127.0.0.1:9", specs=specs())
        self.assertEqual([(path, label, methods) for path, label, _note, methods in refused],
                         [("/api/sync", "GET /api/sync", ("GET", "HEAD")), ("/api/x", "OPTIONS /api/x", ("OPTIONS",))])
        self.assertEqual([route.path for route in run.routes], ["/api/x"])
        self.assertIsNone(run.site.refusal("/api/x"))
        self.assertEqual(run.site.refusal("/api/x", "OPTIONS"), "OPTIONS /api/x")
        self.assertEqual(run.site.refusal("/api/sync", "HEAD"), "GET /api/sync")
        self.assertIsNone(run.site.refusal("/api/sync", "OPTIONS"), "Next.js answers OPTIONS itself")
        for method, path in (("OPTIONS", "/api/x"), ("HEAD", "/api/sync")):
            with self.assertRaises(probing.Refused) as caught:
                run.site.fetch(method, path)
            self.assertTrue(str(caught.exception).startswith("%s %s not asked: " % (method, path)))
        self.assertEqual(run.budget.used, 0)

    def test_an_entry_page_that_cannot_be_followed_is_not_asked(self):
        files = {"package.json": '{"dependencies": {"next": "14.2.0"}}\n', "app/route.ts": SYNC}
        with TempProject(files) as root, MockSite("fixed") as site:
            fragment = scan.Scan(context.Context(root), site.base_url, specs=specs()).run(["p04"])
        self.assertFalse([path for _m, path, _s, _o in site.requests if path.split("?")[0] == "/"])
        reasons = {result["id"]: result["reason"] for result in fragment["checks"]}
        self.assertIn("GET / " + UNFOLLOWED, reasons["SEC-001"])


class ScanCommandTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.out = os.path.join(self.folder, "scan.json")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def command(self, site, *extra, env=None):
        stdout = io.StringIO()
        argv = ["--root", demo_app("fixed"), "--base-url", site.base_url] + list(extra)
        code = probe.scan_main(argv, stdout=stdout, env=env if env is not None else env_for("free"))
        return code, stdout.getvalue()

    def test_consent_covers_every_host(self):
        with MockSite("fixed") as site:
            code, said = self.command(site, "--out", self.out)
            self.assertEqual(code, 2)
            self.assertIn("Refusing to scan", said)
            code, said = self.command(site, "--confirm", "127.0.0.1", "--api-base",
                                      site.base_url.replace("127.0.0.1", "localhost"), "--out", self.out)
            self.assertEqual(code, 2)
            self.assertIn("localhost", said)
            self.assertEqual(site.requests, [])
        self.assertFalse(os.path.exists(self.out))

    def test_dry_run_prints_the_plan_and_sends_nothing(self):
        with MockSite("fixed") as site:
            code, said = self.command(site, "--confirm", "127.0.0.1", "--dry-run")
            self.assertEqual(site.requests, [])
        self.assertEqual(code, 0)
        self.assertIn("Live scan plan", said)
        self.assertIn("Accounts  free (from the environment; never written down)", said)
        self.assertIn("P-05  signed out: up to 21 requests", said)
        self.assertIn("GET /api/reports/[id] not tried: no value for id", said)
        self.assertIn("GET, HEAD and OPTIONS only", said)
        self.assertIn("Safety    10 only read, 0 change data on a GET, 1 could not be followed to the end; only 10 "
                      "are asked", said)
        self.assertIn("GET /auth/callback not asked: it calls supabase.auth.exchangeCodeForSession, a method of an "
                      "object from @supabase/supabase-js that is not known to only read (read its code; to ask it, "
                      "give --route /auth/callback --allow-unresolved)", said)
        self.assertFalse("free-token" in said)

    def test_scan_writes_the_fragment(self):
        with MockSite("fixed") as site:
            code, said = self.command(site, "--confirm", "127.0.0.1", "--out", self.out, "--param", "id=r-1")
        self.assertEqual(code, 0)
        fragment = jsonio.load(self.out)
        self.assertEqual(fragment["producer"], "probe")
        self.assertEqual(fragment["meta"]["targets"], ["127.0.0.1"])
        self.assertEqual(fragment["meta"]["activity"][0]["action"], "probe.approve")
        self.assertIn("Sent %d requests; 0 findings. Routes: 10 only read, 0 change data on a GET, 1 could not be "
                      "followed; 10 asked." % fragment["meta"]["requests"], said)
        with open(self.out, encoding="utf-8") as handle:
            self.assertFalse("free-token" in handle.read())

    def test_bad_arguments(self):
        with MockSite("fixed") as site:
            for extra, words in ((["--probes", "p99", "--dry-run"], "Unknown probe: p99"),
                                 (["--param", "id", "--dry-run"], "--param needs NAME=VALUE"),
                                 (["--rate", "50", "--dry-run"], "at most 10"),
                                 (["--budget", "0", "--dry-run"], "--budget needs 1 or more"),
                                 (["--max-scripts", "0", "--dry-run"], "--max-scripts needs a number from 1 to 2000"),
                                 (["--allow-unresolved", "--dry-run"], "--allow-unresolved needs --route"),
                                 ([], "needs --out")):
                code, said = self.command(site, "--confirm", "127.0.0.1", *extra)
                self.assertEqual(code, 1, extra)
                self.assertIn(words, said)
            self.assertEqual(site.requests, [])

    def test_a_named_unresolved_route_is_planned(self):
        with MockSite("fixed") as site:
            code, said = self.command(site, "--confirm", "127.0.0.1", "--route", "/auth/callback",
                                      "--allow-unresolved", "--probes", "p09", "--dry-run")
            self.assertEqual(site.requests, [])
        self.assertEqual(code, 0)
        self.assertIn("GET /auth/callback is asked because you named it with --allow-unresolved", said)
        self.assertIn("P-09  open redirects: up to 4 requests", said)

    def test_main_hands_scan_on(self):
        with MockSite("fixed") as site, contextlib.redirect_stdout(io.StringIO()) as said:
            code = probe.main(["scan", "--root", demo_app("fixed"), "--base-url", site.base_url,
                               "--confirm", "127.0.0.1", "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("Live scan plan", said.getvalue())


class RawServer:
    """A one-thread server on 127.0.0.1 that answers every connection with `reply(conn)`."""

    def __init__(self, reply):
        self.reply = reply
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.base_url = "http://127.0.0.1:%d" % self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        while True:
            try:
                conn, _addr = self.sock.accept()
            except OSError:
                return
            try:
                conn.recv(65536)
                self.reply(conn)
            except OSError:
                pass
            finally:
                conn.close()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.sock.close()


class ClientHardeningTest(unittest.TestCase):
    def test_account_values_must_be_one_line_of_header_text(self):
        for value in ("sb-access-token=abc;\nsb-refresh-token=def", "to\rken", "token-\u20ac"):
            with self.assertRaises(ValueError) as caught:
                probing.accounts_from_env({"STILLOPEN_FREE_COOKIE": value})
            self.assertIn("STILLOPEN_FREE_COOKIE", str(caught.exception))
            self.assertFalse("abc" in str(caught.exception) or "tok" in str(caught.exception))

    def test_two_accounts_need_two_sessions(self):
        with self.assertRaises(ValueError) as caught:
            probing.accounts_from_env({"STILLOPEN_FREE_TOKEN": "same-one", "STILLOPEN_SECOND_TOKEN": "same-one"})
        self.assertIn("STILLOPEN_FREE_TOKEN and STILLOPEN_SECOND_TOKEN hold the same session", str(caught.exception))
        self.assertFalse("same-one" in str(caught.exception))
        found = probing.accounts_from_env({"STILLOPEN_FREE_TOKEN": "a-token", "STILLOPEN_FREE_COOKIE": "ignored=1",
                                           "STILLOPEN_PAID_COOKIE": "sb-access-token=b"})
        self.assertEqual(found["free"].headers, {"Authorization": "Bearer a-token"})
        self.assertEqual(found["paid"].headers, {"Cookie": "sb-access-token=b"})

    def test_paths_are_percent_encoded(self):
        with MockSite("fixed") as site:
            client = probing.Client(site.base_url)
            client.fetch("GET", "/_next/static/chunks/caf\u00e9 menu.js?v=1#x")
        self.assertEqual(site.requests[0][1], "/_next/static/chunks/caf%C3%A9%20menu.js?v=1%23x")
        route = scan_routes.Route("/api/projects/[id]", "x.ts", 1, "js", True, False)
        self.assertEqual(route.fill({"id": "../admin/users"}), "/api/projects/..%2Fadmin%2Fusers")
        self.assertEqual(route.fill({"id": "my project"}), "/api/projects/my%20project")
        self.assertIsNone(route.fill({"id": ".."}))
        self.assertIsNone(route.fill({"id": "."}))

    def test_a_failed_request_is_recorded_by_kind_only(self):
        # A port held bound and never listening refuses every connection, and no other test's server can take it
        # meanwhile (a closed server's port could be reused by one running beside it).
        held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):      # Windows: no other socket may bind it, SO_REUSEADDR or not
            held.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        held.bind(("127.0.0.1", 0))
        try:
            client = probing.Client("http://127.0.0.1:%d" % held.getsockname()[1])
            with self.assertRaises(probing.ProbeStop) as caught:
                client.fetch("GET", "/x", account=probing.Account("free", {"Cookie": "secret-cookie=1"}))
        finally:
            held.close()
        self.assertIn("could not be reached", str(caught.exception))
        event = client.recorder.events[-1]
        self.assertTrue(event["text"].startswith("GET /x as the free account failed: the target could not be "
                                                 "reached ("))
        self.assertIsNone(event["status"])
        self.assertFalse("secret-cookie" in json.dumps(client.recorder.events))

    def test_one_deadline_bounds_a_whole_request(self):
        def drip(conn):
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
            for _ in range(20):
                conn.sendall(b"x")
                time.sleep(0.3)
        with RawServer(drip) as server:
            client = probing.Client(server.base_url, timeout=2.0, deadline=1.0)
            started = time.monotonic()
            with self.assertRaises(probing.ProbeStop) as caught:
                client.fetch("GET", "/slow")
            took = time.monotonic() - started
        self.assertIn("took more than 1 seconds", str(caught.exception))
        self.assertLess(took, 4)

    def test_repeated_headers_are_kept(self):
        def twice(conn):
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'\r\n"
                         b"Content-Security-Policy: frame-ancestors 'none'\r\nContent-Length: 0\r\n\r\n")
        with RawServer(twice) as server:
            answer = probing.Client(server.base_url).fetch("GET", "/")
        self.assertEqual(answer.headers["content-security-policy"], "default-src 'self', frame-ancestors 'none'")

    def test_a_password_in_the_base_url_is_never_written(self):
        with MockSite("fixed") as site:
            client = probing.Client(site.base_url.replace("http://", "http://admin:S3cretPw@"))
            client.fetch("GET", "/health")
        self.assertFalse("S3cretPw" in json.dumps(client.recorder.events))
        self.assertEqual(client.recorder.events[0]["url"], site.base_url + "/health")
        self.assertEqual(site.requests[0][2], False)    # and it is not sent either

    def test_target_text_that_cannot_be_written_is_made_safe(self):
        def odd(user, _query):
            return 200, {"\ud800": 1, "name\u202e": "x", "ok\x1b[2J": 2}
        files = {"package.json": LEAKY["package.json"], "app/api/odd/route.ts": NEXT_ROUTE}
        out = tempfile.mkdtemp()
        try:
            with TempProject(files) as root, MockSite("vulnerable", routes={"/api/odd": odd}) as site:
                code = probe.scan_main(["--root", root, "--base-url", site.base_url, "--confirm", "127.0.0.1",
                                        "--probes", "p05", "--out", os.path.join(out, "s.json")],
                                       stdout=io.StringIO(), env={})
            self.assertEqual(code, 0)
            made = jsonio.load(os.path.join(out, "s.json"))["checks"][0]["findings"][0]
            self.assertIn("(?, name?, ok?[2J)", made["actually"])
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def test_an_unexpected_error_is_named_by_kind_only(self):
        out = tempfile.mkdtemp()
        try:
            with MockSite("fixed") as site, mock.patch.object(scan.Scan, "run", side_effect=RuntimeError("tok-123")):
                said = io.StringIO()
                code = probe.scan_main(["--root", demo_app("fixed"), "--base-url", site.base_url, "--confirm",
                                        "127.0.0.1", "--out", os.path.join(out, "s.json")], stdout=said,
                                       env=env_for("free"))
            self.assertEqual(code, 1)
            self.assertIn("Scan failed: RuntimeError", said.getvalue())
            self.assertFalse("tok-123" in said.getvalue())
        finally:
            shutil.rmtree(out, ignore_errors=True)


EXPRESS_ROUTER = '''const express = require("express");
const router = express.Router();
router.get("/users/:id(\\\\d+)", requireUser, (req, res) => res.json({}));
router.get("/items", requireUser, (req, res) => res.json({}));
module.exports = router;
'''
EXPRESS_APP = '''const express = require("express");
const app = express();
app.use("/api/v2", require("./routes/api"));
'''
FASTAPI_MAIN = '''from fastapi import APIRouter, Depends, FastAPI
router = APIRouter(prefix="/teams")


@router.get("/{team_id}")
def team(team_id: str, user=Depends(get_current_user)):
    return {}


@router.get("/{team_id}/members")
def members(team_id: str, user=Depends(get_current_user)):
    return []


app = FastAPI()
app.include_router(router, prefix="/v1")
'''
NEXT_GET_POST = '''import { NextResponse } from "next/server";

export async function GET(req: Request) {
  return NextResponse.json({});
}

export async function POST(req: Request) {
  return NextResponse.json({});
}
'''


class RoutePathsTest(unittest.TestCase):
    def test_paths_the_app_really_serves(self):
        files = {"package.json": '{"dependencies": {"next": "14.2.0", "express": "4.0.0"}}\n',
                 "app/(dashboard)/api/stats/route.ts": NEXT_GET_POST, "app/@modal/api/m/route.ts": NEXT_GET_POST,
                 "app/_lib/api/hidden/route.ts": NEXT_GET_POST, "server/routes/api.js": EXPRESS_ROUTER,
                 "server/app.js": EXPRESS_APP, "api/main.py": FASTAPI_MAIN, "requirements.txt": "fastapi\n"}
        with TempProject(files) as root:
            found = {route.path: route for route in scan_routes.routes(context.Context(root))}
        users = "/api/v2/users/:id(\\\\d+)"      # the lexer keeps the string as written
        self.assertEqual(sorted(found), ["/api/m", "/api/stats", "/api/v2/items", users, "/v1/teams/{team_id}",
                                         "/v1/teams/{team_id}/members"])
        self.assertEqual(found[users].params, ["id"])
        self.assertEqual(found[users].fill({"id": "7"}), "/api/v2/users/7")
        stats = found["/api/stats"]
        self.assertEqual((stats.line, stats.end), (3, 6))       # GET runs until the POST handler
        self.assertEqual(found["/v1/teams/{team_id}"].end, found["/v1/teams/{team_id}/members"].line - 1)

    def test_the_fragment_carries_the_spans(self):
        with MockSite("fixed") as site:
            fragment = scan.Scan(context.Context(demo_app("fixed")), site.base_url, specs=specs()).run([])
        spans = {(span["file"], span["start"]): span["end"] for span in fragment["meta"]["spans"]}
        self.assertEqual(spans[("app/api/dashboard/route.ts", 5)], 21)


if __name__ == "__main__":
    unittest.main()
