import base64
import json
import sys
import unittest

import _path  # noqa: F401
from _path import DEMO
from fixtures import TempProject, demo_app, specs
from lib import context, probing, scan
from mock_site import USERS, MockSite, env_for
import merge

sys.path.insert(0, DEMO)
import render_demo  # noqa: E402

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
NOTES = {
    "package.json": '{"dependencies": {"next": "14.2.0"}}\n',
    "app/api/notes/route.ts": NEXT_ROUTE,
    "app/api/notes/[id]/route.ts": NEXT_ROUTE,
    "app/api/me/route.ts": NEXT_ROUTE,
    "app/api/workspaces/[id]/route.ts": NEXT_ROUTE,
}
OWNERS = {"n-1": "u-free", "n-2": "u-free", "n-3": "u-second"}


def notes_routes(leaky):
    def listing(user, _query):
        if user is None:
            return 401, {"error": "Sign in first"}
        return 200, {"notes": [{"id": key, "title": "Note " + key} for key, owner in OWNERS.items()
                               if owner == user["id"]]}

    def one(key):
        def answer(user, _query):
            if user is None:
                return 401, {"error": "Sign in first"}
            if OWNERS[key] != user["id"] and not leaky:
                return 404, {"error": "Not found"}
            return 200, {"note": {"id": key, "title": "Note " + key, "owner": OWNERS[key], "body": "text"}}
        return answer

    def me(user, _query):
        return (401, {"error": "Sign in first"}) if user is None else (200, {"user": {"workspaceId": "w-1"}})

    def workspace(user, _query):
        if user is None:
            return 401, {"error": "Sign in first"}
        if user["id"] != "u-free" and not leaky:
            return 403, {"error": "Not yours"}
        return 200, {"workspace": {"id": "w-1", "name": "Acme", "seats": 3, "owner_id": "u-free"}}

    routes = {"/api/notes": listing, "/api/me": me, "/api/workspaces/w-1": workspace}
    routes.update({"/api/notes/" + key: one(key) for key in OWNERS})
    return routes


def accounts(*names):
    return probing.accounts_from_env(env_for(*names))


def signed_token(**claims):
    """A test account's token as a JWT whose claims name its user, put together here so no token-shaped text is
    committed (test_layout)."""
    part = lambda value: base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")  # noqa: E731
    return ".".join((part({"alg": "HS256", "typ": "JWT"}), part(claims), "c2lnbmF0dXJlLW5vdC1yZWFs"))


SIGNED = {"free": signed_token(sub="u-free", email="free@acme.example", role="authenticated"),
          "second": signed_token(sub="u-second", email="second@acme.example", role="authenticated")}
USERS.update({SIGNED["free"]: {"id": "u-free", "plan": "free"}, SIGNED["second"]: {"id": "u-second", "plan": "free"}})


def signed_accounts(*names):
    """Test accounts whose tokens say who they are, as a signed-in app's do."""
    return probing.accounts_from_env({"STILLOPEN_%s_TOKEN" % name.upper(): SIGNED[name] for name in names})


def signed_in(answer):
    """A route that refuses a visitor who is not signed in, as a route serving an account's own records does, and
    answers as answer(user, query) otherwise."""
    return lambda user, query: (401, {"error": "Sign in first"}) if user is None else answer(user, query)


class HelperTest(unittest.TestCase):
    def test_named_ids(self):
        body = {"user": {"subscription_id": "s-1", "subscriptionId": "s-2"}, "rows": [{"subscription_id": 7},
                                                                                    {"subscription_id": True}]}
        self.assertEqual(scan.named_ids(body, "subscription_id"), ["7", "s-2", "s-1"])
        self.assertEqual(scan.named_ids(body, "subscription_id", limit=1), ["7"])
        self.assertEqual(scan.named_ids({"x": 1}, "team_id"), [])

    def test_owns(self):
        first = {"note": {"id": "n-1", "title": "t", "body": "b", "owner": "u-free", "viewer": "u-free"}}
        self.assertTrue(scan.owns(first, first))
        second = {"note": dict(first["note"], viewer="u-second")}
        self.assertTrue(scan.owns(first, second))
        self.assertFalse(scan.owns(first, {"note": dict(first["note"], id="n-3")}))
        self.assertFalse(scan.owns(first, {"note": {"id": "n-1"}}))
        self.assertFalse(scan.owns({"error": None}, first))

    def test_split(self):
        run = scan.Scan(context.Context(demo_app("vulnerable")), "http://127.0.0.1:9", specs=specs(),
                        params={"id": "s-free"})
        plain, listed, skipped = run.split(run.user_routes())
        self.assertIn("/api/billing/subscriptions/s-free", [path for _route, path in plain])
        self.assertEqual([route.path for route in listed], ["/api/reports/[id]"])
        self.assertEqual(skipped, [])
        run.params = {}
        _plain, _listed, skipped = run.split(run.user_routes())
        self.assertEqual([route.path for route, _reason in skipped], ["/api/billing/subscriptions/[id]"])


class P12Test(unittest.TestCase):
    def run_demo(self, mode, **kwargs):
        kwargs.setdefault("accounts", accounts("free", "paid", "second"))
        with MockSite(mode) as site:
            fragment = scan.Scan(context.Context(demo_app(mode)), site.base_url, specs=specs(), **kwargs).run(["p12"])
        return fragment["checks"][0], site

    def test_vulnerable_twin(self):
        result, site = self.run_demo("vulnerable", params={"id": "s-free"})
        self.assertEqual((result["id"], result["outcome"]), ("PW-011", "failed"))
        made = result["findings"][0]
        self.assertEqual(made["title"], "GET /api/billing/subscriptions/[id] gives one account another's record "
                                        "(confirmed live)")
        self.assertEqual([(step["kind"], step["verdict"]) for step in made["trace"]],
                         [("entry", None), ("request", "safe"), ("request", "unsafe"), ("impact", None)])
        self.assertEqual([(loc["source"], loc["path"]) for loc in made["files"]],
                         [("file", "app/api/billing/subscriptions/[id]/route.ts"),
                          ("http", "GET /api/billing/subscriptions/s-free as the second account"),
                          ("http", "GET /api/billing/subscriptions/s-free as the free account")])
        self.assertEqual(made["severity"], "high")
        self.assertTrue(made["confirmed_live"])

    def test_fixed_twin(self):
        result, _site = self.run_demo("fixed", params={"id": "s-free"})
        self.assertEqual(result["outcome"], "passed")
        self.assertEqual(result["reason"], "P-12: the second account was refused the one record of the free account "
                                           "it asked for.")

    def test_needs_two_accounts(self):
        result, site = self.run_demo("vulnerable", accounts=accounts("free", "paid"), params={"id": "s-free"})
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("STILLOPEN_SECOND_TOKEN", result["reason"])
        self.assertEqual(site.requests, [])

    def test_no_record_to_ask_for(self):
        result, _site = self.run_demo("vulnerable")
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("give --param NAME=VALUE", result["reason"])

    def scan_notes(self, leaky, names=("p12",), **kwargs):
        kwargs.setdefault("accounts", signed_accounts("free", "second"))
        with TempProject(NOTES) as root, MockSite("vulnerable", routes=notes_routes(leaky)) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(), **kwargs)
            lines, total = run.plan(list(names))
            fragment = run.run(list(names))
        return fragment["checks"][0], site, lines, total

    def test_ids_from_the_list_and_from_named_keys(self):
        result, site, lines, total = self.scan_notes(leaky=True)
        self.assertIn("GET /api/notes/[id]: ids from GET /api/notes", lines[0])
        self.assertIn("GET /api/workspaces/[id]: ids from workspace_id in the free account's answers", lines[0])
        self.assertEqual(total, 10 + 9 + 2, "each record asked for as the second account is asked signed out first")
        self.assertEqual(result["outcome"], "failed")
        titles = sorted(made["title"] for made in result["findings"])
        self.assertEqual(titles, ["GET /api/notes/[id] gives one account another's record (confirmed live)",
                                  "GET /api/workspaces/[id] gives one account another's record (confirmed live)"])
        asked = [path for _method, path, _signed, _origin in site.requests]
        self.assertEqual([signed for _method, path, signed, _origin in site.requests if path == "/api/notes/n-1"],
                         [True, False, True], "as the free account, signed out, then as the second account")
        self.assertNotIn("/api/notes/n-2", asked)          # one finding per route is enough
        self.assertNotIn("/api/notes/n-3", asked)          # not the free account's
        self.assertLessEqual(len(asked), total)

    def test_owner_checks_pass(self):
        result, _site, _lines, _total = self.scan_notes(leaky=False)
        self.assertEqual(result["outcome"], "passed")
        self.assertIn("each of the 3 records of the free account", result["reason"])

    def test_paid_account_stands_in_for_free(self):
        result, _site, _lines, _total = self.scan_notes(leaky=False, accounts=accounts("paid", "second"))
        self.assertEqual(result["outcome"], "could_not_check")      # the paid account has no notes
        self.assertIn("no record of the paid account", result["reason"])

    def test_budget_stop(self):
        result, site, _lines, _total = self.scan_notes(leaky=True, budget=2)
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("budget of 2", result["reason"])
        self.assertEqual(len(site.requests), 2)


class P12OutcomesTest(unittest.TestCase):
    def outcome(self, one, listing=None):
        """P-12 over the notes app, with `one(key, user)` answering a note and `listing(user)` the list."""
        def list_route(user, _query):
            if listing is not None:
                return listing(user)
            return 200, {"notes": [{"id": key} for key, owner in OWNERS.items() if owner == user["id"]]}

        routes = {"/api/notes": signed_in(list_route), "/api/me": signed_in(lambda user, query: (200, {"user": {}}))}
        routes.update({"/api/notes/" + key: signed_in((lambda key: lambda user, query: one(key, user))(key))
                       for key in OWNERS})
        with TempProject(NOTES) as root, MockSite("vulnerable", routes=routes) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                            accounts=signed_accounts("free", "second"))
            return run.run(["p12"])["checks"][0]

    def test_part_of_another_account_s_record(self):
        def one(key, user):
            note = {"id": key, "owner": OWNERS[key], "title": "Note " + key, "body": "text"}
            return 200, {"note": note if OWNERS[key] == user["id"] else {k: note[k] for k in ("id", "owner", "title")}}
        result = self.outcome(one)
        self.assertEqual(result["outcome"], "failed")
        made = result["findings"][0]
        self.assertEqual(made["confidence"], "medium")
        self.assertIn("returned part of the free account's record to the second account", made["actually"])
        self.assertTrue(scan.partly({"a": {"id": 1, "x": 2, "y": 3}}, {"a": {"id": 1, "x": 2}}))
        self.assertFalse(scan.partly({"a": {"id": 1, "x": 2}}, {"a": {"id": 1}}))
        self.assertFalse(scan.partly({"a": {"x": 2}}, {"a": {"x": 2}}))      # no id to tie it to a record

    def test_other_data_is_not_called_a_refusal(self):
        def one(key, user):
            mine = next(k for k, owner in OWNERS.items() if owner == user["id"])
            return 200, {"note": {"id": mine, "owner": user["id"], "title": "Note " + mine}}
        result = self.outcome(one)
        self.assertEqual(result["outcome"], "passed")
        self.assertEqual(result["reason"], "P-12: the second account got other data, not the record, for each of "
                                           "the 2 records of the free account it asked for.")

    def test_two_accounts_that_list_the_same_records(self):
        result = self.outcome(lambda key, user: (200, {"note": {"id": key, "title": "x"}}),
                              listing=lambda user: (200, {"notes": [{"id": "n-1"}, {"id": "n-2"}]}))
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("The two accounts list the same records on 1 route, so those were not asked: are they the "
                      "same user?", result["reason"])



CATALOGUE = {
    "package.json": '{"dependencies": {"next": "14.2.0"}}\n',
    "app/api/items/route.ts": NEXT_ROUTE,
    "app/api/items/[id]/route.ts": NEXT_ROUTE,
    "app/api/records/route.ts": NEXT_ROUTE,
    "app/api/records/[id]/route.ts": NEXT_ROUTE,
    "app/api/members/route.ts": NEXT_ROUTE,
    "app/api/members/[id]/route.ts": NEXT_ROUTE,
}


class P12EvidenceTest(unittest.TestCase):
    """Regression: P-12 took ids from routes the first account can list and treated a shared record (an
    item every signed-in user may see, a public member's {reason, unavailable}) as that account's own. A record
    is judged only with evidence that it is the first account's."""

    def run_p12(self, routes, signed=True):
        with TempProject(CATALOGUE) as root, MockSite("vulnerable", routes=routes) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                            accounts=(signed_accounts if signed else accounts)("free", "second"))
            return run.run(["p12"])["checks"][0], site

    @staticmethod
    def routes():
        def items(user, _query):
            picks = ["i-1", "i-2"] if user["id"] == "u-free" else ["i-3"]
            return 200, {"items": [{"id": key} for key in picks]}

        def item(key):
            return lambda user, _query: (200, {"item": {"id": key, "name": "Item " + key, "price": 12}})

        def records(user, _query):
            return 200, {"records": [{"id": "r-1"}] if user["id"] == "u-free" else [{"id": "r-9"}]}

        def record(user, _query):      # leaky: any signed-in account gets the free account's record
            return 200, {"record": {"id": "r-1", "user_id": "u-free", "body": "Private note"}}

        def members(user, _query):
            return 200, {"members": [{"id": "m-1"}] if user["id"] == "u-free" else [{"id": "m-2"}]}

        found = {"/api/items": items, "/api/records": records, "/api/records/r-1": record, "/api/members": members,
                 "/api/members/m-1": lambda user, _query: (200, {"reason": "private profile", "unavailable": True})}
        found.update({"/api/items/" + key: item(key) for key in ("i-1", "i-2", "i-3")})
        return {path: signed_in(answer) for path, answer in found.items()}

    def test_only_a_record_shown_to_be_the_accounts_own_is_judged(self):
        result, site = self.run_p12(self.routes())
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual([made["title"] for made in result["findings"]],
                         ["GET /api/records/[id] gives one account another's record (confirmed live)"])
        self.assertIn("it is the free account's own: the free account's answer names it in user_id",
                      result["findings"][0]["actually"])
        self.assertIn("Shared data, not judged: GET /api/items/[id] answered with records nothing shows to be the "
                      "free account's own.", result["reason"])
        asked = [path for _method, path, _signed, _origin in site.requests]
        self.assertEqual(asked.count("/api/records/r-1"), 3,
                         "positive control: a judged record is asked as the free account, signed out and as the second")
        self.assertEqual(asked.count("/api/items/i-1"), 1, "a shared record is not asked for as the second account")
        self.assertEqual(asked.count("/api/members/m-1"), 1, "a status-only answer is not judged")
        self.assertNotIn("members", result["reason"])

    def test_a_shared_catalogue_is_not_a_finding(self):
        routes = self.routes()
        routes["/api/records/r-1"] = signed_in(lambda user, _query: (
            (200, {"record": {"id": "r-1", "user_id": "u-free", "body": "Private note"}}) if user["id"] == "u-free"
            else (404, {"error": "Not found"})))
        result, _site = self.run_p12(routes)
        self.assertEqual(result["outcome"], "passed")
        self.assertIn("refused the one record of the free account", result["reason"])
        self.assertIn("Shared data, not judged: GET /api/items/[id]", result["reason"])

    def test_another_users_id_is_no_evidence(self):
        routes = self.routes()
        routes["/api/records/r-1"] = signed_in(lambda user, _query: (200, {"record": {
            "id": "r-1", "user_id": "u-someone", "body": "Shared note"}}))
        result, _site = self.run_p12(routes)
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("Shared data, not judged: GET /api/items/[id], GET /api/records/[id]", result["reason"])

    def test_a_list_route_that_filters_by_the_user(self):
        """No identity in the tokens: the evidence is the list route's code, which filters by the user."""
        admin = ('import { createClient } from "@supabase/supabase-js";\n'
                 "export const supabaseAdmin = createClient(process.env.SUPABASE_URL!, "
                 "process.env.SUPABASE_SERVICE_ROLE_KEY!);\n")
        listing = ('import { NextResponse } from "next/server";\nconst getUser = async (req: Request) => null;\n'
                   'import { supabaseAdmin } from "@/lib/supabaseAdmin";\n\n'
                   "export async function GET(req: Request) {\n  const user = await getUser(req);\n"
                   '  const { data } = await supabaseAdmin.from("notes").select("*")%s;\n'
                   "  return NextResponse.json({ notes: data });\n}\n")
        routes = {"/api/notes": signed_in(lambda user, _query: (200, {"notes": [{"id": "n-1"}] if user["id"] == "u-free"
                                                                            else [{"id": "n-3"}]})),
                  "/api/notes/n-1": signed_in(lambda user, _query: (200, {"note": {"id": "n-1", "body": "Private note"}}))}
        outcomes = {}
        for name, query in (("filters", '.eq("user_id", user.id)'), ("reads all", "")):
            files = {"package.json": '{"dependencies": {"next": "14.2.0"}}\n', "lib/supabaseAdmin.ts": admin,
                     "supabase/migrations/20260101000000_notes.sql":
                         "create table public.notes (id uuid primary key, user_id uuid not null, body text);\n",
                     "app/api/notes/route.ts": listing % query, "app/api/notes/[id]/route.ts": NEXT_ROUTE}
            with TempProject(files) as root, MockSite("vulnerable", routes=routes) as site:
                run = scan.Scan(context.Context(root), site.base_url, specs=specs(), accounts=accounts("free", "second"))
                outcomes[name] = run.run(["p12"])["checks"][0]
        self.assertEqual(outcomes["filters"]["outcome"], "failed")
        self.assertIn("its list route's code filters notes by user_id, a value the server holds",
                      outcomes["filters"]["findings"][0]["actually"])
        self.assertEqual(outcomes["reads all"]["outcome"], "could_not_check", "a list of every row is no evidence")
        self.assertIn("Shared data, not judged: GET /api/notes/[id]", outcomes["reads all"]["reason"])

    def test_without_an_identity_or_code_evidence_nothing_is_judged(self):
        result, _site = self.run_p12(self.routes(), signed=False)
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("Shared data, not judged: GET /api/items/[id], GET /api/records/[id]", result["reason"])
        self.assertTrue(scan.status_only({"reason": "x", "unavailable": True}))
        self.assertFalse(scan.status_only({"reason": "x", "id": 3}))
        self.assertFalse(scan.status_only({}))

    def ask_p12(self, routes):
        with TempProject(CATALOGUE) as root, MockSite("vulnerable", routes=routes) as site:
            run = scan.Scan(context.Context(root), site.base_url, specs=specs(),
                            accounts=signed_accounts("free", "second"))
            return run.run(["p12"])["checks"][0], site

    def test_an_owner_nested_in_the_record(self):
        """Review: a real IDOR whose answer names its owner as record.user.id was never judged."""
        routes = self.routes()
        routes["/api/records/r-1"] = signed_in(lambda user, _q: (200, {"record": {
            "id": "r-1", "user": {"id": "u-free"}, "body": "Private note"}}))
        result, _site = self.ask_p12(routes)
        self.assertEqual(result["outcome"], "failed", result["reason"])
        self.assertIn("the free account's answer names it in user.id", result["findings"][0]["actually"])

    def test_a_record_under_a_status_word_is_judged(self):
        """Review: {"message": {...}}, a direct message, was skipped as status words only. Status words count only
        with plain values at the top."""
        routes = self.routes()
        routes["/api/records/r-1"] = signed_in(lambda user, _q: (200, {"message": {
            "id": "r-1", "user_id": "u-free", "body": "Private direct message"}}))
        result, _site = self.ask_p12(routes)
        self.assertEqual(result["outcome"], "failed", result["reason"])
        self.assertFalse(scan.status_only({"message": {"id": "r-1"}}))
        self.assertFalse(scan.status_only({"errors": [{"code": "x"}], "status": 400}))
        self.assertTrue(scan.status_only({"message": "gone", "status": 410, "ok": False}))

    def test_a_public_record_is_not_judged(self):
        """Review: a public profile names its member in user_id, so it was judged and reported as another account's
        record, high and confirmed live. A visitor who is not signed in getting the same record makes it public."""
        routes = self.routes()
        del routes["/api/records/r-1"]
        routes["/api/records"] = signed_in(lambda user, _q: (200, {"records": []}))
        routes["/api/members/m-1"] = lambda user, _q: (200, {"profile": {
            "id": "m-1", "user_id": "u-free", "username": "free", "avatar_url": "/a.png", "bio": "hi"}})
        result, site = self.ask_p12(routes)
        self.assertNotEqual(result["outcome"], "failed", [made["title"] for made in result.get("findings", [])])
        self.assertIn("Public data, not judged: GET /api/members/[id] gave a visitor who was not signed in the same "
                      "record.", result["reason"])
        self.assertEqual([signed for _method, path, signed, _origin in site.requests if path == "/api/members/m-1"],
                         [True, False], "the second account is not asked for a public record")
        routes["/api/members/m-1"] = signed_in(routes["/api/members/m-1"])
        result, _site = self.ask_p12(routes)
        self.assertEqual(result["outcome"], "failed", "positive control: the same record refused to a visitor")


class P12OwnerTest(unittest.TestCase):
    """names_owner and identity, from review: the owner shapes APIs return, and a Supabase SSR session cookie."""

    def test_owner_named_in_common_shapes(self):
        me = probing.Account("free", {"Authorization": "Bearer " + signed_token(sub="u-free",
                                                                                 email="free@acme.example")})
        cases = {
            "nested user.id": ({"record": {"id": "r-1", "user": {"id": "u-free"}, "body": "Private"}}, "user.id"),
            "owner object": ({"record": {"id": "r-1", "owner": {"id": "u-free"}, "body": "Private"}}, "owner.id"),
            "uid": ({"record": {"id": "r-1", "uid": "u-free", "body": "Private"}}, "uid"),
            "PascalCase UserId": ({"Record": {"Id": "r-1", "UserId": "u-free", "Body": "Private"}}, "UserId"),
            "user_email": ({"record": {"id": "r-1", "user_email": "Free@Acme.example", "body": "Private"}},
                           "user_email"),
            "the user record itself": ({"user": {"id": "u-free", "phone": "+15550100", "address": "1 Main St"}},
                                       "user.id"),
            "in a list": ({"records": [{"id": "r-0", "member_id": "u-other"}, {"id": "r-1", "member_id": "u-free"}]},
                          "member_id"),
            "customer": ({"order": {"id": "o-1", "customer": "u-free"}}, "customer"),
            "five levels down": ({"a": {"b": {"c": {"d": {"e": {"created_by": "u-free"}}}}}}, "created_by"),
            "six levels down": ({"a": {"b": {"c": {"d": {"e": {"f": {"created_by": "u-free"}}}}}}}, None),
            "another user": ({"record": {"id": "r-1", "user": {"id": "u-other"}, "user_id": "u-other"}}, None),
            "an id by a name that is no owner": ({"record": {"id": "u-free", "item": {"id": "u-free"}}}, None),
        }
        for name, (body, where) in cases.items():
            with self.subTest(name):
                self.assertEqual(scan.names_owner(body, me), where)

    def session_cookie(self, chunks=1, encoded="base64"):
        session = {"access_token": signed_token(sub="u-free", email="free@acme.example"), "token_type": "bearer",
                   "refresh_token": "r-1", "user": {"id": "u-free"}}
        text = json.dumps(session)
        value = ("base64-" + base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")) if encoded == "base64" \
            else text.replace('"', "%22").replace(",", "%2C").replace(" ", "%20")
        if chunks == 1:
            return "theme=dark; sb-abcdefghij-auth-token=" + value
        size = len(value) // chunks + 1
        parts = [value[index:index + size] for index in range(0, len(value), size)]
        return "; ".join("sb-abcdefghij-auth-token.%d=%s" % (n, part) for n, part in reversed(list(enumerate(parts))))

    def test_a_supabase_session_cookie_names_the_account(self):
        for chunks, encoded in ((1, "base64"), (3, "base64"), (1, "url"), (2, "url")):
            with self.subTest(chunks=chunks, encoded=encoded):
                me = probing.Account("free", {"Cookie": self.session_cookie(chunks, encoded)})
                self.assertEqual(scan.identity(me), ("u-free", "free@acme.example"))
        for cookie in ("sb-abcdefghij-auth-token=base64-%%%", "sb-abcdefghij-auth-token=not-json",
                       "other-auth-token=" + self.session_cookie().split("=", 2)[2]):
            self.assertEqual(scan.identity(probing.Account("free", {"Cookie": cookie})), (None, None), cookie)
        older = '["%s", "r-1", null]' % signed_token(sub="u-free")
        self.assertEqual(scan.identity(probing.Account("free", {"Cookie": "sb-x-auth-token=" + older})),
                         ("u-free", None))


class PipelineTest(unittest.TestCase):
    def test_the_code_finding_is_confirmed_live(self):
        fragments = render_demo.fragments_for("vulnerable", demo_app("vulnerable"), specs(), with_scan=False)
        with MockSite("vulnerable") as site:
            fragments.append(scan.Scan(context.Context(demo_app("vulnerable")), site.base_url, specs=specs(),
                                       accounts=accounts("free", "second"), params={"id": "s-free"}).run(["p12"]))
        report = merge.merge(fragments, specs(), "Acme Insights", "2026-12-06T09:00:00Z")
        pw011 = [item for item in report["findings"] if item["check_id"] == "PW-011"]
        self.assertEqual(len(pw011), 1)
        self.assertEqual(pw011[0]["kind"], "code")
        self.assertTrue(pw011[0]["confirmed_live"])
        self.assertEqual([step["verdict"] for step in pw011[0]["trace"] if step["kind"] == "request"],
                         ["safe", "unsafe"])


if __name__ == "__main__":
    unittest.main()
