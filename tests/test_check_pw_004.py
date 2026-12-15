import unittest

import _path  # noqa: F401
from checks import pw_004
from fixtures import TempProject, demo_app, line_text, run_check, steps, where
from lib import jslex

LIST = "export async function GET(req) {\n  const denied = requirePro(await getUser(req));\n  return list();\n}\n"
DETAIL = "export async function GET(req, { params }) {\n  const user = await getUser(req);\n  return one(params.id);\n}\n"
LIST_FILE = "app/api/reports/route.ts"
DETAIL_FILE = "app/api/reports/[id]/route.ts"


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        self.assertEqual(where(run_check(pw_004, demo_app("vulnerable"))), [("app/api/reports/[id]/route.ts", 6)])

    def test_vulnerable_trace(self):
        app = demo_app("vulnerable")
        found = run_check(pw_004, app)["findings"][0]
        self.assertEqual(steps(found), [("note", LIST_FILE, 8), ("flaw", DETAIL_FILE, 6), ("missing", None, None),
                                        ("impact", None, None)])
        self.assertIn("requirePro(user)", line_text(app, LIST_FILE, 8))
        self.assertEqual(found["trace"][2]["searched"], ["requirePro()"])
        self.assertEqual(found["headline"], "Free users can read paid reports one by one")
        self.assertIn(DETAIL_FILE, found["fix_prompt"])

    def test_fixed_app(self):
        self.assertEqual(run_check(pw_004, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(pw_004, root)

    def test_guard_only_in_a_comment_still_fires(self):
        result = self.check({"app/api/items/route.ts": LIST,
                             "app/api/items/[id]/route.ts": "// requirePro(user)\n" + DETAIL})
        self.assertEqual(where(result), [("app/api/items/[id]/route.ts", 2)])
        self.assertEqual(result["findings"][0]["trace"][2]["mentions"], [1])

    def test_pages_router_pair(self):
        result = self.check({"pages/api/items/index.ts": LIST, "pages/api/items/[id].ts": DETAIL})
        self.assertEqual(where(result), [("pages/api/items/[id].ts", 1)])

    def test_unguarded_list_has_nothing_to_compare(self):
        result = self.check({"app/api/items/route.ts": DETAIL, "app/api/items/[id]/route.ts": DETAIL})
        self.assertEqual(result["outcome"], "passed")

    def test_middleware_guard_lowers_confidence(self):
        result = self.check({"app/api/items/route.ts": LIST, "app/api/items/[id]/route.ts": DETAIL,
                             "middleware.ts": "export function middleware(r) { return requireSubscription(r); }\n"})
        self.assertEqual(result["findings"][0]["confidence"], "low")

    def test_guard_names(self):
        tokens = jslex.tokenize("requirePro(u); hasAccess(u); withSubscription(h); redactPremium(r);"
                                " isLoading(); checkout(); function requirePlan(u) {}")
        self.assertEqual(pw_004.guard_names(tokens),
                         {"requirePro", "hasAccess", "withSubscription", "redactPremium"})


class ReadingTest(unittest.TestCase):
    """The review of PW-004: what counts is the guard on reading, in each route's GET."""

    GET = "export async function GET(req, { params }) {\n  const user = await getUser(req);\n%s  return one(params.id);\n}\n"
    LIST = "export async function GET(req) {\n  const user = await getUser(req);\n%s  return list();\n}\n"
    POST = "export async function POST(req) {\n  const user = await getUser(req);\n%s  return make();\n}\n"

    def outcome(self, listing, detail):
        with TempProject({"app/api/projects/route.ts": listing, "app/api/projects/[id]/route.ts": detail}) as root:
            return run_check(pw_004, root)["outcome"]

    def test_a_plan_limit_on_creating_guards_no_reading(self):
        self.assertEqual(self.outcome(self.LIST % "" + self.POST % "  await checkPlanLimit(user);\n", self.GET % ""),
                         "passed")
        self.assertEqual(self.outcome(self.LIST % "  requirePro(user);\n" + self.POST % "  await checkPlanLimit(user);\n",
                                      self.GET % ""), "failed", "the list's GET still guarded")

    def test_the_detail_routes_get_is_what_counts(self):
        guarded = self.LIST % "  requirePro(user);\n"
        self.assertEqual(self.outcome(guarded, self.POST % ""), "passed", "no GET: nothing to read")
        delete = "export async function DELETE(req) {\n  requirePro(await getUser(req));\n}\n"
        self.assertEqual(self.outcome(guarded, self.GET % "" + delete), "failed", "a guard only on DELETE")
        helper = self.GET % "  await load(user);\n" + "async function load(u) {\n  requirePro(u);\n}\n"
        self.assertEqual(self.outcome(guarded, helper), "passed", "a guard in a function of the file it calls")
        wrapped = ("export const GET = withSubscription(async (req, { params }) => {\n  return one(params.id);\n});\n")
        self.assertEqual(self.outcome(guarded, wrapped), "passed", "a wrapper on the export")

    def test_guards_reached_from_the_lists_get(self):
        helper = self.LIST % "  await gate(user);\n" + "async function gate(u) {\n  requireSubscription(u);\n}\n"
        self.assertEqual(self.outcome(helper, self.GET % ""), "failed")
        wrapped = "export const GET = withSubscription(async (req) => {\n  return list();\n});\n"
        self.assertEqual(self.outcome(wrapped, self.GET % ""), "failed")


if __name__ == "__main__":
    unittest.main()
