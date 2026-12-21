"""The shared helpers the payment and webhook checks use."""
import ast
import unittest

import _path  # noqa: F401
from fixtures import TempProject
from lib import context, events, jslex


def compared(source):
    return [token.value for token, _i in events.js_compared(jslex.tokenize(source))]


class ComparedTest(unittest.TestCase):
    def test_equality_case_labels_and_membership(self):
        source = ('const GRANT = ["INITIAL_PURCHASE", "RENEWAL"];\n'
                  'const SKIP = new Set<string>(["product.created"]);\n'
                  'const LISTED = ["not.tested"];\n'
                  'if (a === "x" || "y" !== b) {}\n'
                  'switch (t) { case "z": break; }\n'
                  'if (["checkout.session.completed"].includes(event.type)) {}\n'
                  "if (GRANT.includes(event.type) || SKIP.has(event.type)) {}\n"
                  'const first = rows["key"];\n')
        self.assertEqual(compared(source), ["INITIAL_PURCHASE", "RENEWAL", "product.created", "x", "y", "z",
                                            "checkout.session.completed"])

    def test_comments_never_count(self):
        self.assertEqual(compared('// if (a === "x") {}\n/* case "y": */\n'), [])

    def test_python_comparisons_and_named_collections(self):
        tree = ast.parse('GRANT = frozenset(["a.b", "c.d"])\nOTHER = ("e.f",)\n'
                         'def f(kind):\n    if kind in GRANT or kind == "g.h":\n        pass\n')
        self.assertEqual([node.value for node in events.py_compared(tree)], ["a.b", "c.d", "g.h"])


class BranchTest(unittest.TestCase):
    def branch(self, source, value):
        tokens = jslex.tokenize(source)
        index = next(i for token, i in events.js_compared(tokens) if token.value == value)
        start, end = events.js_branch_range(tokens, events.pairs(tokens), index)
        return [token.value for token in tokens[start:end] if token.kind == "name"]

    def test_if_case_and_early_exit(self):
        self.assertEqual(self.branch('if (t === "a") { grant(); } else { other(); }', "a"), ["grant"])
        self.assertEqual(self.branch('switch (t) { case "x": case "a": grant(); break; case "b": other(); }', "a"),
                         ["grant", "break"])
        self.assertEqual(self.branch('function f() { if (t !== "a") return; grant(); }', "a"), ["grant"])
        self.assertEqual(self.branch('if (["a"].includes(t)) grant();\nother();', "a"), ["grant"])


class RequestTest(unittest.TestCase):
    def test_javascript_reads(self):
        for source in ("export async function POST(req) { const body = await req.text(); }",
                       "export default async function handler(req, res) { const buf = await buffer(req); }",
                       "app.post('/hook', (req, res) => { const e = stripe.webhooks.constructEvent(req.body, s, k); });"):
            with self.subTest(source):
                self.assertEqual(events.js_reads_request(jslex.tokenize(source)), 1)
        self.assertIsNone(events.js_reads_request(jslex.tokenize("const b = buf.buffer(req);")))

    def test_python_reads(self):
        for source in ("def view(request):\n    payload = request.body\n",
                       "def view():\n    data = request.data\n",
                       "async def hook(request):\n    payload = await request.body()\n",
                       "def view(r):\n    event = stripe.Webhook.construct_event(r.body, s, k)\n"):
            with self.subTest(source):
                self.assertEqual(events.py_reads_request(ast.parse(source)), 2)


class FilesTest(unittest.TestCase):
    def test_test_files(self):
        tests = ["__tests__/hook.ts", "app/hook.test.tsx", "e2e/global-teardown.ts", "tests/test_hook.py",
                 "billing/hook_test.py", "conftest.py", "src/webhook.spec.ts", "src/table.clienttest.tsx",
                 "src/api.servertest.ts", "ui/button.stories.tsx", "vitest.setup.ts", "src/setupTests.ts"]
        code = ["app/api/stripe/route.ts", "services/billing/app/webhooks.py", "lib/latest.ts", "contest.py",
                "lib/api.latest.ts", "app/contest.tsx", "app/stories/page.tsx", "lib/setup.ts"]
        self.assertEqual([rel for rel in tests + code if events.is_test(rel)], tests)

    def test_unparsed_python_that_mentions_a_pattern(self):
        files = {"a.py": "def f(:\n    'checkout.session.completed'\n", "b.py": "def g(:\n    pass\n",
                 "tests/test_c.py": "def h(:\n    'checkout.session.completed'\n"}
        with TempProject(files) as root:
            ctx = context.Context(root)
            self.assertEqual(events.unparsed(ctx, r"checkout\.session"), ["a.py"])
            result = events.not_parsed("PAY-002", ["a.py"])
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertTrue(result["reason"].startswith("a.py did not parse with Python 3."))


class FunctionsTest(unittest.TestCase):
    def test_javascript_function_bodies(self):
        source = ("export async function grant(id) { await save(id); }\n"
                  "const check = async (s) => { return s.paid; };\n"
                  "const short = s => s.plan;\n"
                  "class Users { async remove(id: string): Promise<void> { await this.repo.delete(id); } }\n"
                  "interface Adapter { deleteUser(id: string): Promise<void>; }\n"
                  "if (x) { y(); }\n")
        tokens = jslex.tokenize(source)
        bodies = events.js_functions(tokens)
        self.assertEqual(sorted(bodies), ["check", "grant", "remove", "short"])
        start, end = bodies["remove"][0]
        self.assertEqual([token.value for token in tokens[start:end]][:4], ["await", "this", ".", "repo"])

    def test_typescript_type_parameters_and_declared_types(self):
        source = ("export async function confirm<T extends Row>(rows: T[]): Promise<T[]> { return rows; }\n"
                  "export const fromError = <T>(err: unknown): Result<T> => { return wrap(err); };\n"
                  "const tsx = <T,>(x: T) => x;\n"
                  "const later = async <T>(x: T) => { await save(x); };\n"
                  "const handler: NextApiHandler = async (req, res) => { res.json(await load(req)); };\n"
                  "const typed: (x: number) => void = (x) => { go(x); };\n"
                  "class Store { put<K extends string>(key: K): void { this.map.set(key, 1); } }\n"
                  "const value: number = a < b ? 1 : 2;\n"
                  "if (a < b) (c);\n"
                  "const list: Array<string> = items.map(String);\n")
        tokens = jslex.tokenize(source)
        bodies = events.js_functions(tokens)
        self.assertEqual(sorted(bodies), ["confirm", "fromError", "handler", "later", "put", "tsx", "typed"])
        start, end = bodies["handler"][0]
        self.assertEqual([token.value for token in tokens[start:end]][:3], ["res", ".", "json"])
        start, end = bodies["confirm"][0]
        self.assertEqual([token.value for token in tokens[start:end]], ["return", "rows", ";"])

    def test_return_types_with_braces(self):
        """A return type's own braces (an object type, or one inside type arguments) are not the body."""
        source = ("class Provider {\n"
                  "  async exchange<K>(request: Request): Promise<{ id: K; token: z.infer<T>; }> { return go(request); }\n"
                  "  shape(): { ok: boolean } { return { ok: true }; }\n"
                  "  either(): { ok: true } | { ok: false; error: string } { return done(); }\n"
                  "  list(): string[] { return names(); }\n"
                  "}\n"
                  "function isRow(x: unknown): x is { id: string } { return check(x); }\n"
                  "const arrow = async (id: string): Promise<{ id: string }> => { return load(id); };\n"
                  "export function buffer<TItem, TMeta = unknown>(scope: S): Buffer<TItem, TMeta> | undefined "
                  "{ return make(scope); }\n")
        tokens = jslex.tokenize(source)
        bodies = events.js_functions(tokens)
        for name in ("exchange", "shape", "either", "list", "isRow", "arrow", "buffer"):
            with self.subTest(name):
                start, end = bodies[name][0]
                self.assertEqual(tokens[start].value, "return")
                self.assertEqual(tokens[end].value, "}")
                self.assertEqual(tokens[end - 1].value, ";")

    def test_definitions_across_files(self):
        files = {"lib/billing.ts": "export async function cancelBilling(id) { await stripe.subscriptions.cancel(id); }\n",
                 "app/views.py": "def delete_account(request):\n    request.user.delete()\n",
                 "__tests__/helpers.ts": "export function cancelBilling() {}\n"}
        with TempProject(files) as root:
            found = events.definitions(context.Context(root))
        self.assertEqual([(rel, language) for rel, language, _body in found["cancelBilling"]], [("lib/billing.ts", "js")])
        self.assertEqual([(rel, language) for rel, language, _body in found["delete_account"]], [("app/views.py", "py")])

    def test_resolve_binds_names_as_the_language_does(self):
        """A real-world false positive: every route file had its own handlePOST, and each was read as another file's."""
        files = {
            "pages/api/a.ts": "export default function h(req, res) { return handlePOST(req, res); }\n"
                              "const handlePOST = async (req, res) => res.json({});\n",
            "pages/api/b.ts": 'import { sendReset } from "../../lib/mail";\nimport * as mail from "@/lib/mail";\n'
                              'import { helper } from "lib/tools";\nimport { shared } from "@acme/shared/util";\n'
                              'import { compare } from "bcrypt";\n'
                              "export default function h(req, res) { sendReset(); mail.sendReset(); helper(); shared();"
                              " compare(); handlePOST(); }\n",
            "lib/mail.ts": "export async function sendReset() {}\n",
            "lib/tools.ts": "export function helper() {}\n",
            "packages/shared/package.json": '{"name": "@acme/shared"}',
            "packages/shared/util.ts": "export const shared = () => 1;\n",
            "lib/compare.ts": "export function compare() {}\n",
            "package.json": '{"dependencies": {"bcrypt": "5.0.0"}}',
            "app/crud.py": "def authenticate(email):\n    return email\n",
            "app/routes.py": "from app import crud\nfrom app.crud import authenticate as auth\n\n\ndef login():\n"
                             "    crud.authenticate('a')\n    auth('a')\n    session.authenticate('a')\n",
            "app/other.py": "def authenticate(email):\n    return None\n",
            "app/dotted.py": "import app.crud\n\n\ndef login():\n    app.crud.authenticate('a')\n",
            "pages/api/c.ts": 'import * as api from "@/lib/api";\nexport default function h() { api.mail.sendReset(); }\n',
            "lib/api.ts": 'export * as mail from "./mail";\n',
        }
        with TempProject(files) as root:
            ctx = context.Context(root)

            def reached(rel, name, chain=()):
                return sorted({path for path, _language, _body in events.resolve(ctx, rel, name, chain)})
            self.assertEqual(reached("pages/api/a.ts", "handlePOST"), ["pages/api/a.ts"])
            self.assertEqual(reached("pages/api/b.ts", "handlePOST"), [])
            self.assertEqual(reached("pages/api/b.ts", "sendReset"), ["lib/mail.ts"])
            self.assertEqual(reached("pages/api/b.ts", "sendReset", ("mail",)), ["lib/mail.ts"])
            self.assertEqual(reached("pages/api/b.ts", "helper"), ["lib/tools.ts"])
            self.assertEqual(reached("pages/api/b.ts", "shared"), ["packages/shared/util.ts"])
            self.assertEqual(reached("pages/api/b.ts", "compare"), [])
            self.assertEqual(reached("app/routes.py", "authenticate", ("crud",)), ["app/crud.py"])
            self.assertEqual(reached("app/routes.py", "auth"), ["app/crud.py"])
            self.assertEqual(reached("app/routes.py", "authenticate"), [])
            self.assertEqual(reached("app/routes.py", "authenticate", ("session",)), [])
            self.assertEqual(reached("app/dotted.py", "authenticate", ("app", "crud")), ["app/crud.py"])
            self.assertEqual(reached("pages/api/c.ts", "sendReset", ("api", "mail")), ["lib/mail.ts"])

    def test_words(self):
        self.assertEqual(events.words("isProUser"), ["is", "pro", "user"])
        self.assertEqual(events.words("IS_PRO_USER"), ["is", "pro", "user"])
        self.assertEqual(events.words("HTTPServerError"), ["http", "server", "error"])
        self.assertEqual(events.words("checkout.session.completed"), ["checkout", "session", "completed"])


if __name__ == "__main__":
    unittest.main()
