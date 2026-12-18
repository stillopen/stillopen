import unittest

import _path  # noqa: F401
from checks import auth_011
from fixtures import TempProject, demo_app, line_text, run_check, steps, where

ROUTE = "app/api/mcp/route.ts"
IMPORT = 'import { createMcpHandler, withMcpAuth } from "mcp-handler";\n'
HANDLER = ("const handler = createMcpHandler((server) => {\n"
           "  server.registerTool(\"list\", {}, async () => ({ content: [] }));\n"
           "});\n")
OPEN_VERIFIER = ("const verifyToken = async (req: Request, bearerToken?: string) => {\n"
                 "  if (!bearerToken) return undefined;\n"
                 "  return { token: bearerToken, clientId: \"agent\", scopes: [] };\n"
                 "};\n")
CLOSED_VERIFIER = ("async function verifyToken(req: Request, bearerToken?: string) {\n"
                   "  if (!bearerToken) throw new Error(\"No key\");\n"
                   "  return { token: bearerToken, clientId: \"agent\", scopes: [] };\n"
                   "}\n")
EXPORT = "export { authHandler as GET, authHandler as POST };\n"


def route(call, verifier=OPEN_VERIFIER, imports=IMPORT, handler=HANDLER):
    return imports + handler + verifier + "const authHandler = %s;\n" % call + EXPORT


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        self.assertEqual(where(run_check(auth_011, demo_app("vulnerable"))), [(ROUTE, 32)])

    def test_vulnerable_trace(self):
        app = demo_app("vulnerable")
        found = run_check(auth_011, app)["findings"][0]
        self.assertEqual(steps(found), [("flaw", ROUTE, 32), ("missing", ROUTE, 28), ("impact", None, None)])
        self.assertEqual(found["confidence"], "high")
        self.assertIn("return undefined", line_text(app, ROUTE, 28))
        self.assertIn("requiredScopes", line_text(app, ROUTE, 32))
        self.assertEqual(found["headline"], "Anyone can use your MCP server's tools without signing in")

    def test_fixed_app(self):
        self.assertEqual(run_check(auth_011, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, source, extra=None):
        files = {ROUTE: source}
        files.update(extra or {})
        with TempProject(files) as root:
            return run_check(auth_011, root)

    def test_no_options_fires(self):
        result = self.check(route("withMcpAuth(handler, verifyToken)"))
        self.assertEqual(where(result), [(ROUTE, 9)])
        self.assertEqual(result["findings"][0]["confidence"], "high")

    def test_required_true_passes(self):
        self.assertEqual(self.check(route("withMcpAuth(handler, verifyToken, { required: true })"))["outcome"],
                         "passed")

    def test_required_false_fires(self):
        result = self.check(route("withMcpAuth(handler, verifyToken, { required: false })"))
        self.assertEqual(result["outcome"], "failed")
        self.assertIn("required: false", result["findings"][0]["trace"][0]["text"])

    def test_required_scopes_alone_fire(self):
        source = route('withMcpAuth(handler, verifyToken, { requiredScopes: ["read"] })')
        self.assertEqual(self.check(source)["outcome"], "failed")

    def test_options_in_a_const(self):
        options = "const options = { required: true, resourceMetadataPath: \"/.well-known/x\" };\n"
        self.assertEqual(self.check(options + route("withMcpAuth(handler, verifyToken, options)"))["outcome"],
                         "passed")
        options = "const options: Options = { requiredScopes: [\"read\"] };\n"
        self.assertEqual(self.check(options + route("withMcpAuth(handler, verifyToken, options)"))["outcome"],
                         "failed")

    def test_options_that_cannot_be_read(self):
        for call in ("withMcpAuth(handler, verifyToken, makeOptions())",
                     "withMcpAuth(handler, verifyToken, { required: isProduction })",
                     "withMcpAuth(handler, verifyToken, { ...defaults })",
                     "withMcpAuth(handler, verifyToken, { required: true, ...overrides })"):
            with self.subTest(call):
                result = self.check(route(call))
                self.assertEqual(result["outcome"], "could_not_check")
                self.assertIn("%s:9" % ROUTE, result["reason"])

    def test_spread_before_required_true_is_overridden(self):
        source = route("withMcpAuth(handler, verifyToken, { ...defaults, required: true })")
        self.assertEqual(self.check(source)["outcome"], "passed")

    def test_a_verifier_that_throws_passes(self):
        self.assertEqual(self.check(route("withMcpAuth(handler, verifyToken)", CLOSED_VERIFIER))["outcome"], "passed")

    def test_a_verifier_written_in_place(self):
        call = ("withMcpAuth(handler, async (req, token) => {\n"
                "  if (!token) return null;\n"
                "  return { token, clientId: \"agent\", scopes: [] };\n"
                "})")
        result = self.check(route(call, verifier=""))
        self.assertEqual(steps(result["findings"][0])[1], ("missing", ROUTE, 6))
        call = ("withMcpAuth(handler, async (req, token) => {\n"
                "  if (!token) throw new Error(\"No key\");\n"
                "  return { token, clientId: \"agent\", scopes: [] };\n"
                "})")
        self.assertEqual(self.check(route(call, verifier=""))["outcome"], "passed")

    def test_ways_a_verifier_answers_no_caller(self):
        bodies = {
            "a bare return": "  if (!token) return;\n  return { token, clientId: \"a\", scopes: [] };\n",
            "a conditional": "  return token ? { token, clientId: \"a\", scopes: [] } : undefined;\n",
            "a line break after return": "  if (!token) {\n    return\n  }\n  throw new Error(\"x\");\n",
            "running off the end": "  if (!token) throw new Error(\"No key\");\n  console.log(token);\n",
        }
        for name, body in bodies.items():
            with self.subTest(name):
                verifier = "function verifyToken(req, token) {\n%s}\n" % body
                result = self.check(route("withMcpAuth(handler, verifyToken)", verifier))
                self.assertEqual(result["outcome"], "failed")
                self.assertEqual(result["findings"][0]["confidence"], "high")

    def test_a_verifier_that_cannot_be_read_is_medium(self):
        imports = IMPORT + 'import { verifyToken } from "@acme/auth";\n'
        result = self.check(route("withMcpAuth(handler, verifyToken)", verifier="", imports=imports))
        self.assertEqual(where(result), [(ROUTE, 6)])
        found = result["findings"][0]
        self.assertEqual(found["confidence"], "medium")
        self.assertIsNone(found["trace"][1]["location"])
        verifier = "const verifyToken = async (req, token) => {\n  return lookUpKey(token);\n};\n"
        result = self.check(route("withMcpAuth(handler, verifyToken)", verifier))
        self.assertEqual(result["findings"][0]["confidence"], "medium")

    def test_a_verifier_in_a_project_module(self):
        imports = IMPORT + 'import { verifyToken } from "@/lib/mcpAuth";\n'
        source = route("withMcpAuth(handler, verifyToken)", verifier="", imports=imports)
        module = "export " + OPEN_VERIFIER
        result = self.check(source, {"lib/mcpAuth.ts": module})
        self.assertEqual(steps(result["findings"][0])[1], ("missing", "lib/mcpAuth.ts", 2))
        result = self.check(source, {"lib/mcpAuth.ts": "export " + CLOSED_VERIFIER})
        self.assertEqual(result["outcome"], "passed")

    def test_tools_that_read_the_caller_pass(self):
        for read in ("async (args, extra) => { if (!extra.authInfo) throw new Error(\"x\"); return { content: [] }; }",
                     "async (args, ctx) => { const who = ctx.http?.authInfo; return { content: [] }; }",
                     "async (args, { authInfo }) => ({ content: [] })"):
            with self.subTest(read):
                handler = ("const handler = createMcpHandler((server) => {\n"
                           "  server.registerTool(\"list\", {}, %s);\n});\n" % read)
                self.assertEqual(self.check(route("withMcpAuth(handler, verifyToken)", handler=handler))["outcome"],
                                 "passed")

    def test_tools_in_an_imported_module_that_read_the_caller(self):
        imports = IMPORT + 'import { registerTools } from "./tools";\n'
        handler = "const handler = createMcpHandler((server) => registerTools(server));\n"
        tools = ("export function registerTools(server) {\n"
                 "  server.registerTool(\"list\", {}, async (args, extra) => {\n"
                 "    if (!extra.authInfo) throw new Error(\"Sign in\");\n"
                 "    return { content: [] };\n  });\n}\n")
        source = route("withMcpAuth(handler, verifyToken)", imports=imports, handler=handler)
        self.assertEqual(self.check(source, {"app/api/mcp/tools.ts": tools})["outcome"], "passed")

    def test_a_caller_kept_in_request_scoped_storage_counts(self):
        imports = IMPORT + 'import { callerStore } from "@/lib/mcp/context";\n'
        context = ('import { AsyncLocalStorage } from "node:async_hooks";\n'
                   "export const callerStore = new AsyncLocalStorage();\n"
                   "export function caller() {\n  const found = callerStore.getStore();\n"
                   "  if (!found) throw new Error(\"No caller\");\n  return found;\n}\n")
        source = route("withMcpAuth(handler, verifyToken)", imports=imports)
        self.assertEqual(self.check(source, {"lib/mcp/context.ts": context})["outcome"], "passed")
        mention = route("withMcpAuth(handler, verifyToken)", handler=HANDLER + "// AsyncLocalStorage later\n")
        self.assertEqual(self.check(mention)["outcome"], "failed", "a comment does not count")

    def test_the_verifier_naming_auth_info_does_not_count(self):
        verifier = ("const verifyToken = async (req, token) => {\n"
                    "  if (!token) return undefined;\n"
                    "  const authInfo = { token, clientId: \"a\", scopes: [] };\n"
                    "  return { ...authInfo, extra: { authInfo } };\n};\n")
        self.assertEqual(self.check(route("withMcpAuth(handler, verifyToken)", verifier))["outcome"], "failed")

    def test_other_names_and_packages(self):
        for imports in ('import { experimental_withMcpAuth as withMcpAuth } from "@vercel/mcp-adapter";\n',
                        'import { withMcpAuth } from "@vercel/mcp-adapter";\n',
                        'import { createMcpHandler } from "mcp-handler";\nimport { withMcpAuth } from "mcp-handler";\n'):
            with self.subTest(imports):
                result = self.check(route("withMcpAuth(handler, verifyToken)", imports=imports))
                self.assertEqual(result["outcome"], "failed")
        imports = 'import { withMcpAuth as guard } from "mcp-handler";\n'
        self.assertEqual(self.check(route("guard(handler, verifyToken)", imports=imports))["outcome"], "failed")

    def test_another_packages_wrapper_is_not_read(self):
        imports = 'import { withMcpAuth } from "./ourAuth";\n'
        self.assertEqual(self.check(route("withMcpAuth(handler, verifyToken)", imports=imports))["outcome"], "passed")

    def test_comments_and_strings_never_count(self):
        source = (IMPORT + HANDLER + OPEN_VERIFIER
                  + "// const authHandler = withMcpAuth(handler, verifyToken);\n"
                  + "const note = \"withMcpAuth(handler, verifyToken)\";\n"
                  + "const authHandler = withMcpAuth(handler, verifyToken, { required: true });\n" + EXPORT)
        self.assertEqual(self.check(source)["outcome"], "passed")
        source = route("withMcpAuth(handler, verifyToken)",
                       handler=HANDLER + "// tools read extra.authInfo later\nconst s = \"ctx.authInfo\";\n")
        self.assertEqual(self.check(source)["outcome"], "failed")

    def test_no_mcp_server_passes(self):
        self.assertEqual(self.check("export const GET = () => new Response(\"ok\");\n")["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
