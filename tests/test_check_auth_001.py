import unittest

import _path  # noqa: F401
from checks import auth_001
from fixtures import TempProject, demo_app, line_text, run_check, steps, where

IMPORT = 'import { createClient } from "@supabase/supabase-js";\n'
ANON = "process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!"
CLIENT = "lib/supabaseBrowser.ts"


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        self.assertEqual(where(run_check(auth_001, demo_app("vulnerable"))), [("lib/supabaseBrowser.ts", 5)])

    def test_vulnerable_trace(self):
        app = demo_app("vulnerable")
        found = run_check(auth_001, app)["findings"][0]
        self.assertEqual(steps(found), [("flaw", CLIENT, 5), ("missing", CLIENT, 11), ("impact", None, None)])
        self.assertEqual(found["trace"][1]["mentions"], [11])
        self.assertIn('// flowType: "pkce"', line_text(app, CLIENT, 11))
        self.assertEqual(found["headline"], "A link can sign people into someone else's account")

    def test_mentions_outside_the_call_do_not_count(self):
        source = '// remember flowType later\n' + IMPORT + "export const s = createClient(url, %s);\n" % ANON
        with TempProject({"lib/client.ts": source}) as root:
            found = run_check(auth_001, root)["findings"][0]
        self.assertEqual(found["trace"][1]["mentions"], [])
        self.assertIsNone(found["trace"][1]["location"])

    def test_fixed_app(self):
        self.assertEqual(run_check(auth_001, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, source):
        with TempProject({"lib/client.ts": source}) as root:
            return run_check(auth_001, root)

    def test_defaults_fire(self):
        self.assertEqual(where(self.check(IMPORT + "export const s = createClient(url, %s);\n" % ANON)),
                         [("lib/client.ts", 2)])

    def test_detect_session_off_passes(self):
        source = IMPORT + "createClient(url, %s, { auth: { detectSessionInUrl: false } });\n" % ANON
        self.assertEqual(self.check(source)["outcome"], "passed")

    def test_implicit_flow_written_out_fires(self):
        source = IMPORT + "createClient(url, %s, { auth: { flowType: 'implicit' } });\n" % ANON
        self.assertEqual(self.check(source)["outcome"], "failed")

    def test_server_client_is_skipped(self):
        source = IMPORT + "createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n"
        self.assertEqual(self.check(source)["outcome"], "passed")

    def test_server_only_files_are_skipped(self):
        source = IMPORT + "export async function GET() {\n  const s = createClient(url, %s);\n}\n" % ANON
        for rel in ("app/auth/callback/route.ts", "src/app/api/me/route.js", "pages/api/me.ts", "middleware.ts",
                    "src/proxy.ts", "lib/session.server.ts"):
            with self.subTest(rel):
                with TempProject({rel: source}) as root:
                    self.assertEqual(run_check(auth_001, root)["outcome"], "passed")
        with TempProject({"lib/actions.ts": '"use server";\n' + source}) as root:
            self.assertEqual(run_check(auth_001, root)["outcome"], "passed")
        with TempProject({"app/login/page.tsx": '"use client";\n' + source}) as root:
            self.assertEqual(run_check(auth_001, root)["outcome"], "failed")
        for rel in ("src/lib/proxy.ts", "src/utils/middleware.ts", "src/features/app/route.ts"):
            with self.subTest(rel):
                with TempProject({rel: source}) as root:
                    self.assertEqual(run_check(auth_001, root)["outcome"], "failed")

    def test_server_processes_and_edge_functions_are_skipped(self):
        per_request = ("  const supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!, {\n"
                       "    global: { headers: { Authorization: req.headers.authorization! } },\n  });\n")
        express = ('import express from "express";\n' + IMPORT + "const app = express();\n"
                   'app.get("/api/todos", async (req, res) => {\n' + per_request + "});\n")
        edge = (IMPORT + "Deno.serve(async (req) => {\n"
                '  const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, {\n'
                '    global: { headers: { Authorization: req.headers.get("Authorization")! } },\n  });\n});\n')
        cases = {"server/index.ts": express, "supabase/functions/list-todos/index.ts": edge,
                 "functions/todos.ts": edge.replace("@supabase/supabase-js", "npm:@supabase/supabase-js@2"),
                 "server/routes.ts": IMPORT + "export async function list(req, res) {\n" + per_request + "}\n",
                 "lib/admin.ts": 'import "server-only";\n' + IMPORT + "export const s = createClient(url, %s);\n" % ANON}
        for rel, source in cases.items():
            with self.subTest(rel):
                with TempProject({rel: source}) as root:
                    self.assertEqual(run_check(auth_001, root)["outcome"], "passed")
        # A browser module that loads supabase-js from a CDN or through npm: is still read.
        for module in ("https://esm.example/@supabase/supabase-js@2", "npm:@supabase/supabase-js@2",
                       "https://cdn.example/npm/@supabase/supabase-js@2/+esm"):
            with self.subTest(module):
                source = IMPORT.replace("@supabase/supabase-js", module) + "export const s = createClient(url, %s);\n" % ANON
                self.assertEqual(where(self.check(source)), [("lib/client.ts", 2)])
        # Reading a request header elsewhere in a browser file does not make its client a server one.
        browser = IMPORT + "export const s = createClient(url, %s);\nfetch(u, { headers: req.headers });\n" % ANON
        self.assertEqual(where(self.check(browser)), [("lib/client.ts", 2)])

    def test_options_in_a_variable_cannot_be_checked(self):
        source = IMPORT + "createClient(url, %s, options);\n" % ANON
        self.assertEqual(self.check(source)["outcome"], "could_not_check")

    def test_options_built_elsewhere_are_followed(self):
        safe_fn = ("export function memoryOptions() {\n  const store = {}\n  return {\n"
                   "    persistSession: false,\n    detectSessionInUrl: false,\n"
                   "    storage: { getItem: (key) => store[key] ?? null },\n  }\n}\n")
        unsafe_fn = "export function memoryOptions() {\n  return { persistSession: false }\n}\n"
        uses = IMPORT + 'import { memoryOptions } from "./memory.js";\n' \
                        "export const r = createClient(url, %s, { auth: memoryOptions() });\n" % ANON
        for helper, outcome in ((safe_fn, "passed"), (unsafe_fn, "failed")):
            with self.subTest(outcome):
                with TempProject({"lib/client.ts": uses, "lib/memory.js": helper}) as root:
                    self.assertEqual(run_check(auth_001, root)["outcome"], outcome)
        local = {
            "const": "const options = { auth: { detectSessionInUrl: false } };\n"
                     "createClient(url, %s, options);\n" % ANON,
            "arrow": "const authOptions = () => ({ flowType: 'pkce' });\n"
                     "createClient(url, %s, { auth: authOptions() });\n" % ANON,
            "arrow_block": "const build = () => {\n  return { auth: { detectSessionInUrl: false } };\n};\n"
                           "createClient(url, %s, build());\n" % ANON,
        }
        for name, body in local.items():
            with self.subTest(name):
                self.assertEqual(self.check(IMPORT + body)["outcome"], "passed")
        two_returns = ("function opts(dev) {\n  if (dev) return { detectSessionInUrl: true };\n"
                       "  return { detectSessionInUrl: false };\n}\ncreateClient(url, %s, { auth: opts(x) });\n" % ANON)
        self.assertEqual(self.check(IMPORT + two_returns)["outcome"], "could_not_check")

    def test_followed_values_must_be_unambiguous(self):
        browser = "createClient(URL, %s, options)" % ANON
        unresolved = {
            "two_locals": "export function adminClient() {\n  const options = { auth: { detectSessionInUrl: false } "
                          "};\n"
                          "  return createClient(URL, SERVICE_ROLE_KEY, options);\n}\n"
                          "export function browserClient() {\n  const options = { auth: { persistSession: true } };\n"
                          "  return %s;\n}\n" % browser,
            "shadowed": "const options = { auth: { flowType: 'pkce' } };\nexport function make() {\n"
                        "  const options = { auth: { flowType: 'implicit' } };\n  return %s;\n}\n" % browser,
            "parameter": "const options = { auth: { flowType: 'pkce' } };\n"
                         "export function makeClient(options) {\n  return %s;\n}\n" % browser,
            "reassigned": "let options = { auth: { flowType: 'pkce' } };\nif (legacy) options = { auth: {} };\n"
                          "export const c = %s;\n" % browser,
            "conditional_return": "function authOptions(isNative) {\n  if (isNative) {\n"
                                  "    return { flowType: 'pkce', detectSessionInUrl: false };\n  }\n}\n"
                                  "createClient(url, %s, { auth: authOptions(native) });\n" % ANON,
            "early_return": "function authOptions() {\n  if (x) return base;\n  return { detectSessionInUrl: false };\n"
                            "}\n"
                            "createClient(url, %s, { auth: authOptions() });\n" % ANON,
            "nested_return": "function authOptions() {\n  [1].map(() => { return { flowType: 'pkce' }; });\n}\n"
                             "createClient(url, %s, { auth: authOptions() });\n" % ANON,
            "parameter_value": "function authOptions(flowType) { return { flowType, persistSession: true }; }\n"
                               "createClient(url, %s, { auth: authOptions('pkce') });\n" % ANON,
            "spread_only": "createClient(url, %s, { auth: { ...base } });\n" % ANON,
            "spread_after_key": "createClient(url, %s, { auth: { detectSessionInUrl: false, ...overrides } "
                                "});\n" % ANON,
            "spread_options": "const options = { ...base };\ncreateClient(url, %s, options);\n" % ANON,
        }
        for name, body in unresolved.items():
            with self.subTest(name):
                self.assertEqual(self.check(IMPORT + body)["outcome"], "could_not_check")
        resolved = {
            "spread_before_key": "createClient(url, %s, { auth: { ...base, detectSessionInUrl: false } });\n" % ANON,
            "conditional_literal_spread": "createClient(url, %s, { auth: { persistSession: true, "
                                          "detectSessionInUrl: false, ...(useCookies ? { storage: cookieStorage } : {}) "
                                          "} });\n" % ANON,
        }
        for name, body in resolved.items():
            with self.subTest(name):
                self.assertEqual(self.check(IMPORT + body)["outcome"], "passed")
        imported = {
            "lib/client.ts": IMPORT + 'import { clientOptions } from "./opts.js";\n'
                                      "export const c = createClient(url, %s, clientOptions());\n" % ANON,
            "lib/opts.js": "export function clientOptions() {\n  return { auth: { detectSessionInUrl: false } };\n}\n",
        }
        with TempProject(imported) as root:
            self.assertEqual(run_check(auth_001, root)["outcome"], "passed")
        re_exported = {
            "lib/client.ts": IMPORT + 'import { authOptions } from "./opts.js";\n'
                                      "export const c = createClient(url, %s, { auth: authOptions() });\n" % ANON,
            "lib/opts.js": "export const authOptions = makeAuthOptions;\nfunction inner() {\n"
                           "  const authOptions = () => ({ flowType: 'pkce' });\n  return authOptions;\n}\n",
        }
        with TempProject(re_exported) as root:
            self.assertEqual(run_check(auth_001, root)["outcome"], "could_not_check")

    def test_alias_and_type_arguments(self):
        source = ('import { createClient as make } from "@supabase/supabase-js";\n'
                  "export const s = make<Database>(url, %s);\n" % ANON)
        self.assertEqual(where(self.check(source)), [("lib/client.ts", 2)])

    def test_ssr_browser_client_is_not_flagged(self):
        source = ('import { createBrowserClient } from "@supabase/ssr";\n'
                  "createBrowserClient(url, %s);\n" % ANON)
        self.assertEqual(self.check(source)["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
