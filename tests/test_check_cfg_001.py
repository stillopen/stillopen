import unittest

import _path  # noqa: F401
from checks import cfg_001
from fixtures import TempProject, demo_app, run_check, where

BILLING = "services/billing/app/main.py"
FASTAPI = ("from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\n\napp = FastAPI()\n"
           "app.add_middleware(CORSMiddleware, allow_origins=%s, allow_credentials=%s)\n")
ROUTE = "app/api/data/route.ts"


def route(check, value="origin"):
    return ("export async function GET(req: Request) {\n"
            "  const origin = req.headers.get(\"origin\") ?? \"\";\n"
            "  const res = Response.json({ ok: true });\n"
            "  %s\n"
            "    res.headers.set(\"Access-Control-Allow-Origin\", %s);\n"
            "    res.headers.set(\"Access-Control-Allow-Credentials\", \"true\");\n"
            "  }\n"
            "  return res;\n"
            "}\n") % (check, value)


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(cfg_001, demo_app("vulnerable"))
        self.assertEqual(where(result), [(BILLING, 9)])
        self.assertEqual(result["findings"][0]["headline"], "Any website can read your signed-in users' data from your API")

    def test_fixed_app(self):
        self.assertEqual(run_check(cfg_001, demo_app("fixed"))["outcome"], "passed")


class PythonTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(cfg_001, root)

    def outcome(self, rel, text):
        return self.check({rel: text})["outcome"]

    def test_starlette_and_fastapi(self):
        self.assertEqual(self.outcome("main.py", FASTAPI % ('["*"]', "True")), "failed")
        self.assertEqual(self.outcome("main.py", FASTAPI % ('["https://app.example.com"]', "True")), "passed")
        self.assertEqual(self.outcome("main.py", FASTAPI % ('["*"]', "False")), "passed")
        listed = ("from starlette.middleware import Middleware\nfrom starlette.middleware.cors import CORSMiddleware\n"
                  "middleware = [Middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)]\n")
        self.assertEqual(where(self.check({"app.py": listed})), [("app.py", 3)])

    def test_flask_cors(self):
        base = "from flask import Flask\nfrom flask_cors import CORS\napp = Flask(__name__)\n"
        self.assertEqual(self.outcome("app.py", base + "CORS(app, supports_credentials=True)\n"), "failed")
        self.assertEqual(self.outcome("app.py", base + "CORS(app, resources={r'/api/*': {'origins': '*'}}, "
                                                       "supports_credentials=True)\n"), "failed")
        self.assertEqual(self.outcome("app.py", base + "CORS(app, origins=['https://app.example.com'], "
                                                       "supports_credentials=True)\n"), "passed")
        self.assertEqual(self.outcome("app.py", base + "CORS(app)\n"), "passed")
        configured = {"app.py": base + "CORS(app, supports_credentials=True)\n",
                      "config.py": "CORS_ORIGINS = ['https://app.example.com']\n"}
        self.assertEqual(self.check(configured)["outcome"], "passed")

    def test_names_and_factories(self):
        tutorial = ("from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\n\napp = FastAPI()\n"
                    "origins = [\"*\"]\napp.add_middleware(CORSMiddleware, allow_origins=origins, "
                    "allow_credentials=True)\n")
        self.assertEqual(where(self.check({"main.py": tutorial})), [("main.py", 6)])
        listed = tutorial.replace('origins = ["*"]', 'origins = ["https://app.example.com"]')
        self.assertEqual(self.outcome("main.py", listed), "passed")
        factory = "from flask_cors import CORS\ncors = CORS()\n\n\ndef create_app(app):\n" \
                  "    cors.init_app(app, supports_credentials=True)\n"
        self.assertEqual(self.outcome("app.py", factory), "failed")

    def test_django_cors_headers(self):
        for name in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"):
            with self.subTest(name):
                text = "DEBUG = False\n%s = True\nCORS_ALLOW_CREDENTIALS = True\n" % name
                self.assertEqual(where(self.check({"site/settings.py": text})), [("site/settings.py", 2)])
        self.assertEqual(self.outcome("site/settings.py", "CORS_ALLOW_ALL_ORIGINS = True\n"), "passed")

    def test_handwritten(self):
        view = ("def cors(request, response):\n    origin = request.headers.get('origin')\n%s"
                "    response.headers['Access-Control-Allow-Origin'] = origin\n"
                "    response.headers['Access-Control-Allow-Credentials'] = 'true'\n    return response\n")
        cases = {
            "none": ("", "failed"),
            "is_none": ("    if origin is None:\n        return response\n", "failed"),
            "contains": ("    if 'example.com' not in origin:\n        return response\n", "failed"),
            "suffix": ("    if not origin.endswith('example.com'):\n        return response\n", "failed"),
            "prefix": ("    if not origin.startswith('https://app.example.com'):\n        return response\n", "failed"),
            "search": ("    if not re.search(r'example\\.com', origin):\n        return response\n", "failed"),
            "allowlist": ("    if origin not in ALLOWED:\n        return response\n", "passed"),
            "dot_suffix": ("    if not origin.endswith('.example.com'):\n        return response\n", "passed"),
            "fullmatch": ("    if not re.fullmatch(r'https://[a-z]+\\.example\\.com', origin):\n"
                          "        return response\n", "passed"),
            "function": ("    if not is_allowed(origin):\n        return response\n", "passed"),
        }
        for name, (check, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome("cors.py", view % check), expected)
        no_credentials = ("def cors(request, response):\n    origin = request.headers.get('origin')\n"
                          "    response.headers['Access-Control-Allow-Origin'] = origin\n")
        self.assertEqual(self.outcome("cors.py", no_credentials), "passed")
        result = self.check({"cors.py": view % "    if 'example.com' in origin:\n        pass\n"})
        self.assertEqual(result["findings"][0]["headline"], "Look-alike websites can read your signed-in users' data")


class JavaScriptTest(unittest.TestCase):
    def outcome(self, rel, text):
        with TempProject({rel: text}) as root:
            return run_check(cfg_001, root)["outcome"]

    def test_cors_package(self):
        head = "import cors from \"cors\";\nimport express from \"express\";\nconst app = express();\n"
        cases = {
            "origin_true": ("app.use(cors({ origin: true, credentials: true }));\n", "failed"),
            "always": ("app.use(cors({ origin: (origin, cb) => cb(null, true), credentials: true }));\n", "failed"),
            "echo": ("app.use(cors({ origin: (origin) => origin, credentials: true }));\n", "failed"),
            "listed": ("app.use(cors({ origin: [\"https://app.example.com\"], credentials: true }));\n", "passed"),
            "decides": ("app.use(cors({ origin: (o, cb) => cb(null, allowed.includes(o)), credentials: true }));\n",
                        "passed"),
            "no_credentials": ("app.use(cors({ origin: true }));\n", "passed"),
            "star": ("app.use(cors({ origin: \"*\", credentials: true }));\n", "passed"),
        }
        for name, (line, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome("server.ts", head + line), expected)
        self.assertEqual(self.outcome("client.ts", "fetch(url, { credentials: \"include\" });\n"), "passed")

    def test_options_by_name_and_other_frameworks(self):
        cases = {
            "variable": "const corsOptions = { origin: true, credentials: true };\napp.use(cors(corsOptions));\n",
            "typed": "const options: CorsOptions = {\n  origin: true,\n  credentials: true,\n};\n",
            "nest": "const app = await NestFactory.create(AppModule);\n"
                    "app.enableCors({ origin: true, credentials: true });\n",
            "echo_callback": "app.use(cors({ origin: (origin, cb) => cb(null, origin), credentials: true }));\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome("server.ts", text), "failed")

    def test_per_request_delegate_that_checks_first(self):
        text = ("const corsOptionsDelegate = function (req, callback) {\n"
                "  if (allowlist.includes(req.header('Origin'))) {\n"
                "    callback(null, { origin: true, credentials: true });\n"
                "  } else {\n    callback(null, { origin: false });\n  }\n};\n"
                "app.use(cors(corsOptionsDelegate));\n")
        self.assertEqual(self.outcome("server.ts", text), "passed")

    def test_per_request_delegate_kept_in_a_name(self):
        """Reported: the cors README's per-request options, chosen after the origin is checked and kept in a name."""
        head = "import cors from \"cors\";\nimport express from \"express\";\nconst app = express();\n"
        readme = ("app.use(cors((req, callback) => {\n  let options = { origin: false };\n"
                  "  if (allowlist.includes(req.header(\"Origin\"))) {\n    options = { origin: true, credentials: true };\n"
                  "  }\n  callback(null, options);\n}));\n")
        self.assertEqual(self.outcome("server.ts", head + readme), "passed")
        older = ("var corsOptionsDelegate = function (req, callback) {\n  var corsOptions;\n"
                 "  if (allowlist.indexOf(req.header('Origin')) !== -1) {\n"
                 "    corsOptions = { origin: true, credentials: true };\n  } else {\n    corsOptions = { origin: false };\n"
                 "  }\n  callback(null, corsOptions);\n};\napp.use(cors(corsOptionsDelegate));\n")
        self.assertEqual(self.outcome("server.ts", head + older), "passed")
        helper = ("app.use(cors(async (req, cb) => {\n  if (await isAllowed(req)) {\n"
                  "    return cb(null, { origin: true, credentials: true });\n  }\n  cb(null, { origin: false });\n}));\n")
        self.assertEqual(self.outcome("server.ts", head + helper), "passed")
        cases = {
            "no check": "app.use(cors((req, callback) => {\n  let options = { origin: true, credentials: true };\n"
                        "  callback(null, options);\n}));\n",
            "a decision on the path alone": "app.use(cors((req, cb) => {\n  if (req.path.startsWith(\"/public\")) {\n"
                                            "    return cb(null, { origin: true, credentials: true });\n  }\n"
                                            "  cb(null, { origin: false });\n}));\n",
            "chosen before the check": "app.use(cors((req, cb) => {\n  const options = { origin: true, credentials: true };"
                                       "\n  if (allowlist.includes(req.header(\"Origin\"))) log();\n"
                                       "  cb(null, options);\n}));\n",
            "not given to the callback": "function make(req) {\n  if (allowlist.includes(req.header(\"Origin\"))) log();\n"
                                         "  const options = { origin: true, credentials: true };\n  return cors(options);\n}\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome("server.ts", head + text), "failed")

    def test_origin_regex(self):
        """The cors package tests a regular expression against the request's origin, so /acme\\.example$/ lets
        evilacme.example in."""
        head = "import cors from \"cors\";\nimport express from \"express\";\nconst app = express();\n"
        cases = {
            "suffix only": ("app.use(cors({ origin: /acme\\.example$/, credentials: true }));\n", "failed"),
            "in a list": ("app.use(cors({ origin: [\"https://a.example\", /acme\\.example$/], credentials: true }));\n",
                          "failed"),
            "no end": ("app.use(cors({ origin: /^https:\\/\\/acme\\.example/, credentials: true }));\n", "failed"),
            "anchored": ("app.use(cors({ origin: /^https:\\/\\/app\\.acme\\.example$/, credentials: true }));\n", "passed"),
            "a dot before the host": ("app.use(cors({ origin: /\\.acme\\.example$/, credentials: true }));\n", "passed"),
            "no credentials": ("app.use(cors({ origin: /acme\\.example$/ }));\n", "passed"),
            "in a comment": ("// app.use(cors({ origin: /acme\\.example$/, credentials: true }));\n", "passed"),
            "in a string": ("const s = \"cors({ origin: /acme.example$/, credentials: true })\";\n", "passed"),
        }
        for name, (line, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome("server.ts", head + line), expected)
        with TempProject({"server.ts": head + cases["suffix only"][0]}) as root:
            result = run_check(cfg_001, root)
        self.assertEqual(result["findings"][0]["headline"], "Look-alike websites can read your signed-in users' data")

    def test_origin_function_by_substring(self):
        head = "import cors from \"cors\";\nimport express from \"express\";\nconst app = express();\n"
        cases = {
            "a suffix": ("app.use(cors({ origin: (origin, cb) => cb(null, origin.endsWith(\"acme.example\")), "
                         "credentials: true }));\n", "failed"),
            "a regex": ("app.use(cors({ origin: (origin, cb) => cb(null, /acme\\.example$/.test(origin)), credentials: true "
                        "}));\n", "failed"),
            "includes in a block": ("app.use(cors({ origin: function (origin, callback) {\n  if (origin.includes("
                                    "\"acme\")) return callback(null, true);\n  callback(new Error(\"no\"));\n}, "
                                    "credentials: true }));\n", "failed"),
            "a dot before the suffix": ("app.use(cors({ origin: (origin, cb) => cb(null, !origin || origin.endsWith("
                                        "\".acme.example\")), credentials: true }));\n", "passed"),
            "a list": ("app.use(cors({ origin: function (origin, callback) {\n  if (!origin || allowlist.indexOf(origin)"
                       " !== -1) {\n    callback(null, true);\n  } else {\n    callback(new Error(\"no\"));\n  }\n}, "
                       "credentials: true }));\n", "passed"),
            "origins loaded": ("app.use(cors({ origin: function (origin, callback) {\n  db.loadOrigins(function (error, "
                               "origins) {\n    callback(error, origins);\n  });\n}, credentials: true }));\n", "passed"),
            "a checking call": ("app.use(cors({ origin: (origin, cb) => isAllowed(origin).then((ok) => cb(null, ok)), "
                                "credentials: true }));\n", "passed"),
            "no credentials": ("app.use(cors({ origin: (origin, cb) => cb(null, origin.endsWith(\"acme.example\")) }));\n",
                               "passed"),
        }
        for name, (line, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome("server.ts", head + line), expected)

    def test_header_set_in_a_helper(self):
        """Reported: the header is set in a helper from its parameter, and the caller checks the origin first."""
        helper = ("function allowCors(res, origin) {\n  res.setHeader(\"Access-Control-Allow-Origin\", origin);\n"
                  "  res.setHeader(\"Access-Control-Allow-Credentials\", \"true\");\n}\n")
        express = ("const ALLOWED = new Set([\"https://app.example.com\"]);\n" + helper
                   + "app.use((req, res, next) => {\n  const origin = req.headers.origin;\n%s  next();\n});\n")
        self.assertEqual(self.outcome("server.ts", express % "  if (ALLOWED.has(origin)) allowCors(res, origin);\n"),
                         "passed")
        nextjs = ("import { NextResponse, type NextRequest } from \"next/server\";\n"
                  "const ALLOWED = new Set([\"https://app.example.com\"]);\n"
                  "const allowCors = (res: NextResponse, origin: string): void => {\n"
                  "  res.headers.set(\"Access-Control-Allow-Origin\", origin);\n"
                  "  res.headers.set(\"Access-Control-Allow-Credentials\", \"true\");\n};\n"
                  "export function middleware(req: NextRequest) {\n  const origin = req.headers.get(\"origin\") ?? \"\";\n"
                  "  const res = NextResponse.next();\n%s  return res;\n}\n")
        self.assertEqual(self.outcome("middleware.ts", nextjs % "  if (ALLOWED.has(origin)) allowCors(res, origin);\n"),
                         "passed")
        self.assertEqual(self.outcome("server.ts", express % "  allowCors(res, \"https://app.example.com\");\n"),
                         "passed")
        itself = helper.replace("{\n", "{\n  if (!ALLOWED.has(origin)) return;\n", 1)
        self.assertEqual(self.outcome("server.ts", express.replace(helper, itself) % "  allowCors(res, origin);\n"),
                         "passed")
        headers = ("const ALLOWED = [\"https://app.example.com\"];\nfunction corsHeaders(origin: string) {\n"
                   "  return { \"Access-Control-Allow-Origin\": origin, \"Access-Control-Allow-Credentials\": \"true\" };\n"
                   "}\nexport async function GET(req: Request) {\n  const origin = req.headers.get(\"origin\") ?? \"\";\n%s"
                   "  return Response.json({}, { headers: corsHeaders(origin) });\n}\n")
        self.assertEqual(self.outcome(ROUTE, headers % "  if (!ALLOWED.includes(origin)) return new Response(null, "
                                                       "{ status: 403 });\n"), "passed")
        self.assertEqual(self.outcome(ROUTE, headers % ""), "failed")
        failing = {
            "no check": (express % "  allowCors(res, origin);\n", "never checked"),
            "a substring check": (express % "  if (origin.includes(\"example.com\")) allowCors(res, origin);\n",
                                  "only checked by substring"),
            "next.js, no check": (nextjs % "  allowCors(res, origin);\n", "never checked"),
            "a parameter of another name": (
                helper.replace("origin", "o") + "app.use((req, res, next) => {\n  allowCors(res, req.headers.origin);\n  next();\n});\n",
                "never checked"),
            "one of two callers checks": (
                "const ALLOWED = new Set();\n" + helper + "function good(req, res) {\n  const origin = req.headers.origin;\n"
                "  if (ALLOWED.has(origin)) allowCors(res, origin);\n}\nfunction bad(req, res) {\n"
                "  allowCors(res, req.headers.origin);\n}\n", "never checked"),
        }
        for name, (text, why) in failing.items():
            with self.subTest(name):
                rel = "middleware.ts" if name.startswith("next") else "server.ts"
                with TempProject({rel: text}) as root:
                    result = run_check(cfg_001, root)
                self.assertEqual(result["outcome"], "failed")
                self.assertIn(why, result["findings"][0]["actually"])

    def test_checks_inside_the_header_value(self):
        text = ("export async function GET(req: Request) {\n  const origin = req.headers.get(\"origin\") ?? \"\";\n"
                "  return new Response(\"ok\", { headers: {\n"
                "    \"Access-Control-Allow-Origin\": allowedOrigins.includes(origin) ? origin : \"\",\n"
                "    \"Access-Control-Allow-Credentials\": \"true\",\n  } });\n}\n")
        self.assertEqual(self.outcome(ROUTE, text), "passed")
        express = ("app.use((req, res, next) => {\n  const origin = req.headers.origin;\n"
                   "  res.setHeader(\"Access-Control-Allow-Origin\", ALLOWED.has(origin) ? origin : \"null\");\n"
                   "  res.setHeader(\"Access-Control-Allow-Credentials\", \"true\");\n  next();\n});\n")
        self.assertEqual(self.outcome("server.ts", express), "passed")

    def test_handwritten(self):
        cases = {
            "none": ("{", "failed"),
            "null_only": ("if (origin !== null) {", "failed"),
            "includes": ("if (origin.includes(\"example.com\")) {", "failed"),
            "suffix": ("if (origin.endsWith(\"example.com\")) {", "failed"),
            "prefix": ("if (origin.startsWith(\"https://app.example.com\")) {", "failed"),
            "regex": ("if (/example\\.com/.test(origin)) {", "failed"),
            "exact": ("if (origin === \"https://app.example.com\") {", "passed"),
            "allowlist": ("if (ALLOWED.includes(origin)) {", "passed"),
            "set": ("if (allowed.has(origin)) {", "passed"),
            "dot_suffix": ("if (origin.endsWith(\".example.com\")) {", "passed"),
            "anchored": ("if (/^https:\\/\\/app\\.example\\.com$/.test(origin)) {", "passed"),
            "function": ("if (isAllowedOrigin(origin)) {", "passed"),
        }
        for name, (check, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(ROUTE, route(check)), expected)
        direct = route("{", "req.headers.get(\"origin\")!")
        self.assertEqual(self.outcome(ROUTE, direct), "failed")
        static = route("{", "\"https://app.example.com\"")
        self.assertEqual(self.outcome(ROUTE, static), "passed")
        star = route("{", "\"*\"")
        self.assertEqual(self.outcome(ROUTE, star), "passed")

    def test_where_it_points(self):
        with TempProject({ROUTE: route("{")}) as root:
            result = run_check(cfg_001, root)
        self.assertEqual(where(result), [(ROUTE, 5)])
        self.assertIn("the origin is never checked", result["findings"][0]["actually"])


if __name__ == "__main__":
    unittest.main()
