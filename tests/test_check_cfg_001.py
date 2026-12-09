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
