import unittest

import _path  # noqa: F401
from checks import cfg_004
from fixtures import TempProject, demo_app, run_check, where

ROUTE = "app/api/things/route.ts"
API = "api/main.py"


def js_catch(answer, error="err"):
    return ("export async function GET() {\n  try {\n    return Response.json(await load());\n"
            "  } catch (%s) {\n    %s\n  }\n}\n" % (error, answer))


def py_route(body):
    return ("from fastapi import FastAPI, HTTPException\nfrom fastapi.responses import JSONResponse\n"
            "app = FastAPI()\n\n\n@app.get('/things')\ndef things():\n    try:\n        return load()\n"
            "    except Exception as exc:\n        %s\n" % body)


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(cfg_004, demo_app("vulnerable"))
        self.assertEqual(where(result), [("app/api/export/route.ts", 19)])
        self.assertEqual(result["findings"][0]["actually"],
                         "app/api/export/route.ts answers with the error's stack trace.")

    def test_fixed_app(self):
        self.assertEqual(run_check(cfg_004, demo_app("fixed"))["outcome"], "passed")


class JavaScriptTest(unittest.TestCase):
    def outcome(self, text, rel=ROUTE):
        with TempProject({rel: text}) as root:
            return run_check(cfg_004, root)["outcome"]

    def test_error_text_in_responses(self):
        cases = {
            "message": "return Response.json({ error: err.message }, { status: 500 });",
            "no_status": "return NextResponse.json({ error: err.message });",
            "stack_400": "return res.status(400).json({ error: err.stack });",
            "express": "res.status(500).send(err.message);",
            "string": "return new Response(String(err), { status: 500 });",
            "to_string": "reply.send({ error: err.toString() });",
            "hono": "return c.json({ message: err.message }, 500);",
        }
        for name, answer in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(js_catch(answer)), "failed")

    def test_one_finding_per_file(self):
        handlers = "".join(
            "@app.get('/admin/job%d')\ndef job%d():\n    try:\n        return run()\n    except Exception as e:\n"
            "        raise HTTPException(status_code=500, detail=f'job failed: {e}')\n\n\n" % (n, n) for n in range(12))
        files = {"api/admin.py": "from fastapi import FastAPI, HTTPException\napp = FastAPI()\n\n\n" + handlers,
                 "api/other.py": "from fastapi import HTTPException\n\n\n" + handlers.replace("job", "task")}
        with TempProject(files) as root:
            result = run_check(cfg_004, root)
        self.assertEqual(where(result), [("api/admin.py", 10), ("api/other.py", 9)])
        found = result["findings"][0]
        self.assertIn("in 12 places (lines 10, 18, 26", found["actually"])
        self.assertEqual(len(found["files"]), 10)
        self.assertIn("11 more places", found["trace"][1]["text"])

    def test_database_errors_outside_a_catch(self):
        route = ("export async function GET() {\n  const { data, error } = await db.from(\"t\").select();\n"
                 "  if (error) return NextResponse.json({ error: error.message }, { status: 500 });\n"
                 "  return NextResponse.json(data);\n}\n")
        with TempProject({ROUTE: route}) as root:
            self.assertEqual(where(run_check(cfg_004, root)), [(ROUTE, 3)])

    def test_safe_answers_pass(self):
        cases = {
            "generic": js_catch("return Response.json({ error: \"Something went wrong\" }, { status: 500 });"),
            "logged": js_catch("console.error(err.stack);\n    return Response.json({ error: \"Failed\" }, "
                               "{ status: 500 });"),
            "validation": js_catch("return NextResponse.json({ error: err.message }, { status: 400 });"),
            "express_400": js_catch("res.status(422).json({ error: err.message });"),
            "outside_400": "export function GET() {\n  return Response.json({ error: error.message }, "
                           "{ status: 400 });\n}\n",
            "outside_no_status": "export function GET() {\n  return Response.json({ message: error.message });\n}\n",
            "other_object": js_catch("return Response.json({ message: result.message }, { status: 500 });"),
            "not_a_response": js_catch("toast.json(err.message);"),
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(text), "passed")

    def test_typescript_casts_and_copied_messages(self):
        cases = {
            "cast": "return NextResponse.json({ error: (error as Error).message }, { status: 500 });",
            "ternary": "const message = error instanceof Error ? error.message : \"Unknown error\";\n"
                       "    return NextResponse.json({ error: message }, { status: 500 });",
            "shorthand": "const message = (error as Error).message;\n    return Response.json({ message });",
        }
        for name, answer in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(js_catch(answer, "error")), "failed")
        key_only = js_catch("const message = error.message;\n    console.error(message);\n"
                            "    return Response.json({ message: \"Failed\" }, { status: 500 });", "error")
        self.assertEqual(self.outcome(key_only), "passed")

    def test_named_and_positional_codes(self):
        cases = {
            "hono_400": ("return c.json({ error: err.message }, 400);", "passed"),
            "status_codes": ("res.status(StatusCodes.BAD_REQUEST).json({ error: err.message });", "passed"),
            "nest_style": ("return Response.json({ error: err.message }, { status: HttpStatus.BAD_REQUEST });",
                           "passed"),
            "hono_500": ("return c.json({ error: err.message }, 500);", "failed"),
        }
        for name, (answer, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(js_catch(answer)), expected)

    def test_express_error_handlers(self):
        handler = ("app.use((err, req, res, next) => {\n"
                   "  res.status(err.status || 500).json({ error: err.message });\n});\n")
        with TempProject({"server.js": handler}) as root:
            self.assertEqual(where(run_check(cfg_004, root)), [("server.js", 2)])
        typed = ("export function onError(err: Error, req: Request, res: Response, next: NextFunction) {\n"
                 "  res.status(500).send(err.message);\n}\n")
        self.assertEqual(self.outcome(typed, "src/errors.ts"), "failed")
        middleware = "app.use((req, res, next) => {\n  res.status(500).json({ error: job.message });\n});\n"
        self.assertEqual(self.outcome(middleware, "server.js"), "passed")

    def test_client_files_are_left_out(self):
        self.assertEqual(self.outcome("\"use client\";\n" + js_catch("res.json({ e: err.stack });")), "passed")
        self.assertEqual(self.outcome(js_catch("res.json({ e: err.stack });"), "components/Form.tsx"), "passed")


class PythonTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(cfg_004, root)

    def outcome(self, text, rel=API):
        return self.check({rel: text})["outcome"]

    def test_error_text_in_responses(self):
        cases = {
            "raise": "raise HTTPException(status_code=500, detail=str(exc))",
            "json": "return JSONResponse({'error': repr(exc)}, status_code=500)",
            "route_dict": "return {'error': f'{exc}'}",
            "traceback": "return JSONResponse({'trace': traceback.format_exc()}, status_code=400)",
            "args": "raise HTTPException(500, detail=exc.args)",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(py_route(body)), "failed")
        flask = ("@app.route('/x')\ndef x():\n    try:\n        return run()\n    except ValueError as e:\n"
                 "        return jsonify(error=str(e)), 500\n")
        self.assertEqual(where(self.check({"app.py": flask})), [("app.py", 6)])

    def test_safe_answers_pass(self):
        cases = {
            "generic": "raise HTTPException(status_code=500, detail='Something went wrong')",
            "validation": "raise HTTPException(status_code=422, detail=str(exc))",
            "logged": "logger.exception('failed: %s', exc)\n        return JSONResponse({'error': 'failed'}, "
                      "status_code=500)",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(py_route(body)), "passed")
        helper = "def parse(text):\n    try:\n        return int(text)\n    except ValueError as e:\n        return str(e)\n"
        self.assertEqual(self.outcome(helper, "lib/parse.py"), "passed")

    def test_debug_modes(self):
        self.assertEqual(where(self.check({"site/settings.py": "SECRET_KEY = 'x'\nDEBUG = True\n"})),
                         [("site/settings.py", 2)])
        self.assertEqual(self.outcome("from fastapi import FastAPI\napp = FastAPI(debug=True)\n", "main.py"),
                         "failed")
        flask = "if __name__ == '__main__':\n    app.run(host='0.0.0.0', port=8000, debug=True)\n"
        self.assertEqual(self.outcome(flask, "app.py"), "failed")

    def test_debug_left_alone(self):
        cases = {
            "site/settings/dev.py": "DEBUG = True\n",
            "site/settings_test.py": "DEBUG = True\n",
            "site/settings.py": "import os\nDEBUG = os.environ.get('DEBUG') == '1'\n",
            "app.py": "if __name__ == '__main__':\n    app.run(debug=True)\n",
            "main.py": "app = FastAPI(debug=settings.debug)\n",
        }
        for rel, text in cases.items():
            with self.subTest(rel):
                self.assertEqual(self.outcome(text, rel), "passed")

    def test_named_status_codes(self):
        cases = {
            "drf": "return Response({'error': str(exc)}, status=status.HTTP_400_BAD_REQUEST)",
            "fastapi": "raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))",
            "httpstatus": "raise HTTPException(HTTPStatus.BAD_REQUEST, detail=str(exc))",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(py_route(body)), "passed")
        server = "raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc))"
        self.assertEqual(self.outcome(py_route(server)), "failed")

    def test_base_settings_overridden_elsewhere(self):
        files = {"site/settings/base.py": "DEBUG = True\n", "site/settings/production.py":
                 "from .base import *\nDEBUG = False\n"}
        self.assertEqual(self.check(files)["outcome"], "passed")
        env = {"site/settings/base.py": "DEBUG = True\n", "site/settings/production.py":
               "import os\nDEBUG = os.environ.get('DEBUG') == '1'\n"}
        self.assertEqual(self.check(env)["outcome"], "passed")

    def test_unparsed_python(self):
        self.assertEqual(self.outcome("def broken(:\n    DEBUG = True\n", "site/settings.py"), "could_not_check")


if __name__ == "__main__":
    unittest.main()
