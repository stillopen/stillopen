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

    def test_stack_sent_only_outside_production(self):
        """Reported: a stack trace kept out of production by a condition on the environment."""
        handler = "app.use((err, req, res, next) => {\n%s\n});\n"
        passing = {
            "ternary": '  res.status(500).json({ error: "Internal error", stack: process.env.NODE_ENV === "production" '
                       "? undefined : err.stack });",
            "spread": '  res.status(500).json({ error: "Internal error", ...(process.env.NODE_ENV === "development" '
                      "&& { stack: err.stack }) });",
            "if": '  if (process.env.NODE_ENV !== "production") return res.status(500).json({ stack: err.stack });\n'
                  '  res.status(500).json({ error: "Internal" });',
            "a flag in a block": '  if (isDev) {\n    res.status(500).json({ stack: err.stack });\n    return;\n  }\n'
                                 '  res.status(500).json({ error: "Internal" });',
            "else": '  if (process.env.NODE_ENV === "production") {\n    res.status(500).json({ error: "Internal" });\n'
                    "  } else {\n    res.status(500).json({ stack: err.stack });\n  }",
            "a guard": '  if (process.env.NODE_ENV === "production") return res.status(500).json({ error: "Internal" });'
                       "\n  res.status(500).json({ stack: err.stack });",
            "negated": "  res.status(500).json({ stack: !isProd ? err.stack : undefined });",
            "both conditions": "  if (isDev && req.query.trace) return res.json({ stack: err.stack });\n"
                               "  res.status(500).end();",
        }
        for name, body in passing.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(handler % body, "server.js"), "passed")
        caught = js_catch('return Response.json({ error: "Failed", stack: process.env.NODE_ENV !== "production" ? '
                          "(err as Error).stack : undefined }, { status: 500 });")
        self.assertEqual(self.outcome(caught), "passed")
        failing = {
            "the production arm": "  res.status(500).json({ stack: process.env.NODE_ENV === \"production\" ? err.stack "
                                  ": undefined });",
            "the arm that is not development": "  res.status(500).json({ stack: process.env.NODE_ENV === "
                                               "\"development\" ? undefined : err.stack });",
            "an if for production": "  if (process.env.NODE_ENV === \"production\") return res.status(500).json({ "
                                    "stack: err.stack });",
            "a request's flag": "  res.status(500).json({ stack: req.query.debug ? err.stack : undefined });",
            "another condition": "  res.status(500).json({ ...(verbose && { stack: err.stack }) });",
            "a guard that goes on": "  if (process.env.NODE_ENV === \"production\") console.log(\"x\");\n"
                                    "  res.status(500).json({ stack: err.stack });",
            "or": "  if (isDev || req.query.trace) return res.json({ stack: err.stack });",
            "the message beside it": "  res.status(500).json({ error: err.message, stack: process.env.NODE_ENV === "
                                     "\"production\" ? undefined : err.stack });",
        }
        for name, body in failing.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(handler % body, "server.js"), "failed")

    def test_status_set_before_the_response(self):
        """Reported: res.status(400); on its own line, then return res.send({ error: { message: e.message } })."""
        handler = 'app.post("/x", async (req, res) => {\n  try {\n    await work();\n  } catch (e) {\n%s\n  }\n});\n'
        cases = {
            "status": ("    res.status(400);\n    return res.send({ error: { message: e.message } });", "passed"),
            "status code": ("    res.statusCode = 422;\n    res.end(e.message);", "passed"),
            "no semicolon": ("    res.status(400)\n    res.send(e.message)", "passed"),
            "a server error": ("    res.status(500);\n    return res.send({ error: e.message });", "failed"),
            "another response": ("    other.status(400);\n    return res.send({ error: e.message });", "failed"),
            "under an if": ("    if (bad) res.status(400);\n    return res.send(e.message);", "failed"),
            "set after it": ("    res.send(e.message);\n    res.status(400);", "failed"),
            "the last one wins": ("    res.status(400);\n    res.status(500);\n    res.send(e.message);", "failed"),
        }
        for name, (body, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(handler % body, "server.js"), expected)

    def test_status_as_a_string(self):
        """Reported: res.status('402'), which Express 4 sends as 402 (Express 5 throws before sending)."""
        self.assertEqual(self.outcome(js_catch("return res.status('402').send({ error: { message: err.message } });")),
                         "passed")
        self.assertEqual(self.outcome(js_catch("return res.status(\"500\").send({ error: err.message });")), "failed")
        self.assertEqual(self.outcome(js_catch("return res.status('4xx').send({ error: err.message });")), "failed")

    def test_status_held_in_a_const(self):
        """Reported: const status = err.code === "UNAUTHORIZED" ? 401 : 400, passed as { status }."""
        cases = {
            "shorthand": ('const status = err.code === "UNAUTHORIZED" ? 401 : 400;\n'
                          "    return Response.json({ message: err.message }, { status });", "passed"),
            "key": ("const code = err.code === AppErrorCode.UNAUTHORIZED ? 401 : 400;\n"
                    "    return Response.json({ message: err.message }, { status: code });", "passed"),
            "express": ("const status = isAuth(err) ? 403 : 400;\n"
                        "    return res.status(status).json({ e: err.message });", "passed"),
            "a 5xx arm": ('const status = err.code === "UNAUTHORIZED" ? 401 : 500;\n'
                          "    return Response.json({ message: err.message }, { status });", "failed"),
            "from the error": ("const status = err.status || 400;\n"
                               "    return Response.json({ message: err.message }, { status });", "failed"),
            "a let": ("let status = 400;\n    if (late) status = 500;\n"
                      "    return Response.json({ message: err.message }, { status });", "failed"),
            "another block": ("{ const status = 400; }\n"
                              "    return Response.json({ message: err.message }, { status });", "failed"),
        }
        for name, (answer, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(js_catch(answer)), expected)

    def test_message_as_a_lookup_key(self):
        """Reported: CODES[err.message] ?? CODES.UNKNOWN, which answers with the table's text."""
        cases = {
            "lookup": ("return Response.json({ error: CODES[err.message] ?? CODES.UNKNOWN }, { status: 500 });",
                       "passed"),
            "cast": ("return Response.json({ error: CODES[err.message as keyof typeof CODES] }, { status: 500 });",
                     "passed"),
            "status from the message": ('const status = match(err.message).with("UNAUTHORIZED", () => 401)'
                                        ".otherwise(() => 500);\n"
                                        "    return Response.json({ error: CODES[err.message] }, { status });",
                                        "passed"),
            "the message as fallback": ("return Response.json({ error: CODES[err.message] ?? err.message }, "
                                        "{ status: 500 });", "failed"),
            "an array": ("return Response.json({ errors: [err.message] }, { status: 500 });", "failed"),
            "a key built from it": ("return Response.json({ error: CODES[err.message + suffix] }, { status: 500 });",
                                    "failed"),
            "a status field in the body": ("return res.status(500).json({ status: err.message });", "failed"),
        }
        for name, (answer, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(js_catch(answer)), expected)

    def test_own_error_classes(self):
        """Reported: a response under `if (error instanceof UnhandledEventError)`, a class the project declares,
        answered with its message; and `error instanceof Error` with a 400 was hidden by the 4xx rule."""
        errors = ("export class UnhandledEventError extends Error {\n"
                  "  constructor(type: string) { super(`Unhandled event type: ${type}`); }\n}\n")
        hook = ("import { UnhandledEventError } from \"./errors\";\nimport { HttpError } from \"wasp/errors\";\n"
                "export const hook = async (request, response) => {\n  try {\n    await handle(request);\n"
                "  } catch (error) {\n%s\n  }\n};\n")
        own = ("    if (error instanceof UnhandledEventError) {\n"
               "      return response.status(200).json({ error: error.message });\n    }")
        rel = "src/payment/webhook.ts"

        def check(body, extra=None):
            files = {rel: hook % body, "src/payment/errors.ts": errors}
            files.update(extra or {})
            with TempProject(files) as root:
                return run_check(cfg_004, root)

        self.assertEqual(check(own)["outcome"], "passed")
        self.assertEqual(check(own.replace("{\n      return", "{\n      log();\n      return"))["outcome"], "passed")
        self.assertEqual(check("    if (error instanceof UnhandledEventError && verbose) return response.json({ "
                               "error: error.message });")["outcome"], "passed")
        generic = own + "\n    if (error instanceof Error) {\n      return response.status(400).json({ error: " \
                        "error.message });\n    }\n    return response.status(500).json({ error: \"Failed\" });"
        self.assertEqual(where(check(generic)), [(rel, 11)])
        failing = {
            "an unknown library's class": "    if (error instanceof ApiError) return response.status(error.status)"
                                          ".json({ error: error.message });",
            "the generic class with a 400": "    if (error instanceof Error) return response.status(400).json({ "
                                            "error: error.message });",
            "the else": own + " else {\n      return response.status(500).json({ error: error.message });\n    }",
            "an or": "    if (error instanceof UnhandledEventError || error instanceof Error) return response.status("
                     "500).json({ error: error.message });",
            "another error tested": "    if (other instanceof UnhandledEventError) return response.status(500).json({ "
                                    "error: error.message });",
            "its stack": "    if (error instanceof UnhandledEventError) return response.json({ stack: error.stack });",
        }
        for name, body in failing.items():
            with self.subTest(name):
                self.assertEqual(check(body)["outcome"], "failed")
        commented = {"src/payment/errors.ts": "// export class UnhandledEventError extends Error {}\n"
                                              "const text = \"class UnhandledEventError extends Error\";\n"}
        self.assertEqual(check(own, commented)["outcome"], "failed")
        in_tests = {"src/payment/errors.ts": "export const x = 1;\n",
                    "tests/errors.test.ts": errors}
        self.assertEqual(check(own, in_tests)["outcome"], "failed")
        plain_400 = js_catch("return NextResponse.json({ error: err.message }, { status: 400 });")
        self.assertEqual(self.outcome(plain_400), "passed")

    def test_stripe_signature_error_is_reported(self):
        """Kept: the message of a failed Stripe signature check. Since stripe-node 23.2.0 it can name the length and
        last four characters of the signing secret, which the caller asks for through the stripe-signature header."""
        route = ("export async function POST(req: Request) {\n  const body = await req.text();\n  let event;\n"
                 "  try {\n    event = stripe.webhooks.constructEvent(body, req.headers.get(\"stripe-signature\"), "
                 "secret);\n  } catch (err: any) {\n"
                 "    return Response.json({ error: `Webhook Error ${err.message}` });\n"
                 "  }\n  return Response.json({ received: true });\n}\n")
        with TempProject({"app/api/webhook/route.ts": route}) as root:
            self.assertEqual(where(run_check(cfg_004, root)), [("app/api/webhook/route.ts", 7)])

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

    def test_trace_sent_only_outside_production(self):
        """Reported: traceback.format_exc() returned only when settings.DEBUG is on."""
        head = "        return JSONResponse({'error': 'failed'}, status_code=500)"
        passing = {
            "if": "if settings.DEBUG:\n            return JSONResponse({'trace': traceback.format_exc()}, 500)\n" + head,
            "conditional": "return JSONResponse({'trace': traceback.format_exc() if settings.DEBUG else None}, 500)",
            "and": "return JSONResponse({'trace': settings.DEBUG and traceback.format_exc()}, 500)",
            "environment": "if os.environ.get('ENV') != 'production':\n            return JSONResponse({'trace': "
                           "traceback.format_exc()}, 500)\n" + head,
            "guard": "if not settings.DEBUG:\n            return JSONResponse({'error': 'failed'}, 500)\n"
                     "        return JSONResponse({'trace': traceback.format_exc()}, 500)",
            "else": "if settings.ENVIRONMENT == 'production':\n            return JSONResponse({'error': 'failed'}, 500)\n"
                    "        else:\n            return JSONResponse({'trace': traceback.format_exc()}, 500)",
        }
        for name, body in passing.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(py_route(body)), "passed")
        failing = {
            "production": "if settings.ENVIRONMENT == 'production':\n            return JSONResponse({'trace': "
                          "traceback.format_exc()}, 500)\n" + head,
            "a request's flag": "if request.query_params.get('debug'):\n            return JSONResponse({'trace': "
                                "traceback.format_exc()}, 500)\n" + head,
            "a guard that goes on": "if not settings.DEBUG:\n            log()\n"
                                    "        return JSONResponse({'trace': traceback.format_exc()}, 500)",
            "or": "if settings.DEBUG or verbose:\n            return JSONResponse({'trace': traceback.format_exc()}, "
                  "500)\n" + head,
            "the text beside it": "return JSONResponse({'error': str(exc), 'trace': traceback.format_exc() if "
                                  "settings.DEBUG else None}, 500)",
        }
        for name, body in failing.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(py_route(body)), "failed")

    def test_debug_turned_off_for_production_in_the_same_module(self):
        """Reported: DEBUG = True, then set to False under an if for production."""
        cases = {
            "if production": ("import os\nDEBUG = True\nif os.environ.get('DJANGO_ENV') == 'production':\n"
                              "    DEBUG = False\n", "passed"),
            "else of development": ("import os\nDEBUG = True\nif os.environ.get('DJANGO_ENV') == 'development':\n"
                                    "    pass\nelse:\n    DEBUG = False\n", "passed"),
            "an if for tests": ("import sys\nDEBUG = True\nif 'test' in sys.argv:\n    DEBUG = False\n", "failed"),
            "an if for development": ("import os\nDEBUG = True\nif os.environ.get('DJANGO_ENV') == 'development':\n"
                                      "    DEBUG = False\n", "failed"),
            "True again for production": ("import os\nDEBUG = True\nif os.environ.get('DJANGO_ENV') == 'production':"
                                          "\n    DEBUG = True\n", "failed"),
        }
        for name, (text, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(text, "site/settings.py"), expected)

    def test_base_settings_overridden_elsewhere(self):
        files = {"site/settings/base.py": "DEBUG = True\n", "site/settings/production.py":
                 "from .base import *\nDEBUG = False\n"}
        self.assertEqual(self.check(files)["outcome"], "passed")
        env = {"site/settings/base.py": "DEBUG = True\n", "site/settings/production.py":
               "import os\nDEBUG = os.environ.get('DEBUG') == '1'\n"}
        self.assertEqual(self.check(env)["outcome"], "passed")

    def test_unparsed_python(self):
        self.assertEqual(self.outcome("def broken(:\n    DEBUG = True\n", "site/settings.py"), "could_not_check")


class FrameworkErrorTest(unittest.TestCase):
    """open-saas: Wasp's HttpError carries a message the app wrote for its users; a plain Error's message is still a
    leak."""

    def test_wasp_http_error(self):
        hook = ('import { HttpError } from "wasp/%s";\n'
                "export const hook = async (request, response) => {\n  try { await handle(request); } catch (error) {\n"
                "    if (error instanceof HttpError) {\n"
                "      return response.status(error.status).json({ error: error.message });\n"
                "    }\n    return response.status(500).json({ error: 'Webhook failed' });\n  }\n};\n")
        for module in ("server", "errors"):
            with TempProject({"src/webhook.ts": hook % module}) as root:
                self.assertEqual(run_check(cfg_004, root)["outcome"], "passed", module)
        plain = hook.replace("error instanceof HttpError", "error instanceof Error") % "server"
        with TempProject({"src/webhook.ts": plain}) as root:
            self.assertEqual(run_check(cfg_004, root)["outcome"], "failed")
        other = hook.replace('from "wasp/%s"', 'from "./errors"') % ()
        with TempProject({"src/webhook.ts": other}) as root:
            self.assertEqual(run_check(cfg_004, root)["outcome"], "failed", "an HttpError the analysis cannot place")

class SecretGateTest(unittest.TestCase):
    """Error text sent only to a caller that showed a secret (a scheduler's Bearer CRON_SECRET) is left out: the
    holder of the secret already runs the code."""

    BODY = ("  try {\n    return Response.json(await load());\n  } catch (err) {\n"
            "    return Response.json({ error: err.message }, { status: 500 });\n  }\n}\n")
    GATE = ('  if (req.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) {\n'
            '    return new Response("no", { status: 401 });\n  }\n')

    def outcome(self, text):
        with TempProject({ROUTE: text}) as root:
            return run_check(cfg_004, root)["outcome"]

    def test_behind_a_secret(self):
        head = "export async function GET(req: Request) {\n"
        self.assertEqual(self.outcome(head + self.GATE + self.BODY), "passed")
        self.assertEqual(self.outcome(head + self.BODY), "failed")
        self.assertEqual(self.outcome(head + self.GATE.replace("!==", "===") + self.BODY), "failed",
                         "an if that leaves on a match")


class AdminGateTest(unittest.TestCase):
    """Error text a route sends only to staff is left out: the route is served under an admin path and checks for an
    admin (a call, middleware or a dependency) before the try whose catch sends it, or as the first call in that try.
    An admin check on another route may be for an admin of a customer's own account, and still counts."""

    ADMIN = "app/api/admin/things/route.ts"

    HEAD = 'import { requireAdmin, isAdmin } from "@/lib/admin";\nimport { auth } from "@/lib/auth";\n'
    LEAK = ("  } catch (err) {\n    return Response.json({ error: (err as Error).message }, { status: 500 });\n"
            "  }\n}\n")

    def outcome(self, text, path=ROUTE):
        with TempProject({path: self.HEAD + text}) as root:
            return run_check(cfg_004, root)["outcome"]

    def test_checked_before(self):
        start = "export async function POST(req: Request) {\n"
        for name, body in (
                ("before the try", "  await requireAdmin();\n  try {\n    await save();\n"),
                ("first in the try", "  try {\n    const session = await auth.api.getSession({ headers: req.headers });\n"
                                     "    if (!session || !isAdmin(session.user)) return new Response(null, "
                                     "{ status: 403 });\n    await save();\n")):
            with self.subTest(name):
                self.assertEqual(self.outcome(start + body + self.LEAK, self.ADMIN), "passed")
                self.assertEqual(self.outcome(start + body + self.LEAK), "failed", "an account admin is a customer")
        for name, body in (
                ("after the work", "  try {\n    await save();\n    await requireAdmin();\n"),
                ("no check", "  try {\n    await save();\n")):
            with self.subTest(name):
                self.assertEqual(self.outcome(start + body + self.LEAK, self.ADMIN), "failed")
        self.assertEqual(self.outcome(start + "  try {\n    await save();\n" + self.LEAK,
                                      "app/api/admin/things/route.ts"), "failed", "an admin path is no check")

    def test_python_dependency(self):
        app = ("from fastapi import Depends, FastAPI\nfrom fastapi.responses import JSONResponse\napp = FastAPI()\n\n\n"
               "@app.post('/admin/things')\ndef things(%s):\n    try:\n        return save()\n"
               "    except Exception as exc:\n        return JSONResponse({'error': str(exc)}, status_code=500)\n")
        for args, outcome in (("admin=Depends(require_admin)", "passed"), ("user=Depends(current_user)", "failed")):
            with self.subTest(args):
                with TempProject({API: app % args}) as root:
                    self.assertEqual(run_check(cfg_004, root)["outcome"], outcome)


class NothingInternalTest(unittest.TestCase):
    """The text a catch sends is judged by what its try can throw: a call that cannot be placed keeps the finding."""

    ROUTE = ('import { createClient } from "@supabase/supabase-js";\nimport Stripe from "stripe";\n'
             'import { helper } from "../../../lib/helper";\nconst supabase = createClient("u", "k");\n'
             "export async function POST(req) {\n  try {\n%s\n    return Response.json({ ok: true });\n"
             "  } catch (error) {\n    return Response.json({ error: error.message }, { status: 500 });\n  }\n}\n")

    def outcome(self, body, helper="export async function helper() {}\n", stripe="^22.1.1"):
        files = {"package.json": '{"dependencies": {"next": "15.0.0", "stripe": "%s"}}' % stripe,
                 "app/api/x/route.ts": self.ROUTE % body, "lib/helper.ts": helper}
        with TempProject(files) as root:
            return run_check(cfg_004, root)["outcome"]

    def test_platform_text_and_the_apps_own_words(self):
        cases = {
            "the body and a fetch": "const { id } = await req.json();\nconst res = await fetch(`https://a.example/${id}`);\n"
                                    "if (!res.ok) throw new Error(`Upstream said ${res.status}`);\nawait res.json();",
            "supabase gives its error back": 'const { error } = await supabase.from("a").insert({ a: 1 }).select().single();\n'
                                             'if (error) throw new Error("Could not save");',
            "a list": "const { items } = await req.json();\nitems.filter((i) => i.ok).map((i) => i.id).join();",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "passed")
        swallowed = "export async function helper() {\n  try {\n    await db.query('x');\n  } catch (e) {\n    return null;\n  }\n}\n"
        self.assertEqual(self.outcome("await helper();", swallowed), "passed")

    def test_what_may_be_internal(self):
        cases = {
            "a database": "await prisma.user.findMany();", "a tagged template": "await prisma.$queryRaw`SELECT 1`;",
            "a model's find": "await User.find({ a: 1 });", "a store's keys": 'await redis.keys("*");',
            "a promise made elsewhere": "await inFlight;", "a constructor not known": "new Client(process.env.URL);",
            "a caught error passed on": "const { error } = await supabase.from('a').select();\nif (error) throw error;",
            "its text": "const { error } = await supabase.from('a').select();\nif (error) throw new Error(error.message);",
            "another service's reply": "const res = await fetch('https://a.example');\nconst reply = await res.text();\n"
                                       "throw new Error(`Failed: ${reply}`);",
            "a credential JSON.parse quotes": "JSON.parse(process.env.CREDENTIALS);",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "failed")
        for name, helper in {"in a helper": "export async function helper() {\n  await db.query('x');\n}\n",
                             "a helper's catch that throws on": "export async function helper() {\n  try {\n    await db.query("
                                                                "'x');\n  } catch (e) {\n    throw e;\n  }\n}\n"}.items():
            with self.subTest(name):
                self.assertEqual(self.outcome("await helper();", helper), "failed")

    def test_after_a_webhooks_signature(self):
        verify = 'const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get("stripe-signature"), secret);\n'
        write = "await prisma.order.update({ where: { id: 1 }, data: { paid: true } });"
        self.assertEqual(self.outcome(verify + write), "passed")
        helper = "export async function helper(body) {\n  %s  %s\n}\n" % (verify, write)
        self.assertEqual(self.outcome("await helper(await req.text());", helper), "passed")
        for name, body in {"before it": write + "\n" + verify, "only sometimes": "if (req.live) { %s }\n%s" % (verify, write),
                           "behind &&": "live && stripe.webhooks.constructEvent(a, b, c);\n" + write}.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(body), "failed")
        for version in ("^23.2.0", "^23.0.0", "latest", ">=20"):
            with self.subTest(version):
                self.assertEqual(self.outcome(verify + write, stripe=version), "failed", "its error can name the secret")


if __name__ == "__main__":
    unittest.main()
