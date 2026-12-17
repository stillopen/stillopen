import unittest

import _path  # noqa: F401
from checks import ab_003
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
from lib import context

ROUTE = "app/api/run/route.ts"
NEXT = ("%s\n"
        "export async function POST(req: Request) {\n"
        "  const body = await req.json();\n"
        "%s"
        "  const result = await %s;\n"
        "  return Response.json({ result });\n"
        "}\n")
OPENAI = 'import OpenAI from "openai";\nconst openai = new OpenAI();'
CHAT = 'openai.chat.completions.create({ model: "small-model", messages: [] })'
LIMIT = '  const { success } = await ratelimit.limit(body.userId);\n  if (!success) return new Response(null, { status: 429 });\n'


def next_route(head=OPENAI, call=CHAT, limit=""):
    return NEXT % (head, limit, call)


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(ab_003, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("app/api/reports/summarize/route.ts", 10)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "POST /api/reports/summarize (app/api/reports/summarize/route.ts) calls an "
                                            "AI model (openai.chat.completions.create) and no rate limit covers it.")
        self.assertEqual(found["headline"], "Anyone can run up your AI bill on this route with no limit")
        self.assertEqual([step["kind"] for step in found["trace"]], ["entry", "flaw", "missing", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(ab_003, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class NextTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_003, root)

    def kind_of(self, head, call):
        result = self.check({ROUTE: next_route(head, call)})
        self.assertEqual(result["outcome"], "failed", call)
        return result["findings"][0]["headline"]

    def test_costly_kinds(self):
        self.assertEqual(self.kind_of(OPENAI, CHAT), "Anyone can run up your AI bill on this route with no limit")
        anthropic = 'import Anthropic from "@anthropic-ai/sdk";\nconst client = new Anthropic();'
        self.assertIn("AI bill", self.kind_of(anthropic, "client.messages.create({ max_tokens: 10, messages: [] })"))
        self.assertIn("AI bill", self.kind_of('import { generateText } from "ai";\nimport { openai } from '
                                              '"@ai-sdk/openai";', 'generateText({ model: openai("m"), prompt: "x" })'))
        twilio = 'import twilio from "twilio";\nconst client = twilio(process.env.SID, process.env.TOKEN);'
        self.assertEqual(self.kind_of(twilio, 'client.messages.create({ to: body.phone, body: "Hi" })'),
                         "Anyone can make your app send paid text messages nonstop")
        resend = 'import { Resend } from "resend";\nconst resend = new Resend(process.env.RESEND_KEY);'
        self.assertEqual(self.kind_of(resend, "resend.emails.send({ to: body.email })"),
                         "Anyone can make your app send emails nonstop")
        sendgrid = 'const sgMail = require("@sendgrid/mail");'
        self.assertIn("emails", self.kind_of(sendgrid, "sgMail.send({ to: body.email })"))
        nodemailer = 'import nodemailer from "nodemailer";\nconst transporter = nodemailer.createTransport({});'
        self.assertIn("emails", self.kind_of(nodemailer, "transporter.sendMail({ to: body.email })"))
        puppeteer = 'import puppeteer from "puppeteer";'
        self.assertEqual(self.kind_of(puppeteer, "puppeteer.launch()"),
                         "Anyone can make your server start browsers nonstop")
        playwright = 'import { chromium } from "playwright";'
        self.assertIn("browsers", self.kind_of(playwright, "chromium.launch()"))

    def test_lookalikes_without_the_sdk_pass(self):
        cases = {
            "prisma": ('import { prisma } from "@/lib/db";', "prisma.messages.create({ data: body })"),
            "own_send": ('import { queue } from "@/lib/queue";', "queue.send(body)"),
            "other_launch": ('import puppeteer from "puppeteer";', "rocket.launch()"),
            "local_ai_file": ('import { generateText } from "./ai";', "generateText(body)"),
        }
        for name, (head, call) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({ROUTE: next_route(head, call)})["outcome"], "passed")

    def test_limited_routes_pass(self):
        self.assertEqual(self.check({ROUTE: next_route(limit=LIMIT)})["outcome"], "passed")

    def test_one_step_in(self):
        helper = (OPENAI + "\nexport async function summarise(text: string) {\n"
                  '  return openai.chat.completions.create({ model: "m", messages: [{ role: "user", content: text }] });\n'
                  "}\n")
        route = next_route('import { summarise } from "@/lib/ai";', "summarise(body.text)")
        result = self.check({ROUTE: route, "lib/ai.ts": helper})
        self.assertEqual(where(result), [(ROUTE, 2)])
        flaw = [step for step in result["findings"][0]["trace"] if step["kind"] == "flaw"][0]
        self.assertEqual((flaw["location"]["path"], flaw["location"]["line"]), ("lib/ai.ts", 4))

    def test_a_helper_of_the_same_name_elsewhere_is_not_followed(self):
        """A real-world false positive class: helpers were found by name across the project, so a route inherited
        another file's helper of the same name (each route file had its own handlePOST)."""
        helper = (OPENAI + "\nexport async function summarise(text: string) {\n"
                  '  return openai.chat.completions.create({ model: "m", messages: [] });\n}\n')
        own = next_route("async function summarise(text: string) {\n  return text.slice(0, 80);\n}",
                         "summarise(body.text)")
        self.assertEqual(self.check({ROUTE: own, "lib/ai.ts": helper})["outcome"], "passed")
        unbound = next_route("", "summarise(body.text)")
        self.assertEqual(self.check({ROUTE: unbound, "lib/ai.ts": helper})["outcome"], "passed")

    def test_openai_api_methods(self):
        """openai-edge's OpenAIApi (and the openai package before version 4) asks a model through its own methods,
        createChatCompletion and createEmbedding among them (openai-edge's README)."""
        edge = ('import { Configuration, OpenAIApi } from "openai-edge";\n'
                "const openai = new OpenAIApi(new Configuration({ apiKey: process.env.OPENAI_KEY }));")
        self.assertIn("AI bill", self.kind_of(edge, 'openai.createEmbedding({ model: "m", input: body.q })'))
        self.assertIn("AI bill", self.kind_of(edge, 'openai.createChatCompletion({ model: "m", messages: [] })'))
        moderation = next_route(edge, "openai.createModeration({ input: body.q })")
        self.assertEqual(self.check({ROUTE: moderation})["outcome"], "passed")
        lookalike = next_route("", "createEmbedding({ text: body.q })")
        self.assertEqual(self.check({ROUTE: lookalike})["outcome"], "passed")

    def test_auth_webhook_and_cron_routes_are_left_alone(self):
        resend = 'import { Resend } from "resend";\nconst resend = new Resend(process.env.RESEND_KEY);'
        reset = next_route(resend, "resend.emails.send({ to: body.email })").replace(
            "  const result", "  await supabase.auth.resetPasswordForEmail(body.email);\n  const result")
        self.assertEqual(self.check({"app/api/reset/route.ts": reset})["outcome"], "passed")
        for path in ("app/api/webhooks/stripe/route.ts", "app/api/cron/digest/route.ts"):
            with self.subTest(path):
                self.assertEqual(self.check({path: next_route(resend, "resend.emails.send({})")})["outcome"],
                                 "passed")


class FastApiTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_003, root)

    def test_python_calls(self):
        route = ("from fastapi import FastAPI\n%s\napp = FastAPI()\n\n%s@app.post('/draft')\n"
                 "def draft(body: dict%s):\n    return %s\n")
        openai = "from openai import OpenAI\nclient = OpenAI()"
        chat = "client.chat.completions.create(model='m', messages=[])"
        self.assertEqual(where(self.check({"api/main.py": route % (openai, "", "", chat)})), [("api/main.py", 7)])
        limited = route % (openai + "\nfrom slowapi import Limiter\nlimiter = Limiter(key_func=lambda r: 'k')",
                           "@limiter.limit('10/hour')\n", ", request=None", chat)
        self.assertEqual(self.check({"api/main.py": limited})["outcome"], "passed")
        resend = route % ("import resend", "", "", "resend.Emails.send({'to': body['email']})")
        self.assertIn("emails", self.check({"api/main.py": resend})["findings"][0]["headline"])
        browser = route % ("from playwright.sync_api import sync_playwright", "", "",
                           "sync_playwright().start().chromium.launch()")
        self.assertIn("browsers", self.check({"api/main.py": browser})["findings"][0]["headline"])


class ReviewTest(unittest.TestCase):
    """Cases from the stage 2e review."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_003, root)

    def test_the_call_must_be_made_on_the_sdk(self):
        both = next_route(OPENAI + '\nimport { db } from "@/lib/db";',
                          "db.messages.create({ data: body }).then(() => " + CHAT + ")")
        found = self.check({ROUTE: both})["findings"][0]
        self.assertIn("(openai.chat.completions.create)", found["actually"])
        type_only = next_route('import type OpenAI from "openai";\nimport { db } from "@/lib/db";',
                               "db.messages.create({ data: body })")
        self.assertEqual(self.check({ROUTE: type_only})["outcome"], "passed")
        inline = next_route('import OpenAI from "openai";', 'new OpenAI().chat.completions.create({ model: "m" })')
        self.assertEqual(self.check({ROUTE: inline})["outcome"], "failed")

    def test_more_sdk_shapes(self):
        cases = {
            "anthropic_stream": ('import Anthropic from "@anthropic-ai/sdk";\nconst anthropic = new Anthropic();',
                                 "anthropic.messages.stream({ max_tokens: 10, messages: [] })"),
            "openai_parse": (OPENAI, 'openai.chat.completions.parse({ model: "m", messages: [] })'),
            "puppeteer_named": ('import { launch } from "puppeteer";', "launch()"),
        }
        for name, (head, call) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({ROUTE: next_route(head, call)})["outcome"], "failed")

    def test_google_genai_from_import(self):
        route = ("from fastapi import FastAPI\nfrom google import genai\nclient = genai.Client()\napp = FastAPI()\n\n\n"
                 "@app.post('/draft')\ndef draft(body: dict):\n"
                 "    return client.models.generate_content(model='m', contents=body['text']).text\n")
        self.assertEqual(where(self.check({"api/main.py": route})), [("api/main.py", 8)])


class UpstashMultipleLimitsTest(unittest.TestCase):
    """A reviewer's false positive: Upstash's multiple limits (an object of Ratelimit instances) were not seen."""

    HEAD = ('import { Ratelimit } from "@upstash/ratelimit";\nimport { Redis } from "@upstash/redis";\n' + OPENAI +
            "\nconst redis = Redis.fromEnv();\nconst %s = {\n"
            '  free: new Ratelimit({ redis, prefix: "ratelimit:free", limiter: Ratelimit.slidingWindow(10, "10s") }),\n'
            '  paid: new Ratelimit({ redis, prefix: "ratelimit:paid", limiter: Ratelimit.slidingWindow(60, "10s") }),\n'
            "};")

    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_003, root)

    def test_a_limit_called_on_one_of_them_covers_the_route(self):
        cases = {
            "docs": ("ratelimit", "ratelimit.free.limit"),
            "indexed": ("ratelimit", "ratelimit[body.plan]?.limit"),
            "plain_name": ("limits", "limits.free.limit"),
        }
        for name, (holder, call) in cases.items():
            with self.subTest(name):
                limit = ("  const { success } = await %s(body.userId);\n"
                         "  if (!success) return new Response(null, { status: 429 });\n" % call)
                route = next_route(self.HEAD % holder, CHAT, limit)
                self.assertEqual(self.check({ROUTE: route})["outcome"], "passed")

    def test_still_reported_without_a_limiter(self):
        unused = next_route(self.HEAD % "ratelimit", CHAT)
        self.assertEqual(self.check({ROUTE: unused})["outcome"], "failed")
        settings = next_route(OPENAI + "\nconst plans = { free: makePlan(10) };", CHAT,
                              "  await plans.free.limit(body.userId);\n")
        self.assertEqual(self.check({ROUTE: settings})["outcome"], "failed")


class ImportedClientTest(unittest.TestCase):
    """A reviewer's false negative: an SDK client built in the app's own module and imported into the route."""

    LIB = 'import OpenAI from "openai";\nexport const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n'

    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_003, root)

    def test_javascript_imports(self):
        def route(head, call=CHAT):
            return next_route(head, call)

        cases = {
            "alias": {"lib/openai.ts": self.LIB, ROUTE: route('import { openai } from "@/lib/openai";')},
            "src_alias": {"src/lib/openai.ts": self.LIB,
                          "src/" + ROUTE: route('import { openai } from "@/lib/openai";')},
            "relative": {"lib/openai.ts": self.LIB, ROUTE: route('import { openai } from "../../../lib/openai";')},
            "default_in_place": {"lib/openai.ts": 'import OpenAI from "openai";\nexport default new OpenAI();\n',
                                 ROUTE: route('import openai from "@/lib/openai";')},
            "default_name": {"lib/openai.ts": 'import OpenAI from "openai";\nconst client = new OpenAI();\n'
                                              "export default client;\n",
                             ROUTE: route('import openai from "@/lib/openai";')},
            "barrel": {"lib/openai.ts": self.LIB, "lib/index.ts": 'export { openai } from "./openai";\n',
                       ROUTE: route('import { openai } from "@/lib";')},
            "namespace": {"lib/openai.ts": self.LIB,
                          ROUTE: route('import * as ai from "@/lib/openai";', CHAT.replace("openai.", "ai.openai."))},
            "require": {"lib/openai.js": 'const OpenAI = require("openai");\nconst openai = new OpenAI();\n'
                                         "module.exports = { openai };\n",
                        ROUTE: route('const { openai } = require("../../../lib/openai");')},
            "resend": {"lib/resend.ts": 'import { Resend } from "resend";\n'
                                        "export const resend = new Resend(process.env.RESEND_API_KEY);\n",
                       ROUTE: route('import { resend } from "@/lib/resend";',
                                    "resend.emails.send({ to: body.email })")},
        }
        for name, files in cases.items():
            with self.subTest(name):
                route_file = [rel for rel in files if rel.endswith("route.ts")][0]
                self.assertEqual(where(self.check(files)), [(route_file, 2)])

    def test_python_imports(self):
        llm = "from openai import OpenAI\nclient = OpenAI()\n"
        main = ("from fastapi import FastAPI\n%s\napp = FastAPI()\n\n\n@app.post('/chat')\ndef chat(body: dict):\n"
                "    return %s.chat.completions.create(model='m', messages=body['messages'])\n")
        cases = {
            "absolute": main % ("from app.llm import client", "client"),
            "relative": main % ("from .llm import client", "client"),
            "renamed": main % ("from app.llm import client as ai", "ai"),
            "module": main % ("from app import llm", "llm.client"),
            "import_as": main % ("import app.llm as llm", "llm.client"),
        }
        for name, source in cases.items():
            with self.subTest(name):
                files = {"app/__init__.py": "", "app/llm.py": llm, "app/main.py": source}
                self.assertEqual(where(self.check(files)), [("app/main.py", 7)])

    def test_clients_from_factories_and_fastapi_dependencies(self):
        factories = {
            "function": ('export function getOpenAI() {\n  return new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n'
                         "}\n", "const openai = getOpenAI();\n", CHAT),
            "arrow": ("export const getOpenAI = () => new OpenAI();\n", "",
                      CHAT.replace("openai.", "getOpenAI().", 1)),
            "lazy_singleton": ("let client: OpenAI | null = null;\nexport function getOpenAI() {\n"
                               "  client ??= new OpenAI();\n  return client;\n}\n", "const openai = getOpenAI();\n",
                               CHAT),
        }
        for name, (lib, made, call) in factories.items():
            with self.subTest(name):
                route = next_route('import { getOpenAI } from "@/lib/openai";', call, "  " + made if made else "")
                files = {"lib/openai.ts": 'import OpenAI from "openai";\n' + lib, ROUTE: route}
                self.assertEqual(where(self.check(files)), [(ROUTE, 2)])
        llm = "from functools import lru_cache\nfrom openai import OpenAI\n\n\n@lru_cache\ndef get_client():\n" \
              "    return OpenAI()\n"
        main = ("from typing import Annotated\nfrom fastapi import Depends, FastAPI\nfrom openai import OpenAI\n"
                "from app.llm import get_client\napp = FastAPI()\n\n\n@app.post('/chat')\ndef chat(body: dict, %s):\n"
                "    return client.chat.completions.create(model='m', messages=body['messages'])\n")
        for param in ("client=Depends(get_client)", "client: OpenAI = Depends(get_client)",
                      "client: Annotated[OpenAI, Depends(get_client)]"):
            with self.subTest(param):
                files = {"app/__init__.py": "", "app/llm.py": llm, "app/main.py": main % param}
                self.assertEqual(where(self.check(files)), [("app/main.py", 9)])
        other = {"app/__init__.py": "", "app/llm.py": llm + "\n\ndef get_db():\n    return make_db()\n",
                 "app/main.py": (main % "client=Depends(get_db)").replace("import get_client", "import get_db")}
        self.assertEqual(self.check(other)["outcome"], "passed")

    def test_a_function_that_returns_a_result_is_no_factory(self):
        lib = (OPENAI + "\nexport function summary() {\n"
               '  return openai.chat.completions.create({ model: "m", messages: [] });\n}\n'
               "export function chatApi() {\n  return openai.chat;\n}\n")
        with TempProject({"lib/openai.ts": lib}) as root:
            bound = ab_003._bound(context.Context(root), "lib/openai.ts")
        self.assertEqual(sorted(bound["openai"]), ["OpenAI", "openai"])

    def test_project_objects_that_are_not_sdk_clients_pass(self):
        cases = {
            "prisma": {"lib/db.ts": 'import { PrismaClient } from "@prisma/client";\n'
                                    "export const db = new PrismaClient();\n",
                       ROUTE: next_route('import { db } from "@/lib/db";', "db.messages.create({ data: body })")},
            "other_export": {"lib/openai.ts": self.LIB + "export const queue = makeQueue();\n",
                             ROUTE: next_route('import { queue } from "@/lib/openai";', "queue.messages.create(body)")},
            "limited": {"lib/openai.ts": self.LIB,
                        ROUTE: next_route('import { openai } from "@/lib/openai";', CHAT, LIMIT)},
            "cycle": {"lib/a.ts": 'import { b } from "./b";\nexport const a = b;\n',
                      "lib/b.ts": 'import { a } from "./a";\nexport const b = a;\n',
                      ROUTE: next_route('import { a } from "@/lib/a";', "a.messages.create(body)")},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(files)["outcome"], "passed")
        python = {"app/__init__.py": "", "app/db.py": "from sqlalchemy.orm import Session\nsession = Session()\n",
                  "app/main.py": "from fastapi import FastAPI\nfrom app.db import session\napp = FastAPI()\n\n\n"
                                 "@app.post('/chat')\ndef chat(body: dict):\n"
                                 "    return session.messages.create(body)\n"}
        self.assertEqual(self.check(python)["outcome"], "passed")


class DeadBranchTest(unittest.TestCase):
    """An email under an if the call can never reach is not a costly call of the route: checkAuth(callback) leaves
    isGetMethod at its default of true, so the warnings under `!isGetMethod` never go out."""

    HELPER = ('import { Resend } from "resend";\nconst resend = new Resend(process.env.RESEND_KEY);\n'
              "export async function checkAuth(callback: Function, isGetMethod = true) {\n"
              "  const user = await getUser();\n"
              "  if (user.over && !isGetMethod) {\n"
              '    await resend.emails.send({ to: user.email, subject: "limit" });\n  }\n'
              "  return callback(user);\n}\n")
    ROUTE = ('import { checkAuth } from "../../../lib/auth";\n'
             "export async function POST(req: Request) {\n  return checkAuth(async (user) => Response.json(user)%s);\n}\n")

    def outcome(self, extra_arg):
        with TempProject({ROUTE: self.ROUTE % extra_arg, "lib/auth.ts": self.HELPER}) as root:
            return run_check(ab_003, root)["outcome"]

    def test_the_branch_decides(self):
        self.assertEqual(self.outcome(""), "passed")
        self.assertEqual(self.outcome(", false"), "failed")


if __name__ == "__main__":
    unittest.main()
