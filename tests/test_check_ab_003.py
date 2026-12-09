import unittest

import _path  # noqa: F401
from checks import ab_003
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where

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


if __name__ == "__main__":
    unittest.main()
