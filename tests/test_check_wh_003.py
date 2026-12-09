import unittest

import _path  # noqa: F401
from checks import wh_003
from fixtures import TempProject, demo_app, run_check, steps, where

ROUTE = "app/api/stripe/webhook/route.ts"
HANDLER_JS = """export async function POST(req: Request) {
  const event = verify(await req.text());
  if (event.type === "invoice.paid") {
    await addCredits(event.data.object.customer);
  }
}
"""


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(wh_003, demo_app("vulnerable"))
        self.assertEqual(where(result), [(ROUTE, 21)])
        self.assertEqual(steps(result["findings"][0]), [("entry", ROUTE, 10), ("flaw", ROUTE, 21),
                                                        ("missing", None, None), ("impact", None, None)])

    def test_fixed_app(self):
        self.assertEqual(run_check(wh_003, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(wh_003, root)

    def test_handler_without_event_ids(self):
        self.assertEqual(where(self.check({"route.ts": HANDLER_JS})), [("route.ts", 3)])

    def test_reading_the_id_or_a_record_passes(self):
        for line in ("  await remember(event.id);", '  await db.from("webhook_events").insert(row);',
                     "  await prisma.processedEvent.create({ data: row });"):
            with self.subTest(line):
                source = HANDLER_JS.replace("  if (event.type", line + "\n  if (event.type")
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")

    def test_ids_of_other_objects_do_not_count(self):
        source = HANDLER_JS.replace("event.data.object.customer", "invoice.id")
        self.assertEqual(self.check({"route.ts": source})["outcome"], "failed")

    def test_a_record_in_a_comment_still_fires(self):
        source = HANDLER_JS.replace("  if (event.type", "  // TODO store event.id in processed_events\n  if (event.type")
        result = self.check({"route.ts": source})
        self.assertEqual(result["findings"][0]["trace"][2]["mentions"], [3])

    def test_python(self):
        source = ("async def hook(request):\n    event = await request.json()\n"
                  "    if event['type'] == 'invoice.paid':\n        add_credits(event['data']['object'])\n")
        self.assertEqual(where(self.check({"hook.py": source})), [("hook.py", 3)])
        for check in ("    if seen(event['id']):\n        return\n", "    if seen(event.get('id')):\n        return\n"):
            with self.subTest(check):
                fixed = source.replace("    if event['type']", check + "    if event['type']")
                self.assertEqual(self.check({"hook.py": fixed})["outcome"], "passed")

    def test_effects_that_are_safe_to_repeat_pass(self):
        upsert = ('export async function POST(req: Request) {\n  const event = verify(await req.text());\n'
                  '  if (event.type === "customer.subscription.updated") {\n    const sub = event.data.object;\n'
                  "    await db.subscription.upsert({ where: { stripeSubscriptionId: sub.id }, update: { status: sub.status } });\n"
                  "  }\n}\n")
        self.assertEqual(self.check({"route.ts": upsert})["outcome"], "passed")
        python = ("def hook(request):\n    event = json.loads(request.body)\n"
                  "    if event['type'] == 'checkout.session.completed':\n        set_plan(event['data']['object'], 'pro')\n")
        self.assertEqual(self.check({"views.py": python})["outcome"], "passed")

    def test_more_ways_to_read_the_id(self):
        destructured = ('export async function POST(req: Request) {\n'
                        "  const { id, type, data } = stripe.webhooks.constructEvent(await req.text(), sig, secret);\n"
                        "  if (await seen(id)) return new Response(\"dup\");\n"
                        '  if (type === "invoice.paid") await addCredits(data.object.customer, 100);\n}\n')
        self.assertEqual(self.check({"route.ts": destructured})["outcome"], "passed")
        non_null = HANDLER_JS.replace("  if (event.type", "  if (await seen(event!.id)) return;\n  if (event.type")
        self.assertEqual(self.check({"route.ts": non_null})["outcome"], "passed")

    def test_ids_only_logged_and_look_alike_names_do_not_count(self):
        logged = HANDLER_JS.replace("  if (event.type", "  console.log(`Received ${event.id}`);\n  if (event.type")
        self.assertEqual(self.check({"route.ts": logged})["outcome"], "failed")
        named = ('export async function POST(req: Request) {\n'
                 "  const webhookEvent = stripe.webhooks.constructEvent(await req.text(), sig, secret);\n"
                 '  if (webhookEvent.type === "invoice.paid") await addCredits(webhookEvent.data.object.customer, 100);\n}\n')
        self.assertEqual(self.check({"route.ts": named})["outcome"], "failed")
        outbound = HANDLER_JS.replace("await addCredits(event.data.object.customer);",
                                      "await stripe.refunds.create({ charge: c }, { idempotencyKey: k });")
        self.assertEqual(self.check({"route.ts": outbound})["outcome"], "failed")

    def test_more_handlers(self):
        pages = ('import { buffer } from "micro";\nexport default async function handler(req, res) {\n'
                 "  const buf = await buffer(req);\n"
                 '  const event = stripe.webhooks.constructEvent(buf, req.headers["stripe-signature"], secret);\n'
                 '  if (event.type === "invoice.paid") await addCredits(1);\n  res.json({ received: true });\n}\n')
        self.assertEqual(where(self.check({"pages/api/webhook.ts": pages})), [("pages/api/webhook.ts", 5)])
        django = ("def my_webhook_view(request):\n    payload = request.body\n"
                  "    event = stripe.Webhook.construct_event(payload, request.META['HTTP_STRIPE_SIGNATURE'], secret)\n"
                  "    if event.type == 'invoice.paid':\n        add_credits(event.data.object.customer)\n")
        self.assertEqual(where(self.check({"views.py": django})), [("views.py", 4)])

    def test_helpers_without_a_request_are_skipped(self):
        helper = 'export function handle(event) {\n  if (event.type === "invoice.paid") return 1;\n}\n'
        self.assertEqual(self.check({"lib/handle.ts": helper})["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
