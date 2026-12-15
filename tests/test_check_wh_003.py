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

    FULFIL = ('import Stripe from "stripe";\nexport async function POST(req: Request) {\n'
              '  const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get("stripe-signature")!, s);\n'
              '  if (event.type === "checkout.session.completed") {\n'
              "    const session = event.data.object as Stripe.Checkout.Session;\n%s\n  }\n"
              '  return new Response("ok");\n}\n')
    INSERT = ('    await supabase.from("purchases").insert({ stripe_session_id: session.id });\n'
              "    await addCredits(session.client_reference_id, 100);")

    def fulfil(self, body):
        return self.check({ROUTE: self.FULFIL % body})["outcome"]

    def test_a_lookup_on_the_object_id_that_stops(self):
        """A reviewer's false positive: Stripe's fulfillment guide keys on the Checkout Session id, and its webhook
        guide names the data.object id as the way to spot duplicate events."""
        self.assertEqual(self.fulfil(self.INSERT), "failed", "the control: nothing checks for a repeat")
        supabase = ('    const { data: existing } = await supabase\n      .from("purchases")\n      .select("id")\n'
                    '      .eq("stripe_session_id", session.id)\n      .maybeSingle();\n'
                    '    if (existing) return new Response("ok");\n')
        self.assertEqual(self.fulfil(supabase + self.INSERT), "passed")
        prisma = ("    const existing = await prisma.purchase.findUnique({ where: { stripeSessionId: session.id } });\n"
                  '    if (existing) return new Response("ok");\n')
        self.assertEqual(self.fulfil(prisma + self.INSERT), "passed")
        inline = ("    if (await prisma.purchase.findFirst({ where: { stripeSessionId: session.id } })) "
                  'return new Response("ok");\n')
        self.assertEqual(self.fulfil(inline + self.INSERT), "passed")
        only_new = prisma.replace('if (existing) return new Response("ok");', "if (!existing) {") + self.INSERT + "\n    }"
        self.assertEqual(self.fulfil(only_new), "passed", "the effects only when no row was found")

    def test_lookups_that_do_not_stop_a_repeat(self):
        must_exist = ("    const order = await prisma.order.findUnique({ where: { stripeSessionId: session.id } });\n"
                      '    if (!order) return new Response("no order");\n    await addCredits(order.userId, 100);')
        self.assertEqual(self.fulfil(must_exist), "failed", "stops when no row is found, not when one is")
        logged = ("    const existing = await prisma.purchase.findUnique({ where: { stripeSessionId: session.id } });\n"
                  '    if (existing) console.log("again");\n')
        self.assertEqual(self.fulfil(logged + self.INSERT), "failed")
        late = ("    await addCredits(session.client_reference_id, 100);\n"
                "    const existing = await prisma.purchase.findUnique({ where: { stripeSessionId: session.id } });\n"
                '    if (existing) return new Response("ok");\n')
        self.assertEqual(self.fulfil(late), "failed", "the effect comes before the lookup")
        other = ("    const profile = await prisma.profile.findUnique({ where: { userId: session.client_reference_id } });\n"
                 '    if (profile) return new Response("ok");\n')
        self.assertEqual(self.fulfil(other + self.INSERT), "failed", "keyed on something else")
        stripe_api = ("    const full = await stripe.checkout.sessions.retrieve(session.id);\n"
                      '    if (full.payment_status === "paid") return new Response("ok");\n')
        self.assertEqual(self.fulfil(stripe_api + self.INSERT), "failed", "a call to Stripe is no record")
        commented = ("    // const existing = await prisma.purchase.findUnique({ where: { stripeSessionId: session.id } });\n"
                     '    // if (existing) return new Response("ok");\n')
        self.assertEqual(self.fulfil(commented + self.INSERT), "failed")

    def test_a_duplicate_insert_that_stops(self):
        """A reviewer's false positive: an insert keyed on the session id that stops on PostgreSQL's 23505
        (unique_violation)."""
        insert = '    const { error } = await supabase.from("purchases").insert({ stripe_session_id: session.id });\n'
        credits = "    await addCredits(session.client_reference_id, 100);"
        self.assertEqual(self.fulfil(insert + '    if (error?.code === "23505") return new Response("ok");\n'
                                     "    if (error) throw error;\n" + credits), "passed")
        caught = ('    try {\n      await db.query("insert into purchases (stripe_session_id) values ($1)", [session.id]);\n'
                  '    } catch (e) {\n      if (e.code === "23505") return new Response("ok");\n      throw e;\n    }\n')
        self.assertEqual(self.fulfil(caught + credits), "passed")
        self.assertEqual(self.fulfil(insert + '    if (error && error.code !== "23505") throw error;\n' + credits),
                         "failed", "a duplicate carries on to the effects")
        self.assertEqual(self.fulfil("    await sendEmail(session.customer_details.email);\n" + insert
                                     + '    if (error?.code === "23505") return new Response("ok");\n' + credits),
                         "failed", "an effect before the insert")
        first = caught.replace("    try {\n", "    try {\n      await addCredits(session.client_reference_id, 100);\n")
        self.assertEqual(self.fulfil(first), "failed", "an effect before the insert in the try")
        self.assertEqual(self.fulfil(insert + '    console.log("23505");\n' + credits), "failed")
        self.assertEqual(self.fulfil(insert + '    // if (error?.code === "23505") return new Response("ok");\n'
                                     + credits), "failed")
        self.assertEqual(self.fulfil(insert + '    if (error) return new Response("ok");\n' + credits), "failed",
                         "any error, with no sign the column is unique")

    def test_python_duplicates(self):
        """A reviewer's false positive: Django's IntegrityError on a unique session id, and lookups that stop."""
        hook = ("import stripe\nfrom django.db import IntegrityError, transaction\nfrom django.http import HttpResponse\n\n\n"
                "def stripe_webhook(request):\n"
                "    event = stripe.Webhook.construct_event(request.body, request.META['HTTP_STRIPE_SIGNATURE'], S)\n"
                "    if event['type'] == 'checkout.session.completed':\n        session = event['data']['object']\n"
                "%s\n    return HttpResponse(status=200)\n")
        credits = "        add_credits(session['client_reference_id'], 100)"
        integrity = ("        try:\n            with transaction.atomic():\n"
                     "                Purchase.objects.create(stripe_session_id=session['id'])\n"
                     "                add_credits(session['client_reference_id'], 100)\n"
                     "        except IntegrityError:\n            return HttpResponse(status=200)")
        cases = {
            integrity: "passed",
            integrity.replace("return HttpResponse(status=200)", "pass") + "\n" + credits: "failed",
            integrity.replace("except IntegrityError", "except ValueError"): "failed",
            integrity.replace("                Purchase.objects.create(stripe_session_id=session['id'])\n"
                              "                add_credits(session['client_reference_id'], 100)\n",
                              "                add_credits(session['client_reference_id'], 100)\n"
                              "                Purchase.objects.create(stripe_session_id=session['id'])\n"): "failed",
            ("        if Purchase.objects.filter(stripe_session_id=session['id']).exists():\n"
             "            return HttpResponse(status=200)\n" + credits): "passed",
            ("        existing = db.query(Purchase).filter(Purchase.stripe_session_id == session['id']).first()\n"
             "        if existing is not None:\n            return HttpResponse(status=200)\n" + credits): "passed",
            ("        order = Order.objects.filter(stripe_session_id=session['id']).first()\n"
             "        if order is None:\n            return HttpResponse(status=404)\n"
             "        add_credits(order.user_id, 100)"): "failed",
            ("        try:\n            cursor.execute('insert into purchases (stripe_session_id) values (%%s)', [session['id']])\n"
             "        except Exception as error:\n            if error.pgcode == '23505':\n"
             "                return HttpResponse(status=200)\n            raise\n" + credits): "passed",
            ("        try:\n            cursor.execute('insert into purchases (stripe_session_id) values (%%s)', [session['id']])\n"
             "        except Exception as error:\n            if error.pgcode != '23505':\n"
             "                raise\n" + credits): "failed",
        }
        for body, expected in cases.items():
            with self.subTest(body):
                self.assertEqual(self.check({"billing/views.py": hook % body})["outcome"], expected)

    def test_names_that_only_look_like_records(self):
        """Found in review: any name with "processed" or "idempot" in it counted as a processed-events record."""
        for line, outcome in (('    await db.from("invoices").update({ processed_at: new Date() });', "failed"),
                              ("    const isProcessed = true;", "failed"),
                              ("    await stripe.invoices.pay(i, {}, { stripeIdempotencyKey: k });", "failed"),
                              ("    await prisma.processedWebhook.create({ data: row });", "passed"),
                              ("    await db.idempotencyRecords.insert(row);", "passed")):
            with self.subTest(line):
                source = HANDLER_JS.replace("    await addCredits", line + "\n    await addCredits")
                self.assertEqual(self.check({"route.ts": source})["outcome"], outcome)
        python = ("async def hook(request):\n    event = await request.json()\n"
                  "    if event['type'] == 'invoice.paid':\n        processed_at = now()\n        add_credits(event)\n")
        self.assertEqual(self.check({"hook.py": python})["outcome"], "failed")
        self.assertEqual(self.check({"hook.py": python.replace("processed_at = now()", "processed_events.add(1)")})[
            "outcome"], "passed")

    def test_helpers_without_a_request_are_skipped(self):
        helper = 'export function handle(event) {\n  if (event.type === "invoice.paid") return 1;\n}\n'
        self.assertEqual(self.check({"lib/handle.ts": helper})["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
