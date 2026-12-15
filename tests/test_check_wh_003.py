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

    EXPRESS = ('const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);\nconst app = require("express")();\n'
               'app.get("/", (req, res) => res.sendFile("index.html"));\n'
               'app.post("/create-customer", async (req, res) => {\n'
               "  const customer = await stripe.customers.create({ email: req.body.email });\n"
               "  res.send({ customer });\n});\n"
               'app.post("/webhook", async (req, res) => {\n'
               '  const event = stripe.webhooks.constructEvent(req.body, req.headers["stripe-signature"], s);\n'
               '  if (event.type === "invoice.paid") {\n    console.log("paid");\n%s  }\n'
               "  res.sendStatus(200);\n});\n")
    FLASK = ("import stripe\nfrom flask import Flask, request, jsonify\napp = Flask(__name__)\n\n"
             "@app.route('/create-customer', methods=['POST'])\ndef create_customer():\n"
             "    return jsonify(stripe.Customer.create(email=request.json['email']))\n\n"
             "@app.route('/webhook', methods=['POST'])\ndef webhook_received():\n"
             "    event = stripe.Webhook.construct_event(request.data, request.headers.get('stripe-signature'), S)\n"
             "    if event['type'] == 'invoice.paid':\n        print('paid')\n%s"
             "    return jsonify({'status': 'success'})\n")

    def test_only_the_webhooks_own_code_counts(self):
        """Stripe's samples: one server with several routes. The calls that repeat (stripe.customers.create,
        res.send) belong to other routes or answer the request; the webhook itself only logs."""
        self.assertEqual(self.check({"server.js": self.EXPRESS % ""})["outcome"], "passed")
        self.assertEqual(self.check({"server.py": self.FLASK % ""})["outcome"], "passed")
        for effect in ('    await stripe.refunds.create({ charge: c });\n', "    await sendEmail(user);\n",
                       "    await transporter.send(message);\n"):
            with self.subTest(effect):
                result = self.check({"server.js": self.EXPRESS % effect})
                self.assertEqual(where(result), [("server.js", 10)])
                self.assertEqual(steps(result["findings"][0])[:2], [("entry", "server.js", 9), ("flaw", "server.js", 10)])
        result = self.check({"server.py": self.FLASK % "        send_mail('Paid', body, None, [to])\n"})
        self.assertEqual(where(result), [("server.py", 12)])
        self.assertEqual(steps(result["findings"][0])[0], ("entry", "server.py", 11))

    def test_a_dispatch_is_followed_into_the_functions_it_calls(self):
        """dub's webhook: the handler only dispatches (chargeSucceeded(event), invoicePaymentFailed(event)), and the
        work that repeats is in the files it calls. A call named after the event it handles is followed, not
        judged by its name, and the finding cites the effect."""
        route = ('import { chargeSucceeded } from "./charge-succeeded";\n'
                 'import { invoicePaymentFailed } from "./invoice-payment-failed";\n'
                 "export async function POST(req: Request) {\n"
                 '  const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get("stripe-signature")!, s);\n'
                 "  switch (event.type) {\n"
                 '    case "charge.succeeded":\n      await chargeSucceeded(event);\n      break;\n'
                 '    case "invoice.payment_failed":\n      await invoicePaymentFailed(event);\n      break;\n'
                 '  }\n  return new Response("ok");\n}\n')
        charge = ("export async function chargeSucceeded(event) {\n"
                  "  await prisma.invoice.update({ where: { id: event.data.object.invoice }, data: { paid: true } });\n}\n")
        failed = ('import { sendEmail } from "@acme/email";\nexport async function invoicePaymentFailed(event) {\n'
                  "  const workspace = await prisma.project.findUnique({ where: { stripeId: event.data.object.customer } });\n"
                  "  await sendEmail({ to: workspace.email, subject: \"Your payment failed\" });\n}\n")
        base = "app/api/stripe/webhook/"
        files = {base + "route.ts": route, base + "charge-succeeded.ts": charge, base + "invoice-payment-failed.ts": failed}
        result = self.check(files)
        self.assertEqual(where(result), [(base + "route.ts", 6)])
        made = result["findings"][0]
        self.assertIn(("flaw", base + "invoice-payment-failed.ts", 4), steps(made))
        self.assertIn("sendEmail at %sinvoice-payment-failed.ts line 4" % base, made["actually"])
        quiet = dict(files)
        quiet[base + "invoice-payment-failed.ts"] = failed.replace("await sendEmail(", "await log(")
        self.assertEqual(self.check(quiet)["outcome"], "passed", "a name like chargeSucceeded is no effect by itself")
        unresolved = route.replace('"./charge-succeeded"', '"@acme/handlers"').replace(
            '"./invoice-payment-failed"', '"@acme/handlers"')
        self.assertEqual(self.check({base + "route.ts": unresolved})["outcome"], "passed",
                         "a call named after the event, from elsewhere, is the event's handler")
        credits = route.replace("await chargeSucceeded(event);", "await addCredits(event.data.object.customer);")
        helper = "export async function addCredits(customer) {\n  await bump(customer);\n}\n"
        result = self.check({base + "route.ts": credits.replace(
            'import { chargeSucceeded } from "./charge-succeeded";', 'import { addCredits } from "./credits";'),
            base + "credits.ts": helper, base + "invoice-payment-failed.ts": failed.replace("await sendEmail(", "await log(")})
        self.assertEqual(steps(result["findings"][0])[:2], [("entry", base + "route.ts", 4), ("flaw", base + "route.ts", 6)],
                         "a helper whose own code shows no effect is judged by its name, at the call")
        recorded = dict(files)
        recorded[base + "invoice-payment-failed.ts"] = failed.replace(
            "  await sendEmail(", "  if (await prisma.processedEvent.findUnique({ where: { id: event.id } })) return;\n"
                                  "  await sendEmail(")
        self.assertEqual(self.check(recorded)["outcome"], "passed", "the called file recognises a repeat itself")
        view = ("import stripe\nfrom billing.handlers import handle_invoice_paid\n\n\ndef stripe_webhook(request):\n"
                "    event = stripe.Webhook.construct_event(request.body, request.META['HTTP_STRIPE_SIGNATURE'], S)\n"
                "    if event['type'] == 'invoice.paid':\n        handle_invoice_paid(event)\n")
        handlers = ("from django.core.mail import send_mail\n\n\ndef handle_invoice_paid(event):\n"
                    "    send_mail('Receipt', 'Thanks', None, [event['data']['object']['customer_email']])\n")
        python = {"billing/views.py": view, "billing/handlers.py": handlers, "billing/__init__.py": ""}
        result = self.check(python)
        self.assertEqual(where(result), [("billing/views.py", 7)])
        self.assertIn(("flaw", "billing/handlers.py", 5), steps(result["findings"][0]))
        python["billing/handlers.py"] = handlers.replace("send_mail('Receipt'", "logger.info('Receipt'")
        self.assertEqual(self.check(python)["outcome"], "passed")

    def test_an_insert_keyed_on_the_stripe_id_as_a_unique_key(self):
        """boxyhq: the only effect inserts a row whose @id is the Stripe subscription's id, so a repeated event fails
        on the primary key instead of inserting twice (Prisma: a create on a value a unique field holds throws
        P2002)."""
        route = ('import { createStripeSubscription } from "../../../models/subscription";\n'
                 "export default async function POST(req, res) {\n"
                 '  const event = stripe.webhooks.constructEvent(await getRawBody(req), req.headers["stripe-signature"], s);\n'
                 "  try {\n    switch (event.type) {\n"
                 '      case "customer.subscription.created":\n        await handleSubscriptionCreated(event);\n'
                 "        break;\n    }\n  } catch (error) {\n    return res.status(400).json({ error: \"failed\" });\n  }\n"
                 "  return res.status(200).json({ received: true });\n}\n"
                 "async function handleSubscriptionCreated(event) {\n"
                 "  const { customer, id, items } = event.data.object as Stripe.Subscription;\n"
                 "  await createStripeSubscription({ customerId: customer as string, id, priceId: items.data[0].price.id });\n}\n")
        model = ("export const createStripeSubscription = async ({ customerId, id, priceId }: "
                 "{ customerId: string; id: string; priceId: string }) => {\n"
                 "  return await prisma.subscription.create({ data: { customerId, id, priceId } });\n};\n")
        schema = ("model Subscription {\n  id         String   @id\n  customerId String\n  priceId    String\n"
                  "  createdAt  DateTime @default(now())\n\n  @@index([customerId])\n}\n")
        files = {"pages/api/webhooks/stripe.ts": route, "models/subscription.ts": model, "prisma/schema.prisma": schema}
        self.assertEqual(self.check(files)["outcome"], "passed")
        cases = {
            "no schema to show the key is unique": {"prisma/schema.prisma": None},
            "the key is not unique": {"prisma/schema.prisma": schema.replace("@id\n", "\n  key String @id @default(cuid())\n")},
            "a new id each time": {"models/subscription.ts": model.replace("data: { customerId, id, priceId }",
                                                                           "data: { customerId, id: randomUUID(), priceId }")},
            "keyed on the customer": {"pages/api/webhooks/stripe.ts": route.replace(
                "{ customerId: customer as string, id, priceId", "{ customerId: customer as string, id: customer, priceId")},
            "another effect before it": {"models/subscription.ts": model.replace(
                "  return await prisma", "  await sendWelcomeEmail(customerId);\n  return await prisma")},
            "a write before it, in a helper named for an insert": {"models/subscription.ts": model.replace(
                "  return await prisma", "  await prisma.team.update({ where: { customerId }, data: { seats: "
                                         "{ increment: 1 } } });\n  return await prisma")},
        }
        for label, change in cases.items():
            with self.subTest(label):
                changed = {path: text for path, text in dict(files, **change).items() if text is not None}
                self.assertEqual(self.check(changed)["outcome"], "failed")
        inline = self.FULFIL % ("    await prisma.purchase.create({ data: { stripeSessionId: session.id, "
                                "userId: session.client_reference_id } });")
        unique = "model Purchase {\n  id              String @id @default(cuid())\n  stripeSessionId String @unique\n}\n"
        self.assertEqual(self.check({ROUTE: inline, "prisma/schema.prisma": unique})["outcome"], "passed")
        self.assertEqual(self.check({ROUTE: inline, "prisma/schema.prisma": unique.replace(" @unique", "")})["outcome"],
                         "failed")

    def test_helpers_without_a_request_are_skipped(self):
        helper = 'export function handle(event) {\n  if (event.type === "invoice.paid") return 1;\n}\n'
        self.assertEqual(self.check({"lib/handle.ts": helper})["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
