import unittest

import _path  # noqa: F401
from checks import wh_001
from fixtures import TempProject, demo_app, line_text, run_check, steps, where

HOOK = "services/billing/app/webhooks.py"
UNVERIFIED_JS = """export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === "checkout.session.completed") {
    await grantPro(event.data.object.client_reference_id);
  }
  return Response.json({ ok: true });
}
"""


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(wh_001, demo_app("vulnerable"))
        self.assertEqual(where(result), [("services/billing/app/webhooks.py", 12)])

    def test_vulnerable_trace(self):
        app = demo_app("vulnerable")
        found = run_check(wh_001, app)["findings"][0]
        self.assertEqual(steps(found), [("entry", HOOK, 9), ("flaw", HOOK, 12), ("missing", HOOK, 11),
                                        ("impact", HOOK, 16)])
        missing = found["trace"][2]
        self.assertEqual(missing["mentions"], [11])
        self.assertIn("Webhook.construct_event", missing["searched"])
        self.assertIn("# TODO", line_text(app, HOOK, 11))
        self.assertIn('"checkout.session.completed"', line_text(app, HOOK, 16))
        self.assertIn(HOOK, found["fix_prompt"])

    def test_fixed_app(self):
        self.assertEqual(run_check(wh_001, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(wh_001, root)

    def test_words_that_are_not_text(self):
        """Python 3.12's `type Payload = dict` gives its name as a node among the words: passed over, where it
        stopped the check before."""
        import ast
        alias = ast.Name(id="Payload")
        self.assertFalse(wh_001._stripe_named("app/events.py", [alias, "customer"]))
        self.assertTrue(wh_001._stripe_named("app/events.py", [alias, "Stripe"]))

    def test_another_providers_customer_event(self):
        """Stripe's customer events are a known few: Polar's customer.state_changed is not one of them."""
        polar = UNVERIFIED_JS.replace("checkout.session.completed", "customer.state_changed")
        self.assertEqual(self.check({"lib/outpost/client.ts": polar})["outcome"], "passed")
        stripe = UNVERIFIED_JS.replace("checkout.session.completed", "customer.updated")
        self.assertEqual(where(self.check({"lib/outpost/client.ts": stripe})), [("lib/outpost/client.ts", 2)])

    def test_python_check_in_the_last_statement(self):
        """polar's shape: the event types are a list at module level, so the check must come before the end of the
        function that reads the body, here a FastAPI dependency whose try returns construct_event and whose excepts
        raise."""
        source = ("import stripe\nfrom fastapi import APIRouter, Depends, HTTPException, Request\n"
                  "router = APIRouter()\nHANDLED = ['invoice.paid', 'charge.refunded']\n\n\n"
                  "class EventGetter:\n    def __init__(self, secret):\n        self.secret = secret\n\n"
                  "    async def __call__(self, request: Request):\n        payload = await request.body()\n"
                  "        header = request.headers.get('Stripe-Signature')\n"
                  "        try:\n            return stripe.Webhook.construct_event(payload, header, self.secret)\n"
                  "        except stripe.SignatureVerificationError as e:\n"
                  "            raise HTTPException(status_code=401) from e\n\n\n"
                  "@router.post('/webhook')\nasync def webhook(event=Depends(EventGetter('whsec'))):\n"
                  "    if event['type'] in HANDLED:\n        await enqueue(event)\n")
        self.assertEqual(self.check({HOOK: source})["outcome"], "passed")
        unverified = source.replace(
            "        try:\n            return stripe.Webhook.construct_event(payload, header, self.secret)\n"
            "        except stripe.SignatureVerificationError as e:\n"
            "            raise HTTPException(status_code=401) from e\n",
            "        if header:\n            return stripe.Webhook.construct_event(payload, header, self.secret)\n"
            "        return json.loads(payload)\n")
        self.assertNotEqual(unverified, source)
        self.assertEqual(where(self.check({HOOK: unverified})), [(HOOK, 12)], "verified only with a header")

    def test_unverified_next_route(self):
        result = self.check({"app/api/hook/route.ts": UNVERIFIED_JS})
        self.assertEqual(where(result), [("app/api/hook/route.ts", 2)])
        self.assertEqual([kind for kind, _path, _line in steps(result["findings"][0])],
                         ["entry", "flaw", "missing", "impact"])
        self.assertEqual(result["findings"][0]["trace"][2]["mentions"], [])

    def test_verification_only_in_a_comment_still_fires(self):
        source = UNVERIFIED_JS.replace("  const event", "  // stripe.webhooks.constructEvent(body, sig, secret)\n  const event")
        result = self.check({"app/api/hook/route.ts": source})
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["findings"][0]["trace"][2]["mentions"], [2])

    def test_helper_module_without_a_request_is_skipped(self):
        helper = 'export function handle(event) {\n  if (event.type === "invoice.paid") { return 1; }\n}\n'
        self.assertEqual(self.check({"lib/handlers.ts": helper})["outcome"], "passed")

    def test_express_handler_with_json_parse(self):
        source = ('app.post("/webhook", (req, res) => {\n  const event = JSON.parse(req.body);\n'
                  '  if (event.type === "invoice.paid") { res.send("ok"); }\n});\n')
        self.assertEqual(where(self.check({"server.js": source})), [("server.js", 2)])

    def test_python_docstring_events_do_not_count(self):
        source = ('"""Handles checkout.session.completed later."""\n'
                  "async def hook(request):\n    return await request.json()\n")
        self.assertEqual(self.check({"hook.py": source})["outcome"], "passed")

    def test_flask_body_read_as_a_property(self):
        """A reviewer's false negative: Flask's request.json is a property, not a call."""
        hook = ("from flask import Flask, request\napp = Flask(__name__)\n\n\n@app.post('/stripe/webhook')\n"
                "def hook():\n    event = request.json\n    if event['type'] == 'checkout.session.completed':\n"
                "        grant(event)\n    return ''\n")
        self.assertEqual(where(self.check({"hook.py": hook})), [("hook.py", 7)])
        data = hook.replace("request.json", "json.loads(request.data)")
        self.assertEqual(where(self.check({"hook.py": data})), [("hook.py", 7)])
        verified = hook.replace("    event = request.json\n", (
            "    event = stripe.Webhook.construct_event(request.data, request.headers['Stripe-Signature'], SECRET)\n"))
        self.assertEqual(self.check({"hook.py": verified})["outcome"], "passed")

    def test_fastapi_body_parameter(self):
        """A reviewer's false negative: FastAPI fills `event: dict` from the body, with no request read in sight."""
        hook = ("from fastapi import APIRouter\nrouter = APIRouter()\n\n\n@router.post('/webhooks/stripe')\n"
                "async def hook(event: dict):\n    if event['type'] == 'checkout.session.completed':\n"
                "        await grant(event)\n    return {}\n")
        result = self.check({"hook.py": hook})
        self.assertEqual(where(result), [("hook.py", 6)])
        self.assertEqual(steps(result["findings"][0])[0], ("entry", "hook.py", 5))
        for typed in ("event: dict = Body(...)", "event: StripeEvent", "event: Dict[str, Any]"):
            self.assertEqual(self.check({"hook.py": hook.replace("event: dict", typed)})["outcome"], "failed", typed)
        verified = hook.replace("async def hook(event: dict):\n", (
            "async def hook(request: Request, stripe_signature: str = Header(None)):\n"
            "    event = stripe.Webhook.construct_event(await request.body(), stripe_signature, SECRET)\n"))
        self.assertEqual(self.check({"hook.py": verified})["outcome"], "passed")
        both = hook.replace("async def hook(event: dict):\n", (
            "async def hook(request: Request, event: dict):\n"
            "    stripe.Webhook.construct_event(await request.body(), request.headers['stripe-signature'], SECRET)\n"))
        self.assertEqual(self.check({"hook.py": both})["outcome"], "passed", "the body checked before it is used")
        query = hook.replace("event: dict", "event: str = Query(...)")
        self.assertEqual(self.check({"hook.py": query})["outcome"], "passed", "no body read at all")
        other = ("from fastapi import APIRouter\nrouter = APIRouter()\n\n\n@router.post('/orders')\n"
                 "async def orders(body: dict):\n    return find({'customer.email': body['email']})\n")
        self.assertEqual(self.check({"orders.py": other})["outcome"], "passed", "no event type compared")

    def test_python_comment_does_not_verify(self):
        source = ("async def hook(request):\n    # stripe.Webhook.construct_event(...)\n"
                  "    event = await request.json()\n"
                  "    if event['type'] == 'customer.subscription.deleted':\n        return 1\n")
        self.assertEqual(where(self.check({"hook.py": source})), [("hook.py", 3)])


class OnThePathTest(unittest.TestCase):
    """A signature check counts only on the handler's own path, before it acts on an event, with its result used
    (stage 5d, decision 2)."""

    ROUTE = "app/api/stripe/webhook/route.ts"
    REVIEW = """export async function POST(request: Request) {
 const event = await request.json();
 if (event.type === 'checkout.session.completed') { await grantAccess(event); }
 return new Response('OK');
}"""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(wh_001, root)

    def test_an_unused_verifier_changes_nothing(self):
        """The review's reproduction: a verifier no one calls made the unverified webhook pass."""
        unused = "\nfunction unrelatedVerifier(body, sig) { return stripe.webhooks.constructEvent(body, sig, secret); }\n"
        result = self.check({self.ROUTE: self.REVIEW + unused})
        self.assertEqual(result["outcome"], "failed")
        made = result["findings"][0]
        self.assertEqual(made["confidence"], "high")
        self.assertIn("The signature check at %s line 6 is in code this route never reaches, which changes nothing."
                      % self.ROUTE, made["actually"])
        self.assertEqual(self.check({self.ROUTE: self.REVIEW})["outcome"], "failed", "the control: no check at all")

    def test_a_verified_handler_passes(self):
        verified = ("export async function POST(req: Request) {\n  const body = await req.text();\n"
                    "  const event = stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature'), secret);\n"
                    "  if (event.type === 'invoice.paid') { await grant(event); }\n  return new Response('OK');\n}\n")
        self.assertEqual(self.check({self.ROUTE: verified})["outcome"], "passed")
        helper = verified.replace("  if (event.type === 'invoice.paid') { await grant(event); }\n",
                                  "  await handle(event);\n") + (
            "\nasync function handle(event) {\n  if (event.type === 'invoice.paid') { await grant(event); }\n}\n")
        self.assertEqual(self.check({self.ROUTE: helper})["outcome"], "passed", "events handled in a helper")
        callback = verified.replace("  if (event.type === 'invoice.paid') { await grant(event); }\n",
                                    "  [event].forEach((item) => { if (item.type === 'invoice.paid') grant(item); });\n")
        self.assertEqual(self.check({self.ROUTE: callback})["outcome"], "passed", "events handled in a callback")

    def test_a_swallowed_check_does_not_count(self):
        swallowed = ("export async function POST(req: Request) {\n  const body = await req.text();\n"
                     "  try {\n    stripe.webhooks.constructEvent(body, sig, secret);\n  } catch (e) {\n"
                     "    console.error(e);\n  }\n  const event = JSON.parse(body);\n"
                     "  if (event.type === 'invoice.paid') { await grant(event); }\n  return new Response('OK');\n}\n")
        result = self.check({self.ROUTE: swallowed})
        self.assertEqual(result["outcome"], "failed")
        self.assertIn("its failure is ignored", result["findings"][0]["actually"])
        stops = swallowed.replace("    console.error(e);\n", "    return new Response('bad', { status: 400 });\n")
        self.assertEqual(self.check({self.ROUTE: stops})["outcome"], "passed")

    def test_a_swallowed_signature_check_with_a_fallback(self):
        """The review of stage 5d: the check's failure is only logged, and the body parsed without it is used."""
        hook = ("export async function POST(req: Request) {\n  const body = await req.text();\n"
                "  let event = JSON.parse(body);\n  try {\n"
                "    event = stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature'), secret);\n"
                "  } catch (err) {\n    console.warn('signature check failed', err);\n  }\n"
                "  if (event.type === 'checkout.session.completed') { await grant(event); }\n"
                "  return new Response('OK');\n}\n")
        self.assertEqual(self.check({self.ROUTE: hook})["outcome"], "failed")
        rethrown = hook.replace("    console.warn('signature check failed', err);\n",
                                "    console.warn('signature check failed', err);\n    throw err;\n")
        self.assertEqual(self.check({self.ROUTE: rethrown})["outcome"], "passed", "a catch that throws again stops it")

    def test_a_catch_must_stop_every_failure(self):
        """The external review of ae177a4: a catch that throws again only for some errors counted as one that always
        does."""
        hook = ("export async function POST(req: Request) {\n  const body = await req.text();\n  let event;\n  try {\n"
                "    event = stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature'), secret);\n"
                "  } catch (error) {\n    if (error.retryable) throw error;\n  }\n"
                "  if (event.type === 'checkout.session.completed') { await grantAccess(event); }\n"
                "  return new Response('OK');\n}\n")
        result = self.check({self.ROUTE: hook})
        self.assertEqual(result["outcome"], "failed")
        self.assertIn("stops the route on some paths only", result["findings"][0]["actually"])
        some = hook.replace("if (error.retryable) throw error;",
                            "if (error.type === 'StripeSignatureVerificationError') return new Response('bad');")
        self.assertEqual(self.check({self.ROUTE: some})["outcome"], "failed")
        every = hook.replace("if (error.retryable) throw error;", "console.error(error);\n    throw error;")
        self.assertEqual(self.check({self.ROUTE: every})["outcome"], "passed")
        python = ("import stripe\n\n\nasync def hook(request):\n    payload = await request.body()\n    try:\n"
                  "        event = stripe.Webhook.construct_event(payload, sig, secret)\n"
                  "    except Exception as error:\n        if getattr(error, 'retryable', False):\n            raise\n"
                  "    if event['type'] == 'invoice.paid':\n        grant(event)\n")
        self.assertEqual(self.check({"hook.py": python})["outcome"], "failed")
        flask = python.replace("        if getattr(error, 'retryable', False):\n            raise\n",
                               "        abort(400)\n")
        self.assertEqual(self.check({"hook.py": flask})["outcome"], "passed", "Flask's abort() raises")

    def test_a_helper_that_answers_none_when_the_check_fails(self):
        """A helper whose catch returns null counts when the caller stops on that null (a reviewer's false positive)."""
        hook = ("export async function POST(req: Request) {\n  const body = await req.text();\n"
                "  const event = verify(body, req.headers.get('stripe-signature'));\n"
                "  if (!event) return new Response('bad', { status: 400 });\n"
                "  if (event.type === 'checkout.session.completed') { await grantAccess(event); }\n"
                "  return new Response('OK');\n}\n\nfunction verify(body, signature) {\n  try {\n"
                "    return stripe.webhooks.constructEvent(body, signature, secret);\n  } catch {\n"
                "    return null;\n  }\n}\n")
        self.assertEqual(self.check({self.ROUTE: hook})["outcome"], "passed")
        fallback = hook.replace("signature'));", "signature')) ?? JSON.parse(body);")
        self.assertEqual(self.check({self.ROUTE: fallback})["outcome"], "failed", "a fallback makes the null check moot")
        python = ("import stripe\n\n\ndef verify_event(payload, sig):\n    try:\n"
                  "        return stripe.Webhook.construct_event(payload, sig, SECRET)\n"
                  "    except (ValueError, stripe.error.SignatureVerificationError):\n        return None\n\n\n"
                  "async def stripe_webhook(request):\n    payload = await request.body()\n"
                  "    event = verify_event(payload, request.headers.get('stripe-signature', ''))\n"
                  "    if event is None:\n        raise HTTPException(status_code=400)\n"
                  "    if event['type'] == 'checkout.session.completed':\n        await grant_pro(event)\n")
        self.assertEqual(self.check({"webhooks.py": python})["outcome"], "passed")
        self.assertEqual(self.check({"webhooks.py": python.replace("if event is None:", "if event is not None:")})[
            "outcome"], "failed")

    def test_strings_shaped_like_events_in_other_code(self):
        """A reviewer's false positive: "customer.email" in a query made any route an unverified webhook."""
        query = ("export async function POST(req: Request) {\n  const { email } = await req.json();\n"
                 "  return Response.json(await Order.find({ 'customer.email': email }));\n}\n")
        self.assertEqual(self.check({"app/api/orders/route.ts": query})["outcome"], "passed")
        message = ("export async function POST(req: Request) {\n  const body = await req.json();\n"
                   "  return Response.json({ error: t('invoice.not_found') });\n}\n")
        self.assertEqual(self.check({"app/api/x/route.ts": message})["outcome"], "passed")
        python = "async def orders(request):\n    body = await request.json()\n    return find({'customer.email': 1})\n"
        self.assertEqual(self.check({"app.py": python})["outcome"], "passed")
        handled = ("const HANDLED = new Set(['invoice.paid']);\nexport async function POST(req: Request) {\n"
                   "  const event = await req.json();\n  if (HANDLED.has(event.type)) { await grant(event); }\n}\n")
        self.assertEqual(self.check({"app/api/x/route.ts": handled})["outcome"], "failed", "compared through a set")
        table = ("const handlers = { 'invoice.paid': onPaid };\nexport async function POST(req: Request) {\n"
                 "  const event = await req.json();\n  await handlers[event.type]?.(event);\n}\n")
        self.assertEqual(self.check({self.ROUTE: table})["outcome"], "failed", "a dispatch table in a Stripe route")

    def test_a_check_only_when_a_secret_is_set(self):
        """Stripe's samples verify only when the secret and header are there, and trust the body otherwise: the
        finding says the check runs on some paths only, not that its failure is ignored."""
        hook = ("export async function POST(req: Request) {\n  const body = await req.text();\n"
                "  const signature = req.headers.get('stripe-signature');\n  let event;\n"
                "  if (secret && signature) {\n    event = stripe.webhooks.constructEvent(body, signature, secret);\n"
                "  } else {\n    event = JSON.parse(body);\n  }\n"
                "  if (event.type === 'checkout.session.completed') { await grantAccess(event); }\n"
                "  return new Response('OK');\n}\n")
        made = self.check({self.ROUTE: hook})["findings"][0]
        self.assertIn("runs on some paths only", made["actually"])
        self.assertNotIn("its failure is ignored", made["actually"])

    def test_a_file_of_several_routes_cites_the_webhook(self):
        """Stripe's samples: one server with several routes, where the first body read is another route's. The
        finding cites the webhook's own read and its app.post(...) or route decorator."""
        express = ('const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);\nconst app = require("express")();\n'
                   'app.post("/create-checkout-session", async (req, res) => {\n  const { priceId } = req.body;\n'
                   "  res.json(await stripe.checkout.sessions.create({ line_items: [{ price: priceId }] }));\n});\n"
                   'app.post("/webhook", async (req, res) => {\n  let data;\n  let eventType;\n'
                   "  if (process.env.STRIPE_WEBHOOK_SECRET) {\n"
                   '    const event = stripe.webhooks.constructEvent(req.rawBody, req.headers["stripe-signature"], '
                   "process.env.STRIPE_WEBHOOK_SECRET);\n    data = event.data;\n    eventType = event.type;\n"
                   "  } else {\n    data = req.body.data;\n    eventType = req.body.type;\n  }\n"
                   '  if (eventType === "checkout.session.completed") await grantAccess(data.object);\n'
                   "  res.sendStatus(200);\n});\n")
        made = self.check({"server/node/server.js": express})["findings"][0]
        self.assertEqual(steps(made)[:2], [("entry", "server/node/server.js", 7), ("flaw", "server/node/server.js", 15)])
        flask = ("import json, os, stripe\nfrom flask import Flask, request, jsonify\napp = Flask(__name__)\n\n"
                 "@app.route('/create-customer', methods=['POST'])\ndef create_customer():\n"
                 "    data = json.loads(request.data)\n    return jsonify(stripe.Customer.create(email=data['email']))\n\n"
                 "@app.route('/webhook', methods=['POST'])\ndef webhook_received():\n"
                 "    webhook_secret = os.getenv('STRIPE_WEBHOOK_SECRET')\n    request_data = json.loads(request.data)\n"
                 "    if webhook_secret:\n        event = stripe.Webhook.construct_event(request.data, "
                 "request.headers.get('stripe-signature'), webhook_secret)\n        event_type = event['type']\n"
                 "    else:\n        event_type = request_data['type']\n"
                 "    if event_type == 'checkout.session.completed':\n        grant_access(request_data)\n"
                 "    return jsonify({'status': 'success'})\n")
        made = self.check({"server/python/server.py": flask})["findings"][0]
        self.assertEqual(steps(made)[:2], [("entry", "server/python/server.py", 10), ("flaw", "server/python/server.py", 13)])
        alone = express[express.index('app.post("/webhook"'):]
        self.assertEqual(where(self.check({"server.js": 'const app = require("express")();\n' + alone})),
                         [("server.js", 10)], "a server with only the webhook is still reported")
        verified = express.replace("  if (process.env.STRIPE_WEBHOOK_SECRET) {\n", "").replace(
            "  } else {\n    data = req.body.data;\n    eventType = req.body.type;\n  }\n", "")
        self.assertEqual(self.check({"server/node/server.js": verified})["outcome"], "passed",
                         "the other route's body read never makes a finding by itself")

    def test_a_missing_header_skips_the_check_even_with_the_secret(self):
        """Stripe's Next.js samples verify only `if (secret && signature)`: with the secret set, a request without the
        Stripe-Signature header still goes through unverified, and the finding says a header may be missing."""
        hook = ("const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;\n"
                "export async function POST(req: Request) {\n  const body = await req.text();\n"
                "  const signature = req.headers.get('stripe-signature');\n  let event;\n"
                "  if (webhookSecret && signature) {\n"
                "    event = stripe.webhooks.constructEvent(body, signature, webhookSecret);\n"
                "  } else {\n    event = JSON.parse(body);\n  }\n"
                "  if (event.type === 'checkout.session.completed') { await grantAccess(event); }\n"
                "  return new Response('OK');\n}\n")
        made = self.check({self.ROUTE: hook})["findings"][0]
        self.assertIn("header that may be missing", made["actually"])
        self.assertEqual(steps(made)[1], ("flaw", self.ROUTE, 3))
        required = hook.replace("  if (webhookSecret && signature) {\n", "").replace(
            "  } else {\n    event = JSON.parse(body);\n  }\n", "")
        self.assertEqual(self.check({self.ROUTE: required})["outcome"], "passed")

    def test_python_on_the_path(self):
        hook = ("import stripe\n\n\nasync def hook(request):\n    payload = await request.body()\n%s"
                "    event = json.loads(payload)\n    if event['type'] == 'invoice.paid':\n        grant(event)\n")
        checked = ("    try:\n        stripe.Webhook.construct_event(payload, sig, secret)\n"
                   "    except ValueError:\n        raise HTTPException(status_code=400)\n")
        self.assertEqual(self.check({"hook.py": hook % checked})["outcome"], "passed")
        self.assertEqual(self.check({"hook.py": hook % checked.replace("raise HTTPException(status_code=400)",
                                                                       "pass")})["outcome"], "failed")
        unrelated = (hook % "") + "\n\ndef verify(payload, sig):\n    return stripe.Webhook.construct_event(payload, sig, s)\n"
        self.assertEqual(self.check({"hook.py": unrelated})["outcome"], "failed")
        events_listed = ("import stripe\n\nHANDLED = {'invoice.paid'}\n\n\nasync def hook(request):\n"
                         "    payload = await request.body()\n"
                         "    event = stripe.Webhook.construct_event(payload, sig, secret)\n"
                         "    if event['type'] in HANDLED:\n        grant(event)\n")
        self.assertEqual(self.check({"hook.py": events_listed})["outcome"], "passed",
                         "event types listed in a constant outside the handler")


if __name__ == "__main__":
    unittest.main()
