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
