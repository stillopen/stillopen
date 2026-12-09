import unittest

import _path  # noqa: F401
from checks import pay_001
from fixtures import TempProject, demo_app, line_text, run_check, steps, where
from lib import events, jslex


def route(body):
    return ("export async function POST(request: Request) {\n" + body + "\n}\n")


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(pay_001, demo_app("vulnerable"))
        self.assertEqual(where(result), [("app/api/checkout/route.ts", 14)])
        self.assertIn("the price id comes from the request", result["findings"][0]["actually"].lower())

    def test_vulnerable_trace(self):
        app = demo_app("vulnerable")
        found = run_check(pay_001, app)["findings"][0]
        self.assertEqual(steps(found), [("entry", "app/api/checkout/route.ts", 11),
                                        ("flaw", "app/api/checkout/route.ts", 14), ("impact", None, None)])
        self.assertIn("await req.json()", line_text(app, "app/api/checkout/route.ts", 11))
        self.assertIn("app/api/checkout/route.ts", found["fix_prompt"])
        self.assertEqual(found["headline"], "Buyers can choose their own price at checkout")

    def test_fixed_app(self):
        self.assertEqual(run_check(pay_001, demo_app("fixed"))["outcome"], "passed")


class JavaScriptTest(unittest.TestCase):
    def check(self, source):
        with TempProject({"app/api/checkout/route.ts": source}) as root:
            return run_check(pay_001, root)

    def test_property_of_the_body(self):
        source = route("  const body = await request.json();\n"
                       "  await stripe.checkout.sessions.create({ line_items: [{ price: body.priceId }] });")
        self.assertEqual(where(self.check(source)), [("app/api/checkout/route.ts", 3)])

    def test_amount_from_query_string(self):
        source = route("  const amount = new URL(request.url).searchParams.get('amount');\n"
                       "  await stripe.checkout.sessions.create({\n"
                       "    line_items: [{ price_data: { currency: 'usd', unit_amount: Number(amount) } }],\n"
                       "  });")
        self.assertEqual(where(self.check(source)), [("app/api/checkout/route.ts", 4)])

    def test_whole_line_items_from_the_client(self):
        source = route("  const { items } = await request.json();\n"
                       "  await stripe.checkout.sessions.create({ mode: 'payment', line_items: items });")
        self.assertEqual(where(self.check(source)), [("app/api/checkout/route.ts", 3)])

    def test_server_map_lookup_passes(self):
        source = route("  const { plan } = await request.json();\n  const price = PRICES[plan];\n"
                       "  await stripe.checkout.sessions.create({ line_items: [{ price, quantity: 1 }] });")
        self.assertEqual(self.check(source)["outcome"], "passed")

    def test_comment_does_not_fire(self):
        source = route("  const { priceId } = await request.json();\n"
                       "  // stripe.checkout.sessions.create({ line_items: [{ price: priceId }] })\n"
                       "  await stripe.checkout.sessions.create({ line_items: [{ price: PRICE_ID }] });")
        self.assertEqual(self.check(source)["outcome"], "passed")


class PythonTest(unittest.TestCase):
    def check(self, source):
        with TempProject({"api/checkout.py": source}) as root:
            return run_check(pay_001, root)

    def test_route_parameter_reaches_the_price(self):
        source = ("@app.post('/checkout')\n"
                  "async def checkout(body: CheckoutBody, user=Depends(current_user)):\n"
                  "    return stripe.checkout.Session.create(\n"
                  "        mode='payment', line_items=[{'price': body.price_id, 'quantity': 1}])\n")
        result = self.check(source)
        self.assertEqual(where(result), [("api/checkout.py", 4)])
        self.assertEqual(steps(result["findings"][0])[0], ("entry", "api/checkout.py", 2))

    def test_request_json(self):
        source = ("@router.post('/checkout')\nasync def checkout(request: Request):\n"
                  "    data = await request.json()\n"
                  "    return stripe.checkout.Session.create(line_items=[{'price': data['price']}])\n")
        result = self.check(source)
        self.assertEqual(where(result), [("api/checkout.py", 4)])
        self.assertEqual(steps(result["findings"][0])[0], ("entry", "api/checkout.py", 3))

    def test_server_map_lookup_passes(self):
        source = ("@app.post('/checkout')\nasync def checkout(body: CheckoutBody):\n"
                  "    price = PRICES[body.plan]\n"
                  "    return stripe.checkout.Session.create(line_items=[{'price': price}])\n")
        self.assertEqual(self.check(source)["outcome"], "passed")


class GuardTest(unittest.TestCase):
    """A request value tested against constants before the checkout is not tainted (stage 5d, decision 3)."""

    CREATE = "  return stripe.checkout.sessions.create({line_items: [{price: priceId, quantity: 1}]});"
    # Allow-lists at the module's top level, as literals: the only kind that counts.
    CONSTANTS = ('const ALLOWED = ["price_a", "price_b"];\nconst PRICE_IDS = new Set(["price_a"]);\n'
                 'const ALLOWED_PRICES = ["price_a"];\n')

    def check(self, source):
        with TempProject({"app/api/checkout/route.ts": self.CONSTANTS + source}) as root:
            return run_check(pay_001, root)

    def test_an_allow_listed_price_passes(self):
        """The review's reproduction: a price checked against a list of one was reported, high."""
        review = route(' const { priceId } = await request.json();\n if (!["price_standard"].includes(priceId)) {\n'
                       '   return new Response("Invalid price", {status: 400});\n }\n' + self.CREATE)
        self.assertEqual(self.check(review)["outcome"], "passed")
        control = route(" const { priceId } = await request.json();\n" + self.CREATE)
        made = self.check(control)["findings"][0]
        self.assertEqual(made["confidence"], "medium", "the control still fails, as a candidate")

    def test_guards_that_count(self):
        guards = (
            "if (!ALLOWED.includes(priceId)) return Response.json({}, { status: 400 });",
            "if (ALLOWED_PRICES.indexOf(priceId) < 0) return null;",
            "if (!PRICE_IDS.has(priceId)) throw new Error('unknown price');",
            "if (ALLOWED_PRICES.indexOf(priceId) === -1) return null;",
            "if (priceId !== 'price_a' && priceId !== 'price_b') return null;",
        )
        for guard in guards:
            with self.subTest(guard):
                source = route("  const { priceId } = await request.json();\n  %s\n%s" % (guard, self.CREATE))
                self.assertEqual(self.check(source)["outcome"], "passed")
        held = route("  const { priceId } = await request.json();\n  if (ALLOWED.includes(priceId)) {\n"
                     "  %s\n  }\n  return null;" % self.CREATE)
        self.assertEqual(self.check(held)["outcome"], "passed")

    def test_tests_that_do_not_guard(self):
        tests = (
            "if (!ALLOWED.includes(priceId)) console.warn('odd price');",
            "if (!body.allowed.includes(priceId)) return null;",
            "if (priceId === 'price_a') return null;",
            "const allowed = body.list;\n  if (!allowed.includes(priceId)) return null;",
        )
        for test in tests:
            with self.subTest(test):
                source = route("  const body = await request.json();\n  const { priceId } = body;\n  %s\n%s"
                               % (test, self.CREATE))
                self.assertEqual(self.check(source)["outcome"], "failed")

    def test_python_guards(self):
        create = "    return stripe.checkout.Session.create(line_items=[{'price': body.price_id}])\n"
        head = "ALLOWED = {'price_a', 'price_b'}\n\n\n@app.post('/checkout')\nasync def checkout(body: CheckoutBody):\n"
        for guard in ("    if body.price_id not in ALLOWED:\n        raise HTTPException(status_code=400)\n",
                      "    if body.price_id not in {'price_a', 'price_b'}:\n        return None\n",
                      "    if body.price_id != 'price_a':\n        raise ValueError()\n"):
            with self.subTest(guard):
                with TempProject({"api/checkout.py": head + guard + create}) as root:
                    self.assertEqual(run_check(pay_001, root)["outcome"], "passed")
        held = head + "    if body.price_id in ALLOWED:\n    " + create + "    return None\n"
        with TempProject({"api/checkout.py": held}) as root:
            self.assertEqual(run_check(pay_001, root)["outcome"], "passed")
        with TempProject({"api/checkout.py": head + "    if body.price_id not in ALLOWED:\n        log('x')\n"
                                             + create}) as root:
            self.assertEqual(run_check(pay_001, root)["outcome"], "failed")


class GuardScopeTest(unittest.TestCase):
    """What a guard must be to count (the review of stage 5d): in the handler that makes the checkout, with a list of
    the module's own, and as a test that cannot pass a value it should not."""

    CHECKOUT = ("  const session = await stripe.checkout.sessions.create({\n    mode: 'subscription',\n"
                "    line_items: [{ price: %s, quantity: 1 }],\n    success_url: 'https://x.example/ok',\n  });\n")

    def outcome(self, source):
        with TempProject({"app/api/checkout/route.ts": source}) as root:
            return run_check(pay_001, root)["outcome"]

    def post(self, body, name="POST"):
        return "export async function %s(request: Request) {\n%s  return Response.json({});\n}\n" % (name, body)

    def test_controls(self):
        self.assertEqual(self.outcome(self.post("  const { priceId } = await request.json();\n"
                                                + self.CHECKOUT % "priceId")), "failed")
        self.assertEqual(self.outcome(self.post("  const { plan } = await request.json();\n"
                                                + self.CHECKOUT % "PRICES[plan]")), "passed")

    def test_a_map_lookup_falling_back_to_the_client_value(self):
        for fallback in ("??", "||"):
            with self.subTest(fallback):
                body = "  const { plan, priceId } = await request.json();\n  const price = PRICES[plan] %s priceId;\n"
                self.assertEqual(self.outcome(self.post(body % fallback + self.CHECKOUT % "price")), "failed")

    def test_a_guard_in_another_handler_of_the_same_file(self):
        guarded = self.post("  const { priceId } = await request.json();\n"
                            "  if (!ALLOWED.includes(priceId)) return new Response('no', { status: 400 });\n", "PUT")
        unguarded = self.post("  const { priceId } = await request.json();\n" + self.CHECKOUT % "priceId")
        constants = 'const ALLOWED = ["price_a"];\n'
        self.assertEqual(self.outcome(constants + guarded + unguarded), "failed")

    def test_index_of_must_be_compared_with_minus_one(self):
        constants = 'const ALLOWED = ["price_a"];\n'
        body = ("  const { priceId } = await request.json();\n  if (ALLOWED.indexOf(priceId)%s) {\n"
                + self.CHECKOUT % "priceId" + "  }\n")
        self.assertEqual(self.outcome(constants + self.post(body % "")), "failed", "-1 is a true value")
        self.assertEqual(self.outcome(constants + self.post(body % " !== -1")), "passed")
        self.assertEqual(self.outcome(constants + self.post(body % " === -1")), "failed", "it holds a value not listed")

    def test_a_list_the_client_sent_is_no_constant_whatever_its_case(self):
        body = ("  const body = await request.json();\n  const ALLOWED = body.allowed;\n  const priceId = body.priceId;\n"
                "  if (!ALLOWED.includes(priceId)) return new Response('no', { status: 400 });\n")
        self.assertEqual(self.outcome(self.post(body + self.CHECKOUT % "priceId")), "failed")
        lower = 'const allowed = ["price_a"];\n' + self.post(
            "  const { priceId } = await request.json();\n"
            "  if (!allowed.includes(priceId)) return new Response('no', { status: 400 });\n" + self.CHECKOUT % "priceId")
        self.assertEqual(self.outcome(lower), "passed", "a literal list of the module, named in small letters")

    def test_a_list_of_another_function_is_no_constant(self):
        """A name another function declares as a literal list is not the checkout's list of the same name."""
        plans = "export async function GET() {\n  const allowed = [\"price_a\"];\n  return Response.json({ allowed });\n}\n"
        body = ("  const body = await request.json();\n  const allowed = body.allowed;\n  const priceId = body.priceId;\n"
                "  if (!allowed.includes(priceId)) return new Response('no', { status: 400 });\n")
        self.assertEqual(self.outcome(plans + self.post(body + self.CHECKOUT % "priceId")), "failed")
        module = 'const allowed = ["price_a"];\n'
        self.assertEqual(self.outcome(module + self.post(body + self.CHECKOUT % "priceId")), "failed",
                         "a module list the handler declares again")
        self.assertEqual(self.outcome(module.replace("const", "let") + self.post(body.replace("const allowed", "allowed")
                                                         + self.CHECKOUT % "priceId")), "failed",
                         "a module list the handler assigns again")
        python = ("@app.get('/plans')\nasync def plans():\n    allowed = ['price_a']\n    return allowed\n\n\n"
                  "@app.post('/checkout')\nasync def checkout(request: Request):\n    data = await request.json()\n"
                  "    allowed = data['allowed']\n    if data['price'] not in allowed:\n"
                  "        raise HTTPException(status_code=400)\n"
                  "    return stripe.checkout.Session.create(line_items=[{'price': data['price']}])\n")
        with TempProject({"api/checkout.py": python}) as root:
            self.assertEqual(run_check(pay_001, root)["outcome"], "failed")
        with TempProject({"api/checkout.py": "allowed = ['price_a']\n\n\n" + python}) as root:
            self.assertEqual(run_check(pay_001, root)["outcome"], "failed", "a module list the handler shadows")

    def test_an_imported_list_is_no_constant_of_the_module(self):
        """A list imported from elsewhere is not seen; another function's literal of that name does not make it one."""
        plans = "export async function GET() {\n  const allowed = [\"price_a\"];\n  return Response.json({ allowed });\n}\n"
        body = ("  const { priceId } = await request.json();\n"
                "  if (!allowed.includes(priceId)) return new Response('no', { status: 400 });\n")
        source = 'import { allowed } from "@/lib/plans";\n' + plans + self.post(body + self.CHECKOUT % "priceId")
        self.assertEqual(self.outcome(source), "failed")
        python = ("from plans import allowed\n\n\n@app.get('/plans')\nasync def plans():\n    allowed = ['price_a']\n"
                  "    return allowed\n\n\n@app.post('/checkout')\nasync def checkout(request: Request):\n"
                  "    data = await request.json()\n    if data['price'] not in allowed:\n"
                  "        raise HTTPException(status_code=400)\n"
                  "    return stripe.checkout.Session.create(line_items=[{'price': data['price']}])\n")
        with TempProject({"api/checkout.py": python}) as root:
            self.assertEqual(run_check(pay_001, root)["outcome"], "failed")

    def test_a_parameter_named_like_a_module_list_is_not_that_list(self):
        python = ("ALLOWED = {'price_a'}\n\n\n@app.post('/checkout')\n"
                  "async def checkout(price: str, ALLOWED: list = Query([])):\n    if price not in ALLOWED:\n"
                  "        raise HTTPException(status_code=400)\n"
                  "    return stripe.checkout.Session.create(line_items=[{'price': price}])\n")
        with TempProject({"api/checkout.py": python}) as root:
            self.assertEqual(run_check(pay_001, root)["outcome"], "failed")
        with TempProject({"api/checkout.py": python.replace(", ALLOWED: list = Query([])", "")}) as root:
            self.assertEqual(run_check(pay_001, root)["outcome"], "passed", "the control")
        tokens = jslex.tokenize("function checkout(req, ALLOWED) {\n  return ALLOWED;\n}\n")
        match = events.pairs(tokens)
        body = next(k for k, token in enumerate(tokens) if jslex.is_punct(token, "{"))
        self.assertIn("ALLOWED", pay_001._js_shadowed(tokens, match, (body + 1, match[body])))

    def test_a_guard_on_another_branch_does_not_count(self):
        constants = 'const ALLOWED = ["price_a"];\n'
        body = ("  const { priceId, strict } = await request.json();\n  if (strict) {\n"
                "    if (!ALLOWED.includes(priceId)) return new Response('no', { status: 400 });\n  }\n")
        self.assertEqual(self.outcome(constants + self.post(body + self.CHECKOUT % "priceId")), "failed")


class WordingTest(unittest.TestCase):
    """The finding claims what the code shows (stage 5d, decision 3)."""

    def made(self, files):
        with TempProject(files) as root:
            return run_check(pay_001, root)["findings"][0]

    def test_a_price_id_is_a_candidate_and_an_amount_stays_high(self):
        price = route("  const { priceId } = await request.json();\n"
                      "  await stripe.checkout.sessions.create({ line_items: [{ price: priceId }] });")
        made = self.made({"app/api/checkout/route.ts": price})
        self.assertEqual((made["severity"], made["confidence"]), ("high", "medium"))
        self.assertIn("the price id comes from the request", made["actually"].lower())
        amount = route("  const { amount } = await request.json();\n  await stripe.checkout.sessions.create({\n"
                       "    line_items: [{ price_data: { currency: 'usd', unit_amount: amount } }] });")
        made = self.made({"app/api/checkout/route.ts": amount})
        self.assertEqual((made["severity"], made["confidence"]), ("high", "high"))
        self.assertIn("so the buyer sets what they pay", made["actually"])

    def test_a_plan_is_claimed_only_when_the_code_links_it(self):
        price = route("  const { priceId, plan } = await request.json();\n"
                      "  await stripe.checkout.sessions.create({ line_items: [{ price: priceId }] });")
        alone = self.made({"app/api/checkout/route.ts": price})
        self.assertIn("depends on how it grants plans after payment", alone["exploit_path"][-1])
        self.assertNotIn("upgrades them", " ".join(alone["exploit_path"]))
        self.assertNotIn("still get the plan", alone["risk"])
        webhook = ("export async function POST(req: Request) {\n  const event = await verified(req);\n"
                   "  if (event.type === 'checkout.session.completed') {\n"
                   "    await db.from('profiles').update({ plan: 'pro' }).eq('id', event.data.object.client_reference_id);\n"
                   "  }\n}\n")
        linked = self.made({"app/api/checkout/route.ts": price, "app/api/stripe/route.ts": webhook})
        self.assertIn("the webhook upgrades them to the plan they wanted", linked["exploit_path"][-1])
        self.assertIn("app/api/stripe/route.ts line 3 grants the plan after checkout without reading what was paid",
                      linked["actually"])
        reads = webhook.replace("update({ plan: 'pro' })", "update({ plan: planFor(session.line_items) })")
        self.assertIn("depends on how it grants plans",
                      self.made({"app/api/checkout/route.ts": price, "app/api/stripe/route.ts": reads})[
                          "exploit_path"][-1], "a webhook that reads what was paid links nothing")
        metadata = price.replace("[{ price: priceId }] }", "[{ price: priceId }], metadata: { plan } }")
        self.assertIn("metadata carries a value from the request",
                      self.made({"app/api/checkout/route.ts": metadata})["actually"])


if __name__ == "__main__":
    unittest.main()
