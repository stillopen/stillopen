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


class GuardOutcomeTest(unittest.TestCase):
    """The external review of ae177a4: a price test counts only when a price not allowed is stopped on every path,
    and only for the value the checkout uses."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_001, root)

    def js(self, guard, after=""):
        return {"app/api/checkout/route.ts": route(
            "  const body = await request.json();\n  let priceId = body.priceId;\n" + guard + after +
            "  return stripe.checkout.sessions.create({ line_items: [{ price: priceId, quantity: 1 }] });")}

    def py(self, guard, after=""):
        return {"app.py": "ALLOWED = {'price_standard'}\n\n\n@app.post('/checkout')\nasync def checkout(request: Request):\n"
                          "    body = await request.json()\n    price_id = body['priceId']\n" + guard + after +
                          "    return stripe.checkout.Session.create(line_items=[{'price': price_id, 'quantity': 1}])\n"}

    def test_a_return_under_a_further_condition_does_not_count(self):
        checked = "  if (!['price_standard'].includes(priceId)) return denied;\n"
        self.assertEqual(self.check(self.js(checked))["outcome"], "passed")
        nested = "  if (!['price_standard'].includes(priceId)) {\n    if (body.strict) return denied;\n  }\n"
        self.assertEqual(self.check(self.js(nested))["outcome"], "failed")
        self.assertEqual(self.check(self.js("  if (!['price_standard'].includes(priceId) && body.strict) return d;\n"))[
            "outcome"], "failed")
        self.assertEqual(self.check(self.js("  if (priceId !== 'price_a' && priceId !== 'price_b') return d;\n"))[
            "outcome"], "passed", "two tests of the value, both failing it")
        self.assertEqual(self.check(self.py("    if price_id not in ALLOWED:\n        raise HTTPException(400)\n"))[
            "outcome"], "passed")
        self.assertEqual(self.check(self.py("    if price_id not in ALLOWED:\n        if body.get('strict'):\n"
                                            "            raise HTTPException(400)\n"))["outcome"], "failed")
        self.assertEqual(self.check(self.py("    if price_id not in ALLOWED:\n        abort(400)\n"))["outcome"],
                         "passed")

    def test_an_assignment_after_the_test_undoes_it(self):
        checked = "  if (!['price_standard'].includes(priceId)) return denied;\n"
        for after in ("  priceId = body.otherPrice;\n", "  priceId += body.suffix;\n", "  ({ priceId } = body);\n"):
            with self.subTest(after):
                self.assertEqual(self.check(self.js(checked, after))["outcome"], "failed")
        self.assertEqual(self.check(self.js("  priceId = body.otherPrice;\n" + checked))["outcome"], "passed",
                         "assigned before the test")
        self.assertEqual(self.check(self.js(checked, "  if (priceId === 'price_standard') log(priceId);\n"))[
            "outcome"], "passed", "a comparison is no assignment")
        member = route("  const body = await request.json();\n"
                       "  if (!['price_standard'].includes(body.priceId)) return denied;\n"
                       "  body.priceId = body.otherPrice;\n"
                       "  return stripe.checkout.sessions.create({ line_items: [{ price: body.priceId }] });")
        self.assertEqual(self.check({"app/api/checkout/route.ts": member})["outcome"], "failed")
        raised = "    if price_id not in ALLOWED:\n        raise HTTPException(400)\n"
        self.assertEqual(self.check(self.py(raised, "    price_id = body['otherPrice']\n"))["outcome"], "failed")
        key = ("ALLOWED = {'price_standard'}\n\n\n@app.post('/checkout')\nasync def checkout(request: Request):\n"
               "    body = await request.json()\n    if body['priceId'] not in ALLOWED:\n        raise HTTPException(400)\n"
               "    body['priceId'] = body['otherPrice']\n"
               "    return stripe.checkout.Session.create(line_items=[{'price': body['priceId'], 'quantity': 1}])\n")
        self.assertEqual(self.check({"app.py": key})["outcome"], "failed")
        self.assertEqual(self.check({"app.py": key.replace("    body['priceId'] = body['otherPrice']\n",
                                                           "    body['other'] = 1\n")})["outcome"], "passed")


class ServerReadTest(unittest.TestCase):
    """The review of the request taint: a row the server reads by a request key is the server's, not the buyer's."""

    AMOUNT = ('  return stripe.checkout.sessions.create({ mode: "payment", line_items: [{ price_data: { currency: "usd", '
              "unit_amount: %s }, quantity: 1 }] });")
    PRICE = "  return stripe.checkout.sessions.create({ line_items: [{ price: %s, quantity: 1 }] });"
    MODULE = 'const PLANS = [{ id: "pro", price: "price_a" }];\nconst PRICE_MAP = new Map([["pro", "price_a"]]);\n'

    def outcome(self, body, head=""):
        with TempProject({"app/api/checkout/route.ts": head + route(body)}) as root:
            return run_check(pay_001, root)["outcome"]

    def py(self, body):
        head = ("PRICES = {'pro': 'price_a'}\nPLANS = [{'id': 'pro', 'price': 'price_a'}]\n\n\n@app.post('/checkout')\n"
                "async def checkout(payload: CheckoutIn, request: Request, db: AsyncSession = Depends(get_db)):\n")
        with TempProject({"app.py": head + body}) as root:
            return run_check(pay_001, root)["outcome"]

    def test_the_reported_prisma_route_passes(self):
        review = ("  const { productId } = await request.json();\n"
                  "  const product = await prisma.product.findUnique({ where: { id: productId } });\n"
                  "  const session = await stripe.checkout.sessions.create({\n    mode: \"payment\",\n"
                  "    line_items: [{ price_data: { currency: \"usd\", product_data: { name: product!.name }, "
                  "unit_amount: product!.priceCents }, quantity: 1 }],\n"
                  "    success_url: \"https://shop.example/ok\",\n  });\n  return Response.json({ url: session.url });")
        self.assertEqual(self.outcome(review), "passed")
        self.assertEqual(self.outcome(review.replace("product!.priceCents", "body.amount").replace(
            "const { productId }", "const body = await request.json();\n  const { productId }")), "failed")

    def test_database_reads_pass(self):
        reads = {
            "supabase": ('  const { data: course } = await supabase.from("courses").select("price_cents")'
                         '.eq("id", body.courseId).single();\n', "course.price_cents"),
            "drizzle": ("  const [p] = await db.select().from(products).where(eq(products.id, body.id));\n", "p.price"),
            "mongoose": ("  const p = await Product.findById(body.id);\n", "p.price"),
            "firestore": ('  const snap = await db.collection("products").doc(body.id).get();\n', "snap.data().price"),
            "sql": ('  const { rows } = await pool.query("SELECT price_cents FROM courses WHERE id = $1", [body.id]);\n',
                    "rows[0].price_cents"),
            "inline": ("", "(await prisma.product.findUnique({ where: { id: body.id } }))!.priceCents"),
        }
        for name, (read, value) in reads.items():
            with self.subTest(name):
                self.assertEqual(self.outcome("  const body = await request.json();\n" + read + self.AMOUNT % value),
                                 "passed")

    def test_reads_that_still_carry_the_request(self):
        cases = {
            "number": ("  const amount = Number(body.amount);\n", "amount"),
            "round": ("  const amount = Math.round(body.amount * 100);\n", "amount"),
            "parse_int": ("  const amount = parseInt(body.amount, 10);\n", "amount"),
            "fallback": ("  const p = await prisma.product.findUnique({ where: { id: body.id } }) ?? body.product;\n",
                         "p.priceCents"),
            "fallback_at_checkout": ("  const p = await prisma.product.findUnique({ where: { id: body.id } });\n",
                                     "p?.priceCents ?? body.amount"),
            "table_from_request": ('  const { data } = await supabase.from(body.table).select("price").single();\n',
                                   "data.price"),
            "sql_write": ('  const { rows } = await pool.query("UPDATE c SET p = $1 RETURNING p", [body.amount]);\n',
                          "rows[0].p"),
            "request_list": ("  const p = body.items.find((i) => i.id === body.id);\n", "p.price"),
        }
        for name, (read, value) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome("  const body = await request.json();\n" + read + self.AMOUNT % value),
                                 "failed")

    def test_a_stripe_read_is_the_buyers_choice(self):
        for read in ("  const price = await stripe.prices.retrieve(body.priceId);\n",
                     "  const prices = await stripe.prices.list();\n"
                     "  const price = prices.data.find((p) => p.id === body.priceId);\n"):
            with self.subTest(read):
                self.assertEqual(self.outcome("  const body = await request.json();\n" + read + self.PRICE % "price.id"),
                                 "failed")

    def test_a_literal_list_of_the_module(self):
        found = "  const { plan } = await request.json();\n  const chosen = PLANS.find((p) => p.id === plan);\n"
        self.assertEqual(self.outcome(found + self.PRICE % "chosen.price", self.MODULE), "passed")
        self.assertEqual(self.outcome("  const { plan } = await request.json();\n  const price = PRICE_MAP.get(plan);\n"
                                      + self.PRICE % "price", self.MODULE), "passed")
        self.assertEqual(self.outcome(found.replace("{ plan }", "{ plan, PLANS }") + self.PRICE % "chosen.price",
                                      self.MODULE), "failed", "a list the request sends, named like the module's")
        self.assertEqual(self.outcome(found + self.PRICE % "chosen.price"), "failed", "a list the module does not hold")
        self.assertEqual(self.outcome(found + self.PRICE % "chosen.price", 'import { PLANS } from "@/lib/plans";\n'),
                         "passed", "a list imported from the project")
        self.assertEqual(self.outcome(found + self.PRICE % "chosen.price", 'import { PLANS } from "plans-sdk";\n'),
                         "failed", "a package's export is not the project's data")

    def test_python_reads(self):
        amount = ("    return stripe.checkout.Session.create(line_items=[{'price_data': {'currency': 'usd', "
                  "'unit_amount': %s}, 'quantity': 1}])\n")
        price = "    return stripe.checkout.Session.create(line_items=[{'price': %s, 'quantity': 1}])\n"
        passing = {
            "session_get": "    course = await db.get(Course, payload.course_id)\n" + amount % "course.price_cents",
            "query": "    course = db.query(Course).filter(Course.id == payload.course_id).first()\n"
                     + amount % "course.price_cents",
            "execute": "    course = (await db.execute(select(Course).where(Course.id == payload.course_id)))"
                       ".scalar_one()\n" + amount % "course.price_cents",
            "django": "    course = Course.objects.get(id=payload.course_id)\n" + amount % "course.price_cents",
            "supabase": "    res = supabase.table('courses').select('price_cents').eq('id', payload.course_id)"
                        ".single().execute()\n" + amount % "res.data['price_cents']",
            "map_get": "    price = PRICES.get(payload.plan)\n    if price is None:\n        raise HTTPException(400)\n"
                       + price % "price",
            "next": "    plan = next(p for p in PLANS if p['id'] == payload.plan)\n" + price % "plan['price']",
        }
        for name, body in passing.items():
            with self.subTest(name):
                self.assertEqual(self.py(body), "passed")
        failing = {
            "int": "    amount = int(payload.amount)\n" + amount % "amount",
            "retrieve": "    p = stripe.Price.retrieve(payload.price_id)\n" + price % "p.id",
            "map_default": "    p = PRICES.get(payload.plan, payload.price_id)\n" + price % "p",
            "or_fallback": "    p = PRICES.get(payload.plan) or payload.price_id\n" + price % "p",
            "body_get": "    data = await request.json()\n    p = data.get('price')\n" + price % "p",
            "query_params": "    p = request.query_params.get('price')\n" + price % "p",
            "table_from_request": "    res = supabase.table(payload.table).select('p').execute()\n"
                                  + amount % "res.data['p']",
            "next_default": "    plan = next((p for p in PLANS if p['id'] == payload.plan), payload.fallback)\n"
                            + price % "plan['price']",
            "next_request_list": "    plan = next(p for p in payload.plans if p['id'] == payload.plan)\n"
                                 + price % "plan['price']",
        }
        for name, body in failing.items():
            with self.subTest(name):
                self.assertEqual(self.py(body), "failed")

    def test_a_read_in_a_comment_or_string_is_no_read(self):
        source = ("  const body = await request.json();\n"
                  "  // const amount = await prisma.product.findUnique({ where: { id: body.id } });\n"
                  "  const amount = body.amount;\n" + self.AMOUNT % "amount")
        self.assertEqual(self.outcome(source), "failed")


class CompletedInCommentTest(unittest.TestCase):
    """checkout.session.completed named only in a comment is no handler of it, so it links no plan."""

    def test_a_comment_links_nothing(self):
        price = route("  const { priceId } = await request.json();\n"
                      "  await stripe.checkout.sessions.create({ line_items: [{ price: priceId }] });")
        noted = ("// TODO: handle checkout.session.completed\nexport async function POST(req: Request) {\n"
                 "  await db.from('profiles').update({ plan: 'pro' }).eq('id', await userId(req));\n}\n")
        with TempProject({"app/api/checkout/route.ts": price, "app/api/plan/route.ts": noted}) as root:
            found = run_check(pay_001, root)["findings"][0]
        self.assertIn("depends on how it grants plans after payment", found["exploit_path"][-1])
        python = ("# handles checkout.session.completed one day\ndef grant(user):\n    user.plan = 'pro'\n")
        with TempProject({"app/api/checkout/route.ts": price, "grant.py": python}) as root:
            found = run_check(pay_001, root)["findings"][0]
        self.assertIn("depends on how it grants plans after payment", found["exploit_path"][-1])
        handled = python.replace("# handles checkout.session.completed one day\n", "") + (
            "\n\ndef on_event(event):\n    if event['type'] == 'checkout.session.completed':\n        grant(event)\n")
        with TempProject({"app/api/checkout/route.ts": price, "grant.py": handled}) as root:
            found = run_check(pay_001, root)["findings"][0]
        self.assertIn("grant.py line 6 grants the plan", found["actually"])


class RealWorldTest(unittest.TestCase):
    """False positives found on open-source apps, with the still-vulnerable shapes next to them."""

    HEAD = ('import Stripe from "stripe";\nimport * as z from "zod/v4";\n'
            "const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\n"
            'const schema = z.object({ plan: z.enum(["pro", "business"]), period: z.enum(["monthly", "yearly"]),\n'
            "  tier: z.number().min(1).max(3).optional().default(1), priceId: z.string().min(1) });\n")
    CHECKOUT = ("  const session = await stripe.checkout.sessions.create({\n"
                "    line_items: [{ price: %s, quantity: 1 }],\n  });\n  return Response.json({ id: session.id });\n}\n")

    def outcome(self, body, price="prices.data[0].id", head=None):
        source = (self.HEAD if head is None else head) + "export async function POST(req: Request) {\n" + body + \
            self.CHECKOUT % price
        with TempProject({"app/api/upgrade/route.ts": source}) as root:
            return run_check(pay_001, root)["outcome"]

    def test_a_listed_plan_keys_the_servers_own_price(self):
        body = ("  const { plan, period, tier } = schema.parse(await req.json());\n"
                "  const key = tier > 1 ? `${plan}${tier}_${period}` : `${plan}_${period}`;\n"
                "  const prices = await stripe.prices.list({ lookup_keys: [key] });\n")
        self.assertEqual(self.outcome(body), "passed")
        whole = ("  const input = schema.parse(await req.json());\n"
                 "  const prices = await stripe.prices.list({ lookup_keys: [`${input.plan}_${input.period}`] });\n")
        self.assertEqual(self.outcome(whole), "passed")

    def test_a_price_the_buyer_picks_still_fires(self):
        cases = {
            "a z.string() field": "  const { priceId } = schema.parse(await req.json());\n"
                                  "  const prices = await stripe.prices.list({ lookup_keys: [priceId] });\n",
            "a z.string() field of the whole value": "  const input = schema.parse(await req.json());\n"
                                                     "  const prices = await stripe.prices.list({ lookup_keys: "
                                                     "[input.priceId] });\n",
            "an unchecked lookup key": "  const { key } = await req.json();\n"
                                       "  const prices = await stripe.prices.list({ lookup_keys: [key] });\n",
            "a price retrieved by the buyer's id": "  const body = await req.json();\n"
                                                   "  const prices = { data: [await stripe.prices.retrieve(body.priceId)] };\n",
        }
        for label, body in cases.items():
            with self.subTest(label):
                self.assertEqual(self.outcome(body), "failed")
        listed = "  const { plan } = schema.parse(await req.json());\n" \
                 "  const prices = await stripe.prices.list({ lookup_keys: [plan] });\n"
        for label, head in (
                ("a schema imported from elsewhere", 'import Stripe from "stripe";\nimport { schema } from "@/lib/schemas";\n'
                                                     "const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\n"),
                ("z not from zod", self.HEAD.replace('"zod/v4"', '"@/lib/z"')),
                ("an enum built at run time", self.HEAD.replace('z.enum(["pro", "business"])', "z.enum(PLANS)")),
                ("a number with no upper bound", self.HEAD.replace(".max(3)", ""))):
            with self.subTest(label):
                body = listed if "number" not in label else \
                    "  const { tier } = schema.parse(await req.json());\n" \
                    "  const prices = await stripe.prices.list({ lookup_keys: [`pro${tier}`] });\n"
                self.assertEqual(self.outcome(body, head=head), "failed")

    GUARD = ('const PLANS = ["pro", "business"];\n'
             "  const { plan } = await req.json();\n"
             '  if (!PLANS.includes(plan)) return new Response("bad", { status: 400 });\n')

    def test_a_guard_on_the_name_the_price_comes_from(self):
        head = 'import Stripe from "stripe";\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\n' + \
            self.GUARD.split("\n")[0] + "\n"
        guard = "\n".join(self.GUARD.split("\n")[1:])
        self.assertEqual(self.outcome(guard + "  const priceId = plan;\n", "priceId", head), "passed")
        self.assertEqual(self.outcome(guard + "  const prices = await stripe.prices.list({ lookup_keys: [plan] });\n",
                                      head=head), "passed")
        self.assertEqual(self.outcome(guard + "  const price = await stripe.prices.retrieve(plan);\n", "price.id", head),
                         "passed")

    def test_guards_that_do_not_cover_the_price_still_fire(self):
        head = 'import Stripe from "stripe";\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\n' + \
            self.GUARD.split("\n")[0] + "\n"
        read = "  const { plan, suffix } = await req.json();\n"
        cases = {
            "declared before the guard": read + "  const priceId = plan;\n"
                                         '  if (!PLANS.includes(plan)) return new Response("bad", { status: 400 });\n',
            "a guard that does not leave": read + '  if (!PLANS.includes(plan)) console.log("odd plan");\n'
                                           "  const priceId = plan;\n",
            "another request value mixed in": read + '  if (!PLANS.includes(plan)) return new Response("bad");\n'
                                              "  const priceId = plan + suffix;\n",
            "the request read again": read + '  if (!PLANS.includes(plan)) return new Response("bad");\n'
                                      "  const priceId = plan && (await req.json()).priceId;\n",
        }
        for label, body in cases.items():
            with self.subTest(label):
                self.assertEqual(self.outcome(body, "priceId", head), "failed")


if __name__ == "__main__":
    unittest.main()
