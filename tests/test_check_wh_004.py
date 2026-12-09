import unittest

import _path  # noqa: F401
from checks import wh_004
from fixtures import TempProject, demo_app, line_text, run_check, steps, where

ROUTE = "app/api/stripe/webhook/route.ts"
HANDLER_JS = """export async function POST(req: Request) {
  const event = verify(await req.text());
  try {
    if (event.type === "invoice.paid") await addCredits(event);
  } catch (error) {
    console.error(error);
    return Response.json({ ok: true });
  }
  return Response.json({ ok: true });
}
"""


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(wh_004, demo_app("vulnerable"))
        self.assertEqual(where(result), [(ROUTE, 31)])
        self.assertIn("catch (error)", line_text(demo_app("vulnerable"), ROUTE, 31))
        self.assertEqual(steps(result["findings"][0]), [("entry", ROUTE, 10), ("flaw", ROUTE, 31),
                                                        ("impact", None, None)])

    def test_fixed_app(self):
        self.assertEqual(run_check(wh_004, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(wh_004, root)

    def test_swallowed_error(self):
        self.assertEqual(where(self.check({"route.ts": HANDLER_JS})), [("route.ts", 5)])

    def test_error_status_rethrow_or_next_passes(self):
        for replacement in ("return Response.json({ ok: false }, { status: 500 });", "throw error;", "next(error);"):
            with self.subTest(replacement):
                source = HANDLER_JS.replace("    return Response.json({ ok: true });\n  }", "    %s\n  }" % replacement)
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")

    def test_a_status_only_in_a_comment_still_fires(self):
        source = HANDLER_JS.replace("    console.error(error);", "    console.error(error); // should be 500")
        self.assertEqual(self.check({"route.ts": source})["outcome"], "failed")

    def test_python(self):
        source = ("async def hook(request):\n    event = await request.json()\n    try:\n"
                  "        if event['type'] == 'invoice.paid':\n            add_credits(event)\n"
                  "    except Exception:\n        log.exception('failed')\n    return {'ok': True}\n")
        self.assertEqual(where(self.check({"hook.py": source})), [("hook.py", 6)])
        for body in ("        raise\n", "        return JSONResponse({'ok': False}, status_code=500)\n"):
            with self.subTest(body):
                fixed = source.replace("        log.exception('failed')\n", "        log.exception('failed')\n" + body)
                self.assertEqual(self.check({"hook.py": fixed})["outcome"], "passed")

    def test_only_catches_around_the_event_work_count(self):
        helper = ("function parseMeta(s) { try { return JSON.parse(s); } catch { return {}; } }\n" + HANDLER_JS)
        self.assertEqual(where(self.check({"route.ts": helper})), [("route.ts", 6)])
        receipt = ('export async function POST(req: Request) {\n  const event = verify(await req.text());\n'
                   '  if (event.type === "invoice.paid") {\n    await addCredits(event.data.object.customer);\n'
                   "    try { await sendReceipt(event.data.object); } catch (e) { console.warn(\"receipt failed\", e); }\n"
                   "  }\n  return Response.json({ received: true });\n}\n")
        self.assertEqual(self.check({"route.ts": receipt})["outcome"], "passed")
        fastapi = ("try:\n    import sentry_sdk\nexcept ImportError:\n    sentry_sdk = None\n\n"
                   "async def webhook(request):\n    payload = await request.body()\n    event = json.loads(payload)\n"
                   "    try:\n        if event['type'] == 'invoice.paid':\n            handle(event)\n"
                   "    except Exception:\n        return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content={})\n"
                   "    return {'ok': True}\n")
        self.assertEqual(self.check({"main.py": fastapi})["outcome"], "passed")
        django = fastapi.replace("return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content={})",
                                 "return HttpResponseBadRequest()")
        self.assertEqual(self.check({"views.py": django})["outcome"], "passed")

    def test_work_inside_an_event_branch_counts(self):
        pages = ('export default async function handler(req, res) {\n  const buf = await buffer(req);\n'
                 '  const event = stripe.webhooks.constructEvent(buf, req.headers["stripe-signature"], secret);\n'
                 '  if (event.type === "invoice.paid") { try { await addCredits(1); } catch (e) { console.error(e); } }\n'
                 "  res.json({ received: true });\n}\n")
        self.assertEqual(where(self.check({"pages/api/webhook.ts": pages})), [("pages/api/webhook.ts", 4)])
        django = ("def my_webhook_view(request):\n    payload = request.body\n"
                  "    event = stripe.Webhook.construct_event(payload, sig, secret)\n"
                  "    if event.type == 'invoice.paid':\n        try:\n            add_credits(event.data.object.customer)\n"
                  "        except Exception:\n            pass\n    return HttpResponse(status=200)\n")
        self.assertEqual(where(self.check({"views.py": django})), [("views.py", 7)])

    def test_files_that_are_not_webhook_handlers_are_ignored(self):
        other = "export async function load() {\n  try { return await get(); } catch { return null; }\n}\n"
        self.assertEqual(self.check({"lib/load.ts": other})["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
