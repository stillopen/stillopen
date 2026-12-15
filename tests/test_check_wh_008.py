import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from _path import DEMO, SKILL
from checks import wh_008
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
from lib import jsonio, schema_check

HANDLER = ('export async function POST(req: Request) {\n  const event = await req.json();\n'
           '  if (event.type === "invoice.paid") { await save(event); }\n}\n')


def snapshot_dir(endpoints):
    folder = tempfile.mkdtemp(prefix="stillopen-stripe-")
    jsonio.dump({"provider": "stripe", "source": "fixture", "collected_at": "2026-12-04T00:00:00Z",
                 "operations": ["webhook endpoints"], "items": {"webhook_endpoints": endpoints}},
                os.path.join(folder, "stripe.json"))
    return folder


class DemoPairTest(unittest.TestCase):
    def test_snapshots_match_the_schema(self):
        schema = jsonio.load(os.path.join(SKILL, "schema", "snapshot.schema.json"))
        for variant in ("vulnerable", "fixed"):
            snapshot = jsonio.load(os.path.join(DEMO, "snapshots", variant, "stripe.json"))
            self.assertEqual(schema_check.validate(snapshot, schema), [])

    def test_vulnerable_app(self):
        result = run_check(wh_008, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("stripe: webhook_endpoints", 1), ("stripe: webhook_endpoints", 2)])
        headlines = sorted(f["headline"] for f in result["findings"])
        self.assertEqual(headlines, ["Stripe sends your app messages nothing is set up to handle",
                                     "Stripe's test payments are sent to your live site"])
        self.assertEqual([s["kind"] for s in result["findings"][0]["trace"]], ["setting", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(wh_008, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, endpoints, files=None):
        folder = snapshot_dir(endpoints)
        try:
            with TempProject(files or {"route.ts": HANDLER}) as root:
                return run_check(wh_008, root, folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_unhandled_events(self):
        result = self.check([{"url": "https://app.example/hook", "enabled_events": ["invoice.paid", "charge.refunded"],
                              "livemode": True, "status": "enabled"}])
        self.assertEqual(result["findings"][0]["actually"],
                         "The endpoint https://app.example/hook receives charge.refunded, which no code handles.")

    def test_test_hosts_and_disabled_endpoints_pass(self):
        for endpoint in ({"url": "https://staging.app.example/hook", "livemode": False},
                         {"url": "http://localhost:3000/hook", "livemode": False},
                         {"url": "https://app.example/hook", "livemode": False, "status": "disabled"}):
            with self.subTest(endpoint["url"]):
                endpoint = dict(endpoint, enabled_events=["invoice.paid"])
                endpoint.setdefault("status", "enabled")
                self.assertEqual(self.check([endpoint])["outcome"], "passed")

    def test_events_named_only_in_comments_are_not_handled(self):
        commented = '// if (event.type === "charge.refunded") {}\n' + HANDLER
        result = self.check([{"url": "https://app.example/hook", "enabled_events": ["charge.refunded"],
                              "livemode": True}], {"route.ts": commented})
        self.assertEqual(result["outcome"], "failed")

    def test_any_event_named_in_the_code_is_handled(self):
        template = ('const relevantEvents = new Set(["product.created", "price.updated"]);\n'
                    "export async function POST(req: Request) {\n  const event = await verify(req);\n"
                    "  if (relevantEvents.has(event.type)) {\n    switch (event.type) {\n"
                    '      case "product.created": await upsertProduct(event.data.object); break;\n'
                    '      case "price.updated": await upsertPrice(event.data.object); break;\n    }\n  }\n}\n')
        result = self.check([{"url": "https://app.example.com/api/webhooks", "livemode": True, "status": "enabled",
                              "enabled_events": ["product.created", "price.updated"]}], {"route.ts": template})
        self.assertEqual(result["outcome"], "passed")

    def test_events_handled_by_prefix(self):
        """A reviewer's false positive: `event.type.startsWith("customer.subscription.")` handles them all."""
        endpoint = [{"url": "https://app.example/hook", "livemode": True, "status": "enabled",
                     "enabled_events": ["customer.subscription.updated", "customer.subscription.deleted"]}]
        js = ('export async function POST(req: Request) {\n  const event = await verify(req);\n'
              '  if (event.type.startsWith("customer.subscription.")) { await sync(event.data.object); }\n}\n')
        self.assertEqual(self.check(endpoint, {"route.ts": js})["outcome"], "passed")
        python = ("def hook(request):\n    event = verify(request)\n"
                  "    if event['type'].startswith(('customer.subscription.', 'invoice.')):\n        sync(event)\n")
        self.assertEqual(self.check([dict(endpoint[0], enabled_events=["customer.subscription.updated",
                                                                       "invoice.paid"])], {"hook.py": python})["outcome"],
                         "passed")
        result = self.check([dict(endpoint[0], enabled_events=["customer.subscription.updated", "invoice.paid"])],
                            {"route.ts": js})
        self.assertEqual(result["findings"][0]["actually"],
                         "The endpoint https://app.example/hook receives invoice.paid, which no code handles.")
        for other in ('url.startsWith("c")', 'url.startsWith("http")', "url.startsWith(prefix)"):
            with self.subTest(other):
                code = js.replace('event.type.startsWith("customer.subscription.")', other)
                self.assertEqual(self.check(endpoint, {"route.ts": code})["outcome"], "failed")
        regex = js.replace('event.type.startsWith("customer.subscription.")', "/^customer\\.subscription\\./.test(event.type)")
        self.assertEqual(self.check(endpoint, {"route.ts": regex})["outcome"], "passed")
        narrow = js.replace('event.type.startsWith("customer.subscription.")',
                            "/^customer\\.subscription\\.(created|deleted)$/.test(event.type)")
        self.assertEqual(self.check(endpoint, {"route.ts": narrow})["outcome"], "failed", "more than a prefix")
        commented = js.replace('  if (event.type.startsWith("customer.subscription.")) { await sync(event.data.object); }',
                               '  // if (event.type.startsWith("customer.subscription.")) {}')
        self.assertEqual(self.check(endpoint, {"route.ts": commented})["outcome"], "failed")

    def test_tunnels_are_test_hosts_and_words_must_match_whole(self):
        self.assertTrue(wh_008.test_host("https://ab12-1-2-3-4.ngrok-free.app/api/webhooks"))
        self.assertTrue(wh_008.test_host("https://dev.app.example/hook"))
        self.assertTrue(wh_008.test_host("http://192.168.1.20:3000/hook"))
        self.assertFalse(wh_008.test_host("https://latest.example.com/api/webhooks"))
        self.assertFalse(wh_008.test_host("https://devices.example.com/hook"))

    def test_wildcard_wording_and_odd_endpoints(self):
        result = self.check([{"url": "https://app.example/hook", "livemode": True, "enabled_events": ["*"]},
                             {"url": None, "livemode": True, "enabled_events": None}, "not an endpoint"])
        self.assertEqual(result["findings"][0]["actually"], 'The endpoint https://app.example/hook is subscribed to '
                                                            'every Stripe event type ("*"), far more than the code handles.')
        self.assertEqual(len(result["findings"]), 1)

    def test_one_mode_read_is_not_a_pass(self):
        live = {"url": "https://app.example/hook", "enabled_events": ["invoice.paid"], "livemode": True,
                "status": "enabled"}
        cases = ((["webhook_endpoints_test"], [], "could_not_check", "holds only the test-mode endpoints; the "
                                                                    "live-mode ones were not read"),
                 (["webhook_endpoints_live"], [live], "could_not_check", "holds only the live-mode endpoints"),
                 (["webhook_endpoints_live", "webhook_endpoints_test"], [live], "passed", ""),
                 (["webhook endpoints"], [live], "passed", ""))
        for operations, endpoints, outcome, reason in cases:
            folder = snapshot_dir(endpoints)
            try:
                path = os.path.join(folder, "stripe.json")
                jsonio.dump(dict(jsonio.load(path), operations=operations), path)
                with TempProject({"route.ts": HANDLER}) as root:
                    result = run_check(wh_008, root, folder)
            finally:
                shutil.rmtree(folder, ignore_errors=True)
            self.assertEqual(result["outcome"], outcome, operations)
            self.assertIn(reason, result["reason"])
        star = dict(live, enabled_events=["*"])
        folder = snapshot_dir([star])
        try:
            path = os.path.join(folder, "stripe.json")
            jsonio.dump(dict(jsonio.load(path), operations=["webhook_endpoints_live"]), path)
            with TempProject({"route.ts": HANDLER}) as root:
                self.assertEqual(run_check(wh_008, root, folder)["outcome"], "failed")
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_without_a_snapshot(self):
        with TempProject({"route.ts": HANDLER}) as root:
            result = run_check(wh_008, root)
        self.assertEqual(result["outcome"], "could_not_check")


if __name__ == "__main__":
    unittest.main()
