import unittest

import _path  # noqa: F401
from checks import pay_012
from fixtures import TempProject, demo_app, run_check, where


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        self.assertEqual(where(run_check(pay_012, demo_app("vulnerable"))), [("app/api/admin/refunds/route.ts", 9)])

    def test_fixed_app(self):
        self.assertEqual(run_check(pay_012, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def found(self, source, path, more=None):
        with TempProject(dict({path: source}, **(more or {}))) as root:
            return run_check(pay_012, root)["findings"]

    def lines(self, source, path="lib/refund.ts", more=None):
        return [(f["files"][0]["line"], f["severity"]) for f in self.found(source, path, more)]

    def test_a_status_never_read(self):
        call = "stripe.refunds.create({ payment_intent: id })"
        cases = {
            "not kept": "  await %s;\n  await markRefunded(id);\n" % call,
            "only its id used": "  const refund = await %s;\n  return { refund: refund.id };\n" % call,
            "only logged": "  const refund = await %s;\n  console.log('refunded', refund);\n" % call,
            "another part of it": "  const { id: refundId } = await %s;\n  return refundId;\n" % call,
            "from a function": "  await getStripe().refunds.create({ charge: id });\n",
            "from this": "  await this.stripe.refunds.create({ charge: id });\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.lines("export async function refund(id) {\n" + body + "}\n"), [(2, "medium")])

    def test_a_status_read_but_never_again(self):
        for body in ("  const refund = await stripe.refunds.create({ charge: id });\n  await save(refund.id, refund.status);\n",
                     "  const { id: refundId, status } = await stripe.refunds.create({ charge: id });\n  await save(refundId, status);\n"):
            with self.subTest(body):
                found = self.found("export async function refund(id) {\n" + body + "}\n", "lib/refund.ts")
                self.assertEqual([(f["files"][0]["line"], f["severity"]) for f in found], [(2, "low")])
                self.assertEqual(found[0]["headline"], "A refund that fails later goes unnoticed")

    def test_refunds_that_are_followed(self):
        unread = "export async function refund(id) {\n  await stripe.refunds.create({ charge: id });\n}\n"
        for event in ("refund.failed", "refund.updated", "charge.refund.updated"):
            with self.subTest(event):
                hook = "export function handle(event) {\n  if (event.type === '%s') alertSupport(event);\n}\n" % event
                self.assertEqual(self.lines(unread, more={"lib/webhook.ts": hook}), [])
        commented = {"lib/webhook.ts": "// handle refund.failed one day\n"}
        self.assertEqual(self.lines(unread, more=commented), [(2, "medium")])

    def test_refunds_handed_on_and_other_things(self):
        cases = {
            "returned": "export const refund = async (id) => {\n  return await stripe.refunds.create({ charge: id });\n};\n",
            "returned by name": ("export async function refund(id) {\n  const refund = await stripe.refunds.create({ charge: id });\n"
                                 "  return refund;\n}\n"),
            "given to a function": ("export async function refund(id) {\n  const made = await stripe.refunds.create({ charge: id });\n"
                                    "  await saveRefund(made);\n}\n"),
            "a table of refunds": "export async function refund(id) {\n  await prisma.refunds.create({ data: { id } });\n}\n",
            "a comment": "// await stripe.refunds.create({ charge: id });\n",
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.lines(source), [])

    def test_python(self):
        for body, severity in (("    stripe.Refund.create(payment_intent=intent)\n    return True\n", "medium"),
                               ("    refund = stripe.Refund.create(payment_intent=intent)\n    return refund.id\n", "medium"),
                               ("    refund = client.refunds.create({'charge': intent})\n    save(refund.id, refund.status)\n", "low"),
                               ("    refund = stripe.Refund.create(payment_intent=intent)\n    save(refund)\n", None)):
            with self.subTest(body):
                self.assertEqual(self.lines("import stripe\n\n\ndef refund(intent):\n" + body, "app/refunds.py"),
                                 [(5, severity)] if severity else [])


if __name__ == "__main__":
    unittest.main()
