import unittest

import _path  # noqa: F401
from checks import pay_011
from fixtures import TempProject, demo_app, line_text, run_check, steps, where

ROUTE = "app/api/account/route.ts"
DELETE_JS = """export async function DELETE(req: Request) {
  const user = await getUser(req);
  await supabaseAdmin.auth.admin.deleteUser(user.id);
  return Response.json({ deleted: true });
}
"""


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(pay_011, demo_app("vulnerable"))
        self.assertEqual(where(result), [(ROUTE, 11)])
        self.assertIn("deleteUser", line_text(demo_app("vulnerable"), ROUTE, 11))
        self.assertEqual(steps(result["findings"][0]), [("flaw", ROUTE, 11), ("missing", None, None),
                                                        ("impact", None, None)])

    def test_fixed_app(self):
        self.assertEqual(run_check(pay_011, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_011, root)

    def test_delete_without_cancelling(self):
        self.assertEqual(where(self.check({"route.ts": DELETE_JS})), [("route.ts", 3)])

    def test_cancelling_first_passes(self):
        for call in ("stripe.subscriptions.cancel(subId)", "stripe.customers.del(customerId)",
                     "stripe.subscriptions.update(subId, { cancel_at_period_end: true })"):
            with self.subTest(call):
                source = DELETE_JS.replace("  await supabaseAdmin", "  await %s;\n  await supabaseAdmin" % call)
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")

    def test_cancelling_only_in_a_comment_still_fires(self):
        source = DELETE_JS.replace("  await supabaseAdmin", "  // TODO stripe.subscriptions.cancel(subId)\n  await supabaseAdmin")
        result = self.check({"route.ts": source})
        self.assertEqual(where(result), [("route.ts", 4)])
        self.assertEqual(result["findings"][0]["trace"][1]["mentions"], [3])

    def test_python(self):
        source = "def delete_account(user_id):\n    supabase.auth.admin.delete_user(user_id)\n"
        self.assertEqual(where(self.check({"account.py": source})), [("account.py", 2)])
        fixed = source.replace("    supabase", "    stripe.Subscription.delete(sub_id)\n    supabase")
        self.assertEqual(self.check({"account.py": fixed})["outcome"], "passed")

    def test_declaring_a_function_named_delete_user_is_not_a_call(self):
        for source in ("export function deleteUser(id) {\n  return id;\n}\n",
                       "export interface Adapter {\n  deleteUser(id: string): Promise<void>;\n}\n",
                       "export class Users {\n  async deleteUser(id: string): Promise<void> {\n"
                       "    await this.repo.remove(id);\n  }\n}\n"):
            with self.subTest(source):
                self.assertEqual(self.check({"lib.ts": source})["outcome"], "passed")

    def test_cancelling_through_a_helper_in_another_file(self):
        route = ('import { cancelBilling } from "@/lib/billing";\nexport async function DELETE(req) {\n'
                 "  await cancelBilling(user.id);\n  await supabase.auth.admin.deleteUser(user.id);\n}\n")
        billing = "export async function cancelBilling(id) {\n  await stripe.subscriptions.cancel(await subId(id));\n}\n"
        self.assertEqual(self.check({"app/api/account/route.ts": route, "lib/billing.ts": billing})["outcome"], "passed")
        self.assertEqual(where(self.check({"app/api/account/route.ts": route})), [("app/api/account/route.ts", 4)])

    def test_record_deletes_count_and_test_files_do_not(self):
        prisma = "export async function DELETE() {\n  await prisma.user.delete({ where: { id } });\n}\n"
        self.assertEqual(where(self.check({"route.ts": prisma})), [("route.ts", 2)])
        django = 'def delete_account(request):\n    request.user.delete()\n    return redirect("/")\n'
        self.assertEqual(where(self.check({"views.py": django})), [("views.py", 2)])
        bare = "from .auth import delete_user\n\ndef delete_account(request):\n    delete_user(request.user.id)\n"
        self.assertEqual(where(self.check({"views.py": bare})), [("views.py", 4)])
        teardown = "export default async function teardown() {\n  await supabase.auth.admin.deleteUser(testUserId);\n}\n"
        self.assertEqual(self.check({"e2e/global-teardown.ts": teardown})["outcome"], "passed")

    def test_python_cancelling_a_retrieved_subscription(self):
        source = ("def delete_account(request):\n    sub = stripe.Subscription.retrieve(sid)\n    sub.delete()\n"
                  "    auth.delete_user(uid)\n")
        self.assertEqual(self.check({"views.py": source})["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
