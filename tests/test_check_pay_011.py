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


class AccountShapesTest(unittest.TestCase):
    """The review of PAY-011: an Auth.js account is a sign-in method, and the user can be deleted in more ways."""

    SCHEMA = ("model User {\n  id       String    @id\n  accounts Account[]\n}\n"
              "model Account {\n  id                String @id\n  userId            String\n  provider          String\n"
              "  providerAccountId String\n  @@unique([provider, providerAccountId])\n}\n")

    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_011, root)

    def test_unlinking_a_sign_in_method_is_no_deletion(self):
        unlink = ("export async function DELETE(req: Request) {\n  const { provider, id } = await req.json();\n"
                  "  await prisma.account.delete({ where: { provider_providerAccountId: { provider, "
                  "providerAccountId: id } } });\n}\n")
        self.assertEqual(self.check({"app/api/accounts/route.ts": unlink})["outcome"], "passed")
        by_id = unlink.replace("provider_providerAccountId: { provider, providerAccountId: id }", "id")
        self.assertEqual(self.check({"app/api/accounts/route.ts": by_id, "prisma/schema.prisma": self.SCHEMA})[
            "outcome"], "passed")
        self.assertEqual(where(self.check({"app/api/accounts/route.ts": by_id})), [("app/api/accounts/route.ts", 3)],
                         "an account record with nothing saying it is a sign-in method")
        drizzle = ("export async function DELETE() {\n  await db.delete(accounts).where(and(eq(accounts.provider, p), "
                   "eq(accounts.userId, id)));\n}\n")
        self.assertEqual(self.check({"a.ts": drizzle})["outcome"], "passed")

    def test_the_user_is_still_deleted(self):
        user = "export async function DELETE() {\n  await prisma.user.delete({ where: { id } });\n}\n"
        self.assertEqual(where(self.check({"a.ts": user, "prisma/schema.prisma": self.SCHEMA})), [("a.ts", 2)])
        cases = {
            "a.ts": ("export async function DELETE() {\n  await db.delete(users).where(eq(users.id, id));\n}\n", 2),
            "b.ts": ("export async function DELETE() {\n  await currentUser.delete();\n}\n", 2),
            "c.ts": ('export async function DELETE() {\n  const { error } = await supabase.rpc("delete_user");\n}\n', 2),
            "d.py": ("async def delete_me(db, current_user):\n    await db.delete(current_user)\n    await db.commit()\n", 2),
            "e.py": "def delete_me(current_user):\n    current_user.delete()\n",
            "f.py": "def delete_me(user):\n    supabase.rpc('delete_user').execute()\n",
        }
        for rel, case in cases.items():
            source, line = case if isinstance(case, tuple) else (case, 2)
            with self.subTest(rel):
                self.assertEqual(where(self.check({rel: source})), [(rel, line)])

    def test_near_misses(self):
        cases = {
            "set.ts": "const seen = new Set();\nexport function leave(user) {\n  seen.delete(user);\n}\n",
            "map.ts": "const activeUsers = new Map();\nexport function leave(id) {\n  activeUsers.delete(id);\n}\n",
            "rpc.ts": "export async function POST() {\n  await supabase.rpc('delete_old_rows');\n}\n",
            "comment.ts": "export async function POST() {\n  // await supabase.rpc('delete_user');\n}\n",
            "string.ts": "export const help = 'call supabase.rpc(\"delete_user\")';\n",
            "oauth.py": "async def unlink(db, oauth_account):\n    await db.delete(oauth_account)\n",
            "item.py": "async def remove(db, item):\n    await db.delete(item)\n",
            "session.py": "def logout(db, user_session):\n    db.delete(user_session)\n",
        }
        for rel, source in cases.items():
            with self.subTest(rel):
                self.assertEqual(self.check({rel: source})["outcome"], "passed")

    def test_a_retrieved_subscription_is_not_the_user(self):
        source = ("async def delete_me(db, current_user):\n    sub = stripe.Subscription.retrieve(current_user.sub_id)\n"
                  "    await db.delete(current_user)\n")
        self.assertEqual(where(self.check({"a.py": source})), [("a.py", 3)])
        cancelled = source.replace("    await db.delete", "    sub.delete()\n    await db.delete")
        self.assertEqual(self.check({"a.py": cancelled})["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
