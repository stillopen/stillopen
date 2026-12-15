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


class RealWorldTest(unittest.TestCase):
    """False positives found on open-source apps, with the still-vulnerable shapes next to them."""

    USER_DELETE = ("export async function DELETE() {\n  await prisma.user.delete({ where: { id } });\n"
                   "  return new Response(null, { status: 204 });\n}\n")
    TEAM_BILLING = ("model User {\n  id    String @id\n  teams TeamMember[]\n}\n"
                    "model Team {\n  id        String  @id\n  billingId String? // the Stripe customer\n}\n"
                    "model TeamMember {\n  teamId String\n  userId String\n"
                    "  team   Team @relation(fields: [teamId], references: [id], onDelete: Cascade)\n"
                    "  user   User @relation(fields: [userId], references: [id], onDelete: Cascade)\n}\n")

    def check(self, files):
        with TempProject(files) as root:
            return run_check(pay_011, root)

    def test_billing_kept_on_a_team_is_not_lost_with_the_user(self):
        self.assertEqual(self.check({"app/api/user/route.ts": self.USER_DELETE,
                                     "prisma/schema.prisma": self.TEAM_BILLING})["outcome"], "passed")
        split = {"prisma/schema/user.prisma": self.TEAM_BILLING.split("model Team ")[0],
                 "prisma/schema/team.prisma": "model Team " + self.TEAM_BILLING.split("model Team ")[1]}
        self.assertEqual(self.check(dict(split, **{"app/api/user/route.ts": self.USER_DELETE}))["outcome"], "passed",
                         "a schema split across files is read whole")

    def test_billing_that_goes_with_the_user_still_fires(self):
        cases = {
            "on the user": self.TEAM_BILLING.replace("  id    String @id\n", "  id    String @id\n"
                                                     "  stripeCustomerId String?\n", 1),
            "a team the user owns, deleted with them": self.TEAM_BILLING.replace(
                "  billingId String? // the Stripe customer\n", "  billingId String? // the Stripe customer\n"
                "  ownerId   String\n  owner     User @relation(fields: [ownerId], references: [id], onDelete: Cascade)\n"),
            "a subscription row that points at the user": self.TEAM_BILLING + (
                "model Subscription {\n  id         String @id\n  customerId String\n  userId     String\n"
                "  user       User   @relation(fields: [userId], references: [id])\n}\n"),
            "no billing column anywhere": self.TEAM_BILLING.replace("billingId", "logoUrl"),
        }
        for label, schema in cases.items():
            with self.subTest(label):
                self.assertEqual(where(self.check({"app/api/user/route.ts": self.USER_DELETE,
                                                   "prisma/schema.prisma": schema})), [("app/api/user/route.ts", 2)])
        self.assertEqual(where(self.check({"app/api/user/route.ts": self.USER_DELETE})), [("app/api/user/route.ts", 2)],
                         "no schema: where billing lives is not known")
        commented = self.TEAM_BILLING.replace("  billingId String? // the Stripe customer\n",
                                              "  // billingId String?\n  logoUrl String?\n")
        self.assertEqual(where(self.check({"app/api/user/route.ts": self.USER_DELETE,
                                           "prisma/schema.prisma": commented})), [("app/api/user/route.ts", 2)],
                         "a column in a comment is no column")

    CHAIN = {
        "lib/user.ts": ('import { deleteOrganisation } from "./org";\nexport async function deleteAccount(id: string) {\n'
                        "  await deleteOrganisation(id);\n  await prisma.user.delete({ where: { id } });\n}\n"),
        "lib/org.ts": ('import { cancelOrgBilling } from "./billing";\nexport async function deleteOrganisation(id: string) {\n'
                       "  await prisma.organisation.delete({ where: { id } });\n  await cancelOrgBilling(id);\n}\n"),
        "lib/billing.ts": ("export async function cancelOrgBilling(id: string) {\n"
                           "  await stripe.subscriptions.cancel(await subscriptionOf(id));\n}\n"),
    }

    def test_cancelling_a_few_calls_away(self):
        self.assertEqual(self.check(self.CHAIN)["outcome"], "passed")
        quiet = dict(self.CHAIN, **{"lib/billing.ts": "export async function cancelOrgBilling(id: string) {\n"
                                                       "  await audit(id);\n}\n"})
        self.assertEqual(where(self.check(quiet)), [("lib/user.ts", 4)])

    def test_cancelling_in_the_handler_of_an_enqueued_job(self):
        org = ("export async function deleteOrganisation(id: string) {\n"
               "  await jobs.triggerJob({ name: \"internal.cancel-organisation-subscription\", payload: { id } });\n}\n")
        definition = ("export const CANCEL_JOB = {\n  id: \"internal.cancel-organisation-subscription\",\n"
                      "  handler: async ({ payload }) => {\n    const handler = await import(\"./cancel.handler\");\n"
                      "    await handler.run({ payload });\n  },\n};\n")
        handler = ("export const run = async ({ payload }) => {\n"
                   "  await stripe.subscriptions.update(payload.id, { cancel_at_period_end: true });\n};\n")
        files = {"lib/user.ts": self.CHAIN["lib/user.ts"], "lib/org.ts": org,
                 "jobs/cancel.ts": definition, "jobs/cancel.handler.ts": handler}
        self.assertEqual(self.check(files)["outcome"], "passed")
        other_job = dict(files, **{"lib/org.ts": org.replace("cancel-organisation-subscription", "sync-seats")})
        self.assertEqual(where(self.check(other_job)), [("lib/user.ts", 4)], "a job whose handler is not found")
        idle = dict(files, **{"jobs/cancel.handler.ts": "export const run = async ({ payload }) => {\n"
                                                         "  console.log(payload.id);\n};\n"})
        self.assertEqual(where(self.check(idle)), [("lib/user.ts", 4)], "a job whose handler does not cancel")

    def test_a_name_defined_in_many_places_is_not_followed(self):
        files = {"lib/user.ts": ("export async function deleteAccount(id: string) {\n  await audit.run(id);\n"
                                 "  await prisma.user.delete({ where: { id } });\n}\n")}
        for n in range(4):
            files["jobs/j%d.ts" % n] = "export const run = async (id) => {\n  await step%d(id);\n};\n" % n
        files["lib/steps.ts"] = "export async function step0(id) {\n  await stripe.subscriptions.cancel(id);\n}\n"
        self.assertEqual(where(self.check(files)), [("lib/user.ts", 3)])

    def test_a_client_asking_the_server_to_delete_is_not_the_deletion(self):
        dialog = ('"use client";\nexport function DeleteDialog({ id }) {\n'
                  "  const { mutateAsync: deleteUser, isPending } = trpc.admin.user.delete.useMutation();\n"
                  "  return <button onClick={() => deleteUser({ id })}>Delete</button>;\n}\n")
        self.assertEqual(self.check({"components/delete-dialog.tsx": dialog})["outcome"], "passed")
        firebase = ('"use client";\nimport { deleteUser } from "firebase/auth";\nexport function Delete() {\n'
                    "  return <button onClick={() => deleteUser(auth.currentUser)}>Delete</button>;\n}\n")
        self.assertEqual(where(self.check({"components/delete.tsx": firebase})), [("components/delete.tsx", 4)],
                         "the Firebase client SDK deletes the user itself")

    AUTH_CLIENT = 'import { createAuthClient } from "better-auth/react";\nexport const authClient = createAuthClient({});\n'
    CARD = ('"use client";\nimport { authClient } from "@/lib/auth-client";\nexport function DeleteCard() {\n'
            "  return <button onClick={() => authClient.deleteUser({})}>Delete</button>;\n}\n")

    def server(self, setting):
        return ('import { betterAuth } from "better-auth";\nexport const auth = betterAuth({\n  user: {\n'
                "    deleteUser: %s,\n  },\n});\n" % setting)

    def test_better_auth_deletion_is_judged_on_the_server(self):
        base = {"lib/auth-client.ts": self.AUTH_CLIENT, "components/delete-card.tsx": self.CARD}
        refuse = ("export async function prepareDeletion(userId: string) {\n"
                  "  const running = await countRunning(subscription, userId);\n"
                  "  if (running > 0) throw new APIError(\"BAD_REQUEST\", { message: \"Cancel first\" });\n}\n")
        refusing = dict(base, **{"lib/auth.ts": 'import { prepareDeletion } from "./delete";\n' + self.server(
            "{ enabled: true, beforeDelete: (user) => prepareDeletion(user.id) }"), "lib/delete.ts": refuse})
        self.assertEqual(self.check(refusing)["outcome"], "passed")
        cancelling = dict(base, **{"lib/auth.ts": self.server(
            "{\n      enabled: true,\n      async beforeDelete(user) {\n"
            "        await stripe.subscriptions.cancel(await subOf(user.id));\n      },\n    }")})
        self.assertEqual(self.check(cancelling)["outcome"], "passed")
        named = dict(base, **{"lib/auth.ts": 'import { deletion } from "./deletion";\n' + self.server("deletion"),
                              "lib/deletion.ts": ('import { prepareDeletion } from "./delete";\n'
                                                  "export const deletion = { enabled: true, beforeDelete: prepareDeletion };\n"),
                              "lib/delete.ts": refuse})
        self.assertEqual(self.check(named)["outcome"], "passed")
        self.assertEqual(self.check(dict(base, **{"lib/auth.ts": self.server("{ enabled: false }")}))["outcome"],
                         "passed", "deletion switched off")
        typed = dict(base, **{
            "lib/auth.ts": 'import { deletion } from "./deletion";\n' + self.server("deletion"),
            "lib/deletion.ts": ('import { deleteOrganization } from "./org";\n'
                                "export const beforeDeletion: NonNullable<Config[\"beforeDelete\"]> = async (user) => {\n"
                                "  await deleteOrganization(user.id);\n};\n"
                                "export const deletion = { enabled: true, beforeDelete: beforeDeletion } satisfies Config;\n"),
            "lib/org.ts": ("export const deleteOrganization = async (id: string) => {\n  await cleanupCustomer(id);\n};\n"
                           "export const cleanupCustomer = async (id: string) => {\n"
                           "  await stripe.subscriptions.cancel(await subOf(id));\n};\n")})
        self.assertEqual(self.check(typed)["outcome"], "passed", "a typed hook, cancelling some calls on")
        quiet = dict(typed, **{"lib/org.ts": typed["lib/org.ts"].replace("stripe.subscriptions.cancel", "audit.log")})
        self.assertEqual(where(self.check(quiet)), [("lib/auth.ts", 5)])

    def test_better_auth_deletion_that_stops_nothing_fires_on_the_server(self):
        base = {"lib/auth-client.ts": self.AUTH_CLIENT, "components/delete-card.tsx": self.CARD}
        plain = dict(base, **{"lib/auth.ts": self.server("{ enabled: true }")})
        self.assertEqual(where(self.check(plain)), [("lib/auth.ts", 4)])
        other_throw = dict(base, **{"lib/auth.ts": self.server(
            "{ enabled: true, beforeDelete: async (user) => {\n      if (user.email.endsWith(\"@admin.example\")) "
            "throw new APIError(\"BAD_REQUEST\");\n    } }")})
        self.assertEqual(where(self.check(other_throw)), [("lib/auth.ts", 4)], "a refusal that is not about billing")
        self.assertEqual(where(self.check(base)), [("components/delete-card.tsx", 4)],
                         "no server setting found: the client call stays reported")
        team = dict(plain, **{"prisma/schema.prisma": self.TEAM_BILLING})
        self.assertEqual(self.check(team)["outcome"], "passed", "billing on a team")

    def test_a_membership_row_is_not_the_user(self):
        for owner in ("teamUser", "projectUsers", "organization_user"):
            with self.subTest(owner):
                source = "export async function leave() {\n  await prisma.%s.delete({ where: { id } });\n}\n" % owner
                self.assertEqual(self.check({"lib/members.ts": source})["outcome"], "passed")
        for owner in ("user", "currentUser", "dbUser"):
            with self.subTest(owner):
                source = "export async function leave() {\n  await %s.delete({ where: { id } });\n}\n" % owner
                self.assertEqual(where(self.check({"lib/members.ts": source})), [("lib/members.ts", 2)])
        python = "def leave(db, team_user):\n    db.delete(team_user)\n"
        self.assertEqual(self.check({"members.py": python})["outcome"], "passed")

    def test_sign_in_accounts_in_a_split_schema(self):
        source = "export async function dropLegacy(id: string) {\n  await prisma.account.delete({ where: { id } });\n}\n"
        schema = "model Account {\n  id                String @id\n  userId            String\n  provider          String\n" \
                 "  providerAccountId String\n}\n"
        for path in ("prisma/schema/auth.prisma", "packages/database/schema/authentication.prisma"):
            with self.subTest(path):
                self.assertEqual(self.check({"lib/link.ts": source, path: schema})["outcome"], "passed")
        self.assertEqual(where(self.check({"lib/link.ts": source})), [("lib/link.ts", 2)])

    def test_seed_code_is_left_out(self):
        unseed = "export const unseedUser = async (userId: number) => {\n  await prisma.user.delete({ where: { id: userId } });\n};\n"
        for path in ("packages/prisma/seed/users.ts", "prisma/seed.ts", "db/seeds/users.ts", "scripts/seed_users.py"):
            with self.subTest(path):
                source = unseed if path.endswith(".ts") else "def unseed(user):\n    user.delete()\n"
                self.assertEqual(self.check({path: source})["outcome"], "passed")
        self.assertEqual(where(self.check({"lib/users.ts": unseed})), [("lib/users.ts", 2)])
        self.assertEqual(where(self.check({"lib/seedling.ts": unseed})), [("lib/seedling.ts", 2)])


if __name__ == "__main__":
    unittest.main()
