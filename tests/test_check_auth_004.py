import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import auth_004
from fixtures import TempProject, demo_app, demo_snapshots, run_check, specs, where
from lib import jsonio

ROUTE = "app/api/account/password/route.ts"
SETTING = "supabase: auth.security_update_password_require_reauthentication"
ADMIN_SET = ('export async function POST(req: Request) {\n  const user = await getUser(req);\n'
             "  const { password } = await req.json();\n"
             "  await supabaseAdmin.auth.admin.updateUserById(user.id, { password });\n}\n")


def snapshot_dir(auth):
    folder = tempfile.mkdtemp(prefix="stillopen-supabase-")
    jsonio.dump({"provider": "supabase", "source": "fixture", "collected_at": "2026-12-04T00:00:00Z",
                 "operations": ["auth config"], "items": {"auth": auth}}, os.path.join(folder, "supabase.json"))
    return folder


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(auth_004, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [(ROUTE, 14), (SETTING, 1)])
        by_kind = {f["files"][0]["path"]: f for f in result["findings"]}
        self.assertEqual(by_kind[SETTING]["headline"], "Anyone using a signed-in device can change the password")
        self.assertEqual([s["kind"] for s in by_kind[ROUTE]["trace"]], ["flaw", "missing", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(auth_004, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files, auth=None):
        folder = snapshot_dir(auth) if auth is not None else None
        try:
            with TempProject(files) as root:
                return run_check(auth_004, root, folder)
        finally:
            if folder:
                shutil.rmtree(folder, ignore_errors=True)

    def test_admin_password_set_without_the_current_password(self):
        self.assertEqual(where(self.check({"route.ts": ADMIN_SET})), [("route.ts", 4)])
        firebase = ('export async function POST(req) {\n  const { uid, password } = await req.json();\n'
                    "  await getAuth().updateUser(uid, { password: password });\n}\n")
        self.assertEqual(where(self.check({"route.ts": firebase})), [("route.ts", 3)])

    def test_checking_the_current_password_passes(self):
        for check in ("const { error } = await anon.auth.signInWithPassword({ email: user.email, password: current });\n"
                      "  if (error) return Response.json({}, { status: 403 });",
                      "if (!(await bcrypt.compare(current, user.hash))) return;",
                      "if (!(await verifyPassword(user, current))) return;",
                      "try {\n    await reauthenticate(user, current);\n  } catch (e) {\n"
                      "    return Response.json({}, { status: 403 });\n  }"):
            with self.subTest(check):
                source = ADMIN_SET.replace("  await supabaseAdmin", "  %s\n  await supabaseAdmin" % check)
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")

    def test_a_failure_must_stop_the_set_on_every_path(self):
        """The external review of ae177a4: a return under a further condition counted as one that always runs."""
        partial = ADMIN_SET.replace("  await supabaseAdmin", "  const { error } = await anon.auth.signInWithPassword("
                                    "{ email: user.email, password });\n  if (error) {\n"
                                    "    if (body.rejectInvalid) return denied;\n  }\n  await supabaseAdmin")
        result = self.check({"route.ts": partial})
        self.assertEqual(result["outcome"], "failed")
        self.assertIn("stops the route on some paths only", result["findings"][0]["actually"])
        both = partial.replace("    if (body.rejectInvalid) return denied;\n",
                               "    if (body.rejectInvalid) return denied;\n    else return other;\n")
        self.assertEqual(self.check({"route.ts": both})["outcome"], "passed", "both arms leave")
        chain = partial.replace("    if (body.rejectInvalid) return denied;\n",
                                "    if (body.a) return denied;\n    else if (body.b) throw error;\n")
        self.assertEqual(self.check({"route.ts": chain})["outcome"], "failed", "an else-if whose last arm goes on")
        no_semicolons = ("export async function POST(req: Request) {\n  const user = await getUser(req)\n"
                         "  const { password, current } = await req.json()\n"
                         "  const { error } = await anon.auth.signInWithPassword({ email: user.email, password: current })\n"
                         "  if (error) return new Response('no', { status: 403 })\n"
                         "  await supabaseAdmin.auth.admin.updateUserById(user.id, { password })\n}\n")
        self.assertEqual(self.check({"route.ts": no_semicolons})["outcome"], "passed")

    def test_the_failure_must_be_what_stops_the_set(self):
        """The external review of ae177a4: `if (!error) return` stopped the route when the password was right."""
        signed_in = ADMIN_SET.replace("  await supabaseAdmin", "  const { error } = await anon.auth.signInWithPassword("
                                      "{ email: user.email, password });\n  if (!error) return denied;\n"
                                      "  await supabaseAdmin")
        result = self.check({"route.ts": signed_in})
        self.assertEqual(result["outcome"], "failed")
        self.assertIn("stops when the check passes and goes on when it fails", result["findings"][0]["actually"])
        self.assertEqual(self.check({"route.ts": signed_in.replace("if (!error)", "if (error)")})["outcome"], "passed")
        self.assertEqual(self.check({"route.ts": signed_in.replace("if (!error)", "if (error || !user)")})["outcome"],
                         "passed")
        self.assertEqual(self.check({"route.ts": signed_in.replace("if (!error) return denied;",
                                                                   "if (error !== null) throw error;")})["outcome"],
                         "passed")
        boolean = ADMIN_SET.replace("  await supabaseAdmin",
                                    "  if (await bcrypt.compare(current, user.hash)) return denied;\n  await supabaseAdmin")
        self.assertEqual(self.check({"route.ts": boolean})["outcome"], "failed", "a boolean check the wrong way round")
        helper = ADMIN_SET.replace("  await supabaseAdmin", "  if (await checkCurrent(user, current)) return denied;\n"
                                   "  await supabaseAdmin") + (
            "\nasync function checkCurrent(user, password) {\n"
            "  const { error } = await anon.auth.signInWithPassword({ email: user.email, password });\n"
            "  return !error;\n}\n")
        self.assertEqual(self.check({"route.ts": helper})["outcome"], "failed", "a helper's answer the wrong way round")
        self.assertEqual(self.check({"route.ts": helper.replace("if (await checkCurrent", "if (!await checkCurrent")})[
            "outcome"], "passed")

    def test_a_condition_that_cannot_be_read_lowers_the_confidence(self):
        unclear = ADMIN_SET.replace("  await supabaseAdmin", "  const { error } = await anon.auth.signInWithPassword("
                                    "{ email: user.email, password });\n  if (error && body.strict) return denied;\n"
                                    "  await supabaseAdmin")
        made = self.check({"route.ts": unclear})["findings"][0]
        self.assertIn("read it to confirm", made["actually"])
        self.assertEqual(made["confidence"], auth_004.lower(specs()["AUTH-004"]["confidence"]))

    def test_python_failure_outcomes(self):
        view = ("def change_password(request):\n    ok = request.user.check_password(request.POST['old'])\n%s"
                "    request.user.set_password(request.POST['new'])\n")
        self.assertEqual(self.check({"views.py": view % "    if not ok:\n        return HttpResponseForbidden()\n"})[
            "outcome"], "passed")
        self.assertEqual(self.check({"views.py": view % "    if ok:\n        return HttpResponseForbidden()\n"})[
            "outcome"], "failed")
        nested = "    if not ok:\n        if request.POST.get('strict'):\n            return HttpResponseForbidden()\n"
        self.assertEqual(self.check({"views.py": view % nested})["outcome"], "failed")
        self.assertEqual(self.check({"views.py": view % "    assert ok\n"})["outcome"], "passed")

    def test_django_rest_framework_validators(self):
        """A reviewer's false positive: DRF runs validate_old_password in is_valid(), before save() can run."""
        serializer = ("from rest_framework import serializers\n\n\n"
                      "class ChangePasswordSerializer(serializers.Serializer):\n"
                      "    old_password = serializers.CharField(%s)\n    new_password = serializers.CharField()\n\n"
                      "    def validate_old_password(self, value):\n"
                      "        if not self.context['request'].user.check_password(value):\n%s"
                      "        return value\n\n    def save(self):\n        user = self.context['request'].user\n"
                      "        user.set_password(self.validated_data['new_password'])\n        user.save()\n")
        raises = "            raise serializers.ValidationError('Wrong password.')\n"
        self.assertEqual(self.check({"accounts/serializers.py": serializer % ("", raises)})["outcome"], "passed")
        self.assertEqual(self.check({"accounts/serializers.py": serializer % ("required=False", raises)})["outcome"],
                         "failed", "a validator DRF skips when the field is left out")
        self.assertEqual(self.check({"accounts/serializers.py": serializer % ("", "            pass\n")})["outcome"],
                         "failed")
        plain = serializer.replace("(serializers.Serializer)", "(object)")
        self.assertEqual(self.check({"accounts/serializers.py": plain % ("", raises)})["outcome"], "failed")

    def test_reset_and_other_updates_are_left_out(self):
        self.assertEqual(self.check({"app/api/password-reset/route.ts": ADMIN_SET})["outcome"], "passed")
        metadata = ADMIN_SET.replace("{ password }", "{ user_metadata: { name } }")
        self.assertEqual(self.check({"route.ts": metadata})["outcome"], "passed")
        own_session = 'await supabase.auth.updateUser({ password });\n'
        self.assertEqual(self.check({"settings.ts": own_session})["outcome"], "passed")

    def test_a_reset_that_checks_its_token_first(self):
        """A real-world false positive: a service's resetPassword(token, password) checks the emailed reset token and
        then sets the password, in a file whose path says nothing about a reset."""
        reset = ("const resetPassword = async (resetPasswordToken, newPassword) => {\n"
                 '  const tokenDoc = await tokenService.verifyToken(resetPasswordToken, "resetPassword");\n'
                 "  await supabaseAdmin.auth.admin.updateUserById(tokenDoc.user, { password: newPassword });\n};\n"
                 "module.exports = { resetPassword };\n")
        self.assertEqual(self.check({"src/services/auth.service.js": reset})["outcome"], "passed")
        jwt_checked = reset.replace("await tokenService.verifyToken(resetPasswordToken, \"resetPassword\")",
                                    "jwt.verify(resetPasswordToken, process.env.SECRET)")
        self.assertEqual(self.check({"src/services/auth.service.js": jwt_checked})["outcome"], "passed")
        unchecked = reset.replace("await tokenService.verifyToken(resetPasswordToken, \"resetPassword\")",
                                  "await tokenService.decodeName(resetPasswordToken)")
        self.assertEqual(where(self.check({"src/services/auth.service.js": unchecked})),
                         [("src/services/auth.service.js", 3)])
        not_reset = reset.replace("resetPassword =", "changePassword =").replace("{ resetPassword }",
                                                                                "{ changePassword }")
        self.assertEqual(where(self.check({"src/services/auth.service.js": not_reset})),
                         [("src/services/auth.service.js", 3)])
        python = ("def reset_password(token, new):\n    email = verify_password_reset_token(token)\n"
                  "    supabase.auth.admin.update_user_by_id(lookup(email), {'password': new})\n")
        self.assertEqual(self.check({"app/account.py": python})["outcome"], "passed")
        self.assertEqual(where(self.check({"app/account.py": python.replace("verify_password_reset_token", "lookup")})),
                         [("app/account.py", 3)])

    def test_the_project_s_own_update_function_is_no_admin_api(self):
        """A real-world false positive: userService.updateUserById(id, { password }) is the project's own Mongoose
        update, not Supabase's or Firebase's admin API."""
        service = ("const updateUserById = async (userId, updateBody) => {\n  const user = await User.findById(userId);\n"
                   "  Object.assign(user, updateBody);\n  await user.save();\n  return user;\n};\n"
                   "module.exports = { updateUserById };\n")
        caller = ('const userService = require("./user.service");\n'
                  "const setPassword = async (id, password) => {\n"
                  "  await userService.updateUserById(id, { password });\n};\nmodule.exports = { setPassword };\n")
        files = {"src/services/user.service.js": service, "src/services/account.service.js": caller}
        self.assertEqual(self.check(files)["outcome"], "passed")
        sdk = caller.replace('const userService = require("./user.service");\n',
                             'const { createClient } = require("@supabase/supabase-js");\n'
                             "const userService = createClient(url, key).auth.admin;\n")
        self.assertEqual(where(self.check({"src/services/account.service.js": sdk})),
                         [("src/services/account.service.js", 4)])

    def test_python(self):
        django = ("def change_password(request):\n    request.user.set_password(request.POST['new'])\n"
                  "    request.user.save()\n")
        self.assertEqual(where(self.check({"views.py": django})), [("views.py", 2)])
        checked = django.replace("    request.user.set_password",
                                 "    if not request.user.check_password(request.POST['old']):\n"
                                 "        return HttpResponseForbidden()\n    request.user.set_password")
        self.assertEqual(self.check({"views.py": checked})["outcome"], "passed")
        supabase = "def change(uid, new):\n    supabase.auth.admin.update_user_by_id(uid, {'password': new})\n"
        self.assertEqual(where(self.check({"account.py": supabase})), [("account.py", 2)])
        view = ("class ChangePasswordView(APIView):\n    def post(self, request):\n"
                "        request.user.set_password(request.data['new'])\n")
        self.assertEqual(where(self.check({"views.py": view})), [("views.py", 3)])

    def test_sign_up_and_own_session_updates_pass(self):
        manager = ("class UserManager(BaseUserManager):\n    def create_user(self, email, password=None):\n"
                   "        user = self.model(email=email)\n        user.set_password(password)\n        user.save()\n")
        serializer = ("class RegisterSerializer(serializers.ModelSerializer):\n    def create(self, validated_data):\n"
                      "        user = User(email=validated_data['email'])\n"
                      "        user.set_password(validated_data['password'])\n        return user\n")
        own = "def change_my_password(new):\n    supabase.auth.update_user({'password': new})\n"
        for name, source in (("manager", manager), ("serializer", serializer), ("own", own)):
            with self.subTest(name):
                self.assertEqual(self.check({"accounts.py": source})["outcome"], "passed")
        firebase = "def set_user_password(uid, new):\n    auth.update_user(uid, password=new)\n"
        self.assertEqual(where(self.check({"admin.py": firebase})), [("admin.py", 2)])

    def test_supabase_settings(self):
        off = {"external_email_enabled": True, auth_004.REAUTH: False, auth_004.CURRENT: False}
        self.assertEqual(where(self.check({"a.ts": ""}, off)), [(SETTING, 1)])
        for key in (auth_004.REAUTH, auth_004.CURRENT):
            with self.subTest(key):
                self.assertEqual(self.check({"a.ts": ""}, dict(off, **{key: True}))["outcome"], "passed")
        no_email = dict(off, external_email_enabled=False)
        self.assertEqual(self.check({"a.ts": ""}, no_email)["outcome"], "passed")
        unknown = self.check({"a.ts": ""}, {"external_email_enabled": True})
        self.assertEqual(unknown["outcome"], "could_not_check")

    def test_supabase_without_a_snapshot_could_not_be_checked(self):
        result = self.check({"lib/client.ts": 'import { createClient } from "@supabase/supabase-js";\n'})
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("No Supabase snapshot", result["reason"])
        self.assertEqual(self.check({"lib/plain.ts": "export const x = 1;\n"})["outcome"], "passed")


class OnThePathTest(unittest.TestCase):
    """A check of the current password counts only on the handler's own path, before the set, with its result used
    (stage 5d, decision 2)."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(auth_004, root)

    def admin_set(self, before="", after=""):
        return ADMIN_SET.replace("  await supabaseAdmin", "%s  await supabaseAdmin" % before).replace(
            "{ password });\n}\n", "{ password });\n%s}\n" % after)

    def test_an_unrelated_function_changes_nothing(self):
        """The review's reproduction: a login function elsewhere in the file made the unsafe change pass."""
        unrelated = ("\nasync function unrelatedLogin(email, password) {\n"
                     " return auth.signInWithPassword({email, password});\n}\n")
        result = self.check({ROUTE: ADMIN_SET + unrelated})
        self.assertEqual(where(result), [(ROUTE, 4)])
        made = result["findings"][0]
        self.assertEqual(made["confidence"], "medium")
        self.assertIn("The check of the current password at %s line 8 is in code this route never reaches, which "
                      "changes nothing." % ROUTE, made["actually"])
        self.assertEqual(made["trace"][1]["location"]["line"], 8)
        self.assertEqual(where(self.check({ROUTE: ADMIN_SET})), [(ROUTE, 4)], "the control: no check at all")

    def test_a_check_whose_failure_is_ignored_does_not_count(self):
        for check in ("  await anon.auth.signInWithPassword({ email: user.email, password: current });\n",
                      "  try {\n    await reauthenticate(user, current);\n  } catch {}\n",
                      "  const { error } = await anon.auth.signInWithPassword({ email: user.email, password: current "
                      "});\n"):
            with self.subTest(check):
                result = self.check({ROUTE: self.admin_set(before=check)})
                self.assertEqual(result["outcome"], "failed")
                self.assertIn("its failure is ignored (an empty catch, or a result never read)",
                              result["findings"][0]["actually"])
        late = self.admin_set(before="  const { error } = await anon.auth.signInWithPassword({ email: user.email, "
                                     "password: current });\n",
                              after="  if (error) return Response.json({}, { status: 403 });\n")
        self.assertIn("its failure is ignored", self.check({ROUTE: late})["findings"][0]["actually"],
                      "its result read only after the set")
        logged = self.admin_set(before="  if (!(await verifyPassword(user, current))) console.warn('odd');\n")
        self.assertIn("its failure is ignored", self.check({ROUTE: logged})["findings"][0]["actually"],
                      "a condition that neither returns nor throws")

    def test_a_check_after_the_set_does_not_count(self):
        after = ("  const { error } = await anon.auth.signInWithPassword({ email: user.email, password: current });\n"
                 "  if (error) return Response.json({}, { status: 403 });\n")
        self.assertEqual(self.check({ROUTE: self.admin_set(after=after)})["outcome"], "failed")

    def test_a_check_in_a_helper_the_handler_calls_first(self):
        helper = ("\nasync function requireCurrentPassword(user, current) {\n"
                  "  const { error } = await anon.auth.signInWithPassword({ email: user.email, password: current });\n"
                  "  if (error) throw new Error(\"wrong password\");\n}\n")
        source = self.admin_set(before="  await requireCurrentPassword(user, current);\n") + helper
        self.assertEqual(self.check({ROUTE: source})["outcome"], "passed")
        returned = helper.replace("  if (error) throw new Error(\"wrong password\");\n", "  return !error;\n")
        ignored = self.admin_set(before="  await requireCurrentPassword(user, current);\n") + returned
        self.assertEqual(self.check({ROUTE: ignored})["outcome"], "failed", "its answer is returned and dropped")
        used = self.admin_set(before="  if (!(await requireCurrentPassword(user, current))) return;\n") + returned
        self.assertEqual(self.check({ROUTE: used})["outcome"], "passed")

    def test_a_set_in_a_helper_is_guarded_by_its_callers(self):
        lib = ('export async function setPassword(id: string, password: string) {\n'
               '  await supabaseAdmin.auth.admin.updateUserById(id, { password });\n}\n')
        route = ('import { setPassword } from "../../../../lib/account";\n'
                 "export async function POST(req: Request) {\n  const { current, password } = await req.json();\n"
                 "%s  await setPassword(user.id, password);\n}\n")
        guard = ("  const { error } = await anon.auth.signInWithPassword({ email: user.email, password: current });\n"
                 "  if (error) return Response.json({}, { status: 403 });\n")
        self.assertEqual(self.check({"lib/account.ts": lib, ROUTE: route % guard})["outcome"], "passed")
        result = self.check({"lib/account.ts": lib, ROUTE: route % ""})
        self.assertEqual(where(result), [("lib/account.ts", 2)])
        other = route.replace("../../../../lib/account", "../../../lib/account") % ""
        both = self.check({"lib/account.ts": lib, ROUTE: route % guard, "app/api/settings/route.ts": other})
        self.assertEqual(where(both), [("lib/account.ts", 2)], "every caller must check, not one of them")

    def test_a_check_in_middleware_lowers_the_confidence(self):
        middleware = ('export async function middleware(req) {\n'
                      '  const { error } = await anon.auth.signInWithPassword({ email: "a@x.example", password: "p" });\n'
                      '  if (error) return Response.redirect("/login");\n}\n')
        result = self.check({ROUTE: ADMIN_SET, "middleware.ts": middleware})
        self.assertEqual(result["outcome"], "failed", "the check never passes because of it")
        made = result["findings"][0]
        self.assertEqual(made["confidence"], "low")
        self.assertIn("sits in middleware or a dependency the analysis does not follow", made["actually"])

    def test_python_on_the_path(self):
        view = ("def change_password(request):\n%s    request.user.set_password(request.POST['new'])\n"
                "    request.user.save()\n")
        checked = ("    if not request.user.check_password(request.POST['old']):\n"
                   "        return HttpResponseForbidden()\n")
        self.assertEqual(self.check({"views.py": view % checked})["outcome"], "passed")
        bare = "    request.user.check_password(request.POST['old'])\n"
        self.assertEqual(self.check({"views.py": view % bare})["outcome"], "failed")
        unrelated = (view % "") + "\n\ndef login(request):\n    return authenticate(request, password='x')\n"
        self.assertEqual(self.check({"views.py": unrelated})["outcome"], "failed")
        swallowed = ("    try:\n        verify_password(request.user, request.POST['old'])\n"
                     "    except ValueError:\n        pass\n")
        self.assertEqual(self.check({"views.py": view % swallowed})["outcome"], "failed")
        raised = swallowed.replace("        pass\n", "        raise PermissionDenied()\n")
        self.assertEqual(self.check({"views.py": view % raised})["outcome"], "passed")


class DominatesTest(unittest.TestCase):
    """A check counts only when it runs on every path to the set and its failure stops it there (the review of stage
    5d): a throw a catch swallows, a check on another branch or in a closure never called, and a result only logged
    do not count."""

    def outcome(self, before):
        source = ('export async function POST(req: Request) {\n  const user = await getUser(req);\n'
                  "  const { current, password } = await req.json();\n%s"
                  "  await supabaseAdmin.auth.admin.updateUserById(user.id, { password });\n"
                  "  return Response.json({ ok: true });\n}\n" % before)
        with TempProject({ROUTE: source}) as root:
            return run_check(auth_004, root)["outcome"]

    def test_controls(self):
        self.assertEqual(self.outcome(""), "failed")
        self.assertEqual(self.outcome("  const ok = await verifyPassword(user, current);\n"
                                      "  if (!ok) return Response.json({}, { status: 403 });\n"), "passed")
        self.assertEqual(self.outcome("  const ok = await verifyPassword(user, current);\n"
                                      "  if (!ok) throw new Error('wrong password');\n"), "passed")
        self.assertEqual(self.outcome("  try {\n    const ok = await verifyPassword(user, current);\n"
                                      "    if (!ok) throw new Error('wrong password');\n  } catch (e) {\n"
                                      "    return Response.json({}, { status: 403 });\n  }\n"), "passed",
                         "a catch that answers with an error stops it")

    def test_a_throw_swallowed_by_its_own_catch(self):
        self.assertEqual(self.outcome("  try {\n    const ok = await verifyPassword(user, current);\n"
                                      "    if (!ok) throw new Error('wrong password');\n  } catch (e) {\n"
                                      "    console.error(e);\n  }\n"), "failed")

    def test_a_helper_s_throw_swallowed_by_the_caller(self):
        helper = ("\nasync function requireCurrentPassword(user, current) {\n"
                  "  const ok = await verifyPassword(user, current);\n  if (!ok) throw new Error('wrong password');\n}\n")

        def outcome(before):
            source = ('export async function POST(req: Request) {\n  const user = await getUser(req);\n'
                      "  const { current, password } = await req.json();\n%s"
                      "  await supabaseAdmin.auth.admin.updateUserById(user.id, { password });\n}\n" % before) + helper
            with TempProject({ROUTE: source}) as root:
                return run_check(auth_004, root)["outcome"]
        self.assertEqual(outcome("  await requireCurrentPassword(user, current);\n"), "passed", "the control")
        self.assertEqual(outcome("  try {\n    await requireCurrentPassword(user, current);\n  } catch (e) {\n"
                                 "    console.error(e);\n  }\n"), "failed")

    def test_a_check_on_another_branch_only(self):
        self.assertEqual(self.outcome("  if (req.headers.get('x-confirm')) {\n"
                                      "    const ok = await verifyPassword(user, current);\n"
                                      "    if (!ok) return Response.json({}, { status: 403 });\n  }\n"), "failed")
        view = ("def change_password(request):\n%s    request.user.set_password(request.POST['new'])\n"
                "    request.user.save()\n")
        check = ("    if not request.user.check_password(request.POST['old']):\n"
                 "        return HttpResponseForbidden()\n")
        branch = ("    if request.POST.get('confirm'):\n        if not request.user.check_password(request.POST['old']):\n"
                  "            return HttpResponseForbidden()\n")
        for before, expected in ((check, "passed"), (branch, "failed")):
            with self.subTest(expected), TempProject({"views.py": view % before}) as root:
                self.assertEqual(run_check(auth_004, root)["outcome"], expected)

    def test_a_check_in_a_closure_never_called(self):
        self.assertEqual(self.outcome("  const check = async () => {\n"
                                      "    const ok = await verifyPassword(user, current);\n"
                                      "    if (!ok) throw new Error('wrong password');\n  };\n"), "failed")
        self.assertEqual(self.outcome("  const check = async () => {\n"
                                      "    const ok = await verifyPassword(user, current);\n"
                                      "    if (!ok) throw new Error('wrong password');\n  };\n  await check();\n"),
                         "passed", "the closure called first")

    def test_a_result_only_logged(self):
        self.assertEqual(self.outcome("  const ok = await verifyPassword(user, current);\n"
                                      "  console.log('checked', ok);\n"), "failed")
        view = ("def change_password(request):\n    ok = request.user.check_password(request.POST['old'])\n"
                "    logger.info('checked %s', ok)\n    request.user.set_password(request.POST['new'])\n"
                "    request.user.save()\n")
        with TempProject({"views.py": view}) as root:
            self.assertEqual(run_check(auth_004, root)["outcome"], "failed")

    def test_a_check_that_holds_the_set(self):
        source = ('export async function POST(req: Request) {\n  const { current, password } = await req.json();\n'
                  "  if (await verifyPassword(user, current)) {\n"
                  "    await supabaseAdmin.auth.admin.updateUserById(user.id, { password });\n  }\n"
                  "  return Response.json({ ok: true });\n}\n")
        with TempProject({ROUTE: source}) as root:
            self.assertEqual(run_check(auth_004, root)["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
