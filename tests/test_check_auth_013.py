import unittest

import _path  # noqa: F401
from checks import auth_013
from fixtures import TempProject, demo_app, run_check

CATCH = ("export async function load() {\n  const { data, error } = await supabase.auth.getSession();\n  if (error) {\n"
         "    await supabase.auth.signOut(%s);\n    return null;\n  }\n  return data.session;\n}\n")


class DemoTest(unittest.TestCase):
    def test_vulnerable_app(self):
        found = run_check(auth_013, demo_app("vulnerable"))["findings"]
        self.assertEqual([(f["files"][0]["path"], f["files"][0]["line"], f["severity"]) for f in found],
                         [("lib/sessionRecovery.ts", 7, "low")])

    def test_fixed_app(self):
        result = run_check(auth_013, demo_app("fixed"))
        self.assertEqual(result["outcome"], "passed")
        self.assertIn("lib/session.ts:19", result["reason"], "the sign-out the person asks for is named in the note")


class RuleTest(unittest.TestCase):
    def check(self, source, path="lib/a.ts"):
        with TempProject({path: source}) as root:
            return run_check(auth_013, root)

    def said(self, source):
        return [f["actually"] for f in self.check(source)["findings"]]

    def test_sign_outs_that_run_on_their_own(self):
        listener = "supabase.auth.onAuthStateChange(async (event, session) => {\n  if (!session) await supabase.auth.signOut();\n});\n"
        refresh = "if (error?.code === 'refresh_token_not_found') await supabase.auth.signOut();\n"
        api = "const res = await fetch(url);\nif (res.status === 401) {\n  await supabase.auth.signOut();\n}\n"
        cases = {listener: "in the auth listener", CATCH % "": "when asking for the session failed",
                 CATCH % "{ scope: 'global' }": "when asking for the session failed",
                 refresh: "when the session is expired or invalid", api: "when the session is expired or invalid",
                 "try {\n  await supabase.auth.refreshSession();\n} catch (error) {\n  await supabase.auth.signOut();\n}\n": "when asking"}
        for source, said in cases.items():
            with self.subTest(source):
                found = self.said(source)
                self.assertEqual(len(found), 1)
                self.assertIn(said, found[0])

    def test_left_alone(self):
        for source in (CATCH % "{ scope: 'local' }", CATCH % "{ scope }", "export const logout = () => supabase.auth.signOut();\n",
                       CATCH.replace("load", "changePassword") % "", CATCH.replace("load", "signOutEverywhere") % "",
                       "const deleteAccount = async () => {\n  const { error } = await supabase.auth.getUser();\n  if (error) await supabase.auth.signOut();\n};\n",
                       "await signOut();\n", "auth.signOut();\n", CATCH.replace("supabase.auth.signOut", "authClient.signOut") % ""):
            with self.subTest(source):
                self.assertEqual(self.check(source)["findings"], [])

    def test_the_note_names_the_buttons(self):
        result = self.check("export const logout = () => supabase.auth.signOut();\n")
        self.assertEqual(result["reason"], "Signing out ends the person's sessions on every device in lib/a.ts:1. If that is not "
                                           "meant, pass { scope: 'local' } there.")
        self.assertEqual(self.check("export const x = 1;\n")["reason"], "Your app signs out only the device whose session failed.")


if __name__ == "__main__":
    unittest.main()
