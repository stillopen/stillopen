import unittest

import _path  # noqa: F401
from checks import priv_001
from fixtures import TempProject, demo_app, run_check, where

SESSION = "components/SessionProvider.tsx"
PAGE = "components/Session.tsx"
LEGAL = 'import { TERMS_VERSION, PRIVACY_VERSION } from "../lib/legal";\n'
RECORD = "api.recordConsent({ terms: TERMS_VERSION, privacy: PRIVACY_VERSION, age_confirmed: true })"


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(priv_001, demo_app("vulnerable"))
        self.assertEqual(where(result), [(SESSION, 16)])
        found = result["findings"][0]
        self.assertEqual((found["severity"], found["category"]), ("high", "privacy"))
        self.assertEqual([s["kind"] for s in found["trace"]], ["entry", "flaw", "missing", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(priv_001, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(priv_001, root)

    def lines(self, source, path=PAGE, more=None):
        found = self.check(dict({path: source}, **(more or {})))["findings"]
        return [(f["files"][0]["line"], f["severity"]) for f in found]

    def test_recorded_by_code_that_runs_on_its_own(self):
        cases = {
            "an auth listener": "supabase.auth.onAuthStateChange((event, session) => {\n  if (session) %s;\n});\n" % RECORD,
            "Firebase's listener": "onAuthStateChanged(auth, async (user) => {\n  if (user) await %s;\n});\n" % RECORD,
            "an effect": "useEffect(() => {\n  %s;\n}, [session]);\n" % RECORD,
            "an async function in an effect": "useEffect(() => {\n  (async () => { await %s; })();\n}, []);\n" % RECORD,
            "a function the effect calls": ("useEffect(() => {\n  const sync = async () => { await %s; };\n  sync();\n"
                                            "}, []);\n") % RECORD,
            "Vue": "onMounted(async () => {\n  await %s;\n});\n" % RECORD,
            "a test that they have not agreed": ("useEffect(() => {\n  if (!status.accepted) %s;\n}, [status]);\n"
                                                 % RECORD),
            "an old version": ("useEffect(() => {\n  if (user.termsVersion !== TERMS_VERSION) %s;\n}, [user]);\n" % RECORD),
            "a request by hand": ("onAuthStateChanged(auth, () => {\n  fetch('/api/consent', { method: 'POST', body: "
                                  "JSON.stringify({ terms_version: TERMS_VERSION }) });\n});\n"),
            "nothing but its name": "useEffect(() => {\n  trpc.user.acceptTerms.mutate();\n}, []);\n",
            "the user's own row": ("supabase.auth.onAuthStateChange(async (event, session) => {\n  await supabase"
                                   ".from('profiles').update({ terms_accepted_at: new Date() }).eq('id', session.user.id);\n"
                                   "});\n"),
            "a session refreshed": "export async function refreshSession() {\n  await %s;\n}\n" % RECORD,
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.lines(LEGAL + source), [(3, "high")])
        hook = LEGAL + "export const authOptions = {\n  events: {\n    async signIn({ user }) { await %s; },\n  },\n};\n" % RECORD
        self.assertEqual(self.lines(hook, "lib/auth.ts"), [(4, "high")])

    def test_followed_through_the_projects_functions(self):
        consent = ('import { TERMS_VERSION } from "./legal";\nexport async function syncConsent(session) {\n'
                   "  await post('/consent', { terms: TERMS_VERSION, user: session.user.id });\n}\n"
                   "export const afterSignIn = async (session) => { await syncConsent(session); };\n")
        page = ('import { afterSignIn } from "../lib/consent";\n'
                "supabase.auth.onAuthStateChange((event, session) => { if (session) afterSignIn(session); });\n")
        result = self.check({"lib/consent.ts": consent, PAGE: page})
        self.assertEqual(where(result), [("lib/consent.ts", 3)])
        entry = result["findings"][0]["trace"][0]
        self.assertEqual((entry["location"]["path"], entry["location"]["line"]), (PAGE, 2))

    def test_given_by_the_person(self):
        cases = {
            "a button": "const accept = () => %s;\nexport const Terms = () => <button onClick={accept}>I accept</button>;\n",
            "a form": "async function submit(e) {\n  e.preventDefault();\n  await %s;\n}\n",
            "a handler an effect sets up": ("useEffect(() => {\n  button.addEventListener('click', () => { %s; });\n}, []);\n"),
            "a choice they made": "useEffect(() => {\n  if (accepted) %s;\n}, [accepted]);\n",
            "left when they did not": "useEffect(() => {\n  if (!agreed) return;\n  %s;\n}, [agreed]);\n",
            "a new account": "onAuthStateChanged(auth, (user) => {\n  if (isNewUser(user)) %s;\n});\n",
            "a function nothing calls": "useEffect(() => {\n  const accept = () => { %s; };\n  bind(accept);\n}, []);\n",
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.lines(LEGAL + source % RECORD), [])
        kept = ("supabase.auth.onAuthStateChange((event, session) => {\n  const pending = readPending();\n"
                "  api.recordConsent(pending);\n  api.recordConsent({ terms: pending.terms, privacy: pending.privacy });\n});\n")
        self.assertEqual(self.lines(kept), [], "what was ticked at sign-up, with the versions shown then")
        body = "useEffect(() => {\n  api.recordConsent({ terms: TERMS_VERSION, privacy: shown.privacy });\n}, []);\n"
        self.assertEqual(self.lines(LEGAL + body), [], "one part of it was shown")

    def test_other_things_called_consent(self):
        cases = ("useEffect(() => { gtag('consent', 'update', { ad_storage: 'granted' }); }, []);\n",
                 "useEffect(() => { acceptCookieConsent({ consent: true }); }, []);\n",
                 "useEffect(() => { getConsentStatus(); loadTerms(); setTermsAccepted(true); }, []);\n",
                 "useEffect(() => { processConsentFilter(type, id); openConsentDialog(); }, []);\n",
                 "useEffect(() => { recordOauthConsent({ consent: true }); }, []);\n",
                 "// useEffect(() => { recordConsent({ terms: TERMS_VERSION }); }, []);\n")
        for source in cases:
            with self.subTest(source):
                self.assertEqual(self.lines(source), [])
        self.assertEqual(self.lines("useEffect(() => { %s; }, []);\n" % RECORD, "components/session.test.tsx"), [])

    def test_python_routes_that_end_a_sign_in(self):
        head = ("from fastapi import APIRouter\nfrom app.legal import TERMS_VERSION\nrouter = APIRouter()\n\n\n"
                "@router.post('/auth/session')\nasync def start_session(token: str):\n    user = verify(token)\n")
        write = "db.table('user_consents').insert({'user_id': user.id, 'terms_version': TERMS_VERSION}).execute()\n"
        self.assertEqual(self.lines(head + "    " + write, "app/auth.py"), [(9, "high")])
        self.assertEqual(self.lines(head + "    if user.is_new:\n        " + write, "app/auth.py"), [])
        self.assertEqual(self.lines(head + "    if not user.accepted_terms:\n        " + write, "app/auth.py"), [(10, "high")])
        accept = head.replace("/auth/session", "/consent") + "    " + write
        self.assertEqual(self.lines(accept, "app/auth.py"), [], "the route the screen that asks calls")

    def test_a_record_written_over(self):
        row = "{ user_id: id, terms_version: terms, privacy_version: privacy }"
        cases = {
            "an update": ("await db.from('user_consents').update({ terms_version: terms }).eq('user_id', id);\n", True),
            "a key that leaves a version out": ("await db.from('user_consents').upsert(%s, { onConflict: "
                                                "'user_id,terms_version' });\n" % row, True),
            "a key with every version": ("await db.from('user_consents').upsert(%s, { onConflict: "
                                         "'user_id,terms_version,privacy_version' });\n" % row, False),
            "a new row": ("await db.from('user_consents').insert(%s);\n" % row, False),
            "withdrawn": ("await db.from('user_consents').update({ withdrawn_at: at }).eq('id', id);\n", False),
            "the latest version on the user's row": ("await db.from('users').update({ terms_version: terms }).eq('id', id);\n",
                                                     False),
            "Prisma": ("await prisma.userConsent.upsert({ where: { userId: id }, create: { userId: id, termsVersion: terms }, "
                       "update: { termsVersion: terms } });\n", True),
            "Prisma, nothing to change": ("await prisma.userConsent.upsert({ where: { userId_termsVersion: { userId: id, "
                                          "termsVersion: terms } }, create: { userId: id, termsVersion: terms }, update: {} });\n",
                                          False),
        }
        for name, (source, flagged) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.lines("export async function save(id, terms, privacy, at) {\n  " + source + "}\n",
                                            "lib/consent.ts"), [(2, "medium")] if flagged else [])
        python = ("def save(db, user_id, terms, privacy):\n    db.table('user_consents').upsert({'user_id': user_id, "
                  "'terms_version': terms, 'privacy_version': privacy}, on_conflict='user_id,terms_version').execute()\n")
        self.assertEqual(self.lines(python, "app/consent.py"), [(2, "medium")])

    def test_a_failure_answered_as_done(self):
        head = "export async function save(row) {\n"
        insert = "await db.from('user_consents').insert(row);"
        cases = {
            "a catch that logs": ("  try { %s } catch (e) { console.error(e); }\n  return { recorded: true };\n" % insert, 3),
            "an error that is logged": ("  const { error } = %s\n  if (error) console.error(error);\n"
                                        "  return json({ ok: true });\n" % insert, 4),
            "a catch that throws": ("  try { %s } catch (e) { throw e; }\n  return { recorded: true };\n" % insert, None),
            "an error that is answered": ("  const { error } = %s\n  if (error) return json({ ok: false }, { status: 500 });\n"
                                          "  return json({ ok: true });\n" % insert, None),
            "no claim": ("  try { %s } catch (e) { console.error(e); }\n" % insert, None),
        }
        for name, (source, line) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.lines(head + source + "}\n", "lib/consent.ts"), [(line, "medium")] if line else [])
        python = ("def save(db, row):\n    try:\n        db.table('user_consents').insert(row).execute()\n"
                  "    except Exception:\n        %s\n    return {'recorded': True}\n")
        self.assertEqual(self.lines(python % "log.warning('not saved')", "app/consent.py"), [(6, "medium")])
        self.assertEqual(self.lines(python % "raise", "app/consent.py"), [])

    def test_a_lookup_that_failed_answered_as_a_yes_or_a_no(self):
        source = ("export async function status(id) {\n  try {\n    const { data } = await db.from('user_consents')"
                  ".select('terms_version').eq('user_id', id);\n    return { accepted: data.length > 0 };\n"
                  "  } catch (e) {\n    return %s;\n  }\n}\n")
        self.assertEqual(self.lines(source % "{ accepted: false }", "lib/consent.ts"), [(6, "low")])
        self.assertEqual(self.lines(source % "{ error: 'unavailable' }", "lib/consent.ts"), [])
        python = ("def status(db, user_id):\n    try:\n        rows = db.table('user_consents').select('*')"
                  ".eq('user_id', user_id).execute()\n        return {'accepted': bool(rows.data)}\n"
                  "    except Exception:\n        return {'accepted': True}\n")
        self.assertEqual(self.lines(python, "app/consent.py"), [(6, "low")])


if __name__ == "__main__":
    unittest.main()
