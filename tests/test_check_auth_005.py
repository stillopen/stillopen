import unittest

import _path  # noqa: F401
from checks import auth_005
from fixtures import TempProject, demo_app, run_check, where

SESSION = "lib/session.ts"
AUTH = "services/billing/app/auth.py"
VERIFY_PY = ("from functools import lru_cache\n\n@lru_cache(maxsize=1024)\ndef verify_token(token):\n"
             "    return client.auth.get_user(token).user\n")
CACHE_JS = ('const seen = new Map();\nexport async function userFor(token: string) {\n'
            "  if (seen.has(token)) return seen.get(token);\n"
            "  const { data } = await supabase.auth.getUser(token);\n  seen.set(token, data.user);\n"
            "  return data.user;\n}\n")


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(auth_005, demo_app("vulnerable"))
        self.assertEqual(where(result), [(SESSION, 9), (AUTH, 10)])
        by_path = {f["files"][0]["path"]: f for f in result["findings"]}
        self.assertEqual(by_path[AUTH]["trace"][0]["text"], "The result of a token check is cached with no expiry")
        self.assertIn("PROFILE_KEY (acme:profile)", by_path[SESSION]["actually"])
        self.assertEqual(by_path[SESSION]["headline"], "Account details stay on the device after sign-out")

    def test_fixed_app(self):
        self.assertEqual(run_check(auth_005, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(auth_005, root)

    def test_python_caches(self):
        self.assertEqual(where(self.check({"auth.py": VERIFY_PY})), [("auth.py", 3)])
        short = ("from cachetools import TTLCache, cached\n\n@cached(TTLCache(maxsize=1024, ttl=60))\n"
                 "def verify_token(token):\n    return client.auth.get_user(token).user\n")
        self.assertEqual(self.check({"auth.py": short})["outcome"], "passed")
        long = short.replace("ttl=60", "ttl=24 * 3600")
        result = self.check({"auth.py": long})
        self.assertEqual(result["findings"][0]["trace"][0]["text"], "The result of a token check is cached for 1 day")
        unrelated = "from functools import lru_cache\n\n@lru_cache\ndef price(plan_id):\n    return lookup(plan_id)\n"
        self.assertEqual(self.check({"prices.py": unrelated})["outcome"], "passed")
        store = ("CACHE = {}\n\ndef user_for(token):\n    if token not in CACHE:\n"
                 "        CACHE[token] = jwt.decode(token, KEY, algorithms=['HS256'])\n    return CACHE[token]\n")
        self.assertEqual(where(self.check({"auth.py": store})), [("auth.py", 1)])

    def test_javascript_caches(self):
        self.assertEqual(where(self.check({"lib/auth.ts": CACHE_JS})), [("lib/auth.ts", 1)])
        checked = CACHE_JS.replace("  if (seen.has(token))", "  if (seen.has(token) && seen.get(token).exp > now())")
        self.assertEqual(self.check({"lib/auth.ts": checked})["outcome"], "passed")
        lru = CACHE_JS.replace("new Map()", "new LRUCache({ max: 500, ttl: 5 * 60 * 1000 })")
        self.assertEqual(self.check({"lib/auth.ts": lru})["outcome"], "passed")
        day = CACHE_JS.replace("new Map()", "new LRUCache({ max: 500, ttl: 24 * 60 * 60 * 1000 })")
        self.assertEqual(where(self.check({"lib/auth.ts": day})), [("lib/auth.ts", 1)])
        other = CACHE_JS.replace("seen.set(token, data.user)", "seen.set(data.user.id, data.user)")
        self.assertEqual(self.check({"lib/auth.ts": other})["outcome"], "passed")

    def test_expiry_set_per_entry_or_by_older_options(self):
        cases = {
            "lru6": CACHE_JS.replace("new Map()", "new LRU({ max: 500, maxAge: 1000 * 60 * 5 })"),
            "nodecache": CACHE_JS.replace("new Map()", "new NodeCache()").replace(
                "seen.set(token, data.user)", "seen.set(token, data.user, 300)"),
            "entry_ttl": CACHE_JS.replace("new Map()", "new LRUCache({ max: 500 })").replace(
                "seen.set(token, data.user)", "seen.set(token, data.user, { ttl: 60_000 })"),
            "local": "export async function userFor(token) {\n  const seen = new Map();\n"
                     "  seen.set(token, await supabase.auth.getUser(token));\n}\n",
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({"lib/auth.ts": source})["outcome"], "passed")
        long = CACHE_JS.replace("new Map()", "new NodeCache()").replace(
            "seen.set(token, data.user)", "seen.set(token, data.user, 86400)")
        self.assertEqual(where(self.check({"lib/auth.ts": long})), [("lib/auth.ts", 1)])

    def test_options_in_a_const_spreads_and_type_arguments(self):
        def lru(declaration):
            return CACHE_JS.replace("const seen = new Map();", declaration)
        passing = {
            "const": "const options = { max: 500, ttl: 1000 * 60 * 5 };\nconst seen = new LRUCache(options);",
            "generic": "const seen = new LRUCache<string, JWTPayload>({ max: 1000, ttl: 300_000 });",
            "spread": "const DEFAULTS = { ttl: 5 * 60 * 1000 };\nconst seen = new LRUCache({ max: 1000, ...DEFAULTS });",
        }
        for name, declaration in passing.items():
            with self.subTest(name):
                self.assertEqual(self.check({"lib/auth.ts": lru(declaration)})["outcome"], "passed")
        failing = {
            "generic_no_ttl": ("const seen = new LRUCache<string, JWTPayload>({ max: 1000 });", 1, "with no expiry"),
            "const_no_ttl": ("const options = { max: 500 };\nconst seen = new LRUCache(options);", 2, "with no expiry"),
            "const_day": ("const options = { max: 500, ttl: 24 * 3600 * 1000 };\nconst seen = new LRUCache(options);", 2,
                          "for 1 day"),
            "spread_no_ttl": ("const DEFAULTS = { allowStale: false };\nconst seen = new LRUCache({ max: 9, ...DEFAULTS });",
                              2, "with no expiry"),
        }
        for name, (declaration, line, why) in failing.items():
            with self.subTest(name):
                result = self.check({"lib/auth.ts": lru(declaration)})
                self.assertEqual(where(result), [("lib/auth.ts", line)])
                self.assertEqual(result["findings"][0]["trace"][0]["text"], "The result of a token check is cached " + why)
        for declaration in ("const seen = new LRUCache({ max: 1000, ...CACHE_DEFAULTS });",
                            "const seen = new LRUCache({ max: 1000, ttl: config.tokenTtl });"):
            with self.subTest(declaration):
                found = self.check({"lib/auth.ts": lru(declaration)})["findings"]
                self.assertEqual([f["confidence"] for f in found], ["low"])
                self.assertIn("could not be read", found[0]["actually"])
        from_exp = lru("const seen = new LRUCache({ max: 500 });").replace(
            "seen.set(token, data.user)", "seen.set(token, data.user, { ttl: claims.exp * 1000 - Date.now() })")
        self.assertEqual(self.check({"lib/auth.ts": from_exp})["outcome"], "passed")
        constant = ("from cachetools import TTLCache, cached\nTTL = 24 * 3600\n\n@cached(TTLCache(maxsize=1024, ttl=TTL))\n"
                    "def verify_token(token):\n    return client.auth.get_user(token).user\n")
        self.assertEqual(where(self.check({"auth.py": constant})), [("auth.py", 4)])
        self.assertEqual(self.check({"auth.py": constant.replace("24 * 3600", "300")})["outcome"], "passed")

    def test_names_that_only_contain_me_or_viewer(self):
        for source in ('localStorage.setItem("rememberMe", "true");\n',
                       'localStorage.setItem("pdf-viewer-zoom", String(zoom));\n',
                       'localStorage.setItem("zoom", String(viewer.zoom));\n'):
            with self.subTest(source):
                self.assertEqual(self.check({"lib/store.ts": source})["outcome"], "passed")
        for source in ('localStorage.setItem("acme:me", JSON.stringify(data));\n',
                       'localStorage.setItem("cache", JSON.stringify(me));\n'):
            with self.subTest(source):
                self.assertEqual(where(self.check({"lib/store.ts": source})), [("lib/store.ts", 1)])

    def test_preferences_and_list_removal(self):
        for source in ("localStorage.setItem('locale', user.locale);\n",
                       "localStorage.setItem('selectedPlan', 'pro');\n"):
            with self.subTest(source):
                self.assertEqual(self.check({"lib/store.ts": source})["outcome"], "passed")
        listed = {"lib/store.ts": 'localStorage.setItem("acme:user", JSON.stringify(user));\n',
                  "lib/signout.ts": 'const KEYS = ["acme:user"];\nKEYS.forEach((k) => localStorage.removeItem(k));\n'}
        self.assertEqual(self.check(listed)["outcome"], "passed")

    def test_browser_storage(self):
        kept = 'localStorage.setItem("acme:user", JSON.stringify(user));\n'
        self.assertEqual(where(self.check({"lib/store.ts": kept})), [("lib/store.ts", 1)])
        removed = {"lib/store.ts": kept, "lib/signout.ts": 'localStorage.removeItem("acme:user");\n'}
        self.assertEqual(self.check(removed)["outcome"], "passed")
        cleared = {"lib/store.ts": kept, "lib/signout.ts": "localStorage.clear();\n"}
        self.assertEqual(self.check(cleared)["outcome"], "passed")
        for source in ('localStorage.setItem("theme", "dark");\n',
                       'localStorage.setItem("sb-session-token", token);\n'):
            with self.subTest(source):
                self.assertEqual(self.check({"lib/store.ts": source})["outcome"], "passed")

    def test_comments_and_tests_never_count(self):
        commented = '// localStorage.setItem("acme:user", JSON.stringify(user));\n'
        self.assertEqual(self.check({"lib/store.ts": commented})["outcome"], "passed")
        self.assertEqual(self.check({"tests/test_auth.py": VERIFY_PY})["outcome"], "passed")


class StorageTest(unittest.TestCase):
    """What is stored, compared with what is taken out: a list of keys to clear is read, not trusted for being there."""

    KEYS = ('export const VIEWS_KEY = "app_saved_views";\nexport const PROFILE_KEY = "app_profile";\n'
            'export const QUOTE_KEY = "app_quote_draft";\n')
    STORE = ('import { VIEWS_KEY, PROFILE_KEY, QUOTE_KEY } from "./keys";\n'
             "export const saveViews = (views) => localStorage.setItem(VIEWS_KEY, JSON.stringify(views));\n"
             "export const saveProfile = (profile) => localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));\n"
             "export const saveQuote = (quote) => localStorage.setItem(QUOTE_KEY, JSON.stringify(quote));\n")

    def found(self, files):
        with TempProject(files) as root:
            return run_check(auth_005, root)["findings"]

    def places(self, clean_up, store=None, keys=None):
        files = {"lib/keys.ts": keys or self.KEYS, "lib/store.ts": store or self.STORE, "lib/sign-out.ts": clean_up}
        return [(f["files"][0]["path"], f["files"][0]["line"], f["severity"]) for f in self.found(files)]

    def test_a_key_left_off_the_sign_out_list(self):
        head = 'import { VIEWS_KEY, PROFILE_KEY, QUOTE_KEY } from "./keys";\n'
        two = head + ("const CLEARED = [VIEWS_KEY, PROFILE_KEY];\nexport function signOut() {\n"
                      "  CLEARED.forEach((key) => localStorage.removeItem(key));\n}\n")
        self.assertEqual(self.places(two), [("lib/sign-out.ts", 2, "low")])
        found = self.found({"lib/keys.ts": self.KEYS, "lib/store.ts": self.STORE, "lib/sign-out.ts": two})[0]
        self.assertEqual(found["actually"], "lib/sign-out.ts clears localStorage at sign-out but leaves out QUOTE_KEY "
                                            "(app_quote_draft), which no code removes.")
        self.assertEqual(found["headline"], "Signing out leaves some of what your app stored")
        self.assertEqual([s["location"]["path"] for s in found["trace"] if s["kind"] == "missing"], ["lib/store.ts"])
        no_profile = two.replace("[VIEWS_KEY, PROFILE_KEY]", "[VIEWS_KEY, QUOTE_KEY]")
        self.assertEqual(self.places(no_profile), [("lib/store.ts", 3, "medium")], "account data is its own finding")
        actually = self.found({"lib/keys.ts": self.KEYS, "lib/store.ts": self.STORE, "lib/sign-out.ts": no_profile})[0]
        self.assertIn("though CLEARED clears other keys", actually["actually"])

    def test_lists_that_take_every_key_out(self):
        head = 'import { VIEWS_KEY, PROFILE_KEY, QUOTE_KEY } from "./keys";\n'
        loop = "export function signOut() {\n  %s\n}\n"
        cases = {
            "the whole list": head + "const ALL = [VIEWS_KEY, PROFILE_KEY, QUOTE_KEY] as const;\n" + loop
            % "for (const key of ALL) localStorage.removeItem(key);",
            "a list spread in another": head + "const OLD = [VIEWS_KEY];\nconst ALL = [...OLD, PROFILE_KEY, QUOTE_KEY];\n"
            + loop % "ALL.forEach((key) => window.localStorage.removeItem(key));",
            "a prefix": loop % ('Object.keys(localStorage).filter((k) => k.startsWith("app_"))'
                                ".forEach((k) => localStorage.removeItem(k));"),
            "a prefix in a loop": loop % ("for (let i = localStorage.length - 1; i >= 0; i--) {\n"
                                          '    const key = localStorage.key(i);\n    if (key?.startsWith("app_")) '
                                          "localStorage.removeItem(key);\n  }"),
            "a pattern": loop % ("for (const key of Object.keys(localStorage)) {\n"
                                 "    if (/^app_(saved|profile|quote)/.test(key)) localStorage.removeItem(key);\n  }"),
            "a list of prefixes": 'const PREFIXES = ["app_"];\n' + loop % (
                "Object.keys(localStorage).forEach((key) => {\n    if (PREFIXES.some((p) => key.startsWith(p))) "
                "localStorage.removeItem(key);\n  });"),
            "everything but some": 'const KEEP = ["theme"];\n' + loop % (
                "Object.keys(localStorage).forEach((key) => {\n    if (!KEEP.includes(key)) "
                "localStorage.removeItem(key);\n  });"),
            "clear": loop % "localStorage.clear();",
            "a list from elsewhere": 'import { KEYS } from "some-package";\n' + loop
            % "KEYS.forEach((key) => localStorage.removeItem(key));",
            "through a function given the list": head + (
                "const wipe = (keys: string[]) => keys.forEach((key) => localStorage.removeItem(key));\n"
                + loop % "wipe([VIEWS_KEY, PROFILE_KEY, QUOTE_KEY]);"),
            "a loop through a function given the key": head + (
                "const drop = (key: string) => localStorage.removeItem(key);\nconst dropSafely = (key) => { drop(key); };\n"
                "const ALL = [VIEWS_KEY, PROFILE_KEY, QUOTE_KEY];\n" + loop % "for (const key of ALL) dropSafely(key);"),
            "both storages in a loop": head + loop % (
                "[localStorage, sessionStorage].forEach((store) => [VIEWS_KEY, PROFILE_KEY, QUOTE_KEY]"
                ".forEach((key) => store.removeItem(key)));"),
        }
        for name, clean_up in cases.items():
            with self.subTest(name):
                self.assertEqual(self.places(clean_up), [])
        members = 'export const KEYS = { views: "app_saved_views", profile: "app_profile" };\n'
        store = ('import { KEYS } from "./keys";\nexport const save = (profile) => localStorage.setItem(KEYS.profile, '
                 "JSON.stringify(profile));\n")
        values = ('import { KEYS } from "./keys";\n' + loop
                  % "Object.values(KEYS).forEach((key) => localStorage.removeItem(key));")
        self.assertEqual(self.places(values, store, members), [])
        self.assertEqual(self.places("", store, members), [("lib/store.ts", 2, "medium")])

    def test_settings_of_the_device_may_stay(self):
        clean_up = ('const CLEARED = ["app_views", "app_recent"];\nexport function logout() {\n'
                    "  CLEARED.forEach((key) => localStorage.removeItem(key));\n}\n")
        for key in ("app_theme", "app_language", "app_tour_done", "user-sidebar-collapsed", "email-notice-answered",
                    "user-preferences", "sb-access-token"):
            with self.subTest(key):
                self.assertEqual(self.places(clean_up, "localStorage.setItem('%s', value);\n" % key), [])
        self.assertEqual(self.places(clean_up, "localStorage.setItem('app_draft', v);\n"), [("lib/sign-out.ts", 1, "low")])
        migrate = clean_up.replace("logout", "migrate").replace("CLEARED", "OLD")
        self.assertEqual(self.found({"lib/migrate.ts": migrate, "lib/store.ts": "localStorage.setItem('app_draft', v);\n"}),
                         [], "a loop that is no part of signing out promises nothing")

    def test_session_storage_and_functions_given_the_key(self):
        store = "export const keep = (profile) => sessionStorage.setItem('app_profile', JSON.stringify(profile));\n"
        self.assertEqual(self.places("", store), [("lib/store.ts", 1, "low")], "it goes when the tab closes")
        other = "export const signOut = () => localStorage.removeItem('app_profile');\n"
        self.assertEqual(self.places(other, store), [("lib/store.ts", 1, "low")],
                         "one storage's removal clears nothing in the other")
        flag = "sessionStorage.setItem('profile_loaded', '1');\n"
        listed = ("export function signOut() {\n  for (const key of ['app_views', 'app_recent']) "
                  "sessionStorage.removeItem(key);\n}\n")
        self.assertEqual(self.places("", flag), [], "a flag tells nobody anything")
        self.assertEqual(self.places(listed, flag), [("lib/sign-out.ts", 2, "low")], "but the next sign-in reads it")
        self.assertEqual(self.places("", "localStorage.setItem('subscriptionId', data.subscriptionId);\n"), [])
        wrapper = ("export const store = {\n  save(key, value) {\n    localStorage.setItem(key, JSON.stringify(value));\n"
                   "  },\n  drop(key) {\n    localStorage.removeItem(key);\n  },\n};\n")
        use = 'import { store } from "./keys";\nexport const keep = (user) => store.save("app_user", user);\n'
        self.assertEqual(self.places("", use, wrapper), [("lib/store.ts", 2, "medium")])
        drop = 'import { store } from "./keys";\nexport const signOut = () => store.drop("app_user");\n'
        self.assertEqual(self.places(drop, use, wrapper), [])

    def test_keys_built_at_run_time(self):
        store = "export const save = (id, profile) => localStorage.setItem(`${id}-profile`, JSON.stringify(profile));\n"
        self.assertEqual(self.places("", store), [("lib/store.ts", 1, "medium")])
        cases = {
            "the same shape": ("export const signOut = (user) => localStorage.removeItem(`${user}-profile`);\n", 0),
            "in a name with two arms": ("export function signOut(id) {\n  const key = id ? `${id}-profile` : 'profile';\n"
                                        "  localStorage.removeItem(key);\n}\n", 0),
            "another shape": ("export const signOut = (id) => localStorage.removeItem(`${id}-draft`);\n", 1),
            "a key nothing is known of": ("export const signOut = () => localStorage.removeItem(currentKey());\n", 0),
        }
        for name, (clean_up, left) in cases.items():
            with self.subTest(name):
                self.assertEqual(len(self.places(clean_up, store)), left)
        found = self.found({"lib/store.ts": store})[0]
        self.assertIn('keeps "*-profile" in localStorage', found["actually"])

    def test_removals_that_are_not_the_apps(self):
        """A test that clears the storage, a storage adapter a library calls with its own keys, and a minified library
        clear none of the app's keys."""
        store = "export const save = (profile) => localStorage.setItem('app_profile', JSON.stringify(profile));\n"
        others = {
            "src/table.clienttest.tsx": "beforeEach(() => window.localStorage.clear());\n",
            "vitest.setup.ts": "beforeEach(() => localStorage.clear());\n",
            "lib/persist.ts": "export const persister = create({ storage: { getItem: (k) => localStorage.getItem(k), "
                              "removeItem: (k: string) => localStorage.removeItem(k) } });\n",
            "lib/adapter.ts": "export const adapter = {\n  removeItem(key) {\n    localStorage.removeItem(key);\n  },\n};\n",
            "public/vendor/grid.min.js": "!function(){window.localStorage.removeItem(key)}();\n",
        }
        for path, source in others.items():
            with self.subTest(path):
                self.assertEqual([f["files"][0]["path"] for f in self.found({"lib/store.ts": store, path: source})],
                                 ["lib/store.ts"])

    def test_maps_kept_by_user_id(self):
        source = ("export function remember(user, names) {\n"
                  "  localStorage.setItem('app_greetings', JSON.stringify({ ...names, [user.id]: { nick: names.nick } }));\n}\n")
        self.assertEqual(self.places("", source), [("lib/store.ts", 2, "medium")])
        held = ("export function remember(userId, nick, seenBy) {\n  seenBy[userId] = nick;\n"
                "  localStorage.setItem('app_greetings', JSON.stringify(seenBy));\n}\n")
        self.assertEqual(self.places("", held), [("lib/store.ts", 3, "medium")])
        by_item = source.replace("user.id", "item.id")
        self.assertEqual(self.places("", by_item), [])

    PENDING = ("export function begin(email) {\n"
               "  localStorage.setItem('app_pending', JSON.stringify({ email, ts: Date.now() }));\n}\n"
               "export function done() {\n  localStorage.removeItem('app_pending');\n}\n"
               "export function pending() {\n  const saved = JSON.parse(localStorage.getItem('app_pending') ?? 'null');\n"
               "  %s\n  return saved;\n}\n")

    def test_expired_values_that_stay(self):
        cases = {
            "an age": "if (Date.now() - saved.ts > HOUR) return null;",
            "an age in a name": "const age = Date.now() - saved.ts; if (age > HOUR) { return null; }",
            "an expiry": "if (!saved || saved.expiresAt < Date.now()) return null;",
            "a helper that says so": "if (isExpired(saved)) return null;",
        }
        for name, test in cases.items():
            with self.subTest(name):
                self.assertEqual(self.places("", self.PENDING % test), [("lib/store.ts", 9, "low")])
        fresh = self.PENDING.replace("  %s\n  return saved;", "  if (saved.expiresAt > Date.now()) return saved;\n  return null;")
        self.assertEqual(self.places("", fresh), [("lib/store.ts", 9, "low")])

    def test_expired_values_that_go_or_do_not_matter(self):
        cases = {
            "removed first": "if (Date.now() - saved.ts > HOUR) { localStorage.removeItem('app_pending'); return null; }",
            "removed by a function": "if (Date.now() - saved.ts > HOUR) { done(); return null; }",
            "a clock set back": "if (Date.now() < saved.ts) return null;",
            "a clock set back, by its age": "if (Date.now() - saved.ts < 0) return null;",
            "no time limit": "if (!saved) return null;",
            "refreshed, not left": "if (Date.now() - saved.ts > HOUR) refresh();",
        }
        for name, test in cases.items():
            with self.subTest(name):
                self.assertEqual(self.places("", self.PENDING % test), [])
        prices = self.PENDING.replace("email, ts", "rates, ts") % "if (Date.now() - saved.ts > HOUR) return null;"
        self.assertEqual(self.places("", prices), [], "nothing personal in it")


if __name__ == "__main__":
    unittest.main()
