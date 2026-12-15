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


if __name__ == "__main__":
    unittest.main()
