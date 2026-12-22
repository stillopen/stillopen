import unittest

import _path  # noqa: F401
from checks import nat_001
from fixtures import TempProject, demo_app, run_check

CLIENT = ('import AsyncStorage from "@react-native-async-storage/async-storage";\nimport { createClient } from "@supabase/supabase-js";\n'
          'export const supabase = createClient(url, key, {\n  auth: { storage: %s, persistSession: true },\n});\n')


class DemoTest(unittest.TestCase):
    def test_vulnerable_app(self):
        found = run_check(nat_001, demo_app("vulnerable"))["findings"]
        self.assertEqual([(f["files"][0]["path"], f["files"][0]["line"], f["severity"]) for f in found], [("mobile/src/supabase.ts", 12, "medium")])
        self.assertEqual(found[0]["actually"], "mobile/src/supabase.ts keeps the session in Preferences, which is not encrypted.")

    def test_fixed_app(self):
        self.assertEqual(run_check(nat_001, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def said(self, files):
        with TempProject(files) as root:
            return [(f["files"][0]["path"], f["files"][0]["line"], f["actually"]) for f in run_check(nat_001, root)["findings"]]

    def test_auth_clients(self):
        self.assertEqual(self.said({"lib/supabase.ts": CLIENT % "AsyncStorage"}),
                         [("lib/supabase.ts", 4, "lib/supabase.ts keeps the session in AsyncStorage, which is not encrypted.")])
        firebase = ('import AsyncStorage from "@react-native-async-storage/async-storage";\n'
                    "export const auth = initializeAuth(app, { persistence: getReactNativePersistence(AsyncStorage) });\n")
        self.assertEqual([item[1] for item in self.said({"lib/firebase.ts": firebase})], [2])
        mmkv = ('import { MMKV } from "react-native-mmkv";\nconst store = new MMKV();\n'
                "const adapter = { getItem: (k) => store.getString(k), setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) };\n"
                "export const supabase = createClient(url, key, { auth: { storage: adapter } });\n")
        self.assertEqual([item[1] for item in self.said({"lib/supabase.ts": mmkv})], [4])

    def test_writes_of_secrets(self):
        cases = ('await AsyncStorage.setItem("refresh_token", session.refresh_token);\n',
                 "await AsyncStorage.setItem(TOKEN_KEY, value);\n",
                 'await Preferences.set({ key: "session", value: JSON.stringify(session) });\n')
        for line in cases:
            with self.subTest(line):
                source = ('import AsyncStorage from "@react-native-async-storage/async-storage";\n'
                          'import { Preferences } from "@capacitor/preferences";\n' + line)
                self.assertEqual([item[1] for item in self.said({"lib/a.ts": source})], [3])

    def test_native_code(self):
        cases = {"lib/auth.dart": "import 'package:shared_preferences/shared_preferences.dart';\nawait prefs.setString('access_token', token);\n",
                 "ios/App/Auth.swift": 'UserDefaults.standard.set(token, forKey: "authToken")\n',
                 "android/Auth.kt": 'val prefs = context.getSharedPreferences("app", 0)\nprefs.edit().putString("refresh_token", token).apply()\n'}
        for path, source in cases.items():
            with self.subTest(path):
                self.assertEqual(len(self.said({path: source})), 1)
        encrypted = 'val prefs = EncryptedSharedPreferences.create(context, "app", key, a, b)\nprefs.edit().putString("refresh_token", token).apply()\n'
        self.assertEqual(self.said({"android/Auth.kt": encrypted}), [])
        self.assertEqual(self.said({"ios/App/Settings.swift": 'UserDefaults.standard.set(true, forKey: "hasSeenTour")\n'}), [])

    def test_left_alone(self):
        secure = ('import * as SecureStore from "expo-secure-store";\nconst secure = { getItem: SecureStore.getItemAsync, '
                  'setItem: SecureStore.setItemAsync, removeItem: SecureStore.deleteItemAsync };\n'
                  "export const supabase = createClient(url, key, { auth: { storage: secure } });\n")
        cases = {
            "secure storage": {"lib/supabase.ts": secure},
            "a setting": {"lib/a.ts": 'import AsyncStorage from "@react-native-async-storage/async-storage";\n'
                                      'await AsyncStorage.setItem("theme", "dark");\nawait AsyncStorage.setItem("tokenExpiresAt", String(at));\n'},
            "an MMKV store with a key": {"lib/a.ts": 'import { MMKV } from "react-native-mmkv";\nconst store = new MMKV({ id: "s", encryptionKey: key });\n'
                                                     "store.set('refresh_token', token);\n"},
            "a storage not for auth": {"lib/a.ts": (CLIENT % "AsyncStorage").replace("auth: {", "cache: {").replace("createClient", "makeCache")},
            "a test": {"lib/supabase.test.ts": CLIENT % "AsyncStorage"},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.said(files), [])


if __name__ == "__main__":
    unittest.main()
