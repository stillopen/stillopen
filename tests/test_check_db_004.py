import datetime
import unittest

import _path  # noqa: F401
from checks import db_004
from fixtures import TempProject, demo_app, run_check, specs, where
from lib import context

RULES = "firestore.rules"
TODAY = datetime.date(2026, 12, 4)


def firestore(body):
    return ("rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n%s"
            "  }\n}\n" % body)


def check(files, today=TODAY):
    with TempProject(files) as root:
        return db_004.run(context.Context(root), specs()["DB-004"], today=today)


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(db_004, demo_app("vulnerable"))
        self.assertEqual(where(result), [("firebase/firestore.rules", 7)])
        self.assertEqual(result["findings"][0]["actually"],
                         "firebase/firestore.rules: allow write on /databases/{database}/documents/{document=**} "
                         "only checks that the caller is signed in.")

    def test_fixed_app(self):
        self.assertEqual(run_check(db_004, demo_app("fixed"))["outcome"], "passed")


class FirestoreTest(unittest.TestCase):
    def test_open_and_signed_in_rules(self):
        cases = {
            "open_root": "    match /{document=**} {\n      allow read, write: if true;\n    }\n",
            "no_condition": "    match /notes/{id} {\n      allow write;\n    }\n",
            "test_mode": "    match /{document=**} {\n      allow read, write: if request.time < "
                         "timestamp.date(2027, 1, 3);\n    }\n",
            "open_read_root": "    match /{document=**} {\n      allow read: if true;\n    }\n",
            "signed_in_update": "    match /profiles/{id} {\n      allow update: if request.auth != null;\n    }\n",
            "helper": "    function signedIn() { return request.auth != null; }\n"
                      "    match /orders/{id} {\n      allow write: if signedIn();\n    }\n",
            "signed_in_root_read": "    match /{document=**} {\n      allow read: if (request.auth != null);\n    }\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(check({RULES: firestore(body)})["outcome"], "failed")

    def test_ordinary_rules_pass(self):
        cases = {
            "owner": "    match /profiles/{uid} {\n      allow read, write: if request.auth != null && "
                     "request.auth.uid == uid;\n    }\n",
            "public_posts": "    match /posts/{id} {\n      allow read: if true;\n      allow create: if "
                            "request.auth != null;\n    }\n",
            "expired_test_mode": "    match /{document=**} {\n      allow read, write: if request.time < "
                                 "timestamp.date(2026, 1, 3);\n    }\n",
            "commented": "    // match /{document=**} { allow read, write: if true; }\n"
                         "    match /a/{id} {\n      allow read: if false;\n    }\n",
            "string": "    match /a/{id} {\n      allow read: if resource.data.note == 'allow write: if true;';\n    }\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(check({RULES: firestore(body)})["outcome"], "passed")

    def test_storage_and_firebase_json_paths(self):
        storage = ("rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n"
                   "    match /{allPaths=**} {\n      allow read, write: if request.auth != null;\n    }\n  }\n}\n")
        files = {"firebase.json": '{"storage": {"rules": "config/storage-rules.txt"}}',
                 "config/storage-rules.txt": storage}
        self.assertEqual(where(check(files)), [("config/storage-rules.txt", 5)])
        self.assertEqual(where(check({"storage.rules": storage})), [("storage.rules", 5)])

    def test_what_it_cannot_read(self):
        self.assertEqual(check({RULES: "service cloud.firestore {\n  match /x {\n"})["outcome"], "could_not_check")
        self.assertEqual(check({"a.ts": ""})["outcome"], "not_applicable")


class RealtimeDatabaseTest(unittest.TestCase):
    def test_rules(self):
        open_root = '{\n  "rules": {\n    ".read": true,\n    ".write": true\n  }\n}\n'
        result = check({"database.rules.json": open_root})
        self.assertEqual(where(result), [("database.rules.json", 3), ("database.rules.json", 4)])
        signed_in = '{\n  "rules": {\n    "orders": {\n      ".write": "auth != null"\n    }\n  }\n}\n'
        self.assertEqual(where(check({"database.rules.json": signed_in})), [("database.rules.json", 4)])
        fine = ('{\n  "rules": {\n    "public": { ".read": true },\n    "users": {\n      "$uid": {\n'
                '        ".write": "auth != null && auth.uid == $uid"\n      }\n    }\n  }\n}\n')
        self.assertEqual(check({"database.rules.json": fine})["outcome"], "passed")
        self.assertEqual(check({"database.rules.json": "{ not json"})["outcome"], "could_not_check")

    def test_the_docs_shapes(self):
        strict = '{\n  "rules": {\n    ".read": false,\n    ".write": "auth.uid !== null"\n  }\n}\n'
        self.assertEqual(where(check({"database.rules.json": strict})), [("database.rules.json", 4)])
        commented = ('{\n  // Test mode: open to everyone\n  "rules": {\n    /* lock this down */\n'
                     '    ".read": true,\n    ".write": true\n  }\n}\n')
        self.assertEqual(where(check({"database.rules.json": commented})),
                         [("database.rules.json", 5), ("database.rules.json", 6)])

    def test_odd_json_does_not_raise(self):
        for text in ('{"rules": {"x": [1, 2]}}', '{"rules": {"x": [[1, 2]]}}', "[1]", '{"rules": [1]}', "null"):
            with self.subTest(text):
                self.assertIn(check({"database.rules.json": text})["outcome"], ("passed", "could_not_check"))


class DocsShapesTest(unittest.TestCase):
    def test_rules_without_semicolons(self):
        bare = firestore("    match /{document=**} {\n      allow read, write: if true\n    }\n")
        self.assertEqual(where(check({RULES: bare})), [(RULES, 5)])
        signed_in = firestore("    match /{document=**} {\n      allow read, write: if request.auth != null\n    }\n")
        self.assertEqual(check({RULES: signed_in})["outcome"], "failed")
        owner_then_open = firestore(
            "    match /users/{uid} {\n      allow read, update, delete: if request.auth != null && "
            "request.auth.uid == uid\n      allow create: if request.auth != null\n    }\n"
            "    match /{document=**} {\n      allow read, write: if true;\n    }\n")
        self.assertEqual(where(check({RULES: owner_then_open})), [(RULES, 9)])
        multi_line = firestore("    match /orders/{id} {\n      allow update: if request.auth != null\n"
                               "        && request.auth.uid == resource.data.owner\n    }\n")
        self.assertEqual(check({RULES: multi_line})["outcome"], "passed")

    def test_one_path_and_relative_config_paths(self):
        one_path = ("rules_version = '2';\nservice cloud.firestore {\n"
                    "  match /databases/{database}/documents/{document=**} {\n    allow read: if true;\n  }\n}\n")
        self.assertEqual(where(check({RULES: one_path})), [(RULES, 4)])
        storage = ("rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n"
                   "    match /{allPaths=**} {\n      allow read, write;\n    }\n  }\n}\n")
        files = {"firebase.json": '{"storage": {"rules": "./rules/app-storage.rules"}}',
                 "rules/app-storage.rules": storage}
        self.assertEqual(where(check(files)), [("rules/app-storage.rules", 5)])


if __name__ == "__main__":
    unittest.main()
