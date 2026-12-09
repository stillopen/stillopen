"""hunt.py pivot and hunt.py search."""
import io
import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
import hunt
from lib import hunt_commands, jsonio

SECRET = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"


def run(argv):
    out = io.StringIO()
    return hunt.main(argv, out), out.getvalue()


class PivotTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="stillopen-pivot-")
        result = {"hits": [
            {"level": "high", "group": {"client_ip": "203.0.113.5"}, "events": [{"fields": {"user_agent": "curl/8"}}]},
            {"level": "high", "group": {}, "events": [{"fields": {"client_ip": "203.0.113.5", "email": "a@example.com"}}]},
            {"level": "low", "group": {}, "events": [{"fields": {"c-ip": "198.51.100.1", "cs-host": "app.example"}}]},
            {"level": "critical", "group": {}, "events": [{"fields": {"customer": "cus_9", "c-ip": "198.51.100.1"}}]},
        ]}
        cls.path = os.path.join(cls.root, "hunt.json")
        jsonio.dump(result, cls.path)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_lists(self):
        lists = hunt_commands.pivot(jsonio.load(self.path))
        self.assertEqual([(e["value"], e["hits"], e["level"]) for e in lists["address"]],
                         [("198.51.100.1", 2, "critical"), ("203.0.113.5", 2, "high")])
        self.assertEqual([e["value"] for e in lists["host"]], ["app.example"])
        high = hunt_commands.pivot(jsonio.load(self.path), "high")
        self.assertEqual([(e["value"], e["hits"]) for e in high["address"]], [("203.0.113.5", 2), ("198.51.100.1", 1)])
        self.assertEqual(high["host"], [], "the low hit is left out")

    def test_files(self):
        out = os.path.join(self.root, "pivot")
        code, text = run(["pivot", self.path, "--out", out, "--json", os.path.join(self.root, "p.json")])
        self.assertEqual(code, 0)
        self.assertIn("Addresses (2)", text)
        with open(os.path.join(out, "pivot-address.txt"), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "198.51.100.1\n203.0.113.5\n")
        with open(os.path.join(out, "pivot-customer.txt"), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "cus_9\n")
        with open(os.path.join(out, ".gitignore"), encoding="utf-8") as handle:
            self.assertIn("*", handle.read())
        self.assertEqual(jsonio.load(os.path.join(self.root, "p.json"))["min_level"], "low")
        self.assertEqual(run(["pivot", self.path, "--min-level", "critical"])[0], 0)

    def test_bad_input(self):
        self.assertEqual(run(["pivot", os.path.join(self.root, "missing.json")])[0], 1)


class SearchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="stillopen-search-")
        os.makedirs(os.path.join(cls.root, "webserver"))
        with open(os.path.join(cls.root, "webserver", "access.log"), "w", encoding="utf-8", newline="\n") as handle:
            for n, (path, status) in enumerate([("/login", 200), ("/search?q=UNION+SELECT+1", 200),
                                                ("/admin", 404), ("/pay?key=" + SECRET, 200), ("/Login", 401)]):
                handle.write('198.51.100.%d - - [02/Dec/2026:10:00:%02d +0000] "GET %s HTTP/1.1" %d 5 "-" "x"\n'
                             % (n + 1, n, path, status))
        os.makedirs(os.path.join(cls.root, "app"))
        with open(os.path.join(cls.root, "app", "api.jsonl"), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps({"time": "2026-12-02T11:00:00Z", "event": "export", "roles": ["admin", "pro"]})
                         + "\n")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def found(self, *argv):
        code, text = run(["search", self.root] + list(argv) + ["--json", os.path.join(self.root, "s.json")])
        self.assertEqual(code, 0, text)
        return jsonio.load(os.path.join(self.root, "s.json"))["records"]

    def test_keywords_all_appear_in_any_case(self):
        self.assertEqual(len(self.found("--keyword", "LOGIN")), 2)
        self.assertEqual(len(self.found("--keyword", "login", "--keyword", "401")), 1)

    def test_regex(self):
        self.assertEqual(len(self.found("--regex", r"union\+select")), 0, "case counts unless asked")
        self.assertEqual(len(self.found("--regex", r"union\+select", "--ignore-case")), 1)

    def test_fields_as_a_rule_compares_them(self):
        self.assertEqual([r["fields"]["c-ip"] for r in self.found("--field", "c-ip=198.51.100.[3]")], [],
                         "no character classes, only * and ?")
        self.assertEqual(len(self.found("--field", "sc-status=40*")), 2)
        self.assertEqual(len(self.found("--field", "cs-uri-stem=/LOGIN")), 2, "any case")
        self.assertEqual(len(self.found("--field", "roles=PRO")), 1, "any item of a list")
        self.assertEqual(len(self.found("--field", "sc-status=40*", "--keyword", "admin")), 1, "all must hold")

    def test_secrets_are_redacted(self):
        records = self.found("--keyword", "pay")
        self.assertEqual(len(records), 1)
        self.assertFalse(SECRET in json.dumps(records), "the key is redacted")

    def test_the_limit_and_the_files(self):
        out = os.path.join(self.root, "out")
        code, text = run(["search", self.root, "--keyword", "GET", "--limit", "2", "--out", out])
        self.assertEqual(code, 0)
        self.assertIn("2 records, stopped at the limit of 2", text)
        with open(os.path.join(out, "search.csv"), encoding="utf-8") as handle:
            self.assertEqual(handle.readline().strip(), "time,source,summary,ref")
        with open(os.path.join(out, "search.jsonl"), encoding="utf-8") as handle:
            self.assertEqual(len(handle.read().splitlines()), 2)
        self.assertTrue(os.path.isfile(os.path.join(out, ".gitignore")))

    def test_mistakes(self):
        self.assertEqual(run(["search", self.root]), (1, "Search needs --keyword, --regex or --field.\n"))
        self.assertEqual(run(["search", self.root, "--regex", "("])[0], 1)
        code, text = run(["search", self.root, "--field", "no-equals"])
        self.assertEqual(code, 1)
        self.assertIn("NAME=VALUE", text)


class MistakesTest(unittest.TestCase):
    """Bad input is a message and exit code 1, never a traceback; log text cannot steer the terminal."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="stillopen-mistakes-")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, name, text):
        path = os.path.join(self.root, name)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        return path

    def test_rules_with_a_bad_config(self):
        code, text = run(["rules", "--config", self.write("bad.json", "{not json")])
        self.assertEqual(code, 1)
        self.assertTrue(text.startswith("Rules failed: "), text)

    def test_pivot_on_what_is_not_a_hunt(self):
        for content in ("[]", '"x"', '{"hits": null}', "{}"):
            code, text = run(["pivot", self.write("h.json", content)])
            self.assertEqual(code, 1, content)
            self.assertIn("is not a hunt.json", text)
        odd = {"hits": [None, "x", {"level": "severe"}, {"group": [1]}, {"level": "high", "group": [1], "events": "x"},
                        {"level": "high", "group": {"client_ip": "203.0.113.1"}, "events": [None, {"fields": "x"}]}]}
        code, text = run(["pivot", self.write("odd.json", json.dumps(odd))])
        self.assertEqual(code, 0, text)
        self.assertIn("203.0.113.1", text)

    def test_limits(self):
        self.write("a.log", '198.51.100.1 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"\n')
        code, text = run(["search", self.root, "--source", "webserver=a.log", "--keyword", "GET", "--limit", "0"])
        self.assertEqual((code, text), (1, "Search needs a --limit of 1 or more.\n"))

    def test_keywords_fold_case_as_rules_do(self):
        os.makedirs(os.path.join(self.root, "app"))
        self.write("app/a.jsonl", json.dumps({"time": "2026-12-02T10:00:00Z", "event": "STRASSE"}) + "\n" +
                   json.dumps({"time": "2026-12-02T10:00:01Z", "event": "x", "_texts": {"event": [1]}, "user": "alice"})
                   + "\n")
        out = os.path.join(self.root, "s.json")
        self.assertEqual(run(["search", self.root, "--keyword", "stra" + chr(0xdf) + "e", "--json", out])[0], 0)
        self.assertEqual(len(jsonio.load(out)["records"]), 1)
        self.assertEqual(run(["search", self.root, "--field", "user=alice", "--json", out])[0], 0)
        self.assertEqual(len(jsonio.load(out)["records"]), 1, "a record's own _texts key does not hide it")

    def test_no_escape_reaches_the_terminal(self):
        os.makedirs(os.path.join(self.root, "webserver"))
        self.write("webserver/a.log", '198.51.100.1 - - [02/Dec/2026:10:00:00 +0000] "GET /' + chr(27) +
                   '[2J HTTP/1.1" 200 5 "-" "x"\n')
        code, text = run(["search", self.root, "--keyword", "GET"])
        self.assertEqual(code, 0)
        self.assertNotIn(chr(27), text)
        hunt_json = self.write("h.json", json.dumps({"hits": [{"level": "high", "group": {
            "client_ip": "1" + chr(27) + "]0;x" + chr(7)}, "events": []}]}))
        code, text = run(["pivot", hunt_json])
        self.assertEqual(code, 0)
        self.assertFalse(set(text) & {chr(27), chr(7)})


if __name__ == "__main__":
    unittest.main()
