"""hunt.py metrics and hunt.py logins, on small logs whose counts are known."""
import io
import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from _path import DEMO
import hunt
from hunt_helpers import user_rules
from lib import hunt_commands, jsonio


def auth(time, path, status, ip, action=None, actor=None, grant=None):
    query = "?grant_type=%s" % grant if grant else ""
    message = {"method": "POST", "path": path + query, "remote_addr": ip, "status": status}
    if action:
        message["auth_event"] = {"action": action, "actor_username": actor}
    return {"type": "log-entry", "data": {"timestamp": time, "event_message": json.dumps(message)}}


class Logs:
    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="stillopen-metrics-")
        self.write("supabase-auth/auth.jsonl", [
            auth("2026-12-02T10:00:00Z", "/token", 400, "203.0.113.5", grant="password"),
            auth("2026-12-02T10:00:01Z", "/token", 400, "203.0.113.5", grant="password"),
            auth("2026-12-02T10:00:02Z", "/token", 200, "203.0.113.5", "login", "=a@example.com", "password"),
            auth("2026-12-02T11:00:00Z", "/token", 200, "198.51.100.1", "login", "b@example.com", "pkce"),
            auth("2026-12-02T11:30:00Z", "/token", 200, "198.51.100.1", "token_refreshed", "b@example.com",
                 "refresh_token"),
            auth("2026-12-03T09:00:00Z", "", None, "198.51.100.2", "login", "b@example.com"),
            auth("2026-12-03T09:10:00Z", "/token", 429, "198.51.100.9", grant="password"),
            auth("2026-12-03T09:20:00Z", "/verify", 200, "198.51.100.3", "login", "c@example.com"),
        ])
        lines = ['198.51.100.%d - - [02/Dec/2026:10:00:%02d +0000] "%s /p HTTP/1.1" %d 5 "-" "x"' % (n, n, method,
                                                                                                       status)
                 for n, (method, status) in enumerate([("GET", 200), ("GET", 404), ("POST", 200), ("GET", 503)])]
        self.write("webserver/access.log", lines, text=True)

    def write(self, rel, records, text=False):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            for record in records:
                handle.write((record if text else json.dumps(record)) + "\n")

    def remove(self):
        shutil.rmtree(self.root, ignore_errors=True)


def run(argv):
    out = io.StringIO()
    return hunt.main(argv, out), out.getvalue()


class LoginsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.logs = Logs()

    @classmethod
    def tearDownClass(cls):
        cls.logs.remove()

    def test_sign_ins(self):
        code, text = run(["logins", self.logs.root, "--json", os.path.join(self.logs.root, "l.json")])
        self.assertEqual(code, 0, text)
        data = jsonio.load(os.path.join(self.logs.root, "l.json"))
        accounts = {e["account"]: e for e in data["accounts"]}
        self.assertEqual(sorted(accounts), ["=a@example.com", "b@example.com"],
                         "a refresh and a /verify link are not sign-ins")
        self.assertEqual((accounts["b@example.com"]["worked"], accounts["b@example.com"]["addresses"]),
                         (2, ["198.51.100.1", "198.51.100.2"]), "pkce and a login event on its own both count")
        addresses = {e["address"]: e for e in data["addresses"]}
        five = addresses["203.0.113.5"]
        self.assertEqual((five["worked"], five["refused"], five["accounts"]), (1, 2, ["=a@example.com"]))
        self.assertEqual(addresses["198.51.100.9"]["refused"], 1, "a 429 is a refusal")
        self.assertEqual(data["addresses"][0]["address"], "203.0.113.5", "the most refused first")
        self.assertIn("Sign-ins by address", text)

    def test_csv_files_and_their_formula_quote(self):
        out = os.path.join(self.logs.root, "csv")
        self.assertEqual(run(["logins", self.logs.root, "--out", out])[0], 0)
        with open(os.path.join(out, "logins-by-account.csv"), encoding="utf-8") as handle:
            text = handle.read()
        self.assertTrue(text.startswith("account,worked,addresses,first,last\n"))
        self.assertIn("'=a@example.com,1,203.0.113.5,", text)
        self.assertTrue(os.path.isfile(os.path.join(out, "logins-by-address.csv")))

    def test_the_window(self):
        code, _text = run(["logins", self.logs.root, "--from", "2026-12-03", "--json",
                           os.path.join(self.logs.root, "w.json")])
        data = jsonio.load(os.path.join(self.logs.root, "w.json"))
        self.assertEqual(code, 0)
        self.assertEqual([e["account"] for e in data["accounts"]], ["b@example.com"])

    def test_no_sign_ins(self):
        empty = tempfile.mkdtemp(prefix="stillopen-metrics-empty-")
        try:
            os.makedirs(os.path.join(empty, "webserver"))
            with open(os.path.join(empty, "webserver", "a.log"), "w", encoding="utf-8") as handle:
                handle.write('198.51.100.1 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"\n')
            self.assertEqual(run(["logins", empty]), (0, "No Supabase sign-ins in these logs.\n"))
        finally:
            shutil.rmtree(empty, ignore_errors=True)
        self.assertEqual(run(["logins", os.path.join(empty, "gone")])[0], 1)


class MetricsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.logs = Logs()
        code, cls.text = run(["metrics", cls.logs.root, "--json", os.path.join(cls.logs.root, "m.json"),
                              "--config", os.path.join(DEMO, "hunt.config.json")])
        assert code == 0, cls.text
        cls.data = {e["source"]: e for e in jsonio.load(os.path.join(cls.logs.root, "m.json"))["sources"]}

    @classmethod
    def tearDownClass(cls):
        cls.logs.remove()

    def test_counts_kinds_and_days(self):
        auth_ = self.data["supabase-auth"]
        self.assertEqual(auth_["events"], 8)
        self.assertEqual({k["kind"]: k["events"] for k in auth_["kinds"]},
                         {"login": 4, "/token": 3, "token_refreshed": 1})
        self.assertEqual([(d["day"], d["events"]) for d in auth_["days"]], [("2026-12-02", 5), ("2026-12-03", 3)])
        web = self.data["webserver"]
        self.assertEqual({k["kind"]: k["events"] for k in web["kinds"]},
                         {"GET 2xx": 1, "GET 4xx": 1, "POST 2xx": 1, "GET 5xx": 1})
        self.assertEqual(sorted(self.data), ["supabase-auth", "webserver"])

    def test_field_coverage(self):
        coverage = {c["field"]: c for c in self.data["supabase-auth"]["coverage"]}
        self.assertEqual(coverage["status"]["events"], 7, "one login event carried no status")
        self.assertTrue(coverage["client_ip"]["rules_read_it"], "correlations group by it")
        self.assertEqual(coverage["redirect_host"]["percent"], 0.0)
        self.assertTrue(coverage["redirect_host"]["rules_read_it"], "AUTH-002 reads it, with the demo's config")
        self.assertIn("redirect_host", self.data["supabase-auth"]["never_seen"])
        self.assertNotIn("client_ip", self.data["supabase-auth"]["never_seen"])
        self.assertIn("Rules read these fields, which no event carried", self.text)

    def test_a_missing_folder(self):
        code, text = run(["metrics", os.path.join(self.logs.root, "gone")])
        self.assertEqual(code, 1)
        self.assertIn("No logs at", text)

    def test_the_sign_in_rule(self):
        self.assertIsNone(hunt_commands.sign_in({"_source": "webserver", "path": "/token"}))
        self.assertEqual(hunt_commands.sign_in({"_source": "supabase-auth", "path": "/token", "grant_type": "id_token",
                                                "status": 200}), ("worked", "request"))
        self.assertIsNone(hunt_commands.sign_in({"_source": "supabase-auth", "path": "/token",
                                                 "grant_type": "password", "status": 302}))
        self.assertEqual(hunt_commands.sign_in({"_source": "supabase-auth", "path": "/token", "action": "login"}),
                         ("worked", "request"), "a login on the token path with no grant")
        self.assertIsNone(hunt_commands.sign_in({"_source": "supabase-auth", "path": "/token",
                                                 "grant_type": "refresh_token", "action": "login", "status": 200}))
        self.assertEqual(hunt_commands.sign_in({"_source": "supabase-auth", "action": "login"}), ("worked", "audit"))


class FieldsReadTest(unittest.TestCase):
    def test_a_correlation_reads_its_group_by_and_count_fields(self):
        """metrics names the fields the rules read: a correlation's group-by and value_count field too, which no
        detection may test, so logs that never had them say so."""
        rules = "\n".join([
            "title: failed", "name: failed", "logsource:", "    product: webapp", "detection:", "    selection:",
            "        event: login_failed", "    condition: selection", "---",
            "title: many accounts", "correlation:", "    type: value_count", "    rules: failed",
            "    group-by: tenant", "    timespan: 10m", "    condition:", "        field: account", "        gte: 3", ""])
        ruleset = user_rules({"r.yml": rules})
        self.assertEqual([rule.status for rule in ruleset.rules], ["ready", "ready"])
        self.assertEqual(hunt_commands._fields_read(ruleset)["app"], {"event", "tenant", "account"})


def ev(time, path=None, status=None, ip=None, action=None, actor=None, grant=None):
    event = {"_source": "supabase-auth", "_time": time, "path": path, "status": status, "client_ip": ip,
             "action": action, "actor_username": actor, "grant_type": grant}
    return {k: v for k, v in event.items() if v is not None}


class OneSignInTwiceTest(unittest.TestCase):
    """Supabase may log one sign-in as a token request and again as an audit entry."""

    def counts(self, events):
        by_account, by_address = hunt_commands.logins(events)
        return ({e["account"]: e["worked"] for e in by_account},
                {e["address"]: (e["worked"], e["refused"], e["accounts"]) for e in by_address})

    def test_a_request_and_its_audit_entry_are_one_sign_in(self):
        named = [ev(100.0, "/token", 200, "198.51.100.1", "login", "a@example.com", "password"),
                 ev(101.5, None, None, "198.51.100.1", "login", "a@example.com")]
        self.assertEqual(self.counts(named), ({"a@example.com": 1}, {"198.51.100.1": (1, 0, ["a@example.com"])}))
        unnamed = [ev(101.0, None, None, "198.51.100.1", "login", "a@example.com"),
                   ev(100.0, "/token", 200, "198.51.100.1", grant="password")]
        self.assertEqual(self.counts(unnamed), ({"a@example.com": 1}, {"198.51.100.1": (1, 0, ["a@example.com"])}),
                         "in any order; the audit entry names the account the request did not")

    def test_sign_ins_apart_count_apart(self):
        apart = [ev(100.0, "/token", 200, "198.51.100.1", "login", "a@example.com", "password"),
                 ev(110.0, None, None, "198.51.100.1", "login", "a@example.com"),
                 ev(100.5, None, None, "198.51.100.2", "login", "a@example.com"),
                 ev(100.8, None, None, "198.51.100.1", "login", "b@example.com")]
        accounts, addresses = self.counts(apart)
        self.assertEqual(accounts, {"a@example.com": 3, "b@example.com": 1},
                         "ten seconds later, another address, another account: each its own sign-in")
        self.assertEqual(addresses["198.51.100.1"], (3, 0, ["a@example.com", "b@example.com"]))

    def test_no_escape_reaches_the_terminal(self):
        root = tempfile.mkdtemp(prefix="stillopen-logins-esc-")
        try:
            os.makedirs(os.path.join(root, "supabase-auth"))
            with open(os.path.join(root, "supabase-auth", "a.jsonl"), "w", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(auth("2026-12-02T10:00:00Z", "/token", 200, "203.0.113.5", "login",
                                             "x" + chr(27) + "[2J@example.com", "password")) + "\n")
            code, text = run(["logins", root])
            self.assertEqual(code, 0)
            self.assertNotIn(chr(27), text)
            self.assertIn("x?[2J@example.com", text)
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
