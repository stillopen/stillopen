"""Pack rules in cases their own test events, read as one set, cannot show: here each case fires, or stays quiet, on
its own."""
import json
import unittest

import _path  # noqa: F401
from hunt_helpers import config_with
from lib import hunt_engine, hunt_rules
from test_hunt_pack import full_ruleset, pack


def sidecar(key):
    return next(side for found, _path_, side in pack() if found == key)


class ScenarioTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ruleset = full_ruleset()

    def fired(self, key, records):
        source = sidecar(key)["tests"]["source"]
        return key in {hit["rule"] for hit in hunt_engine.hits_for_records(self.ruleset, source, records)}

    def test_hunt_122_either_order_and_either_removal(self):
        """A second factor unenrolled then the password changed, and the password changed then a factor deleted:
        each is the takeover on its own."""
        match = sidecar("HUNT-122")["tests"]["match"]
        self.assertEqual(len(match), 4, "the sidecar's two cases, two entries each")
        for name, records in (("factor_unenrolled, then the password", match[:2]),
                              ("the password, then factor_deleted", match[2:])):
            with self.subTest(name):
                self.assertTrue(self.fired("HUNT-122", records))


def table_reads(ip, agent=None, tables=10, subjects=()):
    """One address reading `tables` different tables through the REST API within a minute, signed in as each of
    `subjects` in turn (a backend serving them), or with the anon key alone."""
    rows = []
    for n in range(tables):
        attributes = {"request.headers.cf_connecting_ip": ip, "request.method": "GET",
                      "request.path": "/rest/v1/t%d" % n, "request.sb.jwt.apikey.payload.role": "anon",
                      "response.status_code": 200}
        if agent:
            attributes["request.headers.user_agent"] = agent
        if subjects:
            attributes["request.sb.jwt.authorization.payload.role"] = "authenticated"
            attributes["request.sb.jwt.authorization.payload.subject"] = subjects[n % len(subjects)]
        rows.append({"log_attributes": attributes, "timestamp": "2026-12-02T10:05:%02dZ" % (n * 5)})
    return rows


class OwnServersTest(unittest.TestCase):
    """HUNT-008 leaves out the app's own servers (server_egress_ips) when they are set, runs on every address when
    they are not, and says when one address served many different users."""

    SERVER = table_reads("198.51.100.20")
    OTHER = table_reads("203.0.113.50", agent="Mozilla/5.0 (X11; Linux x86_64)")

    HINT = "different users from one address: if this is your own server, add it to server_egress_ips"

    def hits(self, placeholders, records):
        ruleset = hunt_rules.load_rules(config=config_with(placeholders))
        return [hit for hit in hunt_engine.hits_for_records(ruleset, "supabase-api", records) if hit["rule"] == "HUNT-008"]

    def fired(self, placeholders, records):
        return sorted({hit["group"]["client_ip"] for hit in self.hits(placeholders, records)})

    def test_left_out_by_address(self):
        self.assertEqual(self.fired({"server_egress_ips": ["198.51.100.0/24"]}, self.SERVER + self.OTHER),
                         ["203.0.113.50"])

    def test_a_user_agent_leaves_nothing_out(self):
        """Found in review: own_user_agents was matched alone, so an outsider sending the team's agent, or an empty
        value, read unseen. Whoever sends a request chooses its agent: the placeholder is gone."""
        attacker = table_reads("203.0.113.50", agent="python-httpx/0.27.0")
        self.assertEqual(self.fired({"own_user_agents": ["python-httpx/"], "server_egress_ips": ["198.51.100.0/24"]},
                                    attacker), ["203.0.113.50"])
        self.assertEqual(self.fired({"own_user_agents": [""]}, table_reads("203.0.113.50", agent="Mozilla/5.0")),
                         ["203.0.113.50"])
        for key, path, _side in pack():
            with open(path, encoding="utf-8") as handle:
                self.assertNotIn("own_user_agents", handle.read(), key)

    def test_nothing_set_runs_on_every_address(self):
        ruleset = hunt_rules.load_rules(config=config_with({}))
        rule = {rule.key: rule for rule in ruleset.reported()}["HUNT-008"]
        self.assertEqual((rule.status, rule.reason), ("ready", ""))
        self.assertEqual(self.fired({}, self.SERVER + self.OTHER), ["198.51.100.20", "203.0.113.50"])

    def test_a_backend_serving_many_users(self):
        """Regression: one backend address reads many tables within seconds for four different users. It still
        fires, and says how many users the address served, so its own server can go in server_egress_ips, which
        then leaves it out."""
        users = ["00000000-0000-4000-8000-00000000000%d" % n for n in range(1, 5)]
        burst = table_reads("192.0.2.80", tables=12, subjects=users)
        hits = self.hits({}, burst)
        self.assertEqual([hit["group"]["client_ip"] for hit in hits], ["192.0.2.80"])
        self.assertTrue(hits[0]["summary"].endswith(". 4 " + self.HINT), hits[0]["summary"])
        self.assertEqual(self.fired({"server_egress_ips": ["192.0.2.80"]}, burst), [])
        two_and_anon = table_reads("192.0.2.80", tables=12, subjects=users[:2])[:6] + table_reads("192.0.2.80",
                                                                                                tables=12)[6:]
        for few in (table_reads("192.0.2.80", tables=12, subjects=users[:2]), table_reads("192.0.2.80", tables=12),
                    two_and_anon):
            found = self.hits({}, few)
            self.assertEqual(len(found), 1, "positive control: two users, or the anon key alone, still fire")
            self.assertNotIn(self.HINT, found[0]["summary"], "fewer than three users give no hint; none is no user")

    def test_rotating_users_still_fire(self):
        """Review: counted per address and user, one address reading 40 tables as five throwaway users (anonymous
        sign-ins: 8 tables each), or 9 tables signed out and 9 as one user, fired nothing."""
        users = ["00000000-0000-4000-8000-0000000000%02d" % n for n in range(5)]
        rows = table_reads("203.0.113.66", tables=40, subjects=users)
        for n, row in enumerate(rows):
            row["timestamp"] = "2026-12-02T10:%02d:%02dZ" % (5 + n // 60, n % 60)
        hits = self.hits({}, rows)
        self.assertEqual([hit["group"]["client_ip"] for hit in hits], ["203.0.113.66"])
        self.assertIn("5 " + self.HINT, hits[0]["summary"])
        anon = table_reads("203.0.113.67", tables=9)
        signed = table_reads("203.0.113.67", tables=18, subjects=["00000000-0000-4000-8000-000000000099"])[9:]
        self.assertEqual(self.fired({}, anon + signed), ["203.0.113.67"])

    def test_what_it_needs(self):
        """The fields read only to leave events out are not needed."""
        rules = {rule.key: rule for rule in hunt_rules.load_rules(config=config_with({})).rules}
        helper = [used for used in rules["HUNT-008"].uses][0]
        self.assertEqual(helper.optional, ("server_egress_ips",))
        self.assertEqual(helper.needs, {"api", "method", "table"})
        self.assertIn("client_ip", rules["HUNT-008"].needs)
        self.assertNotIn("caller", rules["HUNT-008"].needs, "the hint reads it where it is; nothing needs it")
        self.assertEqual(rules["HUNT-008"].hint["field"], "caller")
        self.assertEqual(rules["HUNT-006"].status, "not_run", "server_egress_ips stays needed where it is not optional")


class DashboardChartsTest(ScenarioTest):
    def test_hunt_097_leaves_the_dashboards_charts_out(self):
        """Stripe logs a pair of metric_query exports each time someone opens the Dashboard: not an export."""
        side = sidecar("HUNT-097")["tests"]
        charts = [event for event in side["no_match"] if event["type"] == "data_export_requested"]
        self.assertEqual(len(charts), 2)
        self.assertEqual({event["created"] for event in charts}, {charts[0]["created"]}, "a pair at one second")
        self.assertFalse(self.fired("HUNT-097", charts))
        export = dict(charts[0], details={"type": "data_export", "data_export": {"type": "customers"}})
        self.assertTrue(self.fired("HUNT-097", [export]))
        self.assertTrue(self.fired("HUNT-097", charts + [export]))


T = "2026-12-06T10:%02d:%02dZ"


def audit_row(action, minute, actor="u1", email="member01@acme.example", second=0, **changes):
    """An auth-audit row as Supabase Auth writes it today: the entry inside event_message's JSON, its address empty."""
    when = T % (minute, second)
    entry = {"action": action, "actor_id": actor, "actor_name": "", "actor_username": email, "actor_via_sso": False,
             "audit_log_id": "a-%s-%s-%s" % (action, actor, when), "created_at": when, "ip_address": "",
             "log_type": "user", "request_id": "r1", "traits": {"provider": "email"}, "user_agent": "UA/1.0"}
    entry.update(changes)
    return {"id": entry["audit_log_id"], "timestamp": when, "source": "auth_audit_logs",
            "event_message": json.dumps({"auth_audit_event": entry, "level": "info", "msg": "audit_event",
                                         "time": when})}


class AuthAuditWithoutAddressesTest(ScenarioTest):
    """Supabase Auth writes the audit entry's ip_address empty (sign-ins, sign-ups, confirmations, recoveries and
    tokens), so no auth audit rule may need it."""

    def test_no_rule_reads_the_address(self):
        rules = [rule for rule in self.ruleset.rules if "supabase-auth-audit" in rule.sources
                 or any("supabase-auth-audit" in used.sources for used in rule.uses)]
        self.assertGreaterEqual(len(rules), 10, "positive control: the auth audit rules and their helpers")
        for rule in rules:
            with self.subTest(rule.key):
                self.assertNotIn("client_ip", rule.needs)
                self.assertNotIn("client_ip", (rule.spec or {}).get("group_by", []))
        for key, _path_, side in pack():
            if side["tests"]["source"] == "supabase-auth-audit":
                for record in side["tests"]["match"]:
                    self.assertIn('\\"ip_address\\": \\"\\"', json.dumps(record), key)

    def test_the_bursts_fire_on_entries_as_supabase_writes_them(self):
        cases = {
            "HUNT-117": [audit_row("user_signedup", i // 3, actor="u%d" % i, second=20 * (i % 3)) for i in range(25)],
            "HUNT-118": [audit_row("user_updated_password", 2 * i, actor="u%d" % i) for i in range(12)],
            "HUNT-120": [audit_row("user_repeated_signup", i // 3, actor="u%d" % i, second=20 * (i % 3))
                         for i in range(12)],
            "HUNT-121": [audit_row("login", 2 * i) for i in range(25)],
        }
        for rule, rows in cases.items():
            with self.subTest(rule=rule):
                self.assertTrue(self.fired(rule, rows))

    def test_hunt_119_five_magic_links_do_not_fire(self):
        """A magic link or email code sent to an existing account is logged as user_recovery_requested, with no
        traits: five sign-in links in an hour are a normal rhythm, ten are a flood."""
        links = [audit_row("user_recovery_requested", 10 * i, traits=None) for i in range(5)]
        self.assertFalse(self.fired("HUNT-119", links))
        self.assertTrue(self.fired("HUNT-119", [audit_row("user_recovery_requested", 5 * i, traits=None)
                                                for i in range(10)]), "positive control: ten in an hour")

    def test_hunt_126_a_shadow_account_whatever_its_provider(self):
        """actor_via_sso is the account's own flag, not how it signed in: an account in the domain that is not a single
        sign-on account counts whether it signs in with a password or with Google. A phone is not an email."""
        self.assertTrue(self.fired("HUNT-126", [audit_row("login", 1, traits={"provider": "google"})]))
        self.assertTrue(self.fired("HUNT-126", [audit_row("login", 1)]))
        self.assertFalse(self.fired("HUNT-126", [audit_row("login", 1, actor_via_sso=True)]))
        self.assertFalse(self.fired("HUNT-126", [audit_row("login", 1, email="61400000000")]))


if __name__ == "__main__":
    unittest.main()
