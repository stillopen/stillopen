"""Supabase's auth audit log (the CLI's auth-audit service): records in the shapes the logs come in (the entry in
event_message's JSON, or in log_attributes nested, as dotted keys or as JSON text), what each field is read from,
a record read once, recognition, and that rules bind to it. Field names as live output shows them (December 2026);
every value here is made up."""
import io
import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
import hunt
from hunt_helpers import user_rules
from lib import hunt_commands, hunt_engine, logsources
from lib.logsources.supabase_audit import containers
from lib.timeparse import iso

ACTOR = "5b1c0d1e-0000-4000-8000-000000000001"
ENTRY_ID = "a1d17000-0000-4000-8000-000000000001"


def entry(action="login", log_type="account", **changes):
    """An auth_audit_event with every key live output shows."""
    found = {"action": action, "actor_id": ACTOR, "actor_name": "", "actor_username": "member01@acme.example",
             "actor_via_sso": False, "audit_log_id": ENTRY_ID, "created_at": "2026-12-06T10:00:00.250Z",
             "ip_address": "203.0.113.24", "log_type": log_type, "request_id": "9f1c2b3a-req",
             "traits": {"provider": "email"}, "user_agent": "Mozilla/5.0 (X11; Linux x86_64)"}
    found.update(changes)
    return found


def message_row(audit, row_id="row-1", table="auth_audit_logs"):
    """A row as the CLI's stream-json gives it: the entry inside event_message's JSON."""
    data = {"id": row_id, "timestamp": 1796551200000000, "ts_ms": 1796551200000, "level": "info",
            "severity_text": "INFO", "service": "auth-audit", "log_attributes": {},
            "event_message": json.dumps({"auth_audit_event": audit, "level": "info", "msg": "audit_event",
                                         "time": "2026-12-06T10:00:00Z"})}
    if table:
        data["source"] = table
    return {"type": "log-entry", "data": data}


def dotted_row(audit, row_id="row-2"):
    """The entry as log_attributes' dotted keys, text values still in JSON quotes, booleans as text."""
    attrs = {}
    for key, value in audit.items():
        if key == "traits":
            for name, inner in value.items():
                attrs["auth_audit_event.traits." + name] = inner
        elif isinstance(value, bool):
            attrs["auth_audit_event." + key] = "true" if value else "false"
        else:
            attrs["auth_audit_event." + key] = json.dumps(value)
    return {"id": row_id, "timestamp": "2026-12-06T10:00:00Z", "event_message": "audit_event",
            "log_attributes": attrs}


def nested_row(audit, row_id="row-3", as_text=False):
    return {"id": row_id, "timestamp": "2026-12-06T10:00:00Z", "event_message": "audit_event",
            "log_attributes": {"auth_audit_event": json.dumps(audit) if as_text else audit}}


FIELDS = {"action": "login", "log_type": "account", "actor_id": ACTOR, "actor_email": "member01@acme.example",
          "via_sso": False, "provider": "email", "client_ip": "203.0.113.24",
          "user_agent": "Mozilla/5.0 (X11; Linux x86_64)", "request_id": "9f1c2b3a-req"}


def fields_of(record):
    events = logsources.events_from_records("supabase-auth-audit", [record])
    return {key: value for key, value in events[0].items() if not key.startswith("_")}


def claimants(record):
    return [source.name for source in logsources.SOURCES.values() if source.name != "app" and source.recognise(record)]


class ShapesTest(unittest.TestCase):
    def test_the_message_shape(self):
        self.assertEqual(fields_of(message_row(entry())), FIELDS)
        found = logsources.events_from_records("supabase-auth-audit", [message_row(entry())])[0]
        self.assertEqual((iso(found["_time"]), found["_id"]), ("2026-12-06T10:00:00.000Z", ENTRY_ID))
        self.assertEqual(logsources.get("supabase-auth-audit").summary(found),
                         "login by member01@acme.example from 203.0.113.24 (email)")

    def test_the_attribute_shapes(self):
        for name, record in (("dotted", dotted_row(entry())), ("nested", nested_row(entry())),
                             ("text", nested_row(entry(), as_text=True))):
            with self.subTest(name):
                self.assertEqual(fields_of(record), FIELDS)
                self.assertEqual(logsources.events_from_records("supabase-auth-audit", [record])[0]["_id"], ENTRY_ID)

    def test_the_message_comes_first(self):
        record = message_row(entry(action="user_updated_password", log_type="user"))
        record["data"]["log_attributes"] = {"auth_audit_event": entry(action="logout", ip_address="198.51.100.4")}
        fields = fields_of(record)
        self.assertEqual((fields["action"], fields["client_ip"]), ("user_updated_password", "203.0.113.24"))
        del record["data"]["event_message"]
        self.assertEqual(fields_of(record)["action"], "logout", "the attributes when the message has no entry")
        self.assertEqual(len(containers(record["data"])), 2)

    def test_single_sign_on_and_provider(self):
        for value, expected in ((True, True), ("true", True), ('"true"', True), ("FALSE", False), ("yes", None)):
            with self.subTest(value=value):
                fields = fields_of(nested_row(entry(actor_via_sso=value)))
                self.assertEqual(fields.get("via_sso"), expected)
        sso = fields_of(message_row(entry(actor_via_sso=True, traits={"provider": "sso:acme"})))
        self.assertEqual((sso["via_sso"], sso["provider"]), (True, "sso:acme"))
        self.assertEqual(logsources.get("supabase-auth-audit").summary(sso),
                         "login by member01@acme.example from 203.0.113.24 (single sign-on sso:acme)")

    def test_addresses(self):
        """GoTrue writes a bare address, never a port, and today writes it empty: an IPv6 address's last group is
        part of the address, and anything that is not one address is no address."""
        for written, expected in (("2001:db8::5", "2001:db8::5"),
                                  ("2001:db8::8a2e:370:7334", "2001:db8::8a2e:370:7334"),
                                  ("2001:db8::1:2", "2001:db8::1:2"), (" 203.0.113.24 ", "203.0.113.24"),
                                  ("[2001:db8::5]:443", None), ("203.0.113.24:5432", None),
                                  ("198.51.100.7, 203.0.113.9", None), ("not an address", None), ("", None)):
            with self.subTest(written):
                self.assertEqual(fields_of(message_row(entry(ip_address=written))).get("client_ip"), expected)

    def test_a_message_encoded_twice(self):
        """An event_message that is JSON text of the JSON text is read through."""
        record = message_row(entry())
        record["data"]["event_message"] = json.dumps(record["data"]["event_message"])
        self.assertEqual(fields_of(record), FIELDS)
        record["data"]["event_message"] = json.dumps(record["data"]["event_message"])
        self.assertEqual(fields_of(record), {}, "three times is not read")

    def test_an_account_with_a_phone(self):
        """actor_username holds the phone when the account has one: it is the actor's phone, never an email."""
        fields = fields_of(message_row(entry(actor_username="61400000000")))
        self.assertEqual((fields.get("actor_phone"), "actor_email" in fields), ("61400000000", False))
        self.assertEqual(logsources.get("supabase-auth-audit").summary(fields),
                         "login by 61400000000 from 203.0.113.24 (email)")
        self.assertNotIn("actor_phone", fields_of(message_row(entry())))

    def test_a_sparse_entry(self):
        """A token entry carries no traits; a row the CLI gave with no entry at all keeps its time."""
        token = entry(action="token_refreshed", log_type="token", traits={}, user_agent="", request_id=None)
        self.assertEqual(fields_of(message_row(token)), {
            "action": "token_refreshed", "log_type": "token", "actor_id": ACTOR, "actor_email": "member01@acme.example",
            "via_sso": False, "client_ip": "203.0.113.24"})
        bare = {"type": "log-entry", "data": {"id": "row-9", "timestamp": 1796551200000000, "event_message": "{}"}}
        found = logsources.events_from_records("supabase-auth-audit", [bare])
        self.assertEqual(([{k: v for k, v in e.items() if not k.startswith("_")} for e in found], found[0]["_id"]),
                         ([{}], "row-9"))

    def test_the_entry_time_without_a_row_time(self):
        record = nested_row(entry())
        del record["timestamp"]
        found = logsources.events_from_records("supabase-auth-audit", [record])[0]
        self.assertEqual(iso(found["_time"]), "2026-12-06T10:00:00.250Z")


class ReadOnceTest(unittest.TestCase):
    def test_an_entry_in_two_rows_counts_once(self):
        """The same entry in two collections, under two row ids and in both shapes, is read once: by its
        audit_log_id. Two entries without one are told apart by their rows' ids."""
        root = tempfile.mkdtemp(prefix="stillopen-audit-")
        self.addCleanup(shutil.rmtree, root, True)
        folder = os.path.join(root, "supabase-auth-audit")
        os.makedirs(folder)
        other = entry(audit_log_id=None, action="logout")
        files = {"a.jsonl": [message_row(entry(), "row-1"), message_row(other, "row-7")],
                 "b.jsonl": [dotted_row(entry(), "row-2"), message_row(other, "row-8")]}
        for name, records in files.items():
            with open(os.path.join(folder, name), "w", encoding="utf-8", newline="\n") as handle:
                handle.write("".join(json.dumps(record) + "\n" for record in records))
        result = hunt.hunt(root, specs={}, include_pack=False)
        (source,) = result["sources"]
        self.assertEqual((source["source"], source["events"], result["summary"]["duplicates"]),
                         ("supabase-auth-audit", 3, 1))


class RecognitionTest(unittest.TestCase):
    def test_a_named_table_decides(self):
        self.assertEqual(claimants(message_row(entry())["data"]), ["supabase-auth-audit"])
        self.assertEqual(claimants(message_row(entry(), table="auth_logs")["data"]), ["supabase-auth"])
        self.assertEqual(logsources.events_from_records("supabase-auth", [message_row(entry())]), [],
                         "an audit row read as auth logs is skipped, not relabelled")
        self.assertEqual(logsources.events_from_records("supabase-auth-audit",
                                                        [message_row(entry(), table="postgres_logs")]), [])

    def test_without_a_table(self):
        for name, record in (("message", message_row(entry(), table=None)["data"]), ("dotted", dotted_row(entry())),
                             ("nested", nested_row(entry())), ("text", nested_row(entry(), as_text=True))):
            with self.subTest(name):
                self.assertEqual(claimants(record), ["supabase-auth-audit"])
        gotrue = {"timestamp": 1, "event_message": json.dumps({"auth_event": {"action": "login"}, "path": "/token"})}
        self.assertEqual(claimants(gotrue), ["supabase-auth"], "GoTrue's request log is not the audit log")

    def test_sniffing_folders_and_logsources(self):
        root = tempfile.mkdtemp(prefix="stillopen-audit-sniff-")
        self.addCleanup(shutil.rmtree, root, True)
        path = os.path.join(root, "export.jsonl")
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("".join(json.dumps(r) + "\n" for r in (message_row(entry()), dotted_row(entry()))))
        self.assertEqual(logsources.sniff(path), "supabase-auth-audit")
        self.assertEqual(logsources.folder_source("supabase-auth-audit/x.jsonl"), "supabase-auth-audit")
        for service in ("auth_audit", "auth-audit"):
            self.assertEqual([s.name for s in logsources.for_logsource({"product": "supabase", "service": service})],
                             ["supabase-auth-audit"])


class BindingTest(unittest.TestCase):
    def test_rules_fire_on_it(self):
        ruleset = user_rules({"r.yml": "title: Password changed\nlogsource:\n    product: supabase\n"
                                       "    service: auth_audit\ndetection:\n    selection:\n"
                                       "        action: user_updated_password\n        via_sso: false\n"
                                       "    condition: selection\nlevel: medium\n"})
        records = [message_row(entry(action="user_updated_password")), message_row(entry())]
        self.assertEqual([hit["rule"] for hit in hunt_engine.hits_for_records(ruleset, "supabase-auth-audit",
                                                                              records)], ["r"])

    def test_people_are_personal_and_kinds(self):
        import merge
        self.assertLessEqual({"actor_email", "actor_phone"}, merge._personal_fields())
        events = logsources.events_from_records("supabase-auth-audit", [message_row(entry()), message_row(
            {"audit_log_id": "x"})])
        self.assertEqual([hunt_commands._kind(event) for event in events], ["login", "-"])
        ruleset = user_rules({"r.yml": "title: Login\nlogsource:\n    product: supabase\n    service: auth_audit\n"
                                       "detection:\n    selection:\n        action: login\n    condition: selection\n"
                                       "level: low\n"})
        hit = hunt_engine.hits_for_records(ruleset, "supabase-auth-audit", [message_row(entry())])[0]
        self.assertIn("member01@acme.example", json.dumps(hit), "positive control: the hit names the account")
        scrubbed = merge.hunt_for_report({"hits": [hit], "summary": {}})["hits"][0]
        self.assertNotIn("member01@acme.example", json.dumps(scrubbed))
        self.assertIn("person-", json.dumps(scrubbed))

    def test_metrics_count_its_actions(self):
        root = tempfile.mkdtemp(prefix="stillopen-audit-metrics-")
        self.addCleanup(shutil.rmtree, root, True)
        os.makedirs(os.path.join(root, "supabase-auth-audit"))
        with open(os.path.join(root, "supabase-auth-audit", "a.jsonl"), "w", encoding="utf-8") as handle:
            handle.write(json.dumps(message_row(entry(action="user_signedup", log_type="team"))) + "\n")
        out = io.StringIO()
        self.assertEqual(hunt.main(["metrics", root], out), 0)
        self.assertIn("user_signedup", out.getvalue())


if __name__ == "__main__":
    unittest.main()
