"""Supabase database, pooler, storage and function logs: real-shaped records (from Supabase's log field
reference, December 2026), the other shapes they come in, what is hidden as they are read, and that rules
bind to them."""
import io
import json
import os
import shutil
import tempfile
import time
import unittest

import _path  # noqa: F401
import hunt
from hunt_helpers import user_rules
from lib import hunt_commands, hunt_engine, logsources, redact
from lib.logsources.supabase_services import audit_line, function_name, hide_signed_tokens, link_hash, storage_target
from lib.timeparse import iso

# The research's own example record, from the logs endpoint (log_attributes, source column).
PG_DDL = {"timestamp": "2026-12-06T21:14:03.512Z", "source": "postgres_logs",
          "event_message": "statement: ALTER TABLE public.invoices DISABLE ROW LEVEL SECURITY;",
          "log_attributes": {"parsed.error_severity": "LOG", "parsed.user_name": "postgres",
                             "parsed.database_name": "postgres", "parsed.connection_from": "203.0.113.24",
                             "parsed.command_tag": "ALTER TABLE", "parsed.sql_state_code": "00000",
                             "parsed.session_id": "6753a1b2.1f3c", "parsed.backend_type": "client backend"}}
# A refused password login through the CLI's stream-json, with source_name (the July changelog's name for the
# column), values still in JSON quotes, and a connecting host with its port. The endpoint's severity_text column
# differs from Postgres's own severity, which wins.
PG_FAILED = {"type": "log-entry", "data": {
    "id": "p2", "timestamp": 1796591700000000, "source_name": "postgres_logs", "severity_text": "ERROR",
    "event_message": 'password authentication failed for user "supabase_admin"',
    "log_attributes": {"parsed.error_severity": '"FATAL"', "parsed.user_name": '"supabase_admin"',
                       "parsed.database_name": "postgres", "parsed.connection_from": "198.51.100.9:51234",
                       "parsed.command_tag": "authentication", "parsed.sql_state_code": '"28P01"',
                       "parsed.session_id": "6753a1b2.2a01", "parsed.backend_type": "client backend"}}}
# The older Management API shape: metadata arrays, microsecond time, no source column.
PG_OLD = {"timestamp": 1796591760000000, "event_message": "permission denied for function pg_read_file",
          "metadata": [{"parsed": [{"error_severity": "ERROR", "user_name": "authenticator",
                                    "connection_from": "[2001:db8::7]:5432", "command_tag": "SELECT",
                                    "sql_state_code": "42501", "backend_type": "client backend",
                                    "query": "select pg_read_file('/etc/passwd')"}]}]}
# A background worker: no user, database or connecting host.
PG_WORKER = {"timestamp": "2026-12-06T21:20:00Z", "source": "postgres_logs",
             "event_message": "automatic vacuum of table \"postgres.public.events\"",
             "log_attributes": {"parsed.error_severity": "LOG", "parsed.sql_state_code": "00000",
                                "parsed.backend_type": "autovacuum worker"}}
PG_AUDIT = {"timestamp": "2026-12-06T21:30:00Z", "source": "postgres_logs",
            "event_message": 'AUDIT: SESSION,4,1,WRITE,DELETE,,,"DELETE FROM public.invoices, public.x",<not logged>',
            "log_attributes": {"parsed.error_severity": "LOG", "parsed.user_name": "postgres",
                               "parsed.connection_from": "203.0.113.24", "parsed.command_tag": "DELETE",
                               "parsed.sql_state_code": "00000", "parsed.backend_type": "client backend"}}

SIGNED = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "1cmwiOiJpbnZvaWNlcy9hIn0" + "." + "c2lnbmF0dXJl" + "x" * 8
STORAGE_SIGNED = {"timestamp": "2026-12-06T22:00:00Z", "source": "storage_logs", "log_attributes": {
    "req.method": "GET", "req.url": "/object/sign/invoices/2026/acme.pdf?token=" + SIGNED, "res.statusCode": "200",
    "req.headers.cf_connecting_ip": "198.51.100.7", "req.headers.user_agent": "python-requests/2.32.3",
    "responseTime": "41"}}
STORAGE_LIST = {"type": "log-entry", "data": {"timestamp": 1796594460000000, "source_name": "storage_logs",
                                              "log_attributes": {"req.method": '"POST"',
                                                                 "req.url": "/storage/v1/object/list/avatars",
                                                                 "res.statusCode": 200,
                                                                 "req.headers.cf_connecting_ip": "203.0.113.50",
                                                                 "reqId": "req-1"}}}
STORAGE_OLD = {"timestamp": 1796594520000000, "metadata": [{
    "req": [{"method": "GET", "url": "/object/public/site/index.html",
             "headers": [{"cf_connecting_ip": "192.0.2.10"}]}],
    "res": [{"statusCode": 404}], "rawError": "Object not found"}]}

FUNCTION_EDGE = {"timestamp": 1796595000000000, "source": "function_edge_logs",
                 "event_message": "POST | 500 | https://abcdefghijklmnopqrst.supabase.co/functions/v1/send-email",
                 "log_attributes": {"request.method": "POST", "request.pathname": "/functions/v1/send-email",
                                    "request.url": "https://abcdefghijklmnopqrst.supabase.co/functions/v1/send-email"
                                                   "?lang=en",
                                    "request.headers.user_agent": "Deno/2.1", "response.status_code": "500",
                                    "execution_time_ms": "1234.5", "function_id": "fn-1", "deployment_id": "dep-9",
                                    "version": "7", "execution_id": "ex-1"}}
FUNCTION_CONSOLE = {"timestamp": 1796595001000000, "source": "function_logs", "event_message": "Error: boom",
                    "log_attributes": {"level": "error", "event_type": "UncaughtException", "function_id": "fn-1",
                                       "execution_id": "ex-1"}}
# No source column: an edge function's request line, in the older metadata shape. Its path starts with
# /functions/v1, which the API gateway source also knows, so recognising it needs function_id.
FUNCTION_OLD = {"timestamp": 1796595002000000, "metadata": [{
    "function_id": "fn-2", "execution_id": "ex-2", "deployment_id": "dep-3",
    "request": [{"method": "GET", "url": "https://abcdefghijklmnopqrst.supabase.co/functions/v1/hello/x"}],
    "response": [{"status_code": 404}]}]}

POOLER = {"timestamp": "2026-12-06T23:00:00Z", "source": "supavisor_logs", "severity_text": "ERROR",
          "event_message": "ClientHandler: Exchange error: \"Tenant or user not found\"",
          "log_attributes": {"user": "postgres.abcdefghijklmnopqrst", "db_name": "postgres", "peer_ip": "203.0.113.61"}}


def fields_of(source, record):
    events = logsources.events_from_records(source, [record])
    return {key: value for key, value in events[0].items() if not key.startswith("_")}


class PostgresTest(unittest.TestCase):
    def test_the_research_record(self):
        self.assertEqual(fields_of("supabase-postgres", PG_DDL), {
            "event_message": "statement: ALTER TABLE public.invoices DISABLE ROW LEVEL SECURITY;",
            "statement": "ALTER TABLE public.invoices DISABLE ROW LEVEL SECURITY;", "error_severity": "LOG",
            "user_name": "postgres", "database_name": "postgres", "connection_from": "203.0.113.24",
            "client_ip": "203.0.113.24", "command_tag": "ALTER TABLE", "sql_state_code": "00000",
            "session_id": "6753a1b2.1f3c", "backend_type": "client backend", "line_kind": "statement"})
        event = logsources.events_from_records("supabase-postgres", [PG_DDL])[0]
        self.assertEqual(iso(event["_time"]), "2026-12-06T21:14:03.512Z")
        self.assertEqual(logsources.get("supabase-postgres").summary(event),
                         "LOG: ALTER TABLE public.invoices DISABLE ROW LEVEL SECURITY; (as postgres from 203.0.113.24)")

    def test_cli_shape_with_quoted_values_and_a_port(self):
        fields = fields_of("supabase-postgres", PG_FAILED)
        self.assertEqual((fields["error_severity"], fields["user_name"], fields["sql_state_code"],
                          fields["connection_from"], fields["client_ip"]),
                         ("FATAL", "supabase_admin", "28P01", "198.51.100.9:51234", "198.51.100.9"))
        self.assertNotIn("statement", fields)
        self.assertEqual(logsources.get("supabase-postgres").summary(fields),
                         'FATAL 28P01: password authentication failed for user "supabase_admin" '
                         "(as supabase_admin from 198.51.100.9)")
        bare = json.loads(json.dumps(PG_FAILED["data"]))
        del bare["log_attributes"]["parsed.error_severity"]
        self.assertEqual(fields_of("supabase-postgres", bare)["error_severity"], "ERROR")

    def test_older_metadata_shape(self):
        fields = fields_of("supabase-postgres", PG_OLD)
        self.assertEqual((fields["sql_state_code"], fields["user_name"], fields["client_ip"], fields["statement"]),
                         ("42501", "authenticator", "2001:db8::7", "select pg_read_file('/etc/passwd')"))

    def test_missing_fields_stay_missing(self):
        fields = fields_of("supabase-postgres", PG_WORKER)
        self.assertEqual(sorted(fields), ["backend_type", "error_severity", "event_message", "line_kind",
                                          "sql_state_code"])
        for where in ("[local]", "", "not an address"):
            record = json.loads(json.dumps(PG_DDL))
            record["log_attributes"]["parsed.connection_from"] = where
            with self.subTest(where):
                self.assertNotIn("client_ip", fields_of("supabase-postgres", record))

    def test_connection_from_with_a_port(self):
        """Postgres's csvlog writes the remote host, a colon and the remote port with no brackets, so an IPv6 client
        reads 2001:db8::1:54321, and with a 4-digit port the whole still parses as an address that is not the
        client's."""
        cases = {"2001:db8::1:54321": "2001:db8::1", "2001:db8::1:5432": "2001:db8::1", "::1:5432": "::1",
                 "203.0.113.9:5432": "203.0.113.9", "203.0.113.9:54321": "203.0.113.9",
                 "[2001:db8::1]:54321": "2001:db8::1", "2001:db8::1(54321)": "2001:db8::1",
                 "2001:db8:0:0:0:0:0:1": "2001:db8::1", "::1": "::1"}
        for where, expected in cases.items():
            record = json.loads(json.dumps(PG_FAILED))
            record["data"]["log_attributes"]["parsed.connection_from"] = where
            with self.subTest(where):
                fields = fields_of("supabase-postgres", record)
                self.assertEqual((fields["connection_from"], fields["client_ip"]), (where, expected))
        for where in ("2001:db8::1:99999", "2001:db8::zz:5432", "not:an:address", "[local]"):
            record = json.loads(json.dumps(PG_FAILED))
            record["data"]["log_attributes"]["parsed.connection_from"] = where
            with self.subTest(where):
                self.assertNotIn("client_ip", fields_of("supabase-postgres", record))

    def test_a_refused_statement_counts_once(self):
        """A refused DDL statement is logged as its statement line, then as the error line that repeats it as
        parsed.query: line_kind tells them apart, so a rule can count the attempt once."""
        refused = json.loads(json.dumps(PG_DDL))
        refused["event_message"] = "must be owner of table invoices"
        refused["log_attributes"].update({"parsed.error_severity": "ERROR", "parsed.sql_state_code": "42501",
                                          "parsed.query": PG_DDL["event_message"][len("statement: "):]})
        first, second = (fields_of("supabase-postgres", record) for record in (PG_DDL, refused))
        self.assertEqual((first["line_kind"], second["line_kind"]), ("statement", "error"))
        self.assertEqual(first["statement"], second["statement"])
        self.assertEqual([fields_of("supabase-postgres", r)["line_kind"] for r in (PG_AUDIT, PG_FAILED["data"])],
                         ["audit", "other"])
        both = rule("Row security off", "postgres", ["statement|contains: DISABLE ROW LEVEL SECURITY"])
        once = rule("Row security off", "postgres", ["statement|contains: DISABLE ROW LEVEL SECURITY",
                                                     "line_kind: statement"])
        for text, count in ((both, 2), (once, 1)):
            hits = hunt_engine.hits_for_records(user_rules({"r.yml": text}), "supabase-postgres", [PG_DDL, refused])
            self.assertEqual(len(hits), count)

    def test_pgaudit_lines(self):
        fields = fields_of("supabase-postgres", PG_AUDIT)
        self.assertEqual((fields["audit_class"], fields["audit_command"], fields["statement"]),
                         ("WRITE", "DELETE", "DELETE FROM public.invoices, public.x"))
        self.assertEqual(audit_line('AUDIT: OBJECT,1,1,READ,SELECT,TABLE,public.a,"select 1\nfrom a",<none>'),
                         ("READ", "SELECT", "select 1\nfrom a"))
        for line in ("AUDIT: SESSION,1", "AUDIT: OTHER,1,1,READ,SELECT,,,x,y", "statement: AUDIT: x", 'AUDIT: "'):
            with self.subTest(line):
                self.assertEqual(audit_line(line), (None, None, None))


class PasswordTest(unittest.TestCase):
    """A password in a statement never leaves the source: not in a field, not in the record's text."""

    secret = "Tr0ub4dor" + "-and-3"

    def statements(self):
        s = self.secret
        return [
            "ALTER ROLE app_user WITH PASSWORD '%s' VALID UNTIL 'infinity'" % s,
            "CREATE ROLE reporter LOGIN ENCRYPTED PASSWORD '%s''%s'" % (s, s),
            "alter user app password $$%s$$" % s,
            "ALTER ROLE app PASSWORD $pw$%s$pw$" % s,
            "ALTER ROLE app PASSWORD E'it\\'s-%s'" % s,
            "CREATE ROLE cut PASSWORD '%s" % s,
            "CREATE USER MAPPING FOR app SERVER remote OPTIONS (user 'app', password '%s')" % s,
            "select dblink_connect('host=db.example password=%s dbname=x')" % s,
        ] + self.more_statements()

    def more_statements(self):
        """The shapes the first list missed: no space or a comment or a line break before the literal, the other
        string prefixes, a quoted option name, quoted and URI connection strings, and secret settings."""
        s = self.secret
        return [
            "ALTER ROLE app PASSWORD'%s'" % s,
            "ALTER ROLE app PASSWORD\n'%s'" % s,
            "ALTER ROLE app PASSWORD /* set by ops */ '%s'" % s,
            "ALTER ROLE app PASSWORD /* a /* nested */ comment */ '%s'" % s,
            "ALTER ROLE app PASSWORD -- a note\n'%s'" % s,
            "ALTER ROLE app PASSWORD U&'%s'" % s,
            "ALTER ROLE app PASSWORD N'%s'" % s,
            "ALTER ROLE app PASSWORD '%s'%s'" % (s[:4], s[4:]),
            "ALTER ROLE app PASSWORD E'%s\\' %s'" % (s[:4], s[4:]),   # an escaped quote does not end it
            "CREATE USER MAPPING FOR app SERVER remote OPTIONS (user 'app', \"password\" '%s')" % s,
            "select dblink_connect('host=db.example password=\"%s\" dbname=x')" % s,
            "select dblink_connect('host=db.example password = ''%s'' dbname=x')" % s,
            "select dblink_connect('postgresql://app:%s@db.example/postgres')" % s,
            "ALTER DATABASE postgres SET \"app.settings.jwt_secret\" TO '%s'" % s,
            "ALTER ROLE authenticator SET app.settings.service_key = E'%s'" % s,
            "SET LOCAL app.api_token TO $$%s$$" % s,
            "select set_config('app.settings.password', '%s', false)" % s,
        ]

    def test_every_form_is_hidden(self):
        for statement in self.statements():
            with self.subTest(statement[:30]):
                text, count = redact.sql_passwords(statement)
                self.assertGreaterEqual(count, 1)
                self.assertNotIn(self.secret, text)
                self.assertNotIn(self.secret[:6], text)
                self.assertNotIn(self.secret[-6:], text)

    def test_nothing_else_changes(self):
        for statement in ("ALTER ROLE app PASSWORD NULL", "ALTER TABLE users ADD COLUMN password_hash text",
                          "CREATE POLICY p ON t USING (true)", ""):
            with self.subTest(statement):
                self.assertEqual(redact.sql_passwords(statement), (statement, 0))
        self.assertEqual(redact.sql_passwords("ALTER ROLE a PASSWORD 'x' VALID UNTIL '2027-01-01'")[0],
                         "ALTER ROLE a PASSWORD '…' VALID UNTIL '2027-01-01'")

    def test_near_misses_stay_readable(self):
        for statement in ("SET search_path TO 'public'", "ALTER ROLE app SET statement_timeout = '5s'",
                          "ALTER DATABASE postgres SET \"app.settings.jwt_exp\" TO '3600'",
                          "ALTER DATABASE postgres SET app.settings.jwt_secret TO DEFAULT",
                          "select * from auth.identities where provider = 'password' and id = 'x'",
                          "update auth.flow_state set auth_code_issued_at = now() where code = 'grant_type=password'",
                          'password authentication failed for user "supabase_admin"',
                          "select 'https://db.example:5432/x@y', 'postgresql://app@db.example/postgres'"):
            with self.subTest(statement):
                self.assertEqual(redact.sql_passwords(statement), (statement, 0))
        self.assertEqual(redact.sql_passwords("CREATE ROLE a PASSWORD 'x' /* reset password */ VALID UNTIL 'y'"),
                         ("CREATE ROLE a PASSWORD '…' /* reset password */ VALID UNTIL 'y'", 1))

    def test_backslashes_cost_linear_time(self):
        """An escape string of backslashes once took exponential time: 36 and a lone one took 3.3 s, 40 took 28 s."""
        for count in (36, 40, 5000):
            statement = "ALTER ROLE a PASSWORD E'" + "\\" * count + "a\\"
            started = time.perf_counter()
            result = redact.sql_passwords(statement)
            self.assertLess(time.perf_counter() - started, 1.0, count)
            self.assertEqual(result, ("ALTER ROLE a PASSWORD '…'", 1))
        record = json.loads(json.dumps(PG_DDL))
        record["event_message"] = "statement: ALTER ROLE a PASSWORD E'" + "\\" * 5000 + "a\\"
        folder = tempfile.mkdtemp(prefix="stillopen-pg-")
        self.addCleanup(shutil.rmtree, folder, True)
        path = os.path.join(folder, "pg.jsonl")
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record) + "\n")
        started = time.perf_counter()
        events = list(logsources.FileReader(path, "pg.jsonl", "supabase-postgres"))
        self.assertLess(time.perf_counter() - started, 1.0)
        self.assertEqual([event["password_redacted"] for event in events], [True])
        self.assertNotIn("\\\\\\\\", events[0]["_raw"])

    def test_the_source_hides_it_everywhere(self):
        for statement in self.statements():
            record = json.loads(json.dumps(PG_DDL))
            record["event_message"] = "statement: " + statement
            record["log_attributes"]["parsed.command_tag"] = "ALTER ROLE"
            with self.subTest(statement[:30]):
                event = logsources.events_from_records("supabase-postgres", [record])[0]
                self.assertTrue(event["password_redacted"])
                self.assertNotIn(self.secret[:6], json.dumps(event))
        audit = json.loads(json.dumps(PG_AUDIT))
        audit["event_message"] = "AUDIT: SESSION,1,1,ROLE,ALTER ROLE,,,\"ALTER ROLE a PASSWORD '%s'\",<none>" % (
            self.secret)
        event = logsources.events_from_records("supabase-postgres", [audit])[0]
        self.assertEqual((event["audit_command"], event["password_redacted"]), ("ALTER ROLE", True))
        self.assertNotIn(self.secret, json.dumps(event))
        self.assertNotIn("password_redacted", fields_of("supabase-postgres", PG_DDL))

    def test_a_search_cannot_find_it(self):
        record = json.loads(json.dumps(PG_DDL))
        record["event_message"] = "statement: ALTER ROLE app PASSWORD '%s'" % self.secret
        events = logsources.events_from_records("supabase-postgres", [record])
        self.assertEqual(hunt_commands.search(events, keywords=[self.secret])[0], [])
        rows, _stopped = hunt_commands.search(events, keywords=["ALTER ROLE"])
        self.assertEqual(len(rows), 1)
        self.assertNotIn(self.secret, json.dumps(rows))


class VaultTest(unittest.TestCase):
    """The secret given to Supabase Vault and the key given to pgcrypto never leave the source."""

    secret = "re_9xQ2mPz7" + "Lk4vT8wB3nR6"
    uuid = "9c7b2a1e-0000-4000-8000-000000000001"

    def statements(self):
        s, u = self.secret, self.uuid
        return [
            "select vault.create_secret('%s', 'resend')" % s,
            "select vault.create_secret('%s')" % s,
            "SELECT \"vault\".\"create_secret\"(E'%s', 'resend', 'mail key')" % s,
            "select vault.create_secret(new_secret => '%s', new_name => 'resend')" % s,
            "select vault.create_secret(new_name => 'resend', new_secret => $$%s$$)" % s,
            "select vault.update_secret('%s', '%s')" % (u, s),
            "select vault.update_secret('%s'::uuid, new_secret => '%s')" % (u, s),
            "select vault.update_secret(gen_random_uuid(), secret := '%s')" % s,
            "select vault.update_secret(\n  '%s', /* rotated */ '%s')" % (u, s),
            "select pgp_sym_encrypt(email, '%s') from users" % s,
            "select extensions.pgp_sym_encrypt(convert_from(x, 'utf8'), '%s', 'cipher-algo=aes256')" % s,
            "select pgp_sym_decrypt(data::bytea, '%s') from notes" % s,
            "select PGP_SYM_DECRYPT_BYTEA(blob, psw => N'%s')" % s,
            "select pgp_sym_encrypt(pgp_sym_decrypt(old, '%s'), '%s')" % (s, s),
        ]

    def test_every_form_is_hidden(self):
        for statement in self.statements():
            with self.subTest(statement[:40]):
                text, count = redact.sql_passwords(statement)
                self.assertGreaterEqual(count, 1)
                self.assertNotIn(self.secret[:6], text)
                self.assertNotIn(self.secret[-6:], text)
        self.assertEqual(redact.sql_passwords("select vault.update_secret('%s', '%s', 'resend')" % (
            self.uuid, self.secret)), ("select vault.update_secret('…', '…', '…')", 3))

    def test_nothing_else_changes(self):
        for statement in ("select decrypted_secret from vault.decrypted_secrets where name = 'resend'",
                          "select pgp_sym_encrypt('hello', key_column) from keys",
                          "select 'secrets', 'create_secret' from notes", "-- vault.secrets\nselect 'kept'",
                          "/* create_secret( */ select 'kept'", 'select "secrets_x" from t where a = \'kept\'',
                          "insert into vault.secrets_old (secret) values ('kept')",
                          "insert into vault.secretsas (secret) values ('kept')",
                          "select vault.create_secret(", "select pgp_sym_encrypt('a'"):
            with self.subTest(statement):
                self.assertEqual(redact.sql_passwords(statement), (statement, 0))

    def test_calls_are_read_in_one_pass(self):
        """Nested and unclosed calls, and a long gap before the secret, are read once from left to right."""
        for hostile in ("select " + "pgp_sym_encrypt(x, " * 20000 + "'%s'" % self.secret,
                        "select vault.create_secret(" + " " * 100000 + "'%s')" % self.secret,
                        "select " + "(" * 50000 + "vault.update_secret(id, '%s'" % self.secret):
            with self.subTest(hostile[:30]):
                started = time.perf_counter()
                text, count = redact.sql_passwords(hostile)
                self.assertLess(time.perf_counter() - started, 5.0)
                self.assertEqual(count, 1)
                self.assertNotIn(self.secret, text)

    def vault_statements(self):
        """(statement, literals hidden) for each way a secret reaches Vault: every literal of the statement goes."""
        s, part = self.secret, self.secret[:10]
        return [
            ("insert into vault.secrets (name, secret) values ('resend', '%s')" % s, 2),
            ('INSERT INTO "vault"."secrets" ("secret", "name") VALUES (E\'%s\', \'resend\')' % s, 2),
            ("insert into vault.secrets (secret, name) values ('%s', 'a'), ('%s', 'b') returning id" % (s, s), 4),
            ("insert into vault.secrets as v (name, secret) values ('resend', $$%s$$) on conflict do nothing" % s, 2),
            ("insert /* rotated */ into vault . secrets (\n  name, -- what it is\n  SECRET) values ('resend', '%s')"
             % s, 2),
            ("insert into vault.secrets values (gen_random_uuid(), 'resend', '', '%s')" % s, 3),
            ("insert into vault.secrets(secret)values(U&'%s')" % s, 1),
            ("insert into vault.secrets (name) values ('%s')" % s, 1),
            ("UPDATE vault.secrets SET name = 'n1', secret = '%s'" % s, 2),
            ("UPDATE vault.secrets SET (name, secret) = ('n1', '%s')" % s, 2),
            ("INSERT INTO vault.secrets (name, secret) VALUES ('n', 'x') ON CONFLICT (name) DO UPDATE SET description"
             " = 'd', secret = '%s'" % s, 4),
            ("SET search_path = vault; INSERT INTO secrets (secret) VALUES ('%s')" % s, 1),
            ("WITH s AS (SELECT '%s' AS v) INSERT INTO vault.secrets (secret) SELECT v FROM s" % s, 1),
            ("INSERT INTO vault.secrets (secret) (SELECT '%s')" % s, 1),
            ("INSERT INTO vault.secrets (secret) OVERRIDING SYSTEM VALUE VALUES ('%s')" % s, 1),
            ("insert into public.secrets (secret) values ('%s')" % s, 1),
            ("select vault.create_secret('%s' || '%s')" % (part, s[10:]), 2),
            ("select vault.update_secret('id', '%s' || '%s')" % (part, s[10:]), 3),
            ("select vault.create_secret(('%s'))" % s, 1),
            ("select vault.create_secret(CAST('%s' AS text))" % s, 1),
            ("select create_secret('%s')" % s, 1),
            ("select vault.create_secret(convert_from(decode('%s', 'base64'), 'utf8'), 'resend')" % s, 4),
            ("insert into vault.secrets (name, description, secret) values ('a, b', 'it''s (x', '%s')" % s, 3),
        ]

    def test_every_statement_that_touches_vault_is_hidden_whole(self):
        for statement, hidden in self.vault_statements():
            with self.subTest(statement[:50]):
                text, count = redact.sql_passwords(statement)
                self.assertEqual(count, hidden)
                self.assertNotIn(self.secret[:6], text)
                self.assertNotIn(self.secret[-6:], text)
        self.assertEqual(redact.sql_passwords("insert into vault.secrets (secret, name) values ('%s', 'resend'); "
                                              "select 'kept' -- vault.secrets" % self.secret),
                         ("insert into vault.secrets (secret, name) values ('…', '…'); "
                          "select 'kept' -- vault.secrets", 2), "the next statement is not Vault's")
        self.assertEqual(redact.sql_passwords("select 'kept'; insert into vault.secrets (secret) values ('%s')"
                                              % self.secret),
                         ("select 'kept'; insert into vault.secrets (secret) values ('…')", 1),
                         "nor the one before")

    def test_vault_statements_are_read_in_one_pass(self):
        s = self.secret
        for hostile, hidden in (
                ("insert into vault.secrets (" + "a, " * 50000 + "secret) values (" + "'x', " * 50000 + "'%s')" % s,
                 50001),
                ("select create_secret(" + "'x' || " * 40000 + "'%s')" % s, 40001),
                ("update vault.secrets set " + "a = 'x', " * 25000 + "secret = '%s'" % s, 25001),
                ("into vault.secrets " * 100000, 0),
                ("insert into vault.secrets values " + "(" * 50000 + "'%s'" % s, 1),
                ("insert into vault.secrets (\"" + "x" * 100000, 0), ("select 'secrets'; select '" + "\\" * 100000, 0),
                ("insert into vault.secrets (secret) values (E'" + "\\'" * 20000 + s, 1),
                ("insert into vault.secrets (name, secret) values ('n', '%s');" % s * 2000, 4000)):
            with self.subTest(hostile[:30]):
                started = time.perf_counter()
                text, count = redact.sql_passwords(hostile)
                self.assertLess(time.perf_counter() - started, 5.0)
                self.assertEqual(count, hidden)
                self.assertNotIn(s, text)

    def test_the_source_hides_an_insert(self):
        record = {"id": "2", "timestamp": 1764684602000000, "event_message": "statement: insert into vault.secrets "
                  "(name, secret) values ('resend', '%s')" % self.secret, "source": "postgres_logs",
                  "log_attributes": {"parsed.error_severity": "LOG", "parsed.command_tag": "INSERT"}}
        event = logsources.events_from_records("supabase-postgres", [record])[0]
        self.assertTrue(event["password_redacted"])
        self.assertIn("vault.secrets", event["statement"])
        self.assertNotIn(self.secret[:6], json.dumps(event))
        self.assertEqual(hunt_commands.search([event], keywords=[self.secret])[0], [])

    def test_evidence_and_search_never_hold_it(self):
        record = {"id": "1", "timestamp": 1764684602000000, "event_message": "duplicate key value",
                  "metadata": [{"parsed": [{"error_severity": "ERROR", "sql_state_code": "23505",
                                            "query": "select vault.create_secret('%s', 'resend')" % self.secret}]}]}
        event = logsources.events_from_records("supabase-postgres", [record])[0]
        self.assertTrue(event["password_redacted"])
        self.assertNotIn(self.secret, json.dumps(event))
        root = tempfile.mkdtemp(prefix="stillopen-vault-")
        self.addCleanup(shutil.rmtree, root, True)
        os.makedirs(os.path.join(root, "logs", "supabase-postgres"))
        with open(os.path.join(root, "logs", "supabase-postgres", "pg.jsonl"), "w", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
        out = os.path.join(root, "found")
        self.assertEqual(hunt.main(["search", os.path.join(root, "logs"), "--keyword", "vault", "--out", out],
                                   io.StringIO()), 0)
        for name in ("search.jsonl", "search.csv"):
            with open(os.path.join(out, name), encoding="utf-8") as handle:
                text = handle.read()
            self.assertIn("vault.create_secret", text, "positive control: %s holds the statement" % name)
            self.assertNotIn(self.secret[:6], text, name)


class StorageTest(unittest.TestCase):
    def test_the_research_record(self):
        fields = fields_of("supabase-storage", STORAGE_SIGNED)
        digest = link_hash(SIGNED)
        self.assertEqual(fields, {"method": "GET", "path": "/object/sign/invoices/2026/acme.pdf",
                                  "query": "token=" + digest, "status": 200, "client_ip": "198.51.100.7",
                                  "user_agent": "python-requests/2.32.3", "access": "sign", "bucket": "invoices",
                                  "object": "2026/acme.pdf", "signed_link": digest, "response_time": 41})
        self.assertRegex(digest, r"^sha256:[0-9a-f]{16}$")
        event = logsources.events_from_records("supabase-storage", [STORAGE_SIGNED])[0]
        self.assertNotIn(SIGNED, json.dumps(event))
        self.assertEqual(logsources.get("supabase-storage").summary(event),
                         "GET /object/sign/invoices/2026/acme.pdf?token=%s from 198.51.100.7, status 200" % digest)

    def test_one_link_is_one_hash(self):
        other = json.loads(json.dumps(STORAGE_SIGNED))
        other["log_attributes"]["req.url"] += "&download=acme.pdf"
        other["log_attributes"]["req.headers.cf_connecting_ip"] = "203.0.113.9"
        third = json.loads(json.dumps(STORAGE_SIGNED))
        third["log_attributes"]["req.url"] = third["log_attributes"]["req.url"].replace(SIGNED, SIGNED + "y")
        links = [fields_of("supabase-storage", record)["signed_link"] for record in (STORAGE_SIGNED, other, third)]
        self.assertEqual(links[0], links[1])
        self.assertNotEqual(links[0], links[2])

    def test_the_token_is_hidden_in_the_raw_text_too(self):
        escaped = json.dumps(STORAGE_SIGNED).replace("?token=", "?x=1\\u0026token=")
        referer = json.loads(json.dumps(STORAGE_SIGNED))
        referer["log_attributes"]["req.headers.referer"] = "https://app.example/share?token=" + SIGNED
        for label, text in (("escaped", escaped), ("referer", json.dumps(referer))):
            with self.subTest(label):
                self.assertIn(SIGNED, text, "positive control: the record holds the link")
                events = list(logsources.FileReader(self.write(text), "storage.jsonl", "supabase-storage"))
                self.assertEqual(len(events), 1)
                self.assertNotIn(SIGNED[:20], events[0]["_raw"])
                self.assertNotIn(SIGNED[:20], json.dumps({k: v for k, v in events[0].items() if k != "_raw"}))
                self.assertEqual(events[0]["signed_link"], link_hash(SIGNED))

    def write(self, text):
        folder = tempfile.mkdtemp(prefix="stillopen-storage-")
        self.addCleanup(shutil.rmtree, folder, True)
        path = os.path.join(folder, "storage.jsonl")
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text + "\n")
        return path

    def test_other_shapes(self):
        fields = fields_of("supabase-storage", STORAGE_LIST)
        self.assertEqual((fields["method"], fields["access"], fields["bucket"], fields["status"], fields["client_ip"],
                          fields["request_id"]), ("POST", "list", "avatars", 200, "203.0.113.50", "req-1"))
        self.assertNotIn("object", fields)
        fields = fields_of("supabase-storage", STORAGE_OLD)
        self.assertEqual((fields["access"], fields["bucket"], fields["object"], fields["status"], fields["client_ip"],
                          fields["error"]), ("public", "site", "index.html", 404, "192.0.2.10", "Object not found"))
        self.assertNotIn("user_agent", fields)

    def test_paths(self):
        cases = {
            "/object/public/b/x/y.png": ("public", "b", "x/y.png"),
            "/storage/v1/object/authenticated/b/f": ("authenticated", "b", "f"),
            "/object/list/b": ("list", "b", None),
            "/object/b/f.txt": ("object", "b", "f.txt"),
            "/object/move": ("move", None, None),
            "/object/upload/sign/b/f": ("upload_sign", "b", "f"),
            "/render/image/sign/b/i.png": ("sign", "b", "i.png"),
            "/bucket": ("bucket", None, None),
            "/bucket/avatars/empty": ("bucket", "avatars", None),
            "/upload/resumable/abc": ("resumable", None, None),
            "/storage/v1x/object/public/b/f": (None, None, None),
            "/object/list-v2/private": ("list", "private", None),
            "/storage/v1/object/list-v2/private": ("list", "private", None),
            "/storage/v1/s3/private/2026/f.pdf": ("s3", "private", "2026/f.pdf"),
            "/s3/private/f.pdf": ("s3", "private", "f.pdf"),
            "/rest/v1/x": (None, None, None),
            None: (None, None, None),
        }
        for path, expected in cases.items():
            with self.subTest(path):
                self.assertEqual(storage_target(path), expected)

    def test_s3_protocol(self):
        """Supabase's S3 endpoint: /s3/<bucket>/<key> is an object, a GET of a bucket with no query or a listing's
        is a listing (ListObjectsV2 is ?list-type=2), and any other bucket request reads or sets the bucket."""
        cases = (("/storage/v1/s3/private", "GET", "list-type=2&prefix=a", ("s3_list", "private", None)),
                 ("/s3/private/", "GET", None, ("s3_list", "private", None)),
                 ("/s3", "GET", None, ("s3_list", None, None)),
                 ("/s3/private", "GET", "location", ("s3", "private", None)),
                 ("/s3/private", "PUT", None, ("s3", "private", None)),
                 ("/s3/private/x.html", "PUT", None, ("s3", "private", "x.html")))
        for path, method, query, expected in cases:
            with self.subTest(path=path, method=method, query=query):
                self.assertEqual(storage_target(path, method, query), expected)
        record = json.loads(json.dumps(STORAGE_SIGNED))
        record["log_attributes"]["req.url"] = "/storage/v1/s3/private?list-type=2&prefix=inv"
        fields = fields_of("supabase-storage", record)
        self.assertEqual((fields["access"], fields["bucket"], fields["query"]), ("s3_list", "private",
                                                                                 "list-type=2&prefix=inv"))
        self.assertNotIn("object", fields)


def read_file(test, records):
    """A FileReader over records written one a line, read as the source sniffing chooses, and its events."""
    folder = tempfile.mkdtemp(prefix="stillopen-supabase-")
    test.addCleanup(shutil.rmtree, folder, True)
    path = os.path.join(folder, "export.jsonl")
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("".join(json.dumps(record) + "\n" for record in records))
    reader = logsources.FileReader(path, "export.jsonl", logsources.sniff(path))
    return reader, list(reader)


class SignedLinkTest(unittest.TestCase):
    """A signed link's token is hidden wherever a Supabase source can meet it."""

    def edge(self):
        url = "/storage/v1/object/sign/invoices/a.pdf"
        return {"timestamp": "2026-12-06T21:14:03.512Z", "source": "edge_logs",
                "event_message": "GET | 200 | 198.51.100.7 | r1 | https://%s.supabase.co%s?token=%s | curl/8.5" % (
                    "abcdefghijklmnopqrst", url, SIGNED),
                "metadata": [{"request": [{"method": "GET", "path": url, "search": "?token=" + SIGNED,
                                           "headers": [{"cf_connecting_ip": "198.51.100.7"}]}],
                              "response": [{"status_code": 200}]}]}

    def test_the_api_gateway_hides_it(self):
        events = logsources.events_from_records("supabase-api", [self.edge()])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["query"], "token=" + link_hash(SIGNED))
        self.assertNotIn(SIGNED[-12:], json.dumps(events[0]))
        summary = logsources.get("supabase-api").summary(events[0])
        self.assertEqual(summary, "GET /storage/v1/object/sign/invoices/a.pdf?token=%s from 198.51.100.7, status 200"
                         % link_hash(SIGNED))

    def test_storage_errors_and_encoded_referers(self):
        record = json.loads(json.dumps(STORAGE_SIGNED))
        record["log_attributes"]["res.statusCode"] = "400"
        record["log_attributes"]["rawError"] = "InvalidSignature for /object/sign/invoices/a.pdf?token=" + SIGNED
        record["log_attributes"]["req.headers.referer"] = (
            "https://app.example/login?next=%2Fobject%2Fsign%2Fa.pdf%3Ftoken%3D" + SIGNED + "%26download%3D1")
        self.assertIn(SIGNED, json.dumps(record), "positive control: the record holds the link three times")
        (event,) = logsources.events_from_records("supabase-storage", [record])
        self.assertNotIn(SIGNED[-12:], json.dumps(event))
        self.assertEqual(event["error"], "InvalidSignature for /object/sign/invoices/a.pdf?token=" + link_hash(SIGNED))
        self.assertEqual(event["referer"], "https://app.example/login?next=%2Fobject%2Fsign%2Fa.pdf%3Ftoken%3D"
                         + link_hash(SIGNED) + "%26download%3D1")

    def test_spellings(self):
        for text in ("/object/sign/a.pdf?x=1;token=%s", "/object/sign/a.pdf?Token=%s", "next=%%26token%%3D%s",
                     "token=%s&x=1"):
            with self.subTest(text):
                self.assertEqual(hide_signed_tokens(text % SIGNED), text % link_hash(SIGNED))
        for text in ("/object/public/a.png?page_token=abc&x=1", "/object/public/tokens=a", ""):
            with self.subTest(text):
                self.assertEqual(hide_signed_tokens(text), text)

    def test_percent_encoded_names(self):
        """The server decodes a parameter's name before reading it, so %74oken= is token= and must be hidden too."""
        for text in ("/object/sign/a.pdf?%%74oken=%s", "/object/sign/a.pdf?x=1&TOKEN%%3D%s",
                     "/object/sign/a.pdf?t%%6Fk%%65n=%s&download", "next=%%2Fa.pdf%%3F%%74oken%%3D%s%%26x%%3D1"):
            with self.subTest(text):
                self.assertEqual(hide_signed_tokens(text % SIGNED), text % link_hash(SIGNED))
        for text in ("/object/public/a.png?page%5Ftoken=abc", "/object/public/a.png?%74okens=abc",
                     "/object/public/a%3Ftoken.png", "100%"):
            with self.subTest(text):
                self.assertEqual(hide_signed_tokens(text), text)
        record = json.loads(json.dumps(STORAGE_SIGNED))
        record["log_attributes"]["req.url"] = "/object/sign/invoices/a.pdf?%74oken=" + SIGNED
        (event,) = logsources.events_from_records("supabase-storage", [record])
        self.assertEqual(event["signed_link"], link_hash(SIGNED))
        self.assertNotIn(SIGNED[-12:], json.dumps(event))


class ApiKeyRoleTest(unittest.TestCase):
    def test_the_apikey_role_stands_apart(self):
        """A browser app built with the service key sends apikey=service_role while the signed-in user's token rides
        in Authorization: jwt_role is the user's, apikey_role the key's."""
        sb = [{"jwt": [{"authorization": [{"payload": [{"role": "authenticated"}]}],
                        "apikey": [{"payload": [{"role": "service_role"}]}]}]}]
        record = {"timestamp": "2026-12-06T21:14:03.512Z", "source": "edge_logs", "metadata": [{
            "request": [{"method": "GET", "path": "/rest/v1/invoices", "sb": sb,
                         "headers": [{"cf_connecting_ip": "198.51.100.7"}]}], "response": [{"status_code": 200}]}]}
        fields = fields_of("supabase-api", record)
        self.assertEqual((fields["jwt_role"], fields["apikey_role"]), ("authenticated", "service_role"))
        self.assertEqual(logsources.get("supabase-api").summary(fields),
                         "GET /rest/v1/invoices from 198.51.100.7, status 200, role authenticated, key service_role")
        text = RULE % {"title": "Service key in a request", "service": "api_gateway",
                       "selection": "        apikey_role: service_role"}
        self.assertEqual(len(hunt_engine.hits_for_records(user_rules({"k.yml": text}), "supabase-api", [record])), 1)


class MixedTablesTest(unittest.TestCase):
    def test_rows_of_another_table_are_skipped_not_relabelled(self):
        """An export mixing tables is read as the source most rows belong to; the other rows are skipped and counted,
        and their text is never kept under the wrong source."""
        reader, events = read_file(self, [PG_DDL] * 11 + [STORAGE_SIGNED] * 9)
        self.assertEqual(reader.source.name, "supabase-postgres")
        self.assertEqual((len(events), reader.events, reader.skipped), (11, 11, 9))
        self.assertEqual({event["_source"] for event in events}, {"supabase-postgres"})
        self.assertNotIn(SIGNED[:20], json.dumps(events))
        self.assertEqual(reader.skipped_refs, ["export.jsonl:12", "export.jsonl:13", "export.jsonl:14"])
        self.assertEqual(logsources.events_from_records("supabase-auth", [PG_DDL]), [])
        self.assertEqual(len(logsources.events_from_records("supabase-postgres", [PG_OLD])), 1)


class FunctionsTest(unittest.TestCase):
    def test_request_and_console_lines(self):
        self.assertEqual(fields_of("supabase-functions", FUNCTION_EDGE), {
            "log_type": "request", "method": "POST", "path": "/functions/v1/send-email", "query": "lang=en",
            "function_name": "send-email", "status": 500, "user_agent": "Deno/2.1", "execution_time_ms": 1234.5,
            "function_id": "fn-1", "deployment_id": "dep-9", "version": "7", "execution_id": "ex-1"})
        self.assertEqual(fields_of("supabase-functions", FUNCTION_CONSOLE), {
            "log_type": "console", "function_id": "fn-1", "execution_id": "ex-1", "message": "Error: boom",
            "level": "error", "event_type": "UncaughtException"})
        source = logsources.get("supabase-functions")
        self.assertEqual(source.summary(fields_of("supabase-functions", FUNCTION_EDGE)),
                         "POST /functions/v1/send-email, status 500, 1234.5 ms")
        self.assertEqual(source.summary(fields_of("supabase-functions", FUNCTION_CONSOLE)),
                         "function fn-1 error UncaughtException: Error: boom")

    def test_the_attribute_level_wins(self):
        """The function's own level, in log_attributes, before the endpoint's severity_text column."""
        console = json.loads(json.dumps(FUNCTION_CONSOLE))
        console["severity_text"] = "INFO"
        self.assertEqual(fields_of("supabase-functions", console)["level"], "error")
        del console["log_attributes"]["level"]
        self.assertEqual(fields_of("supabase-functions", console)["level"], "INFO")

    def test_older_shape_without_a_table(self):
        fields = fields_of("supabase-functions", FUNCTION_OLD)
        self.assertEqual((fields["log_type"], fields["function_name"], fields["status"], fields["path"]),
                         ("request", "hello", 404, "/functions/v1/hello/x"))
        self.assertEqual((function_name("/hello"), function_name("/"), function_name(None)), ("hello", None, None))

    def test_a_console_line_cannot_pose_as_a_request(self):
        """What a function prints is not read as the log's own fields."""
        console = json.loads(json.dumps(FUNCTION_CONSOLE))
        console["event_message"] = json.dumps({"status": 200, "method": "GET", "function_id": "fn-forged"})
        fields = fields_of("supabase-functions", console)
        self.assertEqual((fields["log_type"], fields["function_id"]), ("console", "fn-1"))
        self.assertNotIn("status", fields)


class PoolerTest(unittest.TestCase):
    def test_pooler_line(self):
        self.assertEqual(fields_of("supabase-pooler", POOLER), {
            "event_message": 'ClientHandler: Exchange error: "Tenant or user not found"', "severity": "ERROR",
            "user_name": "postgres.abcdefghijklmnopqrst", "database_name": "postgres", "client_ip": "203.0.113.61"})
        bare = {"timestamp": "2026-12-06T23:00:00Z", "event_message": "ClientHandler: Tenant or user not found"}
        self.assertEqual(fields_of("supabase-pooler", bare), {"event_message": bare["event_message"]})


def claimants(record):
    """The sources that recognise a record, leaving out app logs (tried last, they take any record with a time)."""
    return [source.name for source in logsources.SOURCES.values() if source.name != "app" and source.recognise(record)]


class RecognitionTest(unittest.TestCase):
    def test_a_named_table_decides(self):
        cases = ((PG_DDL, "supabase-postgres"), (PG_FAILED["data"], "supabase-postgres"),
                 (STORAGE_SIGNED, "supabase-storage"), (FUNCTION_EDGE, "supabase-functions"),
                 (FUNCTION_CONSOLE, "supabase-functions"), (POOLER, "supabase-pooler"))
        for record, name in cases:
            with self.subTest(name):
                self.assertEqual(claimants(record), [name])
        edge = {"timestamp": 1, "source": "edge_logs", "log_attributes": {"request.path": "/functions/v1/x"}}
        self.assertEqual(claimants(edge), ["supabase-api"])

    def test_without_a_table(self):
        for record, name in ((PG_OLD, "supabase-postgres"), (STORAGE_OLD, "supabase-storage"),
                             (FUNCTION_OLD, "supabase-functions")):
            with self.subTest(name):
                self.assertEqual(claimants(record), [name])

    def test_sniffing_and_folders(self):
        root = tempfile.mkdtemp(prefix="stillopen-sniff-")
        self.addCleanup(shutil.rmtree, root, True)
        files = {"pg.jsonl": [PG_DDL, PG_FAILED, PG_OLD], "st.json": [STORAGE_SIGNED, STORAGE_LIST, STORAGE_OLD],
                 "fn.jsonl": [FUNCTION_EDGE, FUNCTION_CONSOLE, FUNCTION_OLD], "pool.jsonl": [POOLER, POOLER]}
        for name, records in files.items():
            with open(os.path.join(root, name), "w", encoding="utf-8", newline="\n") as handle:
                if name.endswith(".json"):
                    handle.write(json.dumps({"result": records}))
                else:
                    handle.write("\n".join(json.dumps(record) for record in records) + "\n")
        sniffed = {name: logsources.sniff(os.path.join(root, name)) for name in files}
        self.assertEqual(sniffed, {"pg.jsonl": "supabase-postgres", "st.json": "supabase-storage",
                                   "fn.jsonl": "supabase-functions", "pool.jsonl": "supabase-pooler"})
        for name in ("supabase-postgres", "supabase-pooler", "supabase-storage", "supabase-functions"):
            self.assertEqual(logsources.folder_source(name + "/x.jsonl"), name)

    def test_logsource_matching(self):
        names = lambda ls: [s.name for s in logsources.for_logsource(ls)]  # noqa: E731
        self.assertEqual(names({"product": "supabase", "service": "postgres"}), ["supabase-postgres"])
        self.assertEqual(names({"product": "supabase", "service": "pooler"}), ["supabase-pooler"])
        self.assertEqual(names({"product": "supabase", "service": "supavisor"}), ["supabase-pooler"])
        self.assertEqual(names({"product": "supabase", "service": "storage"}), ["supabase-storage"])
        self.assertEqual(names({"product": "supabase", "service": "functions"}), ["supabase-functions"])
        self.assertEqual(len(names({"product": "supabase"})), 7)


RULE = """\
title: %(title)s
logsource:
    product: supabase
    service: %(service)s
detection:
    selection:
%(selection)s
    condition: selection
level: high
"""


def rule(title, service, selection):
    lines = "\n".join("        %s" % line for line in selection)
    return RULE % {"title": title, "service": service, "selection": lines}


class BindingTest(unittest.TestCase):
    """A rule for each new logsource loads, runs on that source's records, and says when it cannot see."""

    def test_rules_fire_on_their_source(self):
        ruleset = user_rules({
            "pg.yml": rule("Row security off", "postgres", ["statement|contains: DISABLE ROW LEVEL SECURITY"]),
            "pool.yml": rule("Pooler user probing", "pooler", ["event_message|contains: Tenant or user not found"]),
            "st.yml": rule("Signed link used", "storage", ["access: sign", "method: GET", "signed_link|exists: true"]),
            "fn.yml": rule("Function failing", "functions", ["log_type: request", "status|gte: 500"]),
        })
        self.assertEqual(sorted((r.key, r.status) for r in ruleset.reported()),
                         [("fn", "ready"), ("pg", "ready"), ("pool", "ready"), ("st", "ready")])
        cases = (("supabase-postgres", [PG_DDL, PG_WORKER], "pg"), ("supabase-pooler", [POOLER], "pool"),
                 ("supabase-storage", [STORAGE_SIGNED, STORAGE_LIST], "st"),
                 ("supabase-functions", [FUNCTION_EDGE, FUNCTION_CONSOLE], "fn"))
        for source, records, key in cases:
            with self.subTest(key):
                hits = hunt_engine.hits_for_records(ruleset, source, records)
                self.assertEqual([hit["rule"] for hit in hits], [key])

    def test_unknown_fields_and_blind_fields(self):
        ruleset = user_rules({"x.yml": rule("Bad", "postgres", ["client_addr: 203.0.113.1"])})
        self.assertIn("never has: client_addr", ruleset.by_key("x").reason)
        ruleset = user_rules({"t.yml": rule("Truncate", "postgres", ["audit_command: TRUNCATE"])})
        hits, stats, _ = hunt_engine.run(ruleset, logsources.events_from_records("supabase-postgres", [PG_DDL]))
        (row,) = hunt_engine.rule_rows(ruleset, hits, stats)
        self.assertEqual((row["status"], row["reason"]), ("ran", "these logs never had audit_command"))
        hits, stats, _ = hunt_engine.run(ruleset, logsources.events_from_records("supabase-postgres",
                                                                                 [PG_DDL, PG_AUDIT]))
        (row,) = hunt_engine.rule_rows(ruleset, hits, stats)
        self.assertEqual((row["status"], row["reason"], row["hits"]), ("ran", "", 0))

    def test_metrics_kinds(self):
        events = logsources.events_from_records("supabase-postgres", [PG_DDL, PG_FAILED, PG_AUDIT])
        events += logsources.events_from_records("supabase-storage", [STORAGE_SIGNED])
        events += logsources.events_from_records("supabase-functions", [FUNCTION_EDGE, FUNCTION_CONSOLE])
        events += logsources.events_from_records("supabase-pooler", [POOLER])
        self.assertEqual([hunt_commands._kind(event) for event in events],
                         ["ALTER TABLE", "FATAL 28P01", "DELETE", "GET sign", "POST 5xx", "UncaughtException",
                          "ERROR"])


if __name__ == "__main__":
    unittest.main()
