"""The database rules' regular expressions stay fast on any statement, and a refused statement, which Postgres
logs as a statement line and again as an error line, counts once."""
import time
import unittest

import _path  # noqa: F401
from lib import hunt_engine
from test_hunt_pack import full_ruleset

SOURCE = "supabase-postgres"
LIMIT = 8000
# Statements built to make a backtracking engine work hard: keyword floods, long lists, unclosed comments and
# quotes, and the shape that once took minutes in HUNT-030 (the review's 7,931-character grant).
ADVERSARIAL = {
    "grant on/to repeated": "grant on x.y to x " * 440,
    "grant then on then to": "grant" + " on x.y" * 660 + " to x" * 660,
    "grant to to": "grant " + "to " * 2700,
    "policy role list": "create policy p on t to " + ", ".join("r%d" % n for n in range(1200)) + " using (x)",
    "policy parentheses": "create policy p on t for all using (" + "(a) " * 1500 + " with check (x)",
    "policy heads": 'create policy "a" on t for all to anon, ' * 200 + "using (" * 200,
    "grant object list": "grant select on " + ", ".join("s%d.t" % n for n in range(2000)),
    "schema list": "grant usage on schema " + "a, " * 2700,
    "functions": "create function f() " * 500,
    "deletes": "delete from t " * 600,
    "views": "create view v as " * 500,
    "roles": "create role x in role " * 400,
    "unclosed block comments": "/*" * 4000,
    "line comments": "--" * 4000,
    "quotes": '"' * 8000,
    "publications": "create publication p for " * 300,
    "triggers": "create trigger t on auth." * 300,
}


def statement(text, when=0, query=None, message=None):
    attrs = {"parsed.error_severity": "ERROR" if query else "LOG", "parsed.user_name": "postgres",
             "parsed.connection_from": "203.0.113.24", "parsed.sql_state_code": "42501" if query else "00000",
             "parsed.backend_type": "client backend"}
    if query:
        attrs["parsed.query"] = query
    return {"timestamp": 1796551200000000 + when * 1000000, "source": "postgres_logs",
            "event_message": message or ("statement: " + text), "log_attributes": attrs}


class SpeedTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ruleset = full_ruleset()

    def test_no_statement_makes_the_database_rules_slow(self):
        for label, text in ADVERSARIAL.items():
            with self.subTest(label):
                began = time.perf_counter()
                hunt_engine.hits_for_records(self.ruleset, SOURCE, [statement(text[:LIMIT])])
                self.assertLess(time.perf_counter() - began, 1.0)

    def test_a_long_statement_still_matches_in_time(self):
        """Positive control: the grant that ends a long, hostile statement is still found."""
        text = ("grant on x.y to x " * 440)[:7900] + "; GRANT SELECT ON auth.users TO anon"
        began = time.perf_counter()
        hits = hunt_engine.hits_for_records(self.ruleset, SOURCE, [statement(text)])
        self.assertLess(time.perf_counter() - began, 1.0)
        self.assertIn("HUNT-030", {hit["rule"] for hit in hits})


class OnceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ruleset = full_ruleset()

    def test_a_refused_statement_counts_once(self):
        cases = {
            "HUNT-024": "ALTER TABLE public.invoices DISABLE ROW LEVEL SECURITY",
            "HUNT-026": "CREATE POLICY p ON public.invoices FOR ALL USING (true)",
            "HUNT-028": "ALTER ROLE authenticated BYPASSRLS",
            "HUNT-029": "GRANT service_role TO authenticated",
            "HUNT-030": "GRANT SELECT ON auth.users TO anon",
            "HUNT-034": "DROP TABLE public.invoices",
            "HUNT-037": "ALTER ROLE reporting_reader WITH PASSWORD 'not-the-real-one'",
            "HUNT-150": "CREATE POLICY p ON public.orders FOR UPDATE USING (auth.uid() = user_id) WITH CHECK (true)",
            "HUNT-153": "CREATE VIEW public.user_emails AS SELECT id, email FROM auth.users",
            "HUNT-155": "CREATE PUBLICATION everything FOR ALL TABLES",
            "HUNT-157": "CREATE EVENT TRIGGER keep_open ON ddl_command_end EXECUTE FUNCTION public.reopen_tables()",
        }
        for key, sql in cases.items():
            with self.subTest(key):
                records = [statement(sql), statement(sql, query=sql, message="permission denied")]
                hits = [hit for hit in hunt_engine.hits_for_records(self.ruleset, SOURCE, records)
                        if hit["rule"] == key]
                self.assertEqual(len(hits), 1)


if __name__ == "__main__":
    unittest.main()
