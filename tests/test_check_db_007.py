import unittest

import _path  # noqa: F401
from checks import db_007
from fixtures import TempProject, demo_app, run_check, where


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        self.assertEqual(where(run_check(db_007, demo_app("vulnerable"))), [("lib/yearlySummary.ts", 10)])

    def test_fixed_app(self):
        self.assertEqual(run_check(db_007, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def found(self, source, path, more=None):
        with TempProject(dict({path: source}, **(more or {}))) as root:
            return run_check(db_007, root)["findings"]

    def lines(self, source, path="lib/events.ts", more=None):
        return [(f["files"][0]["line"], f["severity"]) for f in self.found(source, path, more)]

    def test_more_rows_than_the_api_returns(self):
        query = "const { data } = await supabase.from('events').select('amount').eq('user_id', id)%s;\n"
        cases = {
            "a limit": query % ".limit(5000)",
            "a separator": query % ".limit(10_000)",
            "a product": query % ".limit(3 * 366)",
            "a range": query % ".range(0, 4999)",
            "after an order": query % ".order('id').limit(5000)",
            "with types": query % ".limit(5000).returns<Row[]>()",
            "a function's rows": "const { data } = await supabase.rpc('events_of', { id }).limit(5000);\n",
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.lines(source), [(1, "low")])
        held = "import { MAX } from './limits';\n" + query % ".limit(MAX)"
        self.assertEqual(self.lines(held, more={"lib/limits.ts": "export const MAX = 2000;\n"}), [(2, "low")])
        steps = "let query = supabase.from('events').select('*');\nquery = query.eq('id', id);\nconst { data } = await query.limit(5000);\n"
        self.assertEqual(self.lines(steps), [(3, "low")])

    def test_what_is_done_with_the_rows_sets_the_severity(self):
        body = ("export async function %s(id) {\n  const { data } = await supabase.from('events').select('*').limit(5000);\n"
                "  %s\n}\n")
        for name, use, severity in (("total", "return data.reduce((sum, row) => sum + row.amount, 0);", "medium"),
                                    ("byDay", "const days = new Map(data.map((row) => [row.day, row]));\n  return days;", "medium"),
                                    ("exportRows", "return toFile(data);", "medium"),
                                    ("latest", "return data;", "low")):
            with self.subTest(name):
                self.assertEqual(self.lines(body % (name, use)), [(2, severity)])

    def test_pages_larger_than_the_api_returns(self):
        loop = ("const PAGE = %d;\nexport async function all() {\n  const rows = [];\n  for (let from = 0; ; from += PAGE) {\n"
                "    const { data } = await supabase.from('events').select('*').range(from, from + PAGE - 1);\n"
                "    rows.push(...data);\n    if (data.length < PAGE) return rows;\n  }\n}\n")
        found = self.found(loop % 5000, "lib/events.ts")
        self.assertEqual([(f["files"][0]["line"], f["severity"]) for f in found], [(5, "medium")])
        self.assertIn("a loop takes for the last one", " ".join(step["text"] for step in found[0]["trace"]))
        self.assertEqual(self.lines(loop % 1000), [])
        numbered = "const { data } = await supabase.from('events').select('*').range(page * SIZE, (page + 1) * SIZE - 1);\n"
        self.assertEqual(self.lines("const SIZE = 2000;\n" + numbered), [(2, "medium")])

    def test_the_projects_own_limit(self):
        source = "const { data } = await supabase.from('events').select('*').limit(5000);\n"
        config = "[api]\nenabled = true\nmax_rows = %s # rows\n"
        found = self.found(source, "lib/events.ts", {"supabase/config.toml": config % "2_000"})[0]
        self.assertIn("returns at most 2,000 (max_rows in supabase/config.toml)", found["actually"])
        self.assertEqual(self.lines(source, more={"supabase/config.toml": config % "10000"}), [])
        self.assertEqual(self.lines(source, more={"supabase/config.json": '{"api": {"max_rows": 10000}}'}), [])

    def test_queries_that_are_fine_or_not_supabases(self):
        cases = {
            "at the limit": "await supabase.from('events').select('*').limit(1000);\n",
            "a count": "await supabase.from('events').select('*', { count: 'exact', head: true }).limit(5000);\n",
            "a joined table's rows": "await supabase.from('users').select('*, events(*)').limit(5000, { referencedTable: 'events' });\n",
            "a number worked out": "await supabase.from('events').select('*').limit(Math.min(n, 5000));\n",
            "Drizzle": "await db.select().from(events).limit(5000);\n",
            "an array": "items.limit(5000);\n",
            "a comment": "// await supabase.from('events').select('*').limit(5000);\n",
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.lines(source), [])

    def test_python(self):
        source = ("MOST = 5000\n\n\ndef total(client, user_id):\n"
                  "    rows = client.table('events').select('amount').eq('user_id', user_id).limit(%s).execute().data\n"
                  "    return sum(row['amount'] for row in rows)\n")
        self.assertEqual(self.lines(source % "MOST", "app/usage.py"), [(5, "medium")])
        self.assertEqual(self.lines(source % "10_000", "app/usage.py"), [(5, "medium")])
        self.assertEqual(self.lines(source % "1000", "app/usage.py"), [])
        self.assertEqual(self.lines("def show(client):\n    return client.table('events').select('*').range(0, 1999).execute()\n",
                                    "app/usage.py"), [(2, "low")])


if __name__ == "__main__":
    unittest.main()
