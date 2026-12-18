"""siem/: every rule the hunt reports is a query for each SIEM or listed with why it is not, and hunt.py export writes
the events those queries read."""
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

import _path  # noqa: F401
from _path import ROOT
import hunt
import make_logs
from fixtures import specs
from lib import hunt_rules
from test_sigma_yaml import missing

sys.path.insert(0, os.path.join(ROOT, "tools"))
import siem_queries  # noqa: E402

FILES = {"splunk": siem_queries.SPLUNK, "sentinel": siem_queries.SENTINEL, "elastic": siem_queries.ELASTIC}


def read(rel):
    with open(os.path.join(ROOT, "siem", *rel.split("/")), encoding="utf-8") as handle:
        return handle.read()


def reported_keys():
    return sorted(rule.key for rule in hunt_rules.load_rules(specs=specs(), config=hunt_rules.load_config()).reported())


class SiemFilesTest(unittest.TestCase):
    def setUp(self):
        self.readme = read("README.md")
        self.keys = reported_keys()

    def written(self, target):
        text = read(FILES[target])
        if target == "splunk":
            return re.findall(r"^\[stillopen ([A-Z]+-\d+): ", text, re.M)
        return re.findall(r"^// ([A-Z]+-\d+): ", text, re.M)

    def left_out(self, target):
        name = dict((t, n) for t, n, _p in siem_queries.TARGETS)[target]
        section = self.readme.split("### %s (" % name, 1)[1].split("\n### ", 1)[0]
        return re.findall(r"\b(?:HUNT|[A-Z]{2,4})-\d{3}\b", section.split("\n", 1)[1])

    def test_every_rule_is_written_or_left_out_with_a_reason(self):
        self.assertGreater(len(self.keys), 200, "positive control: the rules were loaded")
        for target in FILES:
            with self.subTest(target):
                written, left_out = self.written(target), self.left_out(target)
                self.assertEqual(len(written), len(set(written)), "a rule written twice")
                self.assertEqual(sorted(written + left_out), self.keys)
                self.assertIn("| %d of %d |" % (len(written), len(self.keys)), self.readme)

    def test_the_readme_gives_the_same_counts(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
            readme = handle.read()
        self.assertIn("Splunk saved searches (%d of %d), KQL for Microsoft Sentinel (%d) and ES|QL for Elastic (%d)" % (
            len(self.written("splunk")), len(self.keys), len(self.written("sentinel")), len(self.written("elastic"))),
            readme)

    def test_the_sentinel_columns(self):
        columns = json.loads(read(siem_queries.COLUMNS))
        self.assertEqual((columns["TimeGenerated"], columns["stillopen_source"]), ("datetime", "string"))
        self.assertLessEqual(set(columns.values()), {"datetime", "string", "long", "bool", "dynamic"})
        self.assertEqual((columns["status"], columns["sc_status"], columns["livemode"]), ("long", "long", "bool"))
        self.assertFalse([name for name in columns if "-" in name or "." in name])
        text = self.queries("sentinel")
        for name in ("cs_uri_stem", "client_ip", "jwt_role", "mcp_method"):
            self.assertIn(name, columns)
            self.assertIn(name, text)

    def test_the_kql_checker_is_pinned_with_its_hash(self):
        folder = os.path.join(ROOT, "tools", "kql_check")
        with open(os.path.join(folder, "package.json"), encoding="utf-8") as handle:
            wanted = json.load(handle)["dependencies"]["@kusto/language-service-next"]
        with open(os.path.join(folder, "package-lock.json"), encoding="utf-8") as handle:
            locked = json.load(handle)["packages"]["node_modules/@kusto/language-service-next"]
        self.assertRegex(wanted, r"^\d+\.\d+\.\d+$", "an exact version")
        self.assertEqual(locked["version"], wanted)
        self.assertTrue(locked["integrity"].startswith("sha512-"))
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as handle:
            self.assertIn("npm ci --ignore-scripts", handle.read())

    def test_splunk_converts_nearly_every_rule(self):
        self.assertGreaterEqual(len(self.written("splunk")), len(self.keys) - 2)

    def queries(self, target):
        """The query lines alone: no comments, titles or descriptions, which may name a field as the hunt does."""
        text = read(FILES[target])
        if target == "splunk":
            return "\n".join(part.split("\nsearch = ", 1)[1] for part in text.split("\n\n[stillopen ")[1:])
        return "\n".join(line for line in text.split("\n") if line and not line.startswith("//"))

    def test_queries_read_the_exported_source_and_names(self):
        for target in FILES:
            text = self.queries(target)
            with self.subTest(target):
                self.assertIn("stillopen_source", text)
                self.assertNotRegex(text, r"\b(?:cs|sc|c)-[a-z]", "a field name kept its hyphen")
        sentinel = [block for block in read(siem_queries.SENTINEL).split("\n\n") if block.startswith("// ")][1:]
        self.assertEqual(len(sentinel), len(self.written("sentinel")))
        for block in sentinel:
            self.assertRegex(block, r"StillopenEvents\n\s*\| where ", block.split("\n")[0])
        self.assertEqual(read(siem_queries.ELASTIC).count("from stillopen-* "), len(self.written("elastic")))

    def test_a_splunk_search_is_one_setting_over_continued_lines(self):
        text = read(siem_queries.SPLUNK)
        for stanza in text.split("\n\n[stillopen ")[1:]:
            lines = stanza.rstrip("\n").split("\n")
            self.assertTrue(lines[1].startswith("description = "), lines[0])
            self.assertTrue(lines[2].startswith("search = "), lines[0])
            for line in lines[2:-1]:
                self.assertTrue(line.endswith(" \\"), (lines[0], line))
            self.assertFalse(lines[-1].endswith("\\"), lines[0])

    def test_the_files_are_current(self):
        try:
            import sigma.backends.elasticsearch  # noqa: F401
            import sigma.backends.kusto  # noqa: F401
            import sigma.backends.splunk  # noqa: F401
        except ImportError:
            missing(self, "pySigma's Splunk, Kusto and Elasticsearch converters")
        for rel, text in siem_queries.build().items():
            with self.subTest(rel):
                self.assertEqual(read(rel), text, "run python tools/siem_queries.py")


class KqlFixTest(unittest.TestCase):
    def setUp(self):
        siem_queries._TYPES.clear()
        siem_queries._TYPES.update({"status": "long", "title": "string", "livemode": "bool"})

    def test_booleans_compare_with_equals(self):
        self.assertEqual(siem_queries._kql_fix('x == 1 and livemode =~ false and not(a !~ true)'),
                         "x == 1 and livemode == false and not(a != true)")

    def test_a_kql_word_as_a_column_gets_brackets_outside_strings(self):
        self.assertEqual(siem_queries._kql_fix('title contains "the title" and isnotempty(title) and subtitle == \'title\''),
                         "['title'] contains \"the title\" and isnotempty(['title']) and subtitle == 'title'")

    def test_numbers_for_a_number_column(self):
        self.assertEqual(siem_queries._kql_fix('status in~ ("401", "403") and code in~ ("401")'),
                         'status in (401, 403) and code in~ ("401")')

    def test_strings_that_look_like_booleans_stay(self):
        self.assertEqual(siem_queries._kql_fix('note =~ "x =~ true"'), 'note =~ "x =~ true"')


class ExportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="stillopen-export-")
        make_logs.write(os.path.join(cls.root, "logs"))
        out = io.StringIO()
        cls.code = hunt.main(["export", os.path.join(cls.root, "logs"), "--out", os.path.join(cls.root, "export")], out)
        cls.said = out.getvalue()
        with open(os.path.join(cls.root, "export", "events.jsonl"), encoding="utf-8") as handle:
            cls.rows = [json.loads(line) for line in handle]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_every_event_is_written_once_with_its_time_and_source(self):
        self.assertEqual(self.code, 0)
        self.assertEqual(len(self.rows), 1089)
        self.assertIn("Wrote 1,089 events", self.said)
        for row in self.rows:
            self.assertRegex(row["@timestamp"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
            self.assertIn(row["stillopen_source"], ("app", "supabase-auth", "supabase-api", "vercel-requests",
                                                    "stripe-events", "webserver"))

    def test_names_have_no_hyphens(self):
        names = {name for row in self.rows for name in row}
        self.assertIn("cs_uri_stem", names)
        self.assertFalse([name for name in names if "-" in name])

    def test_the_folder_keeps_git_out(self):
        with open(os.path.join(self.root, "export", ".gitignore"), encoding="utf-8") as handle:
            self.assertIn("*", handle.read())

    def test_missing_logs_fail_plainly(self):
        out = io.StringIO()
        self.assertEqual(hunt.main(["export", os.path.join(self.root, "none"), "--out", self.root], out), 1)
        self.assertIn("Export failed: No logs at", out.getvalue())


if __name__ == "__main__":
    unittest.main()
