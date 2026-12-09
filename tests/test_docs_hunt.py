"""docs/hunt.md keeps up with hunt.py: every command, every scan option and every profile is in it."""
import argparse
import io
import os
import re
import unittest
from contextlib import redirect_stdout

import _path  # noqa: F401
from _path import ROOT
import hunt
from lib import hunt_commands, logsources, paths

DOC = os.path.join(ROOT, "docs", "hunt.md")


def scan_options():
    """Every long option hunt.py's scan takes, read from its own help."""
    out = io.StringIO()
    with redirect_stdout(out):
        try:
            hunt.main(["--help"], out)
        except SystemExit:
            pass
    return sorted(set(re.findall(r"(?<![\w-])(--[a-z][a-z-]+)", out.getvalue())) - {"--help"})


class HuntDocTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(DOC, encoding="utf-8") as handle:
            cls.doc = handle.read()

    def test_every_command(self):
        for command in hunt_commands.COMMANDS:
            self.assertIn("hunt.py %s" % command, self.doc, command)

    def test_every_scan_option(self):
        options = scan_options()
        self.assertIn("--workers", options, "positive control: the help was read")
        for option in options:
            self.assertIn("`%s" % option, self.doc, option)

    def test_every_profile(self):
        for profile in hunt.PROFILES:
            self.assertIn("`%s`" % profile, self.doc, profile)

    def test_every_source_and_field(self):
        """Each source has its folder, its row of accepted formats and its row of fields, naming every field."""
        tables = self.doc.split("## Field names", 1)
        self.assertEqual(len(tables), 2, "positive control: the field table was found")
        for name, source in logsources.SOURCES.items():
            with self.subTest(name):
                self.assertIn("`%s/`" % name, self.doc)
                self.assertRegex(self.doc, r"\n\| `%s` \| `" % re.escape(name))
                row = [line for line in tables[1].splitlines() if line.startswith("| ") and "`%s`" % name in
                       line.split(" | ")[0]]
                self.assertEqual(len(row), 1, name)
                for field in source.fields or ():
                    self.assertIn("`%s`" % field, row[0], field)

    def test_every_placeholder(self):
        """Each placeholder a bundled rule uses has its row, naming every rule that needs it, and nothing else."""
        used = {}
        for folder in (paths.HUNT_RULES_DIR, paths.CHECKS_DIR):
            for base, _dirs, names in os.walk(folder):
                for name in names:
                    if not name.endswith((".yml", ".md")):
                        continue
                    with open(os.path.join(base, name), encoding="utf-8") as handle:
                        text = handle.read()
                    key = re.match(r"[A-Z]+-\d+", name).group(0)
                    for placeholder in re.findall(r"'%([a-z_]+)%'", text):
                        used.setdefault(placeholder, set()).add(key)
        self.assertIn("spa_index_bytes", used, "positive control: the rules were read")
        table = self.doc.split("| Placeholder | What to put in it | Rules that need it |", 1)
        self.assertEqual(len(table), 2, "positive control: the placeholder table was found")
        table = table[1].split("\n\n", 1)[0]
        rows = dict(re.findall(r"\n\| `([a-z_]+)` \| [^|\n]+ \| ([^|\n]+) \|", table))
        self.assertEqual(sorted(rows), sorted(used))
        for placeholder, keys in used.items():
            self.assertEqual(sorted(rows[placeholder].split(", ")), sorted(keys), placeholder)

    def test_the_pack_by_folder(self):
        """The pack's table has a row per folder with its number of rules, and the total adds up."""
        counts = {}
        for name in os.listdir(paths.HUNT_RULES_DIR):
            folder = os.path.join(paths.HUNT_RULES_DIR, name)
            if name != "checks" and os.path.isdir(folder):
                counts[name] = len([item for item in os.listdir(folder) if item.endswith(".yml")])
        found = re.findall(r"\n\| `([a-z-]+)` \| (\d+) \| ", self.doc)
        rows = {name: int(count) for name, count in found}
        self.assertEqual(len(found), len(rows), "each folder has one row")
        self.assertEqual(rows, counts)
        self.assertIn("**The hunt pack**: %d rules" % sum(counts.values()), self.doc)


if __name__ == "__main__":
    unittest.main()
