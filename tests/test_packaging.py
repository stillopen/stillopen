"""The skill as people install it: SKILL.md, its references, and the plugin manifests."""
import json
import os
import re
import subprocess
import sys
import unittest

import _path  # noqa: F401
from _path import ROOT
from lib import paths, version

SKILL_MD = os.path.join(paths.SKILL_DIR, "SKILL.md")
REFERENCES = os.path.join(paths.SKILL_DIR, "references")
PLUGIN_JSON = os.path.join(paths.SKILL_DIR, ".claude-plugin", "plugin.json")
MARKETPLACE_JSON = os.path.join(ROOT, ".claude-plugin", "marketplace.json")
# The keys the Agent Skills specification defines, so the skill works in every client that reads it.
PORTABLE_KEYS = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
# Paths a skill document names, relative to the skill folder.
_SKILL_PATH = re.compile(r"(?:SKILL_DIR/|`)((?:scripts|references|checks|queries)/[\w./-]+?)(?=[`\"\s)]|$)")


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def frontmatter(text):
    """SKILL.md's frontmatter: top-level `key: value` lines and one level of indented children."""
    match = re.match(r"---\n(.*?)\n---\n", text, re.S)
    if not match:
        raise AssertionError("SKILL.md has no frontmatter")
    data, parent = {}, None
    for line in match.group(1).split("\n"):
        if not line.strip():
            continue
        key, _, value = line.strip().partition(":")
        if line.startswith((" ", "\t")):
            data[parent][key] = value.strip()
        elif value.strip():
            data[key], parent = value.strip(), None
        else:
            data[key], parent = {}, key
    return data


def skill_documents():
    yield SKILL_MD
    for name in sorted(os.listdir(REFERENCES)):
        yield os.path.join(REFERENCES, name)


class SkillTest(unittest.TestCase):
    def setUp(self):
        self.text = read(SKILL_MD)
        self.meta = frontmatter(self.text)

    def test_frontmatter_is_portable(self):
        self.assertLessEqual(set(self.meta), PORTABLE_KEYS)
        self.assertEqual(self.meta["name"], os.path.basename(paths.SKILL_DIR))
        self.assertRegex(self.meta["name"], r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
        self.assertLessEqual(len(self.meta["name"]), 64)
        # The Agent Skills specification allows 1,024 characters; Claude.ai's help centre says 200.
        self.assertLessEqual(len(self.meta["description"]), 200)
        self.assertNotRegex(self.meta["description"], r"[<>]")
        self.assertIn("Use when", self.meta["description"])
        self.assertLessEqual(len(self.meta["compatibility"]), 500)
        self.assertEqual(self.meta["license"], "MIT")

    def test_frontmatter_is_plain_yaml(self):
        """Unquoted values that a YAML parser reads as written: no ": ", no " #", no leading indicator."""
        values = [value for value in self.meta.values() if isinstance(value, str)]
        values += [value for value in self.meta["metadata"].values()]
        for value in values:
            self.assertNotIn(": ", value)
            self.assertNotIn(" #", value)
            self.assertFalse(value[:1] in "[]{}&*!|>'\"%@`,?:-#", value)
        try:
            import yaml
        except ImportError:
            return
        block = re.match(r"---\n(.*?)\n---\n", self.text, re.S).group(1)
        self.assertEqual(yaml.safe_load(block), self.meta)

    def test_skill_stays_short(self):
        self.assertLess(len(self.text.split("\n")), 500)

    def test_every_named_file_exists(self):
        named = set()
        for path in skill_documents():
            for rel in _SKILL_PATH.findall(read(path)):
                if "<" in rel:
                    continue
                named.add(rel)
                self.assertTrue(os.path.exists(os.path.join(paths.SKILL_DIR, *rel.split("/"))),
                                "%s names %s" % (os.path.basename(path), rel))
        for expected in ("scripts/recon.py", "scripts/audit.py", "scripts/snapshot.py", "scripts/probe.py",
                         "scripts/hunt.py", "scripts/collect.py", "references/snapshots.md",
                         "references/reasoning.md", "references/probes.md", "references/hunt.md",
                         "checks/PW-001.md", "queries/supabase/tables.sql"):
            self.assertIn(expected, named)

    def test_the_skill_folder_is_named_once(self):
        """Claude Code fills in the placeholder in SKILL.md only; the references use the name SKILL.md defines."""
        self.assertEqual(self.text.count("${CLAUDE_SKILL_DIR}"), 1)
        self.assertIn("`SKILL_DIR` stands for that folder", self.text)
        for path in skill_documents():
            if path != SKILL_MD:
                self.assertNotIn("CLAUDE_SKILL_DIR", read(path), path)

    def test_documented_flags_exist(self):
        """Every flag in a documented command is one the script accepts."""
        helps = {}
        checked = 0
        for path in skill_documents():
            for line in read(path).splitlines():
                calls = [(m.group(1), m.group(2)) for m in re.finditer(r"scripts/(\w+)\.py\"?([^|`]*)", line)]
                calls += [("snapshot", m.group(1)) for m in re.finditer(r"\bSNAP ([^|`]*)", line)]
                for script, rest in calls:
                    if script not in helps:
                        helps[script] = subprocess.run(
                            [sys.executable, os.path.join(paths.SCRIPTS_DIR, script + ".py"), "--help"],
                            capture_output=True, text=True, encoding="utf-8").stdout
                    for flag in re.findall(r"(?<![\w-])(--[a-z][a-z-]*)", rest):
                        checked += 1
                        self.assertRegex(helps[script], r"(?<![\w-])%s\b" % re.escape(flag),
                                         "%s: %s.py has no %s" % (os.path.basename(path), script, flag))
        self.assertGreaterEqual(checked, 15)

    def test_every_reference_is_reached_from_skill_md(self):
        for name in os.listdir(REFERENCES):
            self.assertIn("references/" + name, self.text)

    def test_reasoning_checks_named_in_skill_md(self):
        from lib import spec as speclib
        reasoning = sorted(check_id for check_id, spec in speclib.load_all(paths.CHECKS_DIR).items()
                           if "reasoning" in spec["kinds"])
        for check_id in reasoning:
            self.assertIn("checks/%s.md" % check_id, self.text)
            self.assertIn(check_id, read(os.path.join(REFERENCES, "reasoning.md")))

    def test_the_reasoning_example_is_a_valid_note(self):
        import reasoned
        from lib import spec as speclib
        text = read(os.path.join(REFERENCES, "reasoning.md"))
        example = json.loads(re.search(r"```json\n(.*?)\n```", text, re.S).group(1))
        demo = json.loads(read(os.path.join(ROOT, "demo", "reasoning", "vulnerable.notes.json")))
        self.assertEqual(example["notes"][0]["files"], demo["notes"][0]["files"])
        self.assertEqual(example["notes"][0]["trace"], demo["notes"][0]["trace"])
        fragment = reasoned.build(os.path.join(ROOT, "demo", "vulnerable-app"), example,
                                  speclib.load_all(paths.CHECKS_DIR))
        self.assertEqual(fragment["checks"][0]["outcome"], "failed")

    def test_copy_rules(self):
        for path in skill_documents():
            text = read(path)
            self.assertNotIn("\u2014", text, path)
            self.assertNotIn("AI-powered", text, path)


class PluginTest(unittest.TestCase):
    def setUp(self):
        self.plugin = json.loads(read(PLUGIN_JSON))
        self.marketplace = json.loads(read(MARKETPLACE_JSON))

    def test_one_version_everywhere(self):
        self.assertRegex(version.TOOL_VERSION, r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
        self.assertEqual(self.plugin["version"], version.TOOL_VERSION)
        self.assertEqual(frontmatter(read(SKILL_MD))["metadata"]["version"], version.TOOL_VERSION)
        for entry in self.marketplace["plugins"]:
            self.assertNotIn("version", entry, "the version lives in plugin.json only")

    def test_marketplace_installs_the_skill_folder_alone(self):
        (entry,) = self.marketplace["plugins"]
        self.assertEqual(entry["name"], self.plugin["name"])
        self.assertEqual(entry["description"], self.plugin["description"])
        self.assertTrue(entry["source"].startswith("./"))
        source = os.path.normpath(os.path.join(ROOT, entry["source"]))
        self.assertEqual(source, os.path.normpath(paths.SKILL_DIR))
        self.assertTrue(os.path.isfile(os.path.join(source, ".claude-plugin", "plugin.json")))
        for outside in ("demo", "tests", "docs", ".github"):
            self.assertFalse(os.path.exists(os.path.join(source, outside)), outside)

    def test_manifests_name_an_owner_and_no_private_details(self):
        self.assertTrue(self.marketplace["owner"]["name"])
        self.assertTrue(self.plugin["author"]["name"])
        self.assertNotIn("email", json.dumps([self.marketplace, self.plugin]))


if __name__ == "__main__":
    unittest.main()
