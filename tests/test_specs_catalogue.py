"""The real check specs: complete, consistent with the modules, and well-formed."""
import importlib
import os
import pkgutil
import re
import unittest

import _path  # noqa: F401
from _path import CHECKS_DIR
import checks
from lib import spec as speclib

STAGE_ONE = {"SEC-001", "WH-001", "PAY-001", "AUTH-001", "DB-001", "AUTH-002", "PW-004", "PW-001"}
JARGON = ("webhook", "rls", "row-level", "jwt", "csrf", "pkce", "allowlist", "endpoint", "token", "cwe")
UUID = re.compile(r"^id: [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.M)


class CatalogueTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.specs = speclib.load_all(CHECKS_DIR)

    def test_stage_one_specs_exist(self):
        self.assertTrue(STAGE_ONE <= set(self.specs))

    def test_cwe_ids_are_ones_cwe_allows_mapping_to(self):
        """CWE 5.0's Vulnerability Mapping Notes, read on cwe.mitre.org on 6 December 2026: these
        are DISCOURAGED (20, 200, 284, 285, 345, 668, 755), PROHIBITED (840, a grouping) or
        deprecated (613). Each check names the most specific weakness instead, and cites every
        id it names."""
        refused = {20, 200, 284, 285, 345, 613, 668, 755, 840}
        for check_id, spec in self.specs.items():
            with self.subTest(check_id):
                self.assertTrue(spec["cwe"], "every check names a weakness")
                self.assertEqual(set(spec["cwe"]) & refused, set())
                with open(os.path.join(CHECKS_DIR, check_id + ".md"), encoding="utf-8") as handle:
                    cited = {int(n) for n in re.findall(r"^- CWE-(\d+), .+: https://cwe\.mitre\.org/data/"
                                                        r"definitions/\1\.html$", handle.read(), re.M)}
                self.assertEqual(cited, set(spec["cwe"]), "one reference line per CWE id, and no other")

    def test_every_module_has_a_spec_and_every_code_spec_a_module(self):
        modules = {}
        for info in pkgutil.iter_modules(checks.__path__):
            module = importlib.import_module("checks." + info.name)
            modules[module.CHECK_ID] = module
        self.assertTrue(set(modules) <= set(self.specs))
        for check_id, spec in self.specs.items():
            deterministic = {"code", "config"} & set(spec["kinds"])
            self.assertEqual(bool(deterministic), check_id in modules, check_id)

    def test_sigma_rules_are_complete(self):
        for check_id, spec in self.specs.items():
            rule = spec["sigma_rule"]
            with self.subTest(check_id):
                for key in ("title:", "status: experimental", "author: stillopen", "level:"):
                    self.assertIn(key, rule)
                self.assertRegex(rule, UUID)
                self.assertTrue("logsource:" in rule or "correlation:" in rule)

    def test_rule_ids_are_unique(self):
        ids = []
        for spec in self.specs.values():
            ids += UUID.findall(spec["sigma_rule"])
        self.assertEqual(len(ids), len(set(ids)))

    def test_references_are_https(self):
        for check_id, spec in self.specs.items():
            for ref in spec["references"]:
                self.assertRegex(ref, r"https://\S+$", check_id)

    def test_copy_rules(self):
        for name in os.listdir(CHECKS_DIR):
            with open(os.path.join(CHECKS_DIR, name), encoding="utf-8") as handle:
                text = handle.read()
            with self.subTest(name):
                self.assertNotIn("\u2014", text)
                self.assertNotIn("AI-powered", text)

    def test_plain_copy(self):
        for check_id, spec in self.specs.items():
            with self.subTest(check_id):
                self.assertLess(len(spec["headline"]), 80)
                lowered = spec["headline"].lower()
                for word in JARGON:
                    self.assertNotRegex(lowered, r"\b%s\b" % word)
                self.assertTrue(spec["risk"].endswith("."))
                self.assertIn("{check_id}", spec["fix_prompt"])


if __name__ == "__main__":
    unittest.main()
