"""hunt.py layer: a hunt's hits as an ATT&CK Navigator layer."""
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
from browser import demo_hunt
from lib import jsonio, navigator

sys.path.insert(0, os.path.join(ROOT, "tools"))
import attack_catalog  # noqa: E402


class LayerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = demo_hunt()
        cls.layer = navigator.layer(cls.result)
        cls.scores = {item["techniqueID"]: item["score"] for item in cls.layer["techniques"]}

    def test_the_format_navigator_reads(self):
        self.assertEqual(self.layer["versions"], {"attack": "20", "layer": "4.5", "navigator": "4.9.0"})
        self.assertEqual(self.layer["domain"], "enterprise-attack")
        self.assertEqual(self.layer["gradient"]["maxValue"], max(self.scores.values()))
        self.assertEqual(navigator.ATTACK_VERSION, attack_catalog.ATTACK_VERSION.split(".")[0])

    def test_a_technique_scores_the_hits_of_the_rules_that_look_for_it(self):
        expected = {}
        for row in self.result["rules"]:
            if not row.get("hits"):
                continue
            ids = {tag[7:].upper() for tag in row.get("tags", []) if re.match(r"^attack\.t\d", tag)}
            for technique in ids | {i.split(".")[0] for i in ids}:
                expected.setdefault(technique, {})[row["id"]] = row["hits"]
        self.assertEqual(self.scores, {t: sum(rules.values()) for t, rules in expected.items()})
        self.assertEqual(self.scores["T1190"], 32, "the demo's initial-access hits")
        t1190 = next(item for item in self.layer["techniques"] if item["techniqueID"] == "T1190")
        self.assertIn("AUTH-011", [entry["name"] for entry in t1190["metadata"]])
        self.assertIn("AUTH-011", t1190["comment"])

    def test_every_technique_is_in_the_catalog_and_parents_show_their_subs(self):
        for item in self.layer["techniques"]:
            self.assertIn(item["techniqueID"], attack_catalog.TECHNIQUES)
            subs = [other for other in self.scores if other.startswith(item["techniqueID"] + ".")]
            self.assertEqual(bool(item.get("showSubtechniques")), bool(subs), item["techniqueID"])

    def test_no_value_from_the_logs(self):
        text = json.dumps(self.layer)
        self.assertNotIn("@example.com", text)
        self.assertNotRegex(text, r"\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d+")

    def test_a_quiet_hunt_has_no_techniques(self):
        quiet = {"rules": [dict(row, hits=0) for row in self.result["rules"]], "hits": [], "summary": {}}
        self.assertEqual(navigator.layer(quiet)["techniques"], [])


class CommandTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="stillopen-layer-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_it_writes_the_layer(self):
        source = os.path.join(self.tmp, "hunt.json")
        jsonio.dump(demo_hunt(), source)
        out, said = os.path.join(self.tmp, "layer.json"), io.StringIO()
        self.assertEqual(hunt.main(["layer", source, "--out", out, "--name", "December"], said), 0)
        self.assertIn("techniques to", said.getvalue())
        self.assertEqual(jsonio.load(out)["name"], "December")

    def test_it_refuses_what_is_not_a_hunt(self):
        other = os.path.join(self.tmp, "other.json")
        jsonio.dump({"findings": []}, other)
        said = io.StringIO()
        self.assertEqual(hunt.main(["layer", other, "--out", os.path.join(self.tmp, "x.json")], said), 1)
        self.assertIn("is not a hunt.json", said.getvalue())
        self.assertEqual(hunt.main(["layer", os.path.join(self.tmp, "none.json"), "--out", other], said), 1)


if __name__ == "__main__":
    unittest.main()
