"""The demo twins: placeholders swap cleanly and the two apps share one layout."""
import os
import unittest

import _path  # noqa: F401
from _path import DEMO, SKILL
from fixtures import demo_app
from lib import jsonio, schema_check
import plant


def files_of(root):
    found = set()
    for folder, _dirs, names in os.walk(root):
        for name in names:
            found.add(os.path.relpath(os.path.join(folder, name), root).replace(os.sep, "/"))
    return found


class DemoAppsTest(unittest.TestCase):
    def test_every_placeholder_is_replaced(self):
        for variant in ("vulnerable", "fixed"):
            root = demo_app(variant)
            for rel in files_of(root):
                with open(os.path.join(root, rel), encoding="utf-8") as handle:
                    self.assertNotIn("__PLANT_", handle.read(), rel)
        with open(os.path.join(demo_app("vulnerable"), ".env"), encoding="utf-8") as handle:
            self.assertIn(plant.PLANTS["__PLANT_STRIPE_SECRET__"], handle.read())

    def test_the_committed_demo_holds_only_placeholders(self):
        with open(os.path.join(DEMO, "vulnerable-app", ".env"), encoding="utf-8") as handle:
            text = handle.read()
        for value in plant.PLANTS.values():
            self.assertNotIn(value, text)

    def test_twins_share_a_layout(self):
        vulnerable = files_of(os.path.join(DEMO, "vulnerable-app")) - {".env"}
        fixed = files_of(os.path.join(DEMO, "fixed-app")) - {".env.example"}
        self.assertEqual(vulnerable, fixed)

    def test_snapshots_and_notes_parse(self):
        schema = jsonio.load(os.path.join(SKILL, "schema", "snapshot.schema.json"))
        for variant in ("vulnerable", "fixed"):
            snapshot = jsonio.load(os.path.join(DEMO, "snapshots", variant, "supabase.json"))
            self.assertEqual(schema_check.validate(snapshot, schema), [])
            self.assertEqual((snapshot["provider"], snapshot["source"]), ("supabase", "fixture"))
            notes = jsonio.load(os.path.join(DEMO, "reasoning", variant + ".notes.json"))
            self.assertEqual(notes["checked"], ["PW-001", "PW-012", "PRIV-006", "PRIV-007"])


if __name__ == "__main__":
    unittest.main()
