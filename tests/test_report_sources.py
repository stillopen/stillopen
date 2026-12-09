import os
import re
import unittest

import _path  # noqa: F401
from _path import SKILL

REPORT = os.path.join(SKILL, "report")


def joined(folder, ext):
    parts = []
    for name in sorted(os.listdir(os.path.join(REPORT, folder))):
        if name.endswith(ext):
            with open(os.path.join(REPORT, folder, name), encoding="utf-8") as handle:
                parts.append(handle.read())
    return "\n".join(parts)


class SourcesTest(unittest.TestCase):
    """The report's sources carry nothing from the older report: one set of tokens, and no helper nobody calls."""

    def test_styles_use_only_the_dashboards_tokens(self):
        css = re.sub(r"/\*.*?\*/", "", joined("styles", ".css"), flags=re.S)
        defined = set(re.findall(r"--([\w-]+)\s*:", css))
        used = set(re.findall(r"var\(--([\w-]+)", css))
        self.assertEqual(used - defined, set())
        self.assertEqual({token for token in defined if not token.startswith("vx-")}, {"font", "mono"})

    def test_every_helper_is_used(self):
        js = joined("scripts", ".js")
        for owner in (r"SO\.", r"SO\.hooks\.", r"vx\."):
            for name in set(re.findall(owner + r"(\w+) = ", js)):
                # A use is any mention that is not the assignment itself.
                uses = re.findall(r"%s%s\b(?!\s*=[^=])" % (owner, name), js)
                with self.subTest(owner=owner, name=name):
                    self.assertTrue(uses, name)


if __name__ == "__main__":
    unittest.main()
