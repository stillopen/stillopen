import unittest

import _path  # noqa: F401
from lib import frontmatter


class FrontmatterTest(unittest.TestCase):
    def test_scalars_lists_and_body(self):
        meta, body = frontmatter.parse(
            "---\nid: PAY-001\ncwe: [602, 472]\nasvs: [2.2.1]\nkinds: [code, probe]\n"
            "title: \"Quoted: with colon\"\n---\n## What it is\nText\n"
        )
        self.assertEqual(meta["id"], "PAY-001")
        self.assertEqual(meta["cwe"], [602, 472])
        self.assertEqual(meta["asvs"], ["2.2.1"])
        self.assertEqual(meta["kinds"], ["code", "probe"])
        self.assertEqual(meta["title"], "Quoted: with colon")
        self.assertEqual(body, "## What it is\nText\n")

    def test_value_may_contain_colons(self):
        meta, _ = frontmatter.parse("---\nshould: Read it: then act\n---\n")
        self.assertEqual(meta["should"], "Read it: then act")

    def test_empty_list_and_crlf(self):
        meta, _ = frontmatter.parse("---\r\ncwe: []\r\n---\r\n")
        self.assertEqual(meta["cwe"], [])

    def test_errors(self):
        for text in ("no fence\n", "---\nid: A\n", "---\nnot a pair\n---\n",
                     "---\nid: A\nid: B\n---\n", "---\nbad key: x\n---\n"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    frontmatter.parse(text)


if __name__ == "__main__":
    unittest.main()
