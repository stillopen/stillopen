import base64
import copy
import hashlib
import json
import os
import re
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from browser import demo_report
from lib import paths, redact, viewmodel
import render


def embedded(page):
    raw = re.search(r'<script type="application/json" id="report-data">(.*?)</script>', page, re.S).group(1)
    return json.loads(raw)


def view(page):
    raw = re.search(r'<script type="application/json" id="view-data">(.*?)</script>', page, re.S).group(1)
    return json.loads(raw)


def sources():
    names = [os.path.join(paths.REPORT_SCRIPTS_DIR, n) for n in os.listdir(paths.REPORT_SCRIPTS_DIR)]
    names += [os.path.join(paths.REPORT_STYLES_DIR, n) for n in os.listdir(paths.REPORT_STYLES_DIR)]
    return sorted(names) + [paths.TEMPLATE_PATH]


class RenderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report()
        cls.page = render.render(cls.report)

    def test_every_finding_and_check_is_embedded(self):
        data = embedded(self.page)
        self.assertEqual([f["id"] for f in data["findings"]], [f["id"] for f in self.report["findings"]])
        self.assertEqual(len(data["coverage"]["checks"]), self.report["coverage"]["total"])

    def test_nothing_loads_from_the_network(self):
        self.assertIsNone(re.search(r"""(?:src|href)\s*=\s*["']?https?:""", self.page))
        self.assertIsNone(re.search(r"(?<![A-Za-z0-9_.])url\(\s*['\"]?https?:", self.page))
        self.assertNotIn("@import", self.page)
        self.assertIsNone(re.search(r"\{\{[A-Z_]+\}\}", self.page))

    def test_csp_hashes_match_the_inline_blocks(self):
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', self.page).group(1)
        self.assertIn("default-src 'none'", csp)
        for tag in ("script", "style"):
            body = re.search(r"<%s>(.*?)</%s>" % (tag, tag), self.page, re.S).group(1)
            digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
            self.assertIn("'sha256-%s'" % digest, csp)

    def test_csp_turns_on_trusted_types(self):
        """No policy may be made, so the browser refuses every string given to a sink that parses HTML or runs code
        (test_report_security.HostileTextTest shows it in Chrome)."""
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', self.page).group(1)
        directives = [part.strip() for part in csp.split(";")]
        self.assertIn("require-trusted-types-for 'script'", directives)
        self.assertIn("trusted-types 'none'", directives)
        self.assertNotIn("unsafe", csp)

    def test_fonts_are_embedded(self):
        for family in ("Geist", "Geist Mono"):
            self.assertIn('@font-face{font-family:"%s";src:url(data:font/woff2;base64,' % family, self.page)

    def test_hostile_text_cannot_break_out(self):
        report = copy.deepcopy(self.report)
        nasty = "</script><script>alert(1)</script><!-- \u2028"
        report["findings"][0]["headline"] = nasty
        report["run"]["app_name"] = "<b>App</b>"
        report["findings"][0]["files"][0]["snippet"] = nasty
        report["findings"][0]["files"][0]["line"] = report["findings"][0]["files"][0]["snippet_start"]
        page = render.render(report)
        self.assertEqual(page.count("</script>"), 3)
        self.assertEqual(embedded(page)["findings"][0]["headline"], nasty)
        card = view(page)["plain"]["cards"][report["findings"][0]["id"]]
        self.assertEqual(card["line"], nasty.strip())
        self.assertIn("<title>&lt;b&gt;App&lt;/b&gt; security audit</title>", page)

    def test_the_view_model_is_embedded_beside_the_report(self):
        self.assertEqual(view(self.page), viewmodel.build(redact.redact_deep(self.report)))
        report = copy.deepcopy(self.report)
        key = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
        loc = report["findings"][0]["files"][0]
        loc["snippet"], loc["line"] = "const key = '%s';" % key, loc["snippet_start"]
        page = render.render(report)
        self.assertFalse(key in page, "a secret in a cited line reached the page")
        self.assertTrue(view(page)["plain"]["cards"][report["findings"][0]["id"]]["line"].startswith("const key"))

    def test_placeholder_text_in_findings_is_kept(self):
        report = copy.deepcopy(self.report)
        report["findings"][0]["title"] = "{{CSP}} {{SCRIPT}} {{REPORT_JSON}}"
        self.assertEqual(embedded(render.render(report))["findings"][0]["title"], "{{CSP}} {{SCRIPT}} {{REPORT_JSON}}")

    def test_old_schema_is_refused(self):
        report = copy.deepcopy(self.report)
        report["schema_version"] = "1.0"
        with self.assertRaises(ValueError) as caught:
            render.render(report)
        self.assertIn("Run merge.py again", str(caught.exception))

    def test_report_code_never_parses_html(self):
        for path in sources():
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            with self.subTest(os.path.basename(path)):
                for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                             "new Function", 'setAttribute("style"', "</script>"):
                    if path.endswith(".js"):
                        self.assertNotIn(sink, text)
                self.assertIsNone(re.search(r"<[a-z]+[^>]*\sstyle=", text))
                self.assertTrue(all(ord(ch) < 127 for ch in text), "keep report sources ASCII; use escapes")
                self.assertNotIn("\u2014", text)

    def test_styles_and_scripts_join_in_name_order(self):
        folder = tempfile.mkdtemp()
        try:
            for name, body in (("20-b.js", "b"), ("10-a.js", "a"), ("notes.txt", "x")):
                with open(os.path.join(folder, name), "w", encoding="utf-8") as handle:
                    handle.write(body)
            self.assertEqual(render.joined(folder, ".js"), "a\nb")
        finally:
            shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
