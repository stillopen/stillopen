"""Stitch the report template, styles, scripts and fonts with findings.json into one offline file.

- Styles (report/styles/*.css) and scripts (report/scripts/*.js) are joined in file
  name order into one inline <style> and one inline <script>.
- Fonts are embedded as base64 woff2 @font-face rules.
- The data is embedded as JSON in a non-executing script element, with <, >, &,
  U+2028 and U+2029 escaped, so no finding text can close the element. The view model
  (lib/viewmodel.py: every number and plain sentence the page shows) sits beside it in a
  second element, escaped the same way and built from the same redacted report.
- Placeholders are filled in a single pass, so text inside a finding that looks
  like a placeholder is never replaced.
- A Content-Security-Policy with hashes of the inline script and style blocks
  every network request. Its Trusted Types directives make the browser refuse any
  string given to a sink that parses HTML or runs code (innerHTML, document.write,
  eval and the like), so a slip in the page's code cannot turn data into markup.

Usage: render.py --findings findings.json --out report.html
"""
import argparse
import base64
import hashlib
import html
import json
import os
import re
import sys

from lib import jsonio, outfile, paths, redact, version, viewmodel

_PLACEHOLDER = re.compile(r"\{\{(CSP|TITLE|STYLE|SCRIPT|REPORT_JSON|VIEW_JSON)\}\}")
_STYLE = re.compile(r"<style>(.*?)</style>", re.S)
_SCRIPT = re.compile(r"<script>(.*?)</script>", re.S)


def embed_json(value):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    for raw, escaped in (("&", "\\u0026"), ("<", "\\u003c"), (">", "\\u003e"),
                         ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        text = text.replace(raw, escaped)
    return text


def csp_hash(text):
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return "'sha256-%s'" % base64.b64encode(digest).decode("ascii")


def _read(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read().replace("\r\n", "\n")


def joined(folder, extension):
    """Every file with the extension in a folder, in name order, joined with newlines."""
    names = sorted(name for name in os.listdir(folder) if name.endswith(extension))
    return "\n".join(_read(os.path.join(folder, name)) for name in names)


def font_faces(fonts=None):
    """@font-face rules with the woff2 files embedded."""
    rules = []
    for family, file_name, weight in paths.FONTS:
        data = fonts[family] if fonts is not None else None
        if data is None:
            try:
                with open(os.path.join(paths.FONTS_DIR, file_name), "rb") as handle:
                    data = handle.read()
            except FileNotFoundError:
                raise FileNotFoundError("The report font %s is missing. Run tools/fetch_font.py once." % file_name)
        rules.append('@font-face{font-family:"%s";src:url(data:font/woff2;base64,%s) format("woff2");'
                     "font-weight:%s;font-style:normal;font-display:swap}"
                     % (family, base64.b64encode(data).decode("ascii"), weight))
    return "\n".join(rules)


def render(report, template=None, styles=None, scripts=None, fonts=None):
    if report.get("schema_version") != version.SCHEMA_VERSION:
        raise ValueError("This findings.json uses schema %s. Run merge.py again to upgrade it."
                         % report.get("schema_version"))
    template = template if template is not None else _read(paths.TEMPLATE_PATH)
    styles = styles if styles is not None else joined(paths.REPORT_STYLES_DIR, ".css")
    scripts = scripts if scripts is not None else joined(paths.REPORT_SCRIPTS_DIR, ".js")
    style = font_faces(fonts) + "\n" + styles
    safe = redact.redact_deep(report)
    values = {
        "STYLE": style,
        "SCRIPT": scripts,
        "TITLE": html.escape(safe["run"]["app_name"] + " security audit"),
        "REPORT_JSON": embed_json(safe),
        "VIEW_JSON": embed_json(viewmodel.build(safe)),
        "CSP": "default-src 'none'; script-src %s; style-src %s; font-src data:; img-src data:; "
               "base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'"
               % (csp_hash(scripts), csp_hash(style)),
    }
    page = _PLACEHOLDER.sub(lambda match: values[match.group(1)], template)
    if _STYLE.findall(page) != [style] or _SCRIPT.findall(page) != [scripts]:
        raise ValueError("the template must hold exactly one inline <style> and one inline <script>")
    return page


def main(argv=None):
    parser = argparse.ArgumentParser(description="Render findings.json as an offline HTML report.")
    parser.add_argument("--findings", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        page = render(jsonio.load(args.findings))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    try:
        outfile.write_text(args.out, page)
    except (ValueError, OSError) as exc:
        print("Render failed: %s" % exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
