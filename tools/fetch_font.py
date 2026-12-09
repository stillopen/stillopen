"""Download the Geist and Geist Mono latin subsets and their licences into the report folder.

A development tool, run once by a maintainer: the skill itself never touches the
network for fonts. Both families are released under the SIL Open Font License 1.1.

Usage: py -3 tools/fetch_font.py
"""
import os
import re
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FONT_DIR = os.path.join(ROOT, "skills", "stillopen", "report", "fonts")
CSS_URL = ("https://fonts.googleapis.com/css2?family=Geist:wght@400..700"
           "&family=Geist+Mono:wght@400..600&display=swap")
FAMILIES = {
    "Geist": ("Geist-latin.woff2", "OFL-Geist.txt",
              "https://raw.githubusercontent.com/google/fonts/main/ofl/geist/OFL.txt"),
    "Geist Mono": ("GeistMono-latin.woff2", "OFL-GeistMono.txt",
                   "https://raw.githubusercontent.com/google/fonts/main/ofl/geistmono/OFL.txt"),
}
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": BROWSER_UA})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def latin_urls(css):
    """{family: woff2 url} for the latin block of each family."""
    found = {}
    for block in re.findall(r"/\* latin \*/\s*@font-face\s*\{(.*?)\}", css, re.S):
        family = re.search(r"font-family:\s*'([^']+)'", block)
        url = re.search(r"url\((https://[^)]+\.woff2)\)", block)
        if family and url:
            found[family.group(1)] = url.group(1)
    return found


def main():
    urls = latin_urls(fetch(CSS_URL).decode("utf-8"))
    missing = sorted(set(FAMILIES) - set(urls))
    if missing:
        print("No latin woff2 found for: %s. Run the tool again." % ", ".join(missing), file=sys.stderr)
        return 1
    os.makedirs(FONT_DIR, exist_ok=True)
    for family, (font_name, licence_name, licence_url) in sorted(FAMILIES.items()):
        font = fetch(urls[family])
        if font[:4] != b"wOF2":
            print("The %s download is not a woff2 file." % family, file=sys.stderr)
            return 1
        with open(os.path.join(FONT_DIR, font_name), "wb") as handle:
            handle.write(font)
        with open(os.path.join(FONT_DIR, licence_name), "wb") as handle:
            handle.write(fetch(licence_url))
        print("Saved %s (%d bytes) and %s" % (font_name, len(font), licence_name))
    return 0


if __name__ == "__main__":
    sys.exit(main())
