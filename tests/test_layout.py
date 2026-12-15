"""Repository hygiene: required files, no real-format secrets, nothing on the local denylist."""
import os
import re
import subprocess
import unittest

import _path  # noqa: F401
from _path import ROOT
from lib import redact

REQUIRED = (
    "LICENSE", "README.md", ".gitattributes", ".gitignore",
    "skills/stillopen/schema/findings.schema.json",
    "skills/stillopen/report/template.html",
    "skills/stillopen/report/fonts/Geist-latin.woff2",
    "skills/stillopen/report/fonts/GeistMono-latin.woff2",
    "skills/stillopen/report/fonts/OFL-Geist.txt",
    "skills/stillopen/report/fonts/OFL-GeistMono.txt",
    "skills/stillopen/report/styles/00-tokens.css",
    "skills/stillopen/report/scripts/00-core.js",
    "skills/stillopen/scripts/lib/__init__.py",
    "skills/stillopen/scripts/checks/__init__.py",
    "skills/stillopen/schema/hunt.schema.json",
    "skills/stillopen/hunt/data/stripe_webhook_ips.json",
    "skills/stillopen/scripts/lib/logsources/__init__.py",
    "skills/stillopen/scripts/lib/collectors/__init__.py",
    "demo/PLANTED.md",
    "demo/render_demo.py",
    "demo/make_logs.py",
    "demo/hunt.config.json",
    "docs/hunt.md",
)
SKIP_DIRS = {".git", "__pycache__", "out", "node_modules"}
BINARY = (".woff2", ".png", ".jpg", ".gif", ".webp", ".ico", ".pdf")
# Local denylist: strings the repository must not contain, one per line, in the file STILLOPEN_DENYLIST points
# to or in .denylist at the root, which git ignores.
PRIVATE_LIST = ".denylist"
_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=.]{16,}")


def private_names():
    """The names in the local list, lower case, or [] when there is no list."""
    path = os.environ.get("STILLOPEN_DENYLIST") or os.path.join(ROOT, PRIVATE_LIST)
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as handle:
        return [line.strip().lower() for line in handle if line.strip() and not line.startswith("#")]


def committable():
    """The files git could commit (tracked, or new and not ignored), or None outside a git checkout."""
    try:
        listed = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                                cwd=ROOT, capture_output=True, check=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return [os.path.join(ROOT, *rel.split("/")) for rel in listed.decode("utf-8", "surrogateescape").split("\0") if rel]


def repo_text_files():
    """The text files the repository holds. In a git checkout that is what git could commit, so what it ignores
    (.git/info/exclude included) is left out: local notes may name what the repository must not."""
    listed = committable()
    if listed is not None:
        for path in listed:
            if os.path.isfile(path) and not path.endswith(BINARY):
                yield path
        return
    for folder, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            if not name.endswith(BINARY):
                yield os.path.join(folder, name)


class LayoutTest(unittest.TestCase):
    def test_required_files(self):
        for rel in REQUIRED:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, rel)), rel)

    def test_no_real_format_secrets_are_committed(self):
        for path in repo_text_files():
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
            for token in _TOKEN.findall(text):
                self.assertIsNone(redact.secret_kind(token), "%s holds a secret-shaped value" % path)

    def test_no_private_names(self):
        """No file names anything on the local list. A failure gives the file, never the name."""
        patterns = [re.compile(r"(?<![a-z0-9])%s(?![a-z0-9])" % re.escape(name)) for name in private_names()]
        for path in repo_text_files():
            if os.path.basename(path) == PRIVATE_LIST:
                continue
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read().lower()
            found = sum(1 for pattern in patterns if pattern.search(text))
            self.assertEqual(found, 0, "%s holds %d private name(s)" % (os.path.relpath(path, ROOT), found))


if __name__ == "__main__":
    unittest.main()
