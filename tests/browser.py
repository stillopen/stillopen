"""Load rendered reports in a real headless browser (Chrome or Edge) and return the DOM it drew.

Tests that use this skip when no browser is installed, unless STILLOPEN_REQUIRE_BROWSER is set
(as in CI), when that is an error. STILLOPEN_BROWSER names the browser to use, and
STILLOPEN_BROWSER_NO_SANDBOX starts it without its sandbox, for CI runners whose kernel refuses it.
The report runs with its
Content-Security-Policy on, exactly as a user would open it from disk.
"""
import os
import shutil
import subprocess
import tempfile

import _path  # noqa: F401
from fixtures import demo_app, demo_snapshots, specs
import merge
import reasoned
import render
import render_demo
import run_checks
from _path import DEMO
from lib import jsonio

DATE = "2026-12-04T05:00:00Z"


def find_browser():
    candidates = [os.environ.get("STILLOPEN_BROWSER", ""),
                  shutil.which("google-chrome") or "", shutil.which("chromium") or "",
                  shutil.which("chromium-browser") or "", shutil.which("chrome") or "",
                  r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                  r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


BROWSER = find_browser()
if not BROWSER and os.environ.get("STILLOPEN_REQUIRE_BROWSER"):
    raise RuntimeError("STILLOPEN_REQUIRE_BROWSER is set, but no Chrome or Edge was found: the report's tests "
                       "would have been skipped")
SANDBOX = [] if not os.environ.get("STILLOPEN_BROWSER_NO_SANDBOX") else ["--no-sandbox"]


def demo_hunt():
    """The hunt over the demo logs, as render_demo.py runs it."""
    folder = tempfile.mkdtemp(prefix="stillopen-demo-logs-")
    try:
        return render_demo.demo_hunt(specs(), folder)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def demo_report(variant="vulnerable", with_probe=False, with_hunt=False):
    """The merged demo report, built the same way render_demo.py builds it."""
    if with_probe:
        fragments = render_demo.fragments_for(variant, demo_app(variant), specs(), with_probe=True)
    else:
        notes = jsonio.load(os.path.join(DEMO, "reasoning", variant + ".notes.json"))
        fragments = [run_checks.run(demo_app(variant), demo_snapshots(variant), strict=True),
                     reasoned.build(demo_app(variant), notes, specs())]
    return merge.merge(fragments, specs(), "Acme Insights (demo)", DATE, hunt=demo_hunt() if with_hunt else None)


def open_page(html, fragment="", size=None):
    """Open a page in headless Chrome at #fragment: (the DOM after its scripts ran, its console messages)."""
    folder = tempfile.mkdtemp(prefix="stillopen-browser-")
    try:
        page = os.path.join(folder, "report.html")
        with open(page, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(html)
        url = "file:///" + page.replace(os.sep, "/").lstrip("/") + fragment
        out = subprocess.run(
            [BROWSER, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check"] + SANDBOX + [
             "--enable-logging=stderr", "--v=0",
             "--user-data-dir=" + os.path.join(folder, "profile")] + (["--window-size=" + size] if size else []) +
            ["--dump-dom", url],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        console = [line.split("] ", 1)[-1] for line in out.stderr.splitlines() if ":CONSOLE" in line]
        return out.stdout, console
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def dump(report, fragment="", size=None):
    """Render the report, open it at #fragment, and return the DOM after its scripts ran. size: "WIDTH,HEIGHT"."""
    return open_page(render.render(report), fragment, size)[0]


def console(report, fragment=""):
    """Render the report, open it at #fragment, and return what it wrote to the console (errors included)."""
    return open_page(render.render(report), fragment)[1]
