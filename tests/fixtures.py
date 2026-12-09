"""Shared test helpers: temporary projects, the materialised demo apps, check runners."""
import atexit
import os
import shutil
import tempfile

from _path import CHECKS_DIR, DEMO
from lib import context
from lib import spec as speclib
import plant

_SPECS = {}
_DEMO_APPS = {}
_TEMP_ROOTS = []


def _cleanup():
    for folder in _TEMP_ROOTS:
        shutil.rmtree(folder, ignore_errors=True)


atexit.register(_cleanup)


def specs():
    if not _SPECS:
        _SPECS.update(speclib.load_all(CHECKS_DIR))
    return _SPECS


def write_tree(root, files):
    for rel, text in files.items():
        path = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)


class TempProject:
    """A temporary project folder built from {relative path: text}."""

    def __init__(self, files):
        self.files = files
        self.root = None

    def __enter__(self):
        self.root = tempfile.mkdtemp(prefix="stillopen-test-")
        write_tree(self.root, self.files)
        return self.root

    def __exit__(self, *exc):
        shutil.rmtree(self.root, ignore_errors=True)


def demo_app(variant):
    """demo/<variant>-app with planted secrets, materialised once per test run."""
    if variant not in _DEMO_APPS:
        base = tempfile.mkdtemp(prefix="stillopen-demo-")
        _TEMP_ROOTS.append(base)
        target = os.path.join(base, variant + "-app")
        plant.materialize(os.path.join(DEMO, variant + "-app"), target)
        _DEMO_APPS[variant] = target
    return _DEMO_APPS[variant]


def demo_snapshots(variant):
    return os.path.join(DEMO, "snapshots", variant)


def run_check(module, root, snapshots_dir=None):
    ctx = context.Context(root, snapshots_dir=snapshots_dir)
    return module.run(ctx, specs()[module.CHECK_ID])


def where(result):
    """Sorted (path, line) of each finding's first location."""
    return sorted((f["files"][0]["path"], f["files"][0]["line"]) for f in result["findings"])


def steps(found):
    """(kind, path, line) for each trace step of one finding."""
    return [(s["kind"], (s["location"] or {}).get("path"), (s["location"] or {}).get("line"))
            for s in found["trace"]]


def line_text(root, path, line):
    """The text of one source line in a project, for checking what a trace cites."""
    with open(os.path.join(root, *path.split("/")), encoding="utf-8") as handle:
        return handle.read().split("\n")[line - 1]


def by_location(result):
    """A check's findings in (path, line) order."""
    return sorted(result["findings"], key=lambda f: (f["files"][0]["path"], f["files"][0]["line"]))
