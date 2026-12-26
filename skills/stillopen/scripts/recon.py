"""Map a project: languages, frameworks, providers, routes, migrations. Deterministic.

Usage: recon.py --root PATH --out recon.json
"""
import argparse
import json
import os
import re
import sys

from lib import context, jsonio, migrations, outfile, routes

_LANGUAGES = {".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript", ".jsx": "JavaScript",
              ".mjs": "JavaScript", ".cjs": "JavaScript", ".py": "Python", ".sql": "SQL"}
_FRAMEWORKS = (("nextjs", "Next.js"), ("vite", "Vite"), ("fastapi", "FastAPI"), ("flask", "Flask"),
               ("django", "Django"))
_PROVIDERS = (("supabase", "Supabase"), ("stripe", "Stripe"), ("firebase", "Firebase"))
_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)")


def pyproject_dependencies(text):
    """The strings of [project] dependencies in a pyproject.toml, [] when it holds none or does not parse. Python 3.11
    reads TOML itself; before it, _plain_dependencies reads that one list."""
    if sys.version_info < (3, 11):
        return _plain_dependencies(text)
    import tomllib
    try:
        project = tomllib.loads(text).get("project")
    except (ValueError, RecursionError):
        return []
    items = project.get("dependencies") if isinstance(project, dict) else None
    return [item for item in items if isinstance(item, str)] if isinstance(items, list) else []


_TOML_PIECE = re.compile(r"""#[^\n]*|"((?:[^"\\\n]|\\.)*)"|'([^'\n]*)'|(\])""")


def _plain_dependencies(text):
    """[project] dependencies read without a TOML parser: the strings of its list, comments aside."""
    table = re.search(r"^[ \t]*\[[ \t]*project[ \t]*\][ \t]*(?:#.*)?$", text, re.M)
    if table is None:
        return []
    rest = text[table.end():]
    after = re.search(r"^[ \t]*\[", rest, re.M)
    key = re.search(r"^[ \t]*dependencies[ \t]*=[ \t]*\[", rest, re.M)
    if key is None or (after is not None and after.start() < key.start()):
        return []
    found = []
    for piece in _TOML_PIECE.finditer(rest, key.end()):
        if piece.group(3):
            break
        if not piece.group(0).startswith("#"):
            found.append(piece.group(1) if piece.group(1) is not None else piece.group(2))
    return found


def _dependencies(ctx):
    js, py = set(), set()
    for rel in ctx.files:
        base = rel.rsplit("/", 1)[-1]
        if base == "package.json":
            try:
                data = json.loads(ctx.read(rel))
            except (ValueError, RecursionError):
                continue
            if not isinstance(data, dict):
                continue
            for key in ("dependencies", "devDependencies", "peerDependencies"):
                if isinstance(data.get(key), dict):
                    js.update(data[key])
        elif base.startswith("requirements") and base.endswith(".txt"):
            for line in ctx.read(rel).split("\n"):
                match = _REQUIREMENT.match(line)
                if match:
                    py.add(match.group(1).lower().replace("_", "-"))
        elif base == "pyproject.toml":
            for item in pyproject_dependencies(ctx.read(rel)):
                match = _REQUIREMENT.match(item)
                if match:
                    py.add(match.group(1).lower().replace("_", "-"))
    return js, py


def recon(ctx):
    js, py = _dependencies(ctx)
    tags = set()
    if "next" in js:
        tags.add("nextjs")
    if any(rel.rsplit("/", 1)[-1].startswith("vite.config.") for rel in ctx.files):
        tags.add("vite")
    for name in ("fastapi", "flask", "django"):
        if name in py:
            tags.add(name)
    if any(dep.startswith("@supabase/") for dep in js) or "supabase" in py \
            or any(rel.startswith("supabase/") for rel in ctx.files):
        tags.add("supabase")
    if "stripe" in js or "stripe" in py:
        tags.add("stripe")
    if "firebase" in js or "firebase-admin" in js or "firebase-admin" in py \
            or any(rel.rsplit("/", 1)[-1] == "firebase.json" for rel in ctx.files):
        tags.add("firebase")
    found_routes = routes.next_routes(ctx) + routes.fastapi_routes(ctx)
    return {
        "languages": sorted({_LANGUAGES[ext] for rel in ctx.files for ext in _LANGUAGES if rel.endswith(ext)}),
        "frameworks": [label for tag, label in _FRAMEWORKS if tag in tags],
        "providers": [label for tag, label in _PROVIDERS if tag in tags],
        "tags": sorted(tags),
        "routes": found_routes,
        "webhooks": sorted({r["file"] for r in found_routes if "webhook" in r["path"].lower()}),
        "migrations": migrations.files(ctx),
        "workflows": [rel for rel in ctx.files if rel.startswith(".github/workflows/")
                      and rel.endswith((".yml", ".yaml"))],
        "files_scanned": len(ctx.files),
        "files_skipped": list(ctx.skipped),
        "files_outside": list(ctx.outside),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Map a project for stillopen.")
    parser.add_argument("--root", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    if not os.path.isdir(args.root):
        print("No such folder: %s" % args.root, file=sys.stderr)
        return 2
    try:
        outfile.check_file(args.out)
        jsonio.dump(recon(context.Context(args.root)), args.out)
    except outfile.LinkedOutput as exc:
        print("Nothing written: %s" % exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
