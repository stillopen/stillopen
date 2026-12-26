"""Run every deterministic check that applies to the project and write one fragment.

Usage: run_checks.py --root PATH --out fragment.json [--snapshots DIR] [--strict]
"""
import argparse
import importlib
import os
import pkgutil
import sys
import time

import checks as checks_package
from lib import activity, context, events, finding, jsonio, outfile, paths, version
from lib import spec as speclib
import recon as recon_module

_TAG_LABELS = {"nextjs": "Next.js", "fastapi": "FastAPI", "supabase": "Supabase", "stripe": "Stripe",
               "firebase": "Firebase", "vite": "Vite", "flask": "Flask", "django": "Django"}
_OUTCOME_TEXT = {"passed": "found nothing", "not_applicable": "does not apply",
                 "could_not_check": "could not check"}


def load_modules():
    modules = []
    for info in sorted(pkgutil.iter_modules(checks_package.__path__), key=lambda item: item.name):
        modules.append(importlib.import_module("checks." + info.name))
    return modules


def applies(spec, tags):
    wanted = spec["applies_to"]
    return "any" in wanted or bool(set(wanted) & set(tags))


# Checks that read a Python app's routes and calls and do not say themselves when a file of it does not parse here.
_PYTHON_CODE = frozenset(("AB-001", "AB-002", "AB-003", "AB-004", "AB-005", "APP-001", "APP-002", "APP-003", "AUTH-001",
                          "AUTH-011", "CFG-005", "CI-005", "PAY-001", "PAY-008", "PW-004", "PW-005", "PW-011",
                          "WH-001"))
_APP_CODE = r"\b(?:fastapi|flask|django|APIRouter|stripe|supabase)\b|@\w+\.(?:get|post|put|patch|delete|route|api_route)\b"


def _not_all_read(ctx, result):
    """The result, unless it passed over Python app code that does not parse here: then it could not check."""
    if result["outcome"] != "passed" or result["id"] not in _PYTHON_CODE:
        return result
    missed = events.unparsed(ctx, _APP_CODE)
    return events.not_parsed(result["id"], missed) if missed else result


def _ran(recorder, spec, result, started):
    count = len(result["findings"])
    if result["outcome"] == "failed":
        said = "found %d problem%s" % (count, "" if count == 1 else "s")
    else:
        said = _OUTCOME_TEXT[result["outcome"]]
    source = "config" if "config" in spec["kinds"] and "code" not in spec["kinds"] else "code"
    recorder.add(source, "check.run", "%s %s" % (spec["id"], said), check_id=spec["id"],
                 status=result["outcome"], duration_ms=round((time.monotonic() - started) * 1000))


def run(root, snapshots_dir=None, specs=None, strict=False):
    specs = specs if specs is not None else speclib.load_all(paths.CHECKS_DIR)
    recorder = activity.Recorder("run_checks")
    recorder.add("scan", "scan.start", "Scan started with %s %s" % (version.TOOL_NAME, version.TOOL_VERSION))
    started = time.monotonic()
    ctx = context.Context(root, snapshots_dir=snapshots_dir, recorder=recorder)
    mapped = recon_module.recon(ctx)
    stack = ", ".join(mapped["frameworks"] + mapped["providers"]) or "no known stack"
    recorder.add("scan", "recon", "Read %d files: %s" % (mapped["files_scanned"], stack),
                 duration_ms=round((time.monotonic() - started) * 1000))
    results = []
    for module in load_modules():
        spec = specs[module.CHECK_ID]
        started = time.monotonic()
        if not applies(spec, mapped["tags"]):
            labels = " or ".join(_TAG_LABELS.get(tag, tag) for tag in spec["applies_to"])
            result = finding.result(module.CHECK_ID, "not_applicable", "No %s found in this project." % labels)
        else:
            try:
                result = _not_all_read(ctx, module.run(ctx, spec))
            except Exception as exc:  # one broken check must not sink the run
                if strict:
                    raise
                result = finding.result(module.CHECK_ID, "could_not_check",
                                        "The check stopped with %s." % type(exc).__name__)
        _ran(recorder, spec, result, started)
        results.append(result)
    not_read = ctx.not_read()
    if not_read:
        recorder.add("scan", "recon", "Did not read %d file%s: %s" % (
            len(not_read), "" if len(not_read) == 1 else "s", "; ".join("%s (%s)" % item for item in not_read[:10])
            + (" and %d more" % (len(not_read) - 10) if len(not_read) > 10 else "")))
    providers = [{"name": name, "source": source} for name, source in sorted(ctx.providers_read.items())]
    return finding.fragment("run_checks", results,
                            {"recon": mapped, "providers": providers, "activity": recorder.events,
                             "not_read": [{"path": path, "reason": reason} for path, reason in not_read]})


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run stillopen's deterministic checks.")
    parser.add_argument("--root", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--snapshots")
    parser.add_argument("--strict", action="store_true", help="re-raise check errors (for development)")
    args = parser.parse_args(argv)
    if not os.path.isdir(args.root):
        print("No such folder: %s" % args.root, file=sys.stderr)
        return 2
    try:
        outfile.check_file(args.out)
        jsonio.dump(run(args.root, args.snapshots, strict=args.strict), args.out)
    except outfile.LinkedOutput as exc:
        print("Nothing written: %s" % exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
