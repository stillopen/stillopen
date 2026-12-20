"""Run one audit end to end and write the report: the single command SKILL.md uses.

Maps the project (recon.json), runs every deterministic check that applies, adds the
reasoning notes, probe results and log hunt you pass in, merges everything into
findings.json and renders report.html, all under OUT (default ROOT/.stillopen). A review
of the findings (--review, review.py) sets aside the ones it found safe, each with the
lines that show it, into a list of their own in the report.
Without --snapshots it reads OUT/snapshots when that folder exists, so a re-run reuses
the provider settings collected before; the summary says when they were collected. It
reads files only: it never uses the network and never changes the project. Then it
prints the counts by severity, the top findings, the checks it could not run and why,
and where the report is.

OUT must be outside the project or be ROOT/.stillopen, the one folder inside it
the scan skips, so a run never reads its own output. Nothing is written through a link:
OUT, or a file in it, that is a symbolic link, a junction or a hard link stops the run
before anything is written, and says why (lib.outfile).

Usage: audit.py --root PATH [--out DIR] [--snapshots DIR] [--notes FILE] [--probe FILE ...]
                [--hunt FILE] [--review FILE] [--app-name NAME] [--date ISO] [--all] [--raw-report]
Exit codes: 0 done, 2 bad input (a missing folder, a note or review that cites a line that
is not there, a review the guard rails refuse, a file that is not what its option needs).
"""
import argparse
import datetime
import os
import sys

import merge
import reasoned
import recon as recon_module
import render
import review as review_module
import run_checks
from lib import context, gitignore, jsonio, outfile, paths, schema_check
from lib import spec as speclib

SEVERITIES = ("critical", "high", "medium", "low", "info")
OUT_NAME = outfile.OUT_NAME
OUTPUTS = ("recon.json", "checks.json", "reasoned.json", "findings.json", "report.html")


def audit(root, out, snapshots=None, notes=None, probes=(), hunt=None, app_name=None, generated_at=None,
          show_all=False, raw_report=False, review=None):
    """Write recon.json, checks.json, findings.json and report.html under out. Returns the report."""
    notes_data = _notes(notes, root) if notes else None
    review_data = _object(review, "a review file", root) if review else None
    hunt_data = _hunt(hunt, root) if hunt else None
    probe_data = [_object(path, "a probe result", root) for path in probes]
    outfile.prepare(out)
    for name in OUTPUTS:   # a link where any output goes stops the run before anything is written
        outfile.check(os.path.join(out, name), out)
    specs = speclib.load_all(paths.CHECKS_DIR)
    generated_at = generated_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    jsonio.dump(recon_module.recon(context.Context(root)), os.path.join(out, "recon.json"), out)
    fragments = [run_checks.run(root, snapshots, specs=specs)]
    jsonio.dump(fragments[0], os.path.join(out, "checks.json"), out)
    if notes_data is not None:
        fragments.append(reasoned.build(root, notes_data, specs))
        jsonio.dump(fragments[-1], os.path.join(out, "reasoned.json"), out)
    fragments.extend(probe_data)
    report = merge.merge(fragments, specs, app_name or _app_name(root), generated_at, show_all=show_all,
                         hunt=hunt_data, raw_report=raw_report)
    if review_data is not None:
        report = review_module.apply(report, review_data, root)
        errors = schema_check.validate(report, jsonio.load(paths.SCHEMA_PATH))
        if errors:
            raise ValueError("; ".join(errors))
    jsonio.dump(report, os.path.join(out, "findings.json"), out)
    outfile.write_text(os.path.join(out, "report.html"), render.render(report), out)
    return report


def _object(path, what, root=None):
    """The JSON object in a file named on the command line; one named inside the project whose real path is outside
    it is not read."""
    data = jsonio.load(context.guarded(path, root) if root is not None else path)
    if not isinstance(data, dict):
        raise ValueError("%s is not %s: it holds a JSON %s, not an object" % (path, what, type(data).__name__))
    return data


def _notes(path, root=None):
    data = _object(path, "a reasoning notes file", root)
    for key in ("checked", "notes"):
        if not isinstance(data.get(key, []), list):
            raise ValueError("%s is not a reasoning notes file: %s is not a list" % (path, key))
    return data


def _hunt(path, root=None):
    data = _object(path, "hunt.json from hunt.py", root)
    errors = schema_check.validate(data, jsonio.load(paths.HUNT_SCHEMA_PATH))
    if errors:
        raise ValueError("%s is not hunt.json from hunt.py: %s" % (path, errors[0]))
    return data


def _app_name(root):
    return os.path.basename(os.path.abspath(root)) or "your app"


def summary(report, out, snapshots=None, not_read=(), root=None):
    """The lines audit.py prints: counts by severity, the top three findings, what could not be checked and why,
    the files it did not read and why, where the provider settings came from, and the report's path."""
    counts = {level: 0 for level in SEVERITIES}
    for item in report["findings"]:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    coverage = report["coverage"]
    lines = ["%d problems found by %d checks (%s)." % (
        len(report["findings"]), coverage["total"],
        ", ".join("%d %s" % (counts[level], level) for level in SEVERITIES if counts[level]) or "none")]
    for item in report["findings"][:3]:
        where = item["files"][0]
        place = where["path"] + (":%d" % where["line"] if where.get("line") else "")
        lines.append("- [%s] %s (%s, %s)" % (item["severity"], item["headline"], item["check_id"], place))
    if "reviewed" in report:
        aside = len(report.get("set_aside", []))
        noted = sum(1 for item in report["findings"] if item.get("review"))
        lines.append("Review: read %d, set %d aside as safe%s." % (
            report["reviewed"], aside, " (the report lists each with its reason)" if aside else ""))
        if noted:
            lines.append("Kept %d the review doubted: high, critical or seen in the logs, so a person should judge "
                         "%s." % (noted, "it" if noted == 1 else "them"))
    could_not = [check for check in coverage["checks"] if check["outcome"] == "could_not_check"]
    if could_not:
        lines.append("Could not check %d:" % len(could_not))
        lines.extend("  %s: %s" % (check["id"], check["reason"] or "no reason given") for check in could_not)
    if not_read:
        lines.append("Did not read %d:" % len(not_read))
        lines.extend("  %s: %s" % (item["path"], item["reason"]) for item in not_read)
    if snapshots:
        lines.append("Provider settings from %s: %s." % (snapshots, ", ".join(collected(snapshots, root))
                                                          or "none found"))
    lines.append("Report: %s" % os.path.join(out, "report.html"))
    return lines


def collected(folder, root=None):
    """'supabase (collected 2026-12-05T09:00:00Z)' for each snapshot in the folder. In a folder inside the project
    (root), a snapshot whose real path is outside it is not read."""
    names = []
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".json"):
            continue
        path = os.path.join(folder, name)
        if root is not None and context.in_project(path, root) and not context.inside(path, root):
            names.append("%s (not read: %s)" % (name[:-5], context.OUTSIDE))
            continue
        try:
            when = jsonio.load(os.path.join(folder, name)).get("collected_at") or "at an unknown time"
        except (ValueError, OSError, AttributeError):
            when = "unreadable"
        names.append("%s (collected %s)" % (name[:-5], when))
    return names


def files_not_read(out):
    """The files the last run did not read, with the reason, from its checks.json."""
    try:
        return jsonio.load(os.path.join(out, "checks.json"))["meta"].get("not_read", [])
    except (OSError, ValueError, KeyError, TypeError):
        return []


def ignored(root):
    """True when the project's .gitignore leaves the output folder out, as git reads it. A .gitignore whose real path
    is outside the project is not read."""
    path = os.path.join(root, ".gitignore")
    if not os.path.isfile(path) or not context.inside(path, root):
        return False
    with open(path, encoding="utf-8", errors="replace") as handle:
        return gitignore.ignored(gitignore.parse(handle.read()), OUT_NAME + "/report.html")


def inside(path, root):
    path, root = os.path.realpath(path), os.path.realpath(root)
    try:
        return os.path.normcase(os.path.commonpath([path, root])) == os.path.normcase(root)
    except ValueError:  # different drives
        return False


def safe_output():
    """Never crash on a console that cannot show a character: escape it instead."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")


def main(argv=None):
    safe_output()
    parser = argparse.ArgumentParser(description="Run a stillopen audit and write the report.")
    parser.add_argument("--root", required=True, help="the project to audit")
    parser.add_argument("--out", help="where to write (default ROOT/.stillopen)")
    parser.add_argument("--snapshots", help="a folder of provider snapshots (supabase.json, stripe.json ...)")
    parser.add_argument("--notes", help="reasoning notes to validate and add")
    parser.add_argument("--probe", action="append", default=[], help="a probe result from probe.py (repeatable)")
    parser.add_argument("--hunt", help="hunt.json from hunt.py")
    parser.add_argument("--review", help="review.json: the findings a review of their code found safe (review.py)")
    parser.add_argument("--app-name", help="the name shown on the report (default: the folder's name)")
    parser.add_argument("--date", help="ISO time shown on the report (default now, UTC)")
    parser.add_argument("--all", action="store_true", help="keep low-confidence findings")
    parser.add_argument("--raw-report", action="store_true", help="keep emails and names from the logs as they are")
    args = parser.parse_args(argv)
    if not os.path.isdir(args.root):
        print("No such folder: %s" % args.root, file=sys.stderr)
        return 2
    out = args.out or os.path.join(args.root, OUT_NAME)
    if inside(out, args.root) and os.path.realpath(out) != os.path.realpath(os.path.join(args.root, OUT_NAME)):
        print("Use an --out outside the project, or %s: the scan skips only that folder, so another one inside the "
              "project would be read as part of it." % os.path.join(args.root, OUT_NAME), file=sys.stderr)
        return 2
    snapshots = args.snapshots
    if snapshots is not None and not os.path.isdir(snapshots):
        print("No such folder: %s (--snapshots needs the folder that holds supabase.json and the like)" % snapshots,
              file=sys.stderr)
        return 2
    if snapshots is None and os.path.isdir(os.path.join(out, "snapshots")):
        snapshots = os.path.join(out, "snapshots")
    try:
        report = audit(args.root, out, snapshots=snapshots, notes=args.notes, probes=args.probe, hunt=args.hunt,
                       app_name=args.app_name, generated_at=args.date, show_all=args.all,
                       raw_report=args.raw_report, review=args.review)
    except (ValueError, OSError) as exc:
        print("Audit stopped: %s" % exc, file=sys.stderr)
        return 2
    for line in summary(report, out, snapshots, files_not_read(out), args.root):
        print(line)
    if args.out is None and not ignored(args.root):
        print("Tip: add %s/ to .gitignore so the report is not committed." % OUT_NAME)
    return 0


if __name__ == "__main__":
    sys.exit(main())
