"""Collect your own logs through the vendors' CLIs, read-only, after you approve the plan.

Prints every command it may run, the time window and where the files go, then asks
before running anything. Without a terminal it needs --yes. Raw output is written as
the CLI returned it under LOGS/<source>/ (a Supabase row that two reads both returned is
written once, and a stray line around the JSON is left out), secrets and all, until you
delete it: it is evidence, and the plan says so before it asks. What the hunt, the terminal
and the report show from it is redacted; LOGS/collect.json records the commands, the CLI
versions, the window asked for and the window actually covered, row counts, a
partial flag with its reason, and each file's SHA-256. Credentials stay with each
CLI; this script never reads, prints or stores them. No file is written through a link:
a logs folder, a source's folder or a file that is a symbolic link, a junction or a hard
link is refused, with the reason (lib.outfile).

Usage: collect.py --out LOGS [--days N | --from TIME] [--to TIME] [--yes]
                  [--supabase-ref REF [--supabase-services LIST]]
                  [--vercel-project NAME] [--vercel-activity] [--vercel-scope TEAM]
                  [--stripe] [--stripe-activity] [--stripe-live] [--github-repo OWNER/REPO]
"""
import argparse
import os
import sys
import time

from lib import activity, jsonio, outfile, redact, version
from lib.collectors import PROVIDERS
from lib.collectors.base import CollectError, Runner, epoch_of, iso_z

SCHEMA_VERSION = "1.0"


def build_parser():
    parser = argparse.ArgumentParser(description="Collect your own logs, read-only, through the vendors' CLIs.")
    parser.add_argument("--out", required=True, help="the logs folder to write into")
    parser.add_argument("--days", type=int, default=7, help="how many days back to read (default 7)")
    parser.add_argument("--from", dest="start", help="start time, UTC, like 2026-12-01T00:00:00Z")
    parser.add_argument("--to", dest="end", help="end time, UTC (default now)")
    parser.add_argument("--yes", action="store_true", help="run without asking (the plan is still printed)")
    for provider in PROVIDERS:
        provider.add_arguments(parser)
    return parser


def window(args, now):
    end = epoch_of(args.end) if args.end else int(now)
    if args.start:
        start = epoch_of(args.start)
    else:
        if args.days < 1:
            raise CollectError("--days must be 1 or more")
        start = end - args.days * 86400
    if start >= end:
        raise CollectError("The start of the window must be before its end.")
    return start, end


def kept(out):
    """What the plan says about the files, before it asks."""
    folder = os.path.abspath(out)
    return ["Each CLI's output is saved as it prints it, secrets included (a password in a logged statement, a signed "
            "link's token), under %s, as evidence for the hunt. What the hunt, the terminal and the report show from it "
            "is redacted; these files are not. They stay until you delete that folder." % folder]


def ask(stdin, stdout):
    stdout.write("Run these read-only commands? [y/N] ")
    stdout.flush()
    answer = stdin.readline()
    return answer.strip().lower() in ("y", "yes")


def write_manifest(out, results, events):
    path = os.path.join(out, "collect.json")
    kept = []
    if os.path.isfile(path):
        names = {item["source"] for item in results}
        kept = [item for item in jsonio.load(path).get("sources", []) if item["source"] not in names]
    jsonio.dump({
        "schema_version": SCHEMA_VERSION,
        "tool": version.TOOL_NAME,
        "version": version.TOOL_VERSION,
        "sources": sorted(kept + results, key=lambda item: item["source"]),
        "run": {"activity": events},
    }, path, out)
    return path


def describe(item):
    text = "%s: %s rows in %d read%s" % (item["source"], "{:,}".format(item["rows"]), item["pages"],
                                         "" if item["pages"] == 1 else "s")
    if item["covered"]:
        text += ", %s to %s" % (item["covered"]["first"], item["covered"]["last"])
    if item["partial"]:
        text += " (partial: %s)" % item["reason"]
    return text


def main(argv=None, stdin=None, stdout=None, runner=None, sleep=time.sleep, now=time.time, clock=activity.now):
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    args = build_parser().parse_args(argv)
    chosen = [provider for provider in PROVIDERS if provider.wanted(args)]
    try:
        if not chosen:
            raise CollectError("Choose at least one source: %s" % ", ".join(p.FLAG for p in PROVIDERS))
        start, end = window(args, now())
        lines = ["These read-only commands will run, for %s to %s, writing into %s:" % (
            iso_z(start), iso_z(end), os.path.abspath(args.out))]
        for provider in chosen:
            lines += ["  " + line for line in provider.plan(args, start, end)]
        lines += kept(args.out)
        stdout.write("\n".join(lines) + "\n")
        if not args.yes:
            if not (hasattr(stdin, "isatty") and stdin.isatty()):
                raise CollectError("collect.py needs --yes when it cannot ask you (no terminal).")
            if not ask(stdin, stdout):
                stdout.write("Stopped: nothing was run.\n")
                return 1
    except CollectError as exc:
        print("Collect failed: %s" % exc, file=sys.stderr)
        return 1
    try:
        outfile.prepare(args.out)       # a logs folder that is a link stops the run before any command
        outfile.check(os.path.join(args.out, "collect.json"), args.out)
    except (ValueError, OSError) as exc:
        print("Collect failed: %s" % exc, file=sys.stderr)
        return 1
    recorder = activity.Recorder("collect", clock=clock)
    recorder.add("logs", "collect.approve", "Approved read-only log commands for %s" % ", ".join(
        provider.LABEL for provider in chosen), status="--yes" if args.yes else "yes")
    runner = runner or Runner()
    results, failed = [], []
    for provider in chosen:
        try:
            results += provider.collect(runner, args, start, end, args.out, sleep, recorder)
        except (CollectError, outfile.LinkedOutput) as exc:
            failed.append("%s: %s" % (provider.LABEL, exc))
        except Exception as exc:  # one provider's surprise must not lose what the others collected
            failed.append("%s: %s: %s" % (provider.LABEL, type(exc).__name__, exc))
    if results:
        try:
            path = write_manifest(args.out, results, recorder.events)
        except (ValueError, OSError) as exc:
            failed.append("the manifest: %s" % exc)
        else:
            stdout.write("\n".join(describe(item) for item in results) + "\nSaved %s\n" % path)
    for line in failed:     # a message can quote what a CLI printed: redacted like everything the terminal shows
        print("Collect failed for %s" % redact.redact_text(line), file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
