"""Hunt your logs with Sigma rules and build a forensic timeline.

Runs the check rules, the hunt pack and your own rules over exported or collected
logs (Supabase auth, API gateway, database, pooler, storage and edge functions, Vercel
requests and activity, Stripe events and activity, a GitHub repository's events and
settings, nginx or Apache access logs, your app's JSON logs). Prints a coloured timeline and summary, and
writes hunt.json, timeline.csv and timeline.jsonl, never through a link. Reads local files
only; it never uses the network.

Usage: hunt.py LOGS [--rules DIR] [--config FILE] [--from TIME] [--to TIME]
                    [--min-level LEVEL] [--source NAME=PATH] [--out DIR] [--strict]
                    [--no-color] [--quiet] [--fail-on LEVEL]
Exit codes: 0 done, 1 bad input or config, 2 a hit at or above --fail-on.
"""
import argparse
import csv
import io
import json
import os
import sys
import time

from lib import (activity, hunt_commands, hunt_engine, hunt_parallel, hunt_rules, hunt_summary, jsonio, logsources,
                 outfile, paths, sigma, terminal, version)
from lib import spec as speclib
from lib.timeparse import iso, parse_bound, parse_time

SCHEMA_VERSION = "1.0"
CSV_COLUMNS = ("time", "level", "rule", "title", "source", "group", "count", "summary", "evidence", "check_id")
VERBOSE_COLUMNS = CSV_COLUMNS + ("first", "last", "tactics", "techniques", "origin", "status", "evidence_all")
PROFILES = {
    "minimal": ("time", "level", "rule", "title", "summary"),
    "standard": CSV_COLUMNS,
    "verbose": VERBOSE_COLUMNS,
    "all": VERBOSE_COLUMNS + ("fields",),
    "timesketch": ("message", "datetime", "timestamp_desc", "level", "rule", "title", "source", "tactics",
                   "techniques", "evidence"),
}


class HuntError(ValueError):
    """Bad input: the message is shown as it is."""


plan_files = logsources.plan_files


def _collected(root):
    path = os.path.join(root, "collect.json") if os.path.isdir(root) else None
    if not path or not os.path.isfile(path):
        return {}, []
    data = jsonio.load(path)
    notes = {item["source"]: item for item in data.get("sources", [])}
    return notes, data.get("run", {}).get("activity", [])


def _windows(notes):
    """{source name: (from, to), the window collect.py read it for}, from collect.json's notes."""
    found = {}
    for name, note in notes.items():
        window = note.get("window") if isinstance(note, dict) else None
        if isinstance(window, dict):
            bounds = (parse_time(window.get("from")), parse_time(window.get("to")))
            if bounds != (None, None):
                found[name] = bounds
    return found


def hunt(root, specs=None, config=None, rules_dir=None, start=None, end=None, forced=(), include_pack=True,
         ruleset=None, clock=activity.now, workers=1, part_bytes=hunt_parallel.PART_BYTES, filters=None):
    """Run a hunt over a folder or file of logs; return the hunt.json content. More than one
    worker reads in that many processes; the result is the same."""
    if not os.path.exists(root):
        raise HuntError("No logs at %s" % root)
    recorder = activity.Recorder("hunt", clock=clock)
    began = time.monotonic()
    specs = specs if specs is not None else speclib.load_all(paths.CHECKS_DIR)
    config = config if config is not None else hunt_rules.load_config()
    recipe = None
    if ruleset is None:
        recipe = {"specs": specs, "config": config, "user_dir": rules_dir, "include_pack": include_pack,
                  "filters": filters or {}}
        ruleset = hunt_rules.load_rules(**recipe)
    files, not_read = plan_files(root, forced)
    recorder.add("logs", "hunt.start", "Hunting %d log file%s with %d rules" % (
        len(files), "" if len(files) == 1 else "s", len(ruleset.reported())))
    notes, collect_events = _collected(root)
    matches, stats, results, used = hunt_parallel.scan_files(ruleset, files, start, end, workers, recipe,
                                                             part_bytes, windows=_windows(notes))
    hits, _matched, flagged = hunt_engine.finish(ruleset, matches)
    rows = hunt_engine.rule_rows(ruleset, hits, stats)
    sources = []
    for name, source in logsources.SOURCES.items():
        mine = [results[label] for _path, label, source_name in files if source_name == name]
        if not mine and name not in notes:
            continue
        entry = stats.sources.get(name)
        sources.append({
            "source": name,
            "label": source.label,
            "files": [{"path": r.label, "events": r.events, "skipped": r.skipped, "skipped_lines": r.skipped_refs,
                       "outside_window": r.outside, "duplicates": r.duplicates} for r in mine],
            "events": entry["events"] if entry else 0,
            "first": iso(entry["first"]) if entry else None,
            "last": iso(entry["last"]) if entry else None,
            "fields_seen": sorted(entry["fields"]) if entry else [],
            "collected": notes.get(name),
        })
        if entry:
            recorder.add("logs", "hunt.read", "Read %s events from %s (%d file%s)" % (
                "{:,}".format(entry["events"]), source.label, len(mine), "" if len(mine) == 1 else "s"))
    statuses = {}
    for row in rows:
        statuses[row["status"]] = statuses.get(row["status"], 0) + 1
    recorder.add("logs", "hunt.rules", "Ran %d rules; %d not run, %d had no logs, %d not loaded" % (
        statuses.get("ran", 0), statuses.get("not_run", 0), statuses.get("no_logs", 0), statuses.get("not_loaded", 0)))
    by_level = {level: 0 for level in sigma.LEVELS}
    for hit in hits:
        by_level[hit["level"]] += 1
    newest = max((stats.sources[name]["last"] for name in stats.sources), default=None)
    warnings = hunt_rules.stale_snapshots(config, newest) if newest is not None else []
    for name, note in sorted(notes.items()):
        if note.get("partial"):
            warnings.append("%s was only partly collected: %s" % (logsources.get(name).label, note.get("reason", "")))
    warnings += [results[label].error for _path, label, _source in files if results[label].error]
    seconds = time.monotonic() - began
    recorder.add("logs", "hunt.done", "Found %d hit%s" % (len(hits), "" if len(hits) == 1 else "s"),
                 duration_ms=seconds * 1000)
    events = sum(s["events"] for s in sources)
    result = {
        "schema_version": SCHEMA_VERSION,
        "tool": version.TOOL_NAME,
        "version": version.TOOL_VERSION,
        "window": {"from": iso(start) if start is not None else None, "to": iso(end) if end is not None else None},
        "sources": sources,
        "files_not_read": not_read,
        "rules": rows,
        "hits": hits,
        "summary": {"by_level": by_level, "hits": len(hits), "events": events, "rules": statuses,
                    "duplicates": sum(r.duplicates for r in results.values())},
        "warnings": warnings,
        "run": {"activity": sorted(collect_events + recorder.events, key=lambda e: (e["at"], e["id"])),
                "timing": {"seconds": round(seconds, 3), "workers": used,
                           "events_per_second": int(events / seconds) if seconds > 0 else 0}},
    }
    result["summary"].update(hunt_summary.summary_blocks(result, flagged))
    if filters:
        result["filters"] = dict(filters, left_out=ruleset.left_out)
    return result


def csv_cell(value):
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _attack_tags(tags):
    tactics, techniques = [], []
    for tag in tags:
        name = tag.lower()[len("attack."):] if tag.lower().startswith("attack.") else None
        if name in hunt_summary.TACTICS:
            tactics.append(hunt_summary.tactic_name(name))
        elif hunt_summary.technique(tag.lower()):
            techniques.append(hunt_summary.technique(tag.lower())[0])
    return "; ".join(tactics), "; ".join(techniques)


STANDING = "Standing: "      # how a hit on a setting as it stands is labelled in the timelines
STANDING_DESC = "Setting as it stands, last changed"


def grouped(hits):
    """The hits on what happened, in time order, then the hits on settings as they stand (labelled standing), which
    are reported on every run and are not new changes."""
    return [hit for hit in hits if not hit.get("standing")] + [hit for hit in hits if hit.get("standing")]


def timeline_rows(result, profile="standard"):
    """One row a hit, with the profile's columns; hits on standing settings come last, labelled."""
    rules = {row["id"]: row for row in result.get("rules", [])}
    for hit in grouped(result["hits"]):
        rule = rules.get(hit["rule"], {})
        tactics, techniques = _attack_tags(rule.get("tags") or [])
        summary = (STANDING if hit.get("standing") else "") + hit["summary"]
        row = {
            "time": hit["time"],
            "level": hit["level"],
            "rule": hit["rule"],
            "title": hit["title"],
            "source": hit["source"],
            "group": "; ".join("%s=%s" % item for item in sorted(hit["group"].items())),
            "count": hit["count"],
            "summary": summary,
            "evidence": hit["events"][0]["ref"] if hit["events"] else "",
            "check_id": hit["check_id"] or "",
            "first": hit.get("first", hit["time"]),
            "last": hit.get("last", hit["time"]),
            "tactics": tactics,
            "techniques": techniques,
            "origin": hit.get("origin", ""),
            "status": rule.get("status", ""),
            "evidence_all": "; ".join(event["ref"] for event in hit["events"]),
            "fields": json.dumps(hit["events"][0].get("fields", {}), sort_keys=True, ensure_ascii=False)
            if hit["events"] else "{}",
            "message": "[%s] %s: %s" % (hit["level"], hit["title"], summary),
            "datetime": hit["time"][:-1] + "+00:00" if hit["time"].endswith("Z") else hit["time"],
            "timestamp_desc": STANDING_DESC if hit.get("standing") else "Hunt detection",
        }
        yield {column: row[column] for column in PROFILES[profile]}


def timeline_csv(result, profile="standard"):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(PROFILES[profile])
    for row in timeline_rows(result, profile):
        writer.writerow([csv_cell(row[column]) for column in PROFILES[profile]])
    return out.getvalue()


def timeline_jsonl(result, profile="standard"):
    """The standard profile writes each whole hit, as before; the others their columns."""
    rows = grouped(result["hits"]) if profile == "standard" else timeline_rows(result, profile)
    return "".join(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n" for row in rows)


def write_outputs(result, out_dir, profile="standard"):
    """hunt.json and the timelines, never through a link (lib.outfile): a link where any of them goes stops before
    anything is written."""
    out_dir = outfile.prepare(out_dir)
    ignore = os.path.join(out_dir, ".gitignore")
    names = ("hunt.json", "timeline.csv", "timeline.jsonl")
    for name in names + ((".gitignore",) if not os.path.lexists(ignore) else ()):
        outfile.check(os.path.join(out_dir, name), out_dir)
    if not os.path.lexists(ignore):
        outfile.write_text(ignore, "# Hunt output holds raw log values. Keep it out of git.\n*\n", out_dir)
    jsonio.dump(result, os.path.join(out_dir, "hunt.json"), out_dir)
    for name, text in (("timeline.csv", timeline_csv(result, profile)),
                       ("timeline.jsonl", timeline_jsonl(result, profile))):
        outfile.write_text(os.path.join(out_dir, name), text, out_dir)
    return [os.path.join(out_dir, name) for name in names]


def _forced(values):
    return logsources.forced_sources(values)


def main(argv=None, stdout=None):
    """hunt.py LOGS runs a hunt (as does hunt.py scan LOGS); hunt.py rules|... runs that command."""
    stdout = stdout or sys.stdout
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        return _command(argv, stdout)
    except SystemExit as exc:       # argparse exits 2 on a bad option, which here says a hit was found
        raise SystemExit(1 if exc.code == 2 else exc.code)


def _command(argv, stdout):
    if argv and argv[0] in hunt_commands.COMMANDS:
        command = argv.pop(0)
        if command != "scan":
            return hunt_commands.run(command, argv, stdout)
    return scan_main(argv, stdout)


def scan_main(argv, stdout):
    parser = argparse.ArgumentParser(prog="hunt.py", description="Hunt your logs with Sigma rules and build a "
                                                                 "forensic timeline.")
    parser.add_argument("logs", help="a folder (or one file) of logs")
    parser.add_argument("--rules", help="a folder of your own Sigma rules")
    parser.add_argument("--config", help="hunt.config.json with placeholder values, exclusions and thresholds")
    parser.add_argument("--from", dest="start", help="only events at or after this time (ISO 8601 or a day)")
    parser.add_argument("--to", dest="end", help="only events at or before this time")
    parser.add_argument("--min-level", default="low", choices=sigma.LEVELS, help="lowest level shown (default low)")
    parser.add_argument("--source", action="append", help="NAME=PATH: read a file or folder as this source")
    parser.add_argument("--out", help="where to write the files (default: hunt-out next to LOGS)")
    parser.add_argument("--strict", action="store_true", help="stop when any rule cannot be loaded")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--quiet", action="store_true", help="print only the summary")
    parser.add_argument("--fail-on", choices=sigma.LEVELS, help="exit 2 when a hit is at or above this level")
    parser.add_argument("--profile", default="standard", choices=sorted(PROFILES),
                        help="the timeline's columns (default standard; timesketch for a Timesketch import)")
    hunt_commands.add_filter_args(parser)
    parser.add_argument("--workers", type=int, default=hunt_parallel.default_workers(),
                        help="processes to read with (default %d here; 1 reads in this process)"
                        % hunt_parallel.default_workers())
    args = parser.parse_args(argv)
    try:
        config = hunt_rules.load_config(args.config)
        start = parse_bound(args.start) if args.start else None
        end = parse_bound(args.end) if args.end else None
        if args.rules and not os.path.isdir(args.rules):
            raise HuntError("No rules folder at %s" % args.rules)
        if args.workers < 1:
            raise HuntError("--workers needs 1 or more")
        result = hunt(args.logs, config=config, rules_dir=args.rules, start=start, end=end,
                      forced=_forced(args.source), workers=args.workers,
                      filters=hunt_commands.filters_from(args))
    except (HuntError, ValueError, OSError) as exc:
        print("Hunt failed: %s" % exc, file=sys.stderr)
        return 1
    if args.strict and any(row["status"] == "not_loaded" for row in result["rules"]):
        for row in result["rules"]:
            if row["status"] == "not_loaded":
                print("Not loaded: %s %s" % (row["id"], row["reason"]), file=sys.stderr)
        return 1
    out = args.out or os.path.join(os.path.dirname(os.path.abspath(args.logs.rstrip("\\/"))), "hunt-out")
    try:
        written = write_outputs(result, out, args.profile)
    except (ValueError, OSError) as exc:
        print("Hunt failed: %s" % exc, file=sys.stderr)
        return 1
    color = terminal.use_color(stdout, not args.no_color)
    encoding = getattr(stdout, "encoding", None) or "utf-8"
    text = terminal.render(result, args.min_level, color, encoding=encoding, quiet=args.quiet)
    text += "Saved %s to %s\n" % (", ".join(os.path.basename(p) for p in written), out)
    stdout.write(text.encode(encoding, errors="replace").decode(encoding))
    if args.fail_on and any(terminal.at_least(hit["level"], args.fail_on) for hit in result["hits"]):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
