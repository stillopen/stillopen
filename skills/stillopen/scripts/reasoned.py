"""Turn reasoning notes into a validated fragment.

Claude writes notes while working through the reasoning checks. Every cited file
must exist inside the project, every cited line must exist, and the line must
contain the quoted `expect` text. That holds for the files a note cites and for
every trace step that points at a line. A note that fails any of these is
rejected, and the whole file with it, so a finding never rests on a line that is
not there.

Usage: reasoned.py --root PATH --notes notes.json --out fragment.json
"""
import argparse
import os
import sys

from lib import activity, context, finding, jsonio, outfile, paths, redact, trace
from lib import spec as speclib

_ALLOWED = {"check_id", "files", "exploit_path", "broken_step", "should", "actually", "impact",
            "confidence", "severity", "title", "fix_explanation", "fix_diff", "headline", "risk",
            "fix_prompt", "trace"}
_REQUIRED = ("exploit_path", "should", "actually", "impact")
_STEP_KEYS = {"kind", "text", "path", "line", "expect", "searched"}


def _cited(root, ref):
    if not isinstance(ref, dict):
        raise ValueError("each file reference must be an object")
    path, line, expect = ref.get("path"), ref.get("line"), ref.get("expect")
    if not isinstance(path, str) or not path or path.startswith(("/", "\\")) or ":" in path \
            or ".." in path.replace("\\", "/").split("/"):
        raise ValueError("path %r must be relative and inside the project" % (path,))
    full = os.path.join(root, path)
    if not context.inside(full, root) or not os.path.isfile(full):
        raise ValueError("%s is not a file in the project" % path)
    with open(full, "r", encoding="utf-8", errors="replace", newline="") as handle:
        text = handle.read().replace("\r\n", "\n")
    lines = text.split("\n")
    if not isinstance(line, int) or isinstance(line, bool) or not 1 <= line <= len(lines):
        raise ValueError("%s has no line %r" % (path, line))
    if not isinstance(expect, str) or len(expect.strip()) < 3 or expect not in lines[line - 1]:
        raise ValueError("line %d of %s does not contain %r" % (line, path, redact.redact_text(expect)))
    return finding.file_location(path.replace("\\", "/"), text, line)


def _trace(root, steps):
    if not isinstance(steps, list) or not steps:
        raise ValueError("trace must be a non-empty list of steps")
    built = []
    for item in steps:
        if not isinstance(item, dict):
            raise ValueError("each trace step must be an object")
        unknown = set(item) - _STEP_KEYS
        if unknown:
            raise ValueError("unknown trace step keys " + ", ".join(sorted(unknown)))
        location = _cited(root, item) if "path" in item else None
        built.append(trace.step(item.get("kind"), item.get("text"), location, item.get("searched", ())))
    return built


def note_finding(root, note, specs):
    if not isinstance(note, dict):
        raise ValueError("a note must be an object")
    unknown = set(note) - _ALLOWED
    if unknown:
        raise ValueError("unknown keys " + ", ".join(sorted(unknown)))
    spec = specs.get(note.get("check_id"))
    if spec is None or "reasoning" not in spec["kinds"]:
        raise ValueError("%r is not a reasoning check" % (note.get("check_id"),))
    refs = note.get("files")
    if not isinstance(refs, list) or not refs:
        raise ValueError("a note needs at least one cited file")
    for key in _REQUIRED:
        if not note.get(key):
            raise ValueError("a note needs " + key)
    locations = [_cited(root, ref) for ref in refs]
    steps = _trace(root, note["trace"]) if "trace" in note else None
    overrides = {key: note[key] for key in _ALLOWED - {"check_id", "files", "trace"} if key in note}
    return finding.make_finding(spec, locations, "reasoning", key="note", trace_steps=steps, **overrides)


def build(root, notes, specs):
    checked = notes.get("checked", [])
    by_check = {}
    errors = []
    for index, note in enumerate(notes.get("notes", [])):
        try:
            made = note_finding(root, note, specs)
        except ValueError as exc:
            errors.append("note %d: %s" % (index + 1, exc))
            continue
        by_check.setdefault(made["check_id"], []).append(made)
    if errors:
        raise ValueError("; ".join(errors))
    recorder = activity.Recorder("reasoned")
    results = []
    for check_id in sorted(set(checked) | set(by_check)):
        spec = specs.get(check_id)
        if spec is None or "reasoning" not in spec["kinds"]:
            raise ValueError("%s is not a reasoning check" % check_id)
        found = by_check.get(check_id, [])
        result = finding.from_findings(check_id, found, spec["passed_note"])
        cited = sum(len(item["files"]) + sum(1 for s in item["trace"] if s["location"]) for item in found)
        text = ("%s traced: %d cited line%s verified against the source" % (check_id, cited, "" if cited == 1 else "s")
                if found else "%s traced: nothing found" % check_id)
        recorder.add("reasoning", "notes.verify", text, check_id=check_id, status=result["outcome"])
        results.append(result)
    return finding.fragment("reasoned", results, {"checked": sorted(set(checked) | set(by_check)),
                                                  "activity": recorder.events})


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate reasoning notes into a fragment.")
    parser.add_argument("--root", required=True)
    parser.add_argument("--notes", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        fragment = build(args.root, jsonio.load(args.notes), speclib.load_all(paths.CHECKS_DIR))
    except ValueError as exc:
        print("Rejected: %s" % exc, file=sys.stderr)
        return 2
    try:
        jsonio.dump(fragment, args.out)
    except outfile.LinkedOutput as exc:
        print("Nothing written: %s" % exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
