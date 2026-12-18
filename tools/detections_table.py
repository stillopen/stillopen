"""Write docs/detections.md, the list of every hunt rule, from the check documents and the hunt pack.

For each rule: the log sources it reads, its level, its ATT&CK techniques, and what it needs
to run (the fields it reads, a value in hunt.config.json, pgAudit, the events your app must
log). Then a matrix of ATT&CK tactics by log source, which shows where coverage is thin.
tests/test_docs.py fails when the file is out of date, so run this after adding or changing a
rule or a log source.

Usage: py -3 tools/detections_table.py [--check]
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "skills", "stillopen", "scripts"))

from lib import hunt_rules, hunt_summary, logsources, paths  # noqa: E402
from lib import spec as speclib  # noqa: E402

OUT = os.path.join(ROOT, "docs", "detections.md")
# The layer tools/attack_layer.py writes, opened in MITRE's hosted ATT&CK Navigator.
NAVIGATOR_URL = ("https://mitre-attack.github.io/attack-navigator/#layerURL="
                 "https%3A%2F%2Fraw.githubusercontent.com%2Fstillopen%2Fstillopen%2Fmain%2Fdocs%2Fattack-layer.json")
LEVELS = {"informational": "Info", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}
ORIGINS = (("pack", "The hunt pack"), ("check", "Check rules"))
# Fields that only appear when something beyond the defaults is turned on.
NEEDS_SETUP = {"audit_class": "pgAudit", "audit_command": "pgAudit"}
_PLACEHOLDER = re.compile(r"^%([A-Za-z0-9_.-]+)%$")


def cell(text):
    """Text safe inside a Markdown table cell: a pipe would end the cell."""
    return str(text).replace("|", "\\|").replace("\n", " ")


def load():
    """The reported rules, every one loaded, and the config they were loaded with."""
    config = hunt_rules.load_config()
    ruleset = hunt_rules.load_rules(specs=speclib.load_all(paths.CHECKS_DIR), config=config)
    rules = ruleset.reported()
    broken = ["%s (%s)" % (rule.key, rule.reason) for rule in rules if rule.status == "not_loaded"]
    if broken:
        raise ValueError("rules that do not load: " + "; ".join(broken))
    return rules, config


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)


def placeholders(rule, seen=None):
    """The hunt.config.json placeholders a rule (or the rules a correlation uses) reads, sorted."""
    seen = set() if seen is None else seen
    if id(rule) in seen:
        return set()
    seen.add(id(rule))
    found = set()
    for text in _strings(rule.doc.get("detection")):
        match = _PLACEHOLDER.match(text)
        if match:
            found.add(match.group(1))
    for used in rule.uses:
        found |= placeholders(used, seen)
    return found


def optional(rule, seen=None):
    """The optional placeholders of a rule (or of the rules a correlation uses): set, they leave events out."""
    seen = set() if seen is None else seen
    if id(rule) in seen:
        return set()
    seen.add(id(rule))
    found = set(rule.optional)
    for used in rule.uses:
        found |= optional(used, seen)
    return found


def tags(rule):
    values = rule.doc.get("tags") if isinstance(rule.doc.get("tags"), list) else []
    return [str(tag).lower() for tag in values if isinstance(tag, str)]


def tactics(rule):
    return [tag[len("attack."):] for tag in tags(rule) if tag[len("attack."):] in hunt_summary.TACTICS
            and tag.startswith("attack.")]


def techniques(rule):
    """[(id, link)] in tag order, without repeats."""
    out = []
    for tag in tags(rule):
        found = hunt_summary.technique(tag)
        if found and found not in out:
            out.append(found)
    return out


def needs(rule, config):
    """What a rule needs to run, in words: its fields, then any config value, setup or app events."""
    parts = []
    if rule.needs:
        parts.append(", ".join("`%s`" % field for field in sorted(rule.needs)))
    shipped = set(config.get("snapshots", {}))
    leave_out = optional(rule)
    for name in sorted(placeholders(rule) - leave_out):
        parts.append("`%s` in hunt.config.json%s" % (name, " (a list ships)" if name in shipped else ""))
    if leave_out & placeholders(rule):
        parts.append("optionally %s in hunt.config.json, to leave your own out" % " and ".join(
            "`%s`" % name for name in sorted(leave_out & placeholders(rule))))
    for setup in sorted({NEEDS_SETUP[field] for field in rule.needs if field in NEEDS_SETUP}):
        parts.append(setup)
    if rule.kinds and any(logsources.get(name).kind for name in rule.sources):
        parts.append("your app logging %s" % " or ".join("`%s`" % kind for kind in rule.kinds))
    return "; ".join(parts) or "nothing beyond its log"


def link(rule):
    return "../skills/stillopen/%s" % rule.path


def generate():
    rules, config = load()
    names = list(logsources.SOURCES)
    lines = [
        "# Detections",
        "",
        "Generated by `tools/detections_table.py` from the check documents and `skills/stillopen/hunt/rules/`. "
        "Do not edit by hand.",
        "",
        "%d rules: %d in the hunt pack and %d from the checks. Each says which log sources it reads "
        "(see [Hunting your logs](hunt.md) for how to get them), its level, the MITRE ATT&CK techniques it looks "
        "for, and what it needs: the fields it reads, any value you set in `hunt.config.json`, anything that must "
        "be turned on, and the events your app must log. When the logs cannot meet a rule's needs, the hunt says "
        "so for that rule (not run, no logs, or the fields it never saw) rather than calling it quiet." % (
            len(rules), sum(1 for rule in rules if rule.origin == "pack"),
            sum(1 for rule in rules if rule.origin == "check")),
        "",
        "The same coverage as a MITRE ATT&CK Navigator layer: [attack-layer.json](attack-layer.json) (written by "
        "`tools/attack_layer.py`), which you can [open in ATT&CK Navigator](%s) or load into your own copy. Each "
        "technique's score is the number of rules that look for it, and its tooltip names them." % NAVIGATOR_URL,
    ]
    for origin, title in ORIGINS:
        mine = sorted((rule for rule in rules if rule.origin == origin), key=lambda rule: rule.key)
        if not mine:
            continue
        lines += ["", "## %s (%d)" % (title, len(mine)), "",
                  "| Id | Rule | Sources | Level | ATT&CK | Needs |", "|---|---|---|---|---|---|"]
        for rule in mine:
            lines.append("| [%s](%s) | %s | %s | %s | %s | %s |" % (
                rule.key, link(rule), cell(rule.title), ", ".join("`%s`" % name for name in rule.sources),
                LEVELS.get(rule.level, rule.level), ", ".join("[%s](%s)" % item for item in techniques(rule))
                or "none", cell(needs(rule, config))))
    lines += ["", "## Tactics by source", "",
              "Rules per ATT&CK tactic and log source. A rule that reads several sources counts under each; an "
              "empty cell is a gap.", "",
              "| Tactic | " + " | ".join("`%s`" % name for name in names) + " |",
              "|---|" + "---|" * len(names)]
    for tactic in hunt_summary.TACTICS + (None,):
        counts = []
        for name in names:
            count = sum(1 for rule in rules if name in rule.sources and (tactic is None or tactic in tactics(rule)))
            counts.append(str(count) if count else "")
        label = hunt_summary.tactic_name(tactic) if tactic else "**All rules**"
        lines.append("| %s | %s |" % (label, " | ".join(counts)))
    untagged = sorted(rule.key for rule in rules if not tactics(rule))
    if untagged:
        lines += ["", "Rules without an ATT&CK tactic: %s." % ", ".join(untagged)]
    return "\n".join(lines) + "\n"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    text = generate()
    if "--check" in argv:
        with open(OUT, encoding="utf-8") as handle:
            current = handle.read()
        if current != text:
            print("docs/detections.md is out of date: run py -3 tools/detections_table.py", file=sys.stderr)
            return 1
        return 0
    with open(OUT, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    print("Wrote %s" % OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
