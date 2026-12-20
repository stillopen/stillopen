"""Apply a review of the findings to a merged report: what Claude, reading the code behind each finding, found safe.

The review file (.stillopen/review.json) holds:

    {"reviewed": ["<finding id>", ...],
     "set_aside": [{"finding": "<finding id>", "kind": "guarded", "reason": "...",
                    "evidence": [{"path": "app/api/x/route.ts", "line": 12, "expect": "quoted text"}]}]}

`reviewed` lists every finding the review read, so the report can say how many it looked at. `set_aside` lists the
ones it found safe, each with one of the kinds below, a reason, and the lines that make it safe. Nothing is ever
deleted: a finding set aside leaves the main list for its own, shown in the report with the reason, and a run without
the review file shows it again. The guard rails are here, not only in what Claude is told:

- every cited line must exist in the project and hold the quoted text (as reasoning notes, reasoned._cited);
- a critical or high finding is never set aside: it stays in the list with the review as a note, for a person to
  judge;
- nor is one whose log hunt found signs of use;
- a finding a live probe confirmed cannot be named at all: the review contradicts the evidence, and the run stops;
- an unknown finding id, an unknown kind, a reason too short to say anything, or a review with no evidence stops the
  run too.

Exit codes are audit.py's: a review it cannot apply is bad input (2).
"""
from lib import redact
import reasoned

# The only grounds for setting a finding aside: each names something in the code that makes the flaw impossible.
# Low impact, demo code, "only signed-in users", common practice and a comment saying it is fine are not among them.
KINDS = {
    "guarded": "A check on the path stops it",
    "unreachable": "The code never runs",
    "not_controlled": "The value comes from the server, not the visitor",
    "not_secret": "The value is not a secret",
    "public_data": "What it exposes is already public in the app",
    "misread": "The check misread the code",
}
KEEP_SEVERITIES = ("critical", "high")
REASON_MIN, REASON_MAX = 20, 800
EVIDENCE_MAX = 6
_ENTRY_KEYS = {"finding", "kind", "reason", "evidence"}


def load(data):
    """The review file's object, checked for shape: (reviewed ids, set_aside entries)."""
    if not isinstance(data, dict):
        raise ValueError("a review file holds a JSON object with set_aside and reviewed")
    unknown = set(data) - {"reviewed", "set_aside"}
    if unknown:
        raise ValueError("unknown keys in the review file: " + ", ".join(sorted(unknown)))
    reviewed, entries = data.get("reviewed", []), data.get("set_aside", [])
    if not isinstance(reviewed, list) or not all(isinstance(item, str) for item in reviewed):
        raise ValueError("reviewed must be a list of finding ids")
    if not isinstance(entries, list):
        raise ValueError("set_aside must be a list")
    return reviewed, entries


def _entry(root, entry, by_id):
    """(finding, review object) for one set_aside entry, or ValueError naming what is wrong."""
    if not isinstance(entry, dict):
        raise ValueError("each entry must be an object")
    unknown = set(entry) - _ENTRY_KEYS
    if unknown:
        raise ValueError("unknown keys " + ", ".join(sorted(unknown)))
    found = by_id.get(entry.get("finding"))
    if found is None:
        raise ValueError("no finding %r in this run: run audit.py again and review its findings.json"
                         % (entry.get("finding"),))
    if found.get("confirmed_live"):
        raise ValueError("%s was confirmed live by a probe, so the code cannot make it safe: take it out of the "
                         "review" % found["id"])
    kind = entry.get("kind")
    if kind not in KINDS:
        raise ValueError("%s: kind must be one of %s" % (found["id"], ", ".join(sorted(KINDS))))
    reason = entry.get("reason")
    if not isinstance(reason, str) or not REASON_MIN <= len(reason.strip()) <= REASON_MAX:
        raise ValueError("%s: the reason must say in %d to %d characters what makes it safe" % (
            found["id"], REASON_MIN, REASON_MAX))
    refs = entry.get("evidence")
    if not isinstance(refs, list) or not 1 <= len(refs) <= EVIDENCE_MAX:
        raise ValueError("%s: cite 1 to %d lines that make it safe" % (found["id"], EVIDENCE_MAX))
    try:
        evidence = [reasoned._cited(root, ref) for ref in refs]
    except ValueError as exc:
        raise ValueError("%s: %s" % (found["id"], exc))
    kept = ""
    if found["severity"] in KEEP_SEVERITIES:
        kept = "it is %s, so a person should judge it" % found["severity"]
    elif (found.get("hunt") or {}).get("status") == "signs":
        kept = "your logs show signs of it being used"
    review = {"outcome": "kept" if kept else "set_aside", "kind": kind, "label": KINDS[kind],
              "reason": reason.strip(), "evidence": evidence, "kept_because": kept}
    return found, review


def apply(report, data, root):
    """The report with the review applied: each finding set aside moved from report["findings"] to
    report["set_aside"], each one kept despite the review given it as a note, the checks' counts brought in line, and
    report["reviewed"] the number of findings the review read. Raises ValueError, naming every problem, when the
    review cannot be applied as a whole."""
    reviewed, entries = load(data)
    by_id = {item["id"]: item for item in report["findings"]}
    unknown = sorted({item for item in reviewed if item not in by_id})
    errors = ["reviewed names no finding %r in this run" % item for item in unknown]
    reviews, seen = {}, set()
    for index, entry in enumerate(entries, 1):
        try:
            found, review = _entry(root, entry, by_id)
        except ValueError as exc:
            errors.append("set_aside %d: %s" % (index, exc))
            continue
        if found["id"] in seen:
            errors.append("set_aside %d: %s is named twice" % (index, found["id"]))
            continue
        seen.add(found["id"])
        reviews[found["id"]] = review
    if errors:
        raise ValueError("; ".join(errors))
    kept, aside = [], []
    for item in report["findings"]:
        review = reviews.get(item["id"])
        if review is None:
            kept.append(item)
            continue
        item = dict(item, review=review)
        (aside if review["outcome"] == "set_aside" else kept).append(item)
    moved = {}
    for item in aside:
        moved[item["check_id"]] = moved.get(item["check_id"], 0) + 1
    checks = []
    for check in report["coverage"]["checks"]:
        if check["id"] in moved:
            check = dict(check, findings=check["findings"] - moved[check["id"]], set_aside=moved[check["id"]])
        checks.append(check)
    result = dict(report, coverage=dict(report["coverage"], checks=checks), findings=kept, set_aside=aside,
                  reviewed=len(set(reviewed) | set(reviews)))
    return redact.redact_deep(result)
