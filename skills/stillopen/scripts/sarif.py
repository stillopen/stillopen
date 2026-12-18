"""Turn an audit's findings.json into SARIF 2.1.0, for GitHub code scanning and other SARIF viewers.

Each check that found something becomes a rule (its title, risk, fix and references, its CWEs as tags, a
security-severity GitHub sorts by), and each finding with a file location a result: its message, the file and line,
a fingerprint that follows the code when lines move, and its trace as a code flow when the trace passes through more
than one place in the code. Findings with no file location (provider settings, live requests) are left out of the
SARIF, which says how many in the run's properties: the HTML report has them.

A baseline holds the fingerprints of the findings already known. --write-baseline FILE writes one from these findings;
--baseline FILE leaves the findings it holds out of the SARIF, so code scanning and --fail-on see only new ones.
--fail-on SEVERITY exits 1 when a finding left in is at that severity or worse.

Usage: sarif.py FINDINGS [--out FILE] [--baseline FILE] [--write-baseline FILE] [--fail-on SEVERITY]
Exit codes: 0 done, 1 a finding at --fail-on or worse, 2 bad input.
"""
import argparse
import hashlib
import sys

from lib import jsonio, paths, version
from lib import spec as speclib

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
DOCS = "https://github.com/stillopen/stillopen/blob/main/skills/stillopen/checks/%s.md"
SEVERITIES = ("info", "low", "medium", "high", "critical")
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub reads security-severity as a CVSS-like score: 9.0 and over critical, 7.0 high, 4.0 medium, 0.1 low.
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
FINGERPRINT = "stillopen/v1"
BASELINE_KIND = "stillopen-baseline"


def cited_line(location):
    """The text of the line a location lights, from its snippet; "" when the snippet does not hold it."""
    lines = (location.get("snippet") or "").split("\n")
    index = (location.get("line") or 0) - (location.get("snippet_start") or 1)
    return lines[index] if 0 <= index < len(lines) else ""


def file_locations(finding):
    return [loc for loc in finding.get("files", []) if loc.get("source") == "file" and loc.get("path")]


def fingerprints(findings):
    """{finding id: fingerprint} for the findings with a file location. The fingerprint is the check, the file and the
    cited line's text with its spaces squeezed, and how many such findings came before it: moving the code up or down
    keeps it, changing the line or the file makes a new one."""
    seen = {}
    found = {}
    for finding in findings:
        places = file_locations(finding)
        if not places:
            continue
        basis = "\0".join((finding["check_id"], places[0]["path"], " ".join(cited_line(places[0]).split())))
        seen[basis] = seen.get(basis, 0) + 1
        found[finding["id"]] = hashlib.sha256(("%s\0%d" % (basis, seen[basis])).encode("utf-8")).hexdigest()[:32]
    return found


def _physical(location):
    region = {"startLine": max(1, int(location.get("line") or 1))}
    text = cited_line(location)
    if text:
        region["snippet"] = {"text": text}
    return {"physicalLocation": {"artifactLocation": {"uri": location["path"], "uriBaseId": "%SRCROOT%"},
                                 "region": region}}


def _code_flow(finding):
    """The finding's trace as one thread flow, when two or more of its steps are in the code."""
    steps = [step for step in finding.get("trace", [])
             if (step.get("location") or {}).get("source") == "file" and step["location"].get("path")]
    if len(steps) < 2:
        return None
    return {"threadFlows": [{"locations": [
        {"location": dict(_physical(step["location"]), message={"text": step.get("text") or step.get("kind", "")}),
         "kinds": [step.get("kind")] if step.get("kind") else []}
        for step in steps]}]}


def _rule(finding, spec):
    """A SARIF rule for the finding's check, from the check's document (spec), which says what the check is about in
    general; the finding's own words name its instance, so they stand in only for a check without a document."""
    check_id = finding["check_id"]
    spec = spec or {}
    title = spec.get("title") or finding.get("title") or check_id
    risk = spec.get("risk") or title
    should = spec.get("should") or ""
    fix = spec.get("fix_explanation") or ""
    severity = spec.get("severity") or finding.get("severity")
    confidence = spec.get("confidence") or finding.get("confidence")
    cwes = spec.get("cwe") or finding.get("cwe") or []
    parts = [risk, ("Should: " + should) if should else "", fix]
    return {
        "id": check_id,
        "name": check_id.replace("-", ""),
        "shortDescription": {"text": title},
        "fullDescription": {"text": spec.get("summary") or risk},
        "helpUri": DOCS % check_id,
        "help": {"text": "\n\n".join(part for part in parts if part),
                 "markdown": "\n\n".join(part for part in parts + ["[%s on GitHub](%s)" % (check_id, DOCS % check_id)]
                                         if part)},
        "defaultConfiguration": {"level": LEVEL.get(severity, "warning")},
        "properties": {
            "tags": ["security"] + ["external/cwe/cwe-%03d" % int(cwe) for cwe in cwes if str(cwe).isdigit()],
            "security-severity": SECURITY_SEVERITY.get(severity, "5.5"),
            "precision": confidence if confidence in ("high", "medium", "low") else "medium",
        },
    }


def build(report, baseline=(), specs=None):
    """(the SARIF document, the findings it holds). baseline: fingerprints to leave out. specs: the checks' documents
    (lib.spec.load_all), for the rules' general text."""
    specs = specs or {}
    findings = report.get("findings", [])
    marks = fingerprints(findings)
    left_out = {"no_file_location": 0, "in_baseline": 0}
    rules, index, results, kept = [], {}, [], []
    for finding in findings:
        if finding["id"] not in marks:
            left_out["no_file_location"] += 1
            continue
        if marks[finding["id"]] in baseline:
            left_out["in_baseline"] += 1
            continue
        if finding["check_id"] not in index:
            index[finding["check_id"]] = len(rules)
            rules.append(_rule(finding, specs.get(finding["check_id"])))
        places = file_locations(finding)
        message = finding.get("headline") or finding.get("title") or finding["check_id"]
        if finding.get("actually"):
            message = "%s. %s" % (message.rstrip("."), finding["actually"])
        result = {
            "ruleId": finding["check_id"],
            "ruleIndex": index[finding["check_id"]],
            "level": LEVEL.get(finding.get("severity"), "warning"),
            "message": {"text": message},
            "locations": [_physical(places[0])],
            "partialFingerprints": {FINGERPRINT: marks[finding["id"]]},
            "properties": {"severity": finding.get("severity"), "confidence": finding.get("confidence"),
                           "stillopenId": finding["id"]},
        }
        if len(places) > 1:
            result["relatedLocations"] = [dict(_physical(loc), id=k) for k, loc in enumerate(places[1:], start=1)]
        flow = _code_flow(finding)
        if flow:
            result["codeFlows"] = [flow]
        results.append(result)
        kept.append(finding)
    tool_version = report.get("version") if isinstance(report.get("version"), str) else version.TOOL_VERSION
    document = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": version.TOOL_NAME, "version": tool_version,
                                "informationUri": "https://github.com/stillopen/stillopen", "rules": rules}},
            "results": results,
            "properties": {"leftOut": left_out},
        }],
    }
    return document, kept


def baseline_document(report):
    return {"kind": BASELINE_KIND, "tool_version": version.TOOL_VERSION,
            "fingerprints": sorted(fingerprints(report.get("findings", [])).values())}


def read_baseline(path):
    data = jsonio.load(path)
    if not isinstance(data, dict) or data.get("kind") != BASELINE_KIND or not isinstance(data.get("fingerprints"),
                                                                                          list):
        raise ValueError("%s is not a baseline written by sarif.py --write-baseline" % path)
    return frozenset(str(item) for item in data["fingerprints"])


def failing(kept, threshold):
    """The kept findings at the threshold severity or worse."""
    floor = SEVERITIES.index(threshold)
    return [item for item in kept if SEVERITIES.index(item.get("severity", "info")) >= floor]


def _count(number):
    return "%d finding%s" % (number, "" if number == 1 else "s")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("findings", help="findings.json from audit.py or merge.py")
    parser.add_argument("--out", help="where to write the SARIF (left out: write none)")
    parser.add_argument("--baseline", help="a baseline from --write-baseline: its findings are left out")
    parser.add_argument("--write-baseline", help="write a baseline of these findings here")
    parser.add_argument("--fail-on", choices=SEVERITIES[1:], help="exit 1 when a finding left in is this severe")
    args = parser.parse_args(argv)
    try:
        report = jsonio.load(args.findings)
        if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
            raise ValueError("%s is not findings.json from audit.py" % args.findings)
        baseline = read_baseline(args.baseline) if args.baseline else frozenset()
    except (OSError, ValueError) as exc:
        print("sarif.py: %s" % exc, file=sys.stderr)
        return 2
    document, kept = build(report, baseline, speclib.load_all(paths.CHECKS_DIR))
    if args.out:
        jsonio.dump(document, args.out)
    if args.write_baseline:
        jsonio.dump(baseline_document(report), args.write_baseline)
    left_out = document["runs"][0]["properties"]["leftOut"]
    print("%s in the SARIF; left out: %d already in the baseline, %d with no file location (see report.html)."
          % (_count(len(kept)), left_out["in_baseline"], left_out["no_file_location"]))
    if args.fail_on:
        bad = failing(kept, args.fail_on)
        if bad:
            print("%s at %s or worse:" % (_count(len(bad)), args.fail_on))
            for item in bad[:20]:
                place = file_locations(item)[0]
                print("  [%s] %s %s:%s" % (item["severity"], item["check_id"], place["path"], place.get("line")))
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
