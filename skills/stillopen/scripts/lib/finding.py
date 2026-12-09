"""Build findings, check results and fragments in the findings.json shape."""
import hashlib

from . import redact, trace, version

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
OUTCOMES = ("passed", "failed", "not_applicable", "could_not_check")
SOURCES = ("file", "config", "http")
_OVERRIDABLE = (
    "title", "severity", "confidence", "should", "actually", "impact", "exploit_path",
    "fix_explanation", "fix_diff", "broken_step", "headline", "risk", "fix_prompt",
)


def location(source, path, line, snippet, snippet_start):
    """Evidence for a finding. `line` is the line to light: absolute for files,
    counted from `snippet_start` otherwise. The snippet is redacted here."""
    if source not in SOURCES:
        raise ValueError("unknown evidence source " + str(source))
    return {
        "source": source,
        "path": path,
        "line": line,
        "snippet": redact.redact_text(snippet),
        "snippet_start": snippet_start,
    }


def file_location(path, text, line, before=2, after=3):
    """Evidence from a source file: the cited line with a little context."""
    lines = text.replace("\r\n", "\n").split("\n")
    if len(lines) > 1 and lines[-1] == "":
        lines.pop()
    start = max(1, line - before)
    end = min(len(lines), line + after)
    return location("file", path, line, "\n".join(lines[start - 1:end]), start)


def finding_id(check_id, loc, key=""):
    basis = "|".join((check_id, loc["source"], loc["path"], str(loc["line"]), key))
    return "%s-%s" % (check_id, hashlib.sha1(basis.encode("utf-8")).hexdigest()[:8])


def fill_prompt(template, check_id, first):
    """Fill {path}, {line} and {check_id} in a fix prompt from the primary location."""
    line = "" if first["line"] is None else str(first["line"])
    return template.replace("{path}", first["path"]).replace("{line}", line).replace("{check_id}", check_id)


def _checked_trace(steps):
    checked = []
    for item in steps:
        made = trace.step(item["kind"], item["text"], item.get("location"), item.get("searched", ()),
                          item.get("mentions", ()), item.get("verdict"), item.get("event"))
        made["text"] = redact.redact_text(made["text"])
        made["searched"] = [redact.redact_text(searched) for searched in made["searched"]]
        checked.append(made)
    if not checked:
        raise ValueError("a trace needs at least one step")
    return checked


def make_finding(spec, locations, kind, key="", trace_steps=None, confirmed_live=False, observed_live=False,
                 **overrides):
    """A finding from a check spec plus its evidence. Overrides replace spec text. confirmed_live: a probe proved it
    live; observed_live: a probe saw something that points at it, without proof (a confirmed finding was seen too).

    Without `trace_steps`, the trace is one flaw step per location, using `actually`.
    """
    unknown = set(overrides) - set(_OVERRIDABLE)
    if unknown:
        raise ValueError("cannot override " + ", ".join(sorted(unknown)))
    if kind not in spec["kinds"]:
        raise ValueError("%s does not declare kind %s" % (spec["id"], kind))
    if not locations:
        raise ValueError("a finding needs at least one location")
    value = {name: overrides.get(name, spec[name]) for name in _OVERRIDABLE}
    if value["severity"] not in SEVERITY_ORDER:
        raise ValueError("unknown severity " + str(value["severity"]))
    if value["confidence"] not in ("high", "medium", "low"):
        raise ValueError("unknown confidence " + str(value["confidence"]))
    steps = [redact.redact_text(step_text) for step_text in value["exploit_path"]]
    if not steps or not 1 <= int(value["broken_step"]) <= len(steps):
        raise ValueError("broken_step must point at an exploit path step")
    if trace_steps is None:
        trace_steps = [trace.step("flaw", value["actually"], loc) for loc in locations]
    return {
        "id": finding_id(spec["id"], locations[0], key),
        "check_id": spec["id"],
        "title": redact.redact_text(value["title"]),
        "headline": redact.redact_text(value["headline"]),
        "risk": redact.redact_text(value["risk"]),
        "fix_prompt": redact.redact_text(fill_prompt(value["fix_prompt"], spec["id"], locations[0])),
        "severity": value["severity"],
        "confidence": value["confidence"],
        "category": spec["category"],
        "kind": kind,
        "confirmed_live": bool(confirmed_live),
        "observed_live": bool(observed_live or confirmed_live),
        "files": list(locations),
        "trace": _checked_trace(trace_steps),
        "exploit_path": steps,
        "broken_step": int(value["broken_step"]),
        "impact": redact.redact_text(value["impact"]),
        "should": redact.redact_text(value["should"]),
        "actually": redact.redact_text(value["actually"]),
        "fix": {
            "explanation": redact.redact_text(value["fix_explanation"]),
            "diff": redact.redact_text(value["fix_diff"]),
        },
        "detection": {
            "log_signals": list(spec["log_signals"]),
            "sigma_rule": spec["sigma_rule"],
        },
        "cwe": list(spec["cwe"]),
        "asvs": [str(item) for item in spec["asvs"]],
        "references": list(spec["references"]),
    }


def sort_key(item):
    first = item["files"][0]
    return (SEVERITY_ORDER[item["severity"]], item["check_id"], first["path"],
            first["line"] or 0, item["id"])


def sort_findings(findings):
    return sorted(findings, key=sort_key)


def result(check_id, outcome, reason="", findings=()):
    """One check's outcome. Failed results carry findings; other outcomes carry none."""
    findings = list(findings)
    if outcome not in OUTCOMES:
        raise ValueError("unknown outcome " + str(outcome))
    if (outcome == "failed") != bool(findings):
        raise ValueError("only a failed result carries findings")
    return {"id": check_id, "outcome": outcome, "reason": reason,
            "findings": sort_findings(findings)}


def from_findings(check_id, findings, passed_reason):
    findings = list(findings)
    if findings:
        return result(check_id, "failed", "", findings)
    return result(check_id, "passed", passed_reason)


def fragment(producer, checks, meta):
    return {
        "tool": version.TOOL_NAME,
        "schema_version": version.SCHEMA_VERSION,
        "producer": producer,
        "checks": sorted(checks, key=lambda item: item["id"]),
        "meta": meta,
    }
