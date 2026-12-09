"""Load check specs: flat frontmatter plus fixed markdown sections."""
import os
import re

from . import frontmatter

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")
KINDS = ("code", "config", "reasoning", "probe")
REQUIRED_KEYS = (
    "id", "title", "category", "kinds", "severity", "confidence", "cwe", "asvs",
    "applies_to", "should", "actually", "impact", "passed_note", "broken_step",
    "headline", "risk", "fix_prompt",
)
SECTIONS = (
    "What it is", "Exploit path", "How it is detected", "Evidence required", "Fix",
    "Detection", "References",
)
PROMPT_FIELDS = ("path", "line", "check_id")
_ORDERED = re.compile(r"^\s*\d+\.\s+(.*\S)\s*$")
_BULLET = re.compile(r"^\s*[-*]\s+(.*\S)\s*$")
_ASVS = re.compile(r"^\d+\.\d+\.\d+$")
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")


def split_sections(body):
    """Map each `## Heading` (outside fenced blocks) to the text under it."""
    sections = {}
    current = None
    buf = []
    in_fence = False
    for line in body.split("\n"):
        if line.strip().startswith("```"):
            in_fence = not in_fence
        elif not in_fence and line.startswith("## "):
            if current is not None:
                sections[current] = "\n".join(buf).strip("\n")
            current = line[3:].strip()
            buf = []
            continue
        if current is not None:
            buf.append(line)
    if current is not None:
        sections[current] = "\n".join(buf).strip("\n")
    return sections


def fenced(text, info):
    """Content of the first fenced block whose info string is `info`, or None."""
    inside = False
    buf = []
    for line in text.split("\n"):
        stripped = line.strip()
        if not inside and stripped == "```" + info:
            inside = True
            continue
        if inside and stripped == "```":
            return "\n".join(buf)
        if inside:
            buf.append(line)
    return None


def _outside_fences(text):
    out = []
    inside = False
    for line in text.split("\n"):
        if line.strip().startswith("```"):
            inside = not inside
            continue
        if not inside:
            out.append(line)
    return out


def prose(text):
    """Paragraph text outside fences and headings; lines in a paragraph are joined."""
    paragraphs, current = [], []
    for line in _outside_fences(text):
        if line.startswith("#"):
            continue
        if line.strip():
            current.append(line.strip())
        elif current:
            paragraphs.append(" ".join(current))
            current = []
    if current:
        paragraphs.append(" ".join(current))
    return "\n\n".join(p for p in paragraphs if not _BULLET.match(p) and not _ORDERED.match(p))


def _items(text, pattern):
    found = []
    for line in _outside_fences(text):
        match = pattern.match(line)
        if match:
            found.append(match.group(1))
    return found


def load_spec(path):
    with open(path, "r", encoding="utf-8") as handle:
        meta, body = frontmatter.parse(handle.read())
    problems = ["missing frontmatter key " + key for key in REQUIRED_KEYS if key not in meta]
    sections = split_sections(body)
    problems += ["missing section " + title for title in SECTIONS if title not in sections]
    if problems:
        raise ValueError("%s: %s" % (path, "; ".join(problems)))
    spec = dict(meta)
    try:
        spec["broken_step"] = int(meta["broken_step"])
    except (TypeError, ValueError):
        raise ValueError("%s: broken_step must be a whole number" % path)
    spec["summary"] = prose(sections["What it is"])
    spec["exploit_path"] = _items(sections["Exploit path"], _ORDERED)
    spec["detected_how"] = prose(sections["How it is detected"])
    spec["evidence_required"] = prose(sections["Evidence required"])
    spec["fix_explanation"] = prose(sections["Fix"])
    spec["fix_diff"] = fenced(sections["Fix"], "diff") or ""
    spec["log_signals"] = _items(sections["Detection"], _BULLET)
    spec["sigma_rule"] = fenced(sections["Detection"], "yaml") or ""
    spec["references"] = _items(sections["References"], _BULLET)
    _validate(spec, os.path.splitext(os.path.basename(path))[0], path)
    return spec


def _validate(spec, name, path):
    problems = []
    if spec["id"] != name:
        problems.append("id %s does not match the file name" % spec["id"])
    if spec["severity"] not in SEVERITIES:
        problems.append("unknown severity " + str(spec["severity"]))
    if spec["confidence"] not in CONFIDENCES:
        problems.append("unknown confidence " + str(spec["confidence"]))
    for key in ("kinds", "cwe", "asvs", "applies_to"):
        if not isinstance(spec[key], list) or not spec[key]:
            problems.append(key + " must be a non-empty list")
    if isinstance(spec["kinds"], list) and any(kind not in KINDS for kind in spec["kinds"]):
        problems.append("unknown kind in " + str(spec["kinds"]))
    if isinstance(spec["cwe"], list) and any(not isinstance(cwe, int) for cwe in spec["cwe"]):
        problems.append("cwe entries must be numbers")
    if isinstance(spec["asvs"], list) and any(not _ASVS.match(str(item)) for item in spec["asvs"]):
        problems.append("asvs entries must look like 8.2.1")
    for key in ("title", "category", "should", "actually", "impact", "passed_note",
                "headline", "risk", "fix_prompt"):
        if not isinstance(spec[key], str) or not spec[key].strip():
            problems.append(key + " must be text")
    if isinstance(spec["fix_prompt"], str):
        for field in _PLACEHOLDER.findall(spec["fix_prompt"]):
            if field not in PROMPT_FIELDS:
                problems.append("fix_prompt has an unknown placeholder {%s}" % field)
    if not spec["exploit_path"]:
        problems.append("Exploit path needs numbered steps")
    elif not 1 <= spec["broken_step"] <= len(spec["exploit_path"]):
        problems.append("broken_step must point at an exploit path step")
    if not spec["sigma_rule"].strip():
        problems.append("Detection needs a yaml Sigma rule")
    if not spec["log_signals"]:
        problems.append("Detection needs log signal bullets")
    if not spec["references"]:
        problems.append("References needs bullets")
    if problems:
        raise ValueError("%s: %s" % (path, "; ".join(problems)))


def load_all(checks_dir):
    """Every spec in a folder, keyed by check id, in id order."""
    specs = {}
    for name in sorted(os.listdir(checks_dir)):
        if name.endswith(".md"):
            spec = load_spec(os.path.join(checks_dir, name))
            specs[spec["id"]] = spec
    return dict(sorted(specs.items()))
