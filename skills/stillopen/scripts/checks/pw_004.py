"""PW-004: a per-id route that skips the entitlement check its list route applies."""
import re

from lib import finding, jslex, routes, trace

CHECK_ID = "PW-004"
_PREFIX = re.compile(r"^(?:require|assert|check|ensure|has|is|gate|with|verify|can|only)(?=[A-Z_])")
_WORD = re.compile(r"pro|premium|paid|plan|subscri|entitle|tier|access|member", re.I)
_REDACT = re.compile(r"^(?:redact|strip|mask)", re.I)
_PARAM = re.compile(r"^\[[^.\]]+\]$")
_MIDDLEWARE = re.compile(r"^(?:src/)?middleware\.(?:js|ts|mjs)$")


def _is_guard(name):
    prefix = _PREFIX.match(name)
    return bool((prefix and _WORD.search(name[prefix.end():])) or _REDACT.match(name))


def guard_names(tokens):
    """Names of entitlement guards that the file calls."""
    return {name for name, _line in jslex.called_names(tokens) if _is_guard(name)}


def guard_calls(tokens):
    """(name, line) of each entitlement guard call, in source order."""
    return [(name, line) for name, line in jslex.called_names(tokens) if _is_guard(name)]


def run(ctx, spec):
    by_path = {}
    for route in routes.next_routes(ctx):
        by_path.setdefault(route["path"], route)
    middleware_guards = any(
        guard_names(ctx.tokens(rel)) for rel in ctx.files if _MIDDLEWARE.match(rel)
    )
    findings = []
    for path in sorted(by_path):
        parent, _, last = path.rpartition("/")
        if not _PARAM.match(last) or parent not in by_path:
            continue
        list_file = by_path[parent]["file"]
        calls = guard_calls(ctx.tokens(list_file))
        detail = by_path[path]
        if not calls or guard_names(ctx.tokens(detail["file"])):
            continue
        findings.append(_finding(ctx, spec, parent, path, list_file, calls, detail, middleware_guards))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, parent, path, list_file, calls, detail, middleware_guards):
    names = sorted({name for name, _line in calls})
    shown = ", ".join(name + "()" for name in names)
    handlers = detail["methods"]
    line = handlers[0]["line"] if handlers else 1
    loc = ctx.location(detail["file"], line)
    raw = ctx.read(detail["file"])
    mentions = trace.find_mentions(raw, trace.js_code_text(raw), names)
    segment = parent.rstrip("/").rsplit("/", 1)[-1] or "items"
    actually = "%s calls %s, but %s calls no entitlement check." % (parent, shown, path)
    if middleware_guards:
        actually += " A middleware guard may cover it."
    return finding.make_finding(
        spec, [loc], "code", key="detail",
        actually=actually, confidence="low" if middleware_guards else spec["confidence"],
        headline="Free users can read paid %s one by one" % segment,
        risk="The %s list checks the plan, but opening one by its id does not, so anyone signed in "
             "can read them all." % segment,
        fix_prompt="Fix {check_id}: in {path}, call %s before loading the item, the same way %s does."
                   % (shown, list_file),
        trace_steps=[
            trace.step("note", "The list route checks the plan with %s" % shown,
                       ctx.location(list_file, calls[0][1])),
            trace.step("flaw", "The single-item route loads the item", loc),
            trace.step("missing", "It never checks the plan",
                       ctx.location(detail["file"], mentions[0]) if mentions else None,
                       searched=[name + "()" for name in names], mentions=mentions),
            trace.step("impact", "Anyone signed in can read every paid item by its id"),
        ],
    )
