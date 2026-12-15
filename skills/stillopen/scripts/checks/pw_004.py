"""PW-004: a per-id route that skips the entitlement check its list route applies.

The comparison is of reading: the entitlement guards the list route calls when it answers GET,
and those the per-id route calls when it answers GET. In the app router, that is the GET
handler from its export (so a wrapper, export const GET = withPro(...), counts) through its
body, and the functions of the same file it calls; a guard only in POST (a plan limit on
creating a project) is no guard on reading. A route with no GET has nothing to read. The
pages router's one handler answers every method, so there the whole file counts, as it
does when the GET handler cannot be read.
"""
import re

from lib import events, finding, handlers, jslex, routes, trace

CHECK_ID = "PW-004"
_PREFIX = re.compile(r"^(?:require|assert|check|ensure|has|is|gate|with|verify|can|only)(?=[A-Z_])")
_WORD = re.compile(r"pro|premium|paid|plan|subscri|entitle|tier|access|member", re.I)
_REDACT = re.compile(r"^(?:redact|strip|mask)", re.I)
_PARAM = re.compile(r"^\[[^.\]]+\]$")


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
        by_path.setdefault((route["app"], route["path"]), route)    # a list and its detail route are of one app
    guarded_apps = {routes.middleware_app(ctx, rel) for rel in ctx.js_files()
                    if routes.middleware_app(ctx, rel) is not None and guard_names(ctx.tokens(rel))}
    findings = []
    for app, path in sorted(by_path):
        parent, _, last = path.rpartition("/")
        if not _PARAM.match(last) or (app, parent) not in by_path:
            continue
        list_file = by_path[(app, parent)]["file"]
        calls = _read_guards(ctx, by_path[(app, parent)])
        detail = by_path[(app, path)]
        if not calls or _read_guards(ctx, detail) or _get_ranges(ctx, detail) == []:
            continue
        findings.append(_finding(ctx, spec, parent, path, list_file, calls, detail, app in guarded_apps))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _get_ranges(ctx, route):
    """[(file, first line, last line)] of the code that answers GET on a route: its GET handler from the export
    through its body (and that body's own file when it lives in another); [] when the route has no GET; None when the
    code cannot be split by method (the pages router, or a GET handler the reader does not find)."""
    if route["router"] != "app":
        return None
    lines = [item["line"] for item in route["methods"] if item["method"] == "GET"]
    if not lines:
        return []
    for handler in handlers.handlers(ctx):
        if handler.file != route["file"] or handler.method != "GET" or handler.language != "js":
            continue
        tokens = ctx.tokens(handler.source)
        start, end = handler.body
        if not tokens or start >= min(end, len(tokens)):
            return None
        first, last = tokens[start].line, tokens[min(end, len(tokens)) - 1].line
        if handler.source == route["file"]:
            return [(route["file"], min(lines[0], first), max(lines[0], last))]
        return [(route["file"], lines[0], lines[0]), (handler.source, first, last)]
    return None


def _read_guards(ctx, route):
    """(name, line, file) of each entitlement guard called when the route answers GET (_get_ranges), directly or in a
    function of the same file it calls; the whole file's when it cannot be split by method."""
    ranges = _get_ranges(ctx, route)
    if ranges is None:
        return [(name, line, route["file"]) for name, line in guard_calls(ctx.tokens(route["file"]))]
    found = set()
    for rel, first, last in ranges:
        tokens = ctx.tokens(rel)
        called = jslex.called_names(tokens)
        inside = [(name, line) for name, line in called if first <= line <= last]
        spans = [(first, last)]
        bodies = events.js_functions(tokens)
        for name in {name for name, _line in inside if name in bodies}:
            spans += [(tokens[a].line, tokens[min(b, len(tokens)) - 1].line) for a, b in bodies[name] if a < len(tokens)]
        found.update((name, line, rel) for name, line in called if _is_guard(name)
                     and any(lo <= line <= hi for lo, hi in spans))
    return sorted(found, key=lambda call: (call[2] != route["file"], call[1]))


def _finding(ctx, spec, parent, path, list_file, calls, detail, middleware_guards):
    names = sorted({name for name, _line, _file in calls})
    shown = ", ".join(name + "()" for name in names)
    methods = detail["methods"]
    line = next((item["line"] for item in methods if item["method"] == "GET"), methods[0]["line"] if methods else 1)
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
                       ctx.location(calls[0][2], calls[0][1])),
            trace.step("flaw", "The single-item route loads the item", loc),
            trace.step("missing", "It never checks the plan",
                       ctx.location(detail["file"], mentions[0]) if mentions else None,
                       searched=[name + "()" for name in names], mentions=mentions),
            trace.step("impact", "Anyone signed in can read every paid item by its id"),
        ],
    )
