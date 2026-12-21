"""PAY-012: a refund counted as paid without reading its status.

Creating a Stripe refund answers with a refund whose status may be pending, requires_action or failed, and one that
succeeded can still fail days later, which Stripe says with refund.failed. Code that takes the call's return for the
money's tells a customer it is on its way when it is not.

- unread: the refund that refunds.create gives (Refund.create in Python) is not kept, or is kept and its status never
  read, in a project that handles none of refund.failed, refund.updated and charge.refund.updated: medium;
- later: the status is read, but no event that says a refund failed afterwards is handled: low.

A refund returned or handed whole to another function is that code's to read, and does not count.
"""
import ast

from lib import events, finding, jslex, routedata, trace

CHECK_ID = "PAY-012"
EVENTS = ("refund.failed", "refund.updated", "charge.refund.updated")
_LOGS = frozenset(("log", "info", "warn", "error", "debug", "success", "print", "warning", "stringify"))
_LOOK_FOR = r"(?i)refunds?\.create"
_PLAIN = {
    "unread": dict(severity="medium"),
    "later": dict(
        severity="low",
        headline="A refund that fails later goes unnoticed",
        risk="Your app checks a refund when it is made, but a refund can fail days later and nothing in your app listens "
             "for that, so the customer never gets the money and nobody knows.",
        fix_prompt="Fix {check_id}: in the Stripe webhook handler, handle refund.failed (and tick the event on the "
                   "endpoint in Stripe): mark the refund made at {path} line {line} as failed and tell someone to pay the "
                   "customer another way."),
}


def run(ctx, spec):
    calls = []
    for rel in events.js_files(ctx):
        calls += [(rel,) + call for call in _js_refunds(ctx, rel)]
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            calls += [(rel,) + call for call in _py_refunds(tree)]
    findings = []
    if calls and not _handled(ctx):
        findings = [_finding(ctx, spec, *call) for call in sorted(calls)]
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _handled(ctx):
    """True when the project's code names an event that says a refund failed after it was made."""
    for rel in events.js_files(ctx):
        if any(token.kind == "str" and token.value in EVENTS for token in ctx.tokens(rel)):
            return True
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None and any(isinstance(node, ast.Constant) and node.value in EVENTS for node in ast.walk(tree)):
            return True
    return False


def _finding(ctx, spec, rel, line, read, kept):
    here = ctx.location(rel, line)
    shape = "later" if read else "unread"
    if read:
        flaw = "The refund's status is read when it is made, and never again"
    else:
        flaw = "The refund's status is never read" if kept else "What Stripe answers about the refund is not kept"
    return finding.make_finding(
        spec, [here], "code", key="%s:%d" % (shape, line),
        actually="%s makes a refund and %s." % (rel, "no code handles one that fails afterwards" if read else
                                                "never reads whether it went through"),
        trace_steps=[trace.step("flaw", flaw, here),
                     trace.step("missing", "No code handles a refund that fails afterwards", None, searched=list(EVENTS)),
                     trace.step("impact", "The customer is told the money is on its way when it is not")], **_PLAIN[shape])


def _js_refunds(ctx, rel):
    """[(line, status read, kept)] for each Stripe refund a file makes whose result stays in its hands."""
    tokens = ctx.tokens(rel)
    if not any("stripe" in token.value.lower() for token in tokens if token.kind in ("name", "str")):
        return []
    match = events.pairs(tokens)
    found = []
    for k in range(3, len(tokens) - 1):
        if not (tokens[k].value == "create" and jslex.is_punct(tokens[k - 1], ".") and tokens[k - 2].value == "refunds"
                and jslex.is_punct(tokens[k + 1], "(") and jslex.is_punct(tokens[k - 3], ".", "?.")):
            continue
        start = _js_start(tokens, match, k)
        before = start - 1
        while before > 0 and tokens[before].value in ("await", "void"):
            before -= 1
        if tokens[before].value in ("return", "=>") or jslex.is_punct(tokens[before], "(", ",", "[", ":", "?"):
            continue            # handed on: returned, an argument, a member
        close = match.get(k + 1, k + 1)
        if jslex.is_punct(tokens[close + 1] if close + 1 < len(tokens) else None, ".") and tokens[close + 2].value == "then":
            continue
        if not jslex.is_punct(tokens[before], "="):
            found.append((tokens[k].line, False, False))
            continue
        name = tokens[before - 1]
        if jslex.is_punct(name, "}") and before - 1 in match:
            names = {token.value for token in tokens[match[before - 1]:before]}
            found.append((tokens[k].line, "status" in names, True))
            continue
        around = routedata._js_enclosing(ctx, rel, k)
        end = min(around[0][1][1], len(tokens)) if around else len(tokens)
        read, handed = _js_read(tokens, match, name.value, close, end)
        if not handed or read:
            found.append((tokens[k].line, read, True))
    return found


def _js_start(tokens, match, k):
    """Where the expression that calls tokens[k] starts: getStripe().refunds.create, this.stripe.refunds.create."""
    j = k
    while j > 0:
        if jslex.is_punct(tokens[j - 1], ".", "?."):
            j -= 2
            while j > 0 and jslex.is_punct(tokens[j], ")", "]") and j in match:
                j = match[j] - (1 if tokens[match[j] - 1].kind == "name" else 0)
                if tokens[j].kind == "name":
                    break
            continue
        break
    return j


def _js_read(tokens, match, name, start, end):
    """(status read, handed on whole) for the uses of name in tokens[start:end]."""
    read = handed = False
    for j in range(start, end - 1):
        if tokens[j].kind != "name" or tokens[j].value != name or jslex.is_punct(tokens[j - 1], ".", "?."):
            continue
        if jslex.is_punct(tokens[j + 1], ".", "?.", "!"):
            step = j + 2 if not jslex.is_punct(tokens[j + 1], "!") else j + 3
            read = read or tokens[step].value in ("status", "failure_reason")
            continue
        if tokens[j - 1].value == "return" or jslex.is_punct(tokens[j - 1], "(", ",", "{", ":", "...", "=") \
                and jslex.is_punct(tokens[j + 1], ")", ",", "}", ";"):
            call = events.enclosing(tokens, match, j)
            handed = handed or not (call is not None and jslex.is_punct(tokens[call], "(") and tokens[call - 1].value in _LOGS)
    return read, handed


def _py_refunds(tree):
    found = []
    parents = events.py_parents(tree)
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in (
                "create", "create_async") and isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr in ("Refund", "refunds")):
            continue
        parent = parents.get(id(node))
        if isinstance(parent, ast.Await):
            parent = parents.get(id(parent))
        if isinstance(parent, ast.Expr):
            found.append((node.lineno, False, False))
        elif isinstance(parent, ast.Assign) and isinstance(parent.targets[0], ast.Name):
            holder = parent
            while id(holder) in parents and not isinstance(holder, (ast.FunctionDef, ast.AsyncFunctionDef)):
                holder = parents[id(holder)]
            name, read, handed = parent.targets[0].id, False, False
            for use in ast.walk(holder):
                if not (isinstance(use, ast.Name) and use.id == name and isinstance(use.ctx, ast.Load)):
                    continue
                around = parents.get(id(use))
                if isinstance(around, ast.Attribute):
                    read = read or around.attr in ("status", "failure_reason")
                elif isinstance(around, ast.Subscript):
                    read = read or isinstance(around.slice, ast.Constant) and around.slice.value == "status"
                elif not (isinstance(around, ast.Call) and routedata._name(around.func) in _LOGS):
                    handed = True
            if read or not handed:
                found.append((node.lineno, read, True))
    return found
