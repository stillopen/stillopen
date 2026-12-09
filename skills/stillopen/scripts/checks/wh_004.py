"""WH-004: webhook handlers that catch processing errors and still answer with success.

Only a catch or except whose try block runs the event dispatch counts: the block compares
the event type with Stripe event names or passes the whole event to a function
(`handleEvent(event)`). A catch elsewhere, such as an import fallback, a parsing helper or
a best-effort receipt email, is left alone. The catch passes when it rethrows, calls
next(error), or answers with a 4xx or 5xx status (a number, FastAPI's
status.HTTP_500_INTERNAL_SERVER_ERROR, Django's HttpResponseBadRequest and the like).
"""
import ast
import re

from checks.wh_003 import EVENT_NAMES
from lib import events, finding, jslex, trace

CHECK_ID = "WH-004"
_PY_ERROR_NAME = re.compile(r"^HTTP_[45]\d\d_|^HttpResponse(?!Redirect|PermanentRedirect|NotModified$)\w+$"
                            r"|^(?:BadRequest|InternalServerError|ServiceUnavailable)$")
_NOTIFY = frozenset(("send", "email", "mail", "notify", "notification", "track", "analytics", "log", "logger",
                     "warn", "slack", "discord", "metric", "metrics", "telemetry", "posthog"))
_LOOK_FOR = events.STRIPE_EVENT_TEXT


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        handler = events.js_stripe_handler(tokens)
        if handler:
            for line in _js_swallowed(tokens):
                findings.append(_finding(ctx, spec, rel, handler[0], line))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        handler = events.py_stripe_handler(tree) if tree is not None else None
        if handler:
            for line in _py_swallowed(tree):
                findings.append(_finding(ctx, spec, rel, handler[0], line))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _error_status(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return False
    return 400 <= number < 600


def _js_dispatches(tokens, start, end, stripe):
    """True when tokens[start:end] compares a Stripe event type or passes the whole event to a call."""
    if any(start <= i < end for i in stripe):
        return True
    for k in range(max(start, 1), min(end, len(tokens) - 1)):
        token = tokens[k]
        if token.kind == "name" and token.value in EVENT_NAMES and jslex.is_punct(tokens[k - 1], "(", ",") \
                and jslex.is_punct(tokens[k + 1], ")", ","):
            return True
    return False


def notifying(name):
    """True for calls that only tell someone: sendReceipt, notifySlack, trackEvent, logger.warn."""
    return bool(_NOTIFY & set(events.words(name)))


def _js_swallowed(tokens):
    match = events.pairs(tokens)
    stripe = {i for token, i in events.js_compared(tokens) if events.STRIPE_EVENT.match(token.value)}
    branches = [events.js_branch_range(tokens, match, i) for i in stripe]
    lines = []
    for i, token in enumerate(tokens):
        if token.kind != "name" or token.value != "catch" or i < 2 or not jslex.is_punct(tokens[i - 1], "}"):
            continue
        opening = match.get(i - 1)
        if opening is None or opening < 1 or tokens[opening - 1].value != "try":
            continue
        inside = any(start <= opening < end for start, end in branches)
        if not (inside or _js_dispatches(tokens, opening + 1, i - 1, stripe)):
            continue
        calls = events.js_calls(tokens, opening + 1, i - 1)
        if calls and all(notifying(name) for name in calls):
            continue
        start = i + 1
        if start < len(tokens) and jslex.is_punct(tokens[start], "(") and start in match:
            start = match[start] + 1
        if start >= len(tokens) or not jslex.is_punct(tokens[start], "{") or start not in match:
            continue
        body = tokens[start + 1:match[start]]
        passes_on = any(t.kind == "name" and t.value in ("throw", "next") for t in body)
        if not passes_on and not any(t.kind == "num" and _error_status(t.value) for t in body):
            lines.append(token.line)
    return lines


def _py_dispatches(statements):
    for root in statements:
        for node in ast.walk(root):
            if isinstance(node, ast.Compare) and any(
                    isinstance(part, ast.Constant) and isinstance(part.value, str) and events.STRIPE_EVENT.match(part.value)
                    for part in [node.left] + list(node.comparators)):
                return True
            if isinstance(node, ast.Call) and any(isinstance(arg, ast.Name) and arg.id in EVENT_NAMES
                                                  for arg in node.args):
                return True
            if type(node).__name__ == "MatchValue" and isinstance(node.value, ast.Constant) \
                    and isinstance(node.value.value, str) and events.STRIPE_EVENT.match(node.value.value):
                return True
    return False


def _py_in_branch(parents, node):
    """True when node sits in the body of an if or match case on a Stripe event type."""
    current = node
    while id(current) in parents:
        parent = parents[id(current)]
        if isinstance(parent, ast.If) and current is not parent.test and _py_dispatches([parent.test]):
            return True
        if type(parent).__name__ == "match_case" and _py_dispatches([parent.pattern]):
            return True
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        current = parent
    return False


def _py_swallowed(tree):
    parents = events.py_parents(tree)
    lines = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try) or not (_py_dispatches(node.body) or _py_in_branch(parents, node)):
            continue
        calls = events.py_calls(node.body)
        if calls and all(notifying(name) for name in calls):
            continue
        for handler in node.handlers:
            inner = list(ast.walk(handler))
            raises = any(isinstance(item, ast.Raise) for item in inner)
            status = any(isinstance(item, ast.Constant) and isinstance(item.value, int)
                         and not isinstance(item.value, bool) and _error_status(item.value) for item in inner)
            named = any((isinstance(item, ast.Name) and _PY_ERROR_NAME.search(item.id))
                        or (isinstance(item, ast.Attribute) and _PY_ERROR_NAME.search(item.attr)) for item in inner)
            if not raises and not status and not named:
                lines.append(handler.lineno)
    return sorted(lines)


def _finding(ctx, spec, rel, read_line, line):
    here = ctx.location(rel, line)
    steps = [
        trace.step("entry", "Stripe's message is read here", ctx.location(rel, read_line)),
        trace.step("flaw", "A failure while handling it is caught and answered as success", here),
        trace.step("impact", "Stripe marks the message delivered and never retries it, so the update is lost"),
    ]
    return finding.make_finding(
        spec, [here], "code", key="catch:%d" % line, trace_steps=steps,
        actually="%s catches webhook processing errors and still answers with a success status." % rel,
    )
