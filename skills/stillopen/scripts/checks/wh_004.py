"""WH-004: webhook handlers that catch processing errors and still answer with success.

Only a catch or except whose try block runs the event dispatch counts: the block compares
the event type with Stripe event names or passes the whole event to a function
(`handleEvent(event)`). A catch elsewhere, such as an import fallback, a parsing helper or
a best-effort receipt email or analytics event (posthog.capture), is left alone. The catch
passes when it rethrows, calls next(error), or answers with a 4xx or 5xx status (a number,
FastAPI's status.HTTP_500_INTERNAL_SERVER_ERROR, Python's HTTPStatus.INTERNAL_SERVER_ERROR,
http-status-codes' StatusCodes.INTERNAL_SERVER_ERROR, Django's HttpResponseBadRequest and
the like).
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
# Objects whose every call only tells someone, named for the receiver rather than the call: posthog.capture(...)
# queues an analytics event to send later (PostHog's Node.js library reference), analytics.identify(...).
_NOTIFY_RECEIVERS = frozenset(("posthog", "analytics", "telemetry", "metric", "metrics", "logger", "log", "slack",
                               "discord"))
# Python's http.HTTPStatus names from 400 to 599 (the Python documentation of the http module), with the names
# Python 3.13 replaced and still keeps.
_PY_STATUS_NAMES = frozenset((
    "BAD_REQUEST", "UNAUTHORIZED", "PAYMENT_REQUIRED", "FORBIDDEN", "NOT_FOUND", "METHOD_NOT_ALLOWED",
    "NOT_ACCEPTABLE", "PROXY_AUTHENTICATION_REQUIRED", "REQUEST_TIMEOUT", "CONFLICT", "GONE", "LENGTH_REQUIRED",
    "PRECONDITION_FAILED", "CONTENT_TOO_LARGE", "URI_TOO_LONG", "UNSUPPORTED_MEDIA_TYPE", "RANGE_NOT_SATISFIABLE",
    "EXPECTATION_FAILED", "IM_A_TEAPOT", "MISDIRECTED_REQUEST", "UNPROCESSABLE_CONTENT", "LOCKED",
    "FAILED_DEPENDENCY", "TOO_EARLY", "UPGRADE_REQUIRED", "PRECONDITION_REQUIRED", "TOO_MANY_REQUESTS",
    "REQUEST_HEADER_FIELDS_TOO_LARGE", "UNAVAILABLE_FOR_LEGAL_REASONS", "INTERNAL_SERVER_ERROR", "NOT_IMPLEMENTED",
    "BAD_GATEWAY", "SERVICE_UNAVAILABLE", "GATEWAY_TIMEOUT", "HTTP_VERSION_NOT_SUPPORTED", "VARIANT_ALSO_NEGOTIATES",
    "INSUFFICIENT_STORAGE", "LOOP_DETECTED", "NOT_EXTENDED", "NETWORK_AUTHENTICATION_REQUIRED",
    "REQUEST_ENTITY_TOO_LARGE", "REQUEST_URI_TOO_LONG", "REQUESTED_RANGE_NOT_SATISFIABLE", "UNPROCESSABLE_ENTITY"))
# http-status-codes' StatusCodes names from 400 to 599 (its README); its version 1 exported them from the module
# itself (HttpStatus.INTERNAL_SERVER_ERROR), and version 2 still does.
_JS_STATUS_PACKAGE = "http-status-codes"
_JS_STATUS_NAMES = frozenset((
    "BAD_REQUEST", "UNAUTHORIZED", "PAYMENT_REQUIRED", "FORBIDDEN", "NOT_FOUND", "METHOD_NOT_ALLOWED",
    "NOT_ACCEPTABLE", "PROXY_AUTHENTICATION_REQUIRED", "REQUEST_TIMEOUT", "CONFLICT", "GONE", "LENGTH_REQUIRED",
    "PRECONDITION_FAILED", "REQUEST_TOO_LONG", "REQUEST_URI_TOO_LONG", "UNSUPPORTED_MEDIA_TYPE",
    "REQUESTED_RANGE_NOT_SATISFIABLE", "EXPECTATION_FAILED", "IM_A_TEAPOT", "INSUFFICIENT_SPACE_ON_RESOURCE",
    "METHOD_FAILURE", "MISDIRECTED_REQUEST", "UNPROCESSABLE_ENTITY", "LOCKED", "FAILED_DEPENDENCY",
    "UPGRADE_REQUIRED", "PRECONDITION_REQUIRED", "TOO_MANY_REQUESTS", "REQUEST_HEADER_FIELDS_TOO_LARGE",
    "UNAVAILABLE_FOR_LEGAL_REASONS", "INTERNAL_SERVER_ERROR", "NOT_IMPLEMENTED", "BAD_GATEWAY",
    "SERVICE_UNAVAILABLE", "GATEWAY_TIMEOUT", "HTTP_VERSION_NOT_SUPPORTED", "INSUFFICIENT_STORAGE",
    "NETWORK_AUTHENTICATION_REQUIRED"))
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


def notifying(name, receivers=()):
    """True for calls that only tell someone: sendReceipt, notifySlack, trackEvent, logger.warn, or any call on an
    object that only does (posthog.capture, analytics.identify)."""
    return bool(_NOTIFY & set(events.words(name))) or any(
        _NOTIFY_RECEIVERS & set(events.words(receiver)) for receiver in receivers)


def _js_call_chains(tokens, start, end):
    """(name, [receivers]) for each call in tokens[start:end]: posthog.capture(...) gives ("capture", ["posthog"])."""
    found = []
    for i in range(max(start, 1), end):
        if not jslex.is_punct(tokens[i], "(") or tokens[i - 1].kind != "name":
            continue
        if i > 1 and tokens[i - 2].kind == "name" and tokens[i - 2].value == "function":
            continue
        receivers, k = [], i - 2
        while k >= 1 and jslex.is_punct(tokens[k], ".", "?.") and tokens[k - 1].kind == "name":
            receivers.append(tokens[k - 1].value)
            k -= 2
        found.append((tokens[i - 1].value, receivers))
    return found


def _js_status_name(tokens, body_start, body_end, package):
    """True when tokens[body_start:body_end] names an error status of http-status-codes: StatusCodes.NAME, or, in a
    file that imports the package, any NAME it exports from 400 to 599."""
    for k in range(body_start, body_end):
        token = tokens[k]
        if token.kind != "name" or token.value not in _JS_STATUS_NAMES:
            continue
        member = k >= 2 and jslex.is_punct(tokens[k - 1], ".", "?.") and tokens[k - 2].kind == "name"
        if member and tokens[k - 2].value == "StatusCodes":
            return True
        if package and (member or not (k and jslex.is_punct(tokens[k - 1], ".", "?."))):
            return True
    return False


def _js_swallowed(tokens):
    match = events.pairs(tokens)
    stripe = {i for token, i in events.js_compared(tokens) if events.STRIPE_EVENT.match(token.value)}
    branches = [events.js_branch_range(tokens, match, i) for i in stripe]
    package = any(t.kind == "str" and t.value == _JS_STATUS_PACKAGE for t in tokens)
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
        calls = _js_call_chains(tokens, opening + 1, i - 1)
        if calls and all(notifying(name, receivers) for name, receivers in calls):
            continue
        start = i + 1
        if start < len(tokens) and jslex.is_punct(tokens[start], "(") and start in match:
            start = match[start] + 1
        if start >= len(tokens) or not jslex.is_punct(tokens[start], "{") or start not in match:
            continue
        body = tokens[start + 1:match[start]]
        passes_on = any(t.kind == "name" and t.value in ("throw", "next") for t in body)
        if not passes_on and not any(t.kind == "num" and _error_status(t.value) for t in body) \
                and not _js_status_name(tokens, start + 1, match[start], package):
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


def _py_call_chains(statements):
    """(name, [receivers]) for each call in statements: posthog.capture(...) gives ("capture", ["posthog"])."""
    found = []
    for root in statements:
        for node in ast.walk(root):
            if not isinstance(node, ast.Call):
                continue
            func, receivers = node.func, []
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            value = func.value if isinstance(func, ast.Attribute) else None
            while isinstance(value, ast.Attribute):
                receivers.append(value.attr)
                value = value.value
            if isinstance(value, ast.Name):
                receivers.append(value.id)
            if name:
                found.append((name, receivers))
    return found


def _py_status_name(item):
    """True for HTTPStatus.NAME or http.HTTPStatus.NAME with an error status from 400 to 599."""
    if not isinstance(item, ast.Attribute) or item.attr not in _PY_STATUS_NAMES:
        return False
    owner = item.value
    return (isinstance(owner, ast.Name) and owner.id == "HTTPStatus") or (
        isinstance(owner, ast.Attribute) and owner.attr == "HTTPStatus")


def _py_swallowed(tree):
    parents = events.py_parents(tree)
    lines = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try) or not (_py_dispatches(node.body) or _py_in_branch(parents, node)):
            continue
        calls = _py_call_chains(node.body)
        if calls and all(notifying(name, receivers) for name, receivers in calls):
            continue
        for handler in node.handlers:
            inner = list(ast.walk(handler))
            raises = any(isinstance(item, ast.Raise) for item in inner)
            status = any(isinstance(item, ast.Constant) and isinstance(item.value, int)
                         and not isinstance(item.value, bool) and _error_status(item.value) for item in inner)
            named = any((isinstance(item, ast.Name) and _PY_ERROR_NAME.search(item.id))
                        or (isinstance(item, ast.Attribute) and _PY_ERROR_NAME.search(item.attr))
                        or _py_status_name(item) for item in inner)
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
