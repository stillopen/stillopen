"""WH-001: Stripe webhook handlers that act on events without verifying the signature.

A file is a handler when it reads the request body and names Stripe event types. It passes only when a
signature check (constructEvent, constructEventAsync, signature.verifyHeader; construct_event and
verify_header in Python) is on the handler's own path before it acts on an event (lib.routedata.guarded):
in the function that names the event type, before it, in a function of the project called before it,
or, when that function is a helper, in each of its callers before the call; on every path to the event's
handling, and where no catch swallows the error the check throws when the signature is wrong (no try
around it, or a catch that returns or throws again). A check in an unrelated function changes nothing,
one whose failure is swallowed does not count, and one in middleware the analysis does not follow lowers
the finding's confidence and says so.
"""
import ast
import re

from checks import auth_004
from lib import events, finding, jslex, routedata, routes, trace

CHECK_ID = "WH-001"
_EVENT = re.compile(
    r"^(?:checkout\.session|customer\.subscription|customer|invoice|payment_intent|charge"
    r"|setup_intent|subscription_schedule)\.[a-z_]+(?:\.[a-z_]+)*$"
)
_JS_VERIFY = (
    ("webhooks", "constructEvent"),
    ("webhooks", "constructEventAsync"),
    ("signature", "verifyHeader"),
)
_JS_SEARCHED = ["webhooks.constructEvent", "webhooks.constructEventAsync", "webhooks.signature.verifyHeader"]
_JS_PATTERNS = ["constructEvent", "verifyHeader"]
_JS_BODY = ("json", "text", "body", "formData", "arrayBuffer")
_PY_VERIFY = ("construct_event", "verify_header")
_PY_SEARCHED = ["Webhook.construct_event", "WebhookSignature.verify_header"]
_PY_BODY = {"request": ("json", "body", "get_json", "get_data", "form"),
            "req": ("json", "body", "get_json", "get_data", "form"),
            "json": ("loads",)}


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        hit = _js_unverified(ctx, rel, ctx.tokens(rel))
        if hit:
            mentions = trace.find_mentions(ctx.read(rel), trace.js_code_text(ctx.read(rel)), _JS_PATTERNS)
            findings.append(_finding(ctx, spec, rel, hit, _JS_SEARCHED, mentions))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        hit = _py_unverified(ctx, rel, tree) if tree is not None else None
        if hit:
            mentions = trace.find_mentions(ctx.read(rel), trace.python_code_text(ctx.read(rel)), list(_PY_VERIFY))
            findings.append(_finding(ctx, spec, rel, hit, _PY_SEARCHED, mentions))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, rel, hit, searched, mentions):
    read = ctx.location(rel, hit["read"])
    note, where, unsure = auth_004.guard_note(ctx, hit["guard"], "signature check")
    steps = []
    if hit["entry"]:
        steps.append(trace.step("entry", "Stripe sends payment messages to this address", ctx.location(rel, hit["entry"])))
    steps.append(trace.step("flaw", "The message is read and trusted as it arrives", read))
    steps.append(trace.step("missing", "Nothing on this route's path checks the message really came from Stripe",
                            where or (ctx.location(rel, mentions[0]) if mentions else None),
                            searched=searched, mentions=mentions))
    steps.append(trace.step("impact", 'Messages such as "%s" are acted on' % hit["event_name"],
                            ctx.location(rel, hit["event"])))
    return finding.make_finding(
        spec, [read], "code", key="handler", trace_steps=steps,
        confidence=auth_004.lower(spec["confidence"]) if unsure else spec["confidence"],
        actually=("%s reads the webhook body and acts on Stripe event types without verifying "
                  "the Stripe-Signature header first. %s" % (rel, note)).strip(),
    )


def _js_guard(tokens, i):
    """True for a signature check: stripe.webhooks.constructEvent(...), constructEventAsync, signature.verifyHeader.
    Each throws by itself when the signature is wrong, so it also says what throws."""
    return i >= 2 and jslex.is_punct(tokens[i - 1], ".", "?.") and (tokens[i - 2].value, tokens[i].value) in _JS_VERIFY


def _py_guard(call):
    """True for a signature check: Webhook.construct_event(...) or WebhookSignature.verify_header(...)."""
    func = call.func
    return (func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")) in _PY_VERIFY


def _js_entry(tokens):
    handlers = routes.exported_handlers(tokens)
    if handlers:
        return handlers[0][1]
    for i in range(1, len(tokens) - 1):
        token = tokens[i]
        if token.kind == "name" and token.value in ("post", "put", "all") \
                and jslex.is_punct(tokens[i - 1], ".") and jslex.is_punct(tokens[i + 1], "("):
            return token.line
    return None


def _js_unverified(ctx, rel, tokens):
    """Where a handler reads the body, enters and acts on an event no signature check on its path guards, with the
    Guard (lib.routedata.guarded), or None. The acts are the event types the handler's functions name; event types
    named only outside any function (a constant list) leave the function that reads the body to be guarded to its
    end."""
    named = [(i, t) for i, t in enumerate(tokens) if t.kind == "str" and _EVENT.match(t.value)]
    if not named:
        return None
    receivers = {"req", "request"} | set(routes.handler_params(tokens))
    read = None
    for i in range(len(tokens) - 2):
        head, dot, member = tokens[i], tokens[i + 1], tokens[i + 2]
        if head.kind != "name" or member.kind != "name" or not jslex.is_punct(dot, ".", "?."):
            continue
        if (head.value in receivers and member.value in _JS_BODY) or (head.value == "JSON" and member.value == "parse"):
            read = i
            break
    if read is None:
        return None
    sites, spans = [], set()
    for i, token in named:
        _name, span = routedata._js_innermost(ctx, rel, i)
        if span is not None and span not in spans:
            spans.add(span)
            sites.append((i, token))
    if not sites:
        _name, span = routedata._js_innermost(ctx, rel, read)
        sites = [(span[1] - 1, named[0][1])] if span is not None else [(read, named[0][1])]
    for site, token in sites:
        guard = routedata.guarded(ctx, rel, site, _js_guard, _py_guard, _js_guard, _py_guard)
        if guard.verdict != routedata.ON_PATH:
            return {"read": tokens[read].line, "entry": _js_entry(tokens), "event": token.line,
                    "event_name": token.value, "guard": guard}
    return None


def _route_line(tree, read_line):
    """The decorator line of the route function that contains the body read, if any."""
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.decorator_list:
            continue
        end = getattr(node, "end_lineno", None) or read_line
        if node.lineno <= read_line <= end:
            return min(dec.lineno for dec in node.decorator_list)
    return None


def _py_unverified(ctx, rel, tree):
    docstrings = {id(node.value) for node in ast.walk(tree)
                  if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)}
    named = []
    reads = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            if _EVENT.match(node.value):
                named.append(node)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and isinstance(node.func.value, ast.Name) and node.func.attr in _PY_BODY.get(node.func.value.id, ()):
            reads.append(node)
    if not named or not reads:
        return None
    named.sort(key=lambda node: (node.lineno, node.col_offset))
    read = min(reads, key=lambda node: (node.lineno, node.col_offset))
    sites, functions = [], set()
    for node in named:
        function = routedata._py_innermost(ctx, rel, node)
        if function is not None and id(function) not in functions:
            functions.add(id(function))
            sites.append((node, node))
    if not sites:
        function = routedata._py_innermost(ctx, rel, read)
        sites = [(function.body[-1] if function is not None else read, named[0])]
    for site, event in sites:
        guard = routedata.guarded(ctx, rel, site, _js_guard, _py_guard, _js_guard, _py_guard)
        if guard.verdict != routedata.ON_PATH:
            return {"read": read.lineno, "entry": _route_line(tree, read.lineno), "event": event.lineno,
                    "event_name": event.value, "guard": guard}
    return None
