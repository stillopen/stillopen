"""WH-003: Stripe webhook handlers with effects that repeat, that never read or record the event id.

Stripe can deliver the same event more than once. That only matters when handling it twice
does something twice, so a handler is reported when it calls something with a repeating
effect (an insert, a create, adding credits, sending an email) and neither reads the event
id outside a log line nor names a processed-events record. Upserts and get-or-create calls
are safe to repeat and do not count.
"""
import ast
import re

from lib import events, finding, jslex, trace

CHECK_ID = "WH-003"
EVENT_NAMES = frozenset(("event", "evt", "stripeEvent", "stripe_event", "webhookEvent", "e"))
REPEAT_ALONE = frozenset(("insert", "create", "increment", "incr", "send", "notify", "enqueue", "publish", "charge",
                          "transfer", "refund", "award", "deposit"))
REPEAT_WORDS = REPEAT_ALONE | frozenset(("add", "email", "mail", "credit", "credits", "decrement", "push", "append",
                                         "invite", "topup"))
_LOG_HEADS = frozenset(("console", "logger", "log", "logging", "print", "debug", "info", "warn", "warning", "error",
                        "Sentry", "sentry", "captureMessage", "captureException"))
_TABLE = re.compile(r"processed_?events?|webhook_?events?|stripe_?events?|idempot", re.I)
_RECORD_NAME = re.compile(r"processed|idempot", re.I)
_SEARCHED = ["event.id", 'event["id"]', "processed_events", "idempotency"]
_LOOK_FOR = events.STRIPE_EVENT_TEXT


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        handler = events.js_stripe_handler(tokens)
        if handler and _repeats(events.js_calls(tokens)) and not _js_records(tokens):
            findings.append(_finding(ctx, spec, rel, handler[0], handler[1][0].line, trace.js_code_text))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        handler = events.py_stripe_handler(tree) if tree is not None else None
        if handler and _repeats(events.py_calls([tree])) and not _py_records(tree):
            findings.append(_finding(ctx, spec, rel, handler[0], handler[1][0].lineno, trace.python_code_text))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def repeating(name):
    """True for calls whose effect repeats: insert, createOrder, addCredits, sendEmail; not upsert or get_or_create."""
    found = events.words(name)
    if "or" in found or "upsert" in found:
        return False
    if len(found) == 1:
        return found[0] in REPEAT_ALONE
    return bool(REPEAT_WORDS & set(found))


def _repeats(calls):
    return any(repeating(name) for name in calls)


def _not_secret_name(value):
    return events.words(value) not in (["idempotency", "key"], ["idempotent", "key"])


def _js_records(tokens):
    match = events.pairs(tokens)
    for i in range(len(tokens) - 2):
        head = tokens[i]
        if head.kind != "name" or head.value not in EVENT_NAMES:
            continue
        k = i + 1
        if jslex.is_punct(tokens[k], "!"):
            k += 1
        if k + 1 < len(tokens) and jslex.is_punct(tokens[k], ".", "?.") and tokens[k + 1].kind == "name" \
                and tokens[k + 1].value == "id" and not _js_in_log(tokens, match, i):
            return True
    for i, token in enumerate(tokens):
        if jslex.is_punct(token, "{") and i in match and match[i] + 1 < len(tokens) \
                and jslex.is_punct(tokens[match[i] + 1], "="):
            inside = {t.value for t in tokens[i + 1:match[i]] if t.kind == "name"}
            if "id" in inside and "type" in inside:
                return True
        if token.kind == "str" and _TABLE.search(token.value):
            return True
        if token.kind == "name" and _not_secret_name(token.value):
            member = i and jslex.is_punct(tokens[i - 1], ".", "?.")
            if _RECORD_NAME.search(token.value) or (member and _TABLE.search(token.value)):
                return True
    return False


def _js_in_log(tokens, match, index):
    """True when tokens[index] sits inside a call to console.log, logger.info and the like."""
    k = index - 1
    while k >= 0:
        token = tokens[k]
        if token.kind == "punct" and token.value in jslex.CLOSE and k in match:
            k = match[k] - 1
            continue
        if jslex.is_punct(token, "("):
            j = k - 1
            while j >= 0 and tokens[j].kind == "name":
                if tokens[j].value in _LOG_HEADS:
                    return True
                if j > 0 and jslex.is_punct(tokens[j - 1], ".", "?."):
                    j -= 2
                else:
                    break
            return False
        if token.kind == "punct" and token.value in ("{", "["):
            return False
        k -= 1
    return False


def _py_in_log(parents, node):
    current = node
    while id(current) in parents:
        parent = parents[id(current)]
        if isinstance(parent, ast.Call):
            func = parent.func
            while isinstance(func, ast.Attribute):
                if func.attr in _LOG_HEADS:
                    return True
                func = func.value
            return isinstance(func, ast.Name) and func.id in _LOG_HEADS
        if isinstance(parent, ast.stmt):
            return False
        current = parent
    return False


def _py_records(tree):
    parents = events.py_parents(tree)
    docs = events.docstring_ids(tree)
    for node in ast.walk(tree):
        read = False
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id in EVENT_NAMES:
            read = isinstance(node.slice, ast.Constant) and node.slice.value == "id"
        elif isinstance(node, ast.Attribute) and node.attr == "id" and isinstance(node.value, ast.Name) \
                and node.value.id in EVENT_NAMES:
            read = True
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" \
                and isinstance(node.func.value, ast.Name) and node.func.value.id in EVENT_NAMES and node.args \
                and isinstance(node.args[0], ast.Constant) and node.args[0].value == "id":
            read = True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs \
                and _TABLE.search(node.value):
            return True
        elif isinstance(node, ast.Name) and _RECORD_NAME.search(node.id) and _not_secret_name(node.id):
            return True
        elif isinstance(node, ast.Attribute) and _TABLE.search(node.attr) and _not_secret_name(node.attr):
            return True
        if read and not _py_in_log(parents, node):
            return True
    return False


def _finding(ctx, spec, rel, read_line, act_line, code_text):
    raw = ctx.read(rel)
    mentions = trace.find_mentions(raw, code_text(raw), ["event.id", "processed_events", "idempot"])
    act = ctx.location(rel, act_line)
    steps = [
        trace.step("entry", "Stripe's message is read here", ctx.location(rel, read_line)),
        trace.step("flaw", "The message is acted on straight away", act),
        trace.step("missing", "Nothing records the event id, so a repeated message is not recognised",
                   ctx.location(rel, mentions[0]) if mentions else None, searched=_SEARCHED, mentions=mentions),
        trace.step("impact", "A message Stripe sends twice does its work twice, such as a second receipt or a "
                             "second set of credits"),
    ]
    return finding.make_finding(
        spec, [act], "code", key="handler", trace_steps=steps,
        actually="%s acts on Stripe events, with effects that repeat, without reading or recording their id." % rel,
    )
