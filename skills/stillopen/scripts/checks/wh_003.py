"""WH-003: Stripe webhook handlers with effects that repeat, that never read or record the event id.

Stripe can deliver the same event more than once. That only matters when handling it twice
does something twice, so a handler is reported when it calls something with a repeating
effect (an insert, a create, adding credits, sending an email) and recognises a repeat in
none of the ways Stripe's documentation gives: it neither reads the event id outside a log
line nor names a processed-events record, nor keys on the id of the object the event carries
(a Checkout Session, payment intent, invoice or charge) before its effects, by looking up a
row on that id and stopping when one is found (or acting only when none is), or by stopping
when the insert keyed on it fails as a duplicate (PostgreSQL's 23505 unique_violation,
Python's IntegrityError or UniqueViolation). Upserts and get-or-create calls are safe to
repeat and do not count.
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
_SEARCHED = ["event.id", 'event["id"]', "processed_events", "idempotency"]
# The id of the object an event carries, as a column or field to look up (stripe_session_id, checkoutSessionId,
# payment_intent_id, stripeInvoiceId, charge_id, stripe_event_id): the words left once stripe and checkout go.
_OBJECT_KEYS = (["session", "id"], ["payment", "intent"], ["payment", "intent", "id"], ["invoice", "id"],
                ["charge", "id"], ["event", "id"])
# Writes, which make a statement no lookup; the database writes whose failure on a duplicate can stop a handler.
_WRITES = frozenset(("insert", "create", "update", "upsert", "delete", "del", "save", "add", "set", "remove",
                     "increment", "decrement", "insertOne", "insert_one", "createMany", "bulk_create", "commit",
                     "flush", "merge", "push"))
_SQL_WRITE = re.compile(r"^\s*(?:insert|update|delete|upsert|merge)\b", re.I)
_DB_WRITES = frozenset(("insert", "create", "save", "add", "insertOne", "insert_one", "bulk_create", "execute",
                        "query", "commit", "flush", "createMany"))
# PostgreSQL's SQLSTATE for a unique_violation (PostgreSQL documentation, Appendix A, PostgreSQL Error Codes).
_UNIQUE_VIOLATION = "23505"
# The Python exceptions a duplicate key raises: PEP 249's IntegrityError (Django's django.db.IntegrityError and
# SQLAlchemy's wrap it) and psycopg's UniqueViolation.
_PY_DUPLICATE = frozenset(("IntegrityError", "UniqueViolation"))
_NOTHING = frozenset(("null", "undefined", "false"))
_LOOK_FOR = events.STRIPE_EVENT_TEXT


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        handler = events.js_stripe_handler(tokens)
        if handler and _repeats(events.js_calls(tokens)) and not _js_records(tokens) and not _js_dedups(tokens):
            findings.append(_finding(ctx, spec, rel, handler[0], handler[1][0].line, trace.js_code_text))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        handler = events.py_stripe_handler(tree) if tree is not None else None
        if handler and _repeats(events.py_calls([tree])) and not _py_records(tree) and not _py_dedups(tree):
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
    """False for an outbound idempotency key (idempotencyKey, stripeIdempotencyKey, idempotency_key)."""
    return events.words(value)[-2:] not in (["idempotency", "key"], ["idempotent", "key"])


def _record_name(value):
    """True for a name of a processed-events record: processedEvents, ProcessedWebhook, processed_event_ids,
    idempotencyRecords; not processed_at or isProcessed, and not an outbound idempotency key."""
    found = events.words(value)
    if not _not_secret_name(value):
        return False
    if any(word.startswith("idempot") for word in found):
        return True
    return "processed" in found and bool(set(found) & {"event", "events", "webhook", "webhooks", "stripe"})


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
            if _record_name(token.value) or (member and _TABLE.search(token.value)):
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
        elif isinstance(node, ast.Name) and _record_name(node.id):
            return True
        elif isinstance(node, ast.Attribute) and _TABLE.search(node.attr) and _not_secret_name(node.attr):
            return True
        if read and not _py_in_log(parents, node):
            return True
    return False


def object_key(name):
    """True for a column or field holding the id of the object an event carries: stripe_session_id, sessionId,
    checkout_session_id, payment_intent, stripePaymentIntentId, invoice_id, charge_id, stripe_event_id."""
    found = events.words(name)
    while found and found[0] in ("stripe", "checkout"):
        found = found[1:]
    return found in _OBJECT_KEYS


# JavaScript: a lookup on the object's id, or a duplicate insert, that the handler stops on before its effects.

def _js_dedups(tokens):
    """True when the code stops on a repeated object before its effects (see the module's docstring)."""
    match = events.pairs(tokens)
    bodies = [body for spans in events.js_functions(tokens).values() for body in spans]
    for i, token in enumerate(tokens):
        if not (token.kind == "name" and token.value == "if" and i + 1 < len(tokens)
                and jslex.is_punct(tokens[i + 1], "(") and (i + 1) in match):
            continue
        open_, close = i + 1, match[i + 1]
        then_end = js_statement_end(tokens, match, close + 1)
        anchor, allowed = i, _js_lookup_guard(tokens, match, open_, close, then_end)
        if allowed is None:
            anchor, allowed = _js_duplicate_guard(tokens, match, i, close, then_end)
        if allowed is not None and not _js_repeats_before(tokens, bodies, anchor, allowed):
            return True
    return False


def js_statement_end(tokens, match, start):
    """Index just past the statement at start: its block, or up to ';', a closing bracket or a new line that does
    not carry on the expression (a chained .from(...) on the next line carries on)."""
    if start < len(tokens) and jslex.is_punct(tokens[start], "{") and start in match:
        return match[start] + 1
    k = start
    while k < len(tokens):
        token = tokens[k]
        if jslex.is_punct(token, ";"):
            return k + 1
        if token.kind == "punct" and token.value in jslex.CLOSE:
            return k
        if k > start and token.line > tokens[k - 1].line:
            previous = tokens[k - 1]
            carries = (token.kind == "punct" and token.value not in jslex.OPEN) \
                or (previous.kind == "punct" and previous.value not in jslex.CLOSE) \
                or (previous.kind == "name" and previous.value in ("await", "return", "new", "typeof"))
            if not carries:
                return k
        k = match[k] + 1 if (token.kind == "punct" and token.value in jslex.OPEN and k in match) else k + 1
    return k


def _js_stops(tokens, start, end):
    return any(t.kind == "name" and t.value in ("return", "throw") for t in tokens[start:end])


def _js_found_when_true(tokens, start, end):
    """False when a condition holds when nothing was found (!existing, existing === null, rows.length === 0)."""
    if start < end and jslex.is_punct(tokens[start], "!"):
        return False
    for k in range(start, end - 1):
        if jslex.is_punct(tokens[k], "===", "==", "<"):
            after = tokens[k + 1]
            if (after.kind == "name" and after.value in _NOTHING) or (after.kind == "num" and after.value == "0") \
                    or (jslex.is_punct(tokens[k], "<") and after.kind == "num" and after.value == "1"):
                return False
        if jslex.is_punct(tokens[k + 1], "===", "==") and tokens[k].kind == "name" and tokens[k].value in _NOTHING:
            return False
    return True


def _js_is_lookup(tokens, start, end):
    """True for code that reads a row keyed on an object's id: a call, a name or string the key, no write."""
    calls = events.js_calls(tokens, start, end)
    keyed = any(t.kind in ("name", "str") and object_key(t.value) for t in tokens[start:end])
    return bool(calls) and keyed and not any(name in _WRITES for name in calls) \
        and not any(t.kind == "str" and _SQL_WRITE.match(t.value) for t in tokens[start:end])


def _js_lookup_guard(tokens, match, open_, close, then_end):
    """The token range a lookup guard may hold effects in (the lookup itself) when `if (...)` at open_ tests a
    lookup on an object's id and stops when it found a row (or acts only when it found none); else None."""
    inline = _js_is_lookup(tokens, open_ + 1, close)
    tested = {t.value for t in tokens[open_ + 1:close] if t.kind == "name"}
    span = None
    if not inline:
        span = _js_binding(tokens, match, open_, tested, _js_is_lookup)
        if span is None:
            return None
    found = _js_found_when_true(tokens, open_ + 1, close)
    if found and _js_stops(tokens, close + 1, then_end):
        return span or (open_, close)
    if not found and not _js_stops(tokens, close + 1, then_end) \
            and _repeats(events.js_calls(tokens, close + 1, then_end)):
        return span or (open_, close)
    return None


def _js_binding(tokens, match, before, names, accept):
    """(start, end) of the last `const|let|var ... = ...` before index `before` that binds one of names and whose
    value accept(tokens, start, end) takes, else None."""
    best = None
    for k in range(before - 1, -1, -1):
        token = tokens[k]
        if token.kind != "name" or token.value not in ("const", "let", "var"):
            continue
        eq = k + 1
        while eq < before and not jslex.is_punct(tokens[eq], "="):
            eq = match[eq] + 1 if (tokens[eq].kind == "punct" and tokens[eq].value in jslex.OPEN and eq in match) \
                else eq + 1
            if eq < before and jslex.is_punct(tokens[eq], ";"):
                break
        if eq >= before or not jslex.is_punct(tokens[eq], "="):
            continue
        bound = {tokens[j].value for j in range(k + 1, eq) if tokens[j].kind == "name"
                 and not (j + 1 < eq and jslex.is_punct(tokens[j + 1], ":"))}
        if not bound & names:
            continue
        end = js_statement_end(tokens, match, eq + 1)
        if end <= before and accept(tokens, eq + 1, end):
            best = (eq + 1, end)
        break
    return best


def _js_duplicate_guard(tokens, match, at, close, then_end):
    """(where it stands, the token range of the insert it stops on) when the `if (...)` at `at` compares an error's
    code with 23505 (unique_violation) and stops, and that error comes from a database write that is the first
    effect of its statement (const { error } = await ...insert(...)) or try block (try { ...create(...) } catch
    (e) { if (e.code === "23505") return }); else (at, None)."""
    open_ = at + 1
    compared = [k for k in range(open_ + 1, close) if tokens[k].kind == "str" and tokens[k].value == _UNIQUE_VIOLATION
                and any(jslex.is_punct(tokens[j], "===", "==") for j in (k - 1, k + 1))]
    if not compared or not _js_stops(tokens, close + 1, then_end) or any(
            jslex.is_punct(tokens[j], "!", "!==", "!=", "||") for j in range(open_ + 1, close)):
        return at, None
    block = events.enclosing(tokens, match, at)
    if block is not None and jslex.is_punct(tokens[block], "{") and block >= 2 \
            and jslex.is_punct(tokens[block - 1], ")") and (block - 1) in match:
        head = match[block - 1] - 1
        if head >= 1 and tokens[head].value == "catch" and jslex.is_punct(tokens[head - 1], "}") \
                and (head - 1) in match and match[head - 1] >= 1 and tokens[match[head - 1] - 1].value == "try":
            start = match[head - 1]
            return (start - 1, (start, head - 1)) if _js_writes_first(tokens, start, head - 1) else (at, None)
    tested = {t.value for t in tokens[open_ + 1:close] if t.kind == "name"}
    return at, _js_binding(tokens, match, at, tested, _js_writes_first)


def _js_writes_first(tokens, start, end):
    """True when the first call with a repeating effect in tokens[start:end] is a database write."""
    for name in events.js_calls(tokens, start, end):
        if name in _DB_WRITES:
            return True
        if repeating(name):
            return False
    return False


def _js_repeats_before(tokens, bodies, index, allowed):
    """True when a call with a repeating effect runs before tokens[index] in its function, outside `allowed` (the
    lookup, or the insert a duplicate stops)."""
    inside = [body for body in bodies if body[0] <= index < body[1]]
    start = max(inside, key=lambda body: body[0])[0] if inside else 0
    for k in range(max(start, 1), index):
        if allowed[0] <= k < allowed[1]:
            continue
        if jslex.is_punct(tokens[k], "(") and tokens[k - 1].kind == "name" and repeating(tokens[k - 1].value) \
                and not (k > 1 and tokens[k - 2].kind == "name" and tokens[k - 2].value == "function"):
            return True
    return False


# Python

def _py_keyed(node):
    """True when the code names an object's id as a key: a keyword argument, a string or an attribute."""
    for item in ast.walk(node):
        if isinstance(item, ast.keyword) and item.arg and object_key(item.arg):
            return True
        if isinstance(item, ast.Constant) and isinstance(item.value, str) and object_key(item.value):
            return True
        if isinstance(item, ast.Attribute) and object_key(item.attr):
            return True
    return False


def _py_call_names(node):
    return [item.func.attr if isinstance(item.func, ast.Attribute) else getattr(item.func, "id", "")
            for item in ast.walk(node) if isinstance(item, ast.Call)]


def _py_is_lookup(node):
    names = _py_call_names(node)
    return bool(names) and _py_keyed(node) and not any(name in _WRITES for name in names) and not any(
        isinstance(item, ast.Constant) and isinstance(item.value, str) and _SQL_WRITE.match(item.value)
        for item in ast.walk(node))


def _py_stops(statements):
    return any(isinstance(item, (ast.Return, ast.Raise)) for statement in statements for item in ast.walk(statement))


def _py_found_when_true(test):
    """False when a test holds when nothing was found: not existing, existing is None, existing == 0."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return False
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        other = test.comparators[0]
        nothing = isinstance(other, ast.Constant) and other.value in (None, 0, False)
        if nothing and isinstance(test.ops[0], (ast.Is, ast.Eq)):
            return False
    return True


def _py_dedups(tree):
    """True when the code stops on a repeated object before its effects (see the module's docstring)."""
    parents = events.py_parents(tree)
    lookups = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _py_is_lookup(node.value):
            for target in node.targets:
                for name in ast.walk(target):
                    if isinstance(name, ast.Name):
                        lookups[name.id] = node
    for node in ast.walk(tree):
        allowed = None
        if isinstance(node, ast.If):
            allowed = _py_lookup_guard(node, lookups)
            if allowed is None:
                allowed = _py_code_guard(node, parents)
        elif isinstance(node, ast.Try):
            allowed = _py_except_guard(node)
        if allowed is not None and not _py_repeats_before(parents, allowed[0], allowed[1]):
            return True
    return False


def _py_lookup_guard(node, lookups):
    """(the if, the nodes a lookup guard may hold effects in) when an if tests a lookup on an object's id and stops
    when it found a row (or acts only when it found none); else None."""
    if _py_is_lookup(node.test):
        held = [node.test]
    else:
        tested = [lookups[item.id] for item in ast.walk(node.test) if isinstance(item, ast.Name) and item.id in lookups]
        if not tested:
            return None
        held = [node.test, tested[0]]
    if _py_found_when_true(node.test):
        return (node, held) if _py_stops(node.body) else None
    if not _py_stops(node.body) and _repeats(_py_call_names(ast.Module(body=node.body, type_ignores=[]))):
        return node, held
    return None


def _py_code_guard(node, parents):
    """For `if error.pgcode == "23505": return` in an except: (the try, [its first write]); else None."""
    test = node.test
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)
            and any(isinstance(side, ast.Constant) and side.value == _UNIQUE_VIOLATION
                    for side in [test.left] + test.comparators)) or not _py_stops(node.body):
        return None
    current = node
    while id(current) in parents:
        parent = parents[id(current)]
        if isinstance(parent, ast.ExceptHandler):
            owner = parents.get(id(parent))
            first = _py_first_write(owner.body) if isinstance(owner, ast.Try) else None
            return (owner, first) if first else None
        current = parent
    return None


def _py_except_guard(node):
    """For a try whose `except IntegrityError` (or UniqueViolation) returns: (the try, [the write it guards])."""
    for handler in node.handlers:
        caught = {getattr(item, "id", None) or getattr(item, "attr", None) for item in ast.walk(handler.type)} \
            if handler.type is not None else set()
        if caught & _PY_DUPLICATE and any(isinstance(item, ast.Return) for statement in handler.body
                                          for item in ast.walk(statement)):
            first = _py_first_write(node.body)
            return (node, first) if first else None
    return None


def _py_first_write(statements):
    """[the first call] in statements when the first one with a repeating effect is a database write, else None."""
    calls = sorted((item for statement in statements for item in ast.walk(statement) if isinstance(item, ast.Call)),
                   key=lambda item: (item.lineno, item.col_offset))
    for call in calls:
        name = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")
        if name in _DB_WRITES:
            return [call]
        if repeating(name):
            return None
    return None


def _py_repeats_before(parents, node, allowed):
    """True when a call with a repeating effect runs before node in its function, outside the allowed nodes."""
    function = node
    while id(function) in parents and not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
        function = parents[id(function)]
    if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    held = {id(item) for root in allowed for item in ast.walk(root)}
    at = (node.lineno, node.col_offset)
    for item in ast.walk(function):
        if isinstance(item, ast.Call) and id(item) not in held and (item.lineno, item.col_offset) < at:
            name = item.func.attr if isinstance(item.func, ast.Attribute) else getattr(item.func, "id", "")
            if repeating(name):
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
