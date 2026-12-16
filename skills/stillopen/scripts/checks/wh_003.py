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

Only the handler's own code counts (the function that compares the event types; another
route of the same server never does), with the functions of the project it calls, followed
_FOLLOW steps in and judged by what they do; a call on the response (res.send) is no effect,
and a call named after an event type it compares (chargeSucceeded) is followed, never an
effect by its name. A Prisma create that sets a field schema.prisma marks @id or @unique to
the id of the object the event carries fails on a repeat (P2002) instead of inserting twice,
so it is no effect (_js_unique_create). The finding cites the effect when it is in a
function the handler calls.
"""
import ast
import re
import weakref

from lib import events, finding, jslex, routedata, trace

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
# The response a route answers with: a call on it (res.send, res.sendStatus, res.sendFile, reply.send) is no effect.
_RESPONSES = frozenset(("res", "response", "reply", "resp"))
_FOLLOW = 3         # functions of the project followed from the handler's own code, steps in
_VISITS = 400       # function bodies walked for one handler at most
_PRISMA_MODEL = re.compile(r"^\s*model\s+(\w+)\s*\{(.*?)^\s*\}", re.S | re.M)
_UNIQUE_CACHE = weakref.WeakKeyDictionary()


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        handler = events.js_stripe_handler(tokens)
        if handler and not _js_records(tokens) and not _js_dedups(tokens):
            hit = _js_handler_effect(ctx, rel, tokens, handler)
            if hit is not None:
                findings.append(_finding(ctx, spec, rel, hit, trace.js_code_text))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        handler = events.py_stripe_handler(tree) if tree is not None else None
        if handler and not _py_records(tree) and not _py_dedups(tree):
            hit = _py_handler_effect(ctx, rel, tree, handler)
            if hit is not None:
                findings.append(_finding(ctx, spec, rel, hit, trace.python_code_text))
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


def _finding(ctx, spec, rel, hit, code_text):
    raw = ctx.read(rel)
    mentions = trace.find_mentions(raw, code_text(raw), ["event.id", "processed_events", "idempot"])
    act = ctx.location(rel, hit["event"])
    effect = hit["effect"]
    steps = [
        trace.step("entry", "Stripe's message is read here", ctx.location(rel, hit["read"])),
        trace.step("flaw", "The message is acted on straight away", act),
    ]
    actually = "%s acts on Stripe events, with effects that repeat, without reading or recording their id." % rel
    if effect.depth:
        steps.append(trace.step("flaw", "The work that repeats is done here, in a function the handler calls: %s"
                                % effect.name, ctx.location(effect.file, effect.line)))
        actually += " The work that repeats is %s at %s line %d, reached from the handler." % (
            effect.name, effect.file, effect.line)
    steps += [
        trace.step("missing", "Nothing records the event id, so a repeated message is not recognised",
                   ctx.location(rel, mentions[0]) if mentions else None, searched=_SEARCHED, mentions=mentions),
        trace.step("impact", "A message Stripe sends twice does its work twice, such as a second receipt or a "
                             "second set of credits"),
    ]
    return finding.make_finding(spec, [act], "code", key="handler", trace_steps=steps, actually=actually)


# The handler's own code and what it calls

class Effect:
    """A call with a repeating effect: its name, file and line, how many functions of the project in from the
    handler's own code (0) it is, and the order it was met in."""

    def __init__(self, name, rel, line, depth, order):
        self.name, self.file, self.line, self.depth, self.order = name, rel, line, depth, order


class _Walk:
    """The state of one handler's walk: the Stripe event types it compares (as word sets), the functions being
    walked (a call back into one is a cycle), what each file recognises, and a budget of function visits."""

    def __init__(self, event_words):
        self.event_words = event_words
        self.open = set()
        self.recognised = {}
        self.order = 0
        self.visits = 0

    def dispatch(self, name):
        """True for a call named after an event type the handler compares (chargeSucceeded,
        handleCheckoutSessionCompleted, invoicePaymentFailed): the event's handler, not an effect by its name."""
        found = set(events.words(name))
        return any(words <= found for words in self.event_words)

    def effect(self, name, rel, line, depth):
        self.order += 1
        return Effect(name, rel, line, depth, self.order)


def _pick(found):
    """The effect to cite: the nearest to the handler's own code, then the first met."""
    return min(found, key=lambda item: (item.depth, item.order)) if found else None


def _js_root(tokens, match, j):
    """The first name of the member chain whose last name is tokens[j] (`res` in res.status(400).send), or None for a
    plain call or a chain that starts with something else."""
    if j < 1 or not jslex.is_punct(tokens[j - 1], ".", "?."):
        return None
    k = j - 2
    while k >= 0:
        token = tokens[k]
        if token.kind == "punct" and token.value in (")", "]") and k in match:
            k = match[k] - 1
            continue
        if token.kind != "name":
            return None
        if k >= 1 and jslex.is_punct(tokens[k - 1], ".", "?."):
            k -= 2
            continue
        return token.value
    return None


def _js_callee(tokens, match, j):
    """The callee whose last name is tokens[j] as written, calls in it shortened: prisma.subscription.create,
    stripe.charges.retrieve(...).then."""
    start = j
    while start >= 2 and jslex.is_punct(tokens[start - 1], ".", "?."):
        k = start - 2
        while k >= 0 and tokens[k].kind == "punct" and tokens[k].value in (")", "]") and k in match:
            k = match[k] - 1
        if k < 0 or tokens[k].kind != "name":
            break
        start = k
    parts, k = [], start
    while k <= j:
        token = tokens[k]
        if token.kind == "punct" and token.value in ("(", "[") and k in match:
            parts.append("(...)" if token.value == "(" else "[...]")
            k = match[k] + 1
            continue
        parts.append(token.value)
        k += 1
    return "".join(parts)


def _js_scopes(ctx, rel, tokens, compared):
    """Token spans of the handler's own code: for each compared event type, the function holding it (the nearest
    named function or route handler outward, else the outermost one; a callback inside a handler is part of it),
    and the functions of the file that call such a named function. The whole file when no event type is compared
    inside a function. Another route of the same file is never part of it."""
    spans, names = [], set()
    for i in compared:
        enclosing = routedata._js_enclosing(ctx, rel, i)
        if not enclosing:
            continue
        name, span, _kind = next((item for item in enclosing if item[2] in ("named", "handler")), enclosing[-1])
        if span not in spans:
            spans.append(span)
        if name:
            names.add(name)
    if not spans:
        return [(0, len(tokens))]
    match = events.pairs(tokens)
    for k in range(1, len(tokens)):
        if not (jslex.is_punct(tokens[k], "(") and tokens[k - 1].kind == "name" and tokens[k - 1].value in names) \
                or (k >= 2 and tokens[k - 2].value == "function") or any(a <= k < b for a, b in spans) \
                or (k in match and match[k] + 1 < len(tokens) and jslex.is_punct(tokens[match[k] + 1], "{", ":")):
            continue                    # not a call: its declaration, or a call inside the handler already
        enclosing = routedata._js_enclosing(ctx, rel, k)
        if enclosing:
            span = next((item for item in enclosing if item[2] in ("named", "handler")), enclosing[-1])[1]
            if span not in spans:
                spans.append(span)
    return spans


def _js_handler_effect(ctx, rel, tokens, handler):
    """{"read", "event", "effect"} for a JavaScript handler whose own code, or a function of the project it calls,
    has a repeating effect; else None."""
    compared = [i for token, i in events.js_compared(tokens) if events.STRIPE_EVENT.match(token.value)]
    spans = _js_scopes(ctx, rel, tokens, compared)
    walk = _Walk([set(events.words(tokens[i].value)) for i in compared])
    found = []
    for span in spans:
        found += _js_effects(ctx, rel, span, 0, None, walk)[0]
    effect = _pick(found)
    if effect is None:
        return None
    inside = [i for i in compared if any(a <= i < b for a, b in spans)] or compared
    reads = [events.js_reads_request(tokens[a:b]) for a, b in spans]
    return {"read": next((line for line in reads if line), handler[0]), "event": tokens[inside[0]].line,
            "effect": effect}


def _js_recognises(ctx, rel, walk):
    """True when a file of the project recognises a repeat itself (an event id read, a processed-events record, a
    lookup or duplicate insert that stops), so the effects of its functions are not counted."""
    if rel not in walk.recognised:
        tokens = ctx.tokens(rel)
        walk.recognised[rel] = _js_records(tokens) or _js_dedups(tokens)
    return walk.recognised[rel]


def _js_effects(ctx, rel, span, depth, caller, walk):
    """([Effect], unique): the calls with a repeating effect in tokens[span] of rel, and in the functions of the
    project it calls (_FOLLOW steps in), and whether its first write is an insert a repeat cannot make twice
    (_js_unique_create), which the insert itself never counts as.
    A call to a function of the project is judged by what that function does: by its name only when nothing in it
    can be judged. A call named after an event type is never an effect by its name, nor is a call on the response
    (res.send, res.sendStatus, reply.send). caller: (rel, tokens, match, paren, span, caller) of the call that led
    here, to resolve a parameter."""
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    found, unique, wrote = [], False, False
    for k in range(max(span[0], 1), min(span[1], len(tokens))):
        if not jslex.is_punct(tokens[k], "(") or tokens[k - 1].kind != "name" \
                or (k >= 2 and tokens[k - 2].kind == "name" and tokens[k - 2].value == "function"):
            continue
        name, line = tokens[k - 1].value, tokens[k - 1].line
        root = _js_root(tokens, match, k - 1)
        if root in _RESPONSES:
            continue
        if name == "create" and _js_unique_create(ctx, rel, tokens, match, k, span, caller):
            unique = unique or not wrote     # the first write: a repeat stops on it before the rest
            continue
        wrote = wrote or name in _WRITES
        named = repeating(name) and not walk.dispatch(name)
        definitions = routedata._own_definitions(ctx, "js", rel, name) \
            if root is None or (root == "this" and tokens[k - 3].value == "this") else []
        if not definitions:
            if named:
                found.append(walk.effect(_js_callee(tokens, match, k - 1), rel, line, depth))
            continue
        inner, safe = [], False
        if depth < _FOLLOW:
            for other, body in definitions:
                key = (other, tuple(body))
                if key in walk.open or walk.visits >= _VISITS:
                    continue
                if other != rel and _js_recognises(ctx, other, walk):
                    safe = True
                    continue
                walk.open.add(key)
                walk.visits += 1
                effects, made = _js_effects(ctx, other, tuple(body), depth + 1,
                                            (rel, tokens, match, k, span, caller), walk)
                walk.open.discard(key)
                inner += effects
                safe = safe or made
        unique = unique or safe
        if inner:
            found += inner
        elif named and not safe:
            found.append(walk.effect(_js_callee(tokens, match, k - 1), rel, line, depth))
    return found, unique


# An insert keyed on the Stripe object's id: a unique field of a Prisma model set to it

def _prisma_unique(ctx):
    """{Prisma Client accessor: unique fields}: the fields marked @id or @unique in each model of the project's
    Prisma schema files (routedata.prisma_files: one schema.prisma, or a folder of .prisma files)."""
    cached = _UNIQUE_CACHE.get(ctx)
    if cached is not None:
        return cached
    found = {}
    for rel in routedata.prisma_files(ctx):
        for model in _PRISMA_MODEL.finditer(ctx.read(rel)):
            fields = set()
            for row in model.group(2).splitlines():
                parts = row.split("//")[0].split()
                if len(parts) > 2 and not parts[0].startswith("@") and any(
                        part == "@id" or part == "@unique" or part.startswith(("@id(", "@unique("))
                        for part in parts[2:]):
                    fields.add(parts[0])
            name = model.group(1)
            found.setdefault(name[0].lower() + name[1:], set()).update(fields)
    _UNIQUE_CACHE[ctx] = found
    return found


def _js_properties(tokens, match, opener):
    """[(key, (start, end))] of an object literal whose `{` is at opener: `key: value`, and `key` alone (shorthand,
    the value the name itself). Spreads and computed keys are left out."""
    found, close = [], match.get(opener)
    k = opener + 1
    while close is not None and k < close:
        stop = jslex.scan_to_comma(tokens, k, close)
        if tokens[k].kind in ("name", "str") and k + 1 < stop and jslex.is_punct(tokens[k + 1], ":"):
            found.append((tokens[k].value, (k + 2, stop)))
        elif tokens[k].kind == "name" and k + 1 == stop:
            found.append((tokens[k].value, (k, stop)))
        k = stop + 1
    return found


def _js_arguments(tokens, match, paren):
    """[(start, end)] of the arguments of the call whose `(` is at paren."""
    found, close = [], match.get(paren)
    k = paren + 1
    while close is not None and k < close:
        stop = jslex.scan_to_comma(tokens, k, close)
        found.append((k, stop))
        k = stop + 1
    return found


def _js_unique_create(ctx, rel, tokens, match, paren, span, caller):
    """True for `<client>.<model>.create({ data: { ... } })` on a model of schema.prisma whose data sets a field
    marked @id or @unique to the id of the object the event carries: a repeat fails on the unique key instead of
    inserting again (Prisma's documentation, Handling exceptions and errors: a create with a value a @unique field
    already holds throws, code P2002), so the insert never happens twice."""
    if paren < 4 or not jslex.is_punct(tokens[paren - 2], ".", "?.") or tokens[paren - 3].kind != "name" \
            or not jslex.is_punct(tokens[paren - 4], ".", "?.") or not jslex.is_punct(tokens[paren + 1], "{"):
        return False
    keys = _prisma_unique(ctx).get(tokens[paren - 3].value)
    data = dict(_js_properties(tokens, match, paren + 1)).get("data") if keys else None
    if data is None or not jslex.is_punct(tokens[data[0]], "{"):
        return False
    return any(key in keys and _js_kind(ctx, rel, tokens, match, a, b, span, caller, 0) == "id"
               for key, (a, b) in _js_properties(tokens, match, data[0]))


def _js_declaration(tokens, match, before, span, name):
    """(key, (start, end)) of the declaration of `name` in the function `span` before index `before`: key None for
    `const name = value`, the property for `const { key: name } = value` (`{ name }` binds the key name)."""
    for k in range(before - 1, span[0] - 1, -1):
        if tokens[k].kind != "name" or tokens[k].value not in ("const", "let", "var") or k + 2 >= len(tokens):
            continue
        key, after = None, None
        if tokens[k + 1].kind == "name" and tokens[k + 1].value == name:
            after = k + 2
        elif jslex.is_punct(tokens[k + 1], "{") and (k + 1) in match:
            bound = [source for source, local in jslex.destructured(tokens, k + 1) if local == name]
            if bound:
                key, after = bound[0], match[k + 1] + 1
        if after is None:
            continue
        while after < len(tokens) and not jslex.is_punct(tokens[after], "=", ";"):
            after = match[after] + 1 if (tokens[after].value in jslex.OPEN and after in match) else after + 1
        if after < len(tokens) and jslex.is_punct(tokens[after], "="):
            return key, (after + 1, js_statement_end(tokens, match, after + 1))
        return None
    return None


def _js_kind(ctx, rel, tokens, match, a, b, span, caller, depth):
    """What tokens[a:b] hold: "object" for the object the event carries (`event.data.object`), "id" for its id
    (`event.data.object.id`, `session.id` after `const session = event.data.object as ...`, a destructured `id`),
    else None. A parameter is followed to the argument the caller passed."""
    if depth > 8:
        return None
    while a < b and tokens[a].kind == "name" and tokens[a].value == "await":
        a += 1
    for k in range(a, b):
        if tokens[k].kind == "name" and tokens[k].value in ("as", "satisfies") and events.enclosing(
                tokens, match, k) == events.enclosing(tokens, match, a):
            b = k
            break
    while b > a and jslex.is_punct(tokens[b - 1], "!"):
        b -= 1
    if a < b and jslex.is_punct(tokens[a], "(") and match.get(a) == b - 1:
        return _js_kind(ctx, rel, tokens, match, a + 1, b - 1, span, caller, depth + 1)
    seq = tokens[a:b]
    if len(seq) == 5 and seq[0].value in EVENT_NAMES and [t.value for t in seq[1:]] == [".", "data", ".", "object"]:
        return "object"
    if len(seq) >= 3 and seq[-1].value == "id" and jslex.is_punct(seq[-2], ".", "?."):
        return "id" if _js_kind(ctx, rel, tokens, match, a, b - 2, span, caller, depth + 1) == "object" else None
    if len(seq) != 1 or seq[0].kind != "name":
        return None
    declared = _js_declaration(tokens, match, a, span, seq[0].value)
    if declared is not None:
        key, (start, end) = declared
        held = _js_kind(ctx, rel, tokens, match, start, end, span, caller, depth + 1)
        if key is None:
            return held
        return "id" if key == "id" and held == "object" else None
    return _js_argument_kind(ctx, rel, tokens, match, span, caller, seq[0].value, depth)


def _js_argument_kind(ctx, rel, tokens, match, span, caller, name, depth):
    """_js_kind of what the caller passed for the parameter `name` of the function `span`: by position, or as a
    property of an object passed to a destructured parameter (`({ id }) => ...` called with `{ id: sub.id }`)."""
    params = routedata._js_params(tokens, match, span) if caller is not None else None
    if params is None:
        return None
    caller_rel, caller_tokens, caller_match, paren, caller_span, outer = caller
    arguments = _js_arguments(caller_tokens, caller_match, paren)
    position, k = 0, params[0]
    while k < params[1]:
        stop = jslex.scan_to_comma(tokens, k, params[1])
        if tokens[k].kind == "name" and tokens[k].value == name and position < len(arguments):
            a, b = arguments[position]
            return _js_kind(ctx, caller_rel, caller_tokens, caller_match, a, b, caller_span, outer, depth + 1)
        if jslex.is_punct(tokens[k], "{") and k in match and position < len(arguments):
            bound = [source for source, local in jslex.destructured(tokens, k) if local == name]
            a, _b = arguments[position]
            if bound and jslex.is_punct(caller_tokens[a], "{"):
                value = dict(_js_properties(caller_tokens, caller_match, a)).get(bound[0])
                return _js_kind(ctx, caller_rel, caller_tokens, caller_match, value[0], value[1], caller_span, outer,
                                depth + 1) if value else None
        position += 1
        k = stop + 1
    return None


# Python: the handler's own function and what it calls

def _py_handler_effect(ctx, rel, tree, handler):
    """{"read", "event", "effect"} for a Python handler, as _js_handler_effect: the outermost function holding each
    compared event type is the handler's own code (the whole module when none does)."""
    parents = events.py_parents(tree)
    functions = []
    for node in handler[1]:
        outermost, current = None, node
        while id(current) in parents:
            current = parents[id(current)]
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                outermost = current
        if outermost is not None and all(outermost is not other for other in functions):
            functions.append(outermost)
    roots = functions or [tree]
    walk = _Walk([set(events.words(node.value)) for node in handler[1]])
    found = []
    for root in roots:
        found += _py_effects(ctx, rel, root, 0, walk)[0]
    effect = _pick(found)
    if effect is None:
        return None
    inside = [node for node in handler[1] if any(node is item for root in roots for item in ast.walk(root))]
    reads = [events.py_reads_request(root) for root in roots]
    return {"read": next((line for line in reads if line), handler[0]),
            "event": (inside or handler[1])[0].lineno, "effect": effect}


def _py_recognises(ctx, rel, walk):
    if rel not in walk.recognised:
        tree = ctx.py_ast(rel)
        walk.recognised[rel] = tree is not None and (_py_records(tree) or _py_dedups(tree))
    return walk.recognised[rel]


def _py_effects(ctx, rel, root, depth, walk):
    """([Effect], False): the calls with a repeating effect in root and in the functions of the project it calls, as
    _js_effects; a method called on self or cls is followed into the module's functions of that name."""
    found = []
    calls = sorted((item for item in ast.walk(root) if isinstance(item, ast.Call)),
                   key=lambda item: (item.lineno, item.col_offset))
    for call in calls:
        func = call.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if not name:
            continue
        named = repeating(name) and not walk.dispatch(name)
        if isinstance(func, ast.Name):
            definitions = routedata._own_definitions(ctx, "py", rel, name)
        elif isinstance(func.value, ast.Name) and func.value.id in ("self", "cls"):
            definitions = [(rel, node) for node in events.py_functions(ctx.py_ast(rel)).get(name, ())]
        else:
            definitions = []
        if not definitions:
            if named:
                found.append(walk.effect(_py_callee(func), rel, call.lineno, depth))
            continue
        inner, safe = [], False
        if depth < _FOLLOW:
            for other, body in definitions:
                key = (other, body.lineno)
                if key in walk.open or walk.visits >= _VISITS:
                    continue
                if other != rel and _py_recognises(ctx, other, walk):
                    safe = True
                    continue
                walk.open.add(key)
                walk.visits += 1
                inner += _py_effects(ctx, other, body, depth + 1, walk)[0]
                walk.open.discard(key)
        if inner:
            found += inner
        elif named and not safe:
            found.append(walk.effect(_py_callee(func), rel, call.lineno, depth))
    return found, False


def _py_callee(func):
    """The callee as written, calls in it shortened: stripe.Customer.create, mail.send."""
    parts = []
    while isinstance(func, (ast.Attribute, ast.Call, ast.Subscript)):
        if isinstance(func, ast.Attribute):
            parts.append(func.attr)
        else:
            parts.append("(...)" if isinstance(func, ast.Call) else "[...]")
        func = func.func if isinstance(func, ast.Call) else func.value
    parts.append(getattr(func, "id", "..."))
    return ".".join(reversed(parts)).replace(".(...)", "(...)").replace(".[...]", "[...]")
