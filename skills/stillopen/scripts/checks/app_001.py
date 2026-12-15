"""APP-001: once-only and quota state kept in one server process while several run.

Module-level mutable state in a Python or Express server (a dict, set, list, defaultdict,
Counter, deque or cachetools cache; a JavaScript Map, Set, object or array) that a route
of the same file changes and decides on, directly or in a function of the file it calls:
- a once-only check: a membership test (`if event_id in processed`, `seen.has(id)`);
- a quota: a comparison with a number (`if usage[user] >= LIMIT`, `count.get(k) > 3`).
A memo cache that returns what it stored is left alone, and so are, read narrowly, a
list read from it cut to a length (if len(items) > limit: items = items[:limit]), a
timed cache (time compared, the branch only returns a value read from the state), a
warning kept from repeating, and in Python a once-only test whose only later write the
database ignores when repeated. Anything more stays a decision. It is reported when a setting for
the same app runs several workers (read as in AB-002: gunicorn, uvicorn and hypercorn
workers, pm2 instances, cluster.fork). Next.js is left out: whether serverless instances
share memory is not settled.
"""
import ast
import re

from checks import ab_002
from lib import events, finding, handlers, jslex, trace

CHECK_ID = "APP-001"
_PY_CONTAINERS = frozenset(("dict", "set", "list", "defaultdict", "OrderedDict", "Counter", "deque", "TTLCache",
                            "LRUCache", "LFUCache", "TLRUCache", "Cache", "WeakValueDictionary"))
_PY_MUTATE = frozenset(("add", "append", "appendleft", "update", "setdefault", "pop", "popitem", "discard", "remove",
                        "clear", "extend", "insert"))
_JS_MUTATE = frozenset(("set", "add", "push", "delete", "unshift", "splice", "clear"))
_PLAIN = {
    "quota": dict(headline="Your usage limits count separately in each server worker",
                  risk="The counter lives in one worker's memory, so with several workers each keeps its own count: a "
                       "limit of 3 becomes 3 per worker, and a restart clears it."),
    "once": dict(headline="Actions meant to happen once can happen once per server worker",
                 risk="The record of what was already done lives in one worker's memory, so another worker does it "
                      "again, and a restart forgets everything."),
}
_IMPACT = {"quota": "The real limit is the one set times the number of workers, and a restart resets it",
           "once": "A repeated request that lands on another worker is handled again"}


def run(ctx, spec):
    workers = ab_002._worker_settings(ctx)
    if not workers:
        return finding.from_findings(CHECK_ID, [], spec["passed_note"])
    findings = []
    routes = handlers.handlers(ctx)
    for state in _py_states(ctx, routes) + _js_states(ctx, routes):
        setting = ab_002._workers_for(workers, dict(file=state["file"], language=state["language"]))
        if setting is None:
            continue
        here = ctx.location(state["file"], state["line"])
        findings.append(finding.make_finding(
            spec, [here], "code", key="%s:%s" % (state["file"], state["name"]),
            actually="%s in %s is kept in one process's memory and decides %s, while %s." % (
                state["name"], state["file"], "a limit" if state["kind"] == "quota" else "what was already done",
                setting["text"]),
            trace_steps=[trace.step("flaw", "%s is kept in this process's memory" % state["name"], here),
                         trace.step("flaw", "%s decides on it" % state["route"],
                                    ctx.location(state["file"], state["use"])),
                         trace.step("setting", "%s (%s)" % (setting["text"], setting["file"]),
                                    ctx.location(setting["file"], setting["line"])),
                         trace.step("impact", _IMPACT[state["kind"]])],
            **_PLAIN[state["kind"]]))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


# Python

def _py_container(value):
    if isinstance(value, (ast.Dict, ast.Set, ast.List)):
        return True
    return isinstance(value, ast.Call) and handlers._name(value) in _PY_CONTAINERS


def _py_states(ctx, routes):
    found = []
    by_file = {}
    for route in routes:
        if route.language == "py":
            by_file.setdefault(route.file, []).append(route)
    for rel, file_routes in by_file.items():
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        containers = {}
        for node in tree.body:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target] \
                if isinstance(node, ast.AnnAssign) and node.value is not None else []
            value = getattr(node, "value", None)
            for target in targets:
                if isinstance(target, ast.Name) and _py_container(value):
                    containers[target.id] = node.lineno
        if not containers:
            continue
        functions = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        for name, line in containers.items():
            for route in file_routes:
                bodies = [route.body] + [functions[c] for c in events.py_calls([route.body]) if c in functions]
                bodies = [body for body in bodies if not _py_shadows(body, name)]
                mutated = any(_py_mutates(body, name) for body in bodies)
                use = next((u for u in (_py_decides(body, name) for body in bodies) if u), None)
                if mutated and use:
                    found.append(dict(file=rel, line=line, name=name, language="py", kind=use[0], use=use[1],
                                      route="%s %s" % (route.method, route.path)))
                    break
    return found


def _is_name(node, name):
    return isinstance(node, ast.Name) and node.id == name


def _py_shadows(function, name):
    """True when the function has its own local of that name (an argument or an assignment)."""
    if any(arg.arg == name for arg in function.args.args + function.args.kwonlyargs):
        return True
    for node in ast.walk(function):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return False
    return any(isinstance(node, ast.Assign) and any(_is_name(t, name) for t in node.targets)
               for node in ast.walk(function))


def _py_mutates(body, name):
    for node in ast.walk(body):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and _is_name(node.func.value, name) \
                and node.func.attr in _PY_MUTATE:
            return True
        targets = node.targets if isinstance(node, (ast.Assign, ast.Delete)) else [node.target] \
            if isinstance(node, ast.AugAssign) else []
        if any(isinstance(t, ast.Subscript) and _is_name(t.value, name) for t in targets):
            return True
    return False


def _uses(node, names):
    return any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(node))


def _aliases(body, name):
    """The state's name and the locals read from it: used = _usage[user_id], tries = _attempts.setdefault(ip, [])."""
    names = {name}
    for node in ast.walk(body):
        if isinstance(node, ast.Assign) and _uses(node.value, {name}) and not isinstance(node.value, ast.Call):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute) \
                and _is_name(node.value.func.value, name) and node.value.func.attr in ("get", "setdefault"):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return names


def _py_decides(body, name):
    """("once" or "quota", line) for a decision on the state, else None.

    Not decisions, each read narrowly so a real limit is never mistaken for one:
    - a cache: the branch reads or fills the same state, or a size cap clears it;
    - a list read from the state cut to a length: the branch only slices locals taken from it;
    - a timed cache: time is compared, and the branch is only `return` of a value read from the state;
    - a warning kept from repeating: the branch only marks the state and logs, with no else;
    - a once-only test after which the only write is one the database ignores when repeated."""
    names = _aliases(body, name)
    for node in ast.walk(body):
        if isinstance(node, (ast.If, ast.While, ast.Assert, ast.IfExp)):
            test = node.test
        elif isinstance(node, ast.Return) and node.value is not None:
            test = node.value
        else:
            continue
        for compare in [n for n in ast.walk(test) if isinstance(n, ast.Compare)]:
            sides = [compare.left] + compare.comparators
            if any(isinstance(op, (ast.In, ast.NotIn)) for op in compare.ops) and any(
                    _is_name(side, name) for side in compare.comparators):
                if isinstance(node, ast.If) and (_caches(node, name) or _logs_only(node, name)):
                    continue
                if _repeat_safe(body, name, node.lineno):
                    continue
                return "once", node.lineno
            if any(isinstance(op, (ast.Gt, ast.GtE, ast.Lt, ast.LtE)) for op in compare.ops) \
                    and any(_uses(side, names) for side in sides):
                if isinstance(node, ast.If) and (_evicts(node, name) or _trims(node, compare, names - {name})):
                    continue
                if _fresh(node, compare, names, body):
                    continue
                return "quota", node.lineno
    return None


_CLOCKS = frozenset(("time", "monotonic", "perf_counter", "time_ns", "monotonic_ns", "now", "utcnow", "today",
                     "timestamp"))
# A whole name that reads as a time: now, ts, expires, ttl, max_age, or one ending _at, _ts, _ttl, _time, _expires.
# Whole names only, so throttle, one_time_codes, min_age or at_risk never count.
_TIME_NAME = re.compile(r"(?i)^_*(?:now|ts|t0|stamp|timestamp|expires|expiry|expiration|deadline|ttl|max_age|until"
                        r"|[a-z0-9_]*_(?:at|ts|ttl|time|expires|expiry|deadline|until)"
                        r"|(?:ttl|expires|expiry)_[a-z0-9_]+)$")
_TIME_KEYS = frozenset(("expires", "expires_at", "expiry", "ts", "at", "time", "timestamp", "stamp", "t", "fetched_at",
                        "updated_at", "created_at", "cached_at", "loaded_at", "saved_at"))
_LOG_METHODS = frozenset(("debug", "info", "warning", "warn", "error", "exception", "critical", "log",
                          "capture_message"))
_LOG_NAMES = frozenset(("logger", "log", "logging", "_logger", "_log", "LOGGER", "LOG", "warnings", "sentry_sdk"))
_WORK = re.compile(r"(?i)grant|give|credit|charge|refund|pay|redeem|apply|create|insert|update|delete|send|save|write"
                   r"|issue|award|unlock|activate|enroll|ship|transfer|^add")
_PURE = frozenset(("len", "type", "str", "int", "float", "bool", "repr", "isinstance", "min", "max", "sorted", "list",
                   "dict", "tuple", "set", "isoformat", "strftime", "format", "lower", "upper", "strip", "get"))
_SQL_SAFE = re.compile(r"(?is)\bon\s+conflict\b.*\bdo\s+nothing\b|\binsert\s+or\s+ignore\b")
_SQL_WRITE = re.compile(r"(?i)\b(?:insert|update|delete|merge|replace|upsert)\b")


def _timed(compare):
    """True when the comparison itself involves time: a clock call, a time-named operand, or a time key."""
    for node in ast.walk(compare):
        if isinstance(node, ast.Call):
            callee = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if callee in _CLOCKS:
                return True
        elif isinstance(node, ast.Name) and _TIME_NAME.match(node.id):
            return True
        elif isinstance(node, ast.Attribute) and _TIME_NAME.match(node.attr):
            return True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.lower() in _TIME_KEYS:
            return True
    return False


def _read(expr, names):
    """True when the expression only reads the state or a local taken from it: hit[1], cached["data"], (a[k], a[j])."""
    if isinstance(expr, ast.Name):
        return expr.id in names
    if isinstance(expr, ast.Subscript):
        return isinstance(expr.slice, (ast.Constant, ast.Name)) and _read(expr.value, names)
    if isinstance(expr, ast.Attribute):
        return _read(expr.value, names)
    if isinstance(expr, ast.Tuple):
        return bool(expr.elts) and all(_read(item, names) for item in expr.elts)
    return False


def _fresh(node, compare, names, body):
    """A timed cache, with no else: time is compared, and either the branch is only `return` of a value read from the
    state, or it only refills the state (no work in the refill) and the very next statement returns a read of it.
    Anything more (other writes, work, an else, an answer built from the value) is treated as a decision."""
    if not _timed(compare):
        return False
    if isinstance(node, ast.If):
        if node.orelse or not node.body:
            return False
        if len(node.body) == 1 and isinstance(node.body[0], ast.Return) and node.body[0].value is not None:
            return _read(node.body[0].value, names)
        if all(_refills(statement, names) for statement in node.body):
            after = _next_statement(body, node)
            return isinstance(after, ast.Return) and after.value is not None and _read(after.value, names)
        return False
    if isinstance(node, ast.IfExp):
        return _read(node.body, names) and isinstance(node.orelse, ast.Constant) and node.orelse.value is None
    return False


def _no_work(node):
    """True when the expression awaits nothing and calls nothing named like work (send, grant, charge and the like)."""
    for inner in ast.walk(node):
        if isinstance(inner, ast.Await):
            return False
        if isinstance(inner, ast.Call):
            chain = _chain(inner.func)
            if chain and _WORK.search(chain[-1]):
                return False
    return True


def _refills(statement, names):
    """A statement that only stores a freshly built value in the state or a local taken from it."""
    if isinstance(statement, ast.Assign):
        for target in statement.targets:
            base = target
            while isinstance(base, ast.Subscript):
                base = base.value
            if not (isinstance(base, ast.Name) and base.id in names):
                return False
        return _no_work(statement.value)
    if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
        func = statement.value.func
        return isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in names \
            and func.attr == "update" and all(_no_work(argument) for argument in statement.value.args
                                              + [keyword.value for keyword in statement.value.keywords])
    return False


def _next_statement(body, node):
    """The statement right after node in the block that holds it, else None."""
    for holder in ast.walk(body):
        for field in ("body", "orelse", "finalbody"):
            block = getattr(holder, field, None)
            if isinstance(block, list) and node in block:
                index = block.index(node)
                return block[index + 1] if index + 1 < len(block) else None
    return None


def _chain(func):
    """The names along a call's chain: ["logging", "getLogger", "warning"] for logging.getLogger("x").warning."""
    parts = []
    node = func
    while isinstance(node, (ast.Attribute, ast.Call)):
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        else:
            node = node.func
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return list(reversed(parts))


def _log_call(call):
    """A logging call (logger.warning, logging.getLogger(x).info, app.logger.error, print, warnings.warn) whose
    arguments do no work of their own."""
    if isinstance(call.func, ast.Name):
        if call.func.id != "print":
            return False
    else:
        parts = _chain(call.func)
        if not (isinstance(call.func, ast.Attribute) and call.func.attr in _LOG_METHODS
                and any(part in _LOG_NAMES for part in parts[:-1])):
            return False
    for argument in call.args + [keyword.value for keyword in call.keywords]:
        for node in ast.walk(argument):
            if isinstance(node, ast.Await):
                return False
            if isinstance(node, ast.Call) and _WORK.search(_chain(node.func)[-1] if _chain(node.func) else ""):
                return False
    return True


def _logs_only(node, name):
    """True when the branch only marks the state and logs, and there is no else: a warning kept from repeating."""
    if node.orelse or not node.body:
        return False
    for statement in node.body:
        if isinstance(statement, ast.Pass):
            continue
        if isinstance(statement, ast.Assign) and all(isinstance(t, ast.Subscript) and _is_name(t.value, name)
                                                     for t in statement.targets) \
                and isinstance(statement.value, ast.Constant):
            continue
        if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
            call = statement.value
            if isinstance(call.func, ast.Attribute) and _is_name(call.func.value, name) \
                    and call.func.attr in ("add", "append", "update", "setdefault") \
                    and not any(isinstance(n, ast.Call) for a in call.args for n in ast.walk(a)):
                continue
            if _log_call(call):
                continue
        return False
    return True


def _sql(argument):
    """The SQL text of an execute() argument: a string, or text("..."); None when it cannot be read."""
    if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
        return argument.value
    if isinstance(argument, ast.Call) and getattr(argument.func, "id", getattr(argument.func, "attr", "")) == "text" \
            and argument.args and isinstance(argument.args[0], ast.Constant) \
            and isinstance(argument.args[0].value, str):
        return argument.args[0].value
    return None


def _repeat_safe(body, name, after):
    """True when, from the once-only test on, the function's only write is one the database ignores when repeated (an
    upsert with ignore_duplicates=True, or SQL with ON CONFLICT ... DO NOTHING or INSERT OR IGNORE) and every other
    call is the state's own, logging, a query builder step or a plain builtin. Any other call may do real work, so the
    test stays a once-only decision."""
    safe = False
    for node in ast.walk(body):
        if not isinstance(node, ast.Call) or getattr(node, "lineno", 0) < after:
            continue
        func = node.func
        attr = func.attr if isinstance(func, ast.Attribute) else None
        if attr is not None and _is_name(func.value, name):
            continue
        if _log_call(node) or (attr or getattr(func, "id", None)) in _PURE:
            continue
        if attr == "upsert":
            if any(k.arg == "ignore_duplicates" and isinstance(k.value, ast.Constant) and k.value.value is True
                   for k in node.keywords):
                safe = True
                continue
            return False
        if attr in ("execute", "executemany"):
            if not node.args and not node.keywords:
                continue  # the end of a query builder chain
            sql = _sql(node.args[0]) if node.args else None
            if sql is None:
                return False
            if _SQL_SAFE.search(sql):
                safe = True
            elif _SQL_WRITE.search(sql):
                return False
            continue
        if attr in ("table", "from_", "schema") or getattr(func, "id", None) == "text":
            continue
        return False
    return safe


def _caches(node, name):
    """True for a cache: the branch reads or fills the same state (return cache[key], cache[key] = value)."""
    for statement in node.body + node.orelse:
        for n in ast.walk(statement):
            if isinstance(n, ast.Subscript) and _is_name(n.value, name):
                return True
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and _is_name(n.func.value, name) \
                    and n.func.attr in ("get", "setdefault"):
                return True
    return False


def _trims(node, compare, local):
    """True for a list read from the state cut to a length, with no else: if len(items) > limit: items =
    items[:limit]. The comparison is the length of a local taken from the state, and the branch only slices locals
    (an assignment of a slice of one, or del of a slice of one): nothing is refused or counted."""
    if node.orelse or not node.body or not any(
            isinstance(side, ast.Call) and getattr(side.func, "id", "") == "len" and len(side.args) == 1
            and isinstance(side.args[0], ast.Name) and side.args[0].id in local
            for side in [compare.left] + compare.comparators):
        return False

    def sliced(expr):
        return isinstance(expr, ast.Subscript) and isinstance(expr.slice, ast.Slice) \
            and isinstance(expr.value, ast.Name) and expr.value.id in local

    for statement in node.body:
        if isinstance(statement, ast.Assign) and all(isinstance(t, ast.Name) and t.id in local
                                                     for t in statement.targets) and sliced(statement.value):
            continue
        if isinstance(statement, ast.Delete) and all(sliced(t) for t in statement.targets):
            continue
        return False
    return True


def _evicts(node, name):
    """True for a size cap: if len(cache) > MAX: cache.clear()."""
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and _is_name(n.func.value, name)
               and n.func.attr in ("clear", "popitem", "pop", "popleft") for statement in node.body
               for n in ast.walk(statement))


# JavaScript (Express)

def _js_states(ctx, routes):
    found = []
    by_file = {}
    for route in routes:
        if route.framework == "express":
            by_file.setdefault(route.source, []).append(route)
    for rel, file_routes in by_file.items():
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
        containers = _js_containers(tokens)
        if not containers:
            continue
        functions = events.js_functions(tokens)
        for name, line in containers.items():
            for route in file_routes:
                bodies = [route.body] + [body for called in set(events.js_calls(tokens, *route.body))
                                         for body in functions.get(called, ())]
                bodies = [body for body in bodies if not _js_shadows(tokens, body, name)]
                if not any(_js_mutates(tokens, start, end, name) for start, end in bodies):
                    continue
                use = next((u for u in (_js_decides(tokens, match, start, end, name) for start, end in bodies) if u),
                           None)
                if use:
                    found.append(dict(file=rel, line=line, name=name, language="js", kind=use[0], use=use[1],
                                      route="%s %s" % (route.method, route.path)))
                    break
    return found


def _js_containers(tokens):
    """{name: line} for top-level `const x = new Map()`, `new Set()`, `{}` or `[]`, a type annotation allowed."""
    found = {}
    depth = 0
    for i, token in enumerate(tokens):
        if token.kind == "punct" and token.value in ("{", "(", "["):
            depth += 1
        elif token.kind == "punct" and token.value in ("}", ")", "]"):
            depth -= 1
        if depth or token.value not in ("const", "let", "var") or i + 4 >= len(tokens):
            continue
        name = tokens[i + 1]
        if name.kind != "name":
            continue
        eq = i + 2
        if jslex.is_punct(tokens[eq], ":"):
            while eq < len(tokens) and not jslex.is_punct(tokens[eq], "=", ";") and eq < i + 30:
                eq += 1
        if eq + 2 >= len(tokens) or not jslex.is_punct(tokens[eq], "="):
            continue
        value = tokens[eq + 1]
        if value.value == "new" and tokens[eq + 2].value in ("Map", "Set", "WeakMap"):
            found[name.value] = name.line
        elif jslex.is_punct(value, "{", "[") and jslex.is_punct(tokens[eq + 2], "}", "]"):
            found[name.value] = name.line
    return found


def _js_shadows(tokens, body, name):
    start, end = body
    return any(tokens[k].value in ("const", "let", "var") and tokens[k + 1].value == name
               for k in range(start, min(end, len(tokens)) - 1))


def _js_mutates(tokens, start, end, name):
    for k in range(start, min(end, len(tokens)) - 3):
        if tokens[k].kind != "name" or tokens[k].value != name or (k and jslex.is_punct(tokens[k - 1], ".")):
            continue
        if jslex.is_punct(tokens[k + 1], ".") and tokens[k + 2].value in _JS_MUTATE and jslex.is_punct(tokens[k + 3], "("):
            return True
        if jslex.is_punct(tokens[k + 1], "["):
            close = jslex.matching(tokens, k + 1)
            if close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], "=", "+=", "-=", "++", "--"):
                return True
        if k and tokens[k - 1].value == "delete":
            return True
    return False


def _js_value_end(tokens, k):
    """The index after a read of the state at tokens[k]: name, name[...], name.get(...), name.size, and `|| 0`."""
    j = k + 1
    if j < len(tokens) and jslex.is_punct(tokens[j], "["):
        j = jslex.matching(tokens, j) + 1
    elif j + 1 < len(tokens) and jslex.is_punct(tokens[j], ".") and tokens[j + 1].value in ("get", "size", "length"):
        j += 2
        if j < len(tokens) and jslex.is_punct(tokens[j], "("):
            j = jslex.matching(tokens, j) + 1
    if j + 1 < len(tokens) and jslex.is_punct(tokens[j], "||", "??") and tokens[j + 1].kind == "num":
        j += 2
    if j < len(tokens) and jslex.is_punct(tokens[j], ")") and k and jslex.is_punct(tokens[k - 1], "("):
        j += 1
    return j


def _js_decides(tokens, match, start, end, name):
    aliases = set()
    for k in range(start, min(end, len(tokens)) - 3):
        token = tokens[k]
        if token.kind != "name" or (k and jslex.is_punct(tokens[k - 1], ".")):
            continue
        names = aliases | {name}
        if token.value in aliases:
            if jslex.is_punct(tokens[k + 1], ">", ">=", "<", "<=") or jslex.is_punct(tokens[k - 1], ">", ">=", "<", "<="):
                if _js_fresh(tokens, match, k, names):
                    continue
                return "quota", token.line
            continue
        if token.value != name:
            continue
        if jslex.is_punct(tokens[k + 1], ".") and tokens[k + 2].value in ("has", "includes") \
                and jslex.is_punct(tokens[k + 3], "("):
            if _js_cache_branch(tokens, match, k, name) or _js_logs_only(tokens, match, k, name):
                continue
            return "once", token.line
        j = _js_value_end(tokens, k)
        if j < len(tokens) and jslex.is_punct(tokens[j], ">", ">=", "<", "<="):
            if _js_cache_branch(tokens, match, k, name) or _js_fresh(tokens, match, k, names):
                continue
            return "quota", token.line
        if k >= 1 and jslex.is_punct(tokens[k - 1], ">", ">=", "<", "<="):
            if _js_fresh(tokens, match, k, names):
                continue
            return "quota", token.line
        if k >= 4 and jslex.is_punct(tokens[k - 1], "=") and tokens[k - 2].kind == "name" \
                and tokens[k - 3].value in ("const", "let", "var"):
            aliases.add(tokens[k - 2].value)
    return None


def _js_if(tokens, match, k):
    """(condition start, condition end, branch start, branch end) of the if whose condition holds tokens[k]."""
    j = k
    while True:
        j = events.enclosing(tokens, match, j)
        if j is None:
            return None
        if jslex.is_punct(tokens[j], "(") and j > 0 and tokens[j - 1].value == "if" and j in match:
            break
    branch_start = match[j] + 1
    return j, match[j], branch_start, events.statement_end(tokens, match, branch_start)


def _js_cache_branch(tokens, match, k, name):
    """True when the if around tokens[k] reads, fills or clears the same state in its branch: a cache."""
    found = _js_if(tokens, match, k)
    if found is None:
        return False
    _cond_start, _cond_end, branch_start, branch_end = found
    for m in range(branch_start, min(branch_end, len(tokens)) - 2):
        if tokens[m].value == name and jslex.is_punct(tokens[m + 1], ".") \
                and tokens[m + 2].value in ("get", "set", "clear", "delete"):
            return True
        if tokens[m].value == name and jslex.is_punct(tokens[m + 1], "["):
            return True
    return False


_JS_BOUNDARY = frozenset(("&&", "||", "??", "?", ":", ",", "!"))


def _js_comparison(tokens, match, k, low, high):
    """(start, end) of the comparison that holds tokens[k], within the condition tokens[low:high]."""
    start = k
    while start - 1 > low:
        before = tokens[start - 1]
        if before.kind == "punct" and before.value in jslex.CLOSE and start - 1 in match:
            start = match[start - 1]
            continue
        if before.kind == "punct" and (before.value in _JS_BOUNDARY or before.value in jslex.OPEN):
            break
        start -= 1
    end = k
    while end + 1 < high:
        after = tokens[end + 1]
        if after.kind == "punct" and after.value in jslex.OPEN and end + 1 in match:
            end = match[end + 1]
            continue
        if after.kind == "punct" and (after.value in _JS_BOUNDARY or after.value in jslex.CLOSE):
            break
        end += 1
    return start, end + 1


def _js_timed(tokens, start, end):
    for m in range(start, end):
        token = tokens[m]
        if token.kind == "name" and token.value in ("Date", "performance") and m + 2 < len(tokens) \
                and jslex.is_punct(tokens[m + 1], ".") and tokens[m + 2].value == "now":
            return True
        if token.kind == "name" and (token.value == "getTime" or _TIME_NAME.match(token.value)):
            return True
        if token.kind == "str" and token.value.lower() in _TIME_KEYS:
            return True
    return False


def _js_read_end(tokens, match, m, end, names):
    """The index after a plain read of the state at tokens[m] (name, .prop, ?.prop, [key], .get(key)), else None."""
    if m >= end or tokens[m].kind != "name" or tokens[m].value not in names:
        return None
    m += 1
    while m < end:
        if jslex.is_punct(tokens[m], ".", "?.") and m + 1 < end and tokens[m + 1].kind == "name":
            m += 2
            if tokens[m - 1].value == "get" and m < end and jslex.is_punct(tokens[m], "(") and m in match:
                m = match[m] + 1
        elif jslex.is_punct(tokens[m], "[") and m in match:
            m = match[m] + 1
        else:
            break
    return m


def _js_fresh(tokens, match, k, names):
    """A timed cache: the comparison holding the state involves time (Date.now(), performance.now(), a time name), and
    the branch is only `return <read>` or `return res.json(<read>)` of the state, with no else."""
    found = _js_if(tokens, match, k)
    if found is None:
        return False
    cond_start, cond_end, start, end = found
    if not _js_timed(tokens, *_js_comparison(tokens, match, k, cond_start, cond_end)):
        return False
    if end < len(tokens) and tokens[end].value == "else":
        return False
    if start < len(tokens) and jslex.is_punct(tokens[start], "{"):
        start, end = start + 1, end - 1
    if start >= end or tokens[start].value != "return":
        return False
    m = start + 1
    wrapped = m + 4 < end and tokens[m].value == "res" and jslex.is_punct(tokens[m + 1], ".") \
        and tokens[m + 2].value in ("json", "send") and jslex.is_punct(tokens[m + 3], "(")
    if wrapped:
        m += 4
    after = _js_read_end(tokens, match, m, end, names)
    if after is None:
        return False
    if wrapped:
        if after >= end or not jslex.is_punct(tokens[after], ")"):
            return False
        after += 1
    while after < end and jslex.is_punct(tokens[after], ";"):
        after += 1
    return after == end


_JS_LOG_NAMES = frozenset(("console", "logger", "log", "_logger", "LOGGER"))
_JS_LOG_METHODS = frozenset(("log", "info", "warn", "warning", "error", "debug", "trace"))


def _js_call_end(tokens, match, m, end):
    """The index after a call statement starting at tokens[m] (a.b.c(...)), else None."""
    while m < end and tokens[m].kind == "name":
        if m + 1 < end and jslex.is_punct(tokens[m + 1], "."):
            m += 2
            continue
        if m + 1 < end and jslex.is_punct(tokens[m + 1], "(") and m + 1 in match:
            return match[m + 1] + 1
        return None
    return None


def _js_logs_only(tokens, match, k, name):
    """True when the if around tokens[k] only marks the state (state.add(x), state.set(x, v)) and logs (console.warn,
    logger.info, req.log.warn), with no else: a warning kept from repeating."""
    found = _js_if(tokens, match, k)
    if found is None:
        return False
    _cond_start, _cond_end, start, end = found
    if end < len(tokens) and tokens[end].value == "else":
        return False
    if start < len(tokens) and jslex.is_punct(tokens[start], "{"):
        start, end = start + 1, end - 1
    m = start
    while m < min(end, len(tokens)):
        if jslex.is_punct(tokens[m], ";"):
            m += 1
            continue
        call_end = _js_call_end(tokens, match, m, end)
        if call_end is None:
            return False
        chain = [tokens[i].value for i in range(m, call_end) if tokens[i].kind == "name" and
                 (i == m or jslex.is_punct(tokens[i - 1], "."))]
        open_paren = next(i for i in range(m, call_end) if jslex.is_punct(tokens[i], "("))
        marks = chain[:1] == [name] and len(chain) == 2 and chain[1] in ("add", "set")
        logs = len(chain) >= 2 and chain[-1] in _JS_LOG_METHODS and any(part in _JS_LOG_NAMES for part in chain[:-1])
        if not (marks or logs):
            return False
        for i in range(open_paren + 1, call_end - 1):
            if tokens[i].value == "await" or (tokens[i].kind == "name" and i + 1 < call_end
                                              and jslex.is_punct(tokens[i + 1], "(") and _WORK.search(tokens[i].value)):
                return False
            if marks and tokens[i].kind == "name" and i + 1 < call_end and jslex.is_punct(tokens[i + 1], "("):
                return False
        m = call_end
        if m < end and not jslex.is_punct(tokens[m], ";") and tokens[m].line == tokens[m - 1].line:
            return False
    return True
