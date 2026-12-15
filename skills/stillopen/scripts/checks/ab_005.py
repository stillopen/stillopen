"""AB-005: blocking calls inside async request handlers, and page sizes with no upper bound.

FastAPI runs a plain `def` path operation in a thread pool, but an `async def` one runs
on the event loop, so a call that blocks inside it holds every other request. Reported:
an `async def` route that makes a blocking call without `await`, calls a plain function
of the project that does, or awaits an async function of the project that does. Blocking
calls are requests and module-level httpx functions, httpx.Client,
urllib.request.urlopen, time.sleep, subprocess.run/call/check_call/check_output,
smtplib.SMTP, psycopg2.connect, Stripe resource calls (stripe.Customer.create and the
like), and a Supabase query (.table/.from_/.rpc ... .execute()) without `await`, which is
the sync client. A call is named through the module's imports (import requests as rq,
from time import sleep). Calls inside nested functions and lambdas (such as those handed
to run_in_threadpool) are left alone; calls handed to asyncio.gather, create_task,
ensure_future, wait_for or shield count as awaited, and the project's coroutines among
them are followed. Functions are found in the route's own module or the module it imports
them from.

Also reported: a route parameter named like a page size (limit, page_size, per_page,
size, take, count, top, max_results) typed int (conint, PositiveInt, NonNegativeInt,
StrictInt) with no `le` or `lt` (nor annotated_types' Le or Lt), and not capped in the code
(`min(limit, 100)`, or a comparison that raises or returns), whose value reaches a SQL
LIMIT (in a string that also says SELECT or FROM, not in a log or print call or a
docstring), a .limit(), .fetchmany() or
.paginate() call, or islice(), in the route or one step into a project function it is
passed to. A Supabase query is left alone: the Data API returns at most 1,000 rows by
default (max_rows).
"""
import ast
import posixpath
import re
import weakref

from lib import events, finding, handlers, trace

CHECK_ID = "AB-005"
_HTTP_VERBS = frozenset(("get", "post", "put", "patch", "delete", "head", "options", "request", "stream"))
_STRIPE_METHODS = frozenset(("create", "retrieve", "modify", "list", "delete", "cancel", "confirm", "capture",
                             "search", "update", "pay", "finalize_invoice", "void_invoice", "upcoming"))
_SUPABASE = frozenset(("table", "from_", "rpc"))
_TASK_CALLS = frozenset(("gather", "create_task", "ensure_future", "wait_for", "shield", "run_coroutine_threadsafe"))
_PAGE_NAMES = frozenset(("limit", "pagesize", "perpage", "size", "take", "count", "top", "maxresults"))
_LIMIT_CALLS = frozenset(("limit", "fetchmany", "paginate", "islice"))
_INT_TYPES = frozenset(("int", "conint", "PositiveInt", "NonNegativeInt", "StrictInt"))
_LOG_CALLS = frozenset(("debug", "info", "warning", "warn", "error", "exception", "critical", "log", "print"))
_SQL_LIMIT = re.compile(r"(?is)\b(?:select|from)\b.*\blimit\b")
_BLOCKING = dict(
    headline="One slow request can stall every other request to this server",
    risk="This async route makes a call that blocks while it waits, so the whole server waits with it and every "
         "other request stalls.",
    fix_prompt="Fix {check_id}: in {path} line {line}, stop blocking the event loop: make the route a plain def "
               "(FastAPI then runs it in a thread pool), use an async client and await it (httpx.AsyncClient, "
               "the async Supabase client), or wrap the call in await run_in_threadpool(...).")
_PAGE = dict(
    headline="Anyone can ask this route for every row at once",
    risk="This route takes a page size with no upper limit and passes it to the database, so one request can ask "
         "for millions of rows and tie up the database and the server.",
    fix_prompt="Fix {check_id}: in {path} line {line}, give the page size an upper bound, for example "
               "Query(50, ge=1, le=100).")
_CACHE = weakref.WeakKeyDictionary()


def run(ctx, spec):
    findings = []
    defs = events.definitions(ctx)
    for handler in handlers.handlers(ctx):
        if handler.framework != "fastapi":
            continue
        route = "%s %s" % (handler.method, handler.path)
        here = ctx.location(handler.file, handler.line)
        if isinstance(handler.body, ast.AsyncFunctionDef):
            hit = _blocking_in_route(ctx, defs, handler)
            if hit is not None:
                findings.append(_blocking_finding(ctx, spec, handler, route, here, hit))
        for arg, target, rel, line in _unbounded_pages(ctx, defs, handler.file, handler.body):
            spot = ctx.location(handler.file, arg.lineno)
            findings.append(finding.make_finding(
                spec, [spot], "code", key="page:%s:%s" % (route, arg.arg),
                actually="%s (%s) takes %s with no upper bound and passes it to %s." % (
                    route, handler.file, arg.arg, target),
                trace_steps=[trace.step("entry", "%s reads %s from the request" % (route, arg.arg), spot),
                             trace.step("flaw", "%s reaches %s with no upper bound" % (arg.arg, target),
                                        ctx.location(rel, line)),
                             trace.step("impact", "One request can ask for every row in the table")],
                **_PAGE))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _blocking_finding(ctx, spec, handler, route, here, hit):
    call, line, helper = hit
    flaw = ctx.location(handler.file, line)
    steps = [trace.step("entry", "%s is async, so it runs on the event loop" % route, here)]
    if helper is None:
        steps.append(trace.step("flaw", "It calls %s without await, which blocks" % call, flaw))
        what = "calls %s without await" % call
    else:
        steps.append(trace.step("flaw", "It calls %s" % call, flaw))
        steps.append(trace.step("flaw", "%s uses %s, which blocks" % (call, helper[0]),
                                ctx.location(helper[1], helper[2])))
        what = "calls %s, which uses %s" % (call, helper[0])
    steps.append(trace.step("impact", "While it waits, no other request to this server is served"))
    return finding.make_finding(
        spec, [flaw], "code", key="blocking:%s" % route,
        actually="%s (%s) is async and %s, so every other request waits while it runs." % (route, handler.file, what),
        trace_steps=steps, **_BLOCKING)


# Modules and functions

def _imports(ctx, rel):
    """{local name: module} for a file's imports; cached per file."""
    store = _CACHE.setdefault(ctx, {})
    if rel not in store:
        found = {}
        tree = ctx.py_ast(rel)
        for node in ast.walk(tree) if tree is not None else ():
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    found[alias.asname or alias.name] = ((node.module or "") + "." + alias.name).strip(".")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    found[alias.asname or alias.name] = alias.name
        store[rel] = found
    return store[rel]


def _stem(rel):
    stem = posixpath.splitext(posixpath.basename(rel))[0]
    return posixpath.basename(posixpath.dirname(rel)) if stem == "__init__" else stem


def _resolve(ctx, defs, rel, call):
    """[(file, function)] for a call to a function of the project: in the same module or the one it is imported from."""
    func = call.func
    if isinstance(func, ast.Name):
        name, module = func.id, _imports(ctx, rel).get(func.id, "")
    elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        name, module = func.attr, _imports(ctx, rel).get(func.value.id, func.value.id)
    else:
        return []
    found = [(other, body) for other, language, body in defs.get(name, ()) if language == "py"]
    if isinstance(func, ast.Name):
        same = [item for item in found if item[0] == rel]
        if same:
            return same
    parts = [part for part in module.split(".") if part]
    if not parts:
        return []
    return [item for item in found if item[0] != rel and _stem(item[0]) in parts]


# Blocking calls

def _chain(func):
    """Names down a call's receiver, through calls: a.table("x").select().execute -> [a, table, select, execute]."""
    names = []
    node = func
    while True:
        if isinstance(node, ast.Attribute):
            names.insert(0, node.attr)
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Name):
            names.insert(0, node.id)
            return names
        else:
            return names


def _direct(func):
    """The dotted name of a plain attribute chain (a.b.c), or [] when it goes through a call."""
    names = []
    node = func
    while isinstance(node, ast.Attribute):
        names.insert(0, node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return []
    return [node.id] + names


def _dotted(func, imported):
    """The full dotted name of a plain name or attribute chain, its first name read through the module's imports
    (import requests as rq: rq.get -> requests.get; from time import sleep: sleep -> time.sleep), or [] when it goes
    through a call."""
    direct = _direct(func)
    if not direct:
        return []
    module = imported.get(direct[0])
    return module.split(".") + direct[1:] if module else direct


def _blocking(call, imported):
    """A label for a blocking call, else None."""
    func = call.func
    chain = _chain(func)
    if not chain:
        return None
    last = chain[-1]
    dotted = _dotted(func, imported)
    first = dotted[0] if dotted else None
    if first == "requests" and last in _HTTP_VERBS and len(dotted) == 2:
        return "requests.%s" % last
    if first == "httpx" and len(dotted) == 2 and (last in _HTTP_VERBS or last == "Client"):
        return "httpx.%s" % last
    if dotted == ["time", "sleep"]:
        return "time.sleep"
    if dotted == ["urllib", "request", "urlopen"]:
        return "urlopen"
    if first == "subprocess" and len(dotted) == 2 and last in ("run", "call", "check_call", "check_output"):
        return "subprocess.%s" % last
    if first == "smtplib" and len(dotted) == 2 and last in ("SMTP", "SMTP_SSL"):
        return "smtplib.%s" % last
    if first == "psycopg2" and len(dotted) == 2 and last == "connect":
        return "psycopg2.connect"
    if first == "stripe" and len(dotted) >= 3 and last in _STRIPE_METHODS and "Webhook" not in dotted:
        return ".".join(dotted)
    if last == "execute" and isinstance(func, ast.Attribute) and _SUPABASE & set(chain[1:-1]):
        return "the sync Supabase client's .execute()"
    return None


def _calls_on_loop(function):
    """(calls not awaited, awaited calls) in a function's own body, nested functions and lambdas left out.

    Calls handed to asyncio.gather, create_task, ensure_future, wait_for or shield count as awaited: the coroutine
    they make runs on the event loop too.
    """
    found, awaited, waited = [], set(), []

    def visit(node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            return
        if isinstance(node, ast.Await) and isinstance(node.value, ast.Call):
            awaited.add(id(node.value))
            waited.append(node.value)
        if isinstance(node, ast.Call):
            if handlers._name(node) in _TASK_CALLS:
                for arg in node.args:
                    target = arg.value if isinstance(arg, ast.Starred) else arg
                    if isinstance(target, ast.Call):
                        awaited.add(id(target))
                        waited.append(target)
            if id(node) not in awaited:
                found.append(node)
        for child in ast.iter_child_nodes(node):
            visit(child)

    for statement in function.body:
        visit(statement)
    return found, waited


def _blocking_in_route(ctx, defs, handler):
    """(call text, line, helper or None) for the first blocking call; helper is (label, file, line)."""
    imported = _imports(ctx, handler.file)
    calls, waited = _calls_on_loop(handler.body)
    for call in calls:
        label = _blocking(call, imported)
        if label is not None:
            return label, call.lineno, None
    for call, kind in [(c, ast.FunctionDef) for c in calls] + [(c, ast.AsyncFunctionDef) for c in waited]:
        for other, body in _resolve(ctx, defs, handler.file, call):
            if not isinstance(body, kind):
                continue
            helper_imports = _imports(ctx, other)
            for inner in _calls_on_loop(body)[0]:
                label = _blocking(inner, helper_imports)
                if label is not None:
                    return "%s()" % body.name, call.lineno, (label, other, inner.lineno)
    return None


# Page sizes

def _page_param(arg):
    return arg.arg.lower().replace("_", "") in _PAGE_NAMES


def _upper_bounded(annotation, default):
    """True for an upper bound: le or lt given to Query, Field, conint or annotated_types' Interval, or annotated_types'
    Le(n) or Lt(n)."""
    nodes = [n for root in (annotation, default) if root is not None for n in ast.walk(root)]
    return any(isinstance(n, ast.Call) and (any(kw.arg in ("le", "lt") for kw in n.keywords)
                                            or handlers._name(n) in ("Le", "Lt") and n.args) for n in nodes)


def _is_int(annotation):
    return any(isinstance(n, (ast.Name, ast.Attribute, ast.Call)) and handlers._name(n) in _INT_TYPES
               for n in ast.walk(annotation))


def _defaults(function):
    args = function.args
    paired = dict(zip([a.arg for a in args.args[len(args.args) - len(args.defaults):]], args.defaults))
    paired.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})
    return paired


def _uses(node, name):
    return any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(node))


def _is(node, name):
    return isinstance(node, ast.Name) and node.id == name


def _small(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and node.value <= 1


def _compares(test, name):
    """True when a test compares the name with something larger than 1 (an upper bound check)."""
    for node in ast.walk(test):
        if not isinstance(node, ast.Compare):
            continue
        sides = [node.left] + node.comparators
        for i, op in enumerate(node.ops):
            if not isinstance(op, (ast.Gt, ast.GtE, ast.Lt, ast.LtE)):
                continue
            left, right = sides[i], sides[i + 1]
            if _is(left, name) and not _small(right) or _is(right, name) and not _small(left):
                return True
    return False


def _capped(function, name):
    """True when the code caps the name: name = min(name, N), or a comparison that raises, returns or resets it."""
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and any(_is(t, name) for t in node.targets) and any(
                isinstance(n, ast.Call) and handlers._name(n) == "min" for n in ast.walk(node.value)):
            return True
        if isinstance(node, ast.Assert) and _compares(node.test, name):
            return True
        if isinstance(node, ast.If) and _compares(node.test, name) and any(
                isinstance(n, (ast.Raise, ast.Return)) or isinstance(n, ast.Assign) and any(_is(t, name)
                                                                                           for t in n.targets)
                for statement in node.body for n in ast.walk(statement)):
            return True
    return False


def _unbounded_pages(ctx, defs, rel, function):
    """(arg, where it goes, file, line) for page-size parameters with no upper bound that reach a query limit."""
    found = []
    defaults = _defaults(function)
    for arg in function.args.args + function.args.kwonlyargs:
        if arg.annotation is None or not _page_param(arg) or not _is_int(arg.annotation):
            continue
        if _upper_bounded(arg.annotation, defaults.get(arg.arg)) or _capped(function, arg.arg):
            continue
        target = _limit_target(function, arg.arg)
        if target is not None:
            found.append((arg, target[0], rel, target[1]))
            continue
        passed = _passed_on(ctx, defs, rel, function, arg.arg)
        if passed is not None:
            found.append((arg,) + passed)
    return found


def _sql(node):
    """The text of the string constants in a node."""
    return " ".join(n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str))


def _said(function):
    """The ids of what a function only says, not runs: its log and print calls and the strings written in them,
    docstrings and other lone strings. A call nested in a log call's arguments still runs."""
    found = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Call) and handlers._name(node) in _LOG_CALLS:
            found.add(id(node))
            found.update(id(n) for arg in list(node.args) + [kw.value for kw in node.keywords]
                         for n in ast.walk(arg) if isinstance(n, (ast.Constant, ast.JoinedStr)))
        elif isinstance(node, ast.Expr) and isinstance(node.value, (ast.Constant, ast.JoinedStr)):
            found.update(id(n) for n in ast.walk(node))
    return found


def _limit_target(function, name):
    """(what, line) where the name reaches a query limit in the function, else None. What a log or print call says
    is no SQL (_said)."""
    said = _said(function)
    for node in ast.walk(function):
        if isinstance(node, ast.Call) and any(_uses(part, name) for part in list(node.args) +
                                              [kw.value for kw in node.keywords]):
            callee = handlers._name(node)
            if callee in _LIMIT_CALLS:
                if callee == "limit" and _SUPABASE & set(_chain(node.func)):
                    continue
                return ".%s()" % callee if callee != "islice" else "islice()", node.lineno
            if id(node) not in said and any(_SQL_LIMIT.search(_sql(part)) for part in node.args):
                return "a SQL LIMIT", node.lineno
        if isinstance(node, ast.JoinedStr) and id(node) not in said and _uses(node, name) \
                and _SQL_LIMIT.search(_sql(node)):
            return "a SQL LIMIT", node.lineno
    return None


def _passed_on(ctx, defs, rel, function, name):
    """(what, file, line) when the name is passed to a project function where it reaches a query limit."""
    for node in ast.walk(function):
        if not isinstance(node, ast.Call):
            continue
        for other, callee in _resolve(ctx, defs, rel, node):
            params = [a.arg for a in callee.args.args]
            targets = [kw.arg for kw in node.keywords if kw.arg and _is(kw.value, name)]
            targets += [params[i] for i, value in enumerate(node.args) if _is(value, name) and i < len(params)]
            for param in targets:
                if _capped(callee, param):
                    continue
                target = _limit_target(callee, param)
                if target is not None:
                    return "%s in %s()" % (target[0], callee.name), other, target[1]
    return None
