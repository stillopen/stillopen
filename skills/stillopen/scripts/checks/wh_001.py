"""WH-001: Stripe webhook handlers that act on events without verifying the signature.

A file is a handler when it reads the request body (a call such as await request.json(), a property such as Flask's
request.json and request.data, or a parameter FastAPI fills from the body, such as `event: dict`) and compares against
Stripe event types, or names them in a file that is plainly Stripe's. The finding cites the body read (and the
app.post(...) or route decorator) of the function that handles the event, so in a file of several routes it is the
webhook's own read and not another route's. It passes only when a
signature check (constructEvent, constructEventAsync, signature.verifyHeader; construct_event and
verify_header in Python) is on the handler's own path before it acts on an event (lib.routedata.guarded):
in the function that names the event type, before it, in a function of the project called before it,
or, when that function is a helper, in each of its callers before the call; on every path to the event's
handling, and where no catch swallows the error the check throws when the signature is wrong (no try
around it, or a catch that returns or throws again on every path; a helper's catch that returns null
counts when the caller stops on it). A check in an unrelated function changes nothing, one whose
failure is swallowed or stopped on some paths only does not count, and one in middleware the analysis
does not follow lowers the finding's confidence and says so.
"""
import ast
import re

from checks import auth_004
from lib import events, finding, jslex, routedata, routes, trace

CHECK_ID = "WH-001"
# Stripe's event types. Of customer's own, only Stripe's: another provider's (Polar's customer.state_changed) is not.
_EVENT = re.compile(
    r"^(?:(?:checkout\.session|customer\.subscription|invoice|payment_intent|charge|setup_intent"
    r"|subscription_schedule)\.[a-z_]+(?:\.[a-z_]+)*"
    r"|customer\.(?:created|updated|deleted|(?:discount|source|tax_id)\.[a-z_]+|cash_balance_transaction\.created))$"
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
# The body read as a call (await request.json(), request.get_json(), json.loads(...)) or as a property (Flask's
# request.json and request.data, Django's request.body).
_PY_BODY = {"request": ("json", "body", "get_json", "get_data", "form", "data", "values", "stream"),
            "req": ("json", "body", "get_json", "get_data", "form", "data", "values", "stream"),
            "json": ("loads",)}
_PY_ROUTE_VERBS = ("post", "put", "patch", "delete", "api_route", "route", "websocket")
# Parameter types FastAPI fills from something other than the body.
_PY_NOT_BODY = frozenset(("Request", "Response", "WebSocket", "BackgroundTasks", "HTTPConnection", "SecurityScopes",
                          "Depends", "Security", "Header", "Query", "Path", "Cookie", "Session", "AsyncSession",
                          "UploadFile", "File"))
_PY_PLAIN = frozenset(("str", "int", "float", "bool", "bytes", "UUID", "Decimal", "datetime", "date", "Optional",
                       "Union", "Annotated", "Literal", "List", "Set", "Tuple", "Sequence", "None", "EmailStr",
                       "HttpUrl"))
_PY_BODY_TYPES = frozenset(("dict", "Dict", "Mapping", "MutableMapping", "Any", "Json", "Body", "Form"))


_STRIPE_PATH = re.compile(r"stripe|webhook", re.I)


def _stripe_named(rel, words):
    """True when a file is plainly about Stripe's messages: its path names stripe or a webhook, or its code names
    stripe (an import, a client) or the stripe-signature header. A file that only holds a string shaped like an event
    type ("customer.email" in a query, "invoice.not_found" as a message key) and compares none is no handler. Words
    that are not text are passed over: a Python 3.12 `type X = ...` gives the alias's name as a node."""
    if _STRIPE_PATH.search(rel):
        return True
    return any(isinstance(word, str) and word.lower() in ("stripe", "stripe-signature") for word in words)


def _py_event_literal(node):
    """True for an event type string, or a literal list, tuple or set (or set()/frozenset() of one) holding one."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and bool(_EVENT.match(node.value))
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(_py_event_literal(item) for item in node.elts)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("set", "frozenset") \
            and node.args:
        return _py_event_literal(node.args[0])
    return False


def _py_compares_events(tree):
    """True when the module compares a value with an event type: ==, !=, in or not in against one, a literal holding
    one, or a name assigned such a literal; or a match case on one."""
    holders = {target.id for node in ast.walk(tree) if isinstance(node, ast.Assign) and _py_event_literal(node.value)
               for target in node.targets if isinstance(target, ast.Name)}
    match_value = getattr(ast, "MatchValue", None)
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and any(
                _py_event_literal(side) or (isinstance(side, ast.Name) and side.id in holders)
                for side in [node.left] + node.comparators):
            return True
        if match_value is not None and isinstance(node, match_value) and _py_event_literal(node.value):
            return True
    return False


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


def _js_entry(tokens, read):
    """The line where the route that reads the body at tokens[read] is registered: the app.post(...) (put, all) call
    around it, else the file's exported handler, else its first app.post(...)."""
    match = events.pairs(tokens)
    registrations = [i for i in range(1, len(tokens) - 1)
                     if tokens[i].kind == "name" and tokens[i].value in ("post", "put", "all")
                     and jslex.is_punct(tokens[i - 1], ".") and jslex.is_punct(tokens[i + 1], "(")]
    around = [i for i in registrations if (i + 1) in match and i + 1 < read < match[i + 1]]
    if around:
        return tokens[around[-1]].line
    handlers = routes.exported_handlers(tokens)
    if handlers:
        return handlers[0][1]
    return tokens[registrations[0]].line if registrations else None


def _js_reads(tokens, receivers, start=0, end=None):
    """Indexes of the body reads in tokens[start:end]: req.json(), request.text(), req.body and the like on the
    request (or a handler's parameter), and JSON.parse."""
    end = len(tokens) - 2 if end is None else min(end, len(tokens) - 2)
    found = []
    for i in range(max(start, 0), end):
        head, dot, member = tokens[i], tokens[i + 1], tokens[i + 2]
        if head.kind != "name" or member.kind != "name" or not jslex.is_punct(dot, ".", "?."):
            continue
        if (head.value in receivers and member.value in _JS_BODY) or (head.value == "JSON" and member.value == "parse"):
            found.append(i)
    return found


def _js_own_read(ctx, rel, tokens, receivers, site, first):
    """The body read in the route that handles the event at tokens[site]: the first one in the function holding it
    (the nearest named function or route handler outward, else the outermost), so a file of several routes cites
    the webhook's own read and not another route's; else the file's first read."""
    enclosing = routedata._js_enclosing(ctx, rel, site)
    if enclosing:
        span = next((item for item in enclosing if item[2] in ("named", "handler")), enclosing[-1])[1]
        own = _js_reads(tokens, receivers, *span)
        if own:
            return own[0]
    return first


def _js_unverified(ctx, rel, tokens):
    """Where a handler reads the body, enters and acts on an event no signature check on its path guards, with the
    Guard (lib.routedata.guarded), or None. The acts are the event types the handler's functions name; event types
    named only outside any function (a constant list) leave the function that reads the body to be guarded to its
    end."""
    named = [(i, t) for i, t in enumerate(tokens) if t.kind == "str" and _EVENT.match(t.value)]
    if not named:
        return None
    if not any(_EVENT.match(token.value) for token, _i in events.js_compared(tokens)) \
            and not _stripe_named(rel, (t.value for t in tokens if t.kind in ("name", "str"))):
        return None     # a string such as "customer.email" in a query, never compared, in code that is not Stripe's
    receivers = {"req", "request"} | set(routes.handler_params(tokens))
    reads = _js_reads(tokens, receivers)
    if not reads:
        return None
    read = reads[0]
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
            own = _js_own_read(ctx, rel, tokens, receivers, site, read)
            return {"read": tokens[own].line, "entry": _js_entry(tokens, own), "event": token.line,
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


def _py_names(node):
    """The names and attribute names inside an annotation or a default."""
    return {getattr(item, "id", None) or getattr(item, "attr", None) for item in ast.walk(node)
            if isinstance(item, (ast.Name, ast.Attribute))} if node is not None else set()


def _py_body_params(tree):
    """The parameters of route functions (@router.post(...), @app.route(...)) that FastAPI fills from the request
    body: a dict, Mapping or Any, a Body() or Form() default, or a model class (`event: dict`, `event: StripeEvent`)."""
    found = []
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) or not any(
                isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in _PY_ROUTE_VERBS
                for dec in function.decorator_list):
            continue
        args = function.args
        positional = args.posonlyargs + args.args if hasattr(args, "posonlyargs") else args.args
        defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
        pairs = list(zip(positional, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults))
        for arg, default in pairs:
            if arg.arg in ("self", "cls"):
                continue
            names = _py_names(arg.annotation) | _py_names(default)
            if names & _PY_NOT_BODY:
                continue
            if names & _PY_BODY_TYPES or any(name and name[:1].isupper() and name not in _PY_PLAIN for name in names):
                found.append(arg)
    return found


def _py_unverified(ctx, rel, tree):
    docstrings = {id(node.value) for node in ast.walk(tree)
                  if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)}
    named = []
    reads = _py_body_params(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            if _EVENT.match(node.value):
                named.append(node)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                and node.attr in _PY_BODY.get(node.value.id, ()):
            reads.append(node)
    if not named or not reads:
        return None
    if not _py_compares_events(tree) and not _stripe_named(rel, (
            getattr(node, "id", None) or getattr(node, "attr", None) or getattr(node, "name", None)
            or (node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None)
            for node in ast.walk(tree))):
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
        sites = [(_py_end(function) if function is not None else read, named[0])]
    for site, event in sites:
        guard = routedata.guarded(ctx, rel, site, _js_guard, _py_guard, _js_guard, _py_guard)
        if guard.verdict != routedata.ON_PATH:
            own = _py_own_read(ctx, rel, reads, site, read)
            return {"read": own.lineno, "entry": _route_line(tree, own.lineno), "event": event.lineno,
                    "event_name": event.value, "guard": guard}
    return None


def _py_end(function):
    """The last node of a function's own code, standing for its end: a check must come before it. Inside its last
    statement, so a check in a try that ends the function (return construct_event(...)) is before it; never in a
    function, lambda or class it holds, whose code is another function's."""
    best = function.body[-1]
    stack = [best]
    while stack:
        node = stack.pop()
        if (node.lineno, node.col_offset) > (best.lineno, best.col_offset):
            best = node
        stack.extend(child for child in ast.iter_child_nodes(node) if hasattr(child, "lineno") and not isinstance(
            child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)))
    return best


def _py_own_read(ctx, rel, reads, site, first):
    """The body read in the function that handles the event at site (its first, a parameter FastAPI fills from the
    body included), so a module of several routes cites the webhook's own read; else the module's first read."""
    function = routedata._py_innermost(ctx, rel, site)
    if function is not None:
        held = {id(item) for item in ast.walk(function)}
        own = [node for node in reads if id(node) in held]
        if own:
            return min(own, key=lambda node: (node.lineno, node.col_offset))
    return first
