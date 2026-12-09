"""PAY-001: a price, amount or line items taken from the request at Stripe Checkout.

A value read from the request is tainted, and so is a name declared from one. A guarded value is not:
- membership in a constant list or set, with a branch in the same handler that returns or throws
  when it fails, on every path to the checkout (`if (!ALLOWED.includes(priceId)) return ...`,
  `if price_id not in ALLOWED: raise ...`), or a test that holds the checkout call
  (`if (ALLOWED.includes(priceId)) { ... }`); `indexOf` only compared with -1;
- equality against constant strings, the same two ways (`if (priceId !== "price_a") return ...`);
- a lookup in a server-held map (`PRICES[plan]`), as the whole value (not `PRICES[plan] ?? priceId`).
A constant list is a literal list or set of strings, or a name declared as one at the module's top
level, whatever its case: a list built in the handler, from the request or not, is none.

What the finding claims follows what the code shows. An amount the client controls (unit_amount,
amount) or line items it sends whole keep the check's high confidence. A price id alone is a
candidate, of medium confidence: the buyer picks one of the account's prices. The exploit text claims
a plan the buyer did not pay for only when the code links the purchase to the plan: the checkout's
metadata carries a request value, or code that handles checkout.session.completed grants a plan
without reading what was paid (line_items, amount_total, a price).
"""
import ast
import re

from lib import events, finding, jslex, routedata, routes, trace

CHECK_ID = "PAY-001"
_DECL = ("const", "let", "var")
_KEYS = ("price", "unit_amount", "unit_amount_decimal", "amount", "line_items")
_AMOUNTS = ("unit_amount", "unit_amount_decimal", "amount", "line_items")
_JS_SOURCES = ("json", "body", "formData", "text", "query")
_PY_SOURCES = ("json", "form", "get_json", "body", "query_params", "args", "data")
_PY_SAFE_PARAMS = ("request", "req", "self", "background_tasks")
_PY_SAFE_TYPES = ("Request", "Response", "BackgroundTasks", "WebSocket")
_PY_ROUTE_VERBS = ("get", "post", "put", "patch", "delete", "route", "api_route")
_MEMBERSHIP = ("includes", "has", "indexOf")
# A handler of checkout.session.completed that grants a plan, and the words that show it reads what was paid.
_COMPLETED = re.compile(r"checkout\.session\.completed")
_PLAN = re.compile(r"\bplan\b|\bset_?plan\b|\bentitlements?\b", re.I)
_PAID = re.compile(r"line_?items|listLineItems|amount_?total|amount_?subtotal|\bprice", re.I)


def run(ctx, spec):
    findings = []
    linked = _grants_without_price(ctx)
    for rel in events.js_files(ctx):
        for token, source_line, metadata in _js_hits(ctx, rel):
            findings.append(_finding(ctx, spec, rel, token.line, token.value, source_line, linked or metadata))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        for line, key, source_line, metadata in (_py_hits(tree) if tree is not None else []):
            findings.append(_finding(ctx, spec, rel, line, key, source_line, linked or metadata))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _grants_without_price(ctx):
    """(file, line) of code that handles checkout.session.completed and grants a plan without reading what was paid,
    or None."""
    for rel in events.js_files(ctx) + events.py_files(ctx):
        text = (trace.python_code_text if rel.endswith(".py") else trace.js_code_text)(ctx.read(rel))
        found = _COMPLETED.search(ctx.read(rel))
        if found and _PLAN.search(text) and not _PAID.search(text):
            return rel, ctx.read(rel).count("\n", 0, found.start()) + 1
    return None


def _finding(ctx, spec, rel, line, key, source_line, linked):
    loc = ctx.location(rel, line)
    amount = key in _AMOUNTS
    what = "price id" if key == "price" else key.replace("_", " ") if key == "line_items" else key
    if amount:
        actually = "The checkout session's %s comes from the request in %s, so the buyer sets what they pay." % (
            what, rel)
    else:
        actually = "In %s the price id comes from the request, so the buyer picks which of the Stripe account's " \
                   "prices the checkout session charges." % rel
    overrides = {}
    if linked:
        if isinstance(linked, tuple):
            actually += " %s line %d grants the plan after checkout without reading what was paid." % linked
        else:
            actually += " The checkout's metadata carries a value from the request too, so the plan granted can " \
                        "follow what was asked for, not what was paid."
    else:
        steps = list(spec["exploit_path"])
        steps[-1] = ("Stripe charges the price they chose. Whether the app also grants a plan they did not pay for "
                     "depends on how it grants plans after payment, which the code does not show.")
        overrides = dict(
            exploit_path=steps,
            impact="A user can pay the cheapest price in the Stripe account, including archived or trial prices, or "
                   "set their own amount. If the app grants plans by what was asked for rather than what was paid, "
                   "they also get a plan they did not pay for.",
            risk="The price comes from the buyer's browser, so they can swap in a cheaper one.")
        actually += " Whether that also gets them a plan they did not pay for depends on how the app grants plans " \
                    "after payment, which the code does not show."
    return finding.make_finding(
        spec, [loc], "code", key=key, actually=actually,
        confidence=spec["confidence"] if amount else "medium",
        trace_steps=[
            trace.step("entry", "The buyer's browser sends values in the request", ctx.location(rel, source_line)),
            trace.step("flaw", "The %s from the request goes straight to Stripe" % what, loc),
            trace.step("impact", "Stripe charges whatever %s the buyer chose" % ("amount" if amount else "price")),
        ],
        **overrides)


# JavaScript and TypeScript -------------------------------------------------

def _request_source(tokens, k, receivers):
    token = tokens[k]
    if token.kind != "name" or k + 2 >= len(tokens) or not jslex.is_punct(tokens[k + 1], ".", "?."):
        return False
    member = tokens[k + 2].value
    if token.value in receivers and member in _JS_SOURCES:
        return True
    return token.value == "searchParams" and member == "get"


def _tainted(tokens, a, b, tainted, receivers):
    """The line where the value in tokens[a:b] was read from the request, or None. A lookup in a map the server holds
    (PRICES[plan]) is safe only as the whole value: what comes after it (PRICES[plan] ?? priceId) is read too."""
    if a >= b:
        return None
    first = tokens[a]
    if first.kind == "name" and first.value not in tainted and a + 1 < b \
            and jslex.is_punct(tokens[a + 1], "["):
        a = jslex.matching(tokens, a + 1) + 1
    for k in range(a, b):
        token = tokens[k]
        if token.kind != "name":
            continue
        after_dot = k > 0 and jslex.is_punct(tokens[k - 1], ".", "?.")
        if after_dot and token.value != "searchParams":
            continue
        if not after_dot and token.value in tainted:
            return tainted[token.value]
        if _request_source(tokens, k, receivers):
            return token.line
    return None


def _statement_end(tokens, start):
    level = 0
    for k in range(start, len(tokens)):
        token = tokens[k]
        if token.kind == "punct":
            if token.value in jslex.OPEN:
                level += 1
            elif token.value in jslex.CLOSE:
                if level == 0:
                    return k
                level -= 1
            elif token.value == ";" and level == 0:
                return k
        elif level == 0 and k > start and token.kind == "name" and tokens[k - 1].line < token.line \
                and token.value in _DECL + ("return", "if", "export"):
            return k
    return len(tokens)


def _taint(tokens, receivers):
    """Names declared from request data, each with the line where the request was read."""
    tainted = {}
    for i, token in enumerate(tokens):
        if token.kind != "name" or token.value not in _DECL or i + 1 >= len(tokens):
            continue
        target = tokens[i + 1]
        if target.kind == "name":
            names, eq = [target.value], i + 2
        elif jslex.is_punct(target, "{"):
            names = [local for _, local in jslex.destructured(tokens, i + 1)]
            eq = jslex.matching(tokens, i + 1) + 1
        else:
            continue
        limit = min(len(tokens), eq + 40)
        while eq < limit and not jslex.is_punct(tokens[eq], "=", ";"):
            eq += 1
        if eq >= limit or not jslex.is_punct(tokens[eq], "="):
            continue
        source = _tainted(tokens, eq + 1, _statement_end(tokens, eq + 1), tainted, receivers)
        if source is not None:
            for name in names:
                tainted.setdefault(name, source)
    return tainted


def _js_constants(tokens, match):
    """Names declared at the module's top level as a literal list or set of strings: const ALLOWED = ["a", "b"] or
    new Set([...]). A name declared inside a function, or from anything else, is no constant, whatever its case."""
    found, depth = set(), 0
    for i in range(len(tokens) - 3):
        token = tokens[i]
        if token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            depth -= 1
        if depth or token.value not in _DECL or tokens[i + 1].kind != "name" or not jslex.is_punct(tokens[i + 2], "="):
            continue
        k = i + 3
        if tokens[k].value == "new" and k + 2 < len(tokens) and tokens[k + 1].value == "Set" \
                and jslex.is_punct(tokens[k + 2], "("):
            k += 3
        if k < len(tokens) and jslex.is_punct(tokens[k], "["):
            close = match.get(k, k)
            if close > k + 1 and all(t.kind == "str" or jslex.is_punct(t, ",") for t in tokens[k + 1:close]):
                found.add(tokens[i + 1].value)
    return found


def _js_shadowed(tokens, match, span):
    """The names the function in tokens[span] declares, assigns or takes as parameters: there a name is not the
    module's list of that name."""
    start, end = span
    names = set()
    for k in range(start, min(end, len(tokens))):
        if jslex.is_punct(tokens[k], "="):
            names.update(local for _key, local in routedata._assign_target(tokens, match, k))
    params = routedata._js_params(tokens, match, span)
    if params:
        names.update(token.value for token in tokens[params[0]:params[1]] if token.kind == "name")
    return names


def _constant_list(tokens, close, constants):
    """The index where the receiver ending at tokens[close] (before `.includes(`) starts, when it is a literal list
    of strings or a constant of the module; else None."""
    token = tokens[close]
    if jslex.is_punct(token, "]"):
        j = close - 1
        while j >= 0 and (tokens[j].kind == "str" or jslex.is_punct(tokens[j], ",")):
            j -= 1
        return j if j >= 0 and jslex.is_punct(tokens[j], "[") and j < close - 1 else None
    if token.kind == "name" and token.value in constants and not (close and jslex.is_punct(tokens[close - 1], ".",
                                                                                            "?.")):
        return close
    return None


def _flipped(tokens, at):
    """True when the expression starting at tokens[at] is negated with `!`."""
    return at > 0 and jslex.is_punct(tokens[at - 1], "!")


def _js_tests(tokens, start, end, operands, constants):
    """(tested, negated): whether the condition tokens[start:end] tests one of `operands` (the value's text) against
    constants, and whether it holds when the value is not allowed. LIST.includes(x) and SET.has(x), negated by `!`;
    LIST.indexOf(x) only compared with -1 (=== -1 and < 0 fail the value, !== -1, > -1 and >= 0 pass it); x ===
    "literal" (either side; !== and != fail it)."""
    for k in range(start, end):
        token = tokens[k]
        if token.kind == "name" and token.value in _MEMBERSHIP and k >= 2 and jslex.is_punct(tokens[k - 1], ".") \
                and k + 1 < end and jslex.is_punct(tokens[k + 1], "("):
            close = jslex.matching(tokens, k + 1)
            receiver = _constant_list(tokens, k - 2, constants)
            if "".join(t.value for t in tokens[k + 2:close]) not in operands or receiver is None:
                continue
            if token.value != "indexOf":
                return True, _flipped(tokens, receiver)
            after = [t.value for t in tokens[close + 1:close + 4]]
            if after[:3] in (["===", "-", "1"], ["==", "-", "1"]) or after[:2] == ["<", "0"]:
                return True, not _flipped(tokens, receiver)
            if after[:3] in (["!==", "-", "1"], ["!=", "-", "1"], [">", "-", "1"]) or after[:2] == [">=", "0"]:
                return True, _flipped(tokens, receiver)
            continue
        if jslex.is_punct(token, "===", "!==", "==", "!="):
            left = _operand_before(tokens, start, k)
            right = _operand_after(tokens, k, end)
            for this, other in ((left, right), (right, left)):
                if this is not None and other is not None and "".join(t.value for t in this) in operands \
                        and len(other) == 1 and other[0].kind == "str":
                    return True, token.value in ("!==", "!=")
    return False, False


def _operand_before(tokens, start, k):
    """The tokens of the operand left of tokens[k]: a string, or a name with its dotted path (body.priceId)."""
    j = k - 1
    if j > start and tokens[j].kind == "str":
        return [tokens[j]]
    while j > start and (tokens[j].kind == "name" or jslex.is_punct(tokens[j], ".", "?.")):
        j -= 1
    return tokens[j + 1:k] or None


def _operand_after(tokens, k, end):
    """The tokens of the operand right of tokens[k], read as _operand_before reads the left."""
    j = k + 1
    if j < end and tokens[j].kind == "str":
        return [tokens[j]]
    while j < end and (tokens[j].kind == "name" or jslex.is_punct(tokens[j], ".", "?.")):
        j += 1
    return tokens[k + 1:j] or None


def _js_guarded(tokens, match, span, operands, call, constants):
    """True when an if in the function holding the checkout call (its body, span), before the call, tests the value
    against constants and either returns or throws when the test fails, on every path to the call, or holds the call
    when it passes."""
    for k in range(span[0], min(call, len(tokens) - 1)):
        if tokens[k].value != "if" or not jslex.is_punct(tokens[k + 1], "(") or (k + 1) not in match:
            continue
        start, end = k + 1, match[k + 1]
        tested, negated = _js_tests(tokens, start, end, operands, constants)
        if not tested:
            continue
        branch_end = events.statement_end(tokens, match, end + 1)
        if not negated and end < call < branch_end:
            return True
        if negated and branch_end <= call and routedata._js_dominates(tokens, match, k, span, call) \
                and any(tokens[m].value in ("return", "throw") for m in range(end + 1, branch_end)):
            return True
    return False


def _js_metadata(tokens, paren, close, tainted, receivers):
    """True when the checkout call's metadata (or subscription_data's) carries a value from the request."""
    for k in range(paren + 1, close):
        if tokens[k].kind == "name" and tokens[k].value == "metadata" and jslex.is_punct(tokens[k + 1], ":") \
                and jslex.is_punct(tokens[k + 2], "{"):
            end = jslex.matching(tokens, k + 2)
            if _tainted(tokens, k + 3, end, tainted, receivers) is not None:
                return True
    return False


def _js_hits(ctx, rel):
    """(key token, request line, metadata) for each checkout call that takes a price or amount from the request
    unguarded; metadata is True when its metadata carries a request value too."""
    tokens = ctx.tokens(rel)
    calls = jslex.find_member_calls(tokens, ("checkout", "sessions", "create"))
    if not calls:
        return []
    receivers = {"req", "request"} | set(routes.handler_params(tokens))
    tainted = _taint(tokens, receivers)
    match = events.pairs(tokens)
    constants = _js_constants(tokens, match)
    hits = []
    for paren in calls:
        close = jslex.matching(tokens, paren)
        _name, span = routedata._js_innermost(ctx, rel, paren)
        span = span or (0, len(tokens))
        for k in range(paren + 1, close):
            token = tokens[k]
            if token.kind != "name" or token.value not in _KEYS:
                continue
            if not jslex.is_punct(tokens[k - 1], "{", ","):
                continue
            after = tokens[k + 1]
            if jslex.is_punct(after, ":"):
                if jslex.is_punct(tokens[k + 2], "[", "{"):
                    continue  # a literal list or object: its own keys are tested
                stop = jslex.scan_to_comma(tokens, k + 2, close)
                source = _tainted(tokens, k + 2, stop, tainted, receivers)
                value = tokens[k + 2:stop]
            elif jslex.is_punct(after, ",", "}") and token.value in tainted:
                source, value = tainted[token.value], [token]
            else:
                continue
            if source is None:
                continue
            operands = {"".join(t.value for t in value)} | {t.value for t in value if t.value in tainted}
            if _js_guarded(tokens, match, span, operands, paren, constants - _js_shadowed(tokens, match, span)):
                continue
            hits.append((token, source, _js_metadata(tokens, paren, close, tainted, receivers)))
            break
    return hits


# Python --------------------------------------------------------------------

def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _is_route(func):
    for dec in func.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr in _PY_ROUTE_VERBS:
            return True
    return False


def _route_params(func):
    if not _is_route(func):
        return {}
    args = func.args
    positional = list(args.posonlyargs) + list(args.args)
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    pairs = list(zip(positional, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults))
    names = {}
    for arg, default in pairs:
        annotation = arg.annotation
        type_name = _dotted(annotation).rsplit(".", 1)[-1] if annotation is not None else ""
        if arg.arg in _PY_SAFE_PARAMS or type_name in _PY_SAFE_TYPES:
            continue
        if isinstance(default, ast.Call) and _dotted(default.func).rsplit(".", 1)[-1] in ("Depends", "Security"):
            continue
        names[arg.arg] = func.lineno
    return names


def _py_tainted(node, tainted):
    """The line where this value came from the request, or None."""
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id not in tainted:
        return None
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return tainted[sub.id]
        if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) \
                and sub.value.id in ("request", "req") and sub.attr in _PY_SOURCES:
            return sub.lineno
    return None


def _py_constants(tree):
    """Names assigned a literal list, tuple, set or dict of strings at the module's top level (whatever their case)."""
    found = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and _py_literal(node.value):
            found.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return found


def _py_literal(node):
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return bool(node.elts) and all(isinstance(item, ast.Constant) and isinstance(item.value, str)
                                       for item in node.elts)
    if isinstance(node, ast.Dict):
        return bool(node.keys) and all(isinstance(key, ast.Constant) and isinstance(key.value, str)
                                       for key in node.keys)
    if isinstance(node, ast.Call) and _dotted(node.func) in ("set", "frozenset") and node.args:
        return _py_literal(node.args[0])
    return False


def _py_constant(node, constants):
    if _py_literal(node):
        return True
    return isinstance(node, ast.Name) and node.id in constants


def _py_tests(test, operands, constants):
    """(tested, negated): whether the test compares one of `operands` (ast dumps) against constants, and whether it
    passes only when the value is not allowed (not in, !=)."""
    for node in ast.walk(test):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1:
            continue
        left, right, op = node.left, node.comparators[0], node.ops[0]
        if isinstance(op, (ast.In, ast.NotIn)) and ast.dump(left) in operands and _py_constant(right, constants):
            return True, isinstance(op, ast.NotIn) or _inverted(test, node)
        if isinstance(op, (ast.Eq, ast.NotEq)):
            for this, other in ((left, right), (right, left)):
                if ast.dump(this) in operands and isinstance(other, ast.Constant) and isinstance(other.value, str):
                    return True, isinstance(op, ast.NotEq) or _inverted(test, node)
    return False, False


def _inverted(test, compare):
    return any(isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not)
               and any(child is compare for child in ast.walk(node.operand)) for node in ast.walk(test))


def _py_guarded(func, call, operands, constants):
    """True when an if in the function, before the call, tests the value against constants and either returns or
    raises when the test fails, on every path to the call, or holds the call when it passes."""
    for node in ast.walk(func):
        if not isinstance(node, ast.If):
            continue
        tested, negated = _py_tests(node.test, operands, constants)
        if not tested:
            continue
        inside = any(child is call for statement in node.body for child in ast.walk(statement))
        stops = any(isinstance(child, (ast.Return, ast.Raise)) for statement in node.body
                    for child in ast.walk(statement))
        if not negated and inside:
            return True
        if negated and stops and (node.end_lineno or node.lineno) < call.lineno \
                and routedata._py_dominates(func, node, call):
            return True
    return False


def _py_hits(tree):
    hits = []
    constants = _py_constants(tree)
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        tainted = _route_params(func)
        # a name the function assigns or takes as a parameter is not the module's list of that name there
        arguments = func.args.posonlyargs + func.args.args + func.args.kwonlyargs + [
            arg for arg in (func.args.vararg, func.args.kwarg) if arg]
        shadowed = {arg.arg for arg in arguments} | {
            node.id for node in ast.walk(func) if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load)}
        assigns = [n for n in ast.walk(func) if isinstance(n, (ast.Assign, ast.AnnAssign))]
        for node in sorted(assigns, key=lambda n: (n.lineno, n.col_offset)):
            source = _py_tainted(node.value, tainted) if node.value is not None else None
            if source is None:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for name in ast.walk(target):
                    if isinstance(name, ast.Name):
                        tainted.setdefault(name.id, source)
        for call in ast.walk(func):
            if isinstance(call, ast.Call) and _dotted(call.func).endswith("checkout.Session.create"):
                hit = _py_call_hit(func, call, tainted, constants - shadowed)
                if hit:
                    hits.append(hit)
    return sorted(set(hits))


def _py_call_hit(func, call, tainted, constants):
    found = []
    for keyword in call.keywords:
        if keyword.arg in _KEYS and not isinstance(keyword.value, (ast.List, ast.Dict, ast.Tuple)):
            source = _py_tainted(keyword.value, tainted)
            if source is not None and not _py_guarded(func, call, _py_operands(keyword.value, tainted), constants):
                found.append((keyword.value.lineno, keyword.arg, source))
        for node in ast.walk(keyword.value):
            if not isinstance(node, ast.Dict):
                continue
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value in _KEYS:
                    source = _py_tainted(value, tainted)
                    if source is not None and not _py_guarded(func, call, _py_operands(value, tainted), constants):
                        found.append((value.lineno, key.value, source))
    if not found:
        return None
    metadata = any(keyword.arg == "metadata" and _py_tainted(keyword.value, tainted) is not None
                   for keyword in call.keywords)
    line, key, source = min(found)
    return line, key, source, metadata


def _py_operands(value, tainted):
    """The ast dumps of what a guard may test for this value: the value itself and the request names in it."""
    return {ast.dump(value)} | {ast.dump(node) for node in ast.walk(value)
                                if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript))
                                and _py_tainted(node, tainted) is not None}
