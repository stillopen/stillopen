"""CFG-004: error responses that carry internals, and debug modes that serve them.

- message: a response built from an error's text.
  JavaScript responses are res.json/send/end/write (also after .status()), NextResponse.json,
  Response.json, new Response, new NextResponse, reply.send and c.json. Python responses are
  JSONResponse and the other Starlette and Django responses, jsonify, make_response, abort,
  HTTPException, and what a route handler returns.
  Inside a catch or except block, the caught error's message, stack or text (String(err),
  str(e), repr(e), f"{e}", traceback.format_exc()) counts. Elsewhere, a 5xx response built
  from an error's message, details, hint or stack counts: the shape of a database error
  passed straight through.
  A stack trace is reported wherever it is sent. A message is not reported when the status
  is a 4xx, which is how validation errors are answered. Neither is reported when it is only
  sent outside production: a ternary's or conditional expression's arm, or what follows && or
  `and`, whose condition reads the environment (NODE_ENV, isDev, settings.DEBUG), or a response
  under an if that holds only outside production (or after one that returns in production).
- debug:
  - Django DEBUG = True in a settings module that is not for development or tests, unless a
    settings module sets it otherwise (at its top level, or under an if for production);
  - FastAPI(debug=True) or Starlette(debug=True), which return tracebacks on server errors;
  - Flask app.run(debug=True) listening on every interface, whose debugger runs code.
"""
import ast
import re

from lib import events, finding, jslex, trace

CHECK_ID = "CFG-004"
_METHODS = frozenset(("json", "send", "end", "write"))
_RESPONSE_NAMES = frozenset(("res", "response", "resp", "reply", "NextResponse", "Response", "c", "ctx"))
_DETAILS = frozenset(("message", "stack", "details", "hint"))
_ERROR_NAMES = re.compile(r"^(?:e|err|error|exc|exception|ex|[a-z]+Error|[a-z]+_error)$")
_DEV_PATH = re.compile(r"(?i)(?:^|[/_.-])(?:dev|development|local|test|tests|testing|ci)(?:[/_.-]|$)")
_PY_RESPONSES = frozenset(("JSONResponse", "Response", "PlainTextResponse", "HTMLResponse", "ORJSONResponse",
                           "UJSONResponse", "jsonify", "make_response", "JsonResponse", "HttpResponse",
                           "HttpResponseServerError"))
_PY_RAISES = frozenset(("HTTPException", "APIException"))
_ROUTE_DECORATORS = frozenset(("get", "post", "put", "patch", "delete", "route", "api_route", "api_view"))
_PLAIN = {
    "message": dict(
        headline="Error messages show your app's internals to visitors",
        risk="When something fails, your app sends the raw error back, which can name tables, files and libraries "
             "an attacker can use."),
    "debug": dict(
        headline="A debug mode is switched on in code that serves visitors",
        risk="Your app runs with a debug mode on, so failures show visitors detailed internals, and some debug "
             "tools let them run code."),
}
_LOOK_FOR = r"(?i)debug|traceback|except"


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        if jslex.has_directive(tokens, "use client") or _client_path(rel):
            continue
        findings.extend(_findings(ctx, spec, rel, "message", _js_leaks(tokens)))
    overridden = debug_overridden(ctx)
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        findings.extend(_findings(ctx, spec, rel, "message", _py_leaks(tree)))
        for line, what in _py_debug(rel, tree, overridden):
            findings.append(_finding(ctx, spec, rel, line, "debug", what))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


MAX_LOCATIONS = 10


def _findings(ctx, spec, rel, shape, found):
    """One finding per file: an error sent back in several handlers is one problem, listed with every line."""
    if len(found) <= 1:
        return [_finding(ctx, spec, rel, line, shape, what) for line, what in found]
    lines = [line for line, _what in found]
    first_line, first_what = found[0]
    here = ctx.location(rel, first_line)
    others = [ctx.location(rel, line) for line in lines[1:MAX_LOCATIONS]]
    shown = ", ".join(str(line) for line in lines)
    steps = [trace.step("flaw", "The response carries %s" % first_what, here),
             trace.step("note", "The same happens in %d more places in this file: lines %s"
                        % (len(lines) - 1, ", ".join(str(line) for line in lines[1:]))),
             trace.step("impact", "Whoever causes the failure learns table, column, file and library names")]
    return [finding.make_finding(spec, [here] + others, "code", key="%s:%s" % (shape, rel), trace_steps=steps,
                                 actually="%s answers with error text in %d places (lines %s), first with %s."
                                          % (rel, len(lines), shown, first_what),
                                 **_PLAIN[shape])]


def _finding(ctx, spec, rel, line, shape, what):
    here = ctx.location(rel, line)
    if shape == "message":
        steps = [trace.step("flaw", "The response carries %s" % what, here),
                 trace.step("impact", "Whoever causes the failure learns table, column, file and library names")]
        actually = "%s answers with %s." % (rel, what)
    else:
        steps = [trace.step("setting", what, here),
                 trace.step("impact", "A failure shows a detailed page of code and settings, and a debugger can run "
                                      "code")]
        actually = "%s: %s." % (rel, what)
    return finding.make_finding(spec, [here], "code", key="%s:%d" % (shape, line), trace_steps=steps,
                                actually=actually, **_PLAIN[shape])


def _client_path(rel):
    parts = rel.split("/")
    parts = parts[1:] if parts[0] == "src" else parts
    return parts[0] in ("components", "public") or (parts[0] == "pages" and (len(parts) < 2 or parts[1] != "api"))


# JavaScript and TypeScript

_STATUS_NAMES = {"BAD_REQUEST": "400", "UNAUTHORIZED": "401", "PAYMENT_REQUIRED": "402", "FORBIDDEN": "403",
                 "NOT_FOUND": "404", "METHOD_NOT_ALLOWED": "405", "CONFLICT": "409", "GONE": "410",
                 "UNPROCESSABLE_ENTITY": "422", "UNPROCESSABLE_CONTENT": "422", "TOO_MANY_REQUESTS": "429",
                 "INTERNAL_SERVER_ERROR": "500", "NOT_IMPLEMENTED": "501", "BAD_GATEWAY": "502",
                 "SERVICE_UNAVAILABLE": "503", "GATEWAY_TIMEOUT": "504"}
_REQUEST_NAMES = frozenset(("req", "request", "_req", "_request"))


def status_name(name):
    """The code a named status stands for: HTTP_400_BAD_REQUEST and BAD_REQUEST give "400", else ""."""
    match = re.match(r"^HTTP_(\d{3})(?:_|$)", name or "")
    return match.group(1) if match else _STATUS_NAMES.get(name or "", "")


def _code_in(tokens):
    """"5xx" or "4xx" for the status a run of tokens names (a number or a named code), a 5xx winning, else ""."""
    codes = [t.value for t in tokens if t.kind == "num" and len(t.value) == 3]
    codes += [status_name(t.value) for t in tokens if t.kind == "name" and status_name(t.value)]
    if any(code.startswith("5") for code in codes):
        return "5xx"
    if any(code.startswith("4") for code in codes):
        return "4xx"
    return ""


def _catches(tokens, match):
    """(caught name, body start, body end) for catch blocks and Express-style error handlers (err, req, res, next)."""
    found = []
    for i in range(len(tokens) - 3):
        if tokens[i].kind == "name" and tokens[i].value == "catch" and jslex.is_punct(tokens[i + 1], "(") \
                and tokens[i + 2].kind == "name" and i + 1 in match:
            body = match[i + 1] + 1
            if body < len(tokens) and jslex.is_punct(tokens[body], "{") and body in match:
                found.append((tokens[i + 2].value, body, match[body]))
        elif jslex.is_punct(tokens[i], "(") and i in match:
            args = jslex.split_args(tokens, i)
            if len(args) != 4 or args[0][0] >= args[0][1] or args[1][0] >= args[1][1]:
                continue
            first, second = tokens[args[0][0]], tokens[args[1][0]]
            if first.kind != "name" or not _ERROR_NAMES.match(first.value) or second.value not in _REQUEST_NAMES:
                continue
            k = match[i] + 1
            while k < len(tokens) and not jslex.is_punct(tokens[k], "{", ";") and k - match[i] < 6:
                k += 1
            if k < len(tokens) and jslex.is_punct(tokens[k], "{") and k in match:
                found.append((first.value, k, match[k]))
    return found


def _responder(tokens, match, i):
    """The '(' index of a response call at token i, else None."""
    token = tokens[i]
    if token.kind != "name" or i + 1 >= len(tokens) or not jslex.is_punct(tokens[i + 1], "("):
        return None
    before = tokens[i - 1] if i else None
    if token.value in ("Response", "NextResponse") and before is not None and before.value == "new":
        return i + 1
    if token.value not in _METHODS or not jslex.is_punct(before, ".") or i < 2:
        return None
    receiver = tokens[i - 2]
    if receiver.kind == "name" and receiver.value in _RESPONSE_NAMES:
        return i + 1
    if jslex.is_punct(receiver, ")") and (i - 2) in match:
        opener = match[i - 2]
        if opener and tokens[opener - 1].value == "status":
            return i + 1
    return None


def _status(tokens, match, i, paren):
    """"5xx", "4xx" or "" for the status a response call sets: a status key, a later positional code
    (Hono's c.json(body, 400)) or a .status(...) before it."""
    for start, stop in jslex.split_args(tokens, paren):
        for k in range(start, stop - 2):
            if tokens[k].value in ("status", "statusCode") and jslex.is_punct(tokens[k + 1], ":"):
                code = _code_in(tokens[k + 2:jslex.scan_to_comma(tokens, k + 2, stop)])
                if code:
                    return code
    for start, stop in jslex.split_args(tokens, paren)[1:]:
        if not jslex.is_punct(tokens[start], "{"):
            code = _code_in(tokens[start:stop])
            if code:
                return code
    if i >= 3 and jslex.is_punct(tokens[i - 2], ")") and (i - 2) in match:
        opener = match[i - 2]
        if tokens[opener - 1].value == "status":
            return _code_in(tokens[opener + 1:i - 2])
    return ""


def _plain(args):
    """Arguments with TypeScript casts removed: (error as Error).message reads as error.message."""
    out = []
    k = 0
    while k < len(args):
        token = args[k]
        if token.kind == "name" and token.value == "as" and out:
            k += 1
            while k < len(args) and (args[k].kind == "name" or jslex.is_punct(args[k], ".", "<", ">", "[", "]")):
                k += 1
            continue
        out.append(token)
        k += 1
    changed = True
    while changed:
        changed = False
        for j in range(len(out) - 2):
            if jslex.is_punct(out[j], "(") and out[j + 1].kind == "name" and jslex.is_punct(out[j + 2], ")") \
                    and not (j and out[j - 1].kind == "name"):
                out = out[:j] + [out[j + 1]] + out[j + 3:]
                changed = True
                break
    return out


def _derived(tokens, match, caught, start, end):
    """{local name: what it holds} for `const message = err.message` (or a ternary on it) inside a catch."""
    found = {}
    for k in range(start, end - 3):
        if tokens[k].kind == "name" and tokens[k].value in ("const", "let", "var") and tokens[k + 1].kind == "name" \
                and jslex.is_punct(tokens[k + 2], "="):
            stop = min(events.statement_end(tokens, match, k + 3), end)
            what = _js_error_text(tokens[k + 3:stop], caught, "", False, {})
            if what:
                found[tokens[k + 1].value] = what
    return found


# Conditions that tell development from production: a comparison with an environment's name (NODE_ENV ===
# "development", !== "production"), a flag named for it (isDev, __DEV__, DEBUG, isProd), negated or combined.
_DEV_NAME = re.compile(r"(?i)^(?:__dev__|(?:is_?)?(?:dev|development|debug|local)(?:_?(?:mode|env))?)$")
_PROD_NAME = re.compile(r"(?i)^(?:is_?)?(?:prod|production)(?:_?(?:mode|env))?$")
_PROD_WORDS = frozenset(("production", "prod"))
_DEV_WORDS = frozenset(("development", "dev", "local", "test"))
_FLIP = {"dev": "prod", "prod": "dev", None: None}


def _combine(readings, op):
    """The reading of readings joined by && or ||: "dev" when it can hold only outside production, "prod" when it
    holds in production, else None."""
    if op == "and":
        return "dev" if "dev" in readings else ("prod" if all(r == "prod" for r in readings) else None)
    return "dev" if all(r == "dev" for r in readings) else ("prod" if "prod" in readings else None)


def _word_reading(word, equal):
    """The reading of a comparison of the environment's name with word (== when equal, else !=)."""
    word = word.lower()
    if word in _PROD_WORDS:
        return "prod" if equal else "dev"
    if word in _DEV_WORDS:
        return "dev" if equal else "prod"
    return None


def _js_split(tokens, match, a, b, op):
    """tokens[a:b] split at the top-level op, as (start, stop) ranges."""
    parts, start, k = [], a, a
    while k < b:
        if jslex.is_punct(tokens[k], *jslex.OPEN) and k in match:
            k = match[k] + 1
            continue
        if jslex.is_punct(tokens[k], op):
            parts.append((start, k))
            start = k + 1
        k += 1
    parts.append((start, b))
    return parts


def _js_reading(tokens, match, a, b):
    """"dev" for a condition in tokens[a:b] that holds only outside production, "prod" for one that holds in
    production, else None."""
    while a < b and jslex.is_punct(tokens[a], "(") and match.get(a) == b - 1:
        a, b = a + 1, b - 1
    if a >= b:
        return None
    for op, name in (("||", "or"), ("&&", "and")):
        parts = _js_split(tokens, match, a, b, op)
        if len(parts) > 1:
            return _combine([_js_reading(tokens, match, x, y) for x, y in parts], name)
    if jslex.is_punct(tokens[a], "!"):
        return _FLIP[_js_reading(tokens, match, a + 1, b)]
    for op in ("===", "==", "!==", "!="):
        parts = _js_split(tokens, match, a, b, op)
        if len(parts) == 2:
            words = [tokens[x].value for x, y in parts if y - x == 1 and tokens[x].kind == "str"]
            if len(words) != 1 or any(_js_from_request(tokens, x, y) for x, y in parts):
                return None
            return _word_reading(words[0], op in ("===", "=="))
    if all(t.kind == "name" or jslex.is_punct(t, ".", "?.") for t in tokens[a:b]) and tokens[b - 1].kind == "name" \
            and not _js_from_request(tokens, a, b):
        name = tokens[b - 1].value
        return "dev" if _DEV_NAME.match(name) else ("prod" if _PROD_NAME.match(name) else None)
    return None


_REQUEST_PARTS = frozenset(("query", "body", "headers", "params", "searchParams", "cookies", "nextUrl", "url",
                            "query_params", "path_params", "args", "form", "GET", "POST", "META", "COOKIES"))


def _js_from_request(tokens, a, b):
    """True when tokens[a:b] reads the request (req.query.debug): whoever sends it chooses it, so it tells nothing
    about the environment."""
    names = [t.value for t in tokens[a:b] if t.kind == "name"]
    return bool(names) and (names[0] in _REQUEST_NAMES or bool(set(names) & _REQUEST_PARTS))


def _js_arm_gated(tokens, match, s, e, pos):
    """True when tokens[pos], in the expression tokens[s:e], is in a ternary's arm or after an && that only runs
    outside production."""
    question = [k for k in _js_tops(tokens, match, s, e) if jslex.is_punct(tokens[k], "?")]
    if question and question[0] < pos:
        q = question[0]
        colon = [k for k in _js_tops(tokens, match, q + 1, e) if jslex.is_punct(tokens[k], ":")]
        reading = _js_reading(tokens, match, s, q)
        if colon and q < pos < colon[0]:
            return reading == "dev"
        if colon and pos > colon[0]:
            return reading == "prod"
        return False
    ands = [k for k in _js_tops(tokens, match, s, e) if jslex.is_punct(tokens[k], "&&") and k < pos]
    return any(_js_reading(tokens, match, s, d) == "dev" for d in ands)


def _js_tops(tokens, match, a, b):
    """Indices of the top-level tokens of tokens[a:b]."""
    k = a
    while k < b:
        yield k
        k = match[k] + 1 if jslex.is_punct(tokens[k], *jslex.OPEN) and k in match else k + 1


def _js_gated(tokens, match, pos):
    """True when tokens[pos] is only sent outside production: in a ternary's arm, or after an &&, whose condition
    reads the environment (stack: NODE_ENV === "production" ? undefined : err.stack, ...(isDev && { stack })), at
    any level of the brackets around it."""
    while True:
        opener = events.enclosing(tokens, match, pos)
        a = opener + 1 if opener is not None else 0
        b = match.get(opener, len(tokens)) if opener is not None else len(tokens)
        s, e = a, b
        while s < b:
            e = jslex.scan_to_comma(tokens, s, b)
            if pos < e or e >= b:
                break
            s = e + 1
        if s < e and jslex.is_punct(tokens[s], "..."):
            s += 1
        if s + 1 < e and tokens[s].kind in ("name", "str") and jslex.is_punct(tokens[s + 1], ":"):
            s += 2
        if _js_arm_gated(tokens, match, s, e, pos):
            return True
        if opener is None:
            return False
        pos = opener


def _js_branch_gated(tokens, match, i):
    """True when the response at tokens[i] only runs outside production: in the statement of an if whose condition
    holds only there, in the else of one that holds in production, or after a guard that returns or throws when it
    does."""
    level = events.enclosing(tokens, match, i)
    while True:
        start = level + 1 if level is not None else 0
        for k in _js_tops(tokens, match, start, i):
            token = tokens[k]
            if token.kind != "name" or token.value not in ("if", "else"):
                continue
            if token.value == "else":
                consequent = k + 1
                head = _js_if_before(tokens, match, k)
                if head is not None and consequent <= i < events.statement_end(tokens, match, consequent) \
                        and _js_reading(tokens, match, head[0], head[1]) == "prod":
                    return True
                continue
            if k + 1 >= len(tokens) or not jslex.is_punct(tokens[k + 1], "(") or (k + 1) not in match:
                continue
            close = match[k + 1]
            end = events.statement_end(tokens, match, close + 1)
            reading = _js_reading(tokens, match, k + 2, close)
            if close < i < end and reading == "dev":
                return True
            if end <= i and reading == "prod" and _js_exits(tokens, match, close + 1, end) \
                    and not (end < len(tokens) and tokens[end].value == "else"):
                return True
        if level is None:
            return False
        level = events.enclosing(tokens, match, level)


def _js_if_before(tokens, match, at):
    """The condition range of the if whose statement ends just before the else at tokens[at], else None."""
    j = at - 1
    if j >= 0 and jslex.is_punct(tokens[j], ";"):
        j -= 1
    if j >= 0 and jslex.is_punct(tokens[j], "}") and j in match:
        j = match[j] - 1
        if j >= 0 and jslex.is_punct(tokens[j], ")") and j in match and match[j] >= 1 \
                and tokens[match[j] - 1].value == "if":
            return match[j] + 1, j
    return None


def _js_exits(tokens, match, start, end):
    """True when the statement tokens[start:end] returns or throws: it starts with one, or is a block holding one at
    its own level."""
    if start >= end:
        return False
    if tokens[start].value in ("return", "throw"):
        return True
    if jslex.is_punct(tokens[start], "{") and start in match:
        return any(tokens[k].value in ("return", "throw") and tokens[k].kind == "name"
                   for k in _js_tops(tokens, match, start + 1, match[start]))
    return False


def _js_leaks(tokens):
    match = events.pairs(tokens)
    catches = _catches(tokens, match)
    found = []
    for i in range(1, len(tokens) - 1):
        paren = _responder(tokens, match, i)
        if paren is None or paren not in match:
            continue
        if _js_branch_gated(tokens, match, i):
            continue
        args = tokens[paren + 1:match[paren]]
        status = _status(tokens, match, i, paren)
        inside = [(name, start, end) for name, start, end in catches if start < i < end]
        caught, derived = None, {}
        if inside:
            caught, start, end = min(inside, key=lambda c: c[2] - c[1])
            derived = _derived(tokens, match, caught, start, i)
        what = _js_error_text(args, caught, status, status == "4xx", derived)
        if what:
            line = tokens[i - 1].line if tokens[i - 1].value == "new" else tokens[i].line
            found.append((line, what))
    return sorted(set(found))


def _js_error_text(args, caught, status, client, derived):
    """What error text a response's arguments carry, or None. Text only sent outside production (_js_gated) does not
    count."""
    args = _plain(args)
    server = status.startswith("5")
    match = events.pairs(args)
    fields = []
    for k, token in enumerate(args):
        if token.kind != "name" or (k and jslex.is_punct(args[k - 1], ".", "?.")):
            continue
        if _js_gated(args, match, k):
            continue
        dotted = k + 2 < len(args) and jslex.is_punct(args[k + 1], ".", "?.")
        fields.append((k, token, args[k + 2].value if dotted else None))
    if any(field == "stack" and (token.value == caught or _ERROR_NAMES.match(token.value))
           for _k, token, field in fields):
        return "the error's stack trace"
    if client:
        return None
    for k, token, field in fields:
        if token.value == caught:
            if field in _DETAILS or field == "toString":
                return "the caught error's %s" % ("text" if field == "toString" else field)
            if k > 1 and args[k - 1].value == "(" and args[k - 2].value == "String":
                return "the caught error as text"
        elif token.value in derived and field is None and not (
                k + 1 < len(args) and jslex.is_punct(args[k + 1], ":")):
            return derived[token.value]
        elif server and field in _DETAILS and _ERROR_NAMES.match(token.value):
            return "the error's %s" % field
    return None


# Python

def _py_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _py_reading(node):
    """"dev" for a condition that holds only outside production (settings.DEBUG, ENV != "production",
    os.getenv("DEBUG")), "prod" for one that holds in production, else None. What the request holds tells
    nothing."""
    if isinstance(node, ast.BoolOp):
        return _combine([_py_reading(value) for value in node.values],
                        "and" if isinstance(node.op, ast.And) else "or")
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _FLIP[_py_reading(node.operand)]
    if _py_from_request(node):
        return None
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        op, sides = node.ops[0], [node.left, node.comparators[0]]
        words = [side.value for side in sides if isinstance(side, ast.Constant) and isinstance(side.value, str)]
        if isinstance(op, (ast.Eq, ast.NotEq)) and len(words) == 1:
            return _word_reading(words[0], isinstance(op, ast.Eq))
        listed = sides[1]
        if isinstance(op, (ast.In, ast.NotIn)) and isinstance(listed, (ast.Tuple, ast.List, ast.Set)) and listed.elts \
                and all(isinstance(item, ast.Constant) and isinstance(item.value, str) for item in listed.elts):
            readings = [_word_reading(item.value, True) for item in listed.elts]
            reading = "dev" if all(r == "dev" for r in readings) else (
                "prod" if all(r == "prod" for r in readings) else None)
            return reading if isinstance(op, ast.In) else _FLIP[reading]
        return None
    if isinstance(node, (ast.Name, ast.Attribute)):
        name = _py_name(node)
    elif isinstance(node, ast.Call) and _py_name(node.func) in ("getenv", "get") and node.args \
            and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) \
            and any(isinstance(part, ast.Name) and part.id in ("os", "environ") or
                    isinstance(part, ast.Attribute) and part.attr == "environ" for part in ast.walk(node.func)):
        name = node.args[0].value      # os.getenv("DEBUG"), os.environ.get("DEBUG")
    else:
        return None
    return "dev" if _DEV_NAME.match(name) else ("prod" if _PROD_NAME.match(name) else None)


def _py_from_request(node):
    return any(isinstance(part, ast.Name) and part.id in _REQUEST_NAMES or
               isinstance(part, ast.Attribute) and part.attr in _REQUEST_PARTS for part in ast.walk(node))


def _py_walk(node):
    """ast.walk, less what is only sent outside production: the arm of a conditional expression, or what follows an
    `and`, whose condition reads the environment ("trace": traceback.format_exc() if settings.DEBUG else None)."""
    todo = [node]
    while todo:
        current = todo.pop(0)
        if isinstance(current, ast.IfExp):
            reading = _py_reading(current.test)
            todo.extend([current.test] + ([] if reading == "dev" else [current.body])
                        + ([] if reading == "prod" else [current.orelse]))
        elif isinstance(current, ast.BoolOp) and isinstance(current.op, ast.And):
            for value in current.values:
                todo.append(value)
                if _py_reading(value) == "dev":
                    break
        else:
            todo.extend(ast.iter_child_nodes(current))
        yield current


def _py_gated(parents, node, stop):
    """True when the statement holding node only runs outside production, up to the stop node: in the body of an
    if that holds only there, in the else of one that holds in production, or after such an if that returns or
    raises."""
    child = node
    parent = parents.get(id(child))
    while parent is not None and child is not stop:
        if isinstance(parent, ast.If):
            reading = _py_reading(parent.test)
            if (reading == "dev" and any(child is item for item in parent.body)) or (
                    reading == "prod" and any(child is item for item in parent.orelse)):
                return True
        for field in ("body", "orelse", "finalbody", "handlers"):
            items = getattr(parent, field, None)
            if not isinstance(items, list) or not any(child is item for item in items):
                continue
            for item in items[:[k for k, x in enumerate(items) if x is child][0]]:
                if isinstance(item, ast.If) and not item.orelse and _py_reading(item.test) == "prod" \
                        and item.body and isinstance(item.body[-1], (ast.Return, ast.Raise)):
                    return True
        child, parent = parent, parents.get(id(parent))
    return False


def _py_error_text(node, caught):
    """What error text node carries: the stack, str(e), repr(e), f"{e}", e.args, else None. What is only sent
    outside production does not count (_py_walk)."""
    for child in _py_walk(node):
        if isinstance(child, ast.Call):
            name = _py_name(child.func)
            if name in ("format_exc", "format_exception", "format_tb", "format_stack"):
                return "the stack trace"
            if name in ("str", "repr") and child.args and isinstance(child.args[0], ast.Name) \
                    and child.args[0].id == caught:
                return "the caught error as text"
        if isinstance(child, ast.FormattedValue) and isinstance(child.value, ast.Name) and child.value.id == caught:
            return "the caught error as text"
        if isinstance(child, ast.Attribute) and isinstance(child.value, ast.Name) and child.value.id == caught \
                and child.attr in ("args", "message", "detail", "orig", "pgerror"):
            return "the caught error's %s" % child.attr
    return None


def _py_code(node):
    """The code a status value names: 400, status.HTTP_400_BAD_REQUEST or HTTPStatus.BAD_REQUEST give "400"."""
    if isinstance(node, ast.Constant):
        return str(node.value)
    return status_name(_py_name(node))


def _py_status(node):
    """The status code a response or raise sets, as text, or ""."""
    if isinstance(node, ast.Tuple) and len(node.elts) > 1:
        return _py_code(node.elts[1])
    if isinstance(node, ast.Call):
        for keyword in node.keywords:
            if keyword.arg in ("status_code", "status", "code"):
                return _py_code(keyword.value)
        if _py_name(node.func) in ("HTTPException", "abort") and node.args:
            return _py_code(node.args[0])
    return ""


def _route_handler(function):
    for decorator in getattr(function, "decorator_list", []):
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if _py_name(target) in _ROUTE_DECORATORS:
            return True
    return False


def _py_leaks(tree):
    parents = events.py_parents(tree)
    found = []
    for handler in ast.walk(tree):
        if not isinstance(handler, ast.ExceptHandler) or not handler.name:
            continue
        function = parents.get(id(handler))
        while function is not None and not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = parents.get(id(function))
        in_route = function is not None and _route_handler(function)
        for node in ast.walk(handler):
            target = None
            if isinstance(node, ast.Return) and node.value is not None:
                value = node.value
                call = value if isinstance(value, ast.Call) else (
                    value.elts[0] if isinstance(value, ast.Tuple) and value.elts and isinstance(value.elts[0], ast.Call)
                    else None)
                if (call is not None and _py_name(call.func) in _PY_RESPONSES) or in_route:
                    target = value
            elif isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) \
                    and _py_name(node.exc.func) in _PY_RAISES:
                target = node.exc
            elif isinstance(node, ast.Call) and _py_name(node.func) == "abort":
                target = node
            if target is None or _py_gated(parents, node, function):
                continue
            what = _py_error_text(target, handler.name)
            if not what:
                continue
            status = _py_status(target) or (_py_status(target.elts[0]) if isinstance(target, ast.Tuple) else "")
            if status.startswith("4") and what != "the stack trace":
                continue
            found.append((node.lineno, what))
    return sorted(set(found))


def _settings_module(rel):
    return rel.rsplit("/", 1)[-1].startswith("settings") or "/settings/" in "/" + rel


def _debug_assignments(tree):
    """Module-level `DEBUG = ...` assignments."""
    return [node for node in getattr(tree, "body", []) if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "DEBUG" for target in node.targets)]


def _production_debug_assignments(tree):
    """`DEBUG = ...` assignments under a module-level if that holds in production (in its body) or only outside it
    (in its else): if os.environ.get("DJANGO_ENV") == "production": DEBUG = False."""
    found = []

    def visit(statements, production):
        for node in statements:
            if isinstance(node, ast.If):
                reading = _py_reading(node.test)
                visit(node.body, production or reading == "prod")
                visit(node.orelse, production or reading == "dev")
            elif production and isinstance(node, ast.Assign) and any(
                    isinstance(target, ast.Name) and target.id == "DEBUG" for target in node.targets):
                found.append(node)
    visit(getattr(tree, "body", []), False)
    return found


def debug_overridden(ctx):
    """True when some settings module sets DEBUG to anything but True, so a base module's True is overridden: at its
    top level, or under an if that holds in production."""
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel) if _settings_module(rel) else None
        if tree is not None and any(not (isinstance(node.value, ast.Constant) and node.value.value is True)
                                    for node in _debug_assignments(tree) + _production_debug_assignments(tree)):
            return True
    return False


def _py_debug(rel, tree, overridden=False):
    found = []
    if _settings_module(rel) and not _DEV_PATH.search(rel) and not overridden:
        for node in _debug_assignments(tree):
            if isinstance(node.value, ast.Constant) and node.value.value is True:
                found.append((node.lineno, "Django runs with DEBUG = True"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _py_name(node.func)
        keywords = {k.arg: k.value for k in node.keywords if k.arg}
        debug = keywords.get("debug")
        on = isinstance(debug, ast.Constant) and debug.value is True
        if name in ("FastAPI", "Starlette") and on:
            found.append((node.lineno, "%s(debug=True) sends tracebacks in error responses" % name))
        host = keywords.get("host")
        if name == "run" and on and isinstance(host, ast.Constant) and host.value in ("0.0.0.0", "::"):
            found.append((node.lineno, "The Flask debugger, which runs code, listens on every network interface"))
    return sorted(set(found))
