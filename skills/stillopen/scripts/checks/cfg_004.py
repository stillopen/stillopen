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
  is a 4xx, which is how validation errors are answered: a number, a three-digit string, a
  named code, a const that can only hold 4xx codes, or a `res.status(400);` standing before
  the response in its block. Under `if (err instanceof Error)` a 4xx does not count, since
  every error, a database one too, is an Error. Under `if (err instanceof AppError)`, for a
  class the project declares (`class AppError extends ...`), the message is the app's own
  and is not reported whatever the status. An error's message used only as the key of a
  table (CODES[err.message]) is not sent. A failed Stripe signature check's message still
  counts: since stripe-node 23.2.0 it can name the length and last four characters of the
  signing secret. Neither a stack nor a message is reported when it is only sent outside
  production: a ternary's or conditional expression's arm, or what follows && or `and`,
  whose condition reads the environment (NODE_ENV, isDev, settings.DEBUG), or a response
  under an if that holds only outside production (or after one that returns in production). A response reached
  only after the request has shown a secret in a header is not reported either (routedata.js_secret_gated), nor one
  only staff reach (_admins_only): every route holding it is under an admin path and checks for an admin before
  the try whose catch sends it. Nor is the message a catch sends when nothing in its try can throw an internal error
  (_nothing_internal): each call there is known to throw only text of the platform or none (reading the request, fetch,
  JSON, a Supabase query, which returns its error), or is a function of the project of which the same is true, every
  throw carries text the app wrote, or all that is left runs after a webhook's signature was checked, so that only its
  sender reads the answer. One call that cannot be placed keeps the finding.
- debug:
  - Django DEBUG = True in a settings module that is not for development or tests, unless a
    settings module sets it otherwise (at its top level, or under an if for production);
  - FastAPI(debug=True) or Starlette(debug=True), which return tracebacks on server errors;
  - Flask app.run(debug=True) listening on every interface, whose debugger runs code.
"""
import ast
import json
import re

from lib import events, finding, handlers, jslex, routedata, trace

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
_STAFF_SEGMENTS = frozenset(("admin", "admins", "staff"))
# Words the lexer gives as names that may stand before a parenthesis without being a call.
_JS_KEYWORDS = frozenset(("if", "for", "while", "switch", "catch", "function", "return", "await", "typeof", "void",
                          "yield", "new", "do", "else", "with", "delete", "in", "of", "instanceof"))


def run(ctx, spec):
    findings = []
    classes = project_classes(ctx)
    routes = {}
    for handler in handlers.handlers(ctx):
        routes.setdefault(handler.source if handler.language == "js" else handler.file, []).append(handler)
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        if jslex.has_directive(tokens, "use client") or _client_path(rel):
            continue
        leaks = [(line, what) for line, what, at in _js_leaks(tokens, classes | _framework_classes(tokens))
                 if not _nothing_internal(ctx, rel, tokens, at, what)
                 and not _behind_a_secret(ctx, rel, tokens, line)
                 and not _admins_only(ctx, rel, line, routes.get(rel, ()))]
        findings.extend(_findings(ctx, spec, rel, "message", leaks))
    overridden = debug_overridden(ctx)
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        leaks = [(line, what) for line, what in _py_leaks(tree)
                 if not _admins_only(ctx, rel, line, routes.get(rel, ()))]
        findings.extend(_findings(ctx, spec, rel, "message", leaks))
        for line, what in _py_debug(rel, tree, overridden):
            findings.append(_finding(ctx, spec, rel, line, "debug", what))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


MAX_LOCATIONS = 10


def _behind_a_secret(ctx, rel, tokens, line):
    """True when the response on a line is reached only by a request that showed a secret (routedata.js_secret_gated):
    a scheduler's or another server's call proven with a shared secret, whose holder already runs the code."""
    at = next((i for i, token in enumerate(tokens) if token.line == line), None)
    return at is not None and routedata.js_secret_gated(ctx, rel, at)


def _admins_only(ctx, rel, line, routes):
    """True when the response on a line is sent only to staff: it sits in one or more route handlers, every one of
    them served under an admin path (/admin/, /admins/, /staff/) and checking for an admin before the try whose catch
    sends it (or before the response, outside a catch), by a call, middleware or a dependency
    (routedata.admin_gated). Both are needed: an admin path alone is no check, and an admin check alone may be for an
    admin of a customer's own account (requireRole("admin") in a workspace), who is a customer like any other."""
    holders = []
    for handler in routes:
        if handler.language == "py":
            body = handler.body
            if body.lineno <= line <= (body.end_lineno or body.lineno):
                holders.append((handler, _py_anchor(body, line)))
        else:
            tokens = ctx.tokens(rel)
            at = next((i for i in range(*handler.body) if tokens[i].line == line), None)
            if at is not None:
                anchor = _js_anchor(tokens, events.pairs(tokens), at)
                holders.append((handler, _js_checked_first(tokens, events.pairs(tokens), anchor) or anchor))
    return bool(holders) and all(_STAFF_SEGMENTS & set(handler.path.lower().split("/"))
                                 and routedata.admin_gated(ctx, handler, before) for handler, before in holders)


def _js_checked_first(tokens, match, anchor):
    """When tokens[anchor] is a try whose first call is an admin check (requireAdmin(), isAdmin(user)), with only
    calls that read the signed-in user before it (getSession, getUser), the index just after that check, else None:
    what fails in the try after the check reaches only staff."""
    if tokens[anchor].value != "try" or not jslex.is_punct(tokens[anchor + 1], "{") or (anchor + 1) not in match:
        return None
    for k in range(anchor + 2, match[anchor + 1]):
        if tokens[k].kind != "name" or not jslex.is_punct(tokens[k + 1], "(") or tokens[k].value in _JS_KEYWORDS:
            continue
        if routedata.admin_check_name(tokens[k].value):
            return k + 1
        if not routedata.is_user_call(tokens[k].value):
            return None
    return None


def _js_anchor(tokens, match, at):
    """The index of the try whose catch holds tokens[at] (the innermost), else at."""
    k = at
    while True:
        opener = events.enclosing(tokens, match, k)
        if opener is None:
            return at
        if jslex.is_punct(tokens[opener], "{"):
            j = opener - 1
            if j >= 0 and jslex.is_punct(tokens[j], ")") and j in match and match[j] >= 1:
                j = match[j] - 1
            if j >= 1 and tokens[j].value == "catch" and jslex.is_punct(tokens[j - 1], "}") and (j - 1) in match:
                return max(match[j - 1] - 1, 0)
        k = opener


def _py_anchor(function, line):
    """The line of the try whose except holds a line (the innermost), else the line."""
    found = line
    for node in ast.walk(function):
        if isinstance(node, ast.Try) and any(handler.lineno <= line <= (handler.end_lineno or handler.lineno)
                                             for handler in node.handlers):
            found = node.lineno if found == line or node.lineno > found else found
    return found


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
    """"5xx" or "4xx" for the status a run of tokens names (a number, a three-digit string such as res.status('402'),
    which Express 4 and Node send as that number, or a named code), a 5xx winning, else ""."""
    codes = [t.value for t in tokens if t.kind in ("num", "str") and len(t.value) == 3 and t.value.isdigit()]
    codes += [status_name(t.value) for t in tokens if t.kind == "name" and status_name(t.value)]
    if any(code.startswith("5") for code in codes):
        return "5xx"
    if any(code.startswith("4") for code in codes):
        return "4xx"
    return ""


def _arm_codes(tokens, match, a, b):
    """The codes tokens[a:b] can take: one for a literal or a named code, each arm's for a ternary (its condition
    left aside), and "" for anything else, such as a value read from the error."""
    while a < b and jslex.is_punct(tokens[a], "(") and match.get(a) == b - 1:
        a, b = a + 1, b - 1
    tops = list(_js_tops(tokens, match, a, b))
    question = next((k for k in tops if jslex.is_punct(tokens[k], "?")), None)
    if question is not None:
        depth = 0
        for k in tops:
            if k <= question:
                continue
            if jslex.is_punct(tokens[k], "?"):
                depth += 1
            elif jslex.is_punct(tokens[k], ":"):
                if not depth:
                    return _arm_codes(tokens, match, question + 1, k) + _arm_codes(tokens, match, k + 1, b)
                depth -= 1
        return [""]
    if b - a == 1 and tokens[a].kind in ("num", "str") and len(tokens[a].value) == 3 and tokens[a].value.isdigit():
        return [tokens[a].value]
    if b > a and all(t.kind == "name" or jslex.is_punct(t, ".") for t in tokens[a:b]) and tokens[b - 1].kind == "name":
        return [status_name(tokens[b - 1].value)]
    return [""]


def js_const_value(tokens, match, name, before):
    """(index of the name, value start, value end) of the nearest `const name = value` before tokens[before] in a
    block around it, else None. A const holds that value wherever it is seen."""
    for k in range(before - 3, -1, -1):
        if not (tokens[k].kind == "name" and tokens[k].value == "const" and tokens[k + 1].value == name
                and tokens[k + 1].kind == "name" and jslex.is_punct(tokens[k + 2], "=")):
            continue
        block = events.enclosing(tokens, match, k)
        if block is not None and not block < before < match.get(block, -1):
            continue
        end = events.statement_end(tokens, match, k + 3)
        if end > k + 3 and jslex.is_punct(tokens[end - 1], ";"):
            end -= 1
        return k + 1, k + 3, end
    return None


def _const_status(tokens, match, name, before):
    """"5xx" or "4xx" when name is a const (js_const_value) that can only hold codes of that class
    (const status = err.code === "UNAUTHORIZED" ? 401 : 400), else ""."""
    value = js_const_value(tokens, match, name, before)
    if value is None:
        return ""
    codes = _arm_codes(tokens, match, value[1], value[2])
    if any(not code for code in codes):
        return ""
    if any(code.startswith("5") for code in codes):
        return "5xx"
    return "4xx" if all(code.startswith("4") for code in codes) else ""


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
    (Hono's c.json(body, 400)), a .status(...) before it, or a statement before it in the same block that sets the
    status of the same response (res.status(400); or res.statusCode = 400;). A status given as a const's name, a
    `status:` value or shorthand ({ status }), is read from the const (_const_status)."""
    for start, stop in jslex.split_args(tokens, paren):
        for k in range(start, stop):
            if tokens[k].value not in ("status", "statusCode") or tokens[k].kind != "name":
                continue
            if k + 2 < stop and jslex.is_punct(tokens[k + 1], ":"):
                end = jslex.scan_to_comma(tokens, k + 2, stop)
                code = _code_in(tokens[k + 2:end])
                if not code and end - k == 3 and tokens[k + 2].kind == "name":
                    code = _const_status(tokens, match, tokens[k + 2].value, i)
                if code:
                    return code
            elif jslex.is_punct(tokens[k - 1], "{", ",") and k + 1 < len(tokens) \
                    and jslex.is_punct(tokens[k + 1], "}", ",") \
                    and jslex.is_punct(tokens[events.enclosing(tokens, match, k) or 0], "{"):
                code = _const_status(tokens, match, tokens[k].value, i)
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
            inside = tokens[opener + 1:i - 2]
            code = _code_in(inside)
            if not code and len(inside) == 1 and inside[0].kind == "name":
                code = _const_status(tokens, match, inside[0].value, i)
            return code
    if i >= 2 and tokens[i - 2].kind == "name" and jslex.is_punct(tokens[i - 1], "."):
        return _status_set_before(tokens, match, i - 2)
    return ""


def _status_set_before(tokens, match, at):
    """The status the last statement before tokens[at] in its block sets on the same response (`res.status(400);`
    or `res.statusCode = 400;` standing alone), else ""."""
    receiver = tokens[at].value
    block = events.enclosing(tokens, match, at)
    start = block + 1 if block is not None else 0
    code = ""
    for k in _js_tops(tokens, match, start, at):
        if tokens[k].kind != "name" or tokens[k].value != receiver or k + 3 >= at \
                or not jslex.is_punct(tokens[k + 1], ".") or (k > start and not (
                    jslex.is_punct(tokens[k - 1], ";", "{", "}") or tokens[k - 1].line < tokens[k].line)):
            continue
        if tokens[k + 2].value == "status" and jslex.is_punct(tokens[k + 3], "(") and (k + 3) in match:
            after = match[k + 3] + 1
            if after <= at and (jslex.is_punct(tokens[after], ";") or tokens[after].line > tokens[after - 1].line):
                inside = tokens[k + 4:match[k + 3]]
                code = _code_in(inside) or (_const_status(tokens, match, inside[0].value, at)
                                            if len(inside) == 1 and inside[0].kind == "name" else "")
        elif tokens[k + 2].value == "statusCode" and jslex.is_punct(tokens[k + 3], "="):
            code = _code_in(tokens[k + 4:events.statement_end(tokens, match, k + 4)])
    return code


def _plain(args):
    """Arguments with TypeScript casts removed: (error as Error).message reads as error.message."""
    out = []
    k = 0
    while k < len(args):
        token = args[k]
        if token.kind == "name" and token.value == "as" and out:
            k += 1
            while k < len(args) and (args[k].kind == "name" or jslex.is_punct(args[k], ".", "<", ">") or (
                    jslex.is_punct(args[k], "[") and k + 1 < len(args) and jslex.is_punct(args[k + 1], "]"))):
                k += 2 if jslex.is_punct(args[k], "[") else 1     # string[] is a type; the ] of CODES[x as K] is not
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


js_branch_gated = _js_branch_gated      # SEC-004 reads the same gates for log lines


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


def js_if_conditions(tokens, match, i):
    """The condition ranges (start, stop) of the ifs whose statement holds tokens[i], innermost first. An else
    branch is not its if's statement. match is events.pairs(tokens)."""
    found = []
    level = events.enclosing(tokens, match, i)
    while True:
        start = level + 1 if level is not None else 0
        for k in _js_tops(tokens, match, start, i):
            if tokens[k].kind == "name" and tokens[k].value == "if" and k + 1 < len(tokens) \
                    and jslex.is_punct(tokens[k + 1], "(") and (k + 1) in match:
                close = match[k + 1]
                if close < i < events.statement_end(tokens, match, close + 1):
                    found.append((k + 2, close))
        if level is None:
            return found
        level = events.enclosing(tokens, match, level)


def js_if_terms(tokens, match, i):
    """The terms that must all hold for tokens[i] to run, as (start, stop) ranges: each top-level && term of the
    conditions of the ifs whose statement holds it (js_if_conditions), less the brackets around it."""
    found = []
    for a, b in js_if_conditions(tokens, match, i):
        for x, y in _js_split(tokens, match, a, b, "&&"):
            while x < y and jslex.is_punct(tokens[x], "(") and match.get(x) == y - 1:
                x, y = x + 1, y - 1
            found.append((x, y))
    return found


def _instance_tests(tokens, match, i, caught):
    """The classes the caught error is tested against (`if (err instanceof AppError)`, also as one term of an &&)
    by the ifs whose statement holds tokens[i]."""
    found = set()
    for x, y in js_if_terms(tokens, match, i):
        if y - x >= 3 and tokens[x].value == caught and tokens[x + 1].value == "instanceof" \
                and tokens[y - 1].kind == "name" and all(t.kind == "name" or jslex.is_punct(t, ".")
                                                         for t in tokens[x + 2:y]):
            found.add(tokens[y - 1].value)
    return found


# Error classes a framework provides for messages the app writes for its users, by the module they come from: Wasp's
# HttpError (new HttpError(403, "You can't do this!")), whose message Wasp itself sends to the client for 4xx and
# withholds otherwise "to prevent information leakage" (wasp.sh/docs/features/data/operations/queries, Error Handling).
_FRAMEWORK_ERRORS = {"wasp/server": ("HttpError",), "wasp/errors": ("HttpError",)}


def _framework_classes(tokens):
    """The local names a file gives the framework error classes it imports (_FRAMEWORK_ERRORS)."""
    found = set()
    for module, names in _FRAMEWORK_ERRORS.items():
        for local, imported in jslex.imports_from(tokens, module).items():
            if imported in names or (imported in ("default", "*") and local in names):
                found.add(local)
    return found


def project_classes(ctx):
    """Names of the classes the project's code declares with `class Name extends ...`: its own error classes."""
    found = set()
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        for k in range(len(tokens) - 2):
            if tokens[k].kind == "name" and tokens[k].value == "class" and tokens[k + 1].kind == "name" \
                    and tokens[k + 2].value == "extends" and not (k and jslex.is_punct(tokens[k - 1], ".")):
                found.add(tokens[k + 1].value)
    return found


def _js_leaks(tokens, classes=frozenset()):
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
        client = status == "4xx"
        if inside:
            caught, start, end = min(inside, key=lambda c: c[2] - c[1])
            derived = _derived(tokens, match, caught, start, i)
            tested = _instance_tests(tokens, match, i, caught)
            if tested & set(classes):
                client = True       # the project's own error class carries the message the app wrote
            elif "Error" in tested:
                client = False      # every error is an Error, a database one too: a 4xx says nothing of its text
        what = _js_error_text(args, caught, status, client, derived)
        if what:
            line = tokens[i - 1].line if tokens[i - 1].value == "new" else tokens[i].line
            found.append((line, what, i))
    return sorted(set(found))


# What a call in a try can throw (_nothing_internal). Functions and methods whose errors carry only the platform's own
# text ("Unexpected token", "fetch failed"), or that throw none.
_SAFE_CALLS = frozenset(("fetch", "String", "Number", "Boolean", "parseInt", "parseFloat", "isNaN", "encodeURIComponent",
                         "decodeURIComponent", "encodeURI", "decodeURI", "atob", "btoa", "setTimeout", "clearTimeout",
                         "headers", "cookies", "getServerSession", "structuredClone"))
_SAFE_CLASSES = frozenset(("URL", "URLSearchParams", "Date", "Error", "TypeError", "RangeError", "Response",
                           "NextResponse", "Headers", "FormData", "Blob", "File", "Uint8Array", "ArrayBuffer", "TextEncoder",
                           "TextDecoder", "AbortController", "Map", "Set", "Array", "RegExp", "Promise"))
_SAFE_ROOTS = frozenset(("console", "JSON", "Math", "Object", "Array", "Date", "Number", "String", "Buffer", "crypto", "Promise",
                         "Response", "NextResponse", "AbortSignal", "URL"))
_SAFE_METHODS = frozenset((
    # the request, a fetch's answer, headers and forms
    "json", "text", "formData", "arrayBuffer", "blob", "has",
    # strings, lists, dates
    "trim", "toLowerCase", "toUpperCase", "split", "join", "slice", "substring", "replace", "replaceAll", "startsWith",
    "endsWith", "includes", "indexOf", "match", "matchAll", "test", "padStart", "padEnd", "toString", "toFixed",
    "toISOString", "getTime", "charCodeAt", "flat", "sort", "reverse", "push", "concat", "encode", "decode", "abort"))
# A list's own, when given a function (users.find((u) => ...)) or nothing (form.keys()): a database has them too
# (User.find({...}), redis.keys("*")).
_LIST_METHODS = frozenset(("map", "filter", "find", "findIndex", "some", "every", "reduce", "forEach", "flatMap", "keys",
                           "values", "entries"))
_GET_ROOTS = frozenset(("headers", "headersList", "searchParams", "cookies", "cookieStore", "formData", "form", "params", "request",
                        "req"))
# supabase-js gives its errors back in its answer and throws none (until throwOnError, which is none of these).
_SUPABASE_METHODS = frozenset((
    "from", "select", "insert", "update", "upsert", "delete", "rpc", "eq", "neq", "gt", "gte", "lt", "lte", "like",
    "ilike", "is", "in", "contains", "or", "not", "filter", "match", "order", "limit", "range", "single", "maybeSingle",
    "getUser", "getSession", "invoke", "schema"))
_SUPABASE_CLIENTS = frozenset(("createClient", "createServerClient", "createBrowserClient"))
_DATE_PARTS = re.compile(r"^[gs]et(?:UTC)?(?:Date|Day|Month|FullYear|Hours|Minutes|Seconds|Milliseconds)$")
_SIGNATURE_MODULES = frozenset(("svix", "standardwebhooks", "@upstash/qstash"))
_STATUS_WORDS = frozenset(("status", "statusText", "true", "false", "null", "undefined"))
_TRY_DEPTH = 3


def _nothing_internal(ctx, rel, tokens, at, what):
    """True when the catch that sends the response at tokens[at] can only have caught text that is not internal (the
    module's docstring): what its try runs is read in order, functions of the project followed _TRY_DEPTH deep."""
    if "stack" in what:
        return False
    match = events.pairs(tokens)
    inside = [(start, end) for _name, start, end in _catches(tokens, match) if start < at < end]
    if not inside:
        return False
    start, _end = min(inside, key=lambda span: span[1] - span[0])
    head = match.get(start - 1)         # catch (e) {: the parenthesis before the block
    if head is None or head < 2 or tokens[head - 1].value != "catch" or not jslex.is_punct(tokens[head - 2], "}"):
        return False
    opener = match.get(head - 2)
    if opener is None or opener < 1 or tokens[opener - 1].value != "try":
        return False
    return _harmless(ctx, rel, tokens, opener + 1, head - 2, 0, ()) is not None


def _harmless(ctx, rel, tokens, start, end, depth, reading):
    """What running tokens[start:end] can throw: None for an internal error, or when a call in it cannot be placed;
    "signed" when all of it that could runs after a webhook's signature was checked at its top level; else "safe"."""
    match = events.pairs(tokens)
    imports = {local: module for local, (module, _name) in routedata._js_imports(ctx, rel).items()}
    calls = {k: (name, chain) for name, chain, k in events.js_call_sites(tokens, start, end)}
    quiet = _quiet_tries(tokens, match, start, end)
    lines = ctx.read(rel).split("\n")
    classes = routedata._cached(ctx, "cfg004-classes", lambda: project_classes(ctx))
    for k in range(start, end):
        if any(a < k < b for a, b in quiet):
            continue
        token = tokens[k]
        if token.kind != "name":
            continue
        if token.value == "throw" and not _own_words(tokens, match, k, end):
            return None
        if token.value == "await" and not _awaits_a_call(tokens, k, end):
            return None         # a promise made elsewhere: await inFlight
        if k + 1 < end and tokens[k + 1].kind == "str" and token.value + "`" in lines[token.line - 1]:
            return None         # a tagged template is a call: prisma.$queryRaw`SELECT 1`
        if k not in calls:
            continue
        name, chain = calls[k]
        if tokens[k - 1].kind == "name" and tokens[k - 1].value == "new" and not chain:
            if name in _SAFE_CLASSES or name in classes or imports.get(name) in _SIGNATURE_MODULES:
                continue
            return None
        if _signature_check(ctx, rel, name, chain, imports, tokens, k):
            if _at_top(tokens, match, k, start):
                return "signed"
            return None
        if name in _JS_KEYWORDS or _safe_call(name, chain, tokens, match, k):
            continue
        if not chain and name in _SUPABASE_CLIENTS and "supabase" in imports.get(name, ""):
            continue
        bodies = events.resolve(ctx, rel, name, chain, k, guess=False)
        if len(bodies) != 1 or bodies[0][1] != "js" or depth >= _TRY_DEPTH:
            return None
        other, _language, (a, b) = bodies[0]
        if (other, a) in reading:
            return None
        inner = _harmless(ctx, other, ctx.tokens(other), a, b, depth + 1, reading + ((other, a),))
        if inner is None:
            return None
        if inner == "signed":
            return "signed" if _at_top(tokens, match, k, start) else None
    return "safe"


_AWAITED = frozenset(("params", "searchParams"))    # what Next.js 15 hands a route as a promise


def _awaits_a_call(tokens, k, end):
    """True when the await at tokens[k] waits on what a call in its own expression gives (or on a route's params)."""
    j = k + 1
    while j < end and (tokens[j].kind == "name" or jslex.is_punct(tokens[j], ".", "?.")):
        if tokens[j].value in _AWAITED or tokens[j].value == "new":
            return True
        j += 1
    return j < end and jslex.is_punct(tokens[j], "(", "<")


def _safe_call(name, chain, tokens, match, k):
    given = tokens[k + 2:match.get(k + 1, k + 2)]
    if name == "parse" and any(token.value == "env" for token in given):
        return False            # JSON.parse quotes the text it cannot read: a credential from the environment
    if name in _LIST_METHODS and "Object" not in chain:
        return not given or any(jslex.is_punct(token, "=>") for token in given) or given[0].value == "Boolean"
    if name == "append":
        return any(word in str(chain[-1:]).lower() for word in ("form", "params", "headers"))
    if not chain:
        return name in _SAFE_CALLS
    root = chain[0]
    if root in _SAFE_ROOTS:
        return True
    if root is not None and "supabase" in root.lower():
        return name in _SUPABASE_METHODS
    if name in ("get", "getAll"):
        return chain[-1] in _GET_ROOTS or chain == ("Deno", "env")
    if root is None:
        return name in _SAFE_METHODS or name in _SUPABASE_METHODS or name in ("then", "catch", "finally")
    return name in _SAFE_METHODS or bool(_DATE_PARTS.match(name))


def _own_words(tokens, match, k, end):
    """True when the throw at tokens[k] carries only text the app wrote: throw new X("...", 404), a template that puts
    in no more than an answer's status. Any other name may hold an error's text or another service's reply (${text}),
    and throw err passes on what was caught."""
    if k + 3 >= end or tokens[k + 1].value != "new" or not jslex.is_punct(tokens[k + 3], "(") or k + 3 not in match:
        return False
    close = match[k + 3]
    for j in range(k + 4, close):
        token = tokens[j]
        if jslex.is_punct(token, "("):
            return False
        if token.kind != "name" or token.value in _STATUS_WORDS or jslex.is_punct(tokens[j + 1], ":"):
            continue
        if not (j + 2 < close and jslex.is_punct(tokens[j + 1], ".", "?.") and tokens[j + 2].value in _STATUS_WORDS):
            return False
    return True


def _quiet_tries(tokens, match, start, end):
    """[(opener, closer)] of the try blocks in tokens[start:end] whose own catch throws nothing on."""
    found = []
    for k in range(start, end - 1):
        if tokens[k].kind != "name" or tokens[k].value != "try" or not jslex.is_punct(tokens[k + 1], "{"):
            continue
        close = match.get(k + 1)
        if close is None or close + 1 >= end or tokens[close + 1].value != "catch":
            continue
        body = close + 2
        if jslex.is_punct(tokens[body], "("):
            body = match.get(body, body) + 1
        if body < end and jslex.is_punct(tokens[body], "{") and body in match and not any(
                token.kind == "name" and token.value == "throw" for token in tokens[body:match[body]]):
            found.append((k + 1, close))
    return found


def _at_top(tokens, match, k, start):
    """True when tokens[k] runs on every path through the block that begins at start: no brace of a branch, a loop or
    a function between them, nor an if, && or ? before it in its statement."""
    opener = events.enclosing(tokens, match, k)
    while opener is not None and opener >= start:
        if jslex.is_punct(tokens[opener], "{"):
            return False
        opener = events.enclosing(tokens, match, opener)
    j = k
    while j > start and not jslex.is_punct(tokens[j - 1], ";", "}"):
        j -= 1
        if jslex.is_punct(tokens[j], "&&", "||", "??", "?", "=>") or tokens[j].value in ("if", "for", "while", "else"):
            return False
    return True


def _signature_check(ctx, rel, name, chain, imports, tokens, k):
    """True for a call that throws unless the webhook's provider signed the request, with a message that names nothing
    of the secret: Stripe's constructEvent of a stripe-node before 23.2.0 (whose signature errors can name the secret's
    last characters), or verify() in a file that imports Svix, Standard Webhooks or QStash."""
    if name in ("constructEvent", "constructEventAsync") and chain[-1:] == ("webhooks",):
        return _old_stripe(ctx)
    return name == "verify" and chain != () and "jwt" not in str(chain[0]).lower() \
        and bool(_SIGNATURE_MODULES & set(imports.values()))


def _old_stripe(ctx):
    """True when every package.json that lists stripe asks for a major version below 23."""
    def build():
        asked = []
        for rel in ctx.files:
            if rel.rsplit("/", 1)[-1] != "package.json":
                continue
            try:
                data = json.loads(ctx.read(rel))
            except (ValueError, RecursionError):
                continue
            for key in ("dependencies", "devDependencies", "peerDependencies"):
                listed = data.get(key) if isinstance(data, dict) else None
                if isinstance(listed, dict) and "stripe" in listed:
                    asked.append(re.match(r"^[\^~]?([0-9]{1,3})\.[0-9x*.]+$", str(listed["stripe"])))
        return bool(asked) and all(found and int(found.group(1)) < 23 for found in asked)
    return routedata._cached(ctx, "cfg004-old-stripe", build)


def _lookup_key(args, k):
    """True when args[k] and the field after it are the whole key of a lookup in a table (CODES[err.message]): the
    response then carries the table's text, not the error's."""
    end = k + 3 if k + 2 < len(args) and jslex.is_punct(args[k + 1], ".", "?.") else k + 1
    table = args[k - 2] if k > 1 else None
    return jslex.is_punct(args[k - 1], "[") and table is not None and (
        (table.kind == "name" and table.value not in _NOT_TABLES) or jslex.is_punct(table, ")", "]")) \
        and end < len(args) and jslex.is_punct(args[end], "]")


_NOT_TABLES = frozenset(("return", "typeof", "await", "yield", "in", "of", "case", "new", "void", "delete", "throw"))
_STATUS_KEYS = frozenset(("status", "statusCode"))


def _status_slot(args, k):
    """True when the name at args[k] is a status: the value of a `status:` key, or a shorthand `{ status }`, whose
    number is no text even when a local computed it from the message (const status = match(err.message)...)."""
    if k > 1 and jslex.is_punct(args[k - 1], ":") and args[k - 2].value in _STATUS_KEYS \
            and args[k - 2].kind == "name" and (k + 1 == len(args) or jslex.is_punct(args[k + 1], ",", "}")):
        return True
    return args[k].value in _STATUS_KEYS and k > 0 and jslex.is_punct(args[k - 1], "{", ",") \
        and k + 1 < len(args) and jslex.is_punct(args[k + 1], "}", ",")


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
        if _lookup_key(args, k) or _status_slot(args, k):
            continue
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


py_gated = _py_gated        # SEC-004 reads the same gates for log lines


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
