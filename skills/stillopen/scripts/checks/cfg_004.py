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
  is a 4xx, which is how validation errors are answered.
- debug:
  - Django DEBUG = True in a settings module that is not for development or tests;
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


def _js_leaks(tokens):
    match = events.pairs(tokens)
    catches = _catches(tokens, match)
    found = []
    for i in range(1, len(tokens) - 1):
        paren = _responder(tokens, match, i)
        if paren is None or paren not in match:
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
    """What error text a response's arguments carry, or None."""
    args = _plain(args)
    server = status.startswith("5")
    fields = []
    for k, token in enumerate(args):
        if token.kind != "name" or (k and jslex.is_punct(args[k - 1], ".", "?.")):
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


def _py_error_text(node, caught):
    """What error text node carries: the stack, str(e), repr(e), f"{e}", e.args, else None."""
    for child in ast.walk(node):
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
            if target is None:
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


def debug_overridden(ctx):
    """True when some settings module sets DEBUG to anything but True, so a base module's True is overridden."""
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel) if _settings_module(rel) else None
        if tree is not None and any(not (isinstance(node.value, ast.Constant) and node.value.value is True)
                                    for node in _debug_assignments(tree)):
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
