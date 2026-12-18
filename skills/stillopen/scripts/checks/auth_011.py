"""AUTH-011: an MCP server whose sign-in wrapper lets callers with no key through.

mcp-handler's withMcpAuth (also under its deprecated name experimental_withMcpAuth, and from @vercel/mcp-adapter, the
package's earlier name) checks a bearer token when one is sent. With `required` left at its default of false it hands
a request that carries none straight to the MCP handler, so every tool runs for anyone. Files that import the wrapper
are read through the lexer, and a call is reported when all three hold:

- its options leave out `required: true` (no third argument, no `required` key, or `required: false`);
- the function that checks the key can answer "no caller" for a request without one: it returns nothing, undefined
  or null on some path, or ends without a return. A throw does not let the request through: the wrapper answers 401;
- no tool reads the caller: `authInfo` (`extra.authInfo` in mcp-handler 1.x, `ctx.http?.authInfo` in 2.x) or the
  request's `auth` appears nowhere in the file or the files it imports from the project, outside the key check, and
  neither holds an AsyncLocalStorage, the request-scoped store a route can keep the caller in for its tools.

A key check the analysis cannot read (a package's, or one that returns another function's answer) still leaves the
default open, so the call is reported at medium confidence. Options built in a way the analysis cannot read are
reported as "could not check".
"""
import re

from lib import events, finding, handlers, jslex, routedata, trace

CHECK_ID = "AUTH-011"
_MODULES = re.compile(r"^(?:mcp-handler|@vercel/mcp-adapter)(?:/.*)?$")
_WRAPPERS = ("withMcpAuth", "experimental_withMcpAuth")
_NULLISH = frozenset(("undefined", "null"))
_SEARCHED = ["required: true", "a throw in the key check for a request with no key", "authInfo read by a tool"]


def run(ctx, spec):
    findings = []
    unresolved = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        wrappers = set()
        for module in {t.value for t in tokens if t.kind == "str" and _MODULES.match(t.value)}:
            wrappers.update(local for local, imported in jslex.imports_from(tokens, module).items()
                            if imported in _WRAPPERS)
        if not wrappers:
            continue
        for name in sorted(wrappers):
            for paren in jslex.find_member_calls(tokens, (name,)):
                verdict = _verdict(ctx, rel, tokens, paren)
                if verdict is None:
                    continue
                if verdict == "unresolved":
                    unresolved.append("%s:%d" % (rel, tokens[paren].line))
                    continue
                findings.append(_finding(ctx, spec, rel, tokens[paren].line, verdict))
    if findings:
        return finding.result(CHECK_ID, "failed", "", findings)
    if unresolved:
        return finding.result(CHECK_ID, "could_not_check",
                              "withMcpAuth's options are built in a way that could not be read: " + ", ".join(unresolved))
    return finding.result(CHECK_ID, "passed", spec["passed_note"])


def _verdict(ctx, rel, tokens, paren):
    """None when the call is closed (or not a wrapper call at all); "unresolved" when its options cannot be read;
    else (verifier verdict, verifier location or None, explicit) for a finding."""
    args = jslex.split_args(tokens, paren)
    if len(args) < 2:
        return None
    required = _required(tokens, args[2]) if len(args) > 2 else "absent"
    if required == "true":
        return None
    if required == "unresolved":
        return "unresolved"
    verifier = _verifier(ctx, rel, tokens, args[1])
    if verifier[0] == "closed":
        return None
    skip = verifier[2] if len(verifier) > 2 else None
    if _reads_caller(ctx, rel, tokens, skip):
        return None
    return verifier[0], verifier[1], required == "false"


def _required(tokens, span):
    """"true", "false" or "absent" for the required option of the options object at span, else "unresolved"."""
    start, stop = span
    if start >= stop:
        return "absent"
    if stop - start == 1 and tokens[start].kind == "name":
        span = _const_object(tokens, tokens[start].value)
        if span is None:
            return "unresolved"
        start, stop = span
    entries = jslex.object_entries(tokens, start, stop)
    if entries is None:
        return "unresolved"
    close = jslex.matching(tokens, start)
    spreads = [k for k in range(start + 1, close) if jslex.is_punct(tokens[k], "...")]
    if "required" not in entries:
        return "unresolved" if spreads else "absent"
    low, high = entries["required"]
    if any(k > low for k in spreads) or high - low != 1:
        return "unresolved"
    value = tokens[low]
    if value.kind == "name" and value.value in ("true", "false"):
        return value.value
    return "unresolved"


def _const_object(tokens, name):
    """The (start, stop) of the object literal a top-level `const name` is bound to, when it is the only binding."""
    depth = 0
    found = []
    for i, token in enumerate(tokens[:-3]):
        if token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            depth -= 1
        elif token.kind == "name" and token.value in ("const", "let", "var") and tokens[i + 1].value == name:
            found.append((depth, token.value, i))
    if len(found) != 1 or found[0][0] or found[0][1] != "const":
        return None
    i = found[0][2]
    value = i + 2
    while value < len(tokens) and not jslex.is_punct(tokens[value], "="):
        value += 1        # a declared type: `const options: Options = {...}`
    value += 1
    if value < len(tokens) and jslex.is_punct(tokens[value], "{"):
        return value, jslex.matching(tokens, value) + 1
    return None


def _verifier(ctx, rel, tokens, span):
    """("open", location) when the key check can answer "no caller", ("closed", None) when it cannot, and ("unknown",
    location or None) when it cannot be read. A third item is the (file, start, end) of its body, left out of the
    search for tools that read the caller."""
    start, stop = span
    body = _inline_body(tokens, start, stop)
    where, where_tokens = rel, tokens
    if body is None and stop - start == 1 and tokens[start].kind == "name":
        where, where_tokens, body = _named_body(ctx, rel, tokens, tokens[start].value)
    if body is None:
        return "unknown", None
    verdict, line = _body_verdict(where_tokens, *body)
    location = ctx.location(where, line) if line else None
    return verdict, location, (where, body[0], body[1])


def _inline_body(tokens, start, stop):
    """The body range of a function written in place: `async (req, token) => {...}` or `function (...) {...}`."""
    k = start
    if k < stop and tokens[k].kind == "name" and tokens[k].value == "async":
        k += 1
    if k < stop and tokens[k].kind == "name" and tokens[k].value == "function":
        k += 1
        if k < stop and tokens[k].kind == "name":
            k += 1
    if k < stop and tokens[k].kind == "name" and k + 1 < stop and tokens[k + 1].value == "=>":
        return _arrow_target(tokens, k + 2, stop)
    if k >= stop or not jslex.is_punct(tokens[k], "("):
        return None
    after = jslex.matching(tokens, k) + 1
    while after < stop and not (jslex.is_punct(tokens[after], "{") or tokens[after].value == "=>"):
        after += 1        # a return type: `(req, token): Promise<AuthInfo | undefined> =>`
    if after >= stop:
        return None
    if tokens[after].value == "=>":
        return _arrow_target(tokens, after + 1, stop)
    return after, jslex.matching(tokens, after) + 1


def _arrow_target(tokens, k, stop):
    if k < stop and jslex.is_punct(tokens[k], "{"):
        return k, jslex.matching(tokens, k) + 1
    return ("expr", k, stop) if k < stop else None


def _named_body(ctx, rel, tokens, name):
    """(file, tokens, body range) of the function a name is bound to, in this file or the project module it is
    imported from; (rel, tokens, None) when it cannot be found or is declared more than once."""
    places = [(rel, tokens, name)]
    for module in handlers.js_modules(tokens):
        imported = jslex.imports_from(tokens, module).get(name)
        if imported in (None, "*"):
            continue
        target = handlers.resolve_module(ctx, rel, module) or routedata._aliased(ctx, module, rel)
        if target is not None:
            places.append((target, ctx.tokens(target), imported))
    for where, where_tokens, local in places:
        if local == "default":
            continue
        bodies = events.js_functions(where_tokens).get(local)
        if bodies and len(bodies) == 1:
            start, end = bodies[0]      # inside a block body's braces, or an arrow's expression
            brace = start - 1
            if brace >= 0 and jslex.is_punct(where_tokens[brace], "{") and jslex.matching(where_tokens, brace) == end:
                return where, where_tokens, (brace, end + 1)
            return where, where_tokens, ("expr", start, end)
    return rel, tokens, None


def _body_verdict(tokens, start, stop, end=None):
    """("open", line) when the body can return nothing, undefined or null, or ends without returning or throwing;
    ("closed", None) when every way out returns a value or throws and some way throws; else ("unknown", line)."""
    if start == "expr":
        low, high = stop, end
        while high > low and jslex.is_punct(tokens[high - 1], ";", ","):
            high -= 1
        if high - low == 1 and tokens[low].value in _NULLISH:
            return "open", tokens[low].line
        return "unknown", tokens[low].line if low < len(tokens) else None
    close = stop - 1
    returns = []
    throws = False
    k = start + 1
    while k < close:
        token = tokens[k]
        if jslex.is_punct(token, "{") and _function_body(tokens, k):
            k = jslex.matching(tokens, k) + 1
            continue
        if token.kind == "name" and token.value == "return":
            returns.append(k)
        elif token.kind == "name" and token.value == "throw":
            throws = True
        k += 1
    for k in returns:
        value = tokens[k + 1] if k + 1 < close else None
        # A line break after `return` ends the statement (automatic semicolon insertion): it returns undefined.
        if value is None or jslex.is_punct(value, ";", "}") or value.line != tokens[k].line:
            return "open", tokens[k].line
        if _returns_nullish(tokens, k + 1, close):
            return "open", tokens[k].line
    ending = _last_statement(tokens, start, close)
    if ending not in ("return", "throw", "if", "try", "switch", "for", "while", "do"):
        return "open", tokens[close].line     # it runs off its end, which returns undefined
    if ending in ("return", "throw") and throws and all(_returns_value(tokens, k + 1, close) for k in returns):
        return "closed", None
    return "unknown", tokens[returns[0]].line if returns else None


def _statement_start(tokens, k):
    """True when tokens[k] starts a statement: after `;`, `{` or `}`, or first on its line."""
    before = tokens[k - 1]
    return jslex.is_punct(before, ";", "{", "}") or before.line < tokens[k].line


def _last_statement(tokens, start, close):
    """The keyword that starts the body's last statement at its own level ("expression" for any other), or None for
    an empty body."""
    depth = 0
    last = None
    k = start + 1
    while k < close:
        token = tokens[k]
        if jslex.is_punct(token, "{") and _function_body(tokens, k):
            k = jslex.matching(tokens, k) + 1
            continue
        if token.kind == "punct" and token.value in jslex.OPEN:
            if depth == 0 and _statement_start(tokens, k):
                last = "expression"
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            depth -= 1
        elif depth == 0 and token.kind != "punct" and _statement_start(tokens, k):
            last = token.value if token.kind == "name" and token.value in (
                "return", "throw", "if", "try", "switch", "for", "while", "do") else "expression"
        k += 1
    return last


def _expression_end(tokens, k, close):
    depth = 0
    while k < close:
        token = tokens[k]
        if token.kind == "punct" and token.value in jslex.OPEN:
            k = jslex.matching(tokens, k) + 1
            continue
        if token.kind == "punct" and (token.value == ";" or token.value in jslex.CLOSE):
            return k
        if depth == 0 and k + 1 < close and tokens[k + 1].line != token.line and \
                tokens[k + 1].kind == "name" and tokens[k + 1].value in ("return", "throw", "if", "const", "let"):
            return k + 1
        k += 1
    return close


def _returns_nullish(tokens, k, close):
    """True when the returned expression is undefined or null, or a conditional with one of them as a branch."""
    end = _expression_end(tokens, k, close)
    values = [t for t in tokens[k:end]]
    if len(values) == 1 and values[0].value in _NULLISH:
        return True
    for i, token in enumerate(values):
        if token.value in _NULLISH and i and jslex.is_punct(values[i - 1], "?", ":", "??", "||"):
            return True
    return False


def _returns_value(tokens, k, close):
    """True when a return hands back an object literal built in place (`return {`). Any other value, such as another
    function's answer, may be undefined, so it is not judged."""
    return k < close and jslex.is_punct(tokens[k], "{")


_NOT_FUNCTIONS = frozenset(("if", "for", "while", "switch", "catch", "with", "return", "typeof", "await"))


def _function_body(tokens, k):
    """True when the `{` at tokens[k] opens a nested function's body (an arrow, a function or a method)."""
    if not k:
        return False
    before = tokens[k - 1]
    if before.value == "=>":
        return True
    if not jslex.is_punct(before, ")"):
        return False
    opening = jslex.matching(tokens, k - 1)
    head = tokens[opening - 1] if opening else None
    return head is not None and (head.value == "function" or (opening >= 2 and tokens[opening - 2].value == "function")
                                 or (head.kind == "name" and head.value not in _NOT_FUNCTIONS))


def _reads_caller(ctx, rel, tokens, skip):
    """True when a tool can see who is calling: `authInfo` as a property or a destructured name, a request's `auth`,
    or an AsyncLocalStorage (a request-scoped store the route can keep the caller in, which tools read), in this file
    or a project module it imports, outside the key check's own body."""
    files = [(rel, tokens)]
    for module in handlers.js_modules(tokens):
        target = handlers.resolve_module(ctx, rel, module) or routedata._aliased(ctx, module, rel)
        if target is not None and target != rel:
            files.append((target, ctx.tokens(target)))
    for where, where_tokens in files:
        for i, token in enumerate(where_tokens):
            if skip and where == skip[0] and _inside(skip, i):
                continue
            if token.kind != "name":
                continue
            if token.value == "AsyncLocalStorage":
                return True
            before = where_tokens[i - 1] if i else None
            if token.value == "authInfo" and before is not None and (
                    jslex.is_punct(before, ".", "?.", "{", ",")):
                return True
            if token.value == "auth" and before is not None and jslex.is_punct(before, ".", "?.") and i >= 2 \
                    and where_tokens[i - 2].value in ("req", "request"):
                return True
    return False


def _inside(skip, i):
    _where, start, end = skip
    if start == "expr":
        return False
    return start <= i < end


def _finding(ctx, spec, rel, line, verdict):
    state, verifier_at, explicit = verdict
    loc = ctx.location(rel, line)
    option = "required: false" if explicit else "no required: true"
    if state == "open":
        missing = "The key check answers \"no caller\" for a request without a key, and the wrapper lets it through"
        overrides = {}
    else:
        missing = "The key check could not be read, and with %s the wrapper lets a request without a key through" \
            % option
        overrides = {"confidence": "medium"}
    return finding.make_finding(
        spec, [loc], "code", key="withMcpAuth",
        actually="withMcpAuth in %s is called with %s, so a request with no bearer token skips the key check and "
                 "reaches the MCP tools." % (rel, option),
        trace_steps=[
            trace.step("flaw", "The MCP server's sign-in wrapper is set up with %s" % option, loc),
            trace.step("missing", missing, verifier_at, searched=_SEARCHED),
            trace.step("impact", "Anyone who finds the server can run its tools without an account"),
        ],
        **overrides)
