"""CFG-001: cross-origin access with credentials for any origin, or for origins matched by substring.

Each shape lets any website (or a look-alike one) make signed-in requests and read the answers:

- wildcard: Starlette or FastAPI CORSMiddleware with "*" in allow_origins and
  allow_credentials=True (Starlette then sends back the request's origin); flask-cors
  CORS(...), CORS().init_app(...) or @cross_origin(...) with supports_credentials=True and
  no origins, or "*", unless CORS_ORIGINS is configured; module-level names are read through
  (`allow_origins=origins`); django-cors-headers CORS_ALLOW_ALL_ORIGINS (or the
  older CORS_ORIGIN_ALLOW_ALL) with CORS_ALLOW_CREDENTIALS in the same settings module;
- reflected: CORS options (for the cors package, NestJS enableCors, @fastify/cors,
  hono/cors or Socket.IO; passed directly or through a variable) with `origin: true`, or an
  origin function that always allows, plus `credentials: true`, unless a per-request
  callback hands them to callback(null, ...), directly or kept in a name, after a decision
  that reads the origin; or code that sets Access-Control-Allow-Origin from the request's
  Origin header, sends Access-Control-Allow-Credentials, and never compares the origin (for a
  helper that sets it from its parameter and does not check it, the callers in the file that
  give it the origin are searched for the check);
- substring: the same hand-written code, comparing the origin only by substring
  (includes, indexOf, `in`, startsWith, a suffix without a leading dot, an unanchored regex);
  or CORS options with credentials whose origin is a regex not anchored at both ends, which the
  cors package tests against the origin (/acme\\.example$/ matches evilacme.example), or a
  function that checks the origin only by substring.

A literal `Access-Control-Allow-Origin: *` with credentials is left alone: browsers refuse it.
"""
import ast

from lib import events, finding, jslex, trace

CHECK_ID = "CFG-001"
ACAO = "access-control-allow-origin"
ACAC = "access-control-allow-credentials"
_SUBSTRING = frozenset(("includes", "indexOf", "startsWith", "endsWith", "search", "match", "lastIndexOf"))
_MEMBERSHIP = frozenset(("includes", "has", "indexOf", "test", "exec", "some", "find"))
_NOT_CHECKS = frozenset(("set", "setHeader", "header", "append", "log", "warn", "error", "info", "debug", "get",
                         "String", "json", "send"))
_DECIDES = frozenset(("if", "?", "===", "==", "!==", "!=", "includes", "has", "test", "indexOf", "some", "find",
                      "match", "startsWith", "endsWith", "&&", "||", "switch"))
_LOOK_FOR = r"(?i)cors|access-control-allow-origin"
_PLAIN = {
    "wildcard": dict(
        headline="Any website can read your signed-in users' data from your API",
        risk="Your API tells browsers that every website may call it with a visitor's login, so a page on any site "
             "can read their data."),
    "reflected": dict(
        headline="Any website can read your signed-in users' data from your API",
        risk="Your API approves whichever site a request comes from, so a page on any site can call it with a "
             "visitor's login and read the answer."),
    "substring": dict(
        headline="Look-alike websites can read your signed-in users' data",
        risk="Your API approves any site whose address merely contains your domain, so a look-alike address can call "
             "it with a visitor's login and read the answer."),
}
_IMPACT = {
    "wildcard": "Any website the visitor opens can send requests with their cookies and read the answers",
    "reflected": "Any website the visitor opens can send requests with their cookies and read the answers",
    "substring": "A site such as your-domain.evil.example passes the check, sends requests with the visitor's cookies "
                 "and reads the answers",
}


def run(ctx, spec):
    findings = []
    flask_configured = _flask_origins_configured(ctx)
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        for line, shape, text in _python(tree, flask_configured):
            findings.append(_finding(ctx, spec, rel, line, shape, text))
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        if jslex.has_directive(tokens, "use client"):
            continue
        for line, shape, text in _javascript(tokens):
            findings.append(_finding(ctx, spec, rel, line, shape, text))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, rel, line, shape, text):
    here = ctx.location(rel, line)
    return finding.make_finding(spec, [here], "code", key="%s:%d" % (shape, line),
                                actually="%s: %s." % (rel, text),
                                trace_steps=[trace.step("flaw", text, here), trace.step("impact", _IMPACT[shape])],
                                **_PLAIN[shape])


# Python

def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


def _true(node):
    return isinstance(node, ast.Constant) and node.value is True


def _star(node):
    if isinstance(node, ast.Constant):
        return node.value == "*"
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(isinstance(item, ast.Constant) and item.value == "*" for item in node.elts)
    return False


def _flask_origins_configured(ctx):
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if (isinstance(node, ast.Name) and node.id == "CORS_ORIGINS") or (
                    isinstance(node, ast.Constant) and node.value == "CORS_ORIGINS"):
                return True
    return False


def _flask_origins(keywords):
    """"star", "set" or None (the default, which is every origin) for a flask-cors call."""
    if "origins" in keywords:
        return "star" if _star(keywords["origins"]) else "set"
    resources = keywords.get("resources")
    if isinstance(resources, ast.Dict):
        found = []
        for value in resources.values:
            options = {k.value: v for k, v in zip(value.keys, value.values) if isinstance(k, ast.Constant)} \
                if isinstance(value, ast.Dict) else {}
            found.append(("star" if _star(options["origins"]) else "set") if "origins" in options else None)
        if "star" in found:
            return "star"
        if found and all(item == "set" for item in found):
            return "set"
    return None


def _module_values(tree):
    """{name: value node} for module-level `NAME = value` assignments, so `allow_origins=origins` can be read."""
    values = {}
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            values[node.targets[0].id] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            values[node.target.id] = node.value
    return values


def _python(tree, flask_configured):
    found = []
    values = _module_values(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _name(node.func)
        keywords = {k.arg: (values.get(k.value.id, k.value) if isinstance(k.value, ast.Name) else k.value)
                    for k in node.keywords if k.arg}
        middleware = name == "CORSMiddleware" or (name in ("add_middleware", "Middleware") and node.args
                                                  and _name(node.args[0]) == "CORSMiddleware")
        if middleware and _true(keywords.get("allow_credentials")) and _star(keywords.get("allow_origins")):
            found.append((node.lineno, "wildcard", "CORSMiddleware allows every origin (\"*\") with credentials, so "
                                                   "it sends back whichever origin asks"))
        if _true(keywords.get("supports_credentials")):
            origins = _flask_origins(keywords)
            if origins == "star" or (origins is None and not flask_configured):
                found.append((node.lineno, "wildcard", "flask-cors allows every origin with supports_credentials=True, "
                                                       "so it sends back whichever origin asks"))
    found.extend(_django(tree))
    found.extend(_py_handwritten(tree))
    return sorted(set(found))


def _django(tree):
    assigned = {}
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assigned[target.id] = node
    allow_all = assigned.get("CORS_ALLOW_ALL_ORIGINS") or assigned.get("CORS_ORIGIN_ALLOW_ALL")
    credentials = assigned.get("CORS_ALLOW_CREDENTIALS")
    if allow_all is not None and credentials is not None and _true(allow_all.value) and _true(credentials.value):
        name = allow_all.targets[0].id
        return [(allow_all.lineno, "wildcard", "django-cors-headers has %s and CORS_ALLOW_CREDENTIALS on, so it sends "
                                               "back whichever origin asks" % name)]
    return []


def _py_origin_read(node):
    """True for request.headers.get("origin"), request.headers["Origin"] and request.META["HTTP_ORIGIN"] shapes."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
        key, holder = node.args[0], node.func.value
    elif isinstance(node, ast.Subscript):
        key, holder = node.slice, node.value
    else:
        return False
    return isinstance(key, ast.Constant) and isinstance(key.value, str) \
        and key.value.lower() in ("origin", "http_origin") and _name(holder) in ("headers", "META")


def _py_handwritten(tree):
    if not any(isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.lower() == ACAC
               for n in ast.walk(tree)):
        return []
    found = []
    scopes = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))] or [tree]
    for scope in scopes:
        names = set()
        for node in ast.walk(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None and any(
                    _py_origin_read(part) for part in ast.walk(node.value)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names.update(t.id for t in targets if isinstance(t, ast.Name))

        def is_origin(value):
            return _py_origin_read(value) or (isinstance(value, ast.Name) and value.id in names)

        for node in ast.walk(scope):
            value, line = None, None
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
                            and str(target.slice.value).lower() == ACAO:
                        value, line = node.value, node.lineno
            elif isinstance(node, ast.Dict):
                for key, item in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and str(key.value).lower() == ACAO:
                        value, line = item, node.lineno
            if value is None or not is_origin(value):
                continue
            shape = _py_check(scope, names)
            if shape:
                found.append((line, shape, "Access-Control-Allow-Origin is set to the request's Origin with "
                                           "credentials, %s" % _WHY[shape]))
    return found


_WHY = {"reflected": "and the origin is never checked",
        "substring": "and the origin is only checked by substring"}


def _py_check(scope, names):
    """None when the origin is compared exactly somewhere in the scope, "substring" or "reflected" otherwise."""
    def mentions(node):
        return (isinstance(node, ast.Name) and node.id in names) or _py_origin_read(node)

    weak = False
    for node in ast.walk(scope):
        if isinstance(node, ast.Compare):
            operands = [node.left] + list(node.comparators)
            for k, op in enumerate(node.ops):
                left, right = operands[k], operands[k + 1]
                if not (mentions(left) or mentions(right)) or any(
                        isinstance(side, ast.Constant) and side.value in (None, "") for side in (left, right)):
                    continue
                if isinstance(op, (ast.In, ast.NotIn)) and mentions(right) and not mentions(left):
                    weak = True
                else:
                    return None
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and mentions(func.value):
                if func.attr == "endswith" and node.args and all(
                        isinstance(a, ast.Constant) and str(a.value).startswith((".", "//"))
                        for a in (node.args[0].elts if isinstance(node.args[0], ast.Tuple) else [node.args[0]])):
                    return None
                if func.attr in ("endswith", "startswith", "find", "index", "count", "__contains__"):
                    weak = True
                continue
            if any(mentions(arg) for arg in node.args):
                name = _name(func)
                if name in ("match", "search", "fullmatch") and node.args and isinstance(node.args[0], ast.Constant):
                    pattern = str(node.args[0].value)
                    anchored = name == "fullmatch" or (pattern.endswith(("$", "\\Z")) and (
                        name == "match" or pattern.startswith("^")))
                    if anchored:
                        return None
                    weak = True
                elif name not in ("print", "info", "debug", "warning", "error", "str", "len", "__setitem__"):
                    return None
        elif getattr(ast, "Match", None) is not None and isinstance(node, ast.Match) and mentions(node.subject):
            return None
    return "substring" if weak else "reflected"


# JavaScript and TypeScript

def _javascript(tokens):
    match = events.pairs(tokens)
    found = list(_cors_options(tokens, match))
    if any(t.kind == "str" and t.value.lower() == ACAC for t in tokens):
        found.extend(_js_handwritten(tokens, match))
    return sorted(set(found))


def _value(tokens, span):
    return tokens[span[0]:span[1]] if span else []


def _handed(tokens, k):
    """True when tokens[k] is the second argument of a callback given no error: cb(null, ...)."""
    return k > 2 and jslex.is_punct(tokens[k - 1], ",") and tokens[k - 2].value == "null" \
        and jslex.is_punct(tokens[k - 3], "(")


def _decided_callback(tokens, match, i, functions, reads, names):
    """True for options a per-request callback chooses after checking the origin, as in the cors package's
    "Customizing CORS Settings Dynamically per Request": written in `callback(null, {...})`, or kept in a name the
    function then gives to `callback(null, name)`, inside a function (anonymous ones too) that, before them, decides
    (if, ?, a comparison, a membership test) and reads the request's Origin header or gives the request to a call."""
    scope = _innermost(functions, i)
    if scope is None or i not in match:
        return False
    start, end, params = scope[0], scope[1], scope[2]
    handed = _handed(tokens, i)
    if not handed and i >= 2 and jslex.is_punct(tokens[i - 1], "=") and tokens[i - 2].kind == "name":
        kept = tokens[i - 2].value
        handed = any(tokens[k].value == kept and tokens[k].kind == "name" and _handed(tokens, k)
                     and jslex.is_punct(tokens[k + 1], ")") for k in range(match[i] + 1, min(end, len(tokens) - 1)))
    if not handed:
        return False
    before = range(start, i)
    if not any(tokens[k].value in _DECIDES for k in before if tokens[k].kind in ("name", "punct")):
        return False
    request = params[0] if params else None
    return any(k in reads or (tokens[k].kind == "name" and (tokens[k].value in names or tokens[k].value == "origin"))
               or (request and tokens[k].kind == "name" and tokens[k].value == request and k > start
                   and jslex.is_punct(tokens[k - 1], "(", ",") and not jslex.is_punct(tokens[k + 1], ".", "?.", "["))
               for k in before)


def _functions(tokens, match):
    """[(body start, body end, [parameter names], name or None)] for every function of a file: the named ones
    (events.js_functions), anonymous functions and arrows. A parameter written as a pattern is None."""
    named = {}
    for name, spans in events.js_functions(tokens).items():
        for span in spans:
            named.setdefault(span, name)
    spans = set(named)
    for k, token in enumerate(tokens):
        if jslex.is_punct(token, "=>"):
            body = _arrow_body(tokens, match, k + 1)
        elif token.kind == "name" and token.value == "function":
            j = k + 2 if k + 1 < len(tokens) and tokens[k + 1].kind == "name" else k + 1
            if j >= len(tokens) or not jslex.is_punct(tokens[j], "(") or j not in match:
                continue
            m = match[j] + 1
            while m < len(tokens) and not jslex.is_punct(tokens[m], "{", ";") and m - match[j] < 40:
                m += 1      # a return type: function f(a: A): B {
            body = (m + 1, match[m]) if m < len(tokens) and jslex.is_punct(tokens[m], "{") and m in match else None
        else:
            continue
        if body:
            spans.add(body)
    return [(a, b, _params(tokens, match, a), named.get((a, b))) for a, b in spans]


def _arrow_body(tokens, match, start):
    if start >= len(tokens):
        return None
    if jslex.is_punct(tokens[start], "{") and start in match:
        return start + 1, match[start]
    stop = jslex.scan_to_comma(tokens, start, len(tokens))
    return start, min(stop, events.statement_end(tokens, match, start))


def _params(tokens, match, start):
    """The parameter names of the function whose body starts at tokens[start], else []."""
    j = start - 2 if start >= 1 and jslex.is_punct(tokens[start - 1], "{") else start - 1
    if j >= 0 and jslex.is_punct(tokens[j], "=>"):
        j -= 1
    if j >= 0 and tokens[j].kind == "name" and j + 1 < len(tokens) and jslex.is_punct(tokens[j + 1], "=>") \
            and not (j and jslex.is_punct(tokens[j - 1], ":")):
        return [tokens[j].value]        # x => ...
    k = j
    while k >= 0 and not jslex.is_punct(tokens[k], ")") and j - k < 40:
        k -= 1      # a return type: (a: A): B =>
    if k < 0 or not jslex.is_punct(tokens[k], ")") or k not in match or (
            k != j and not jslex.is_punct(tokens[k + 1], ":")):
        return []
    names = []
    for a, b in jslex.split_args(tokens, match[k], types=True):
        part = [t for t in tokens[a:b] if not jslex.is_punct(t, "...")]
        names.append(part[0].value if part and part[0].kind == "name" else None)
    return names


def _innermost(functions, i):
    return min((f for f in functions if f[0] <= i < f[1]), key=lambda f: f[1] - f[0], default=None)


def _cors_options(tokens, match):
    """CORS options objects (passed to cors(), enableCors(), register() or a Socket.IO server, directly or
    through a variable) that send back every origin with credentials, or any origin an unanchored regular expression
    matches (the cors package tests it against the request's origin)."""
    found = []
    functions = reads = names = None
    for i, token in enumerate(tokens):
        if not (jslex.is_punct(token, "{") and i and jslex.is_punct(tokens[i - 1], "(", ",", "=", ":")):
            continue
        entries = jslex.object_entries(tokens, i, len(tokens)) or {}
        if "origin" not in entries or "credentials" not in entries:
            continue
        origin = _value(tokens, entries.get("origin"))
        credentials = _value(tokens, entries.get("credentials"))
        if not (len(credentials) == 1 and credentials[0].value == "true") or not origin:
            continue
        if functions is None:
            functions = _functions(tokens, match)
            reads = _origin_reads(tokens)
            names = _origin_names(tokens, match, reads)
        if _decided_callback(tokens, match, i, functions, reads, names):
            continue
        if len(origin) == 1 and origin[0].kind == "name" and origin[0].value == "true":
            found.append((token.line, "reflected", "the CORS options set origin: true with credentials: true, so every "
                                                   "origin is sent back"))
        elif _always_allows(origin):
            found.append((token.line, "reflected", "the CORS origin function allows every origin, with "
                                                   "credentials: true"))
        elif _origin_function_check(tokens, match, entries["origin"], functions) == "substring":
            found.append((token.line, "substring", "the CORS origin function checks the origin only by substring, "
                                                   "with credentials: true"))
        else:
            loose = _loose_regex(origin)
            if loose is not None:
                found.append((token.line, "substring", "the CORS origin is the regular expression /%s/, which is not "
                                                       "anchored at both ends, with credentials: true, so a look-alike "
                                                       "origin matches it" % loose))
    return found


def _origin_function_check(tokens, match, span, functions):
    """For an origin option written as a function ((origin, cb) => cb(null, origin.endsWith("acme.example"))):
    how it checks its first parameter, as hand-written code is searched (_js_check; its callback is no check):
    "substring", "reflected" or None. None when the value is not a function."""
    inside = [f for f in functions if span[0] <= f[0] < span[1]]
    if not inside:
        return None
    start, end, params, _name = min(inside, key=lambda f: f[0])
    if not params or not params[0]:
        return None
    return _js_check(tokens, match, (start, end), set(), {params[0]},
                     skip=tuple(p for p in params[1:2] if p))


def _loose_regex(value):
    """The body of a regular expression in an origin option (alone or in a list) that a look-alike origin can match:
    one not anchored at its end with $, or at its start with ^, a dot (\\.) or // before the host. None otherwise."""
    if len(value) == 1 and value[0].kind == "regex":
        regexes = [value[0]]
    elif value and jslex.is_punct(value[0], "[") and jslex.is_punct(value[-1], "]"):
        regexes = [t for t in value[1:-1] if t.kind == "regex"]
    else:
        return None
    for regex in regexes:
        body = regex.value
        if not (body.endswith("$") and body.startswith(("^", "\\.", "\\/\\/", "//"))):
            return body
    return None


def _always_allows(value):
    """True for an origin function with no decision in it that allows: cb(null, true) or (origin) => origin."""
    if not value or not (jslex.is_punct(value[0], "(") or value[0].value in ("function", "async")
                         or (value[0].kind == "name" and len(value) > 1 and jslex.is_punct(value[1], "=>"))):
        return False
    if any(t.value in _DECIDES for t in value if t.kind in ("name", "punct")):
        return False
    texts = [t.value for t in value]
    arrow = texts.index("=>") if "=>" in texts else -1
    params = [t.value for t in value[:arrow] if t.kind == "name"] if arrow > 0 else []
    if not params and value[0].value in ("function", "async"):
        close = texts.index(")") if ")" in texts else 0
        params = [t.value for t in value[:close] if t.kind == "name" and t.value not in ("function", "async")]
    for k in range(len(texts) - 2):
        if texts[k] == "null" and texts[k + 1] == "," and (
                texts[k + 2] == "true" or (params and texts[k + 2] == params[0])):
            return True
    body = [t for t in value[arrow + 1:] if t.value not in ("{", "}", "return", ";")] if arrow > 0 else []
    return bool(params) and len(body) == 1 and body[0].value == params[0]


def _origin_reads(tokens):
    """Indices of tokens that read the request's Origin header."""
    found = set()
    for k, token in enumerate(tokens):
        if token.kind == "str" and token.value.lower() == "origin" and k > 1 and jslex.is_punct(tokens[k - 1], "(", "[") \
                and (tokens[k - 2].value in ("get", "header", "getHeader") or tokens[k - 2].value == "headers"):
            found.add(k)
        elif token.kind == "name" and token.value == "origin" and k > 1 and jslex.is_punct(tokens[k - 1], ".") \
                and tokens[k - 2].value == "headers":
            found.add(k)
    return found


def _origin_names(tokens, match, reads):
    names = set()
    for k, token in enumerate(tokens):
        if token.kind != "name" or token.value not in ("const", "let", "var") or k + 2 >= len(tokens):
            continue
        end = events.statement_end(tokens, match, k)
        if tokens[k + 1].kind == "name" and jslex.is_punct(tokens[k + 2], "=", ":"):
            if any(j in reads for j in range(k + 3, end)):
                names.add(tokens[k + 1].value)
        elif jslex.is_punct(tokens[k + 1], "{") and k + 1 in match:
            close = match[k + 1]
            rhs = [t for t in tokens[close + 2:end] if t.value != ";"]
            if close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], "=") and rhs and rhs[-1].value == "headers":
                names.update(local for key, local in jslex.destructured(tokens, k + 1) if key == "origin")
    return names


def _js_handwritten(tokens, match):
    reads = _origin_reads(tokens)
    names = _origin_names(tokens, match, reads)
    named = [f for f in _functions(tokens, match) if f[3] is not None]
    found = []
    for s, token in enumerate(tokens):
        if token.kind != "str" or token.value.lower() != ACAO or s + 2 >= len(tokens):
            continue
        if jslex.is_punct(tokens[s + 1], ",", ":"):
            start = s + 2
        elif jslex.is_punct(tokens[s + 1], "]") and jslex.is_punct(tokens[s + 2], "="):
            start = s + 3
        else:
            continue
        stop = jslex.scan_to_comma(tokens, start, len(tokens))
        value = range(start, min(stop, events.statement_end(tokens, match, start)))
        function = _innermost(named, s)
        scope = function[:2] if function else (0, len(tokens))
        shape = _from_callers(tokens, match, function, value, reads, names, named)
        if shape is _NO_CALLER:
            if not any(j in reads or (tokens[j].kind == "name" and tokens[j].value in names
                                      and not jslex.is_punct(tokens[j - 1], ".")) for j in value):
                continue
            shape = _js_check(tokens, match, scope, reads, names)
        elif shape:     # the helper may check the origin it is given itself
            params = {name for name in function[2] if name}
            own = _js_check(tokens, match, scope, reads, names | params)
            shape = min((shape, own), key=lambda item: _RANK[item])
        if shape:
            found.append((token.line, shape, "Access-Control-Allow-Origin is set to the request's Origin with "
                                             "credentials, %s" % _WHY[shape]))
    return found


_NO_CALLER = "no caller"
_RANK = {None: 0, "substring": 1, "reflected": 2}


def _from_callers(tokens, match, function, value, reads, names, named):
    """For a header set to a parameter of a named function (a helper such as allowCors(res, origin)): the worst of
    its callers in the file that give it the request's Origin there, each searched for a check as the setting
    function is (the call itself is not one): "reflected", "substring", or None when every such caller checks, or no
    caller gives it the origin. _NO_CALLER when the value is not a parameter, or the file never calls the function."""
    if function is None or any(j in reads for j in value):
        return _NO_CALLER
    params = function[2]
    used = [tokens[j].value for j in value if tokens[j].kind == "name" and tokens[j].value in params
            and not jslex.is_punct(tokens[j - 1], ".", "?.")]
    if not used:
        return _NO_CALLER
    position = params.index(used[0])
    name, calls = function[3], []
    for k in range(len(tokens) - 1):
        if tokens[k].kind == "name" and tokens[k].value == name and jslex.is_punct(tokens[k + 1], "(") \
                and (k + 1) in match and not (k and (jslex.is_punct(tokens[k - 1], ".", "?.")
                                                     or tokens[k - 1].value == "function")) \
                and not function[0] <= k < function[1] and match[k + 1] + 1 != function[0] - 1:
            calls.append(k)
    if not calls:
        return _NO_CALLER
    worst = None
    for k in calls:
        args = jslex.split_args(tokens, k + 1, types=True)
        if len(args) <= position:
            continue
        a, b = args[position]
        if not any(j in reads or (tokens[j].kind == "name" and tokens[j].value in names
                                  and not jslex.is_punct(tokens[j - 1], ".")) for j in range(a, b)):
            continue        # not given the request's origin here
        caller = _innermost(named, k)
        shape = _js_check(tokens, match, caller[:2] if caller else (0, len(tokens)), reads, names, skip=(name,))
        if shape == "reflected" or (shape and worst is None):
            worst = shape
    return worst


def _anchored(regex):
    """True for a regex literal (the lexer keeps its body, without slashes or flags) anchored at both ends."""
    return regex.value.startswith("^") and regex.value.endswith("$")


def _js_check(tokens, match, scope, reads, names, skip=()):
    """None when the origin is compared exactly somewhere in scope, "substring" or "reflected" otherwise. A call of a
    function named in skip (the helper that sets the header) is no check."""
    weak = False
    for k in range(scope[0], scope[1]):
        token = tokens[k]
        is_name = token.kind == "name" and token.value in names and not jslex.is_punct(tokens[k - 1], ".")
        if not (k in reads or is_name):
            continue
        if is_name and k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], "=", ":"):
            continue
        first, last = k, k
        if k in reads and jslex.is_punct(tokens[k - 1], "(", "[") and (k - 1) in match:
            first, last = k - 1, match[k - 1]
        after = tokens[last + 1] if last + 1 < len(tokens) else None
        if jslex.is_punct(after, "===", "==", "!==", "!="):
            other = tokens[last + 2] if last + 2 < len(tokens) else None
            if other is not None and (other.value in ("null", "undefined") or (other.kind == "str" and not other.value)):
                continue
            return None
        if jslex.is_punct(tokens[first - 1], "===", "==", "!==", "!="):
            return None
        if jslex.is_punct(after, ".", "?.") and last + 3 < len(tokens) and tokens[last + 2].value in _SUBSTRING \
                and jslex.is_punct(tokens[last + 3], "("):
            method, arg = tokens[last + 2].value, tokens[last + 4] if last + 4 < len(tokens) else None
            if method == "endsWith" and arg is not None and arg.kind == "str" and arg.value.startswith((".", "//")):
                return None
            if method in ("match", "search") and arg is not None and arg.kind == "regex" and _anchored(arg):
                return None
            weak = True
            continue
        open_index = events.enclosing(tokens, match, first)
        if open_index is None or not jslex.is_punct(tokens[open_index], "(") or open_index == 0:
            continue
        callee = tokens[open_index - 1]
        if callee.value == "switch":
            return None
        if callee.kind != "name" or callee.value in _NOT_CHECKS or callee.value in ("if", "while") \
                or callee.value in skip:
            continue
        receiver = tokens[open_index - 3] if open_index > 2 and jslex.is_punct(tokens[open_index - 2], ".") else None
        if callee.value in ("test", "exec") and receiver is not None and receiver.kind == "regex":
            if _anchored(receiver):
                return None
            weak = True
            continue
        return None
    return "substring" if weak else "reflected"
