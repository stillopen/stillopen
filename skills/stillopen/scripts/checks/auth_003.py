"""AUTH-003: redirects to a target taken from the request, with no check or a check that can be fooled.

A redirect target is user-controlled when it comes from a query or form parameter whose
name is a redirect name (next, redirect, redirect_to, returnTo, callbackUrl, continue,
goto, dest and the like), read, destructured (`const { next } = await searchParams`) or
taken as a FastAPI or Flask route parameter, directly or through variables built from it,
but not when it is only a key into a fixed table (`DESTINATIONS[next]`). A redirect
counts when the value starts its target, or comes right after the site's origin with no /
between (`${origin}${next}`, where `@evil.example` makes the origin a user name; a leading
/ check is enough there). It is reported when nothing in the file checks the target properly:

- none: no check at all;
- slash: only `startsWith("/")`, which `//evil.example` passes;
- backslash: `//` is rejected but `/\\` is not, and browsers read `/\\evil.example` as
  `//evil.example`;
- substring: a host test with includes, indexOf, a prefix without a trailing slash or a
  suffix without a leading dot, which `app.example.evil.example` passes.

A check counts as proper when the code compares the parsed URL's origin or host, looks
the target up in an allowlist (`ALLOWED.includes(next)`), passes it (or the parameter
itself) to a function named for the job (isSafeRedirect, url_has_allowed_host_and_scheme),
or rejects both // and /\\ (a lookahead or a character class in a regular expression).
"""
import ast
import re

from lib import events, finding, jslex, trace

CHECK_ID = "AUTH-003"
REDIRECT_PARAMS = frozenset((
    "next", "redirect", "redirect_to", "redirectto", "redirect_url", "redirecturl", "redirect_uri", "return",
    "returnto", "return_to", "returnurl", "return_url", "callbackurl", "callback_url", "continue", "goto",
    "dest", "destination", "target", "back", "from",
))
# A function named for checking a target, in any inflection: isSafeRedirect, getValidatedCallbackUrl, sanitizedNext.
_SAFE_WORDS = frozenset(("safe", "allowed", "valid", "validate", "validated", "validates", "validating", "validation",
                         "validator", "sanitize", "sanitized", "sanitizes", "sanitizing", "sanitizer", "sanitise",
                         "sanitised", "sanitises", "sanitising", "sanitiser", "trusted", "internal"))
_JS_SINK_CALLS = frozenset(("redirect", "permanentRedirect", "assign", "replace", "push"))
_PY_SINKS = frozenset(("redirect", "RedirectResponse", "HttpResponseRedirect", "HttpResponsePermanentRedirect"))
_PY_SOURCES = frozenset(("args", "GET", "POST", "query_params", "values", "form"))
_SHAPES = {
    "none": ("The redirect target comes straight from the request",
             "%s redirects to a target taken from the request without checking where it points."),
    "slash": ("Only a leading / is checked, and //evil.example passes",
              "%s only checks that the redirect target starts with /, which //evil.example also does."),
    "backslash": ("// is rejected but /\\ is not, and browsers read it the same way",
                  "%s rejects // in the redirect target but not /\\, which browsers treat as //."),
    "substring": ("The host is checked by a substring, which a look-alike domain passes",
                  "%s checks the redirect host with a substring or an unbounded prefix or suffix, which a "
                  "look-alike domain passes."),
}
_LOOK_FOR = r"(?i)redirect|next|return"
_BACKSLASH = chr(92) + chr(92)  # how the lexer keeps a JavaScript string's escaped backslash: two characters


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        for line, shape in _js_redirects(ctx.tokens(rel)):
            findings.append(_finding(ctx, spec, rel, line, shape))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            for line, shape in _py_redirects(tree):
                findings.append(_finding(ctx, spec, rel, line, shape))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, rel, line, shape):
    here = ctx.location(rel, line)
    text, actually = _SHAPES[shape]
    return finding.make_finding(
        spec, [here], "code", key="%s:%d" % (shape, line),
        trace_steps=[trace.step("flaw", text, here),
                     trace.step("impact", "A link on your own domain sends people to a look-alike site, which can "
                                          "ask for their password or catch a login code")],
        actually=actually % rel,
    )


def redirect_param(value):
    return value.lower().replace("-", "_") in REDIRECT_PARAMS or value.lower() in REDIRECT_PARAMS


# JavaScript and TypeScript

_QUERY_OWNERS = frozenset(("query", "searchParams", "params"))


def _query_names(tokens):
    """Names that hold the request's parameters: query, searchParams, params, and names assigned one
    (`const sp = await searchParams`, `const q = req.query`, `const form = req.body`)."""
    names = set(_QUERY_OWNERS)
    for i in range(1, len(tokens) - 2):
        if tokens[i - 1].value in ("const", "let", "var") and tokens[i].kind == "name" \
                and jslex.is_punct(tokens[i + 1], "="):
            end = _chain_end(tokens, i + 2)
            if end is not None and _request_chain(tokens, end, names):
                names.add(tokens[i].value)
    return names


def _request_chain(tokens, end, owners):
    """True when the member chain ending just before end reads the request's parameters: `...query`,
    `...searchParams`, a name holding them, or an Express form's `req.body`."""
    last = tokens[end - 1].value
    return last in owners or (last == "body" and end >= 3 and jslex.is_punct(tokens[end - 2], ".")
                              and tokens[end - 3].value in ("req", "request"))


def _chain_end(tokens, k):
    """End of `(await)? a.b.c` starting at k when that is the whole value (the statement ends after it), else None."""
    if k < len(tokens) and tokens[k].value == "await":
        k += 1
    start = k
    while k < len(tokens) and (tokens[k].kind == "name" or jslex.is_punct(tokens[k], ".", "?.")):
        k += 1
    if k == start or tokens[k - 1].kind != "name":
        return None
    if k < len(tokens) and not jslex.is_punct(tokens[k], ";", "}") and tokens[k].line == tokens[k - 1].line:
        return None
    return k


def _js_sources(tokens):
    """Indexes of tokens that read a redirect parameter: x.get("next"), query.next, query["next"], and the key of
    a destructured one (`const { next } = await searchParams`, `const { returnTo } = req.query`)."""
    found = []
    owners = _query_names(tokens)
    for i in range(2, len(tokens)):
        token = tokens[i]
        if token.kind == "str" and redirect_param(token.value) and jslex.is_punct(tokens[i - 1], "(") \
                and tokens[i - 2].kind == "name" and tokens[i - 2].value in ("get", "getAll"):
            found.append(i)
        elif token.kind == "name" and redirect_param(token.value) and jslex.is_punct(tokens[i - 1], ".", "?.") \
                and tokens[i - 2].kind == "name" and _request_chain(tokens, i - 1, owners):
            found.append(i)
        elif token.kind == "str" and redirect_param(token.value) and jslex.is_punct(tokens[i - 1], "[") \
                and tokens[i - 2].kind == "name" and _request_chain(tokens, i - 1, owners):
            found.append(i)
    found += [index for index, _local in _destructured_sources(tokens, owners)]
    return sorted(found)


def _destructured_sources(tokens, owners):
    """(index of the key, local name) for redirect parameters destructured from the request's parameters."""
    found = []
    for i in range(1, len(tokens) - 1):
        if not (jslex.is_punct(tokens[i], "{") and tokens[i - 1].value in ("const", "let", "var")):
            continue
        close = jslex.matching(tokens, i)
        if close + 1 >= len(tokens) or not jslex.is_punct(tokens[close + 1], "="):
            continue
        end = _chain_end(tokens, close + 2)
        if end is None or not _request_chain(tokens, end, owners):
            continue
        for key, local in jslex.destructured(tokens, i):
            if key != "..." and redirect_param(key):
                index = next(k for k in range(i + 1, close) if tokens[k].value == key)
                found.append((index, local))
    return found


_CONTINUES_AFTER = frozenset(("=", "(", "[", ",", "+", "-", "*", "/", ".", "?.", "?", ":", "&&", "||", "??", "=>",
                              "===", "!==", "==", "!=", "<", ">", "<=", ">=", "!", "+=", "-=", "|", "&"))
_CONTINUES_BEFORE = frozenset((".", "?.", ")", "]", ",", "?", ":", "&&", "||", "??", "+", "*", "/", "=>", "===",
                               "!==", "==", "!=", "="))


def statements(tokens):
    """[(start, end)] for every token: the statement it belongs to, in one pass.

    Statements end at ; { and }, and at a line break unless the code clearly continues
    (an operator ends the line, or the next line starts with one), so code without
    semicolons splits the way JavaScript reads it.
    """
    match = events.pairs(tokens)
    blocks = set()
    for i, token in enumerate(tokens):
        if jslex.is_punct(token, "{") and i in match:
            before = tokens[i - 1] if i else None
            if before is None or jslex.is_punct(before, ")", "=>", ";", "{", "}") or (
                    before.kind == "name" and before.value in ("else", "try", "finally", "do")):
                blocks.update((i, match[i]))
    owner = [None] * len(tokens)
    start = 0
    for i in range(len(tokens) + 1):
        boundary = i == len(tokens)
        if not boundary and i > start:
            previous, current = tokens[i - 1], tokens[i]
            if jslex.is_punct(previous, ";") or (i - 1) in blocks or i in blocks:
                boundary = True
            elif current.line > previous.line and not (
                    previous.kind == "punct" and previous.value in _CONTINUES_AFTER) and not (
                    current.kind == "punct" and current.value in _CONTINUES_BEFORE):
                boundary = True
        if boundary:
            end = i
            if end > start and jslex.is_punct(tokens[end - 1], ";"):
                end -= 1
            for k in range(start, i):
                owner[k] = (start, end)
            start = i
    return owner


def _assigned(tokens, start, end):
    """Names a statement assigns: `const next = ...`, `let { next } = ...`, `next = ...`."""
    names = []
    for k in range(start, end):
        if jslex.is_punct(tokens[k], "=") and k > start:
            before = tokens[k - 1]
            if before.kind == "name":
                names.append(before.value)
            elif jslex.is_punct(before, "}"):
                names += [t.value for t in tokens[start:k] if t.kind == "name" and t.value not in ("const", "let", "var")]
            break
    return names


def _js_tainted(tokens, owner):
    """Names that hold a user-controlled redirect target, following assignments until nothing changes."""
    tainted = set()
    sources = set(_js_sources(tokens))
    destructured = dict(_destructured_sources(tokens, _query_names(tokens)))
    match = events.pairs(tokens)
    for index in sources:
        if index in destructured:
            tainted.add(destructured[index])
            continue
        start, end = owner[index]
        if index > _assign_index(tokens, start, end) and not _looked_up(tokens, match, index, start):
            tainted.update(_assigned(tokens, start, end))
    changed = True
    while changed:
        changed = False
        for k, token in enumerate(tokens):
            if token.kind == "name" and token.value in tainted:
                start, end = owner[k]
                for name in _assigned(tokens, start, end):
                    if name not in tainted and k > _assign_index(tokens, start, end):
                        tainted.add(name)
                        changed = True
    return tainted, sources


def _looked_up(tokens, match, index, start):
    """True when the parameter at index is only a key into a fixed table: `DESTINATIONS[searchParams.get("next")]`,
    so the value assigned is one of the table's own."""
    k = events.enclosing(tokens, match, index)
    while k is not None and k >= start:
        if jslex.is_punct(tokens[k], "[") and k > 0 and (tokens[k - 1].kind == "name" or jslex.is_punct(tokens[k - 1], ")", "]")):
            return True
        k = events.enclosing(tokens, match, k)
    return False


def _assign_index(tokens, start, end):
    for k in range(start, end):
        if jslex.is_punct(tokens[k], "="):
            return k
    return end


def _value_end(tokens, start, limit):
    """End of the expression starting at start: the next top-level , ) ] } or ;."""
    k, depth = start, 0
    while k < limit:
        token = tokens[k]
        if token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            if depth == 0:
                return k
            depth -= 1
        elif depth == 0 and jslex.is_punct(token, ",", ";"):
            return k
        k += 1
    return limit


def _controls(tokens, start, end, tainted, sources):
    """True when the request value decides the start of the target in tokens[start:end].

    `next`, `new URL(next, origin)`, `${next}...` and `cond ? next : "/"` do; a target that
    starts with fixed text or another value (`/login?next=${next}`, `${origin}${next}`,
    `encodeURIComponent(next)`) does not.
    """
    depth = 0
    for k in range(start, end):
        if tokens[k].kind == "punct" and tokens[k].value in jslex.OPEN:
            depth += 1
        elif tokens[k].kind == "punct" and tokens[k].value in jslex.CLOSE:
            depth -= 1
        elif depth == 0 and jslex.is_punct(tokens[k], "?"):
            split = next((j for j in range(k + 1, end) if jslex.is_punct(tokens[j], ":")), end)
            return _controls(tokens, k + 1, split, tainted, sources) or \
                _controls(tokens, split + 1, end, tainted, sources)
    k = start
    while k < end and (jslex.is_punct(tokens[k], "(") or tokens[k].value == "await"):
        k += 1
    if k + 2 < end and tokens[k].value == "new" and tokens[k + 1].value == "URL" and jslex.is_punct(tokens[k + 2], "("):
        args = jslex.split_args(tokens, k + 2)
        return bool(args) and _controls(tokens, args[0][0], args[0][1], tainted, sources)
    while k < end and tokens[k].kind == "str" and tokens[k].value == "":
        k += 1
    if k >= end or tokens[k].kind != "name":
        return False
    chain_end = k
    while chain_end < end and (tokens[chain_end].kind == "name" or jslex.is_punct(tokens[chain_end], ".", "?.")):
        chain_end += 1
    if tokens[k].value in tainted:
        return True
    if chain_end < end and jslex.is_punct(tokens[chain_end], "(") and any(
            chain_end < index <= jslex.matching(tokens, chain_end) for index in sources):
        return True
    return any(k <= index < chain_end for index in sources)


_HOST_WORDS = frozenset(("origin", "host"))
_SITE_WORDS = frozenset(("url", "origin", "site", "host", "domain"))


def _after_host(tokens, start, end, tainted, sources):
    """True when the target is the site's origin with the request value right after it (`${origin}${next}`,
    `origin + next`): no / between them, so `@evil.example` makes the origin a user name and `.evil.example` a
    look-alike host. A target with fixed text in between (`${origin}/${next}`) only names a path."""
    k = start
    while k < end and (jslex.is_punct(tokens[k], "(") or tokens[k].value == "await"):
        k += 1
    while k < end and tokens[k].kind == "str" and tokens[k].value == "":
        k += 1
    first = k
    while k < end and (tokens[k].kind == "name" or jslex.is_punct(tokens[k], ".", "?.")):
        k += 1
    names = [t.value for t in tokens[first:k] if t.kind == "name"]
    if not names or names[0] in tainted or any(first <= index < k for index in sources):
        return False
    last = set(events.words(names[-1]))
    if not (last & _HOST_WORDS or ("env" in names and last & _SITE_WORDS)):
        return False
    if k < end and ((tokens[k].kind == "str" and tokens[k].value == "") or jslex.is_punct(tokens[k], "+")):
        k += 1
    else:
        return False
    if k >= end or tokens[k].kind != "name":
        return False
    chain_end = k
    while chain_end < end and (tokens[chain_end].kind == "name" or jslex.is_punct(tokens[chain_end], ".", "?.")):
        chain_end += 1
    return tokens[k].value in tainted or any(k <= index < chain_end for index in sources) or (
        chain_end < end and jslex.is_punct(tokens[chain_end], "(")
        and any(chain_end < index <= jslex.matching(tokens, chain_end) for index in sources))


def _js_sinks(tokens, owner, tainted, sources):
    """(line, where) of redirects to a target the request controls: where is "start" when the value starts the
    target, "host" when it comes right after the site's origin."""
    lines = []
    for k, token in enumerate(tokens):
        sink = None
        if token.kind == "name" and token.value in _JS_SINK_CALLS and k + 1 < len(tokens) \
                and jslex.is_punct(tokens[k + 1], "("):
            if token.value in ("push", "replace", "assign") and not (
                    k > 1 and jslex.is_punct(tokens[k - 1], ".") and tokens[k - 2].value in ("router", "location")):
                continue
            args = jslex.split_args(tokens, k + 1)
            if not args:
                continue
            if token.value == "redirect" and len(args) > 1 and tokens[args[0][0]].kind == "num":
                sink = args[1]
            else:
                sink = args[0]
        elif token.kind == "name" and k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], "=") and (
                (token.value == "href" and k > 1 and jslex.is_punct(tokens[k - 1], ".")
                 and tokens[k - 2].value == "location")
                or (token.value == "location" and k > 1 and jslex.is_punct(tokens[k - 1], ".")
                    and tokens[k - 2].value in ("window", "document", "self", "top"))):
            sink = (k + 2, _value_end(tokens, k + 2, owner[k][1] if owner[k] else len(tokens)))
        elif (token.kind == "str" and token.value.lower() == "location" and k + 1 < len(tokens)
              and jslex.is_punct(tokens[k + 1], ",", ":")) or (
                token.kind == "name" and token.value in ("Location", "location") and k + 1 < len(tokens)
                and jslex.is_punct(tokens[k + 1], ":")):
            sink = (k + 2, _value_end(tokens, k + 2, len(tokens)))
        if sink is not None and _controls(tokens, sink[0], sink[1], tainted, sources):
            lines.append((token.line, "start"))
        elif sink is not None and _after_host(tokens, sink[0], sink[1], tainted, sources):
            lines.append((token.line, "host"))
    return sorted(set(lines))


def _regex_checks(value):
    """What a regular expression rejects after a leading /: no_double (a second /) and no_backslash (a \\), from a
    lookahead `^\\/(?![\\/\\\\])` or a character class `^\\/[^\\/\\\\]`."""
    found = set()
    lead = re.match(r"\^(?:\\/|/)", value)
    rest = value[lead.end():] if lead else ""
    inside = None
    if rest.startswith("(?!"):
        inside = rest[3:rest.find(")")] if ")" in rest else None
    elif rest.startswith("[^"):
        end = 2
        while end < len(rest) and rest[end] != "]":
            end += 2 if rest[end] == "\\" else 1
        inside = rest[2:end]
    if inside is not None:
        if "/" in inside:
            found.add("no_double")
        if _BACKSLASH in inside:
            found.add("no_backslash")
        return found
    if _BACKSLASH in value:
        found.add("no_backslash")
    if re.search(r"\(\?!\[?(?:\\/|/)", value):
        found.add("no_double")
    return found


def _js_guard(tokens, tainted, sources=()):
    """The strongest check the file applies to a tainted name: proper, backslash, slash, substring or None."""
    found = set()
    names = tainted
    for k, token in enumerate(tokens):
        if token.kind == "name" and token.value in ("origin", "host", "hostname") and k > 0 \
                and jslex.is_punct(tokens[k - 1], ".", "?.") and any(
                    jslex.is_punct(t, "===", "!==", "==", "!=") for t in tokens[k + 1:k + 2] + tokens[max(k - 6, 0):k - 1]):
            window = tokens[max(k - 12, 0):k + 12]
            if any(t.kind == "name" and t.value in names for t in window) or any(
                    t.kind == "name" and t.value == "URL" for t in window):
                found.add("proper")
        if token.kind == "name" and token.value in ("includes", "has", "indexOf") and k > 1 \
                and jslex.is_punct(tokens[k - 1], ".", "?.") and k + 2 < len(tokens) and jslex.is_punct(tokens[k + 1], "("):
            receiver = tokens[k - 2]
            argument = tokens[k + 2]
            if receiver.kind == "name" and receiver.value in names:
                if argument.kind == "str" and _BACKSLASH in argument.value:
                    found.add("no_backslash")
                elif argument.kind == "str" and argument.value == "//":
                    found.add("no_double")
                else:
                    found.add("substring")
            elif argument.kind == "name" and argument.value in names:
                found.add("proper")
        if token.kind == "regex" and k + 4 < len(tokens) and jslex.is_punct(tokens[k + 1], ".") \
                and tokens[k + 2].value in ("test", "exec") and tokens[k + 4].kind == "name" \
                and tokens[k + 4].value in names:
            found |= _regex_checks(token.value)
        if token.kind == "name" and k + 2 < len(tokens) and jslex.is_punct(tokens[k + 1], "(") \
                and _SAFE_WORDS & set(events.words(token.value)):
            close = jslex.matching(tokens, k + 1)
            if any(t.kind == "name" and t.value in names for t in tokens[k + 2:close]) \
                    or any(k + 1 < index < close for index in sources):
                found.add("proper")
        if token.kind == "name" and token.value in ("startsWith", "endsWith") and k > 1 \
                and jslex.is_punct(tokens[k - 1], ".", "?.") and tokens[k - 2].kind == "name" \
                and tokens[k - 2].value in names and k + 2 < len(tokens) and tokens[k + 2].kind == "str":
            value = tokens[k + 2].value
            if token.value == "startsWith" and value == "/":
                found.add("slash")
            elif token.value == "startsWith" and value == "//":
                found.add("no_double")
            elif token.value == "startsWith" and _BACKSLASH in value:
                found.add("no_backslash")
            elif token.value == "startsWith" and re.match(r"^https?://[^/]+$", value):
                found.add("substring")
            elif token.value == "endsWith" and not value.startswith((".", "/")):
                found.add("substring")
            elif token.value == "endsWith":
                found.add("proper")
            elif token.value == "startsWith" and re.match(r"^https?://[^/]+/", value):
                found.add("proper")
    if "proper" in found:
        return "proper"
    if "no_double" in found and "no_backslash" in found:
        return "proper"
    if "no_double" in found:
        return "backslash"
    if "substring" in found:
        return "substring"
    if "slash" in found:
        return "slash"
    return None


def _js_redirects(tokens):
    if not _js_sources(tokens):
        return []
    owner = statements(tokens)
    tainted, sources = _js_tainted(tokens, owner)
    sinks = _js_sinks(tokens, owner, tainted, sources)
    if not sinks:
        return []
    guard = _js_guard(tokens, tainted, sources)
    if guard == "proper":
        return []
    shape = guard or "none"
    # After the origin, a leading / is all it takes: `${origin}/...` can only name a path.
    return [(line, shape) for line, where in sinks if not (where == "host" and guard in ("slash", "backslash"))]


# Python

def _py_source(node):
    """True for request.args.get("next"), request.GET["next"] and the like."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" \
            and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) \
            and redirect_param(node.args[0].value):
        owner = node.func.value
        return isinstance(owner, ast.Attribute) and owner.attr in _PY_SOURCES
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) \
            and isinstance(node.slice.value, str) and redirect_param(node.slice.value):
        return isinstance(node.value, ast.Attribute) and node.value.attr in _PY_SOURCES
    return False


def _py_controls(node, tainted):
    """True when the request value decides the start of the target (not url_for(...) or f"/login?next={x}")."""
    if isinstance(node, ast.Name):
        return node.id in tainted
    if _py_source(node):
        return True
    if isinstance(node, ast.JoinedStr):
        first = next((v for v in node.values if not (isinstance(v, ast.Constant) and v.value == "")), None)
        return isinstance(first, ast.FormattedValue) and _py_controls(first.value, tainted)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _py_controls(node.left, tainted)
    if isinstance(node, ast.IfExp):
        return _py_controls(node.body, tainted) or _py_controls(node.orelse, tainted)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return any(_py_controls(value, tainted) for value in node.values)
    return False


def _py_names(node):
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


_ROUTE_DECORATORS = frozenset(("get", "post", "put", "patch", "delete", "api_route", "route"))


def _py_sources_in(node):
    """True when a request parameter decides the value: a source in it that is not only a key into a fixed table
    (`DESTINATIONS[request.args["next"]]`, `DESTINATIONS.get(request.args.get("next"), "/")`)."""
    if _py_source(node):
        return True
    if isinstance(node, ast.Subscript):
        return _py_sources_in(node.value)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" \
            and not (isinstance(node.func.value, ast.Attribute) and node.func.value.attr in _PY_SOURCES):
        return _py_sources_in(node.func.value) or any(_py_sources_in(arg) for arg in node.args[1:])
    return any(_py_sources_in(child) for child in ast.iter_child_nodes(node))


def _py_spread(assigns, tainted):
    """tainted plus the names assigned from it, until nothing changes."""
    tainted = set(tainted)
    changed = True
    while changed:
        changed = False
        for node in assigns:
            if node.value is not None and _py_names(node.value) & tainted:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name) and target.id not in tainted:
                        tainted.add(target.id)
                        changed = True
    return tainted


def _py_route_params(function):
    """Parameters of a FastAPI or Flask route function with a redirect name: FastAPI reads `next: str = "/"` from
    the query."""
    if not any(isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in _ROUTE_DECORATORS
               for d in function.decorator_list):
        return set()
    params = function.args.args + function.args.kwonlyargs
    return {param.arg for param in params if redirect_param(param.arg)}


def _py_redirects(tree):
    tainted, direct = set(), False
    assigns = [node for node in ast.walk(tree) if isinstance(node, (ast.Assign, ast.AnnAssign))]
    for node in assigns:
        if node.value is not None and _py_sources_in(node.value):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            tainted |= {target.id for target in targets if isinstance(target, ast.Name)}
    tainted = _py_spread(assigns, tainted)
    scopes = [(tree, tainted)]
    for function in ast.walk(tree):
        if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = _py_route_params(function)
            if params:
                local = [node for node in ast.walk(function) if isinstance(node, (ast.Assign, ast.AnnAssign))]
                scopes.append((function, _py_spread(local, tainted | params)))
    lines = []
    for scope, names in scopes:
        for node in ast.walk(scope):
            if not isinstance(node, ast.Call):
                continue
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if name not in _PY_SINKS:
                continue
            values = list(node.args[:1]) + [kw.value for kw in node.keywords if kw.arg in ("url", "location", "to")]
            if any(_py_controls(value, names) for value in values):
                lines.append(node.lineno)
                direct = True
        if scope is not tree:
            tainted = tainted | names
    if not direct:
        return []
    guard = _py_guard(tree, tainted)
    if guard == "proper":
        return []
    return [(line, guard or "none") for line in sorted(set(lines))]


def _py_guard(tree, tainted):
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in ("netloc", "hostname") \
                and isinstance(node.value, ast.Call) and any(_py_names(arg) & tainted for arg in node.value.args):
            found.add("proper")
        if isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            args = list(node.args) + [kw.value for kw in node.keywords]
            uses = any(_py_names(arg) & tainted or any(_py_source(child) for child in ast.walk(arg)) for arg in args)
            if uses and _SAFE_WORDS & set(events.words(name)):
                found.add("proper")
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id in tainted and node.args and isinstance(node.args[0], ast.Constant) \
                    and isinstance(node.args[0].value, str):
                value = node.args[0].value
                if name == "startswith" and value == "/":
                    found.add("slash")
                elif name == "startswith" and value == "//":
                    found.add("no_double")
                elif name == "startswith" and "\\" in value:
                    found.add("no_backslash")
                elif name == "endswith" and not value.startswith("."):
                    found.add("substring")
        if isinstance(node, ast.Compare):
            parts = [node.left] + list(node.comparators)
            if any(isinstance(part, ast.Attribute) and part.attr in ("netloc", "hostname", "host", "origin")
                   for part in parts):
                found.add("proper")
            if any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops):
                if isinstance(node.left, ast.Name) and node.left.id in tainted:
                    found.add("proper")
                elif any(isinstance(part, ast.Name) and part.id in tainted for part in node.comparators):
                    found.add("substring")
    if "proper" in found or ("no_double" in found and "no_backslash" in found):
        return "proper"
    for shape, key in (("backslash", "no_double"), ("substring", "substring"), ("slash", "slash")):
        if key in found:
            return shape
    return None
