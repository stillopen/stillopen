"""AUTH-001: a browser Supabase client that adopts session tokens from the URL.

Files that import createClient from supabase-js (also as `npm:`, `jsr:` or from a CDN URL)
are read. Clients in files that only run on a server are skipped: Next.js
route handlers, pages/api, middleware, "use server" and *.server.ts files, Supabase Edge
Functions (supabase/functions/, or any file that uses Deno), files that import a server
framework (express, fastify, koa, hono, @nestjs, server-only, next/headers), and clients
given the incoming request's Authorization header.
"""
import re

from lib import events, finding, handlers, jslex, routes, trace

CHECK_ID = "AUTH-001"
# Server code by where it sits in its Next.js app's folder (routes.app_of: the root, or apps/web in a monorepo): a
# route, an API file or the middleware; and *.server.ts files anywhere.
SERVER_FILE = re.compile(
    r"^(?:src/)?app/(?:.*/)?route\.[cm]?[jt]sx?$|^(?:src/)?pages/api/|^(?:src/)?(?:middleware|proxy)\.[cm]?[jt]s$"
    r"|\.server\.[cm]?[jt]sx?$")
_SERVER_KEY = re.compile(r"SERVICE_ROLE|SECRET", re.I)
_BROWSER_KEY = re.compile(r"ANON|PUBLISHABLE|NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_", re.I)
_SEARCHED = ['auth.flowType: "pkce"', "auth.detectSessionInUrl: false"]
# supabase-js as a package, through Deno's npm: and jsr: specifiers, or from a CDN (esm.sh, jsDelivr, unpkg, Skypack).
_SUPABASE_JS = re.compile(r"^(?:npm:|jsr:|https?://[^/]+/(?:npm/)?)?@supabase/supabase-js(?:@[^/?]*)?(?:/\+esm)?(?:\?.*)?$")
# Modules only a server process imports: a Node server framework, Next.js's server-only marker and request headers.
_SERVER_MODULES = re.compile(r"^(?:express|fastify|koa|hono|server-only|next/headers|firebase-functions|@vercel/node"
                             r"|node:(?:http|https|net|http2))$|^@(?:hono|nestjs|koa|fastify)/")
_SERVER_DIRS = re.compile(r"^(?:.*/)?supabase/functions/")
_PATTERNS = ["flowType", "detectSessionInUrl"]


def run(ctx, spec):
    findings = []
    unresolved = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        imported = {}
        for module in {t.value for t in tokens if t.kind == "str" and _SUPABASE_JS.match(t.value)}:
            imported.update(jslex.imports_from(tokens, module))
        local_names = sorted(name for name, source in imported.items() if source == "createClient")
        if not local_names:
            continue
        client_file = jslex.has_directive(tokens, "use client")
        server_file = SERVER_FILE.search(routes.app_of(ctx, rel)[1])
        if not client_file and (server_file or jslex.has_directive(tokens, "use server") or _server_only(rel, tokens)):
            continue
        for name in local_names:
            for paren in jslex.find_member_calls(tokens, (name,)):
                if not client_file and _request_headers(tokens, paren):
                    continue
                verdict = _verdict(ctx, rel, tokens, paren, client_file)
                line = tokens[paren].line
                if verdict == "flag":
                    findings.append(_finding(ctx, spec, rel, line, tokens[jslex.matching(tokens, paren)].line))
                elif verdict == "unresolved":
                    unresolved.append("%s:%d" % (rel, line))
    if findings:
        return finding.result(CHECK_ID, "failed", "", findings)
    if unresolved:
        return finding.result(CHECK_ID, "could_not_check",
                              "Client options are built in a variable: " + ", ".join(unresolved))
    return finding.result(CHECK_ID, "passed", spec["passed_note"])


def _server_only(rel, tokens):
    """True for a file that can only run on a server: a Supabase Edge Function (supabase/functions/, Deno), a file
    that uses Deno's runtime, or one that imports a server framework or a server-only module."""
    if _SERVER_DIRS.match(rel):
        return True
    for i, token in enumerate(tokens):
        if token.kind == "name" and token.value == "Deno" and i + 1 < len(tokens) and jslex.is_punct(tokens[i + 1], "."):
            return True
        if token.kind == "str" and i and _SERVER_MODULES.match(token.value) and (
                tokens[i - 1].value in ("from", "import")
                or (jslex.is_punct(tokens[i - 1], "(") and i >= 2 and tokens[i - 2].value in ("require", "import"))):
            return True
    return False


def _request_headers(tokens, paren):
    """True when the client is given the incoming request's headers (`Authorization: req.headers.get(...)`, as in
    Supabase's Edge Function and server examples): a request only reaches code on a server."""
    close = jslex.matching(tokens, paren)
    for k in range(paren + 1, close - 1):
        if tokens[k].kind == "name" and tokens[k].value in ("req", "request") and jslex.is_punct(tokens[k + 1], ".", "?.") \
                and tokens[k + 2].value == "headers":
            return True
    return False


def _finding(ctx, spec, rel, line, last_line):
    loc = ctx.location(rel, line)
    raw = ctx.read(rel)
    mentions = [m for m in trace.find_mentions(raw, trace.js_code_text(raw), _PATTERNS) if line <= m <= last_line]
    return finding.make_finding(
        spec, [loc], "code", key="createClient",
        actually="The browser client in %s keeps supabase-js defaults: the implicit "
                 "flow, with sessions read from the URL." % rel,
        trace_steps=[
            trace.step("flaw", "The browser client keeps the default sign-in method", loc),
            trace.step("missing", "Nothing switches it to PKCE, so a login in a link is accepted",
                       ctx.location(rel, mentions[0]) if mentions else None,
                       searched=_SEARCHED, mentions=mentions),
            trace.step("impact", "A link can carry someone else's login into your user's browser"),
        ],
    )


def _single(tokens, span):
    start, stop = span
    return tokens[start] if stop - start == 1 else None


_SAFE = (("flowType", "str", "pkce"), ("detectSessionInUrl", "name", "false"))
_LITERALS = frozenset(("true", "false", "null", "undefined"))
_NOT_FUNCTIONS = frozenset(("if", "for", "while", "switch", "catch", "with", "return", "typeof", "await"))


def _verdict(ctx, rel, tokens, paren, client_file):
    args = jslex.split_args(tokens, paren)
    key_text = " ".join(t.value for t in tokens[args[1][0]:args[1][1]]) if len(args) > 1 else ""
    if _SERVER_KEY.search(key_text):
        return "skip"
    if not (client_file or _BROWSER_KEY.search(key_text)):
        return "skip"
    if len(args) < 3:
        return "flag"
    found = _object(ctx, rel, tokens, args[2])
    if found is None:
        return "unresolved"
    rel, tokens, span, options = found
    if "auth" not in options:
        return "unresolved" if any(not _plain_spread(tokens, s, ("auth",)) for s in _spreads(tokens, span)) \
            else "flag"
    found = _object(ctx, rel, tokens, options["auth"])
    if found is None:
        return "unresolved"
    _rel, tokens, span, auth = found
    spreads = _spreads(tokens, span)
    for key, safe_kind, safe_value in _SAFE:
        if key not in auth:
            continue
        # A spread after the key can set it again; one before it is overridden by it.
        if any(s > auth[key][0] and not _plain_spread(tokens, s, (key,)) for s in spreads):
            return "unresolved"
        token = _single(tokens, auth[key])
        if token is None:
            return "unresolved"
        if token.kind == safe_kind and token.value == safe_value:
            return "ok"
        if token.kind == "name" and token.value not in _LITERALS:
            return "unresolved"  # a parameter or a variable: its value is not known here
    if any(not _plain_spread(tokens, s, [key for key, _kind, _value in _SAFE]) for s in spreads):
        return "unresolved"
    return "flag"


def _spreads(tokens, span):
    """Indexes of the `...` spreads at the top level of the object literal at span."""
    start = span[0]
    close = jslex.matching(tokens, start)
    found = []
    k = start + 1
    while k < close:
        if jslex.is_punct(tokens[k], "..."):
            found.append(k)
        elif tokens[k].kind == "punct" and tokens[k].value in jslex.OPEN:
            k = jslex.matching(tokens, k)
        k += 1
    return found


def _plain_spread(tokens, k, keys):
    """True when the spread at tokens[k] can be seen not to set any of keys: an object literal, or a conditional whose
    branches are object literals (`...(cond ? { storage } : {})`), none of which names a key."""
    first = k + 1
    if first >= len(tokens):
        return False
    if jslex.is_punct(tokens[first], "{"):
        branches = [(first, jslex.matching(tokens, first))]
    elif jslex.is_punct(tokens[first], "("):
        end = jslex.matching(tokens, first)
        question = colon = None
        m = first + 1
        while m < end:
            if tokens[m].kind == "punct" and tokens[m].value in jslex.OPEN:
                m = jslex.matching(tokens, m)
            elif jslex.is_punct(tokens[m], "?") and question is None:
                question = m
            elif jslex.is_punct(tokens[m], ":") and question is not None and colon is None:
                colon = m
            m += 1
        if question is None or colon is None:
            return False
        branches = []
        for low, high in ((question + 1, colon), (colon + 1, end)):
            if not jslex.is_punct(tokens[low], "{") or jslex.matching(tokens, low) != high - 1:
                return False
            branches.append((low, high - 1))
    else:
        return False
    for low, high in branches:
        for m in range(low, high + 1):
            if tokens[m].value in keys or jslex.is_punct(tokens[m], "..."):
                return False
    return True


def _object(ctx, rel, tokens, span):
    """(file, tokens, span, entries) of the object literal a value is, or is built by, else None.

    Followed, when nothing else in that file declares or reassigns the name: an object literal; a top-level const bound
    to one; a call to a top-level function that returns one as its last and only top-level return
    (`function f() { return {...} }`, `const f = () => ({...})`). The name may be imported from a relative module."""
    entries = jslex.object_entries(tokens, *span)
    if entries is not None:
        return rel, tokens, span, entries
    start, stop = span
    if start >= stop or tokens[start].kind != "name":
        return None
    name = tokens[start].value
    if stop - start == 1:
        call = False
    elif jslex.is_punct(tokens[start + 1], "(") and jslex.matching(tokens, start + 1) == stop - 1:
        call = True
    else:
        return None
    for where, where_tokens, local in [(rel, tokens, name)] + _imported(ctx, rel, tokens, name):
        built = _built(where_tokens, local, call)
        if built is not None:
            entries = jslex.object_entries(where_tokens, *built)
            return (where, where_tokens, built, entries) if entries is not None else None
    return None


def _imported(ctx, rel, tokens, name):
    """[(file, tokens, exported name)] for a name imported from a relative module."""
    found = []
    for module in handlers.js_modules(tokens):
        imported = jslex.imports_from(tokens, module).get(name)
        if imported in (None, "*", "default"):
            continue
        target = handlers.resolve_module(ctx, rel, module)
        if target is not None:
            found.append((target, ctx.tokens(target), imported))
    return found


def _built(tokens, name, call):
    """The (start, stop) of the object literal a top-level `const name` is bound to, or, for a call, that the top-level
    function `name` returns. None when the name is declared more than once, reassigned or a parameter anywhere."""
    if _ambiguous(tokens, name):
        return None
    depth = 0
    for i, token in enumerate(tokens[:-3]):
        if token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            depth -= 1
        if depth or token.kind != "name":
            continue
        if token.value == "const" and tokens[i + 1].value == name and jslex.is_punct(tokens[i + 2], "="):
            value = i + 3
            if not call and jslex.is_punct(tokens[value], "{"):
                return value, jslex.matching(tokens, value) + 1
            return _arrow_body(tokens, value) if call else None
        if call and token.value == "function" and tokens[i + 1].value == name and jslex.is_punct(tokens[i + 2], "("):
            body = jslex.matching(tokens, i + 2) + 1
            while body < len(tokens) and not jslex.is_punct(tokens[body], "{"):
                body += 1
            return _returned(tokens, body) if body < len(tokens) else None
    return None


def _ambiguous(tokens, name):
    """True when the name is declared more than once, with let or var, reassigned, or a parameter of any function."""
    declared = 0
    for i, token in enumerate(tokens):
        if token.kind != "name":
            continue
        if token.value in ("const", "let", "var", "function", "class") and i + 1 < len(tokens):
            after = tokens[i + 1]
            if after.value == name:
                declared += 1
                if token.value in ("let", "var"):
                    return True
            elif jslex.is_punct(after, "{", "[") and any(t.value == name for t in
                                                          tokens[i + 1:jslex.matching(tokens, i + 1) + 1]):
                return True
        if token.value == name and i + 1 < len(tokens) and jslex.is_punct(tokens[i + 1], "=") \
                and not (i and (jslex.is_punct(tokens[i - 1], ".") or tokens[i - 1].value in ("const", "let", "var"))):
            return True
    for i, token in enumerate(tokens):
        if not jslex.is_punct(token, "("):
            continue
        close = jslex.matching(tokens, i)
        after = tokens[close + 1] if close + 1 < len(tokens) else None
        before = tokens[i - 1] if i else None
        is_params = (after is not None and after.value == "=>") or (before is not None and before.value == "function") \
            or (i >= 2 and tokens[i - 2].value == "function") \
            or (before is not None and before.kind == "name" and before.value not in _NOT_FUNCTIONS
                and after is not None and jslex.is_punct(after, "{"))
        if is_params and any(t.kind == "name" and t.value == name for t in tokens[i + 1:close]):
            return True
    return declared != 1


def _arrow_body(tokens, value):
    """The object an arrow function at tokens[value] returns: `() => ({...})` or `() => { return {...} }`."""
    if value >= len(tokens) or not jslex.is_punct(tokens[value], "("):
        return None
    arrow = jslex.matching(tokens, value) + 1
    if arrow >= len(tokens) or tokens[arrow].value != "=>":
        return None
    body = arrow + 1
    if body + 1 < len(tokens) and jslex.is_punct(tokens[body], "(") and jslex.is_punct(tokens[body + 1], "{") \
            and jslex.matching(tokens, body + 1) + 1 == jslex.matching(tokens, body):
        return body + 1, jslex.matching(tokens, body + 1) + 1
    if body < len(tokens) and jslex.is_punct(tokens[body], "{"):
        return _returned(tokens, body)
    return None


def _function_body(tokens, k):
    """True when the `{` at tokens[k] opens a function's body (an arrow, a function or a method)."""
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


def _returned(tokens, body):
    """The object literal a function body returns, when its only top-level return is its last statement and returns a
    literal. Returns inside nested functions are theirs; a return inside a block (if, loop) makes it conditional."""
    close = jslex.matching(tokens, body)
    found = None
    depth = 0
    k = body + 1
    while k < close:
        token = tokens[k]
        if jslex.is_punct(token, "{") and _function_body(tokens, k):
            k = jslex.matching(tokens, k) + 1
            continue
        if token.kind == "punct" and token.value in ("{", "(", "["):
            depth += 1
        elif token.kind == "punct" and token.value in ("}", ")", "]"):
            depth -= 1
        elif token.kind == "name" and token.value == "return":
            if found is not None or depth or k + 1 >= close or not jslex.is_punct(tokens[k + 1], "{"):
                return None
            end = jslex.matching(tokens, k + 1) + 1
            if any(not jslex.is_punct(t, ";") for t in tokens[end:close]):
                return None
            found = (k + 1, end)
            k = end
            continue
        k += 1
    return found
