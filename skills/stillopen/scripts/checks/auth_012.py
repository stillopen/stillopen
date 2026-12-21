"""AUTH-012: an outage answered as a bad sign-in.

Code that checks who is calling asks another service: the auth provider, the database. When that call fails because the
service is down, a catch that takes every error answers 401 or 403, which says the caller's credentials are wrong.
Clients then sign people out or refresh in a loop, and where the same branch counts failed attempts, everyone is locked
out at once.

Reported: in code that checks a sign-in (by the name of its function or file, or of the call it makes), a try that makes a network or database
call, itself or up to HOPS project functions away, whose catch takes every error, answers 401 or 403, and never looks at which
error it was. In Python: `except Exception`, `except:` or a tuple that holds Exception, with no earlier handler that
answers something else. In JavaScript and TypeScript: `catch`, or a `.catch(() => ...)` on the call.

Not reported: a try that only checks a token locally (jwt.decode, jwtVerify); a catch that tells errors apart (their
type, status, code, name or message); a catch that answers 5xx or throws the error again; and one that throws a plain
Error("Unauthorized"), which servers answer with a 500 unless something else reads its message. supabase-js hands errors
back instead of throwing, so its `if (error) return 401` is not read.
"""
import ast

from lib import events, finding, jslex, routedata, trace

CHECK_ID = "AUTH-012"
HOPS = 2            # project functions between the sign-in check and the call to the other service
_AUTH_WORDS = frozenset(("auth", "authenticate", "authenticated", "authorize", "authorization", "authorized", "session",
                         "token", "jwt", "bearer", "guard", "middleware", "credential", "credentials", "principal", "apikey",
                         "login", "signin", "identity", "viewer", "caller"))
_AUTH_PAIRS = (("current", "user"), ("api", "key"), ("get", "user"), ("require", "user"), ("verify", "user"),
               ("access", "key"), ("require", "admin"))
_JS_NETWORK = frozenset(("fetch", "axios", "ky", "got", "$fetch", "ofetch"))
_JS_DATABASES = frozenset(("prisma", "db", "database", "drizzle", "knex", "redis", "kv", "pool", "sql", "mongo", "mongoose",
                           "firestore", "clerkClient"))
_JS_QUERIES = frozenset(("findUnique", "findFirst", "findMany", "findUniqueOrThrow", "findFirstOrThrow", "findOne", "findById",
                         "query", "execute", "select", "get", "getUser", "first", "update", "create", "upsert", "hget"))
_PY_NETWORK = frozenset(("get_user", "execute", "scalar", "scalars", "fetchone", "fetchrow", "fetch_one", "introspect_token"))
_PY_CLIENTS = frozenset(("requests", "httpx", "client", "http", "session", "aiohttp", "urllib"))
_PY_VERBS = frozenset(("get", "post", "request", "urlopen"))
_REFUSES = frozenset(("unauthorized", "Unauthorized", "UnauthorizedError", "UnauthorizedException", "forbidden", "Forbidden",
                      "ForbiddenError", "ForbiddenException", "UNAUTHORIZED", "FORBIDDEN", "HTTP_401_UNAUTHORIZED",
                      "HTTP_403_FORBIDDEN", "InvalidTokenError", "NotAuthenticated", "AuthenticationFailed"))
_PY_PLAIN = frozenset(("Exception", "RuntimeError", "ValueError"))
_COUNTS = frozenset(("attempt", "attempts", "failure", "failures", "failed", "lockout", "strike", "strikes", "penalty"))
_TOLD_APART = frozenset(("status", "statusCode", "code", "name", "message", "cause", "response", "type", "instanceof"))
_LOOK_FOR = r"40[13]|(?i:unauthori[sz]ed|forbidden)"
_LOCKED = dict(
    headline="When your sign-in service is down, everyone is treated as an attacker",
    risk="If your sign-in provider or database has an outage, your app answers as if every password were wrong and counts "
         "it against them, so people are signed out and locked out until long after it is over.")


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        for line, call_line, what, counts in _js_catches(ctx, rel, tokens):
            findings.append(_finding(ctx, spec, rel, line, call_line, what, counts))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            for line, call_line, what, counts in _py_handlers(ctx, rel, tree):
                findings.append(_finding(ctx, spec, rel, line, call_line, what, counts))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, rel, line, call_line, what, counts):
    here = ctx.location(rel, line)
    steps = [trace.step("entry", "The sign-in check calls %s, which fails when that service is down" % what,
                        ctx.location(rel, call_line)),
             trace.step("flaw", "Every error, an outage too, is answered as a refused sign-in", here)]
    if counts:
        steps.append(trace.step("note", "The same branch counts it as a failed attempt"))
    steps.append(trace.step("impact", "During an outage everyone is locked out as if they were guessing passwords" if counts
                            else "During an outage signed-in people are told to sign in again, and clients sign them out"))
    return finding.make_finding(
        spec, [here], "code", key="outage:%d" % line,
        actually="%s answers any error from %s as a refused sign-in%s." % (
            rel, what, " and counts it as a failed attempt" if counts else ""),
        trace_steps=steps, **(_LOCKED if counts else {}))


def _about_auth(*names):
    for name in names:
        words = events.words(name or "")
        if set(words) & _AUTH_WORDS or any(all(word in words for word in pair) for pair in _AUTH_PAIRS):
            return True
    return False


def _counts(names):
    return any(set(events.words(name)) & _COUNTS and len(events.words(name)) > 1 for name in names)


# JavaScript and TypeScript

def _js_catches(ctx, rel, tokens):
    match = events.pairs(tokens)
    found = []
    stem = rel.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    for k in range(1, len(tokens) - 2):
        if tokens[k].value != "catch" or tokens[k].kind != "name":
            continue
        if jslex.is_punct(tokens[k - 1], "}") and k - 1 in match:           # try { ... } catch (e) { ... }
            brace = k + 1
            name = None
            if jslex.is_punct(tokens[brace], "("):
                name = tokens[brace + 1].value
                brace = match.get(brace, brace) + 1
            if not jslex.is_punct(tokens[brace], "{") or brace not in match:
                continue
            guarded, body = (match[k - 1] + 1, k - 1), (brace + 1, match[brace])
        elif jslex.is_punct(tokens[k - 1], ".", "?.") and jslex.is_punct(tokens[k + 1], "(") and k + 1 in match:
            name = next((tokens[j].value for j in range(k + 2, k + 5) if tokens[j].kind == "name"
                         and tokens[j].value != "async"), None)
            arrow = next((j for j in range(k + 2, match[k + 1]) if jslex.is_punct(tokens[j], "=>")), None)
            if arrow is None:
                continue
            if not jslex.is_punct(tokens[arrow - 1], ")") and tokens[arrow - 1].kind != "name" \
                    or jslex.is_punct(tokens[arrow - 1], ")") and match.get(arrow - 1) == arrow - 2:
                name = None
            start = _js_start(tokens, match, k - 1)
            guarded, body = (start, k - 1), (arrow + 1, match[k + 1])
        else:
            continue
        if not _js_refuses(tokens, *body) or _js_told_apart(tokens, body, name):
            continue
        around = [item[0] for item in routedata._js_enclosing(ctx, rel, k) if item[0]]
        call = _js_network(ctx, rel, tokens, match, guarded, 0)
        if call is not None and _about_auth(call[1].rsplit(".", 1)[-1], *around[:2], stem):
            names = [name for name, _chain, _k in events.js_call_sites(tokens, *body)]
            found.append((tokens[k].line, call[0], call[1], _counts(names)))
    return found


def _js_start(tokens, match, dot):
    """Where the expression ending at tokens[dot] starts: validate(token) in validate(token).catch(...)."""
    k = dot - 1
    while k > 0:
        if jslex.is_punct(tokens[k], ")", "]") and k in match:
            k = match[k] - 1
            continue
        if tokens[k].kind == "name" and jslex.is_punct(tokens[k - 1], ".", "?."):
            k -= 2
            continue
        break
    return max(k, 0)


def _js_refuses(tokens, a, b):
    """True when a catch answers 401 or 403, and nothing in 5xx."""
    words = [tokens[k].value for k in range(a, b) if tokens[k].kind in ("name", "num")
             or tokens[k].kind == "str" and not (jslex.is_punct(tokens[k - 1], "(") and tokens[k - 2].value == "Error")]
    if any(word in ("500", "502", "503", "504") for word in words):
        return False
    return any(word in ("401", "403") or word in _REFUSES for word in words)


def _js_told_apart(tokens, body, name):
    """True when the catch looks at the error, or decides anything at all, before it answers."""
    for k in range(*body):
        if tokens[k].kind == "name" and tokens[k].value in ("if", "switch", "instanceof"):
            return True
        if jslex.is_punct(tokens[k], "?") or name and tokens[k].value == name and tokens[k].kind == "name" \
                and jslex.is_punct(tokens[k + 1], ".", "?.") and tokens[k + 2].value in _TOLD_APART - {"message", "cause"}:
            return True
        if name and tokens[k].value == name and tokens[k].kind == "name" and tokens[k - 1].value == "throw":
            return True
    return False


def _js_network(ctx, rel, tokens, match, span, depth):
    """(line, name) of the first call in the span that asks another service, itself or up to HOPS project functions away."""
    for name, chain, k in events.js_call_sites(tokens, span[0] - 1, span[1]):
        if k < span[0]:
            continue
        root = chain[0] if chain else None
        dotted = ".".join([part for part in chain if part] + [name])
        if name in _JS_NETWORK and not chain or root in _JS_NETWORK:
            return tokens[k].line, dotted
        if chain and name in _JS_QUERIES and any(part in _JS_DATABASES for part in chain if part):
            return tokens[k].line, dotted
        if depth < HOPS:
            for other, language, body in events.resolve(ctx, rel, name, chain, k, guess=False):
                if language == "js":
                    inner = ctx.tokens(other)
                    if _js_network(ctx, other, inner, events.pairs(inner), body, depth + 1) is not None:
                        return tokens[k].line, dotted
    return None


# Python

def _py_handlers(ctx, rel, tree):
    found = []
    stem = rel.rsplit("/", 1)[-1][:-3]
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(function):
            if not isinstance(node, ast.Try):
                continue
            for index, handler in enumerate(node.handlers):
                if not _py_broad(handler.type) or not _py_refuses(handler) or _py_told_apart(handler):
                    continue
                if any(not _py_refuses(earlier) for earlier in node.handlers[:index] if not _py_lets_through(earlier)):
                    break
                call = _py_network(ctx, rel, node.body, 0)
                if call is not None and _about_auth(call[1].rsplit(".", 1)[-1], function.name, stem):
                    names = [name for name, _chain, _call in events.py_call_sites(handler.body)]
                    found.append((handler.lineno, call[0], call[1], _counts(names)))
    return sorted(set(found))


def _py_broad(kind):
    if kind is None:
        return True
    if isinstance(kind, ast.Tuple):
        return any(_py_broad(item) for item in kind.elts)
    return routedata._name(kind) in ("Exception", "BaseException")


def _py_refuses(handler):
    values = set()
    plain = {id(argument) for node in ast.walk(handler) if isinstance(node, ast.Call)
             and routedata._name(node.func) in _PY_PLAIN for argument in node.args}
    for node in ast.walk(handler):
        if id(node) in plain:
            continue
        values.add(getattr(node, "value", None) if isinstance(node, ast.Constant) else
                   getattr(node, "id", None) or getattr(node, "attr", None))
    return not values & {500, 502, 503, 504} and not any(isinstance(value, str) and "HTTP_5" in value for value in values) \
        and bool(values & ({401, 403} | _REFUSES))


def _py_lets_through(handler):
    """True for `except HTTPException: raise`, which only lets the code's own answers pass."""
    return len(handler.body) == 1 and isinstance(handler.body[0], ast.Raise) and handler.body[0].exc is None


def _py_told_apart(handler):
    for node in ast.walk(handler):
        if isinstance(node, (ast.If, ast.IfExp)) or isinstance(node, ast.Call) and routedata._name(node.func) == "isinstance":
            return True
        if isinstance(node, ast.Raise) and node.exc is None:
            return True
    return False


def _py_network(ctx, rel, body, depth):
    for name, chain, call in events.py_call_sites(body):
        dotted = ".".join([part for part in chain if part] + [name])
        if name in _PY_NETWORK and chain or name in _PY_VERBS and any(part in _PY_CLIENTS for part in chain if part):
            return call.lineno, dotted
        if depth < HOPS:
            for other, language, function in events.resolve(ctx, rel, name, chain, guess=False):
                if language == "py" and _py_network(ctx, other, function.body, depth + 1) is not None:
                    return call.lineno, dotted
    return None
