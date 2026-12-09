"""AUTH-008: API routes that change data, and admin routes, with no check of who is calling.

Next.js route handlers (app and pages routers) and FastAPI routes. A route is reported
when it is privileged (a path segment such as admin, internal, ops, staff, backoffice or
cron), or it is a POST, PUT, PATCH or DELETE that writes, and nothing establishes who is
calling: no auth call in the handler or one step into the functions it calls, no secret
compared, no FastAPI Depends or Security on an auth function (at the route or on its
router), and no middleware (middleware.ts, or proxy.ts from Next.js 16) that checks
sign-in and whose matcher covers the path. Webhook routes (signature checks, provider
event types) are WH-001's, and sign-in, callback, health, public form and demo paths are
left out. Python dict, list and set methods on a local container (`out.update(...)`) are
not writes.
"""
import ast
import re

from lib import events, finding, jslex, routes, trace

CHECK_ID = "AUTH-008"
PRIVILEGED = frozenset(("admin", "admins", "internal", "ops", "staff", "backoffice", "cron", "crons", "superuser",
                        "superadmin", "sudo", "maintenance"))
PUBLIC_ANYWHERE = frozenset(("webhook", "webhooks", "hook", "hooks", "callback", "callbacks", "oauth", "sso", "public",
                             "nextauth", "demo"))
PUBLIC_LAST = frozenset(("auth", "login", "logout", "signin", "signout", "signup", "register", "health", "healthz",
                         "ping", "og", "contact", "newsletter", "subscribe", "unsubscribe", "waitlist", "feedback",
                         "track", "analytics", "telemetry", "csp", "verify", "confirm", "sitemap", "robots", "manifest"))
WRITES = frozenset(("insert", "update", "upsert", "delete", "create", "remove", "destroy", "save", "write", "refund",
                    "refunds", "cancel", "transfer", "charge", "increment", "decrement", "grant", "revoke", "ban",
                    "publish", "put", "del", "drop", "truncate"))
_WRITE_PARTS = WRITES | frozenset(("send", "set", "add", "email", "credit", "credits"))
_NOT_DATA = frozenset(("client", "days", "hours", "minutes", "seconds", "weeks", "months", "years", "time", "timeout",
                       "interval", "date", "url", "header", "headers", "listener", "event", "element", "class",
                       "attribute", "cookie", "state", "context", "params", "path", "paths"))
_GUEST_OWNERS = frozenset(("sessions", "paymentIntents", "setupIntents", "payment_intents", "setup_intents", "checkout"))
_AUTH_VERBS = frozenset(("get", "require", "ensure", "check", "verify", "validate", "with", "assert", "is", "current",
                         "protect", "guard", "authenticate", "authorize", "has", "can", "must", "load", "fetch"))
_AUTH_NOUNS = frozenset(("user", "auth", "session", "admin", "login", "token", "claims", "role", "account", "viewer",
                         "member", "staff", "permission", "permissions", "access", "signed", "owner", "principal",
                         "identity", "jwt"))
_KEY_NOUNS = frozenset(("key", "apikey", "secret", "signature"))
_KEY_VERBS = frozenset(("verify", "check", "validate", "require", "ensure", "authenticate"))
_CALLER_WORDS = frozenset(("token", "req", "request", "session", "headers", "auth", "authorization", "cookie", "cookies",
                           "jwt", "ctx", "context", "credentials", "bearer"))
_AUTH_NAMES = frozenset(("auth", "getAuth", "currentUser", "getServerSession", "getToken", "jwtVerify", "verifyIdToken",
                         "validateRequest", "getKindeServerSession", "withApiAuthRequired", "authenticate", "authorize",
                         "protect", "withAuth"))
_SAFE_COMPARE = frozenset(("safeEqual", "timingSafeEqual", "compare_digest", "secureCompare", "constantTimeEqual"))
_SECRET_WORDS = frozenset(("secret", "token", "key", "password", "apikey"))
_SIGNATURE = frozenset(("signature", "webhook", "hmac", "svix"))
_MIDDLEWARE = re.compile(r"^(?:src/)?(?:middleware|proxy)\.[cm]?[jt]s$")
_RESPONSE_OWNERS = frozenset(("res", "response", "NextResponse", "Response", "headers", "searchParams", "url",
                              "cookies", "console", "JSON", "Object", "Array", "Math", "Promise", "map", "params"))
_PLAIN = {
    "privileged": dict(
        headline="Anyone can use one of your admin tools",
        risk="An admin route in your app answers anyone who calls it, signed in or not."),
    "write": dict(
        headline="Anyone can change data through one of your API routes",
        risk="An API route that changes data never checks who is calling, so anyone on the internet can use it."),
}
_LOOK_FOR = r"@(?:app|router)\.(?:get|post|put|patch|delete)"


def run(ctx, spec):
    defs = events.definitions(ctx)
    middleware = _middleware(ctx, defs)
    findings = []
    for route in routes.next_routes(ctx):
        rel = route["file"]
        if events.is_test(rel):
            continue
        tokens = ctx.tokens(rel)
        for method, line, body in _js_handlers(tokens, route):
            reason = _js_unguarded(ctx, defs, middleware, tokens, route["path"], method, body)
            if reason:
                findings.append(_finding(ctx, spec, rel, line, method, route["path"], reason, middleware))
    fastapi = _FastApi(ctx, defs)
    for rel, line, method, path, node, protected in _fastapi_routes(ctx, fastapi):
        if protected:
            continue
        reason = _py_unguarded(ctx, defs, fastapi, path, method, node)
        if reason:
            findings.append(_finding(ctx, spec, rel, line, method, path, reason, None))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, rel, line, method, path, reason, middleware):
    here = ctx.location(rel, line)
    what = "answers %s requests" % method if reason == "privileged" else "changes data on %s requests" % method
    steps = [trace.step("flaw", "%s %s with no check of who is calling" % (path, what), here)]
    actually = "%s %s for %s with no check of who is calling." % (rel, what, path)
    if middleware and middleware["auth"] and not _covers(middleware, path):
        steps.append(trace.step("missing", "The middleware checks sign-in, but its matcher skips this path",
                                ctx.location(middleware["file"], middleware["line"])))
        actually += " %s checks sign-in, but its matcher skips this path." % middleware["file"]
    steps.append(trace.step("impact", "Anyone on the internet can call it, signed in or not"))
    return finding.make_finding(spec, [here], "code", key="%s:%s" % (method, path), trace_steps=steps,
                                actually=actually, **_PLAIN[reason])


def _segments(path):
    return [word for part in path.strip("/").split("/") for word in events.words(part.strip("[]{}.:"))]


def _last_static(path):
    parts = [part for part in path.strip("/").split("/") if part and not part.startswith(("[", "{", ":"))]
    return set(events.words(parts[-1])) if parts else set()


def _classify(path, method, writes):
    """'privileged', 'write' or None for a route that is neither or public.

    Webhook, callback and OAuth words make a path public wherever they appear; sign-in,
    health and form words only as its last fixed segment, so /api/auth/delete-account
    and /api/orders/[id]/status are still checked.
    """
    words = set(_segments(path))
    if words & PRIVILEGED:
        return "privileged"
    if words & PUBLIC_ANYWHERE or _last_static(path) & PUBLIC_LAST:
        return None
    if method in ("POST", "PUT", "PATCH", "DELETE", "ANY") and writes:
        return "write"
    return None


def _writes(calls):
    """True when a call writes: insert, refunds.create, setPlan, sendEmail, addCredits.

    createClient, addDays, setHeader and guest Stripe checkout or payment sessions do not.
    """
    for name, owner, _args in calls:
        found = events.words(name)
        if not found or set(found) & _NOT_DATA:
            continue
        if found == ["create"] and owner in _GUEST_OWNERS:
            continue
        if len(found) == 1:
            if found[0] in WRITES:
                return True
        elif set(found) & WRITES or found[0] in _WRITE_PARTS:
            return True
    return False


def auth_call(name, args=frozenset()):
    """True for calls that establish who is calling: getUser(req), getSession(), auth(), requireAdmin, isAdmin,
    verifyApiKey. A lookup of another user (getUserById(params.id), get_user(user_id)) does not."""
    if name in _AUTH_NAMES:
        return True
    found = set(events.words(name))
    if found & {"by", "id", "ids"}:
        return False
    if args and args & {"id", "ids", "uid", "slug"} and not args & _CALLER_WORDS:
        return False
    if found & _KEY_NOUNS and not found & _AUTH_NOUNS:
        return bool(found & _KEY_VERBS)
    return bool(found & _AUTH_VERBS) and bool(found & _AUTH_NOUNS)


# Next.js

def _js_handlers(tokens, route):
    """(method, line, (start, end)) for each handler of a route file."""
    found = []
    bodies = events.js_functions(tokens)
    if route["router"] == "app":
        for item in route["methods"]:
            method = item["method"]
            if method in bodies:
                found.append((method, item["line"], bodies[method][0]))
                continue
            span = _export_value(tokens, method)
            local = routes.exported_aliases(tokens).get(method) if span is None else None
            if local is not None:       # export { handler as GET }: the function, or what the name holds
                span = bodies[local][0] if local in bodies else _const_value(tokens, local)
            if span:
                found.append((method, item["line"], span))
        return found
    for i in range(len(tokens) - 2):
        if tokens[i].value == "export" and tokens[i + 1].value == "default":
            k = i + 2
            while k < len(tokens) and tokens[k].value in ("async", "function"):
                k += 1
            if k < len(tokens) and tokens[k].kind == "name" and tokens[k].value in bodies:
                found.append(("ANY", tokens[k].line, bodies[tokens[k].value][0]))
            elif k < len(tokens) and jslex.is_punct(tokens[k], "("):
                close = jslex.matching(tokens, k)
                if close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], "{"):
                    found.append(("ANY", tokens[i].line, (close + 2, jslex.matching(tokens, close + 1))))
            break
    return found


def _const_value(tokens, name):
    """The token range of what `const name = ...` (or let, var) holds: const handler = NextAuth(options)."""
    for i in range(len(tokens) - 2):
        if tokens[i].value in ("const", "let", "var") and tokens[i + 1].value == name \
                and jslex.is_punct(tokens[i + 2], "="):
            end = i + 3
            while end < len(tokens) and not jslex.is_punct(tokens[end], ";") and tokens[end].value != "export":
                if tokens[end].kind == "punct" and tokens[end].value in jslex.OPEN:
                    end = jslex.matching(tokens, end)
                end += 1
            return i + 3, end
    return None


def _export_value(tokens, method):
    """The token range of `export const METHOD = wrapper(...)`, wrapper included."""
    for i in range(len(tokens) - 3):
        if tokens[i].value == "export" and tokens[i + 1].value in ("const", "let") and tokens[i + 2].value == method \
                and jslex.is_punct(tokens[i + 3], "="):
            start = i + 4
            end = start
            while end < len(tokens) and not jslex.is_punct(tokens[end], ";"):
                if tokens[end].kind == "punct" and tokens[end].value in jslex.OPEN:
                    end = jslex.matching(tokens, end)
                end += 1
                if end < len(tokens) and tokens[end].value == "export":
                    break
            return start, end
    return None


def _js_calls_with_owner(tokens, start, end):
    """(name, owner or None, words of the names in its arguments) for calls in tokens[start:end]."""
    calls = []
    for i in range(max(start, 1), min(end, len(tokens))):
        if jslex.is_punct(tokens[i], "(") and tokens[i - 1].kind == "name":
            owner = None
            if i > 2 and jslex.is_punct(tokens[i - 2], ".", "?.") and tokens[i - 3].kind == "name":
                owner = tokens[i - 3].value
            close = jslex.matching(tokens, i)
            args = frozenset(word for t in tokens[i + 1:close] if t.kind == "name" for word in events.words(t.value))
            calls.append((tokens[i - 1].value, owner, args))
    return calls


def _js_evidence(tokens, start, end):
    """(establishes the caller, is a webhook) for a token range."""
    calls = _js_calls_with_owner(tokens, start, end)
    names = [name for name, _owner, _args in calls]
    if any(auth_call(name, args) or name in _SAFE_COMPARE for name, _owner, args in calls):
        return True, False
    if any(name in ("constructEvent", "constructEventAsync") or (
            set(events.words(name)) & {"verify", "validate", "construct"} and set(events.words(name)) & _SIGNATURE)
           for name in names):
        return False, True
    for k in range(start, min(end, len(tokens))):
        if jslex.is_punct(tokens[k], "===", "!==", "==", "!="):
            lo, hi = max(start, k - 14), min(end, k + 14)
            window = tokens[lo:hi]
            env = any(t.kind == "name" and t.value == "env" for t in window)
            secret = any(t.kind == "name" and set(events.words(t.value)) & _SECRET_WORDS for t in window)
            bearer = any(t.kind == "str" and t.value.lower().startswith("bearer") for t in window)
            if (env and secret) or (bearer and secret):
                return True, False
    return False, False


def _js_unguarded(ctx, defs, middleware, tokens, path, method, body):
    start, end = body
    calls = _js_calls_with_owner(tokens, start, end)
    proven, webhook = _js_evidence(tokens, start, end)
    if webhook or any(token.kind == "str" and events.STRIPE_EVENT.match(token.value)
                      for token, i in events.js_compared(tokens) if start <= i < end):
        return None
    writes = [call for call in calls if call[1] not in _RESPONSE_OWNERS]
    for name, _owner, _args in calls:
        for other, language, other_body in defs.get(name, ()):
            if language != "js":
                continue
            other_tokens = ctx.tokens(other)
            hop_proven, hop_webhook = _js_evidence(other_tokens, *other_body)
            if hop_webhook:
                return None
            proven = proven or hop_proven
            writes += [call for call in _js_calls_with_owner(other_tokens, *other_body)
                       if call[1] not in _RESPONSE_OWNERS]
    if proven:
        return None
    reason = _classify(path, method, _writes(writes))
    if reason is None:
        return None
    if middleware and middleware["auth"] and _covers(middleware, path):
        return None
    return reason


# Middleware

def _reexports_auth(tokens):
    """True for middleware that re-exports an auth middleware: next-auth/middleware (v4),
    `export { auth as middleware }` (Auth.js v5), `export default auth` or `withAuth`."""
    for i, token in enumerate(tokens):
        if token.kind == "str" and token.value == "next-auth/middleware":
            return True
        if token.kind == "name" and token.value in ("auth", "withAuth") and i + 2 < len(tokens) \
                and tokens[i + 1].value == "as" and tokens[i + 2].value in ("middleware", "proxy", "default"):
            return True
        if token.value == "export" and i + 2 < len(tokens) and tokens[i + 1].value == "default" \
                and tokens[i + 2].value in ("auth", "withAuth"):
            return True
    return False


def _middleware(ctx, defs):
    for rel in events.js_files(ctx):
        if not _MIDDLEWARE.match(rel):
            continue
        tokens = ctx.tokens(rel)
        proven, _webhook = _js_evidence(tokens, 0, len(tokens))
        if not proven:
            proven = _reexports_auth(tokens)
        if not proven:
            for name, _owner, _args in _js_calls_with_owner(tokens, 0, len(tokens)):
                for other, language, body in defs.get(name, ()):
                    if language == "js" and _js_evidence(ctx.tokens(other), *body)[0]:
                        proven = True
        if not proven:
            proven = any(t.kind == "str" and re.search(r"(?i)/(?:login|sign-?in)\b", t.value) for t in tokens) \
                and any(t.kind == "name" and t.value == "redirect" for t in tokens)
        matchers, line = _matchers(tokens)
        return {"file": rel, "auth": proven, "matchers": matchers, "line": line}
    return None


def _matchers(tokens):
    """(matcher strings or None for every path, line of the matcher) from `export const config`."""
    for i in range(len(tokens) - 2):
        if tokens[i].kind == "name" and tokens[i].value == "matcher" and jslex.is_punct(tokens[i + 1], ":"):
            k = i + 2
            if tokens[k].kind == "str":
                return [tokens[k].value], tokens[i].line
            if jslex.is_punct(tokens[k], "["):
                close = jslex.matching(tokens, k)
                found = []
                for j in range(k + 1, close):
                    if tokens[j].kind == "str" and (jslex.is_punct(tokens[j - 1], "[", ",")
                                                     or (tokens[j - 2].value == "source")):
                        found.append(tokens[j].value)
                return found, tokens[i].line
            return [], tokens[i].line
    return None, 1


def matcher_regex(pattern):
    """A Python regex for a Next.js matcher: path-to-regexp parameters plus regex groups, anchored."""
    out, i = "", 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "(":
            depth, j = 0, i
            while j < len(pattern):
                if pattern[j] == "\\":
                    j += 2
                    continue
                if pattern[j] == "(":
                    depth += 1
                elif pattern[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            modifier = pattern[j + 1] if j + 1 < len(pattern) and pattern[j + 1] in "*+?" else ""
            out += pattern[i:j + 1] + modifier
            i = j + 1 + len(modifier)
        elif ch == ":":
            match = re.match(r":([A-Za-z0-9_]+)(\([^)]*\))?([*+?]?)", pattern[i:])
            if not match:
                out += re.escape(ch)
                i += 1
                continue
            segment = match.group(2)[1:-1] if match.group(2) else "[^/]+"
            modifier = match.group(3)
            if modifier and out.endswith("/"):
                out = out[:-1] + "(?:/%s)%s" % (segment, modifier)
            else:
                out += "(?:%s)%s" % (segment, modifier)
            i += match.end()
        else:
            out += re.escape(ch)
            i += 1
    return out


def _concrete(path):
    """A sample request path for a route path with dynamic segments."""
    path = re.sub(r"\[\[\.\.\.[^\]]+\]\]", "x", path)
    path = re.sub(r"\[\.\.\.[^\]]+\]", "x/y", path)
    return re.sub(r"\[[^\]]+\]", "x", path)


def _covers(middleware, path):
    if middleware["matchers"] is None:
        return True
    sample = _concrete(path) or "/"
    for pattern in middleware["matchers"]:
        try:
            if re.fullmatch(matcher_regex(pattern), sample) or re.fullmatch(matcher_regex(pattern), sample + "/"):
                return True
        except re.error:
            return True
    return False


# FastAPI

def _name_of(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _name_of(node.func)
    return ""


def _py_calls(nodes):
    """(name, owner or None, argument words) for every call inside the nodes."""
    found = []
    for root in nodes:
        for node in ast.walk(root):
            if isinstance(node, ast.Call):
                owner = _name_of(node.func.value) if isinstance(node.func, ast.Attribute) else None
                args = frozenset(word for arg in list(node.args) + [kw.value for kw in node.keywords]
                                 for child in ast.walk(arg) if isinstance(child, (ast.Name, ast.Attribute))
                                 for word in events.words(_name_of(child)))
                found.append((_name_of(node.func), owner, args))
    return found


def _env_secret(node):
    """True when node reads a secret from the environment or settings: os.environ["API_KEY"], settings.SECRET."""
    if isinstance(node, ast.Subscript) and _name_of(node.value) == "environ" and isinstance(node.slice, ast.Constant):
        return bool(set(events.words(str(node.slice.value))) & _SECRET_WORDS)
    if isinstance(node, ast.Call) and _name_of(node.func) in ("getenv", "get") and node.args \
            and isinstance(node.args[0], ast.Constant) and isinstance(node.func, ast.Attribute) \
            and _name_of(node.func.value) in ("os", "environ"):
        return bool(set(events.words(str(node.args[0].value))) & _SECRET_WORDS)
    if isinstance(node, ast.Attribute) and _name_of(node.value) in ("settings", "config", "SETTINGS", "CONFIG"):
        return bool(set(events.words(node.attr)) & _SECRET_WORDS)
    return False


def _py_proves(nodes):
    """(establishes the caller, is a webhook) for Python statements."""
    calls = _py_calls(nodes)
    if any(auth_call(name, args) or name in _SAFE_COMPARE for name, _owner, args in calls):
        return True, False
    if any(name == "construct_event" or (set(events.words(name)) & {"verify", "validate", "construct"}
                                         and set(events.words(name)) & _SIGNATURE) for name, _o, _a in calls):
        return False, True
    for root in nodes:
        for node in ast.walk(root):
            if isinstance(node, ast.Compare) and any(_env_secret(part) for part in [node.left] + list(node.comparators)):
                return True, False
    return False, False


class _FastApi:
    """What the project's FastAPI code says about dependencies: auth aliases, included routers and their prefixes."""

    def __init__(self, ctx, defs):
        self.defs = defs
        self.aliases = set()
        self.modules = {}
        self.local = {}     # {(file, router variable): prefix} for a router included in the file that defines it
        files = [(rel, ctx.py_ast(rel)) for rel in events.py_files(ctx)]
        files = [(rel, tree) for rel, tree in files if tree is not None]
        trees = [tree for _rel, tree in files]
        for _round in range(2):
            for tree in trees:
                for node in getattr(tree, "body", []):
                    if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                            and isinstance(node.targets[0], ast.Name) and self.depends_auth(node.value):
                        self.aliases.add(node.targets[0].id)
        for rel, tree in files:
            routers = _router_info(self, tree)
            imported = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        # `from .admin import router as admin` names module admin; `from .routers import admin` too.
                        module = node.module.split(".")[-1] if alias.name == "router" and node.module else alias.name
                        imported[alias.asname or alias.name] = module
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and _name_of(node.func) == "include_router" and node.args):
                    continue
                target = node.args[0]
                base = target.value if isinstance(target, ast.Attribute) else target
                module = imported.get(_name_of(base), _name_of(base))
                prefix = next((str(kw.value.value) for kw in node.keywords if kw.arg == "prefix"
                               and isinstance(kw.value, ast.Constant)), "")
                if isinstance(target, ast.Name) and target.id in routers and target.id not in imported:
                    self.local[(rel, target.id)] = prefix
                    continue
                protected = any(kw.arg == "dependencies" and isinstance(kw.value, (ast.List, ast.Tuple))
                                and any(self.depends_auth(item) for item in kw.value.elts) for kw in node.keywords)
                old_prefix, old_protected = self.modules.get(module, ("", False))
                self.modules[module] = (prefix or old_prefix, protected or old_protected)

    def depends_auth(self, node):
        """True for Depends(X) or Security(X) on an auth function, Annotated[..., Depends(X)], or an alias of one."""
        if isinstance(node, ast.Call) and _name_of(node.func) in ("Depends", "Security"):
            target = node.args[0] if node.args else next(
                (kw.value for kw in node.keywords if kw.arg == "dependency"), None)
            return target is not None and self._auth_target(_name_of(target))
        if isinstance(node, ast.Subscript) and _name_of(node.value) == "Annotated":
            return any(self.depends_auth(child) for child in ast.walk(node.slice) if isinstance(child, ast.Call))
        if isinstance(node, (ast.Name, ast.Attribute)):
            return _name_of(node) in self.aliases
        return False

    def _auth_target(self, name):
        if not name:
            return False
        if auth_call(name):
            return True
        for _rel, language, body in self.defs.get(name, ()):
            if language == "py" and (_py_proves([body])[0] or any(
                    self.depends_auth(default) for default in body.args.defaults)):
                return True
        return False


def _router_info(fastapi, tree):
    """{router variable: (prefix, protected)} for APIRouter(...) and FastAPI(...) calls in a module."""
    found = {}
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and isinstance(node.value, ast.Call) and _name_of(node.value.func) in ("APIRouter", "FastAPI"):
            prefix, protected = "", False
            for keyword in node.value.keywords:
                if keyword.arg == "prefix" and isinstance(keyword.value, ast.Constant):
                    prefix = str(keyword.value.value)
                if keyword.arg == "dependencies" and isinstance(keyword.value, (ast.List, ast.Tuple)):
                    protected = protected or any(fastapi.depends_auth(item) for item in keyword.value.elts)
            found[node.targets[0].id] = (prefix, protected)
    return found


def _fastapi_routes(ctx, fastapi):
    """(rel, line, method, full path, function node, protected by its router or include) for each FastAPI route."""
    found = []
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        routers = _router_info(fastapi, tree)
        module = rel.rsplit("/", 1)[-1][:-3]
        include_prefix, included = fastapi.modules.get(module, ("", False))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in node.decorator_list:
                if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                        and decorator.func.attr in ("get", "post", "put", "patch", "delete", "api_route")
                        and decorator.args and isinstance(decorator.args[0], ast.Constant)):
                    continue
                owner = _name_of(decorator.func.value)
                prefix, protected = routers.get(owner, ("", False))
                prefix = fastapi.local.get((rel, owner), "") + prefix
                protected = protected or included or any(
                    fastapi.depends_auth(item) for kw in decorator.keywords if kw.arg == "dependencies"
                    and isinstance(kw.value, (ast.List, ast.Tuple)) for item in kw.value.elts)
                method = "ANY" if decorator.func.attr == "api_route" else decorator.func.attr.upper()
                path = include_prefix + prefix + str(decorator.args[0].value)
                found.append((rel, node.lineno, method, path, node, protected))
    return found


def _py_unguarded(ctx, defs, fastapi, path, method, node):
    params = node.args.args + node.args.kwonlyargs
    defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
    if any(fastapi.depends_auth(default) for default in defaults) or any(
            param.annotation is not None and fastapi.depends_auth(param.annotation) for param in params):
        return None
    proven, webhook = _py_proves(node.body)
    if proven or webhook:
        return None
    calls = _py_calls(node.body)
    writes = _not_containers(calls, [node])
    for name, _owner, _args in calls:
        for _other, language, body in defs.get(name, ()):
            if language == "py":
                hop_proven, hop_webhook = _py_proves([body])
                if hop_proven or hop_webhook:
                    return None
                writes += _not_containers(_py_calls([body]), [body])
    return _classify(path, method, _writes(writes))


_CONTAINER_CALLS = frozenset(("dict", "list", "set", "defaultdict", "OrderedDict", "Counter", "deque"))


def _not_containers(calls, nodes):
    """Calls whose owner is not a local dict, list or set: `out.update(...)` on `out = {}` is not a write."""
    containers = set()
    for root in nodes:
        for child in ast.walk(root):
            if isinstance(child, (ast.Assign, ast.AnnAssign)) and child.value is not None:
                value = child.value
                local = isinstance(value, (ast.Dict, ast.List, ast.Set, ast.DictComp, ast.ListComp, ast.SetComp)) or (
                    isinstance(value, ast.Call) and _name_of(value.func) in _CONTAINER_CALLS)
                if local:
                    targets = child.targets if isinstance(child, ast.Assign) else [child.target]
                    containers.update(target.id for target in targets if isinstance(target, ast.Name))
    return [call for call in calls if call[1] not in containers]
