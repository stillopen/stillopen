"""AUTH-008: API routes that change data, and admin routes, with no check of who is calling.

Next.js route handlers (app and pages routers) and FastAPI routes. A route is reported
when it is privileged (a path segment such as admin, internal, ops, staff, backoffice or
cron), it is a POST, PUT, PATCH or DELETE that writes (an AI model's answer is no write),
or it reads a row picked by the request with a client that skips row-level security and
uses a secret the row holds, and nothing establishes who is calling: no auth call in the
handler or one step into the functions it calls (each followed to the function it is
bound to, lib.events.resolve; a token
library's verify counts: jsonwebtoken's jwt.verify, PyJWT's and python-jose's jwt.decode),
no secret compared, no API key taken from the Authorization (or an API-key) header, looked
up and refused (401, 403, "unauthorized") when nothing matches, no FastAPI Depends or Security
on an auth function (or one that depends on one, in a default or an annotation such as
CurrentUser), on a class whose __call__ checks the caller (its own or, through
super().__call__, its base's), or on what a project factory
returns (`Depends(OrgPolicyGuard(policy))`, a module-level `auth = Authenticator(...)`: an
inner function read with the factory's names, or an instance of such a class) (at the route
or on its router), and no middleware (middleware.ts,
or proxy.ts from Next.js 16) that refuses signed-out requests on the path: protect(), or a
redirect, rewrite, 401 or 403 under a sign-in test, limited to the paths its conditions and
early returns name, with a matcher that covers the path. Webhook routes (signature checks, provider
event types) are WH-001's, and sign-in, callback, password recovery, health, public form and
demo paths are left out. Python dict, list and set methods on a local container (`out.update(...)`) are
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
# Asking for a password reset email is public by design (forgot-password, password-recovery); the step that sets the
# new password is not, as its token is what proves who is calling.
_RECOVERY = frozenset(("forgot", "recover", "recovery"))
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
                         "identity", "jwt", "superuser"))
_KEY_NOUNS = frozenset(("key", "apikey", "secret", "signature"))
_KEY_VERBS = frozenset(("verify", "check", "validate", "require", "ensure", "authenticate"))
_CALLER_WORDS = frozenset(("token", "req", "request", "session", "headers", "auth", "authorization", "cookie", "cookies",
                           "jwt", "ctx", "context", "credentials", "bearer"))
_AUTH_NAMES = frozenset(("auth", "getAuth", "currentUser", "getServerSession", "getToken", "jwtVerify", "verifyIdToken",
                         "validateRequest", "getKindeServerSession", "withApiAuthRequired", "authenticate", "authorize",
                         "protect", "withAuth"))
_TOKEN_LIBRARIES = frozenset(("jwt", "jsonwebtoken", "jose", "jws"))
_TOKEN_ARGS = frozenset(("token", "jwt", "bearer", "authorization", "access"))
_SAFE_COMPARE = frozenset(("safeEqual", "timingSafeEqual", "compare_digest", "secureCompare", "constantTimeEqual"))
_SECRET_WORDS = frozenset(("secret", "token", "key", "password", "apikey"))
_SIGNATURE = frozenset(("signature", "webhook", "hmac", "svix"))
_RESPONSE_OWNERS = frozenset(("res", "response", "NextResponse", "Response", "headers", "searchParams", "url",
                              "cookies", "console", "JSON", "Object", "Array", "Math", "Promise", "map", "params"))
_PLAIN = {
    "privileged": dict(
        headline="Anyone can use one of your admin tools",
        risk="An admin route in your app answers anyone who calls it, signed in or not."),
    "write": dict(
        headline="Anyone can change data through one of your API routes",
        risk="An API route that changes data never checks who is calling, so anyone on the internet can use it."),
    "secret": dict(
        headline="Anyone can use keys your users saved, through one of your API routes",
        risk="An API route reads a saved key for whatever record the request names, with full database rights, and "
             "never checks who is calling, so anyone who has a record's id can use its owner's key."),
}
_LOOK_FOR = r"@(?:app|router)\.(?:get|post|put|patch|delete)"
_MIDDLEWARE_NOTES = {
    "matcher": "its matcher skips this path",
    "elsewhere": "only on other paths",
    "unsure": "only on some paths, and whether this is one of them could not be read",
}


def run(ctx, spec):
    defs = events.definitions(ctx)
    middlewares = _middleware(ctx, defs)
    findings = []
    for route in routes.next_routes(ctx):
        rel = route["file"]
        if events.is_test(rel):
            continue
        middleware = middlewares.get(route["app"])     # each app's middleware runs for its own routes only
        tokens = ctx.tokens(rel)
        for method, line, body in _js_handlers(tokens, route):
            reason = _js_unguarded(ctx, rel, middleware, tokens, route["path"], method, body)
            if reason:
                findings.append(_finding(ctx, spec, rel, line, method, route["path"], reason, middleware))
    fastapi = _FastApi(ctx, defs)
    for rel, line, method, path, node, protected in _fastapi_routes(ctx, fastapi):
        if protected:
            continue
        reason = _py_unguarded(ctx, rel, fastapi, path, method, node)
        if reason:
            findings.append(_finding(ctx, spec, rel, line, method, path, reason, None))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, rel, line, method, path, reason, middleware):
    here = ctx.location(rel, line)
    what = {"privileged": "answers %s requests", "secret": "uses a saved key of a record the request picks, read with "
            "full database rights, on %s requests"}.get(reason, "changes data on %s requests") % method
    steps = [trace.step("flaw", "%s %s with no check of who is calling" % (path, what), here)]
    actually = "%s %s for %s with no check of who is calling." % (rel, what, path)
    verdict = middleware_verdict(middleware, path)
    if verdict in _MIDDLEWARE_NOTES:
        note = _MIDDLEWARE_NOTES[verdict]
        steps.append(trace.step("missing", "The middleware checks sign-in, but " + note,
                                ctx.location(middleware["file"], middleware["line"])))
        actually += " %s checks sign-in, but %s." % (middleware["file"], note)
    steps.append(trace.step("impact", "Anyone on the internet can call it, signed in or not"))
    return finding.make_finding(spec, [here], "code", key="%s:%s" % (method, path), trace_steps=steps,
                                actually=actually, confidence="low" if verdict == "unsure" else spec["confidence"],
                                **_PLAIN[reason])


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
    if set(_segments(path)) & PRIVILEGED:
        return "privileged"
    if _public(path):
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


def auth_call(name, args=frozenset(), owner=None):
    """True for calls that establish who is calling: getUser(req), getSession(), auth(), requireAdmin, isAdmin,
    verifyApiKey, and with its owner a token library's verify (`jwt.verify(token, secret)`). A lookup of another user
    (getUserById(params.id), get_user(user_id)) does not, and neither does jsonwebtoken's `jwt.decode`, which reads a
    token without checking its signature."""
    if name in _AUTH_NAMES:
        return True
    if name in ("verify", "verifySync", "verifyAsync") and (
            set(events.words(owner or "")) & _TOKEN_LIBRARIES
            or (owner is None and args & _TOKEN_ARGS and not args & _SIGNATURE)):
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
            if span is not None and span[1] - span[0] == 1 and tokens[span[0]].kind == "name":
                named = tokens[span[0]].value       # export const GET = handle: the function it names
                if named in bodies:
                    span = bodies[named][0]
                elif named != method:
                    span = _const_value(tokens, named) or span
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
    if any(auth_call(name, args, owner) or name in _SAFE_COMPARE for name, owner, args in calls):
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
    if _js_key_lookup(tokens, start, end):
        return True, False
    return False, False


_KEY_HEADERS = frozenset(("authorization", "x-api-key", "api-key", "x-api-token", "x-auth-token"))
_KEY_LOOKUPS = frozenset(("findUnique", "findUniqueOrThrow", "findFirst", "findFirstOrThrow", "findOne", "findOneBy",
                          "eq", "where"))


def _js_key_lookup(tokens, start, end):
    """True when a function takes a key from the request's Authorization or API-key header, looks it up
    (`prisma.project.findUnique({ where: { publishableKey } })`, `.eq("key", apiKey)`) and refuses the request (401 or
    403, or an "unauthorized" or "forbidden" error) when nothing matches. A header that is only checked for being
    there does not count: the lookup is what ties the request to a caller."""
    end = min(end, len(tokens))
    window = tokens[start:end]
    if not any(t.kind == "str" and t.value.lower() in _KEY_HEADERS for t in window):
        return False
    if not any((t.kind == "num" and t.value in ("401", "403"))
               or (t.kind == "str" and t.value.lower() in ("unauthorized", "forbidden")) for t in window):
        return False
    for i in range(max(start, 1), end - 1):
        if tokens[i].kind == "name" and tokens[i].value in _KEY_LOOKUPS and jslex.is_punct(tokens[i + 1], "(") \
                and jslex.is_punct(tokens[i - 1], ".", "?."):
            close = jslex.matching(tokens, i + 1)
            if close is None:
                continue
            words = {word for t in tokens[i + 2:close] if t.kind == "name" for word in events.words(t.value)}
            if words & (_KEY_NOUNS | {"token"}):
                return True
    return False


def _js_unguarded(ctx, rel, middleware, tokens, path, method, body):
    start, end = body
    if _js_refusal_only(ctx, rel, tokens, body):
        return None
    proven, webhook = _js_evidence(tokens, start, end)
    if webhook or any(token.kind == "str" and events.STRIPE_EVENT.match(token.value)
                      for token, i in events.js_compared(tokens) if start <= i < end):
        return None
    writes, followed = [], set()
    for name, bodies in events.reached(ctx, rel, body):
        for other, language, other_body in bodies:
            if language != "js":
                continue
            followed.add(name)
            other_tokens = ctx.tokens(other)
            hop_proven, hop_webhook = _js_evidence(other_tokens, *other_body)
            if hop_webhook:
                return None
            proven = proven or hop_proven
            writes += _js_data_calls(ctx, other, other_tokens, *other_body)
    # A call into one of the project's functions is judged by what that function does (followed above), not by its
    # name: a factory named createMethodNotAllowedHandler only builds a 405 answer. A name stands in only for code
    # the analysis cannot read.
    writes += [call for call in _js_data_calls(ctx, rel, tokens, start, end) if call[0] not in followed]
    if not proven:
        proven = _js_wrapper_proves(ctx, rel, tokens, body) or _js_calls_prove(ctx, rel, tokens, body)
    if proven:
        return None
    reason = _classify(path, method, _writes(writes))
    if reason is None and not _public(path) and _js_borrowed_secret(ctx, rel, tokens, start, end):
        reason = "secret"
    if reason is None:
        return None
    if middleware_verdict(middleware, path) == "covered":
        return None
    return reason


_WRAPPER_DEPTH = 4         # functions a wrapper's check may sit behind, the wrapper itself first
_WRAPPER_BODIES = 40


def _js_wrapper_proves(ctx, rel, tokens, body):
    """True when the function a route's handler is wrapped in establishes the caller, however far along its own
    chain: `export const POST = withEmailProvider(async (req) => {...})`, where withEmailProvider hands
    emailProviderMiddleware to withMiddleware, which calls it, and it calls authMiddleware, which answers 401 with no
    session. From the wrapper (the call the export's value is) only, up to _WRAPPER_DEPTH functions deep: the calls
    each makes and the functions it is handed as arguments, each bound as the language binds it (events.resolve,
    no guess by name). Calls in the handler's own code are followed one step, as before."""
    start, end = body
    if not (start + 1 < end and tokens[start].kind == "name" and jslex.is_punct(tokens[start + 1], "(")):
        return False
    queue, seen = [(rel, tokens[start].value, start, 0)], set()
    while queue:
        file, name, at, depth = queue.pop(0)
        for other, language, other_body in events.resolve(ctx, file, name, (), at, guess=False):
            mark = (other, tuple(other_body) if not isinstance(other_body, tuple) else other_body)
            if language != "js" or mark in seen:
                continue
            seen.add(mark)
            other_tokens = ctx.tokens(other)
            if _js_evidence(other_tokens, *other_body)[0]:
                return True
            if depth + 1 >= _WRAPPER_DEPTH or len(seen) >= _WRAPPER_BODIES:
                continue
            for inner, chain, k in events.js_call_sites(other_tokens, *other_body):
                if not chain:
                    queue.append((other, inner, k, depth + 1))
            for k in range(other_body[0] + 1, min(other_body[1], len(other_tokens)) - 1):
                token = other_tokens[k]
                if token.kind == "name" and jslex.is_punct(other_tokens[k - 1], "(", ",") \
                        and jslex.is_punct(other_tokens[k + 1], ",", ")"):
                    queue.append((other, token.value, k, depth + 1))    # a function handed to another one
    return False


_REFUSALS = frozenset(("401", "403", "404", "405", "410"))
_RESPONSE_BUILDERS = frozenset(("json", "Response", "NextResponse", "text", "status", "send", "end", "redirect"))


def _js_refusal_only(ctx, rel, tokens, body):
    """True when a handler does nothing but answer a fixed refusal: its one statement returns a response with a 4xx
    status (new Response(..., { status: 405 }), NextResponse.json(..., { status: 405 })), or returns a call of a
    function of the project whose code only builds such a response (cronMethodNotAllowed(action)), judged by that
    code, not its name. Such a route does nothing for whoever calls it."""
    start, end = body
    k = start + 1 if start < end and tokens[start].value == "return" else start
    stop = end - 1 if end - 1 > k and jslex.is_punct(tokens[end - 1], ";") else end
    if stop <= k:
        return False
    if any(jslex.is_punct(token, ";") for token in tokens[k:stop]):
        return False        # more than one statement
    if _js_refuses(tokens, k, stop):
        return True
    if tokens[k].kind != "name" or k + 1 >= stop or not jslex.is_punct(tokens[k + 1], "(") \
            or jslex.matching(tokens, k + 1) != stop - 1:
        return False
    bodies = events.resolve(ctx, rel, tokens[k].value, (), k, guess=False)
    return bool(bodies) and all(
        language == "js" and _js_refuses(ctx.tokens(other), *other_body, ctx=ctx, rel=other)
        and not _writes(_js_data_calls(ctx, other, ctx.tokens(other), *other_body))
        and not _js_ai_calls(ctx, other, ctx.tokens(other), *other_body)
        for other, language, other_body in bodies)


_NETWORK_CALLS = frozenset(("fetch", "axios", "request", "post", "put", "patch", "send"))


def _js_refuses(tokens, start, end, ctx=None, rel=None):
    """True when tokens[start:end] build a response with a 4xx refusal status and call nothing but response builders
    and JSON.stringify. With ctx, a call of a function of the project counts too when its code writes no data and
    calls no AI or network service (one that only stamps a header on the response, comIdDaRequisicao(res, req))."""
    status = any(token.kind == "num" and token.value in _REFUSALS for token in tokens[start:end])
    if not status:
        return False
    for i in range(max(start, 1), end):
        if not (jslex.is_punct(tokens[i], "(") and tokens[i - 1].kind == "name"):
            continue
        name = tokens[i - 1].value
        if name in _RESPONSE_BUILDERS or name == "stringify":
            continue
        bodies = events.resolve(ctx, rel, name, (), i - 1, guess=False) if ctx is not None else []
        if not bodies or not all(
                language == "js" and not _writes(_js_data_calls(ctx, other, ctx.tokens(other), *other_body))
                and not _js_ai_calls(ctx, other, ctx.tokens(other), *other_body)
                and not any(t.kind == "name" and t.value in _NETWORK_CALLS and j + 1 < other_body[1]
                            and jslex.is_punct(ctx.tokens(other)[j + 1], "(")
                            for j, t in enumerate(ctx.tokens(other)[other_body[0]:other_body[1]], other_body[0]))
                for other, language, other_body in bodies):
            return False
    return True


_CALL_DEPTH = 3            # steps from a handler's own calls to the function that checks the caller


def _js_calls_prove(ctx, rel, tokens, body):
    """True when a function the handler's own code calls establishes the caller further in than the one step read
    above: a route that hands the request to handleSync(request), which answers 401 unless isAutomationAuthorized
    compares a bearer token with timingSafeEqual. Up to _CALL_DEPTH steps from the handler, each call bound as the
    language binds it (events.resolve, no guess by name), _WRAPPER_BODIES functions at most."""
    queue, seen = [(rel, name, chain, k, 1) for name, chain, k in events.js_call_sites(tokens, *body)], set()
    while queue:
        file, name, chain, at, depth = queue.pop(0)
        for other, language, other_body in events.resolve(ctx, file, name, chain, at, guess=False):
            mark = (other, tuple(other_body))
            if language != "js" or mark in seen:
                continue
            seen.add(mark)
            other_tokens = ctx.tokens(other)
            if _js_evidence(other_tokens, *other_body)[0]:
                return True
            if depth + 1 > _CALL_DEPTH or len(seen) >= _WRAPPER_BODIES:
                continue
            queue += [(other, inner, inner_chain, k, depth + 1)
                      for inner, inner_chain, k in events.js_call_sites(other_tokens, *other_body)
                      if not _looks_up_a_given_user(other_tokens, inner, k)]
    return False


def _looks_up_a_given_user(tokens, name, at):
    """True for a call of an identity function given an id from elsewhere and nothing of the caller's own
    (validateUserIdentity(userId, isAuthenticated)): it checks a user the request names, so whatever it does inside
    proves nothing about who is calling, as auth_call() already reads such a call."""
    if not set(events.words(name)) & _AUTH_NOUNS or at + 1 >= len(tokens) or not jslex.is_punct(tokens[at + 1], "("):
        return False
    close = jslex.matching(tokens, at + 1)
    args = {word for t in tokens[at + 2:close] if t.kind == "name" for word in events.words(t.value)}
    return bool(args & {"id", "ids", "uid", "slug"}) and not args & _CALLER_WORDS


def _public(path):
    """True for a path anyone may call: webhook, callback and OAuth words anywhere; sign-in, sign-up, password
    recovery, health and form words as its last fixed segment."""
    return bool(set(_segments(path)) & PUBLIC_ANYWHERE or _last_static(path) & (PUBLIC_LAST | _RECOVERY))


def _js_data_calls(ctx, rel, tokens, start, end):
    """The calls in tokens[start:end] that may change data: those on a response or a global left out, and so are calls
    to an AI model (openai.chat.completions.create, embeddings.create, OpenAIApi's createChatCompletion and
    createEmbedding), which answer a prompt and change nothing in the app."""
    ai = _js_ai_calls(ctx, rel, tokens, start, end)
    found = []
    for i in range(max(start, 1), min(end, len(tokens))):
        if jslex.is_punct(tokens[i], "(") and tokens[i - 1].kind == "name" and i not in ai:
            owner = tokens[i - 3].value if i > 2 and jslex.is_punct(tokens[i - 2], ".", "?.") \
                and tokens[i - 3].kind == "name" else None
            if owner in _RESPONSE_OWNERS:
                continue
            close = jslex.matching(tokens, i)
            args = frozenset(word for t in tokens[i + 1:close] if t.kind == "name" for word in events.words(t.value))
            found.append((tokens[i - 1].value, owner, args))
    return found


# OpenAIApi's methods (openai-edge, and the openai package before version 4) that ask a model for an answer; the
# README of openai-edge lists them.
_AI_METHODS = frozenset(("createChatCompletion", "createCompletion", "createEmbedding", "createModeration",
                         "createImage", "createImageEdit", "createImageVariation", "createEdit", "createTranscription",
                         "createTranslation", "createAnswer", "createClassification", "createSearch"))


def _js_ai_calls(ctx, rel, tokens, start, end):
    """The indexes of the ( of each call in tokens[start:end] made on an AI model's client (AB-003's chains, on a name
    bound to the SDK), or of an OpenAIApi method on one."""
    from checks import ab_003
    bound = ab_003._bound(ctx, rel)
    if not bound:
        return set()
    match = events.pairs(tokens)
    clients = set()
    for module in ab_003._AI_MODULES:
        clients |= bound.get(module, set())
    found = set()
    for k in range(max(start, 1), min(end, len(tokens))):
        if not jslex.is_punct(tokens[k], "("):
            continue
        chain = ab_003._js_chain(tokens, match, k)
        if not chain:
            continue
        if ab_003._matches(chain, bound) == "ai" or (
                len(chain) >= 2 and chain[-1] in _AI_METHODS and ab_003._rooted(chain, clients)[0] in clients):
            found.add(k)
    return found


_SECRET_FIELDS = frozenset(("key", "secret", "password", "token", "credentials", "apikey"))


def _js_borrowed_secret(ctx, rel, tokens, start, end):
    """True when the handler reads a row with a database client that skips row-level security (lib.routedata), picked
    by a value from the request (`.eq("id", customModelId)` with customModelId from the body), and then uses a secret
    the row holds (`row.api_key`): anyone who knows or guesses an id spends or sees another user's key."""
    from lib import routedata
    reads = routedata._js_reads(tokens, start, end)
    given = set(routedata.bound_names(reads)) | {read.key for read in reads}
    if not given:
        return False
    match = events.pairs(tokens)
    given |= _carried(tokens, match, start, end, given)
    rows = set()
    for k in range(start, min(end, len(tokens)) - 3):
        if not (tokens[k].value in ("eq", "match", "in") and jslex.is_punct(tokens[k - 1], ".")
                and jslex.is_punct(tokens[k + 1], "(") and (k + 1) in match):
            continue
        args = jslex.split_args(tokens, k + 1)
        picked = any(tokens[j].kind == "name" and tokens[j].value in given and not jslex.is_punct(tokens[j - 1], ".")
                     for a, b in args[1:] for j in range(a, b))
        if not picked:
            continue
        chain = _chain(tokens, match, k + 1)
        if not chain or not routedata.privileged_supabase(ctx, rel, chain[0]):
            continue
        row = _assigned_row(tokens, match, k)
        rows |= row
    if not rows:
        return False
    return any(tokens[k].kind == "name" and tokens[k].value in rows and jslex.is_punct(tokens[k + 1], ".", "?.")
               and tokens[k + 2].kind == "name" and set(events.words(tokens[k + 2].value)) & _SECRET_FIELDS
               for k in range(start, min(end, len(tokens)) - 2))


def _carried(tokens, match, start, end, given):
    """The names a declaration in tokens[start:end] binds from a given name: `const { id } = body`, `const id =
    body.id`, `const id = json.id as string`."""
    found = set()
    for _round in range(2):
        for k in range(start, min(end, len(tokens)) - 2):
            if tokens[k].value not in ("const", "let", "var"):
                continue
            target = k + 1
            if jslex.is_punct(tokens[target], "{", "[") and target in match:
                eq = match[target] + 1
                names = {local for _key, local in jslex.destructured(tokens, target)} \
                    if jslex.is_punct(tokens[target], "{") else set()
            else:
                eq = target + 1
                names = {tokens[target].value} if tokens[target].kind == "name" else set()
            if eq >= len(tokens) or not jslex.is_punct(tokens[eq], "="):
                continue
            stop = events.statement_end(tokens, match, eq + 1)
            if any(tokens[j].kind == "name" and tokens[j].value in given | found
                   and not jslex.is_punct(tokens[j - 1], ".", "?.") for j in range(eq + 1, stop)):
                found |= names
    return found


def _chain(tokens, match, paren):
    from checks import ab_003
    return ab_003._js_chain(tokens, match, paren)


def _assigned_row(tokens, match, k):
    """The names a query's result is bound to, for the query chain holding tokens[k]: `const { data: row } = await
    ...` gives row, `const row = await ...` gives row."""
    j = k - 1
    while j > 0:
        token = tokens[j]
        if token.kind == "punct" and token.value in (")", "]") and j in match:
            j = match[j] - 1
            continue
        if jslex.is_punct(token, "="):
            break
        if token.kind == "punct" and token.value not in (".", "?.", "!"):
            return set()
        j -= 1
    before = j - 1
    if j <= 0 or before < 0:
        return set()
    if tokens[before].kind == "name":
        return {tokens[before].value}
    if jslex.is_punct(tokens[before], "}") and before in match:
        return {local for key, local in jslex.destructured(tokens, match[before]) if key == "data"}
    return set()


# Middleware

_DENY_ALWAYS = frozenset(("protect", "redirectToSignIn"))
_DENY_IF = frozenset(("redirect", "rewrite"))
_LOGIN = re.compile(r"(?i)/(?:log-?in|sign-?in|auth)(?:[/?#]|$)")
_IDENTITY = frozenset(("user", "session", "token", "auth", "claims", "authenticated", "signed", "logged", "jwt",
                       "principal", "identity", "viewer", "uid"))
_PATH_WORDS = frozenset(("pathname", "path", "paths", "url", "href", "route", "routes", "public", "protected",
                         "private", "page", "pages", "api"))
_ALL = {"groups": [], "except": [], "unknown": False}


def _reexports_auth(ctx, tokens):
    """True for middleware that re-exports an auth middleware that refuses signed-out requests: next-auth/middleware
    (v4), or Auth.js v5's `export { auth as middleware }` or `export default auth` when the project defines the
    `authorized` callback, which is what makes Auth.js middleware refuse anyone. `export default auth((req) => ...)`
    is read like any other middleware."""
    for i, token in enumerate(tokens):
        if token.kind == "str" and token.value == "next-auth/middleware":
            return True
        v5 = (token.kind == "name" and token.value in ("auth", "withAuth") and i + 2 < len(tokens)
              and tokens[i + 1].value == "as" and tokens[i + 2].value in ("middleware", "proxy", "default")) or (
            token.value == "export" and i + 2 < len(tokens) and tokens[i + 1].value == "default"
            and tokens[i + 2].value in ("auth", "withAuth")
            and not (i + 3 < len(tokens) and jslex.is_punct(tokens[i + 3], "(")))
        if v5 and _authorized_callback(ctx):
            return True
    return False


def _authorized_callback(ctx):
    """True when a file that configures Auth.js (NextAuth(...)) defines callbacks.authorized."""
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        if not any(t.kind == "name" and t.value == "NextAuth" for t in tokens):
            continue
        for i in range(len(tokens) - 1):
            if tokens[i].kind == "name" and tokens[i].value == "authorized" and jslex.is_punct(tokens[i + 1], "(", ":"):
                return True
    return False


def _middleware(ctx, defs):
    """{app: middleware}: each Next.js app's middleware (or proxy), its matchers, and the guards in it that refuse
    signed-out requests. An app has one; the first found is kept.

    A guard is a refusal: Clerk's `protect()` or `redirectToSignIn()`, or a redirect, rewrite, 401 or 403 that runs
    only when a sign-in check fails (its condition names the user, session, token or auth) or that sends to a
    sign-in page. Each guard keeps the paths its conditions, early returns and else branches limit it to, here or
    around the call into the helper that holds it (Supabase's updateSession, one step in)."""
    found = {}
    for rel in events.js_files(ctx):
        app = routes.middleware_app(ctx, rel)
        if app is None or app in found:
            continue
        tokens = ctx.tokens(rel)
        guards = _guards(ctx, defs, tokens, 0, len(tokens), {}, True, rel)
        if _reexports_auth(ctx, tokens):
            guards.append(_ALL)
        matchers, line = _matchers(tokens)
        found[app] = {"file": rel, "auth": bool(guards), "guards": guards, "matchers": matchers, "line": line}
    return found


def _guards(ctx, defs, tokens, lo, hi, cache, follow=False, rel=None):
    """The guards in tokens[lo:hi]; with follow, also those one step into the functions it calls (in rel, the file of
    tokens, each resolved where it is called: events.resolve). cache keeps one reader per file."""
    if id(tokens) not in cache:
        cache[id(tokens)] = _PathReader(ctx, defs, tokens)
    reader = cache[id(tokens)]
    local = events.js_functions(tokens) if follow else {}
    guards = []
    for k in range(lo, min(hi, len(tokens))):
        token = tokens[k]
        called = token.kind == "name" and k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], "(")
        if called and token.value in _DENY_ALWAYS:
            guards.append(reader.scope(k, lo, True)[0])
        elif (called and token.value in _DENY_IF) or (token.kind == "num" and token.value in ("401", "403")):
            guard, identity = reader.scope(k, lo, False)
            if identity or (called and reader.to_sign_in(k + 1, lo, hi)):
                guards.append(guard)
        elif called and follow and token.value not in local and not (k and jslex.is_punct(tokens[k - 1], ".")):
            for other, language, body in events.resolve(ctx, rel, token.value, (), k) if rel else ():
                if language != "js":
                    continue
                around = reader.scope(k, lo, True)[0]
                for inner in _guards(ctx, defs, ctx.tokens(other), body[0], body[1], cache):
                    guards.append({"groups": around["groups"] + inner["groups"],
                                   "except": around["except"] + inner["except"],
                                   "unknown": around["unknown"] or inner["unknown"]})
    return guards


class _PathReader:
    """Reads the conditions around a refusal in middleware: which paths they limit it to, and whether they test the
    caller's sign-in."""

    def __init__(self, ctx, defs, tokens):
        self.ctx, self.defs, self.tokens = ctx, defs, tokens
        self.match = events.pairs(tokens)
        self.lists = {}     # {name: (kind, [paths])}: const NAME = ["/a", ...], new Set([...]), createRouteMatcher([...])
        self.aliases = {}   # {name: (start, end)}: const isApi = pathname.startsWith("/api")
        for i in range(1, len(tokens) - 2):
            if tokens[i - 1].value in ("const", "let", "var") and jslex.is_punct(tokens[i], "{") and i in self.match:
                close = self.match[i]       # const { data, error } = await supabase.auth.getUser()
                if close + 2 < len(tokens) and jslex.is_punct(tokens[close + 1], "="):
                    end = events.statement_end(self.tokens, self.match, close + 2)
                    if end - 1 > close + 2 and jslex.is_punct(tokens[end - 1], ";"):
                        end -= 1
                    for _key, local in jslex.destructured(tokens, i):
                        self.aliases.setdefault(local, (close + 2, end))
                continue
            if not (tokens[i - 1].value in ("const", "let", "var") and tokens[i].kind == "name"
                    and jslex.is_punct(tokens[i + 1], "=")):
                continue
            k, kind = i + 2, "list"
            if tokens[k].value == "createRouteMatcher" and k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], "("):
                k, kind = k + 2, "pattern"
            elif tokens[k].value == "new" and k + 2 < len(tokens) and tokens[k + 1].value == "Set":
                k += 3
            if k < len(tokens) and jslex.is_punct(tokens[k], "[") and k in self.match:
                inside = tokens[k + 1:self.match[k]]
                if inside and all(t.kind == "str" or jslex.is_punct(t, ",") for t in inside):
                    self.lists[tokens[i].value] = (kind, [t.value for t in inside if t.kind == "str"])
                    continue
            end = events.statement_end(self.tokens, self.match, i + 2)
            if end - 1 > i + 2 and jslex.is_punct(tokens[end - 1], ";"):
                end -= 1
            self.aliases[tokens[i].value] = (i + 2, end)

    # The paths a refusal is limited to

    def scope(self, k, lo, deny):
        """(guard, tested sign-in) for the refusal at tokens[k], from the code between lo and it."""
        guard = {"groups": [], "except": [], "unknown": False}
        identity = False
        for start, end, negated in self._conditions(k, lo):
            identity = self._apply(guard, self.condition(start, end), negated) or identity
        for start, end, body in self._early_returns(k, lo):
            parsed = self.condition(start, end)
            refuses = any((t.kind == "name" and t.value in _DENY_ALWAYS | _DENY_IF)
                          or (t.kind == "num" and t.value in ("401", "403")) for t in self.tokens[body[0]:body[1]])
            if not refuses:
                identity = self._apply(guard, parsed, True) or identity
            elif all(len(part) == 1 and part[0]["kind"] in ("path", "unknown") for part in parsed):
                self._apply(guard, parsed, True)
        return guard, identity or deny

    @staticmethod
    def _apply(guard, parsed, negated):
        """Narrows the guard by a condition (or by its negation, for an else branch or an early return); True when
        the condition tests sign-in."""
        identity = any(atom["kind"] == "identity" and atom["positive"] == negated for part in parsed for atom in part)
        paths = [atom for part in parsed for atom in part if atom["kind"] in ("path", "unknown")]
        if not paths:
            return identity
        if not negated and len(parsed) == 1:
            for atom in paths:
                if atom["kind"] == "unknown":
                    guard["unknown"] = True
                elif atom["positive"]:
                    guard["groups"].append(atom["tests"])
                else:
                    guard["except"] += atom["tests"]
        elif not negated:
            if all(any(atom["kind"] in ("path", "unknown") for atom in part) for part in parsed):
                guard["unknown"] = guard["unknown"] or any(atom["kind"] == "unknown" for atom in paths)
                positive = [test for atom in paths if atom["kind"] == "path" and atom["positive"] for test in atom["tests"]]
                if positive:
                    guard["groups"].append(positive)
        elif all(len(part) == 1 for part in parsed) and len(paths) == len(parsed):
            for atom in paths:     # not (a or b): neither holds
                if atom["kind"] == "unknown":
                    guard["unknown"] = True
                elif atom["positive"]:
                    guard["except"] += atom["tests"]
                else:
                    guard["groups"].append(atom["tests"])
        elif len(parsed) == 1:
            guard["unknown"] = True     # not (a and b), with a path in it: which paths it leaves is not read
        return identity

    def _conditions(self, k, lo):
        """(start, end, negated) of the if conditions whose branch holds tokens[k]; negated for an else branch."""
        tokens, match = self.tokens, self.match
        found, pos = [], k
        while pos > lo:
            head = self._branch_head(self._statement_start(pos, lo))
            if head is None:
                brace = events.enclosing(tokens, match, pos)
                if brace is None or brace < lo:
                    break
                head = self._branch_head(brace) if tokens[brace].value == "{" else None
                if head is None:
                    pos = brace
                    continue
            found.append(head[:3])
            pos = head[3]
        return found

    def _branch_head(self, start):
        """(start, end, negated, index of the if) when tokens[start] begins an if or else branch."""
        tokens, match = self.tokens, self.match
        before = start - 1
        if before < 1:
            return None
        if jslex.is_punct(tokens[before], ")") and before in match and match[before] > 0 \
                and tokens[match[before] - 1].value == "if":
            return match[before] + 1, before, False, match[before] - 1
        if tokens[before].kind == "name" and tokens[before].value == "else" and before > 0 \
                and jslex.is_punct(tokens[before - 1], "}") and (before - 1) in match:
            head = self._branch_head(match[before - 1])
            if head is not None and not head[2]:
                return head[0], head[1], True, head[3]
        return None

    def _statement_start(self, pos, lo):
        tokens, match = self.tokens, self.match
        j = pos - 1
        while j >= lo:
            token = tokens[j]
            if token.kind == "punct":
                if token.value in (";", "{", "}", "(", "[", "=>"):
                    return j + 1
                if token.value in (")", "]") and j in match:
                    opener = match[j]
                    if token.value == ")" and opener > 0 and tokens[opener - 1].value in ("if", "while", "for"):
                        return j + 1
                    j = opener - 1
                    continue
            elif token.kind == "name" and token.value in ("else", "do"):
                return j + 1
            j -= 1
        return lo

    def _early_returns(self, k, lo):
        """(condition start, end, (body start, end)) of `if (...) return ...` statements that run before tokens[k] in
        the blocks around it, so that k is only reached when they do not hold."""
        tokens, match = self.tokens, self.match
        found = []
        brace = events.enclosing(tokens, match, k)
        while brace is not None and brace >= lo:
            if tokens[brace].value == "{":
                j = brace + 1
                while j < k:
                    token = tokens[j]
                    if token.kind == "name" and token.value == "if" and j + 1 < len(tokens) \
                            and jslex.is_punct(tokens[j + 1], "(") and (j + 1) in match:
                        close = match[j + 1]
                        end = events.statement_end(tokens, match, close + 1)
                        if end <= k and any(t.kind == "name" and t.value == "return" for t in tokens[close + 1:end]):
                            found.append((j + 2, close, (close + 1, end)))
                        j = max(end, j + 1)
                        continue
                    if token.kind == "punct" and token.value in jslex.OPEN and j in match and match[j] < k:
                        j = match[j] + 1
                        continue
                    j += 1
            brace = events.enclosing(tokens, match, brace)
        return found

    # Conditions

    def condition(self, start, end):
        """[[atom]]: the condition split at its top-level || and then &&."""
        return [[self.atom(a, b) for a, b in self._split(s, e, "&&")] for s, e in self._split(start, end, "||")]

    def _split(self, start, end, operator):
        parts, depth, first = [], 0, start
        for k in range(start, end):
            token = self.tokens[k]
            if token.kind == "punct" and token.value in jslex.OPEN:
                depth += 1
            elif token.kind == "punct" and token.value in jslex.CLOSE:
                depth -= 1
            elif depth == 0 and jslex.is_punct(token, operator):
                parts.append((first, k))
                first = k + 1
        parts.append((first, end))
        return [(a, b) for a, b in parts if a < b]

    def atom(self, start, end, depth=0):
        """{kind: path, identity, unknown or other, positive, tests} for one part of a condition."""
        tokens = self.tokens
        positive = True
        while start < end and jslex.is_punct(tokens[start], "!"):
            positive, start = not positive, start + 1
        if start < end and jslex.is_punct(tokens[start], "(") and self.match.get(start) == end - 1:
            parsed = self.condition(start + 1, end - 1)
            if len(parsed) == 1 and len(parsed[0]) == 1:
                inner = dict(parsed[0][0])
                inner["positive"] = inner["positive"] == positive
                return inner
            kinds = {atom["kind"] for part in parsed for atom in part}
            if kinds & {"path", "unknown"}:
                return self._atom("unknown", positive)
            if "identity" in kinds:     # (!user || expired): signed out when any part says so
                absent = any(atom["kind"] == "identity" and not atom["positive"] for part in parsed for atom in part)
                return self._atom("identity", absent != positive)
            return self._atom("other", positive)
        span = tokens[start:end]
        lead = positive
        if any(jslex.is_punct(t, "!==", "!=") for t in span):
            positive = not positive
        names = [t.value for t in span if t.kind == "name"]
        tests = self._tests(start, end, names)
        if tests is None:
            return self._atom("unknown", positive)
        if tests:
            return self._atom("path", positive, tests)
        if end - start == 1 and names and names[0] in self.aliases and depth < 3:
            inner = dict(self.atom(*self.aliases[names[0]], depth=depth + 1))
            if inner["kind"] != "other":
                inner["positive"] = inner["positive"] == positive
                if inner["kind"] == "identity" and set(events.words(names[0])) & {"error", "expired", "invalid"}:
                    inner["positive"] = not inner["positive"]
                return inner
        words = {word for name in names for word in events.words(name)}
        if words & _IDENTITY or any(auth_call(name) for name in names):
            return self._atom("identity", self._present(span, lead, words))
        if words & _PATH_WORDS or "nextUrl" in names:
            return self._atom("unknown", positive)
        return self._atom("other", positive)

    @staticmethod
    def _atom(kind, positive, tests=()):
        """positive: a path test that holds, or for a sign-in test, one that holds when someone is signed in."""
        return {"kind": kind, "positive": positive, "tests": list(tests)}

    @staticmethod
    def _present(span, lead, words):
        """True when a sign-in test holds for a signed-in caller (`user`, `session.user.role === "admin"`), False
        when it holds for a signed-out one (`!user`, `user.error`, `token === null`, `role !== "admin"`)."""
        present = lead
        for k, token in enumerate(span):
            if jslex.is_punct(token, "===", "==", "!==", "!="):
                near = [span[j].value for j in (k - 1, k + 1) if 0 <= j < len(span)]
                if (token.value in ("!==", "!=")) != any(value in ("null", "undefined", "false") for value in near):
                    present = not present
                break
        if words & {"error", "expired", "invalid", "anonymous"}:
            present = not present
        return present

    def _tests(self, start, end, names):
        """[(kind, value)] path tests in tokens[start:end]: prefix, exact, contains, pattern or regex; None when the
        part tests a path in a way that is not read."""
        tokens = self.tokens
        span = tokens[start:end]
        paths = [t.value for t in span if t.kind == "str" and t.value.startswith("/")]
        tests = []
        if paths:
            if "startsWith" in names or "some" in names:
                kind = "prefix"
            elif "includes" in names or "has" in names or "indexOf" in names:
                kind = "exact" if any(jslex.is_punct(t, "[") for t in span) else "contains"
            elif any(jslex.is_punct(t, "===", "==", "!==", "!=") for t in span):
                kind = "exact"
            else:
                return None
            tests += [(kind, value) for value in paths]
        for name in names:
            if name in self.lists:
                kind, values = self.lists[name]
                if kind == "list":
                    kind = "prefix" if "startsWith" in names else "exact"
                tests += [(kind, value) for value in values]
        for token in span:
            if token.kind == "regex":
                try:
                    re.compile(token.value)
                except re.error:
                    return None
                tests.append(("regex", token.value))
        if tests:
            return tests
        for k in range(start, end - 1):
            if tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "(") and tokens[k].value in self.defs \
                    and not (k and jslex.is_punct(tokens[k - 1], ".", "?.")):
                for other, language, body in self.defs[tokens[k].value]:
                    if language == "js":
                        inside = self.ctx.tokens(other)[body[0]:body[1]]
                        kind = "prefix" if any(t.value == "startsWith" for t in inside) else "exact"
                        tests += [(kind, t.value) for t in inside if t.kind == "str" and t.value.startswith("/")]
                if tests:
                    return tests
        return tests

    def to_sign_in(self, paren, lo, hi):
        """True when the redirect called at paren goes to a sign-in page: a path in its arguments, or a name built
        from one (`url.pathname = "/auth/login"`, `const login = new URL("/login", req.url)`)."""
        tokens = self.tokens
        close = self.match.get(paren, paren)
        inside = tokens[paren + 1:close]
        if any(t.kind == "str" and _LOGIN.search(t.value) for t in inside):
            return True
        names = {t.value for t in inside if t.kind == "name"}
        for j in range(lo, min(hi, len(tokens))):
            if tokens[j].kind == "str" and _LOGIN.search(tokens[j].value) and any(
                    t.kind == "name" and t.value in names for t in tokens[max(lo, j - 8):j]):
                return True
        return False


def _test_matches(test, sample):
    kind, value = test
    if kind == "prefix":
        return sample.startswith(value)
    if kind == "exact":
        return sample.rstrip("/") == value.rstrip("/") or sample == value
    if kind == "contains":
        return value in sample
    try:
        if kind == "pattern":
            regex = matcher_regex(value)
            return bool(re.fullmatch(regex, sample) or re.fullmatch(regex, sample + "/"))
        return bool(re.search(value, sample))
    except re.error:
        return True


def _guard_covers(guard, path):
    sample = _concrete(path) or "/"
    if any(_test_matches(test, sample) for test in guard["except"]):
        return False
    return all(any(_test_matches(test, sample) for test in group) for group in guard["groups"])


def middleware_verdict(middleware, path):
    """None when there is no middleware that checks sign-in; else covered, matcher (its matcher skips the path),
    elsewhere (it refuses signed-out requests only on other paths) or unsure (on paths it names in a way not read)."""
    if not middleware or not middleware.get("guards"):
        return None
    if not _covers(middleware, path):
        return "matcher"
    if any(not guard["unknown"] and _guard_covers(guard, path) for guard in middleware["guards"]):
        return "covered"
    if any(guard["unknown"] and _guard_covers(guard, path) for guard in middleware["guards"]):
        return "unsure"
    return "elsewhere"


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


def _py_token_decode(node):
    """True for PyJWT's or python-jose's `jwt.decode(token, key, ...)`, which checks the signature unless told not to
    (`options={"verify_signature": False}`, or PyJWT 1's `verify=False`)."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "decode"
            and _name_of(node.func.value) in ("jwt", "jose", "pyjwt") and len(node.args) + len(node.keywords) >= 2):
        return False
    for keyword in node.keywords:
        if keyword.arg == "verify" and isinstance(keyword.value, ast.Constant) and keyword.value.value is False:
            return False
        if keyword.arg == "options" and not isinstance(keyword.value, ast.Dict):
            return False
        if keyword.arg == "options" and any(
                isinstance(key, ast.Constant) and key.value == "verify_signature"
                and not (isinstance(value, ast.Constant) and value.value is True)
                for key, value in zip(keyword.value.keys, keyword.value.values)):
            return False
    return True


def _py_proves(nodes):
    """(establishes the caller, is a webhook) for Python statements."""
    calls = _py_calls(nodes)
    if any(auth_call(name, args) or name in _SAFE_COMPARE for name, _owner, args in calls):
        return True, False
    if any(_py_token_decode(node) or (isinstance(node, ast.Attribute) and node.attr == "is_authenticated")
           for root in nodes for node in ast.walk(root)):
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
        self.ctx, self.defs = ctx, defs
        self.checked = {}
        self.aliases = set()
        self.routers = {}   # {(file, router variable): (its own prefix, its own dependencies check the caller)}
        self.parents = {}   # {(file, router variable): [(the router including it, include prefix, protected)]}
        self.classes = {}   # {class name: [ClassDef]}, for a class or its instance given to Depends
        self.instances = {}     # {module-level name: class name} for `checker = JWTBearer()`
        self.bound = {}         # {(file, module-level name): the call it holds} for `checker = make_guard(...)`
        files = [(rel, ctx.py_ast(rel)) for rel in events.py_files(ctx)]
        files = [(rel, tree) for rel, tree in files if tree is not None]
        trees = [tree for _rel, tree in files]
        for tree in trees:
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    self.classes.setdefault(node.name, []).append(node)
        for rel, tree in files:
            for node in getattr(tree, "body", []):
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                        and isinstance(node.value, ast.Call):
                    if _name_of(node.value.func) in self.classes:
                        self.instances[node.targets[0].id] = _name_of(node.value.func)
                    self.bound[(rel, node.targets[0].id)] = node.value
        for _round in range(2):
            self.checked = {}       # an alias found in the last round may prove more
            for rel, tree in files:
                for node in getattr(tree, "body", []):
                    if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                            and isinstance(node.targets[0], ast.Name) and self.depends_auth(node.value, rel):
                        self.aliases.add(node.targets[0].id)
        self.checked = {}
        # Routers by the file and variable that define them, and each include_router call as an edge from the router
        # it is called on to the one it includes, bound as Python binds the names (a module's own router, or the
        # one its import names), never by a file's stem: many modules call theirs `router` in files of one name.
        for rel, tree in files:
            for variable, info in _router_info(self, tree, rel).items():
                self.routers[(rel, variable)] = info
        for rel, tree in files:
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "include_router" and node.args):
                    continue
                child = self.router_key(rel, node.args[0])
                parent = self.router_key(rel, node.func.value, defined=False)
                if child is None or parent is None:
                    continue
                prefix = next((str(kw.value.value) for kw in node.keywords if kw.arg == "prefix"
                               and isinstance(kw.value, ast.Constant)), "")
                protected = any(kw.arg == "dependencies" and isinstance(kw.value, (ast.List, ast.Tuple))
                                and any(self.depends_auth(item, rel) for item in kw.value.elts) for kw in node.keywords)
                self.parents.setdefault(child, []).append((parent, prefix, protected))

    def router_key(self, rel, node, defined=True, depth=0):
        """(file, variable) of the router an expression names in rel: a router the file defines, one it imports
        (`from .admin import router as admin_router`, through a re-export too) or a module's attribute
        (`admin.router` after `from . import admin`). defined: only a router the project defines with APIRouter(...)
        or FastAPI(...); otherwise any name (an app made by a factory is still the parent of what it includes)."""
        from lib import routedata
        if depth > 4:
            return None
        if isinstance(node, ast.Name):
            if (rel, node.id) in self.routers:
                return rel, node.id
            imported = routedata._py_imports(self.ctx, rel).get(node.id)
            if imported is not None and imported[1] is not None:
                module, original, level = imported
                target = routedata._py_project_module(self.ctx, rel, module, level)
                if target is not None and target != rel:
                    found = self.router_key(target, ast.Name(id=original), defined, depth + 1)
                    if found is not None:
                        return found
            return None if defined else (rel, node.id)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            imported = routedata._py_imports(self.ctx, rel).get(node.value.id)
            if imported is not None:
                module, original, level = imported
                path = module if original is None else ((module + ".") if module else "") + original
                target = routedata._py_project_module(self.ctx, rel, path, level)
                if target is not None and target != rel:
                    return self.router_key(target, ast.Name(id=node.attr), defined, depth + 1)
        return None

    def chains(self, key, seen=()):
        """[(prefix, protected)] for each way the app reaches a router: the prefixes of the routers and includes
        above it, joined as FastAPI joins them (a router adds its own prefix to every route it is given, its own and
        those it includes), and whether a dependency on one of them checks the caller."""
        parents = self.parents.get(key)
        if not parents or key in seen or len(seen) > 8:
            return [("", False)]
        found = []
        for parent, prefix, protected in parents:
            own_prefix, own_protected = self.routers.get(parent, ("", False))
            for before, guarded in self.chains(parent, seen + (key,)):
                found.append((before + own_prefix + prefix, guarded or own_protected or protected))
                if len(found) >= 32:
                    return found
        return found

    def depends_auth(self, node, rel=None, local=None):
        """True for Depends(X) or Security(X) on an auth function, Annotated[..., Depends(X)], or an alias of one. X is
        the function the name stands for in rel (events.resolve); without rel, any function of the project so named.
        local: the names a factory binds, while the function it returns is read (_auth_factory)."""
        if isinstance(node, ast.Call) and _name_of(node.func) in ("Depends", "Security"):
            target = node.args[0] if node.args else next(
                (kw.value for kw in node.keywords if kw.arg == "dependency"), None)
            if target is None:
                return False
            if isinstance(target, ast.Name) and local and isinstance(
                    local.get(target.id), (ast.FunctionDef, ast.AsyncFunctionDef)):
                return self._dependency_checks(local[target.id], rel, local)
            target = self._bound_call(target, rel, local)
            return self._auth_target(target, rel) or self._auth_class(target) or self._auth_factory(target, rel)
        if isinstance(node, ast.Subscript) and _name_of(node.value) == "Annotated":
            return any(self.depends_auth(child, rel, local) for child in ast.walk(node.slice)
                       if isinstance(child, ast.Call))
        if isinstance(node, (ast.Name, ast.Attribute)):
            return _name_of(node) in self.aliases
        return False

    def _bound_call(self, target, rel, local):
        """The call a name given to Depends holds: a factory's local (`_auth = Authenticator(...)`), else a
        module-level name of rel (`checker = make_guard(...)`); the name itself otherwise."""
        if isinstance(target, ast.Name):
            if local and isinstance(local.get(target.id), ast.Call):
                return local[target.id]
            if rel is not None and (rel, target.id) in self.bound:
                return self.bound[(rel, target.id)]
        return target

    def _dependency_checks(self, function, rel, local=None):
        """True when a dependency function checks the caller: its body proves who is calling, or a parameter's default
        or annotation depends on such a dependency. Refusing (a 401 or 403) proves nothing by itself: what it refuses
        on may be the caller's own word (an unverified token, a field of the request)."""
        params = function.args.args + function.args.kwonlyargs
        defaults = list(function.args.defaults) + [d for d in function.args.kw_defaults if d is not None]
        return _py_proves([function])[0] or any(
            self.depends_auth(default, rel, local) for default in defaults) or any(
            param.annotation is not None and self.depends_auth(param.annotation, rel, local) for param in params)

    def _resolve(self, target, rel):
        """The functions a name or attribute stands for in rel (events.resolve), or any of the project so named."""
        name = _name_of(target)
        if rel is None:
            return self.defs.get(name, ())
        chain = []
        value = target.value if isinstance(target, ast.Attribute) else None
        while isinstance(value, ast.Attribute):
            chain.insert(0, value.attr)
            value = value.value
        if isinstance(target, ast.Attribute):
            chain.insert(0, value.id if isinstance(value, ast.Name) else None)
        return events.resolve(self.ctx, rel, name, tuple(chain))

    def _auth_factory(self, target, rel, depth=0):
        """True when Depends is given what a project function returns when called, a factory: `Depends(guard(policy))`,
        or a module-level `checker = make_guard(...)`. What it returns is read: an inner function it defines, with the
        factory's own names in scope (`_auth = Authenticator(...)` and then `Depends(_auth)` in the inner function's
        parameters), or an instance of a class whose __call__ checks the caller."""
        if not isinstance(target, ast.Call) or depth > 3:
            return False
        key = ("factory", rel, ast.dump(target))
        if key in self.checked:
            return self.checked[key]
        self.checked[key] = False       # a factory met again while it is read proves nothing
        result = False
        for other, language, body in self._resolve(target.func, rel):
            if language != "py" or not isinstance(body, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            local = _locals(body)
            for value in _returned(body):
                if isinstance(value, ast.Name) and value.id in local:
                    value = local[value.id]
                if isinstance(value, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    result = self._dependency_checks(value, other, local)
                elif isinstance(value, ast.Call):
                    result = self._auth_class(value) or self._auth_factory(value, other, depth + 1)
                if result:
                    break
            if result:
                break
        self.checked[key] = result
        return result

    def _auth_target(self, target, rel=None):
        """True when a dependency checks the caller: an auth name (get_current_user), a function whose body proves who
        is calling, or one that itself depends on such a function, in a default (`user = Depends(get_current_user)`)
        or an annotation (`current_user: CurrentUser`, an Annotated alias)."""
        name = _name_of(target)
        if not name:
            return False
        if auth_call(name):
            return True
        key = (rel, ast.dump(target))
        if key in self.checked:
            return self.checked[key]
        self.checked[key] = False       # a dependency met again while it is read (a cycle) proves nothing
        self.checked[key] = self._follows_auth(target, name, rel)
        return self.checked[key]

    def _follows_auth(self, target, name, rel):
        found = self._resolve(target.func if isinstance(target, ast.Call) else target, rel)
        for other, language, body in found:
            if language != "py" or not isinstance(body, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if self._dependency_checks(body, other):
                return True
        return False

    def _auth_class(self, target, seen=None):
        """True when Depends is given a class of the project whose call checks the caller: an instance
        (`Depends(JWTBearer())`, or a module-level `checker = JWTBearer()`) runs its __call__, the class itself
        (`Depends(JWTBearer)`) its __init__. A method it inherits from a project class counts; FastAPI's own
        HTTPBearer or OAuth2PasswordBearer only read the header, so a subclass that adds no check does not."""
        if isinstance(target, ast.Call):
            name, method = _name_of(target.func), "__call__"
        elif isinstance(target, (ast.Name, ast.Attribute)) and _name_of(target) in self.instances:
            name, method = self.instances[_name_of(target)], "__call__"
        else:
            name, method = _name_of(target), "__init__"
        return self._class_checks(name, method, set())

    def _class_checks(self, name, method, seen):
        if name in seen:
            return False
        seen.add(name)
        for node in self.classes.get(name, ()):
            found = [item for item in node.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and item.name == method]
            for body in found:
                if _py_proves([body])[0] or any(
                        self.depends_auth(default) for default in body.args.defaults) or any(
                        arg.annotation is not None and self.depends_auth(arg.annotation)
                        for arg in body.args.args + body.args.kwonlyargs):
                    return True
                if _calls_super(body, method) and any(self._class_checks(_name_of(base), method, seen)
                                                      for base in node.bases):
                    return True     # `return await super().__call__(...)`: the check is the base class's
            if not found and any(self._class_checks(_name_of(base), method, seen) for base in node.bases):
                return True
        return False


def _scope_nodes(function):
    """The nodes of a function's own code in source order: the functions, classes and lambdas it defines, but not
    what is inside them."""
    queue = [node for statement in function.body for node in [statement]]
    k = 0
    while k < len(queue):
        node = queue[k]
        k += 1
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            queue.extend(ast.iter_child_nodes(node))


def _locals(function):
    """{name: node} for what a function binds in its own code: the value of an assignment (the first one), or the
    function or class a def or class statement makes."""
    found = {}
    for node in _scope_nodes(function):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            found.setdefault(node.name, node)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            found.setdefault(node.targets[0].id, node.value)
    return found


def _returned(function):
    """The values a function's own return statements give."""
    return [node.value for node in _scope_nodes(function) if isinstance(node, ast.Return) and node.value is not None]


def _calls_super(function, method):
    """True when a method calls the same method of its base class: super().__call__(...)."""
    return any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == method
               and isinstance(node.func.value, ast.Call) and _name_of(node.func.value.func) == "super"
               for node in ast.walk(function))


def _router_info(fastapi, tree, rel=None):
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
                    protected = protected or any(fastapi.depends_auth(item, rel) for item in keyword.value.elts)
            found[node.targets[0].id] = (prefix, protected)
    return found


def _fastapi_routes(ctx, fastapi):
    """(rel, line, method, full path, function node, protected by its router or include) for each FastAPI route."""
    found = []
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in node.decorator_list:
                if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                        and decorator.func.attr in ("get", "post", "put", "patch", "delete", "api_route")
                        and decorator.args and isinstance(decorator.args[0], ast.Constant)):
                    continue
                key = (rel, _name_of(decorator.func.value))
                prefix, protected = fastapi.routers.get(key, ("", False))
                chains = fastapi.chains(key)
                open_chains = [chain for chain in chains if not chain[1]]
                before = (open_chains or chains)[0][0]      # a way in that no include protects, when there is one
                protected = protected or not open_chains or any(
                    fastapi.depends_auth(item, rel) for kw in decorator.keywords if kw.arg == "dependencies"
                    and isinstance(kw.value, (ast.List, ast.Tuple)) for item in kw.value.elts)
                method = "ANY" if decorator.func.attr == "api_route" else decorator.func.attr.upper()
                path = before + prefix + str(decorator.args[0].value)
                found.append((rel, node.lineno, method, path, node, protected))
    return found


def _py_unguarded(ctx, rel, fastapi, path, method, node):
    if any(_name_of(decorator) == "requires" for decorator in node.decorator_list):
        return None     # Starlette's @requires("authenticated") answers 403 to anyone without the scope
    params = node.args.args + node.args.kwonlyargs
    defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
    if any(fastapi.depends_auth(default, rel) for default in defaults) or any(
            param.annotation is not None and fastapi.depends_auth(param.annotation, rel) for param in params):
        return None
    proven, webhook = _py_proves(node.body)
    if proven or webhook:
        return None
    calls = _py_calls(node.body)
    writes = _not_containers(calls, [node])
    for _name, bodies in events.reached(ctx, rel, node):
        for _other, language, body in bodies:
            if language == "py" and body is not node:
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
