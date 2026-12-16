"""APP-003: a GET route whose code changes data.

GET is a safe method in HTTP, so browsers prefetch links, chat apps fetch them for a preview,
crawlers follow them and another site can make a visitor's browser send one: a change made
behind GET happens without the user meaning it. Every route the app serves that answers GET
(lib.handlers: Next.js, FastAPI, Express; a handler of every method too, such as a pages-router
handler, app.all or api_route, unless the change sits under a branch for another method, on
req.method or on a name the handler gives it, such as const { method } = req) is read for the
changes lib.routedata.writes_on_get finds in its code and through the functions of the project
it calls: database writes (Supabase, Prisma, Drizzle, Kysely, Knex, Mongoose and MongoDB,
SQLAlchemy and raw SQL, Firestore), Stripe calls that create, update, refund, cancel or delete
(a Checkout or customer portal session aside), emails, outbound requests with a writing method,
and imported helpers whose name says they change data. Logging calls do not count.

A change is left out when every request that reaches it has passed a check that a GET from a
link, a preview, a crawler or another site cannot pass (_behind_a_check), on its path from the
route: a Stripe webhook's signature check, or Supabase's exchange of a sign-in code for a session
(lib.routedata.guarded: on every path before the change, and stopping it when it fails), or
NextAuth's signIn callback, which runs only while a sign-in completes. One finding per route, at
its first change: high confidence when the change is in the route's own code, medium when it is in
a function it calls. The live scan never asks such a route (lib.scan).

A change is also left out when it only records that something was used (_bookkeeping): an update
that sets nothing but use timestamps (lastUsed, lastSeenAt, last_login_at, updatedAt) to the
current time, as an API key's last use is noted on each request. Opening the link moves the time
and changes nothing a user acts on. The live scan still counts it as a write and never asks the
route.

A change reached through a logging function of the project is left out too (_through_logging): one
called log or logger, or whose name starts with the word log (logError, logToSlack), as papermark's
log() posts each message to a chat webhook. What a logging call does is not a change a user makes by
opening a link. The live scan still counts what it reaches, and does not ask the route.
"""
import ast
import re

from lib import events, finding, handlers, jslex, routedata, trace

CHECK_ID = "APP-003"
# A Stripe webhook's signature check, as WH-001 reads it: it throws when the signature is not one Stripe made with the
# webhook's secret, which a request from a browser, a preview or a crawler does not carry.
_JS_SIGNATURE = (("webhooks", "constructEvent"), ("webhooks", "constructEventAsync"), ("signature", "verifyHeader"))
_PY_SIGNATURE = ("construct_event", "verify_header")
# Supabase's exchange of the sign-in code for a session (supabase.com/docs/guides/auth/sessions/pkce-flow): the code
# is valid for 5 minutes, can be exchanged once, and only with the code verifier stored where the sign-in began, so
# the exchange "must be initiated on the same browser and device where the flow was started". It answers an error
# rather than throwing, so its result must stop the change.
_JS_EXCHANGE = "exchangeCodeForSession"
_PY_EXCHANGE = "exchange_code_for_session"
# NextAuth (next-auth) and Auth.js (@auth/*): the signIn callback runs only while a sign-in completes, on the provider's
# return to /api/auth/callback/<provider> after NextAuth has checked the state it stored when the sign-in began
# (next-auth.js.org/getting-started/rest-api), on a POST of credentials, or for an email sign-in on the request for a
# link and on the single-use link itself (next-auth.js.org/configuration/callbacks). The jwt and session callbacks run
# on ordinary requests too and are not left out.
_AUTH_MODULES = ("next-auth", "@auth/")
# A field that records when something was used, seen or touched: lastUsed, lastSeenAt, last_login_at, updatedAt.
_USE_FIELD = re.compile(r"^(?:last_?(?:used|seen|accessed|active|activity|login|logged_?in|visit(?:ed)?|request(?:ed)?|"
                        r"ping(?:ed)?|called|checked)|accessed|used|seen|updated)(?:_?(?:at|on|time|timestamp|date))?$",
                        re.I)
# The updates whose fields _bookkeeping reads, by the text routedata gives them.
_JS_UPDATES = ("a Prisma update on ", "a Prisma updateMany on ", "a Supabase update on ")
_PY_UPDATES = ("a Prisma update on ", "a Supabase update on ")
# The current time: new Date(), Date.now(), dayjs(), sql`now()`, each maybe turned into text or a number.
_JS_NOW_CALLS = (("new", "Date", "(", ")"), ("Date", ".", "now", "(", ")"), ("dayjs", "(", ")"), ("moment", "(", ")"),
                 ("new", "Date", "(", "Date", ".", "now", "(", ")", ")"))
_JS_NOW_THEN = frozenset(("toISOString", "toJSON", "getTime", "valueOf", "toDate"))
_SQL_NOW = frozenset(("now()", "current_timestamp", "current_timestamp()", "localtimestamp"))
_PY_NOW = frozenset(("now", "utcnow", "time"))
_PY_CLOCKS = frozenset(("datetime", "timezone", "func", "time", "dt", "arrow", "pendulum"))


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def run(ctx, spec):
    findings = []
    checks = _checks_in(ctx)
    for handler in handlers.handlers(ctx):
        found = [item for item in routedata.writes_on_get(ctx, handler)
                 if not _behind_a_check(ctx, item, checks) and not _bookkeeping(ctx, item)
                 and not _through_logging(ctx, item)]
        if found:
            findings.append(_finding(ctx, spec, handler, found))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _js_signature(tokens, i):
    """True for a Stripe webhook's signature check: stripe.webhooks.constructEvent(...) and the like."""
    return i >= 2 and jslex.is_punct(tokens[i - 1], ".", "?.") \
        and (tokens[i - 2].value, tokens[i].value) in _JS_SIGNATURE


def _py_signature(call):
    func = call.func
    return (func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")) in _PY_SIGNATURE


def _js_exchange(tokens, i):
    """True for Supabase's supabase.auth.exchangeCodeForSession(...)."""
    return i >= 2 and tokens[i].value == _JS_EXCHANGE and jslex.is_punct(tokens[i - 1], ".", "?.") \
        and tokens[i - 2].value == "auth"


def _py_exchange(call):
    func = call.func
    return isinstance(func, ast.Attribute) and func.attr == _PY_EXCHANGE and isinstance(func.value, ast.Attribute) \
        and func.value.attr == "auth"


# (the names a check's call may have, its guard and throw predicates for lib.routedata.guarded)
_CHECKS = ((frozenset(name for _owner, name in _JS_SIGNATURE) | frozenset(_PY_SIGNATURE),
            (_js_signature, _py_signature, _js_signature, _py_signature)),
           (frozenset((_JS_EXCHANGE, _PY_EXCHANGE)), (_js_exchange, _py_exchange, None, None)))


def _checks_in(ctx):
    """The checks (_CHECKS) whose call the project's code holds somewhere, and whether a file imports NextAuth or
    Auth.js: only those are looked for on a change's path."""
    names = set()
    auth = False
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        names.update(token.value for token in tokens if token.kind == "name")
        auth = auth or _uses_auth_library(tokens)
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        names.update(node.attr for node in (ast.walk(tree) if tree is not None else ())
                     if isinstance(node, ast.Attribute))
    return [predicates for called, predicates in _CHECKS if called & names], auth


def _behind_a_check(ctx, item, checks):
    """True when every request that makes the change has passed a check a GET from elsewhere cannot pass: at some step
    of its path from the route (the route's own call, each call between, the change itself), a signature check or a
    code exchange is on the path before it and stops it when it fails (lib.routedata.guarded), or the step is in
    NextAuth's signIn callback."""
    present, auth = checks
    steps = list(item.trail) + ([(item.file, item.at)] if item.at is not None else [])
    for rel, at in steps:
        if at is None:
            continue
        if auth and _in_sign_in_callback(ctx, rel, at):
            return True
        for js_guard, py_guard, js_throws, py_throws in present:
            if routedata.guarded(ctx, rel, at, js_guard, py_guard, js_throws, py_throws).verdict == routedata.ON_PATH:
                return True
    return False


def _uses_auth_library(tokens):
    """True when a file imports NextAuth or Auth.js (next-auth, next-auth/..., @auth/...)."""
    for i in range(1, len(tokens)):
        token = tokens[i]
        if token.kind == "str" and (token.value == _AUTH_MODULES[0] or token.value.startswith(
                (_AUTH_MODULES[0] + "/", _AUTH_MODULES[1]))) and (
                tokens[i - 1].value == "from" or (jslex.is_punct(tokens[i - 1], "(") and i >= 2
                                                  and tokens[i - 2].value in ("require", "import"))):
            return True
    return False


def _params_close(tokens, match, j):
    """The index of the ) that closes a parameter list ending at tokens[j], or before a return type that ends there
    (...): Promise<boolean>), else None."""
    k = j
    while k >= 0 and k > j - 40 and not (jslex.is_punct(tokens[k], ")") and k in match):
        k -= 1
    if k < 0 or not (jslex.is_punct(tokens[k], ")") and k in match):
        return None
    return k if k == j or jslex.is_punct(tokens[k + 1], ":") else None


def _member_name(tokens, match, opener):
    """(the name, the index it starts at) of the object member whose function body opens at tokens[opener]: a method
    (async signIn(...) {), or a key given an arrow or a function (signIn: async (...) => {, signIn: function (...) {),
    else None."""
    j = opener - 1
    if j >= 0 and jslex.is_punct(tokens[j], "=>"):
        j -= 1
        typed = j >= 2 and jslex.is_punct(tokens[j - 1], ":") and jslex.is_punct(tokens[j - 2], ")")
        if j >= 1 and tokens[j].kind == "name" and not typed \
                and not jslex.is_punct(tokens[j - 1], "<", ".", "|", "&", ","):
            j -= 1      # one parameter, no parentheses: signIn: params => {
        else:
            close = _params_close(tokens, match, j)
            if close is None:
                return None
            j = match[close] - 1
        if j >= 0 and tokens[j].value == "async":
            j -= 1
        if j >= 1 and jslex.is_punct(tokens[j], ":") and tokens[j - 1].kind in ("name", "str"):
            return tokens[j - 1].value, j - 1
        return None
    k = _params_close(tokens, match, j)
    if k is None:
        return None
    j = match[k] - 1
    if j >= 0 and tokens[j].kind == "name" and tokens[j].value != "function":
        name_at = j
        before = tokens[j - 1] if j >= 1 else None
        if before is not None and before.value == "function":       # signIn: function signIn(...) {
            j -= 1
        elif before is None or before.value in ("async", "*") or jslex.is_punct(before, "{", ","):
            return tokens[name_at].value, name_at
        else:
            return None
    if j >= 0 and tokens[j].value == "function":
        j -= 1
        if j >= 0 and tokens[j].value == "async":
            j -= 1
        if j >= 1 and jslex.is_punct(tokens[j], ":") and tokens[j - 1].kind in ("name", "str"):
            return tokens[j - 1].value, j - 1
    return None


def _callbacks_object(tokens, opener):
    """True when the object literal opening at tokens[opener] is NextAuth's callbacks: callbacks: { ... }, or const
    callbacks = { ... } (with a type or not)."""
    if opener >= 2 and jslex.is_punct(tokens[opener - 1], ":") and tokens[opener - 2].value == "callbacks":
        return True
    if opener >= 1 and jslex.is_punct(tokens[opener - 1], "="):
        for k in range(opener - 2, max(-1, opener - 14), -1):
            if tokens[k].value == "callbacks" and k >= 1 and tokens[k - 1].value in ("const", "let", "var"):
                return True
    return False


def _in_sign_in_callback(ctx, rel, at):
    """True when tokens[at] of a JavaScript file that imports NextAuth or Auth.js is inside the signIn member of its
    callbacks object."""
    if rel.endswith(".py") or not isinstance(at, int):
        return False
    tokens = ctx.tokens(rel)
    if not _uses_auth_library(tokens):
        return False
    match = events.pairs(tokens)
    k = at
    while True:
        opener = events.enclosing(tokens, match, k)
        if opener is None:
            return False
        if jslex.is_punct(tokens[opener], "{"):
            member = _member_name(tokens, match, opener)
            if member is not None and member[0] == "signIn":
                holder = events.enclosing(tokens, match, member[1])
                if holder is not None and jslex.is_punct(tokens[holder], "{") and _callbacks_object(tokens, holder):
                    return True
        k = opener


def _logging_name(name):
    """True for a logging function's name: log, logger, logging, or one whose first word is log (logError,
    logToSlack). login and logout are words of their own."""
    words = events.words(name or "")
    return bool(words) and (words[0] in ("log", "logger", "logging"))


def _through_logging(ctx, item):
    """True when a change is reached through a call of a logging function: the route's own call or one between."""
    for rel, site in item.trail:
        if rel.endswith(".py"):
            name = site.func.id if isinstance(site, ast.Call) and isinstance(site.func, ast.Name) else None
        else:
            tokens = ctx.tokens(rel)
            name = tokens[site].value if isinstance(site, int) and 0 <= site < len(tokens) else None
        if _logging_name(name):
            return True
    return False


def _bookkeeping(ctx, item):
    """True when the change only records a use: an update (Prisma's update or updateMany with its data, Supabase's
    update, Drizzle's update(...).set, Django's update) whose every field is a use timestamp (_USE_FIELD) set to the
    current time. A field of another name, a value that is not the time, a spread or a shorthand: a change."""
    if item.file.endswith(".py"):
        return isinstance(item.at, ast.Call) and (item.what.startswith(_PY_UPDATES)
                                                  or item.what == "a Django ORM update") and _py_bookkeeping(item)
    if not isinstance(item.at, int) or not (item.what.startswith(_JS_UPDATES) or item.what == "a Drizzle update"):
        return False
    tokens = ctx.tokens(item.file)
    match = events.pairs(tokens)
    k = item.at + 1
    if k >= len(tokens) or not jslex.is_punct(tokens[k], "(") or k not in match:
        return False
    if item.what.startswith("a Drizzle"):
        after = match[k] + 1        # db.update(table).set({...})
        if not (after + 2 < len(tokens) and jslex.is_punct(tokens[after], ".") and tokens[after + 1].value == "set"
                and jslex.is_punct(tokens[after + 2], "(")):
            return False
        k = after + 2
    args = jslex.split_args(tokens, k)
    if len(args) != 1:
        return False
    if not item.what.startswith("a Prisma"):
        return _js_use_times(tokens, match, *args[0])
    rel, (a, b) = item.file, args[0]
    if b - a == 1 and tokens[a].kind == "name":      # update(prismaArgs), its object declared before
        declared = routedata._js_declared_value(ctx, item.file, tokens[a].value, a)
        if declared is None:
            return False
        rel, (a, b) = declared
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
    members = _js_members(tokens, match, a, b)
    data = [span for key, span in members or () if key == "data"]
    return bool(data) and None not in dict(members) and _js_use_times(tokens, match, *data[0])


def _js_members(tokens, match, a, b):
    """[(key, (start, end))] of the object literal at tokens[a:b] (parentheses and casts stripped); a spread, a
    computed key or a method gives the key None, a shorthand the span None. None when it is not an object literal."""
    a, b = routedata._js_strip(tokens, match, a, b)
    if a >= b or not jslex.is_punct(tokens[a], "{") or match.get(a) != b - 1:
        return None
    members = []
    k = a + 1
    while k < b - 1:
        stop = jslex.scan_to_comma(tokens, k, b - 1)
        token = tokens[k]
        if token.kind in ("name", "str") and k + 1 < stop and jslex.is_punct(tokens[k + 1], ":"):
            members.append((token.value, (k + 2, stop)))
        elif token.kind == "name" and k + 1 == stop:
            members.append((token.value, None))
        elif stop > k:
            members.append((None, None))
        k = stop + 1
    return members


def _js_use_times(tokens, match, a, b):
    """True when the object literal at tokens[a:b] sets one or more fields, every one a use timestamp given the
    current time."""
    members = _js_members(tokens, match, a, b)
    return bool(members) and all(key is not None and span is not None and _USE_FIELD.match(key)
                                 and _js_now(tokens, match, *span) for key, span in members)


def _js_now(tokens, match, a, b):
    a, b = routedata._js_strip(tokens, match, a, b)
    values = tuple(token.value for token in tokens[a:b])
    if len(values) == 2 and values[0] == "sql" and tokens[a + 1].kind == "str":
        return values[1].strip().lower() in _SQL_NOW
    for call in _JS_NOW_CALLS:
        if values[:len(call)] == call:
            rest = values[len(call):]
            return not rest or (len(rest) == 4 and rest[0] == "." and rest[1] in _JS_NOW_THEN
                                and rest[2:] == ("(", ")"))
    return False


def _py_bookkeeping(item):
    call = item.at
    if item.what.startswith("a Django"):       # Model.objects.filter(...).update(last_seen=timezone.now())
        return not call.args and _py_use_times([(kw.arg, kw.value) for kw in call.keywords])
    if item.what.startswith("a Prisma"):       # prisma.token.update(where=..., data={...})
        data = [kw.value for kw in call.keywords if kw.arg == "data"]
        return len(data) == 1 and isinstance(data[0], ast.Dict) and _py_use_times(_py_items(data[0]))
    return len(call.args) == 1 and not call.keywords and isinstance(call.args[0], ast.Dict) \
        and _py_use_times(_py_items(call.args[0]))


def _py_items(node):
    return [(key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else None, value)
            for key, value in zip(node.keys, node.values)]


def _py_use_times(items):
    return bool(items) and all(key is not None and _USE_FIELD.match(key) and _py_now(value) for key, value in items)


def _py_now(node):
    """True for the current time: datetime.now(...), datetime.utcnow(), timezone.now(), func.now(), time.time(),
    maybe followed by .isoformat() or .timestamp()."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and not node.args \
            and node.func.attr in ("isoformat", "timestamp"):
        node = node.func.value
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _PY_NOW):
        return False
    root = node.func.value
    while isinstance(root, ast.Attribute):
        root = root.value
    return isinstance(root, ast.Name) and root.id in _PY_CLOCKS


def _finding(ctx, spec, handler, found):
    route = "GET %s" % handler.path
    first = found[0]
    here = ctx.location(first.file, first.line)
    changes = list(dict.fromkeys(item.what for item in found))
    every = "" if handler.method == "GET" else " (its handler answers every method)"
    steps = [trace.step("entry", "%s%s answers the request that every link, preview and prefetch sends"
                        % (route, every), ctx.location(handler.file, handler.line))]
    if first.via and first.what.startswith("a call to "):
        steps.append(trace.step("flaw", "It calls %s, which the project does not define and whose name says it "
                                        "changes data" % first.via, here))
    elif first.via:
        steps.append(trace.step("flaw", "It calls %s, which makes %s" % (first.via, first.what), here))
    else:
        steps.append(trace.step("flaw", "Its code makes %s" % first.what, here))
    steps.append(trace.step("impact", "Anything that opens the link makes the change, without the user "
                                      "meaning it to happen"))
    return finding.make_finding(
        spec, [here], "code", key="%s:%s:%d" % (route, first.file, first.line), trace_steps=steps,
        confidence="medium" if first.via else "high",
        actually="%s (%s) changes data when it is opened: %s." % (route, handler.source, _and(changes[:3])))
