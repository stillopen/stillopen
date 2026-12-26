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
route: a secret the request carries in a header (routedata.js_secret_gated: a scheduler's Bearer CRON_SECRET,
checked before the change and failing the request), an OAuth callback's match of the state in its query with the one
the app stored in a cookie or on its own side when the sign-in began, or Authlib's own check of it
(routedata.js_state_gated, py_state_gated), a Stripe webhook's
signature check, or Supabase's exchange of a sign-in code for a session
(lib.routedata.guarded: on every path before the change, and stopping it when it fails), or
NextAuth's signIn callback, which runs only while a sign-in completes. One finding per route, at
its first change: high confidence when the change is in the route's own code, medium when it is in
a function it calls. The live scan never asks such a route (lib.scan).

A change is also left out when it only records that something was used (_bookkeeping): an update
that sets nothing but use timestamps (lastUsed, lastSeenAt, last_login_at, updatedAt) to the
current time, as an API key's last use is noted on each request, or an insert into an audit trail
or an access log (_logs_access), as a data export notes who downloaded it. Opening the link moves
the time or adds a line to the record and changes nothing a user acts on. The live scan still
counts it as a write and never asks the route.

A SQLAlchemy commit with nothing to save is left out (_saves_nothing): the code the route runs (its dependencies, the
functions it calls and the ones it hands to another, as transact(session, egress.require, host) does) makes no other
write and changes no object but a use timestamp, as a commit that only ends a transaction before a file streams.

An update that only stores another service's answer is left out (_mirrors_answer): made under an if that tests what a
fetch() with GET, axios.get() or a Stripe retrieve, list or search gave, every value taken from that answer or a
literal, as a GET that polls a generation API for a job's state and records it.

A create that only makes a missing row, from nothing the request chose, is left out (_creates_if_missing): after a
lookup by the same key and an if that leaves when it found one, or a Prisma upsert with an empty update, or a Supabase
upsert that ignores duplicates. A change under a branch the call can never reach (an if on a parameter the call leaves
at a default that fails it) is dropped where routedata follows the call (routedata.js_dead_branch).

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
                        r"ping(?:ed)?|call(?:ed)?|checked)|accessed|used|seen|updated)(?:_?(?:at|on|time|timestamp|date))?$",
                        re.I)
# What a SQLAlchemy commit saves (_saves_nothing): the session's pending changes, which the code the route runs makes
# with a write routedata finds, a value given to an attribute of an object (a loaded row's column), or a change to a
# collection or a mapping that an attribute holds (row.tags.append(tag), row.data["k"] = v). The code read: the route,
# its dependencies, the functions it calls and the functions it hands to another, as the language binds them,
# _COMMIT_DEPTH steps in, _COMMIT_BODIES functions at most. A method called on an object the analysis cannot place
# (inbox.mark_read(item)) is read in each of the project's methods of that name when there are _COMMIT_NAMESAKES at
# most; a name more of them share (get, list) counts as a change when it says it changes data (update, delete).
_COMMIT_DEPTH = 4
_COMMIT_BODIES = 80
_COMMIT_NAMESAKES = 2
_PY_MUTATORS = frozenset(("append", "extend", "insert", "remove", "pop", "popitem", "clear", "add", "discard",
                          "update", "setdefault", "sort", "reverse"))
# The updates _mirrors_answer reads: what they write can be told value by value.
_JS_MIRRORS = ("a Prisma update on ", "a Prisma updateMany on ", "a Prisma upsert on ", "a Supabase update on ")
# Reads from another service whose answer a mirror copies: fetch() with no method or GET, axios.get(), and a Stripe
# retrieve, list or search.
_STRIPE_READS = frozenset(("retrieve", "list", "search"))
# The App Store Server API client's reads (@apple/app-store-server-library): what Apple holds for a purchase.
_APPLE_READS = frozenset(("getAllSubscriptionStatuses", "getTransactionInfo", "getTransactionHistory",
                          "getRefundHistory", "getAppTransactionInfo", "getNotificationHistory", "lookUpOrderId"))
_APPLE_LIBRARY = "@apple/app-store-server-library"
_GOOGLE_AUTH_LIBRARIES = frozenset(("google-auth-library", "googleapis"))
# Names a value copied from an answer may hold besides the answer's own: literals and what builds a value from them.
_JS_VALUE_WORDS = frozenset(("null", "undefined", "true", "false", "NaN", "new", "typeof", "instanceof", "in", "await",
                             "void", "as", "string", "number", "boolean", "any", "unknown", "Date", "String",
                             "Number", "Boolean", "Math", "JSON", "Array", "Object", "parseInt", "parseFloat"))
# The updates whose fields _bookkeeping reads, by the text routedata gives them.
_JS_UPDATES = ("a Prisma update on ", "a Prisma updateMany on ", "a Supabase update on ")
_PY_UPDATES = ("a Prisma update on ", "a Supabase update on ")
# The current time: new Date(), Date.now(), dayjs(), sql`now()`, each maybe turned into text or a number.
_JS_NOW_CALLS = (("new", "Date", "(", ")"), ("Date", ".", "now", "(", ")"), ("dayjs", "(", ")"), ("moment", "(", ")"),
                 ("new", "Date", "(", "Date", ".", "now", "(", ")", ")"))
_JS_NOW_THEN = frozenset(("toISOString", "toJSON", "getTime", "valueOf", "toDate"))
_SQL_NOW = frozenset(("now()", "current_timestamp", "current_timestamp()", "localtimestamp"))
# A count of uses a database function bumps when it records a use: total_requests, request_count, use_count.
_USE_COUNTER = re.compile(r"^(?:total_?)?(?:requests?|uses?|usage|calls?)(?:_?count)?$|^times_?used$", re.I)
_SQL_NOW_TOKENS = frozenset((("now", "(", ")"), ("current_timestamp",), ("current_timestamp", "(", ")"),
                             ("localtimestamp",), ("clock_timestamp", "(", ")"), ("statement_timestamp", "(", ")"),
                             ("transaction_timestamp", "(", ")")))
_RPC_WRITE = re.compile(r"^a Supabase call to ([\w.]+), whose body ")
# The inserts _logs_access reads, by the text routedata gives them (the table follows), and the kinds of log whose rows
# record that something was reached (_audit_table).
_LOG_INSERTS = ("a Supabase insert on ", "a Prisma create on ", "a Prisma createMany on ")
_LOG_KINDS = frozenset(("access", "activity", "request", "requests", "download", "downloads", "export", "exports",
                        "usage", "visit", "visits"))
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
                 and not _through_logging(ctx, item) and not _saves_nothing(ctx, handler, item)
                 and not _mirrors_answer(ctx, item) and not _creates_if_missing(ctx, item)]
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
        if not rel.endswith(".py") and isinstance(at, int) and routedata.js_secret_gated(ctx, rel, at):
            return True     # a scheduler's secret in a header, which a link cannot send
        if (routedata.py_state_gated(ctx, rel, at) if rel.endswith(".py")
                else isinstance(at, int) and routedata.js_state_gated(ctx, rel, at)):
            return True     # an OAuth callback's state matched with the cookie set when this browser began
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
    current time, or a database function called by rpc whose body writes nothing else (_sql_bookkeeping). A field of
    another name, a value that is not the time, a spread or a shorthand: a change."""
    rpc = _RPC_WRITE.match(item.what)
    if rpc:
        what, found = routedata.rpc_writes(ctx, rpc.group(1), skip=_sql_bookkeeping)
        return found and what is None
    if _logs_access(ctx, item):
        return True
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
        return _js_use_times(tokens, match, *args[0], ctx=ctx, rel=item.file)
    rel, (a, b) = item.file, args[0]
    if b - a == 1 and tokens[a].kind == "name":      # update(prismaArgs), its object declared before
        declared = routedata._js_declared_value(ctx, item.file, tokens[a].value, a)
        if declared is None:
            return False
        rel, (a, b) = declared
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
    members = _js_members(tokens, match, a, b, shorthand=True)
    data = [span for key, span in members or () if key == "data"]
    if not data or None in dict(members):
        return False
    a, b = routedata._js_strip(tokens, match, *data[0])
    if b - a == 1 and tokens[a].kind == "name":     # update({ where, data }), data declared before
        held = _js_held_object(tokens, match, a, item.at) if rel == item.file else None
        if held is None:
            return False
        a, b = held
    return _js_use_times(tokens, match, a, b, ctx=ctx, rel=rel)


def _logs_access(ctx, item):
    """True for an insert into an audit trail or an access log (_audit_table): Supabase's insert, Prisma's create or
    createMany, Drizzle's insert(table), or SQLAlchemy's add of a new row of such a model."""
    table = next((item.what[len(head):] for head in _LOG_INSERTS if item.what.startswith(head)), None)
    if table is not None:
        return _audit_table(table)
    if item.what == "a Drizzle insert" and isinstance(item.at, int):
        tokens = ctx.tokens(item.file)
        args = jslex.split_args(tokens, item.at + 1) if item.at + 1 < len(tokens) \
            and jslex.is_punct(tokens[item.at + 1], "(") else []
        return len(args) == 1 and args[0][1] - args[0][0] == 1 and _audit_table(tokens[args[0][0]].value)
    if item.what == "a SQLAlchemy add" and isinstance(item.at, ast.Call) and len(item.at.args) == 1:
        row = item.at.args[0]
        return isinstance(row, ast.Call) and _audit_table(getattr(row.func, "id", None) or getattr(row.func, "attr", None))
    return False


def _audit_table(name):
    """True for a table or model that records who reached what: one named for an audit (data_export_audit, AuditLog,
    audit_events), or a log of accesses, requests, activity, downloads, exports, usage or visits (access_log,
    request_logs)."""
    words = events.words(name or "")
    return "audit" in words or (len(words) > 1 and words[-1] in ("log", "logs") and bool(set(words) & _LOG_KINDS))


def _sql_bookkeeping(tokens):
    """True for a statement of a database function's body (routedata's SQL tokens, from its first word) that only
    records a use: an UPDATE whose every SET is a use timestamp (_USE_FIELD) given the current time or a use count
    (_USE_COUNTER) raised by one (n + 1, coalesce(n, 0) + 1), or a PERFORM of set_config alone, which changes a
    setting of the session and no stored data."""
    words = [text for _kind, text in tokens]
    if words[:1] == ["perform"]:
        rest = words[1:]
        if rest[:3] == ["pg_catalog", ".", "set_config"]:
            rest = rest[2:]
        return rest[:2] == ["set_config", "("] and rest[-1] == ")" and "(" not in rest[2:-1]
    if words[:1] != ["update"] or "set" not in words:
        return False
    k = words.index("set") + 1
    assignments, current, depth = [], [], 0
    for text in words[k:]:
        if text == "(":
            depth += 1
        elif text == ")":
            depth -= 1
        if depth == 0 and text in ("where", "from", "returning"):
            break
        if depth == 0 and text == ",":
            assignments.append(current)
            current = []
        else:
            current.append(text)
    assignments.append(current)
    return all(_sql_use_assignment(part) for part in assignments)


def _sql_use_assignment(words):
    if "=" not in words:
        return False
    at = words.index("=")
    column, value = words[:at], tuple(words[at + 1:])
    if len(column) != 1:
        return False
    name = column[0]
    if _USE_FIELD.match(name):
        return value in _SQL_NOW_TOKENS
    return bool(_USE_COUNTER.match(name)) and value in ((name, "+", "1"), ("coalesce", "(", name, ",", "0", ")", "+", "1"))


def _js_members(tokens, match, a, b, shorthand=False):
    """[(key, (start, end))] of the object literal at tokens[a:b] (parentheses and casts stripped); a spread, a
    computed key or a method gives the key None, a shorthand the span None (with shorthand, the span of its name,
    which is its value: { userId }). None when it is not an object literal."""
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
            members.append((token.value, (k, k + 1) if shorthand else None))
        elif stop > k:
            members.append((None, None))
        k = stop + 1
    return members


def _js_use_times(tokens, match, a, b, ctx=None, rel=None):
    """True when the object literal at tokens[a:b] sets one or more fields, every one a use timestamp given the
    current time: written in place, or (with ctx and rel, the file of tokens) a name declared with it in rel and given
    no other value there (const usedAt = new Date().toISOString(); ... { last_used_at: usedAt }, { lastUsedAt })."""
    members = _js_members(tokens, match, a, b, shorthand=ctx is not None)
    return bool(members) and all(key is not None and span is not None and _USE_FIELD.match(key)
                                 and _js_time_value(ctx, rel, tokens, match, span) for key, span in members)


def _js_time_value(ctx, rel, tokens, match, span):
    if _js_now(tokens, match, *span):
        return True
    a, b = routedata._js_strip(tokens, match, *span)
    if ctx is None or b - a != 1 or tokens[a].kind != "name":
        return False
    name = tokens[a].value
    declared = routedata._js_declared_value(ctx, rel, name, a)
    if declared is None or declared[0] != rel or not _js_now(tokens, match, *declared[1]):
        return False
    return not any(token.kind == "name" and token.value == name and jslex.is_punct(tokens[j + 1], "=")
                   and not (j > 0 and (tokens[j - 1].value in ("const", "let", "var")
                                       or jslex.is_punct(tokens[j - 1], ".", "?.")))
                   for j, token in enumerate(tokens[:-1]))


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


def _saves_nothing(ctx, handler, item):
    """True for a SQLAlchemy commit that has nothing to save but use timestamps: the code the route runs makes no
    other write and changes no object (_py_route_changes), as a commit that only ends a transaction before a stream,
    or one after the route stamped when a host was last called. Unknown (too much code to read): a change."""
    if item.what != "a SQLAlchemy commit" or handler.language != "py":
        return False
    changes = routedata._cached(ctx, ("app003-changes", handler.file, id(handler.body)),
                                lambda: _py_route_changes(ctx, handler.file, handler.body))
    return changes is not None and not changes


def _py_route_changes(ctx, rel, function):
    """[(file, line)] of the changes the code a Python route runs can leave in its session, or None when there is
    more of it than _COMMIT_BODIES functions."""
    queue, seen, changes = [(rel, function, 0)], set(), []
    while queue:
        rel, body, depth = queue.pop(0)
        if id(body) in seen:
            continue
        seen.add(id(body))
        if len(seen) > _COMMIT_BODIES:
            return None
        changes += [(rel, item.line) for item in routedata._py_writes(ctx, rel, [body])
                    if item.what not in ("a SQLAlchemy commit",)]
        changes += [(rel, line) for line in _py_object_changes(body)]
        if depth >= _COMMIT_DEPTH:
            continue
        reached = []
        values = routedata._py_local_values([body])
        for name, chain, call in events.py_call_sites([body]):
            bound = events.resolve(ctx, rel, name, chain, guess=False)
            if bound:
                reached += bound
            elif chain and not _py_library_receiver(ctx, rel, body, chain[0], values):
                # inbox.mark_read(item): a method on an object the analysis cannot place
                guessed = events.resolve(ctx, rel, name, chain, guess=True)
                if len(guessed) <= _COMMIT_NAMESAKES:
                    reached += guessed
                elif routedata._says_it_writes(name):
                    changes.append((rel, call.lineno))
            for argument in list(call.args) + [keyword.value for keyword in call.keywords]:
                reached += _py_function_named(ctx, rel, argument)
        for target in routedata._py_own_dependencies(ctx, body) if isinstance(
                body, (ast.FunctionDef, ast.AsyncFunctionDef)) else ():
            reached += _py_function_named(ctx, rel, target)
        queue += [(path, node, depth + 1) for path, language, node in reached if language == "py"]
    return changes


# Names of typing an annotation may hold beside a class: Optional[Redis], Redis | None.
_PY_TYPING = frozenset(("None", "Optional", "Union", "Annotated", "Any", "typing"))


def _py_project_classes(ctx):
    """The names of the classes the project's Python files define."""
    def build():
        found = set()
        for rel in events.py_files(ctx):
            tree = ctx.py_ast(rel)
            found.update(node.name for node in (ast.walk(tree) if tree is not None else ())
                         if isinstance(node, ast.ClassDef))
        return frozenset(found)
    return routedata._cached(ctx, "app003-py-classes", build)


def _py_aliases(ctx):
    """{name: the names it stands for} for each name a module of the project gives another meaning: InboxDep =
    Annotated[Inbox, Depends(get_inbox)], type Box = Inbox, from .inbox import Inbox as Box."""
    def build():
        found = {}
        for rel in events.py_files(ctx):
            tree = ctx.py_ast(rel)
            for node in tree.body if tree is not None else ():
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    for alias in node.names:
                        if alias.asname:
                            found.setdefault(alias.asname, set()).add(alias.name.rpartition(".")[2])
                    continue
                target = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else \
                    getattr(node, "target", None) or getattr(node, "name", None)
                value = getattr(node, "value", None)
                if isinstance(target, ast.Name) and isinstance(value, ast.AST):
                    found.setdefault(target.id, set()).update(_py_type_names(value))
        return found
    return routedata._cached(ctx, "app003-py-aliases", build)


def _py_type_names(node):
    """The names in an annotation, or in what a type alias stands for, those in a quoted one ("Inbox") included."""
    found = set()
    for item in ast.walk(node):
        if isinstance(item, ast.Name):
            found.add(item.id)
        elif isinstance(item, ast.Attribute):
            found.add(item.attr)
        elif isinstance(item, ast.Constant) and isinstance(item.value, str):
            found.update(re.findall(r"[A-Za-z_]\w*", item.value[:200]))
    return found


def _py_annotated_names(ctx, annotation):
    """_py_type_names of an annotation, with what each alias of the project among them stands for."""
    aliases, found, queue = _py_aliases(ctx), set(), list(_py_type_names(annotation))
    while queue:
        name = queue.pop()
        if name not in found:
            found.add(name)
            queue += aliases.get(name, ())
    return found - _PY_TYPING


def _py_library_receiver(ctx, rel, body, root, values, depth=0):
    """True when the receiver root of a method call, in the function body, holds nothing of the project's, so the
    method is not one of the project's of the same name: a container the function builds (channels = [] before
    channels.append(...)); a parameter annotated only with classes the project does not define, aliases followed
    (redis: Redis, which polar.redis makes an alias of redis.asyncio.Redis; not inbox: InboxDep, an Annotated[...] of
    the project's Inbox); or a name given only what a call on such an object gives
    (async with redis.pubsub() as pubsub, before pubsub.subscribe(...))."""
    if root is None or depth > 2 or not isinstance(body, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    if routedata._py_container_name(ctx, rel, root, values):
        return True
    for arg in routedata._py_all_args(body):
        if arg.arg == root:
            if arg.annotation is None:
                return False
            names = _py_annotated_names(ctx, arg.annotation)
            return bool(names) and not names & _py_project_classes(ctx)
    given = values.get(root)
    if not given or any(value is None for value in given):
        return False
    for value in given:
        if isinstance(value, ast.Await):
            value = value.value
        if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Attribute):
            return False
        base = value.func.value
        while isinstance(base, ast.Attribute):
            base = base.value
        if not isinstance(base, ast.Name) or not _py_library_receiver(ctx, rel, body, base.id, values, depth + 1):
            return False
    return True


def _py_function_named(ctx, rel, node):
    """The project's functions a name or a dotted name refers to (egress.require handed to transact(...)), as the
    language binds it."""
    chain = []
    while isinstance(node, ast.Attribute):
        chain.insert(0, node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return []
    chain.insert(0, node.id)
    return events.resolve(ctx, rel, chain[-1], tuple(chain[:-1]), guess=False)


def _py_object_changes(body):
    """Lines where a function changes an object it was given or loaded: a value given to an attribute (a use timestamp
    set to the current time aside), an attribute deleted, setattr(), or a change to a collection or a mapping an
    attribute holds."""
    lines = []
    for node in ast.walk(body):
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in _py_flat(targets):
                if isinstance(target, ast.Attribute):
                    if not (isinstance(node, ast.Assign) and _USE_FIELD.match(target.attr) and _py_now(node.value)):
                        lines.append(node.lineno)
                elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Attribute):
                    lines.append(node.lineno)
        elif isinstance(node, ast.Delete):
            if any(isinstance(target, (ast.Attribute, ast.Subscript)) for target in _py_flat(node.targets)):
                lines.append(node.lineno)
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in ("setattr", "delattr"):
                lines.append(node.lineno)
            elif isinstance(func, ast.Attribute) and func.attr in _PY_MUTATORS and isinstance(func.value, ast.Attribute):
                lines.append(node.lineno)
    return lines


def _py_flat(targets):
    for target in targets:
        if isinstance(target, (ast.Tuple, ast.List)):
            yield from _py_flat(target.elts)
        elif isinstance(target, ast.Starred):
            yield from _py_flat([target.value])
        else:
            yield target


def _mirrors_answer(ctx, item):
    """True when an update only stores what another service just answered, as a GET that asks a generation API for a
    job's state and records it: a Prisma update, updateMany or upsert, or a Supabase update, made under an if whose
    condition tests the answer, every value it writes taken from the answer or a literal (a value made from both,
    `answer.error || "failed"`, too). The answer is what a read from another service gives (fetch() with no method
    or GET, axios.get(), a Stripe retrieve, list or search), and every name declared from it before the update, in
    the function that holds it. An upsert's create may also repeat what its where looks the row up by. The values are
    read through shorthands, objects held in names and spreads of fixed values (_js_written_members).

    An update in a function held in a name of the same function (`const deactivate = async () => {...}`) is judged
    where that name is called instead: every call of it there must be under such an if (or past such an exit), as a
    sync that marks the caller's row inactive only when the store answers that the subscription lapsed."""
    if item.file.endswith(".py") or not isinstance(item.at, int) or not item.what.startswith(_JS_MIRRORS):
        return False
    tokens = ctx.tokens(item.file)
    match = events.pairs(tokens)
    top, k = None, item.at
    while True:
        opener = events.enclosing(tokens, match, k)
        if opener is None:
            break
        if jslex.is_punct(tokens[opener], "{"):
            top = opener
        k = opener
    if top is None:
        return False

    def reads(a, b):
        return _js_reads_another_service(tokens, match, a, b, ctx, item.file) \
            or _js_calls_a_reader(ctx, item.file, tokens, a, b)
    values = _js_written_values(ctx, tokens, match, item)
    if not values:
        return False
    sites = _js_closure_calls(ctx, item.file, tokens, match, top, item.at) or [item.at]
    for site in sites:
        answer = _js_answer_names(tokens, match, top + 1, site, reads)
        if not answer or not (_js_under_answer(tokens, match, top, site, answer)
                              or _js_after_answer_exit(ctx, item.file, tokens, match, top, site, answer)):
            return False
        if not all(_js_from_answer(tokens, match, a, b, answer) for a, b in values):
            return False
    return True


def _js_closure_calls(ctx, rel, tokens, match, top, at):
    """The calls, in the function whose body opens at tokens[top], of the function that holds tokens[at] when that
    one is held in a name declared there (`const deactivate = async () => {...}`), or [] when it is no such function
    or is never called there."""
    holding = routedata._js_enclosing(ctx, rel, at)
    if len(holding) < 2:
        return []
    name, (start, end), _kind = holding[0]
    if not name or not (top < start and end <= match[top]):
        return []
    declared = [k for k in range(top + 1, start) if tokens[k].kind == "name" and tokens[k].value == name
                and k >= 1 and tokens[k - 1].value in ("const", "let") and jslex.is_punct(tokens[k + 1], "=")]
    if len(declared) != 1:
        return []
    calls = []
    for k in range(top + 1, match[top]):
        token = tokens[k]
        if token.kind != "name" or token.value != name or start <= k < end or k == declared[0]:
            continue
        if not jslex.is_punct(tokens[k + 1], "(") or jslex.is_punct(tokens[k - 1], ".", "?."):
            return []           # handed on or read some other way: where it runs is not known
        calls.append(k)
    return calls


# How many functions of the project deep a read from another service may sit under the call that gives its answer
# (_js_calls_a_reader): getConfigResponse(domain) calls getVercelConfigResponse, which fetches.
_READER_DEPTH = 2


def _js_calls_a_reader(ctx, rel, tokens, a, b, depth=1):
    """True when tokens[a:b] call a function of the project whose code reads another service (as
    _js_reads_another_service), itself or through one it calls, _READER_DEPTH functions deep: what it returns is taken
    to be that service's answer."""
    for k in range(a, b - 1):
        token = tokens[k]
        if token.kind != "name" or not jslex.is_punct(tokens[k + 1], "(") or token.value in _JS_VALUE_WORDS:
            continue
        chain, m = [], k - 1
        while m >= 1 and jslex.is_punct(tokens[m], ".", "?.") and tokens[m - 1].kind == "name":
            chain.insert(0, tokens[m - 1].value)
            m -= 2
        if chain and not (m >= 0 and jslex.is_punct(tokens[m], ".", "?.")) and chain[0] in _JS_VALUE_WORDS:
            continue
        key = ("app003_reader", rel, k, depth)
        if routedata._cached(ctx, key, lambda: _js_reader_body(ctx, rel, token.value, tuple(chain), k, depth)):
            return True
    return False


def _js_reader_body(ctx, rel, name, chain, at, depth):
    for other, language, (start, end) in events.resolve(ctx, rel, name, chain, at, guess=False):
        if language != "js":
            continue
        other_tokens = ctx.tokens(other)
        other_match = events.pairs(other_tokens)
        if _js_reads_another_service(other_tokens, other_match, start, end, ctx, other):
            return True
        if depth < _READER_DEPTH and _js_calls_a_reader(ctx, other, other_tokens, start, end, depth + 1):
            return True
    return False


def _js_after_answer_exit(ctx, rel, tokens, match, top, at, answer):
    """True when tokens[at] runs only past an if, earlier on its path in the block at top, whose condition reads the
    answer and whose branch leaves (a return or a throw): if (!subscription || !subscription.id) return null."""
    def test(a, b):
        return any(name in answer for name in _js_free_names(tokens, a, b))
    return routedata._js_gate_before(ctx, rel, tokens, match, (top + 1, match[top]), at, test=test)


def _js_answer_names(tokens, match, start, end, reads=None):
    """The names in tokens[start:end] that hold another service's answer: given a read from another service (reads(a,
    b), by default _js_reads_another_service), or a value made from the answer, and given nothing else (a literal, the
    name itself, a call on those aside) in every declaration and assignment before end."""
    if reads is None:
        def reads(a, b):
            return _js_reads_another_service(tokens, match, a, b)
    given = {}
    for i in range(start, end):
        token = tokens[i]
        if token.kind != "name":
            continue
        if token.value in ("const", "let", "var") and i + 1 < end:
            head = tokens[i + 1]
            if head.kind == "name":
                names, k = (head.value,), i + 2
            elif jslex.is_punct(head, "{") and i + 1 in match:
                names, k = tuple(local for _key, local in jslex.destructured(tokens, i + 1)), match[i + 1] + 1
            elif jslex.is_punct(head, "[") and i + 1 in match:
                names = tuple(t.value for t in tokens[i + 2:match[i + 1]] if t.kind == "name")
                k = match[i + 1] + 1
            else:
                continue
            while k < end and not jslex.is_punct(tokens[k], "=", ";"):        # const x: Type = ...
                k = match[k] + 1 if (tokens[k].kind == "punct" and tokens[k].value in jslex.OPEN and k in match) \
                    else k + 1
            if k >= end or not jslex.is_punct(tokens[k], "="):
                continue
        elif i + 1 < end and jslex.is_punct(tokens[i + 1], "=") and i > start \
                and not jslex.is_punct(tokens[i - 1], ".", "?.", ",", "(") \
                and tokens[i - 1].value not in ("const", "let", "var"):
            names, k = (token.value,), i + 1            # outputText = rawOutput.text
        else:
            continue
        stop = min(jslex.scan_to_comma(tokens, k + 1, end), events.statement_end(tokens, match, k + 1), end)
        for name in names:
            given.setdefault(name, []).append((k + 1, stop))
    answer = set()
    grown = True
    while grown:
        grown = False
        for name, spans in given.items():
            if name in answer:
                continue
            read = [reads(a, b) for a, b in spans]
            known = answer | {name}
            if any(read[n] or any(word in answer for word in _js_free_names(tokens, a, b))
                   for n, (a, b) in enumerate(spans)) and all(
                    read[n] or _js_from_answer(tokens, match, a, b, known) for n, (a, b) in enumerate(spans)):
                answer.add(name)
                grown = True
    return answer


def _js_reads_another_service(tokens, match, a, b, ctx=None, rel=None):
    """True when tokens[a:b] call fetch() with no method or GET, axios.get(), or a Stripe retrieve, list or search;
    and, in a file of the project (rel) that imports the library, a read of the App Store Server API client
    (getAllSubscriptionStatuses, getTransactionInfo) or google-auth-library's client.request({ url }) with no method
    or GET, its TypeScript type arguments aside (getClient().request<Purchase>({ url }))."""
    modules = {module for module, _name in routedata._js_imports(ctx, rel).values()} if ctx is not None else set()
    for k in range(a, b - 1):
        token = tokens[k]
        if token.kind != "name":
            continue
        if token.value == "request" and modules & _GOOGLE_AUTH_LIBRARIES and k > a \
                and jslex.is_punct(tokens[k - 1], ".", "?."):
            opener = k + 1
            if jslex.is_punct(tokens[opener], "<"):
                opener = jslex.type_arguments_end(tokens, opener, b) or opener
            if opener < b and jslex.is_punct(tokens[opener], "(") and opener in match:
                args = jslex.split_args(tokens, opener)
                members = _js_members(tokens, match, *args[0]) if len(args) == 1 else None
                methods = [span for key, span in members or () if key == "method"]
                if members is not None and None not in dict(members) and any(key == "url" for key, _s in members) \
                        and (not methods or (methods[0] is not None and methods[0][1] - methods[0][0] == 1
                                             and tokens[methods[0][0]].kind == "str"
                                             and tokens[methods[0][0]].value.upper() == "GET")):
                    return True
            continue
        if not jslex.is_punct(tokens[k + 1], "("):
            continue
        if token.value in _APPLE_READS and _APPLE_LIBRARY in modules and k > a \
                and jslex.is_punct(tokens[k - 1], ".", "?."):
            return True
        before = tokens[k - 1] if k > a else None
        dotted = before is not None and jslex.is_punct(before, ".", "?.")
        if token.value == "fetch" and (not dotted or tokens[k - 2].value in ("window", "globalThis")):
            args = jslex.split_args(tokens, k + 1)
            if len(args) == 1:
                return True
            if len(args) == 2:
                members = _js_members(tokens, match, *args[1])
                methods = [span for key, span in members or () if key == "method"]
                if members is not None and None not in dict(members) and (not methods or (
                        methods[0] is not None and methods[0][1] - methods[0][0] == 1
                        and tokens[methods[0][0]].kind == "str" and tokens[methods[0][0]].value.upper() == "GET")):
                    return True
        elif dotted and token.value == "get" and tokens[k - 2].value == "axios":
            return True
        elif dotted and token.value in _STRIPE_READS:
            j = k - 2
            while j >= a and tokens[j].kind == "name":
                if "stripe" in tokens[j].value.lower():
                    return True
                if j - 1 < a or not jslex.is_punct(tokens[j - 1], ".", "?."):
                    break
                j -= 2
    return False


def _js_free_names(tokens, a, b):
    """The names tokens[a:b] read: not a member after . or ?., not an object key."""
    names = []
    for k in range(a, b):
        token = tokens[k]
        if token.kind != "name":
            continue
        if k > 0 and jslex.is_punct(tokens[k - 1], ".", "?."):
            continue
        if k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], ":") and k > 0 and jslex.is_punct(
                tokens[k - 1], "{", ","):
            continue
        names.append(token.value)
    return names


def _js_under_answer(tokens, match, top, at, answer):
    """True when tokens[at] runs only in the block of an if (or its else) whose condition reads the answer, or in
    the one statement of such an if written without braces (`if (!state) return deactivate();`)."""
    if _js_braceless_if(tokens, match, top, at, answer):
        return True
    k = at
    while True:
        opener = events.enclosing(tokens, match, k)
        if opener is None or opener <= top:
            return False
        if jslex.is_punct(tokens[opener], "{"):
            j = opener - 1
            if j >= 1 and tokens[j].value == "else" and jslex.is_punct(tokens[j - 1], "}") and j - 1 in match:
                j = match[j - 1] - 1        # } else {: the condition of the if before
            if j >= 0 and jslex.is_punct(tokens[j], ")") and j in match and match[j] >= 1 \
                    and tokens[match[j] - 1].value == "if":
                if any(name in answer for name in _js_free_names(tokens, match[j] + 1, j)):
                    return True
        k = opener


def _js_braceless_if(tokens, match, top, at, answer):
    """True when tokens[at] is in the one statement an if without braces holds, and the if's condition reads the
    answer: `if (!state) return hint ? null : deactivate();`."""
    opener = events.enclosing(tokens, match, at)
    while opener is not None and opener > top and not jslex.is_punct(tokens[opener], "{"):
        opener = events.enclosing(tokens, match, opener)
    if opener is None or opener < top or opener not in match:
        return False
    k, hi = opener + 1, match[opener]
    while k < hi:
        end = routedata.js_statement_end(tokens, match, k, hi)
        if k <= at < end:
            if tokens[k].value == "if" and k + 1 < hi and jslex.is_punct(tokens[k + 1], "(") and k + 1 in match:
                close = match[k + 1]
                return close < at and not jslex.is_punct(tokens[close + 1], "{") \
                    and any(name in answer for name in _js_free_names(tokens, k + 2, close))
            return False
        k = end
    return False


def _js_written_values(ctx, tokens, match, item):
    """[(start, end)] of each value the update writes, or [] when they cannot all be told: a computed key, a method,
    a spread or an object held in a name that _js_written_members cannot read. A shorthand's value is its name
    ({ active })."""
    k = item.at + 1
    if k >= len(tokens) or not jslex.is_punct(tokens[k], "(") or k not in match:
        return []
    args = jslex.split_args(tokens, k)
    if len(args) != 1:
        return []

    def written(span):
        return _js_written_members(ctx, item.file, tokens, match, span, item.at)
    members = written(args[0])
    if members is None:
        return []
    if item.what.startswith("a Supabase"):
        return [span for _key, span in members]
    parts = dict(members)
    names = ("create", "update") if item.what.startswith("a Prisma upsert") else ("data",)
    if any(parts.get(name) is None for name in names):
        return []
    where = parts.get("where")
    looked_up = {}
    if where is not None:
        for key, span in _js_members(tokens, match, *where) or ():
            if key is not None and span is not None:
                looked_up[key] = tuple(token.value for token in tokens[span[0]:span[1]])
    values = []
    for name in names:
        found = written(parts[name])
        if found is None:
            return []
        for key, span in found:
            if name == "create" and looked_up.get(key) == tuple(token.value for token in tokens[span[0]:span[1]]):
                continue        # the key the row is looked up by
            values.append(span)
    return values


# How many names deep an object an update writes may be held (_js_written_members): update: data, where const data =
# { ...base, ... }.
_JS_HELD_DEPTH = 2


def _js_written_members(ctx, rel, tokens, match, span, before, depth=0):
    """[(key, (start, end))] of what the object at tokens[span] writes, else None when it cannot be told. A shorthand
    is its name ({ active }). An object held in a name is read where the function or the file declares it (`update:
    subscriptionData`, `...subscriptionData`), when the name is given nothing else and goes unused between there and
    the update at tokens[before]. A spread of a const object of fixed values (_js_fixed_object) writes nothing a
    request could choose and adds no member. A computed key, a method or any other spread gives None."""
    a, b = routedata._js_strip(tokens, match, *span)
    if b - a == 1 and tokens[a].kind == "name":
        held = _js_held_object(tokens, match, a, before) if depth < _JS_HELD_DEPTH else None
        return None if held is None else _js_written_members(ctx, rel, tokens, match, held, before, depth + 1)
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
            members.append((token.value, (k, k + 1)))
        elif jslex.is_punct(token, "...") and k + 2 == stop and tokens[k + 1].kind == "name":
            if not _js_fixed_object(ctx, rel, tokens[k + 1].value, k + 1):
                spread = _js_written_members(ctx, rel, tokens, match, (k + 1, stop), before, depth)
                if spread is None:
                    return None
                members.extend(spread)
        elif stop > k:
            return None
        k = stop + 1
    return members


def _js_bound_by(tokens, start, name):
    """const, let or var when the value at tokens[start] is what `const name = ` (maybe with a type, `const name: T
    = `) gives name, else None: a destructuring does not count."""
    if start < 2 or not jslex.is_punct(tokens[start - 1], "="):
        return None
    for j in range(start - 2, max(0, start - 60) - 1, -1):
        token = tokens[j]
        if token.kind == "name" and token.value in ("const", "let", "var"):
            following = tokens[j + 1]
            return token.value if following.kind == "name" and following.value == name else None
        if jslex.is_punct(token, ";", "{", "}"):
            return None
    return None


def _js_held_object(tokens, match, at, before):
    """(start, end) of the object literal the name at tokens[at] holds: the nearest `const|let|var name = { ... }`
    before it whose block holds it (a declaration of the same name in an earlier, closed block is another name), the
    name used nowhere between that declaration and tokens[before] (a member set on it, a call given it). Else None."""
    name = tokens[at].value
    for j in range(at - 1, 0, -1):
        token = tokens[j]
        if not (token.kind == "name" and token.value in ("const", "let", "var") and tokens[j + 1].kind == "name"
                and tokens[j + 1].value == name):
            continue
        opener = events.enclosing(tokens, match, j)
        while opener is not None and not jslex.is_punct(tokens[opener], "{"):
            opener = events.enclosing(tokens, match, opener)
        if opener is not None and not opener < at < match.get(opener, -1):
            continue
        eq = j + 2
        while eq < at and not jslex.is_punct(tokens[eq], "=", ";"):     # past a type: const data: Data = {...}
            eq = match[eq] + 1 if tokens[eq].kind == "punct" and tokens[eq].value in jslex.OPEN and eq in match \
                else eq + 1
        if eq + 1 >= at or not jslex.is_punct(tokens[eq], "=") or not jslex.is_punct(tokens[eq + 1], "{") \
                or eq + 1 not in match:
            return None
        a, b = eq + 1, match[eq + 1] + 1
        if b > before:
            return None
        for k in range(b, before):
            other = tokens[k]
            if other.kind == "name" and other.value == name and not jslex.is_punct(tokens[k - 1], ".", "?."):
                return None
        return a, b
    return None


def _js_fixed_object(ctx, rel, name, at):
    """True when the name at tokens[at] of rel is a const object literal, declared in rel or imported from the
    project, whose every member is a fixed value: null, undefined, a boolean, a number, a plain string, or a member of
    something its file imports (Prisma.DbNull, an enum's member): export const storeReset = { productId: null }."""
    found = routedata._js_declared_value(ctx, rel, name, at)
    if found is None:
        return False
    file, span = found
    tokens = ctx.tokens(file)
    match = events.pairs(tokens)
    if _js_bound_by(tokens, span[0], name) != "const":
        return False
    members = _js_members(tokens, match, *span)
    if not members:
        return False
    imports = routedata._js_imports(ctx, file)
    for key, value in members:
        if key is None or value is None:
            return False
        a, b = routedata._js_strip(tokens, match, *value)
        if routedata._js_nothing(tokens, match, a, b):
            continue
        chain = b - a >= 3 and (b - a) % 2 == 1 and tokens[a].value in imports and all(
            jslex.is_punct(tokens[j], ".") if (j - a) % 2 else tokens[j].kind == "name" for j in range(a, b))
        if not chain:
            return False
    return True


def _js_from_answer(tokens, match, a, b, answer):
    """True when the value at tokens[a:b] reads nothing but the answer: its names are the answer's, literals and what
    builds a value from them (new Date(...), String(...), typeof), or a function called on those
    (cleanJsonString(outputText)). A TypeScript cast around it is no part of it ("APPLE" as const, x as unknown as T)."""
    a, b = routedata._js_strip(tokens, match, a, b)
    for k in range(a, b):
        token = tokens[k]
        if token.kind != "name" or token.value in answer or token.value in _JS_VALUE_WORDS:
            continue
        if k > 0 and jslex.is_punct(tokens[k - 1], ".", "?."):
            continue
        if k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], ":") and k > 0 and jslex.is_punct(
                tokens[k - 1], "{", ","):
            continue
        if k + 1 < b and jslex.is_punct(tokens[k + 1], "("):
            continue        # a call: its arguments are read like the rest
        return False
    return True


_JS_CREATES = ("a Supabase insert on ", "a Supabase upsert on ", "a Prisma create on ", "a Prisma upsert on ")
# What the request hands a route: a value built from one of these is the caller's to choose.
_REQUEST_NAMES = frozenset(("req", "request", "body", "query", "params", "searchParams", "formData", "headers",
                            "cookies", "url", "input", "args"))
_LOOKUPS = frozenset(("findUnique", "findFirst", "findUniqueOrThrow", "findFirstOrThrow"))


def _creates_if_missing(ctx, item):
    """True when a create only makes a row that is missing, with nothing the request chose: a GET that opens it
    early makes what the app would make anyway, as resolveAppUser(session.githubId) does for the caller's own users
    row. One of:

    - a Supabase, Prisma or Drizzle lookup on the same table, by a key, then an if that leaves the function when it
      found a row (`if (existing) return existing;`), or an if that holds only when it found none and holds the
      create (`if (!existing) { ... }`), the create writing that key with the same value (a Drizzle lookup is
      `select().from(table).where(eq(table.column, value))` or `query.table.findFirst`);
    - a Prisma upsert whose update is empty (`update: {}`), which changes nothing in a row that exists;
    - a Supabase upsert with `ignoreDuplicates: true`, or a Drizzle insert with `.onConflictDoNothing()`, which leaves
      a row that exists alone.

    No value it writes, and no key the lookup uses, may come from the request (req, body, query, params,
    searchParams and the like), in the function or through a name declared from one before it, nor from a parameter
    the calls on the way from the route hand what the request sent (_js_request_params): a helper given `req` that
    passes on only the session's user may still make the row. The signed-in user a session call gives is the
    caller's own (_js_signed_in_user), though the call is handed the request's headers. A follow or a like made only
    when missing, from an id the request names, stays a change."""
    if item.file.endswith(".py") or not isinstance(item.at, int) or not (
            item.what.startswith(_JS_CREATES) or item.what == "a Drizzle insert"):
        return False
    tokens = ctx.tokens(item.file)
    match = events.pairs(tokens)
    k = item.at + 1
    if k >= len(tokens) or not jslex.is_punct(tokens[k], "(") or k not in match:
        return False
    args = jslex.split_args(tokens, k)
    if not args:
        return False
    enclosing = routedata._js_enclosing(ctx, item.file, item.at)
    if not enclosing:
        return False
    span = enclosing[0][1]
    lookup = _js_lookup
    if item.what == "a Drizzle insert":
        found = _js_drizzle_values(tokens, match, item.at)
        if found is None:
            return False
        model, members, idempotent = found
        written, keyed, lookup = [s for _key, s in members], dict(members), _js_drizzle_lookup
        first = None
    else:
        model = item.what.split(" on ", 1)[1]
        first = _js_members(tokens, match, *args[0], shorthand=True)
        if first is None or None in dict(first):
            return False
    if first is None:
        pass
    elif item.what.startswith("a Supabase"):
        written = [s for _key, s in first]
        options = dict(_js_members(tokens, match, *args[1]) or ()) if len(args) > 1 else {}
        idempotent = item.what.startswith("a Supabase upsert") and options.get("ignoreDuplicates") is not None and \
            tuple(tok.value for tok in tokens[options["ignoreDuplicates"][0]:options["ignoreDuplicates"][1]]) == ("true",)
        keyed = dict(first)
    else:
        parts = dict(first)
        if item.what.startswith("a Prisma upsert"):
            create, update = parts.get("create"), parts.get("update")
            if create is None or update is None:
                return False
            members = _js_members(tokens, match, *create, shorthand=True)
            update_members = _js_members(tokens, match, *update)
            idempotent = update_members == []
        else:
            if parts.get("data") is None:
                return False
            members = _js_members(tokens, match, *parts["data"], shorthand=True)
            idempotent = False
        if members is None or None in dict(members):
            return False
        written = [s for _key, s in members]
        keyed = dict(members)
    if any(s is None for s in written):
        return False
    if not idempotent and not _js_found_then_left(tokens, match, span, item.at, model, keyed, lookup):
        return False
    carried = _js_request_params(ctx, item)
    if carried is None:
        return False
    lookups = _js_lookup_values(tokens, match, span, item.at, model, lookup)
    spans = written + lookups
    return all(_js_not_from_request(tokens, match, span, item.at, a, b, carried=carried) for a, b in spans)


def _js_request_params(ctx, item):
    """The parameters of the function holding a change that carry what the request sent, down the calls on the way
    from the route (item.trail, the route's own call first): a parameter carries it when the call reaching it hands it
    a value read from the request (_js_not_from_request) or from such a parameter of its own, by position, a rest
    parameter taking what is left. None when a call on the way cannot be read, or hands the request to a function
    whose parameters cannot be told (`import verify from` a function of another name, `x => ...`), or when what comes
    next runs in a function inside the one called (NextAuth's signIn callback in getAuthOptions(req, res))."""
    carried = frozenset()
    steps = list(item.trail)
    for index, (rel, site) in enumerate(steps):
        if rel.endswith(".py") or not isinstance(site, int):
            return None
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
        outer = routedata._js_enclosing(ctx, rel, site)
        if not outer or site + 1 >= len(tokens) or not jslex.is_punct(tokens[site + 1], "("):
            return None
        sent = [n for n, (a, b) in enumerate(jslex.split_args(tokens, site + 1))
                if not _js_not_from_request(tokens, match, outer[0][1], site, a, b, carried=carried)]
        if not sent:
            carried = frozenset()
            continue
        next_rel, next_site = steps[index + 1] if index + 1 < len(steps) else (item.file, item.at)
        if not isinstance(next_site, int):
            return None
        holding = routedata._js_enclosing(ctx, next_rel, next_site)
        if not holding or holding[0][0] != tokens[site].value:
            return None         # it runs in a function inside the one called (a callback another caller hands values)
        inner = ctx.tokens(next_rel)
        inner_match = events.pairs(inner)
        params = routedata._js_params(inner, inner_match, holding[0][1])
        if params is None or not jslex.is_punct(inner[params[0] - 1], "("):
            return None
        segments = jslex.split_args(inner, params[0] - 1, types=True)
        rest = bool(segments) and jslex.is_punct(inner[segments[-1][0]], "...")
        names = set()
        for n in sent:
            if n < len(segments) or rest:
                names |= routedata._js_names_in(inner, *segments[min(n, len(segments) - 1)])
        carried = frozenset(names)
    return carried


def _js_path_statements(tokens, match, span, site, lo=None, hi=None):
    """(start, end) of each statement before tokens[site] on every path to it: in the function, then in the try,
    block or branch that holds it, in turn."""
    found = []
    k, hi = (span[0] if lo is None else lo), (span[1] if hi is None else hi)
    while k < hi:
        end = routedata.js_statement_end(tokens, match, k, hi)
        if k <= site < end:
            for a, b in routedata._js_blocks(tokens, match, k, end):
                if a <= site < b:
                    return found + _js_path_statements(tokens, match, span, site, a, b)
            return found
        found.append((k, end))
        k = end
    return found


def _js_lookup(tokens, match, a, b, model):
    """{column: value tokens} for a lookup of `model` in tokens[a:b]: Supabase's .from("model")...eq("col", value),
    or Prisma's model.findUnique({ where: { col: value } }); None when there is none."""
    keys = None
    for k in range(a, b - 2):
        token = tokens[k]
        if token.value == "from" and jslex.is_punct(tokens[k + 1], "(") and tokens[k + 2].kind == "str" \
                and tokens[k + 2].value == model:
            keys = {}
            for j in range(k, b - 1):
                if tokens[j].value == "eq" and jslex.is_punct(tokens[j + 1], "(") and (j + 1) in match:
                    eq_args = jslex.split_args(tokens, j + 1)
                    if len(eq_args) == 2 and tokens[eq_args[0][0]].kind == "str":
                        keys[tokens[eq_args[0][0]].value] = eq_args[1]
            return keys
        if token.value in _LOOKUPS and k >= 2 and tokens[k - 2].value == model and jslex.is_punct(tokens[k + 1], "("):
            found = jslex.split_args(tokens, k + 1)
            members = dict(_js_members(tokens, match, *found[0]) or ()) if found else {}
            where = members.get("where")
            keys = {}
            for key, span in (_js_members(tokens, match, *where) or ()) if where else ():
                if key is not None:
                    keys[key] = span
            return keys
    return keys


def _js_found_then_left(tokens, match, span, site, model, written, lookup=None):
    """True when, before the create at tokens[site], a lookup of the same table names a row by a key the create
    writes with the same value, and either an if leaves the function when the lookup found one, or the create sits
    in the branch of an if that holds only when it found none (`if (!existing) { create }`)."""
    looked = []

    def same_key(keys):
        for column, value in keys.items():
            mine = written.get(column)
            if mine and tuple(t.value for t in tokens[mine[0]:mine[1]]) == \
                    tuple(t.value for t in tokens[value[0]:value[1]]):
                return True
        return False
    for k, end in _js_path_statements(tokens, match, span, site):
        token = tokens[k]
        if token.value in ("const", "let", "var") and k + 1 < end:
            head = tokens[k + 1]
            if head.kind == "name":
                names = {head.value}
            elif jslex.is_punct(head, "{") and (k + 1) in match:
                names = {local for _key, local in jslex.destructured(tokens, k + 1)}
            elif jslex.is_punct(head, "[") and (k + 1) in match:     # const [row] = await db.select()...
                names = {t.value for t in tokens[k + 2:match[k + 1]] if t.kind == "name"}
            else:
                continue
            keys = (lookup or _js_lookup)(tokens, match, k, end, model)
            if keys:
                looked.append((names, keys))
    for a, b in _js_branches_holding(tokens, match, span, site):
        if b - a == 2 and jslex.is_punct(tokens[a], "!") and tokens[a + 1].kind == "name":
            if any(tokens[a + 1].value in names and same_key(keys) for names, keys in looked):
                return True
    return _js_found_then_left_exit(tokens, match, span, site, model, written, lookup or _js_lookup)


def _js_branches_holding(tokens, match, span, site):
    """(start, end) of the condition of each if, within span, whose then-branch (a block) holds tokens[site]."""
    found, k = [], site
    while True:
        opener = events.enclosing(tokens, match, k)
        if opener is None or opener <= span[0]:
            return found
        if jslex.is_punct(tokens[opener], "{") and opener >= 2 and jslex.is_punct(tokens[opener - 1], ")") \
                and (opener - 1) in match and match[opener - 1] >= 1 and tokens[match[opener - 1] - 1].value == "if":
            found.append((match[opener - 1] + 1, opener - 1))
        k = opener


def _js_found_then_left_exit(tokens, match, span, site, model, written, lookup):
    looked = []
    for k, end in _js_path_statements(tokens, match, span, site):
        token = tokens[k]
        if token.value in ("const", "let", "var") and k + 1 < end:
            head = tokens[k + 1]
            if head.kind == "name":
                names = {head.value}
            elif jslex.is_punct(head, "{") and (k + 1) in match:
                names = {local for _key, local in jslex.destructured(tokens, k + 1)}
            elif jslex.is_punct(head, "[") and (k + 1) in match:
                names = {t.value for t in tokens[k + 2:match[k + 1]] if t.kind == "name"}
            else:
                continue
            keys = lookup(tokens, match, k, end, model)
            if keys:
                looked.append((names, keys))
        elif token.value == "if" and jslex.is_punct(tokens[k + 1], "(") and (k + 1) in match and looked:
            a, b = k + 2, match[k + 1]
            if routedata._js_exit(tokens, match, match[k + 1] + 1, span) not in ("return", "throw"):
                continue
            if jslex.is_punct(tokens[a], "!"):
                continue
            for names, keys in looked:
                if tokens[a].value in names:
                    for column, value in keys.items():
                        mine = written.get(column)
                        if mine and tuple(t.value for t in tokens[mine[0]:mine[1]]) == \
                                tuple(t.value for t in tokens[value[0]:value[1]]):
                            return True
    return False


def _js_drizzle_values(tokens, match, at):
    """(table, members, idempotent) of a Drizzle insert at tokens[at]: `db.insert(table).values({ ... })`, the table a
    name (or schema.name), one object of values, and idempotent when `.onConflictDoNothing()` follows, which leaves a
    row that exists alone. None for any other shape (an array of rows, values from a spread)."""
    table = jslex.split_args(tokens, at + 1)
    if len(table) != 1 or tokens[table[0][1] - 1].kind != "name":
        return None
    name = tokens[table[0][1] - 1].value
    after = match[at + 1] + 1
    if after + 2 >= len(tokens) or not jslex.is_punct(tokens[after], ".") or tokens[after + 1].value != "values" \
            or not jslex.is_punct(tokens[after + 2], "(") or (after + 2) not in match:
        return None
    given = jslex.split_args(tokens, after + 2)
    members = _js_members(tokens, match, *given[0], shorthand=True) if len(given) == 1 else None
    if not members or None in dict(members) or any(span is None for _key, span in members):
        return None
    k = match[after + 2] + 1
    idempotent = False
    while k + 2 < len(tokens) and jslex.is_punct(tokens[k], ".") and tokens[k + 1].kind == "name" \
            and jslex.is_punct(tokens[k + 2], "(") and (k + 2) in match:
        idempotent = idempotent or tokens[k + 1].value == "onConflictDoNothing"
        k = match[k + 2] + 1
    return name, members, idempotent


def _js_drizzle_lookup(tokens, match, a, b, table):
    """{column: value tokens} for a Drizzle read of `table` in tokens[a:b], by each eq(table.column, value) it holds:
    `db.select().from(table).where(...)`, or `db.query.table.findFirst({ where: ... })`; None when there is none."""
    read = any(tokens[k].value == "from" and jslex.is_punct(tokens[k + 1], "(") and k + 2 < b
               and tokens[k + 2].value == table and jslex.is_punct(tokens[k + 3], ")")
               or (tokens[k].value == "query" and jslex.is_punct(tokens[k + 1], ".") and tokens[k + 2].value == table)
               for k in range(a, b - 3))
    if not read:
        return None
    keys = {}
    for k in range(a, b - 1):
        if tokens[k].value == "eq" and jslex.is_punct(tokens[k + 1], "(") and (k + 1) in match:
            args = jslex.split_args(tokens, k + 1)
            if len(args) == 2 and args[0][1] - args[0][0] == 3 and tokens[args[0][0]].value == table \
                    and jslex.is_punct(tokens[args[0][0] + 1], "."):
                keys[tokens[args[0][0] + 2].value] = args[1]
    return keys


def _js_lookup_values(tokens, match, span, site, model, lookup=None):
    values = []
    for k, end in _js_path_statements(tokens, match, span, site):
        keys = (lookup or _js_lookup)(tokens, match, k, end, model)
        if keys:
            values += [value for value in keys.values() if value is not None]
    return values


def _js_not_from_request(tokens, match, span, before, a, b, depth=0, carried=frozenset()):
    """True when the value at tokens[a:b] reads nothing the request carries: no name such as req, body or
    searchParams, none of the names carried (parameters handed what the request sent, _js_request_params), and no
    name declared from one earlier in the function (followed two levels). The signed-in user a session call gives
    (`await auth.api.getSession({ headers: req.headers })`, `await getUser(req)`) is the caller's own, not a value
    the request chose."""
    if _js_signed_in_user(tokens, a, b):
        return True
    for name in _js_free_names(tokens, a, b):
        if name in _REQUEST_NAMES or name in carried:
            return False
        if depth < 2:
            declared = _js_declared_before(tokens, match, span, name, before)
            if declared and not _js_not_from_request(tokens, match, span, before, *declared, depth=depth + 1,
                                                     carried=carried):
                return False
    return True


def _js_signed_in_user(tokens, a, b):
    """True when tokens[a:b] is a call that establishes the signed-in user (routedata.is_user_call), awaited or not:
    the first call of the expression, reached by a chain of names (auth.api.getSession(...))."""
    k = a + 1 if a < b and tokens[a].value == "await" else a
    while k + 1 < b and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], ".", "?."):
        k += 2
    return k + 1 < b and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "(") \
        and routedata.is_user_call(tokens[k].value)


def _js_declared_before(tokens, match, span, name, before):
    """(start, end) of the value a name is declared with in the function before tokens[before]: const x = ..., or a
    destructuring that names it (const { x } = await req.json()), else None."""
    for k in range(span[0], min(before, span[1])):
        if tokens[k].value not in ("const", "let", "var") or tokens[k].kind != "name" or k + 1 >= before:
            continue
        head = tokens[k + 1]
        if head.kind == "name":
            names, after = {head.value}, k + 2
        elif jslex.is_punct(head, "{", "[") and (k + 1) in match:
            names = {t.value for t in tokens[k + 2:match[k + 1]] if t.kind == "name"}
            after = match[k + 1] + 1
        else:
            continue
        if name not in names:
            continue
        while after < before and not jslex.is_punct(tokens[after], "=", ";"):
            after += 1
        if after < before and jslex.is_punct(tokens[after], "="):
            return after + 1, routedata._js_statement_end(tokens, match, after + 1, span[1])
    return None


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
