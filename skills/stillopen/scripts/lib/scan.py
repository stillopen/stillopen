"""The live scan: the project's routes asked at the running app, as an attacker would.

P-04, the bundle the site hands to every browser, lives in lib.scan_bundle; P-02 and P-03,
the Supabase project's public auth settings and the tables anyone can read, in
lib.scan_supabase; P-06, cross-origin access and security headers, in lib.scan_headers;
P-08, DNS and TLS, in lib.scan_dns; and P-09, open redirects, in lib.scan_redirects.

A Scan holds the targets (the site, and the API when it runs apart), the test accounts
from the environment, the routes from the code (lib.scan_routes) and one request budget
for the whole run. A route is its target, method and path: with an API apart, a Next.js
route and a FastAPI route at one path are two routes, each asked on its own host. Each
answer is kept once per run (ask), keyed by the client's origin and base path, the method,
the path with its query, and the account, so two origins never share an answer. plan() says what each probe would send before anything is sent;
run() sends it and gives one probe fragment. The probes are in PROBES, in the order they
run; each takes the Scan and gives check results (lib.finding.result).

P-05 asks every route that serves a signed-in user with nobody signed in. Many routes
read the user only to personalise, so an answer with data is compared with what a test
account gets from the same route: the same answer, or less of it, is a route that serves
everyone (not a finding); fields only the visitor got, or the same fields with other
values, are a finding of AUTH-008. The visitor is asked twice first: a field whose value
differs between the two visitor answers (lists compared whatever their order) is volatile (a
quote, a counter) and is never evidence, unless it holds the account's own user id or email. A
difference is an observation, not proof: the finding is seen live (observed_live), of medium
confidence at most. It is confirmed live, of high confidence, only when the visitor got data
that identifies the account: its email, or its token's subject (8 characters or more, or
shaped like a uuid), as a string equal in full; a constant both got (ok: true, page: 1)
proves nothing. With no test account there is nothing to compare, and an answer with data is
seen live, of medium confidence. An admin route that answers a visitor is critical whatever
it holds, and seen live unless the answer names the account.

P-11 asks the same routes as the free account and as the paid one. Fields only the paid
account got are gated on the server, as they should be. Fields both got with the same
value are listed as leads (in the fragment's meta) for the PW-001 reasoning check, which
knows from the client code what is sold as paid; merge.py marks a PW-001 finding confirmed
live when a lead covers its file and names its field. A per-id route whose list route
refuses the free account is asked with ids from the paid account's list: answering the
free account there is a finding of PW-004, confirmed live.

P-12 asks each per-id route for the first account's own records (ids from the route's list
route, from keys such as subscription_id in that account's other answers, or from --param)
as the first account and then as the second. The second account getting the record is a
finding of PW-011, confirmed live; a refusal is the fix working. A record counts as the first
account's own only with evidence of it (p12_evidence): its answer names the account's own
user id (its token's sub, or the access token's in a Supabase session cookie) or email in an
owner field (user_id, owner, uid, created_by, customer and the like, any case, up to five levels
down, lists included) or as the id of a user, owner, account or profile object, the route's
code reads a table with an owner column (as PW-011's analysis reads it), or the list route it
came from filters by the user. Without it the route is listed as shared data, not judged: a
catalogue every signed-in user may see is not another account's record. An answer whose keys
are only status words with plain values ({reason, unavailable}) is never judged. Before the
second account is asked, the route is asked signed out: a visitor getting the same record makes
it public by design, listed as public data, not judged.

A per-id route with a list route takes its ids from the list, even when --param names one,
so one --param can fill the routes that have no list.

The scan asks only the GET routes where no route-specific write was found (lib.routedata.safety):
every call in the code specific to the route was followed into the project or matched a known
library call of known effect. A route whose code changes data on a GET is never asked: the scan
promises to read only, and asking it would make the change (APP-003 reports it from the code). A
route with a call that could not be followed or classified (a package's function not on the known
list, a call through a variable, the depth limit) is not asked either, unless the user names it
(--route PATH with --allow-unresolved, `allow_unresolved`) after reviewing its code. Code every
request runs (routedata.app_wide) does not block routes: the plan lists it with what it writes.
This is a precaution, not a proof: what the analysis cannot see or place (packages, the
framework, other services, dynamic dispatch) is not read.
Each probe that would have asked such a route (P-05, P-06, P-07, P-09, P-11, P-12) lists it in
its plan and its result as "not asked", with why; the plan counts the three states and names
each unresolved route with what stopped the analysis, and the fragment's meta keeps the routes
in each state (`routes`, kept in the merged report as run.scan.routes). The rule is enforced in one place,
the HTTP client (probing.Client.refuse): no probe can send a request to such a route, nor to a
route whose handler of every method changes data or cannot be followed, even when it asks a
path of its own (P-04's entry page and fixed paths, P-06's entry page, P-08's pages, P-10's
previews); a probe that needed one says so and could not check. A refusal is no stop (stage 5e,
decision 1): a probe that walks routes skips the route it was refused, lists it as not asked
with the client's reason and goes on, and its result says how many it skipped (Scan.skip); the
fragment's meta lists them as `refused`, and counts them out of `asked`.

A route that reads whose path a refused route's pattern also fits (stage 5e, decision 2) is
asked only when the framework's own precedence shows its handler answers first
(lib.scan_routes.shadow): then the client asks its paths. Otherwise it is not asked, and the
plan names the route that may answer it ("it may be answered by GET /docs/{doc_id}, whose
pattern also fits"); the plan counts it apart, and the fragment's meta lists it as `shadowed`.
"""
import base64
import json
import re
import time
from urllib.parse import unquote, urlsplit

from checks import pw_011
from lib import (activity, finding, handlers, probing, redact, routedata, scan_bundle, scan_dns, scan_headers,
                 scan_limits, scan_previews, scan_redirects, scan_routes, scan_supabase, trace)

LIST_ITEMS = 20     # list items compared, from the start
DEPTH = 6           # levels of nesting compared
EMPTY = ("null", "false", '""', "[]", "{}")
_INDEX = re.compile(r"\[\d+\]")
_RECORD_KEYS = ("id", "uuid", "user_id", "owner", "owner_id")
REFUSED = (401, 402, 403, 404)
_VOLATILE = re.compile(r"(?:^|_)(?:at|time|timestamp|date|ts|now|nonce|etag|expires?|updated|created|"
                       r"request_?id|trace_?id)$", re.I)


def clean(text):
    """Text from the target as it may be written: a lone surrogate, a control character or a direction
    override becomes '?'."""
    return _UNSAFE_TEXT.sub("?", str(text).encode("utf-8", "replace").decode("utf-8"))


_UNSAFE_TEXT = re.compile("[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def json_keys(value, limit=12):
    """The keys an answer holds, never its values: 'forecast, plan, user' or '3 items of id, title'."""
    if isinstance(value, dict):
        keys = sorted(clean(key) for key in value)
        return ", ".join(keys[:limit]) + (", ..." if len(keys) > limit else "")
    if isinstance(value, list):
        inner = value[0] if value and isinstance(value[0], dict) else None
        return "%d item%s%s" % (len(value), "" if len(value) == 1 else "s",
                                " of " + json_keys(inner, limit) if inner else "")
    return type(value).__name__


def holds_data(value):
    """True for a JSON answer with something in it: a value under a key that is not about an error or a
    status ({"data": null, "errors": [...]} holds nothing), or a list with something in it."""
    quiet = ("error", "errors", "detail", "message", "ok", "status", "code", "success", "error_description")
    if isinstance(value, list):
        return any(item not in (None, "", [], {}, False) for item in value)
    if isinstance(value, dict):
        return any(str(key).lower() not in quiet and item not in (None, "", [], {}, False, 0)
                   for key, item in value.items())
    return False


def leaves(value, prefix="", depth=0):
    """{path: value as canonical JSON} for every leaf of an answer: 'reports[0].title'. Lists are
    read to their first LIST_ITEMS items and nesting to DEPTH levels; below that a value is one leaf."""
    out = {}
    if depth < DEPTH and isinstance(value, dict) and value:
        for key in sorted(value):
            name = clean(key)
            out.update(leaves(value[key], "%s.%s" % (prefix, name) if prefix else name, depth + 1))
    elif depth < DEPTH and isinstance(value, list) and value:
        for index, item in enumerate(value[:LIST_ITEMS]):
            out.update(leaves(item, "%s[%d]" % (prefix, index), depth + 1))
    else:
        out[prefix or "$"] = json.dumps(value, sort_keys=True)
    return out


def shape(path):
    """A leaf path with its list positions dropped: 'reports[3].title' -> 'reports[].title'."""
    return _INDEX.sub("[]", path)


def volatile(path):
    """True for a field that differs between two requests by nature: a time, a request id, a duration.
    camelCase names count as their snake_case form (generatedAt, serverTime)."""
    last = re.split(r"[.\[\]]+", path.strip("[]."))[-1] if path else ""
    last = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", last).lower()
    return bool(_VOLATILE.search(last) or _VOLATILE_MORE.search(last))


_VOLATILE_MORE = re.compile(r"(?:^|_)(?:fetched|generated|refreshed|rendered|served|elapsed|duration|latency|"
                            r"took|uptime)(?:_ms|_at)?$")


def empty(value):
    """True for a leaf that holds nothing: null, false, "", [], {} or 0."""
    return value in EMPTY or value in ("0", "0.0")


def compare(visitor, account, unsteady=()):
    """(extra, differ): the leaf paths of `visitor` that `account` has no field for, and the ones
    both have with other values or that the visitor got more list items of (times and request ids
    aside, and the shapes in `unsteady`, which changed between two answers to the same visitor). A
    leaf the visitor got empty (null, false, "", [], {} or 0) holds nothing and is left out. Paths
    only, never values."""
    mine = {path: value for path, value in leaves(visitor).items()
            if not empty(value) and shape(path) not in unsteady}
    theirs = leaves(account)
    shapes = {shape(path) for path in theirs}
    extra = sorted({shape(path) for path in mine if shape(path) not in shapes})
    differ = sorted({shape(path) for path, value in mine.items()
                     if shape(path) in shapes and theirs.get(path) != value and not volatile(path)})
    return extra, differ


def canonical(value):
    """An answer with every list sorted, so two answers that hold the same items in another order are equal."""
    if isinstance(value, dict):
        return {key: canonical(item) for key, item in value.items()}
    if isinstance(value, list):
        return sorted((canonical(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
    return value


def unsteady(first, second):
    """The leaf shapes whose values differ between two answers to the same request, or that only one holds, their
    lists compared whatever their order: volatile by observation (a random quote, a counter), so never evidence."""
    one, two = leaves(canonical(first)), leaves(canonical(second))
    return {shape(path) for path in set(one) | set(two) if one.get(path) != two.get(path)}


_UUID_LIKE = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")


def _names_account(raw, subject, email):
    """True when a value is the account's own: its email, or its token's subject (a string of 8 characters or more,
    or one shaped like a uuid, so a short or numeric subject is never matched by any number), equal in full."""
    if not isinstance(raw, str) or not raw:
        return False
    if email and raw.lower() == email:
        return True
    return bool(subject) and raw == subject and (len(subject) >= 8 or bool(_UUID_LIKE.match(subject)))


def tied_to(body, account):
    """Where an answer holds the account's own user id or email (from its token), as 'members[0].email', or None:
    data tied to the account. Only account-identifying data counts: a constant (ok: true, page: 1) never does."""
    subject, email = identity(account)
    for path, value in leaves(body).items():
        if _names_account(json.loads(value), subject, email):
            return path
    return None


def own_shapes(body, account):
    """The leaf shapes of an answer that hold the account's own user id or email: never volatile."""
    subject, email = identity(account)
    return {shape(path) for path, value in leaves(body).items() if _names_account(json.loads(value), subject, email)}


def last_key(path):
    """The field a leaf path ends in: 'reports[].title' -> 'title'."""
    return re.split(r"[.\[\]]+", path.strip("[]."))[-1] if path.strip("[].") else ""


def plan_fields(free_body, paid_body):
    """(same, paid_only): the fields both accounts got with the same value, and the ones only the
    paid account got. Empty values hold nothing; times and request ids are left out of `same`, as
    are the fields of two different records (a list item whose id differs)."""
    free = {path: value for path, value in leaves(free_body).items() if not empty(value)}
    paid = {path: value for path, value in leaves(paid_body).items() if not empty(value)}

    def record(leaves_, path):
        cut = max(path.rfind("."), path.rfind("["))
        prefix = path[:cut] if cut > 0 else ""
        return tuple(leaves_.get((prefix + "." if prefix else "") + key) for key in _RECORD_KEYS)

    same = sorted({shape(path) for path, value in free.items()
                   if paid.get(path) == value and not volatile(path) and record(free, path) == record(paid, path)})
    free_shapes = {shape(path) for path in free}
    paid_only = sorted({shape(path) for path in paid if shape(path) not in free_shapes})
    return same, paid_only


def list_ids(body, limit=3):
    """Up to `limit` record ids from a list answer: the id or uuid of each item of the list, or of
    the first list an object holds."""
    items = body if isinstance(body, list) else next(
        (body[key] for key in sorted(body) if isinstance(body[key], list)), []) if isinstance(body, dict) else []
    found = []
    for item in items:
        if not isinstance(item, dict):
            continue
        value = next((item[key] for key in ("id", "uuid") if key in item), None)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value) not in found:
            found.append(str(value))
        if len(found) == limit:
            break
    return found


def named_ids(body, name, limit=3):
    """Up to `limit` values of the keys called `name` (or its camelCase form) anywhere in an answer."""
    camel = re.sub(r"_([a-z])", lambda match: match.group(1).upper(), name)
    found = []
    for path, value in leaves(body).items():
        key = re.split(r"[.\[\]]+", path.strip("[]."))[-1] if path else ""
        if key in (name, camel):
            raw = json.loads(value)
            if isinstance(raw, (str, int)) and not isinstance(raw, bool) and str(raw) and str(raw) not in found:
                found.append(str(raw))
        if len(found) == limit:
            break
    return found


# The fields that say whose a record is (compared in small letters), the objects whose id says whose, how deep an
# answer is searched for them, and the keys of an answer that only says how a request went.
OWNER_KEYS = frozenset({name.lower() for name in pw_011.OWNER_COLUMNS} | {
    "user_id", "userid", "uid", "owner_id", "owner", "user", "account_id", "profile_id", "member_id", "created_by",
    "author_id", "customer", "customer_id", "user_email", "email"})
OWNER_OBJECTS = frozenset(("user", "owner", "account", "profile"))
OWNER_DEPTH = 5
STATUS_KEYS = frozenset(("reason", "unavailable", "error", "errors", "message", "detail", "status", "code", "ok",
                         "success", "error_description"))
_TOKEN_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{1,2048}\.eyJ[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{0,1024}")
# @supabase/ssr's session cookie, split into numbered parts when long.
_SESSION_COOKIE = re.compile(r"sb-[A-Za-z0-9_-]{1,64}-auth-token(?:\.([0-9]{1,2}))?")


def status_only(value):
    """True for an answer whose keys are all status words, each with a plain value ({"reason": ..., "unavailable":
    true}): nothing to judge. A record under such a key ({"message": {...}}) is judged."""
    return isinstance(value, dict) and bool(value) and all(
        str(key).lower() in STATUS_KEYS and not isinstance(item, (dict, list)) for key, item in value.items())


def judged_answer(value):
    """True for an answer P-12 judges: data (holds_data), or a record under a status word ({"message": {...}}, a
    direct message), never status words alone."""
    if status_only(value):
        return False
    return holds_data(value) or (isinstance(value, dict) and any(
        isinstance(item, (dict, list)) and item for item in value.values()))


def _session_token(text):
    """The access token of a Supabase session cookie's value (JSON, URL-encoded or written as base64- and the JSON
    in base64url; an older helper's [access_token, refresh_token, ...] too), or None."""
    text = unquote(text.strip().strip('"'))
    if text.startswith("base64-"):
        raw = text[len("base64-"):]
        try:
            text = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
        except ValueError:
            return None
    try:
        session = json.loads(text)
    except ValueError:
        return None
    if isinstance(session, list) and session:
        session = {"access_token": session[0]}
    token = session.get("access_token") if isinstance(session, dict) else None
    return token if isinstance(token, str) else None


def session_tokens(account):
    """The access tokens in an account's Supabase session cookies (sb-<ref>-auth-token, its parts .0, .1 ... joined in
    order)."""
    found = []
    for name, value in account.headers.items():
        if str(name).lower() != "cookie":
            continue
        cookies = {}
        for piece in str(value).split(";"):
            key, _equals, text = piece.strip().partition("=")
            match = _SESSION_COOKIE.fullmatch(key)
            if match:
                base = key if match.group(1) is None else key[:key.rindex(".")]
                cookies.setdefault(base, {})[int(match.group(1) or 0)] = text
        for base in sorted(cookies):
            parts = cookies[base]
            token = _session_token("".join(parts[index] for index in sorted(parts)))
            if token:
                found.append(token)
    return found


def identity(account):
    """(subject, email) an account's token names (a JWT in its headers, or the access token of its Supabase session
    cookie), each None when it names none. Read in memory only, as the headers are."""
    tokens = [match.group(0) for value in account.headers.values() for match in _TOKEN_JWT.finditer(str(value))]
    for token in tokens + session_tokens(account):
        claims = scan_supabase._claims(token) or {}
        subject, email = claims.get("sub"), claims.get("email")
        if subject or email:
            return (str(subject) if subject else None, str(email).lower() if email else None)
    return None, None


def names_owner(body, account):
    """Where an answer names the account as a record's owner, or None: an owner field (OWNER_KEYS, any case) holding
    its user id or email (as user_id), or a user, owner, account or profile object whose id is its user id (as
    user.id). Searched OWNER_DEPTH levels down, lists included."""
    subject, email = identity(account)
    if not subject and not email:
        return None

    def plain(value):
        return isinstance(value, (str, int)) and not isinstance(value, bool)

    def walk(value, depth):
        if depth > OWNER_DEPTH:
            return None
        if isinstance(value, list):
            for item in value:
                found = walk(item, depth + 1)
                if found:
                    return found
            return None
        if not isinstance(value, dict):
            return None
        for key, item in value.items():
            name = str(key).lower()
            if name in OWNER_KEYS and plain(item) and (
                    (subject and str(item) == subject) or (email and str(item).lower() == email)):
                return str(key)
            if name in OWNER_OBJECTS and isinstance(item, dict) and subject:
                ident = next((item[inner] for inner in item if str(inner).lower() == "id"), None)
                if plain(ident) and str(ident) == subject:
                    return "%s.id" % key
            found = walk(item, depth + 1)
            if found:
                return found
        return None

    return walk(body, 0)


def p12_evidence(scan, route, body, account):
    """Why a record the account got is its own, or None: its answer names the account in an owner field, the route's
    code reads a table with an owner column, or its list route's code filters by the user."""
    key = names_owner(body, account)
    if key:
        return "the %s account's answer names it in %s" % (account.name, key)
    found = pw_011.owner_evidence(scan.ctx, route.file, route.line)
    if found:
        return "its code %s" % found
    if route.parent is not None:
        found = pw_011.owner_evidence(scan.ctx, route.parent.file, route.parent.line, filters_only=True)
        if found:
            return "its list route's code %s" % found
    return None


def owns(first, second):
    """True when `second` holds the record `first` got: at least four in five of first's fields
    (times and request ids aside) with the same values, ids among them."""
    mine = {path: value for path, value in leaves(first).items() if value not in EMPTY and not volatile(path)}
    if not mine:
        return False
    theirs = leaves(second)
    kept = [path for path, value in mine.items() if theirs.get(path) == value]
    ids = [path for path in mine if re.split(r"[.\[\]]+", path.strip("[]."))[-1] in _RECORD_KEYS]
    return len(kept) * 5 >= len(mine) * 4 and all(theirs.get(path) == mine[path] for path in ids)


def partly(first, second):
    """True when `second` holds part of the record `first` got: every id of it (id, uuid, user_id, owner)
    with the same value, and at least one other field too."""
    mine = {path: value for path, value in leaves(first).items() if not empty(value) and not volatile(path)}
    theirs = leaves(second)
    ids = [path for path in mine if re.split(r"[.\[\]]+", path.strip("[]."))[-1] in _RECORD_KEYS]
    rest = [path for path in mine if path not in ids and theirs.get(path) == mine[path]]
    return bool(ids) and all(theirs.get(path) == mine[path] for path in ids) and bool(rest)


def http_location(answer, label):
    """Evidence for one answer: the request, its status and the keys it held."""
    body = answer.json()
    shown = "keys: " + json_keys(body) if body is not None else "%d bytes" % len(answer.body)
    return finding.location("http", "%s %s" % (label, probing.describe(answer.account)), 2,
                            "HTTP %d\n%s" % (answer.status, shown), 1)


def fields(paths, limit=6):
    paths = list(paths)
    return ", ".join(paths[:limit]) + (" and %d more" % (len(paths) - limit) if len(paths) > limit else "")


def sane(value):
    """A fragment that can always be written: every string with lone surrogates replaced."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, list):
        return [sane(item) for item in value]
    if isinstance(value, dict):
        return {sane(key): sane(item) for key, item in value.items()}
    return value


def _site_app(ctx, app):
    """The folder of the Next.js app the site serves: the one named (app), else the project's only one. A project with
    several needs it named, so that no route of one app is asked of another's address."""
    found = scan_routes.next_apps(ctx)
    if app is not None:
        app = app.replace("\\", "/").strip("/")
        app = "" if app == "." else app
        if app not in found:
            raise ValueError("--app %s is not a Next.js app with routes in the project (they are: %s)" % (
                app or ".", ", ".join(item or "." for item in found) or "none"))
        return app
    if len(found) > 1:
        raise ValueError("the project has %d Next.js apps (%s): name the one --base-url serves with --app" % (
            len(found), ", ".join(item or "." for item in found)))
    return found[0] if found else None


class Scan:
    def __init__(self, ctx, base_url, api_url=None, accounts=None, budget=probing.SCAN_BUDGET, rate=1.0,
                 params=None, only=None, specs=None, recorder=None, max_scripts=None, supabase_url=None,
                 supabase_key=None, limit_routes=None, preview_urls=None, resolver_url=None, extra_hosts=None,
                 tls_reader=None, clock=None, addresses=None, allow_unresolved=(), app=None):
        self.ctx = ctx
        self.app = _site_app(ctx, app)      # the Next.js app the site serves, when the project has several
        self.max_scripts = max_scripts      # P-04's limit; None is scan_bundle.MAX_SCRIPTS
        self.specs = specs
        self.recorder = recorder or activity.Recorder("scan")
        self.budget = probing.Budget(budget)
        self.site = probing.Client(base_url, budget=self.budget, recorder=self.recorder, rate=rate)
        self.api = probing.Client(api_url, budget=self.budget, recorder=self.recorder, rate=rate) \
            if api_url else self.site
        self.accounts = dict(accounts or {})
        self.params = dict(params or {})
        # Only routes shown to only read are asked; an unresolved route only when the user named it to be.
        self.allow_unresolved = set(allow_unresolved or ())
        apart = self.api is not self.site and self.api.base != self.site.base
        found = scan_routes.routes(ctx, apart=apart, app=self.app)
        self.in_code = len(found)          # every GET route in the code, whatever --route names
        self.all_routes = [r for r in found if not only or r.path in only]
        for route in self.all_routes:
            route.allowed = route.state == routedata.UNRESOLVED and route.path in self.allow_unresolved
        # Decision 2: a route another route's pattern also fits is asked only when its own handler answers first.
        converters = handlers.converters(ctx)
        refusals = {target: [scan_routes.Refusal(*item, converters=converters) for item
                             in scan_routes.refused_handlers(ctx, self.allow_unresolved, target, self.app)]
                    for target in ("site", "api")}
        for route in self.all_routes:
            if route.not_asked is None:
                scan_routes.shadow(ctx, route, refusals[route.target] if apart else refusals["site"] + refusals["api"],
                                   converters)
        self.routes = [r for r in self.all_routes if r.not_asked is None]
        self.unasked = [r for r in self.all_routes if r.not_asked is not None]
        for route in self.routes:
            if route.parent is not None and route.parent.not_asked is not None:
                route.parent = None     # its list route is never asked for ids either
        self.leads = []
        self.answers = {}
        self.skipped = {}           # {probe: {route key or path: the client's reason}}: what each probe was refused
        self.refused_routes = {}    # {route key: (route, the client's reason)}: routes a probe was refused
        # The Supabase project (P-02, P-03), its public key from the environment, and the keys P-04 reads
        # from the site's scripts ({project host: key}). Keys live in memory only.
        self.supabase = (probing.Client(supabase_url, budget=self.budget, recorder=self.recorder, rate=rate)
                         if supabase_url else None)
        self.supabase_key = supabase_key
        self.bundle_keys = {}
        self.limit_routes = set(limit_routes or ())      # P-07's routes when the user names them
        self.limit_covered = None   # P-07: the GET handlers a rate limit covers, worked out once (scan_limits)
        self.previews = [probing.Client(url, budget=self.budget, recorder=self.recorder, rate=rate)
                         for url in preview_urls or ()]     # P-10's preview deployments, each a target
        # P-08: the DNS-over-HTTPS resolver (a target of its own), other hosts of the app the user confirmed (--host),
        # the certificate reader and the clock it is judged by. `addresses` sends a confirmed host's requests to
        # another address, for the tests and the demo only: no command line sets it.
        self.rate = rate
        self.resolver = (probing.Client(resolver_url, budget=self.budget, recorder=self.recorder, rate=rate)
                         if resolver_url else None)
        self.extra_hosts = [host.strip().lower().rstrip(".") for host in extra_hosts or ()]
        self.tls_reader = tls_reader or scan_dns.read_certificate
        self.dns_passed = {}        # P-08: {check id: names the live DNS answers find nothing wrong with}
        self.clock = clock or time.time
        self.addresses = dict(addresses or {})
        # And whatever a probe asks (the entry page, P-04's fixed paths, a preview, P-08's pages), no client of the
        # app ever sends a request to a route not shown to only read, nor to one whose handler of every method is
        # not.
        # A refusal is an origin's, a method's and a path's: with the API apart, the site refuses its own routes
        # (and a preview of it the same) and the API its own; on one address, every client refuses them all.
        refused = {target: [refusal.entry() for refusal in refusals[target]] for target in ("site", "api")}
        self.refused = refused["site"] + refused["api"]
        for client in [self.site] + self.previews:
            client.refuse(refused["site"] if apart else self.refused)
        if self.api is not self.site:
            self.api.refuse(refused["api"] if apart else self.refused)

    @property
    def hosts(self):
        return sorted({self.site.host, self.api.host} | ({self.supabase.host} if self.supabase else set())
                      | {client.host for client in self.previews} | ({self.resolver.host} if self.resolver else set())
                      | set(self.extra_hosts))

    def client_for_host(self, host):
        """A client for another confirmed host of the app (P-08's pages): https://host, or its test address. Like
        the site's, it never asks a route whose code changes data on a GET."""
        client = probing.Client(self.addresses.get(host) or "https://%s" % host, budget=self.budget,
                                recorder=self.recorder, rate=self.rate)
        client.refuse(self.refused)
        return client

    def client_for(self, route):
        return self.api if route.language == "py" else self.site

    def user_routes(self):
        return [route for route in self.routes if route.serves_user]

    def ask(self, route, path, account, check_id, repeat=0):
        """GET path as account, once per run: a second probe asking the same gets the same answer. The answer is
        kept by the client's origin and base path, the method, the path with its query and the account (and
        `repeat`, for a probe that must ask the same twice), so two origins never share one."""
        client = self.client_for(route)
        key = (client.base, "GET", path, account.name, repeat)
        if key not in self.answers:
            self.answers[key] = client.fetch("GET", path, account=account, check_id=check_id)
        return self.answers[key]

    def account(self, *names):
        """The first of these test accounts the environment gave, or None."""
        return next((self.accounts[name] for name in names if name in self.accounts), None)

    def split(self, routes):
        """(plain [(route, path)], listed [route], skipped [(route, reason)]): routes --param fills, per-id
        routes whose list route gives ids (they take ids from the list even when --param names one), and the
        rest."""
        plain, listed, skipped = [], [], []
        for route in routes:
            if route.parent is not None and route.params == [route.last_param] \
                    and route.parent.fill(self.params) is not None:
                listed.append(route)
                continue
            path = route.fill(self.params)
            if path is None:
                missing = [name for name in route.params if name not in self.params]
                skipped.append((route, "no value for %s (give --param %s=VALUE)" % (", ".join(missing), missing[0])))
            else:
                plain.append((route, path))
        return plain, listed, skipped

    def filled(self, routes):
        """([(route, path)] for routes whose parameters --param fills, [(route, reason)] for the rest)."""
        ready, skipped = [], []
        for route in routes:
            path = route.fill(self.params)
            if path is None:
                missing = [name for name in route.params if name not in self.params]
                skipped.append((route, "no value for %s (give --param %s=VALUE)" % (
                    ", ".join(missing), missing[0])))
            else:
                ready.append((route, path))
        return ready, skipped

    def skip(self, name, refused, route=None, key=None):
        """Record that probe `name` skipped a route (P-04: a path) because the HTTP client refused a request for it
        (probing.Refused): its result says so (run), and the report counts the route as not asked (route_report)."""
        reason = str(refused)
        self.skipped.setdefault(name, {}).setdefault(route.key if route is not None else key or reason, reason)
        if route is not None:
            self.refused_routes.setdefault(route.key, (route, reason))

    def skipped_note(self, name):
        """"P-05 skipped 1 route the HTTP client refused: GET /x not asked: ...", or "" when it skipped none."""
        found = self.skipped.get(name) or {}
        if not found:
            return ""
        noun = ("path", "paths") if name == "p04" else ("route", "routes")
        return "%s skipped %d %s the HTTP client refused: %s." % ("P-" + name[1:], len(found), noun[len(found) != 1],
                                                                 "; ".join(found.values()))

    def not_asked(self, name):
        """["GET /x not asked: its code changes data on a GET"] for the routes the probe would have asked."""
        if name not in ROUTE_CHECKS:
            return []
        return ["%s %s" % (route.label, route.not_asked) for route in self.unasked if _would_ask(self, name, route)]

    def route_report(self):
        """The GET routes of the code by state, as the plan, the fragment's meta (`routes`) and the report give them:
        {"reads": n, "asked": n, "writes": [route], "unresolved": [route], "app_wide": [code]}, each route {"path",
        "file", "line", "reason"} (what decided its state), an unresolved one with "asked" too (named with
        --allow-unresolved). "asked" counts the routes the scan may ask: those that read, and the unresolved ones the
        user named, less those a probe was refused when it asked them ("refused", each with the client's reason).
        "shadowed": the routes that read (or were named) but are not asked, as a refused route whose pattern also fits
        their path may answer them (decision 2), each with that route; "reads" leaves them out. "app_wide" is the code
        every request runs (routedata.app_wide: {"what", "file", "line", "state", "reason"}), which does not block
        routes."""
        def item(route, **more):
            return dict({"path": route.path, "file": route.file, "line": route.line, "reason": route.why or ""}, **more)
        refused = [item(route, reason=reason) for route, reason in sorted(
            self.refused_routes.values(), key=lambda pair: (pair[0].path, pair[0].target))]
        return {"reads": sum(1 for route in self.all_routes if route.state == routedata.READS and route.sibling is None),
                "asked": sum(1 for route in self.routes if route.key not in self.refused_routes),
                "writes": [item(route) for route in self.all_routes if route.state == routedata.WRITES],
                "unresolved": [item(route, asked=route.allowed and route.sibling is None) for route in self.all_routes
                               if route.state == routedata.UNRESOLVED],
                "shadowed": [item(route, reason=route.not_asked[len("not asked: "):]) for route in self.all_routes
                             if route.sibling is not None],
                "refused": refused,
                "app_wide": [code.as_dict() for code in routedata.app_wide(self.ctx)
                             if code.app is None or code.app == self.app]}

    def route_lines(self):
        """The plan's lines about the routes: how many are in each state, each unresolved route with why, the code
        every request runs with what it does, and each route another route may answer, with that route."""
        report = self.route_report()
        writes, unresolved, shadowed = len(report["writes"]), len(report["unresolved"]), len(report["shadowed"])
        lines = ["  Safety    %d only read%s, %d change%s data on a GET, %d could not be followed to the end%s; "
                 "only %d %s asked" % (report["reads"], "s" if report["reads"] == 1 else "", writes,
                                       "s" if writes == 1 else "", unresolved,
                                       ", %d may be answered by another route whose pattern also fits" % shadowed
                                       if shadowed else "", report["asked"], "is" if report["asked"] == 1 else "are")]
        for code in report["app_wide"]:
            said = {routedata.WRITES: "writes on every request: %s" % code["reason"],
                    routedata.UNRESOLVED: "runs on every request, and could not be followed: %s" % code["reason"],
                    routedata.READS: "runs on every request and only reads"}[code["state"]]
            lines.append("    Every request runs %s (%s line %d), which %s; a visit runs it too, so it does not stop "
                         "the scan" % (code["what"], code["file"], code["line"], said)
                         if code["state"] != routedata.READS else
                         "    Every request runs %s (%s line %d), which only reads" % (code["what"], code["file"],
                                                                                    code["line"]))
        for item in report["unresolved"]:
            if item["asked"]:
                lines.append("    GET %s is asked because you named it with --allow-unresolved: %s"
                             % (item["path"], item["reason"]))
            else:
                lines.append("    GET %s not asked: %s (read its code; to ask it, give --route %s --allow-unresolved)"
                             % (item["path"], item["reason"], item["path"]))
        for item in report["shadowed"]:
            lines.append("    GET %s not asked: %s" % (item["path"], item["reason"]))
        return lines

    def plan(self, names):
        lines, total = [], 0
        for name in in_order(names):
            title, _run, planner = PROBES[name]
            count, notes = planner(self)
            notes = list(notes) + self.not_asked(name)
            total += count
            lines.append("  %-5s %s: up to %d request%s%s" % ("P-" + name[1:], title, count,
                                                              "" if count == 1 else "s",
                                                              "; " + "; ".join(notes) if notes else ""))
        return lines, total

    def run(self, names):
        results = []
        names = in_order(names)
        for name in names:
            _title, run, _planner = PROBES[name]
            made = run(self)
            skipped = self.not_asked(name)
            if skipped:
                for result in made:
                    if result["id"] in ROUTE_CHECKS[name]:
                        result["reason"] = ("%s %s." % (result["reason"], "; ".join(skipped))).strip()
            refused = self.skipped_note(name)
            if refused:
                for result in made:
                    result["reason"] = ("%s %s" % (result["reason"], refused)).strip()
            results += made
        meta = {"probes": ["P-" + name[1:] for name in names], "targets": self.hosts,
                "requests": self.budget.used, "activity": self.recorder.events,
                "spans": [{"file": route.file, "start": route.line, "end": route.end} for route in self.routes],
                "routes": self.route_report()}
        if self.leads:
            meta["leads"] = self.leads
        if self.dns_passed:
            meta["dns_passed"] = self.dns_passed
        # The fragment is a file the tool writes: what the target sent (a key of its answers, a DNS record in a
        # reason) is redacted here as everywhere, not only once merge.py reads it.
        return sane(redact.redact_deep(finding.fragment("probe", results, meta)))

    def spec(self, check_id):
        return self.specs[check_id]


def _p05_plan(scan):
    ready, skipped = scan.filled(scan.user_routes())
    notes = ["%s not tried: %s" % (route.label, reason) for route, reason in skipped]
    if scan.account("free", "second", "paid") is None:
        notes.append("no test account to compare answers with, so any answer with data is reported as seen, not "
                     "confirmed")
        return len(ready), notes
    notes.append("a route that gives a visitor data is asked twice signed out, so a value that changes by itself is "
                 "never evidence")
    return 3 * len(ready), notes


def visitor_answer(answer):
    """How a route answered a visitor: "refused" (401, 403, or a redirect, the usual way to send a visitor
    to sign in), "data" (2xx JSON with data), "nothing" (2xx JSON with none), or "unclear" (a web page, a
    404 or anything else that is not an API's answer, as from a site that answers every path with its own
    page, or a route asked at the wrong address)."""
    if answer.status in (401, 403) or 300 <= answer.status < 400:
        return "refused"
    body = answer.json()
    if 200 <= answer.status < 300 and body is not None:
        return "data" if holds_data(body) else "nothing"
    return "unclear"


def p05(scan):
    """P-05: each route that serves a signed-in user, asked with nobody signed in."""
    spec = scan.spec("AUTH-008")
    ready, _skipped = scan.filled(scan.user_routes())
    member = scan.account("free", "second", "paid")
    findings = []
    counts = {"refused": 0, "nothing": 0, "public": 0, "unclear": 0, "unjudged": 0, "unsteady": 0}
    try:
        for route, path in ready:
            try:
                _p05_route(scan, spec, route, path, member, findings, counts)
            except probing.Refused as refused:
                scan.skip("p05", refused, route)
    except probing.ProbeStop as stop:
        if findings:
            return [finding.result("AUTH-008", "failed", "P-05 stopped early: %s." % stop, findings)]
        return [finding.result("AUTH-008", "could_not_check", "P-05 stopped: %s." % stop)]
    if findings:
        note = _p05_note(counts, member)
        return [finding.result("AUTH-008", "failed", "P-05: %s." % note if note else "", findings)]
    if not ready:
        return [finding.result("AUTH-008", "could_not_check", "P-05 had no route it could ask.")]
    if not counts["refused"] + counts["nothing"] + counts["public"]:
        note = _p05_note(counts, member)
        return [finding.result("AUTH-008", "could_not_check", "P-05 got no answer it could judge%s."
                               % (": " + note if note else ""))]
    return [finding.result("AUTH-008", "passed", "P-05: %s." % _p05_note(counts, member))]


def _p05_route(scan, spec, route, path, member, findings, counts):
    """One route asked with nobody signed in (P-05), its answer counted or made a finding."""
    answer = scan.ask(route, path, probing.NOBODY, "AUTH-008")
    kind = visitor_answer(answer)
    if kind != "data":
        counts[kind] += 1
        return
    if route.admin or member is None:
        proof = _p05_proof(answer.json(), member) if member is not None else None
        findings.append(_p05_finding(scan, spec, route, path, answer, proof=proof))
        return
    again = scan.ask(route, path, probing.NOBODY, "AUTH-008", repeat=1)
    if visitor_answer(again) != "data":
        counts["unsteady"] += 1     # the second visitor answer was not data: nothing steady to compare
        return
    skip = unsteady(answer.json(), again.json()) - own_shapes(answer.json(), member)
    theirs = scan.ask(route, path, member, "AUTH-008")
    if not (200 <= theirs.status < 300 and theirs.json() is not None):
        counts["unjudged"] += 1     # the test account was refused: there is nothing to compare with
        return
    extra, differ = compare(answer.json(), theirs.json(), skip)
    if extra or differ:
        proof = _p05_proof(answer.json(), member)
        findings.append(_p05_finding(scan, spec, route, path, answer, theirs, extra, differ, proof))
    else:
        counts["public"] += 1


def _p05_proof(visitor, member):
    """Why the visitor's data is the account's, or None (then the finding is only seen, not confirmed): the visitor
    got data that identifies the account, its own user id or email (tied_to). Any other field the two share, even on
    a route AUTH-008's code check reports, may be the same for everyone, so it proves nothing."""
    where = tied_to(visitor, member)
    if where:
        return "the visitor's answer holds the %s account's own user id or email, in %s" % (member.name, where)
    return None


def _p05_note(counts, member):
    def routes(n):
        return "%d route%s" % (n, "" if n == 1 else "s")
    parts = []
    if counts["refused"]:
        parts.append("%s that serve%s a signed-in user refused a visitor who was not signed in"
                     % (routes(counts["refused"]), "s" if counts["refused"] == 1 else ""))
    if counts["nothing"]:
        parts.append("%s gave a visitor no data" % routes(counts["nothing"]))
    if counts["public"]:
        parts.append("%s gave a visitor no more than the %s account gets, as a route that serves everyone does"
                     % (routes(counts["public"]), member.name))
    if counts["unclear"]:
        parts.append("%s answered with a web page, a 404 or something else that is not an API's answer, so "
                     "they were not judged (check --base-url, --api-base and where the routes are mounted)"
                     % routes(counts["unclear"]))
    if counts["unjudged"]:
        parts.append("%s gave a visitor data while the %s account was refused, so they were not judged (check "
                     "that account's session)" % (routes(counts["unjudged"]), member.name))
    if counts["unsteady"]:
        parts.append("%s gave a visitor data once and not the second time, so they were not judged"
                     % routes(counts["unsteady"]))
    return "; ".join(parts)


def _p05_finding(scan, spec, route, path, answer, theirs=None, extra=(), differ=(), proof=None):
    """A finding of what P-05 saw: confirmed live, of high confidence, only with proof that the data is the
    account's; otherwise seen live, of medium confidence at most."""
    live = http_location(answer, "GET " + path)
    code = scan.ctx.location(route.file, route.line)
    who = "an admin route" if route.admin else "a route that serves a signed-in user"
    steps = [trace.step("entry", "%s is %s in the code" % (route.label, who), code),
             trace.step("request", "Asked with nobody signed in, it answered %d with data" % answer.status, live,
                        verdict="unsafe", event=answer.event)]
    locations = [code, live]
    got = "%s answered %d with data (%s) to a request with no sign-in" % (route.label, answer.status,
                                                                          json_keys(answer.json()))
    if theirs is not None:
        compared = http_location(theirs, "GET " + path)
        locations.append(compared)
        seen = []
        if extra:
            seen.append("fields the %s account does not get (%s)" % (theirs.account.name, fields(extra)))
        if differ:
            seen.append("other values in %s" % fields(differ))
        steps.append(trace.step("request", "As the %s account it answered %d; the visitor got %s"
                                % (theirs.account.name, theirs.status, " and ".join(seen)), compared,
                                verdict="unsafe", event=theirs.event))
        actually = "%s: %s." % (got, " and ".join(seen))
    elif route.admin:
        actually = got + ", though the code treats it as an admin route."
    else:
        actually = got + ". No test account was given to compare with, so check whether this data is public."
    if proof:
        actually += " Confirmed: %s." % proof
        steps[-1]["text"] += "; confirmed: %s" % proof
        steps.append(trace.step("impact", "Anyone on the internet reads what this route serves, without an account"))
    else:
        actually += " This was seen, not proven: nothing in the answer shows the data is the account's own, so " \
                    "check whether it is meant for everyone."
        steps.append(trace.step("impact", "Anyone on the internet may read what this route serves, without an "
                                          "account"))
    return finding.make_finding(
        spec, locations, "probe", key="P-05 " + route.path, trace_steps=steps,
        confidence="high" if proof else "medium", confirmed_live=bool(proof), observed_live=True,
        severity="critical" if route.admin else spec["severity"],
        title="%s answers without sign-in (%s)" % (route.label, "confirmed live" if proof else "seen live"),
        should="Every route that serves a signed-in user, and every admin route, refuses a visitor who "
               "is not signed in, or gives them only what it gives everyone.",
        actually=actually)


def _p11_plan(scan):
    if scan.account("free") is None or scan.account("paid") is None:
        return 0, ["skipped: needs a free and a paid test account (STILLOPEN_FREE_TOKEN and STILLOPEN_PAID_TOKEN)"]
    ready, listed, skipped = scan.split(scan.user_routes())
    notes = ["%s: ids from %s" % (route.label, route.parent.label) for route in listed]
    notes += ["%s not tried: %s" % (route.label, reason) for route, reason in skipped]
    return 2 * len(ready) + 8 * len(listed), notes


def p11(scan):
    """P-11: each route that serves a signed-in user, asked as the free account and as the paid one."""
    free, paid = scan.account("free"), scan.account("paid")
    if free is None or paid is None:
        reason = "P-11 needs a free and a paid test account: set STILLOPEN_FREE_TOKEN and STILLOPEN_PAID_TOKEN (or the " \
                 "_COOKIE forms)."
        return [finding.result("PW-001", "could_not_check", reason),
                finding.result("PW-004", "could_not_check", reason)]
    ready, listed, _skipped = scan.split(scan.user_routes())
    state = {"compared": 0, "gated": 0, "per_id": 0, "findings": [], "done": set()}
    stopped = None
    try:
        for route, path in ready:
            try:
                _p11_route(scan, state, route, path, free, paid)
            except probing.Refused as refused:
                scan.skip("p11", refused, route)
        for route in listed:
            try:
                listing = scan.ask(route.parent, route.parent.fill(scan.params), paid, "PW-004")
            except probing.Refused as refused:
                scan.skip("p11", refused, route)       # no ids to ask it with
                continue
            for value in list_ids(listing.json()) if 200 <= listing.status < 300 else []:
                if route.key in state["done"]:
                    break
                try:
                    _p11_route(scan, state, route, route.fill(dict(scan.params, **{route.last_param: value})),
                               free, paid)
                except probing.Refused as refused:
                    scan.skip("p11", refused, route)
    except probing.ProbeStop as stop:
        stopped = stop
    return [_p11_pw001(scan, state, stopped), _p11_pw004(state, stopped)]


def _p11_route(scan, state, route, path, free, paid):
    mine, theirs = scan.ask(route, path, free, "PW-001"), scan.ask(route, path, paid, "PW-001")
    if not (200 <= theirs.status < 300):
        return
    state["compared"] += 1
    same, paid_only = [], []
    if 200 <= mine.status < 300:
        same, paid_only = plan_fields(mine.json(), theirs.json())
        if paid_only:
            state["gated"] += 1
        if same:
            scan.leads.append({
                "check_id": "PW-001", "route": route.label, "path": path, "file": route.file, "line": route.line,
                "end": route.end, "same": same[:20], "paid_only": paid_only[:20], "event": mine.event,
                "evidence": finding.location("http", "GET %s as the free account" % path, 2, "HTTP %d\nthe same as "
                                             "the paid account: %s" % (mine.status, fields(same)), 1)})
    parent = route.parent.fill(scan.params) if route.parent is not None and route.last_param else None
    if parent is None:
        return
    try:
        listing = scan.ask(route.parent, parent, free, "PW-004")
    except probing.Refused as refused:
        scan.skip("p11", refused, route.parent)     # the route itself was compared; its list route was not asked
        return
    if listing.status not in REFUSED:
        return
    state["per_id"] += 1
    # A locked teaser (fields only the paid account got) is the gate working; the paid record itself is not.
    content = [path for path in same if last_key(path) not in _RECORD_KEYS]
    if 200 <= mine.status < 300 and content and not paid_only and route.key not in state["done"]:
        state["done"].add(route.key)
        state["findings"].append(_p11_pw004_finding(scan, route, path, mine, listing))


def _p11_pw001(scan, state, stopped):
    if stopped is not None and not state["compared"]:
        return finding.result("PW-001", "could_not_check", "P-11 stopped: %s." % stopped)
    leads = sum(1 for lead in scan.leads if lead["check_id"] == "PW-001")
    reason = "P-11 compared the free and paid accounts' answers on %d route%s: %d sent the paid account " \
             "fields the free one did not get, and %d gave both the same data, listed as leads for the " \
             "reasoning check to judge." % (state["compared"], "" if state["compared"] == 1 else "s",
                                           state["gated"], leads)
    if stopped is not None:
        reason += " It stopped early: %s." % stopped
    return finding.result("PW-001", "could_not_check", reason)


def _p11_pw004(state, stopped):
    if state["findings"]:
        note = " P-11 stopped early: %s." % stopped if stopped is not None else ""
        return finding.result("PW-004", "failed", note.strip(), state["findings"])
    if stopped is not None:
        return finding.result("PW-004", "could_not_check", "P-11 stopped: %s." % stopped)
    if not state["per_id"]:
        return finding.result("PW-004", "could_not_check", "P-11 found no per-id route whose list route refuses "
                                                           "the free account.")
    return finding.result("PW-004", "passed", "P-11: each per-id route whose list route refuses the free "
                                              "account kept the paid content from it too.")


def _p11_pw004_finding(scan, route, path, mine, listing):
    spec = scan.spec("PW-004")
    code = scan.ctx.location(route.file, route.line)
    refused = http_location(listing, "GET " + listing.path)
    served = http_location(mine, "GET " + path)
    steps = [trace.step("entry", "%s fetches one record of %s" % (route.label, route.parent.label), code),
             trace.step("request", "%s refused the free account with %d" % (route.parent.label, listing.status),
                        refused, verdict="safe", event=listing.event),
             trace.step("request", "GET %s answered the free account %d with the record (%s)"
                        % (path, mine.status, json_keys(mine.json())), served, verdict="unsafe", event=mine.event),
             trace.step("impact", "A free account reads every paid record by asking for it by id")]
    return finding.make_finding(
        spec, [code, served, refused], "probe", key="P-11 " + route.path, trace_steps=steps, confidence="high",
        confirmed_live=True, title="%s serves the free account what its list route refuses (confirmed live)"
                                   % route.label,
        actually="%s refused the free account (%d), but %s answered it %d with the record (%s)."
                 % (route.parent.label, listing.status, path, mine.status, json_keys(mine.json())))


def _p12_accounts(scan):
    return scan.account("free", "paid"), scan.account("second")


def _p12_routes(scan):
    """(plain [(route, path)], listed [route], named [(route, key)], skipped [(route, reason)]) for the per-id
    routes that serve a signed-in user."""
    per_id = [route for route in scan.user_routes() if route.last_param]
    plain, listed, skipped = scan.split(per_id)
    named, rest = [], []
    for route, reason in skipped:
        if route.params == [route.last_param] and len(route.segments) > 1:
            named.append((route, scan_routes.singular(route.segments[-2]) + "_id"))
        else:
            rest.append((route, reason))
    return plain, listed, named, rest


def _p12_plan(scan):
    first, second = _p12_accounts(scan)
    if first is None or second is None:
        return 0, ["skipped: needs two test accounts (STILLOPEN_FREE_TOKEN or STILLOPEN_PAID_TOKEN, and STILLOPEN_SECOND_TOKEN)"]
    plain, listed, named, rest = _p12_routes(scan)
    notes = ["%s: ids from %s" % (route.label, route.parent.label) for route in listed]
    notes += ["%s: ids from %s in the %s account's answers" % (route.label, key, first.name) for route, key in named]
    notes += ["%s not tried: %s" % (route.label, reason) for route, reason in rest]
    lookups = len([route for route in scan.user_routes() if not route.params]) if named else 0
    # Each record asked for as the second account is asked signed out first.
    return 3 * len(plain) + 10 * len(listed) + 9 * len(named) + lookups, notes


def p12(scan):
    """P-12: each per-id route, asked for the first account's records as the second account."""
    first, second = _p12_accounts(scan)
    if first is None or second is None:
        return [finding.result("PW-011", "could_not_check", "P-12 needs two test accounts: set STILLOPEN_FREE_TOKEN (or "
                                                            "STILLOPEN_PAID_TOKEN) and STILLOPEN_SECOND_TOKEN.")]
    plain, listed, named, _rest = _p12_routes(scan)
    state = {"tried": 0, "refused": 0, "other": 0, "same_list": 0, "findings": [], "shared": [], "public": []}
    try:
        for route, path in plain:
            _p12_ask(scan, state, route, [path], first, second)
        for route in listed:
            try:
                listing = scan.ask(route.parent, route.parent.fill(scan.params), first, "PW-011")
                ids = list_ids(listing.json()) if 200 <= listing.status < 300 else []
                if ids:
                    theirs = scan.ask(route.parent, route.parent.fill(scan.params), second, "PW-011")
                    if 200 <= theirs.status < 300 and list_ids(theirs.json()) == ids:
                        state["same_list"] += 1     # both list the same records: the same user, or shared ones
                        continue
            except probing.Refused as refused:
                scan.skip("p12", refused, route)   # no ids to ask it with
                continue
            _p12_ask(scan, state, route, [route.fill(dict(scan.params, **{route.last_param: value}))
                                          for value in ids], first, second)
        if named:
            for route in scan.user_routes():
                if not route.params:
                    try:
                        scan.ask(route, route.fill({}), first, "PW-011")
                    except probing.Refused as refused:
                        scan.skip("p12", refused, route)
            answers = [answer for key, answer in sorted(scan.answers.items(), key=lambda item: item[0])
                       if key[3] == first.name and 200 <= answer.status < 300]
            for route, key in named:
                ids = []
                for answer in answers:
                    ids += [value for value in named_ids(answer.json(), key) if value not in ids]
                _p12_ask(scan, state, route, [route.fill(dict(scan.params, **{route.last_param: value}))
                                              for value in ids[:3]], first, second)
    except probing.ProbeStop as stop:
        if state["findings"]:
            return [finding.result("PW-011", "failed", "P-12 stopped early: %s." % stop, state["findings"])]
        return [finding.result("PW-011", "could_not_check", "P-12 stopped: %s." % stop)]
    shared = ""
    if state["shared"]:
        shared = " Shared data, not judged: %s answered with records nothing shows to be the %s account's own." % (
            ", ".join(state["shared"]), first.name)
    if state["public"]:
        shared += " Public data, not judged: %s gave a visitor who was not signed in the same record." % (
            ", ".join(state["public"]))
    if state["findings"]:
        return [finding.result("PW-011", "failed", shared.strip(), state["findings"])]
    same = shared
    if state["same_list"]:
        same = " The two accounts list the same records on %d route%s, so those were not asked: are they the " \
               "same user?" % (state["same_list"], "" if state["same_list"] == 1 else "s")
    if not state["tried"]:
        return [finding.result("PW-011", "could_not_check", "P-12 found no record of the %s account to ask for "
                                                            "(give --param NAME=VALUE with one of its ids).%s"
                               % (first.name, same))]
    def records(n):
        return "the one record" if n == 1 else "each of the %d records" % n
    if state["refused"]:
        note = "P-12: the %s account was refused %s of the %s account it asked for" % (
            second.name, records(state["refused"]), first.name)
        if state["other"]:
            note += "; %d other answer%s held other data, not the record" % (
                state["other"], "" if state["other"] == 1 else "s")
    else:
        note = "P-12: the %s account got other data, not the record, for %s of the %s account it asked for" % (
            second.name, records(state["other"]), first.name)
    return [finding.result("PW-011", "passed", note + "." + same)]


def _p12_ask(scan, state, route, paths, first, second):
    """The route's records asked one by one (_p12_path) until one decides it; a path the client refuses is skipped."""
    for path in paths:
        try:
            if _p12_path(scan, state, route, path, first, second):
                return
        except probing.Refused as refused:
            scan.skip("p12", refused, route)


def _p12_path(scan, state, route, path, first, second):
    """One record of the first account asked as the second: True when it decides the route (shared, public or a
    finding), False to try its next record."""
    mine = scan.ask(route, path, first, "PW-011")
    if not (200 <= mine.status < 300 and judged_answer(mine.json())):
        return False
    evidence = p12_evidence(scan, route, mine.json(), first)
    if evidence is None:
        if route.label not in state["shared"]:
            state["shared"].append(route.label)    # shared data, not judged: no second request
        return True
    visitor = scan.ask(route, path, probing.NOBODY, "PW-011")
    if 200 <= visitor.status < 300 and owns(mine.json(), visitor.json()):
        if route.label not in state["public"]:
            state["public"].append(route.label)    # public by design (a public profile): not judged
        return True
    state["tried"] += 1
    theirs = scan.ask(route, path, second, "PW-011")
    if not 200 <= theirs.status < 300:
        state["refused" if theirs.status in REFUSED else "other"] += 1
        return False
    if status_only(theirs.json()):
        state["other"] += 1
        return False
    whole = owns(mine.json(), theirs.json())
    if whole or partly(mine.json(), theirs.json()):
        state["findings"].append(_p12_finding(scan, route, path, mine, theirs, whole, evidence))
        return True
    state["other"] += 1
    return False


def _p12_finding(scan, route, path, mine, theirs, whole=True, evidence=None):
    spec = scan.spec("PW-011")
    code = scan.ctx.location(route.file, route.line)
    owner = http_location(mine, "GET " + path)
    other = http_location(theirs, "GET " + path)
    whose = " (the %s account's own: %s)" % (mine.account.name, evidence) if evidence else ""
    steps = [trace.step("entry", "%s returns the record its id names%s" % (route.label, whose), code),
             trace.step("request", "As the %s account, whose record it is, it answered %d" % (mine.account.name,
                                                                                            mine.status),
                        owner, verdict="safe", event=mine.event),
             trace.step("request", "As the %s account it answered %d with %s record (%s)"
                        % (theirs.account.name, theirs.status, "the same" if whole else "part of the",
                           json_keys(theirs.json())), other, verdict="unsafe", event=theirs.event),
             trace.step("impact", "Any signed-in account reads other accounts' records by changing the id")]
    return finding.make_finding(
        spec, [code, other, owner], "probe", key="P-12 " + route.path, trace_steps=steps,
        confidence="high" if whole else "medium", confirmed_live=True,
        title="%s gives one account another's record (confirmed live)" % route.label,
        actually="GET %s returned %sthe %s account's record to the %s account too (%s)%s." % (
            path, "" if whole else "part of ", mine.account.name, theirs.account.name, json_keys(theirs.json()),
            "; it is the %s account's own: %s" % (mine.account.name, evidence) if evidence else ""))


PROBES = {
    "p04": ("the bundle", scan_bundle.run, scan_bundle.plan),
    "p02": ("the Supabase auth settings", scan_supabase.p02, scan_supabase.plan_p02),
    "p03": ("the tables anyone can read", scan_supabase.p03, scan_supabase.plan_p03),
    "p05": ("signed out", p05, _p05_plan),
    "p06": ("origins and headers", scan_headers.run, scan_headers.plan),
    "p07": ("rate-limiter trust", scan_limits.run, scan_limits.plan),
    "p08": ("DNS and TLS", scan_dns.run, scan_dns.plan),
    "p09": ("open redirects", scan_redirects.run, scan_redirects.plan),
    "p10": ("preview deployments", scan_previews.run, scan_previews.plan),
    "p11": ("free and paid", p11, _p11_plan),
    "p12": ("another account's records", p12, _p12_plan),
}


# The checks each probe answers by asking routes from the code (P-06's CFG-002 reads the entry page only).
ROUTE_CHECKS = {"p05": ("AUTH-008",), "p06": ("CFG-001",), "p07": ("AB-002",), "p09": ("AUTH-003",),
                "p11": ("PW-001", "PW-004"), "p12": ("PW-011",)}


def _would_ask(scan, name, route):
    """True when the probe would ask the route, were its code not to change data."""
    if name in ("p05", "p11"):
        return route.serves_user
    if name == "p12":
        return route.serves_user and bool(route.last_param)
    if name == "p06":
        return True
    if name == "p07":
        return scan_limits.would_ask(scan, route)
    if name == "p09":
        return bool(scan_redirects.redirect_params(scan.ctx, route))
    return False


def target_hosts(base_url, api_url=None, supabase_url=None, preview_urls=(), resolver_url=None, extra_hosts=()):
    urls = (base_url, api_url, supabase_url, resolver_url) + tuple(preview_urls or ())
    found = {(urlsplit(url).hostname or "").lower() for url in urls if url}
    return sorted(found | {host.strip().lower().rstrip(".") for host in extra_hosts or ()})


def in_order(names):
    """The probes asked for, in the order PROBES runs them, whatever order they were typed in: P-02 and P-03 use
    the key P-04 reads."""
    order = list(PROBES)
    return sorted(dict.fromkeys(names), key=order.index)
