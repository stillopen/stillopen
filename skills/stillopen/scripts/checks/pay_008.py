"""PAY-008: a paid plan granted because the client says it paid.

A route that serves a signed-in user (lib.routedata.serves_user) and writes a paid column
(plan, tier, is_pro, subscription_status, credits, pro_until and the like: DB-003's
entitlement pattern, role and admin columns aside) with a Supabase insert, update or upsert,
a Prisma create, update or upsert, or a Python attribute assignment. A column that names a
plan (plan_id, plan_name) counts only on the user's own account row (_grants): a planner's
meal_plan_items.plan_id is no paid column. The value counts when
it comes from the request, or when it is a paid value ("pro", true, "active") written by a
route that reads payment words from the request (session id, receipt, transaction,
purchase, payment, success, order, product). It is reported when neither the route nor a
function it calls checks the payment with the provider: a Stripe retrieve, list or
search, App Store or Google Play verification, or a call to RevenueCat, Paddle or Lemon
Squeezy. Webhooks do not identify a signed-in user, so they are left to the WH checks;
admin routes are left alone too.
"""
import ast
import re

from checks import db_003
from lib import events, finding, handlers, jslex, routedata, trace

CHECK_ID = "PAY-008"
_ROLE_COLUMNS = re.compile(r"(?i)admin|staff|superuser|moderator|role|permission")
_PAID_VALUES = frozenset(("pro", "premium", "paid", "plus", "business", "enterprise", "team", "unlimited", "vip",
                          "active", "lifetime", "gold", "platinum"))
_PAYMENT_WORDS = frozenset(("session", "receipt", "transaction", "purchase", "purchased", "payment", "paid", "success",
                            "order", "product", "checkout", "intent"))
_VERIFY_CALLS = frozenset(("retrieve", "verifyReceipt", "verify_receipt", "getTransactionInfo", "get_transaction_info",
                           "verifyAndDecodeTransaction", "verify_and_decode_signed_transaction",
                           "getAllSubscriptionStatuses", "get_all_subscription_statuses", "getCustomerInfo",
                           "get_customer_info", "getSubscriber", "get_subscriber", "listLineItems", "getOrder",
                           "getSubscription", "listSubscriptions", "listOrders"))
_VERIFY_HOSTS = re.compile(r"api\.revenuecat\.com|buy\.itunes\.apple\.com|api\.storekit\.itunes\.apple\.com"
                           r"|androidpublisher\.googleapis\.com|api\.paddle\.com|api\.lemonsqueezy\.com")
_WRITES = frozenset(("update", "upsert", "insert", "create"))
# A column that names a plan (plan_id, plan_name) rather than granting one: paid only on the user's own account row.
_NAMING = re.compile(r"_(?:id|name)$")
_ACCOUNT_WORDS = frozenset(("user", "users", "profile", "profiles", "account", "accounts", "customer", "customers",
                            "member", "members", "membership", "memberships", "subscription", "subscriptions",
                            "billing", "org", "orgs", "organization", "organizations", "team", "teams", "workspace",
                            "workspaces", "tenant", "tenants", "wallet", "wallets", "entitlement", "entitlements",
                            "license", "licenses", "me", "current"))


def snake(name):
    """isPro -> is_pro, subscriptionStatus -> subscription_status."""
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()


def paid_column(name):
    column = snake(name)
    return bool(db_003.entitlement_columns([column])) and not _ROLE_COLUMNS.search(column)


def _grants(column, record):
    """True when writing the paid column grants a plan. A column that names one (plan_id, plan_name) does so only on
    the user's own account row: record is the table, model or object written (profiles, prisma.user, current_user),
    or None when the code does not say, which counts. A meal plan's items (meal_plan_items, prisma.exercise) are not."""
    if not paid_column(column):
        return False
    if not _NAMING.search(snake(column)) or record is None:
        return True
    return bool(_ACCOUNT_WORDS & set(events.words(record)))


def run(ctx, spec):
    findings = []
    for handler in handlers.handlers(ctx):
        if not routedata.serves_user(ctx, handler) or routedata.admin_only(ctx, handler):
            continue
        if _starts_checkout(ctx, handler):
            continue
        reads = routedata.request_reads(ctx, handler)
        paying = any(_PAYMENT_WORDS & set(events.words(text)) for read in reads for text in [read.key] + read.names)
        writes = _py_writes(handler, reads) if handler.language == "py" else _js_writes(ctx, handler, reads)
        writes = [w for w in writes if w["from_request"] or (w["paid_literal"] and paying)]
        if not writes or _verifies(ctx, handler):
            continue
        write = writes[0]
        route = "%s %s" % (handler.method, handler.path)
        here = ctx.location(handler.source, write["line"])
        how = ("%s from the request" % write["column"] if write["from_request"] else
               "%s = %s after reading what was bought from the request" % (write["column"], write["value"]))
        findings.append(finding.make_finding(
            spec, [here], "code", key="%s:%s" % (route, write["column"]),
            actually="%s (%s) writes %s, without checking the payment with the provider." % (
                route, handler.source, how),
            trace_steps=[trace.step("entry", "%s serves a signed-in user" % route,
                                    ctx.location(handler.file, handler.line)),
                         trace.step("flaw", "It writes %s" % how, here),
                         trace.step("missing", "Nothing asks the payment provider whether this user paid",
                                    searched=["a Stripe retrieve, list or search", "App Store or Google Play "
                                              "verification", "a RevenueCat, Paddle or Lemon Squeezy lookup"]),
                         trace.step("impact", "Anyone signed in can send the request and get the paid plan without "
                                              "paying")]))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _starts_checkout(ctx, handler):
    """True when the route creates a Checkout Session: it records a checkout it is starting, not a payment."""
    if handler.language == "py":
        return any(isinstance(n, ast.Call) and _py_chain(n.func)[-2:] in (["Session", "create"], ["sessions", "create"])
                   for n in ast.walk(handler.body))
    tokens = ctx.tokens(handler.source)
    start, end = handler.body
    return any(tokens[k].value == "sessions" and jslex.is_punct(tokens[k + 1], ".") and tokens[k + 2].value == "create"
               for k in range(start, min(end, len(tokens)) - 2))


def _verifies(ctx, handler):
    """True when the route, or a function it calls (bound as the language binds names, events.reached), checks the
    payment with the provider."""
    bodies = [(handler.source, handler.language, handler.body)]
    for _name, reached in events.reached(ctx, handler.source, handler.body):
        bodies.extend(reached)
    for rel, language, body in bodies:
        if language == "py":
            for node in ast.walk(body):
                if isinstance(node, ast.Call):
                    chain = _py_chain(node.func)
                    if chain and (chain[-1] in _VERIFY_CALLS or chain[0] in ("stripe", "paddle") and chain[-1] in (
                            "list", "search", "get")) or _google_get(chain):
                        return True
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and _VERIFY_HOSTS.search(node.value):
                    return True
            continue
        tokens = ctx.tokens(rel)
        start, end = body
        for k in range(start, min(end, len(tokens)) - 1):
            token = tokens[k]
            if token.kind == "str" and _VERIFY_HOSTS.search(token.value):
                return True
            if token.kind != "name" or not jslex.is_punct(tokens[k + 1], "("):
                continue
            if token.value in _VERIFY_CALLS:
                return True
            if token.value in ("list", "search", "get"):
                chain = []
                j = k
                while j >= 2 and jslex.is_punct(tokens[j - 1], ".", "?.") and tokens[j - 2].kind == "name":
                    chain.insert(0, tokens[j - 2].value)
                    j -= 2
                if token.value in ("list", "search") and "stripe" in chain or _google_get(chain + [token.value]) \
                        or "paddle" in chain:
                    return True
    return False


def _google_get(chain):
    return len(chain) >= 2 and chain[-1] == "get" and chain[-2] in ("subscriptions", "subscriptionsv2", "products") \
        and "purchases" in chain


def _py_chain(node):
    names = []
    while True:
        if isinstance(node, ast.Attribute):
            names.insert(0, node.attr)
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Name):
            names.insert(0, node.id)
            return names
        else:
            return names


# JavaScript writes

def _local_object(tokens, start, before, name):
    """The entries of `const name = { ... }` declared in tokens[start:before], else None."""
    for i in range(start, before - 3):
        if tokens[i].value in ("const", "let", "var") and tokens[i + 1].value == name \
                and jslex.is_punct(tokens[i + 2], "=") and jslex.is_punct(tokens[i + 3], "{"):
            return jslex.object_entries(tokens, i + 3, jslex.matching(tokens, i + 3) + 1)
    return None


def _js_record(tokens, match, k):
    """The table or model the write at tokens[k] goes to: supabase.from("profiles").update -> profiles,
    prisma.user.update -> user; None when the code does not name one."""
    j = k - 2
    if j >= 0 and tokens[j].kind == "name":
        return tokens[j].value
    while j >= 0 and jslex.is_punct(tokens[j], ")") and j in match:
        opener = match[j]
        if opener >= 2 and tokens[opener - 1].value in ("from", "table", "into") \
                and tokens[opener + 1].kind == "str" and opener + 2 == j:
            return tokens[opener + 1].value
        if opener >= 3 and tokens[opener - 1].kind == "name" and jslex.is_punct(tokens[opener - 2], ".", "?."):
            j = opener - 3      # through a call before the write: from("t").select().update(...)
            continue
        break
    return None


def _js_writes(ctx, handler, reads):
    tokens = ctx.tokens(handler.source)
    match = events.pairs(tokens)
    start, end = handler.body
    bound = routedata.bound_names(reads)
    spans = [(read.start, read.end) for read in reads if read.start is not None]
    found = []
    for k in range(start, min(end, len(tokens)) - 2):
        if not (tokens[k].kind == "name" and tokens[k].value in _WRITES and jslex.is_punct(tokens[k + 1], "(")
                and k and jslex.is_punct(tokens[k - 1], ".", "?.")):
            continue
        args = jslex.split_args(tokens, k + 1)
        if not args:
            continue
        entries = jslex.object_entries(tokens, *args[0])
        if entries is None and args[0][1] - args[0][0] == 1 and tokens[args[0][0]].kind == "name":
            entries = _local_object(tokens, start, k, tokens[args[0][0]].value)
        if entries and "data" in entries and tokens[k].value != "insert":
            entries = jslex.object_entries(tokens, *entries["data"]) or {}
        elif entries and tokens[k].value == "upsert" and ("update" in entries or "create" in entries):
            merged = {}     # Prisma's upsert: what it writes is in update and create
            for part in ("update", "create"):
                for column, value in (jslex.object_entries(tokens, *entries[part]) or {} if part in entries else {}).items():
                    merged.setdefault(column, value)
            entries = merged
        record = _js_record(tokens, match, k)
        for column, (a, b) in (entries or {}).items():
            if not _grants(column, record):
                continue
            from_request = any(t.kind == "name" and t.value in bound for t in tokens[a:b]) or any(
                a <= s < b for s, _e in spans)
            literal = tokens[a] if b - a == 1 else None
            paid = literal is not None and (literal.kind == "str" and literal.value.lower() in _PAID_VALUES
                                            or literal.kind == "name" and literal.value == "true")
            found.append(dict(column=column, line=tokens[k].line, from_request=from_request, paid_literal=paid,
                              value=('"%s"' % literal.value if literal is not None and literal.kind == "str"
                                     else literal.value if literal is not None else "")))
    return found


# Python writes

def _py_writes(handler, reads):
    bound = set(routedata.bound_names(reads))
    read_nodes = {id(read.node) for read in reads if read.node is not None}
    found = []

    def from_request(node):
        return any(isinstance(n, ast.Name) and n.id in bound or id(n) in read_nodes for n in ast.walk(node))

    def add(column, value, line, record):
        if not _grants(column, record):
            return
        paid = isinstance(value, ast.Constant) and (value.value is True or isinstance(value.value, str)
                                                    and value.value.lower() in _PAID_VALUES)
        found.append(dict(column=column, line=line, from_request=from_request(value), paid_literal=paid,
                          value=repr(value.value) if isinstance(value, ast.Constant) else ""))

    for node in ast.walk(handler.body):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _WRITES \
                and node.args and isinstance(node.args[0], ast.Dict):
            record = _py_record(node.func.value)
            for key, value in zip(node.args[0].keys, node.args[0].values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    add(key.value, value, node.lineno, record)
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                    add(target.attr, node.value, node.lineno, target.value.id)
    return found


def _py_record(node):
    """The table a Python write goes to: client.table("profiles").update(...) -> profiles; None when unnamed."""
    while isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr in ("table", "from_") and node.args and isinstance(node.args[0], ast.Constant) \
                and isinstance(node.args[0].value, str):
            return node.args[0].value
        node = node.func.value
    return None
