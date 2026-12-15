"""PW-005: paid access decided by a plan the request supplies.

A route (lib.handlers) that reads a plan-like value from the request (query string, body,
headers, cookies; lib.routedata) and decides on it:
- an if, while or assert condition, or a ternary whose branches are not just two fixed
  values, that compares it with a paid value or "free" (plan === "pro", tier !== "free",
  ["pro", "team"].includes(plan)), or tests a yes/no flag such as isPro;
- or such a comparison stored in a name that later decides (const full = plan === "pro").
Plan-like means a name or key made of plan words (plan, tier, pro, premium, paid,
subscription, entitlement, membership, vip) and modifiers (is, has, user, account, current,
selected, x), so mealPlan and workout_plan do not count. Left alone: comparisons that only
produce a label or an analytics value, a condition that checks the value is one of the
known plans (it names both a free and a paid value), a branch that only adds a query
filter, a decision that also tests the plan the server holds for the user with no || or
`or` (tier === "pro" && user.plan !== "pro": _js_server_checked, _py_server_checked), checkout, billing, price, plan, upgrade, subscription and portal routes, routes that
call Stripe, and admin routes.
"""
import ast
import re

from lib import events, finding, handlers, jslex, routedata, trace

CHECK_ID = "PW-005"
PLAN_WORDS = frozenset(("plan", "tier", "pro", "premium", "paid", "subscription", "entitlement", "entitlements",
                        "membership", "vip"))
_MODIFIERS = frozenset(("is", "has", "can", "with", "x", "user", "account", "current", "selected", "my", "the",
                        "billing", "level", "type", "status"))
_NOT_PLAN = frozenset(("id", "ids", "price", "prices", "interval", "period", "currency", "cycle", "name"))
_FLAG_VERBS = frozenset(("is", "has", "can", "with"))
_FLAG_WORDS = frozenset(("pro", "premium", "vip"))
PAID_VALUES = frozenset(("pro", "premium", "paid", "plus", "business", "enterprise", "team", "unlimited", "vip", "gold",
                         "platinum"))
FREE_VALUES = frozenset(("free",))
PAID_OR_FREE = PAID_VALUES | FREE_VALUES
_FILTER_CALLS = frozenset(("eq", "neq", "filter", "where", "match", "is", "in", "in_", "gte", "lte", "gt", "lt",
                           "contains", "order", "filter_by"))
_SKIP_PATH = re.compile(r"(?i)checkout|billing|pric(?:e|es|ing)|/plans?(?:/|$)|upgrade|subscri(?:be|ption)|portal")
_COMPARE = ("===", "==", "!==", "!=")


def plan_like(text):
    words = set(events.words(text))
    return bool(words & PLAN_WORDS) and words <= (PLAN_WORDS | _MODIFIERS) and not words & _NOT_PLAN


def _flag(name):
    """A name that is itself a yes/no about a paid plan: isPro, has_premium, pro (not plan, tier or paid)."""
    words = events.words(name)
    if len(words) == 1:
        return words[0] in _FLAG_WORDS
    return bool(set(words) & PLAN_WORDS) and bool(set(words) & _FLAG_VERBS)


def run(ctx, spec):
    findings = []
    for handler in handlers.handlers(ctx):
        if _SKIP_PATH.search(handler.path) or _stripe(ctx, handler) or routedata.admin_only(ctx, handler):
            continue
        every = routedata.request_reads(ctx, handler)
        reads = [read for read in every if plan_like(read.key) or any(plan_like(name) for name in read.names)]
        if handler.language == "py":
            hit = _py_decision(handler, reads, every)
        else:
            hit = _js_decision(ctx, handler, reads, every) if reads else None
        if hit is None:
            continue
        read, line = hit
        route = "%s %s" % (handler.method, handler.path)
        label = read.key if read.key != "*" else read.names[0]
        here = ctx.location(handler.source, line)
        findings.append(finding.make_finding(
            spec, [here], "code", key="%s:%d" % (route, line),
            actually="%s (%s) reads %s from the %s and decides paid access on it." % (
                route, handler.source, label, read.source),
            trace_steps=[trace.step("entry", "%s takes requests from anyone who can reach it" % route,
                                    ctx.location(handler.file, handler.line)),
                         trace.step("flaw", "It reads %s from the %s, which the visitor writes" % (label, read.source),
                                    ctx.location(handler.source, read.line)),
                         trace.step("flaw", "It decides paid access on that value", here),
                         trace.step("impact", "Anyone can send a paid value and get the paid answer")]))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _stripe(ctx, handler):
    """True when the route calls Stripe: the plan names what to buy or change to."""
    if handler.language == "py":
        for node in ast.walk(handler.body):
            while isinstance(node, (ast.Attribute, ast.Call)):
                node = node.value if isinstance(node, ast.Attribute) else node.func
            if isinstance(node, ast.Name) and node.id == "stripe":
                return True
        return False
    tokens = ctx.tokens(handler.source)
    start, end = handler.body
    return any(tokens[k].value == "stripe" and jslex.is_punct(tokens[k + 1], ".")
               for k in range(start, min(end, len(tokens)) - 1))


# JavaScript

_REQUEST_ROOTS = frozenset(("req", "request", "params", "searchParams", "query", "body", "headers", "cookies",
                            "formData", "form", "args", "data", "payload", "input"))


_HOLDER_WORDS = frozenset(("user", "profile", "account", "session", "subscription", "customer", "member",
                           "membership", "org", "organization", "team", "workspace", "tenant", "me", "viewer", "owner"))


def _held_plan(parts):
    """True for a member chain, root first, that reads the plan of the user the server knows: user.plan,
    profile.tier, session.user.isPro, user.subscription.status (not a plan the request picked: selected.paid)."""
    holders = [word for part in parts[:-1] for word in events.words(part)]
    return len(parts) > 1 and parts[0] not in _REQUEST_ROOTS and bool(_HOLDER_WORDS & set(holders)) \
        and any(plan_like(part) or _flag(part) for part in parts)


def _js_server_checked(tokens, match, lo, hi, bound):
    """True when tokens[lo:hi] (a condition, or the statement a decision sits in) also tests a plan the server holds
    (_held_plan, its root no request value), with no || that would let the request value decide alone:
    tier === "pro" && user.plan !== "pro". The request value then only picks what to ask for."""
    if any(jslex.is_punct(token, "||", "??") for token in tokens[lo:hi]):
        return False
    k = lo
    while k < hi:
        token = tokens[k]
        if token.kind != "name" or (k > lo and jslex.is_punct(tokens[k - 1], ".", "?.")):
            k += 1
            continue
        parts, j = [token.value], k + 1
        while j + 1 < hi and jslex.is_punct(tokens[j], ".", "?.") and tokens[j + 1].kind == "name":
            parts.append(tokens[j + 1].value)
            j += 2
        if parts[0] not in bound and _held_plan(parts):
            return True
        k = j
    return False


def _js_statement(tokens, match, first, start):
    """(lo, hi) of the statement holding tokens[first], inside the handler body that starts at start."""
    lo = first
    while lo > start:
        before = tokens[lo - 1]
        if jslex.is_punct(before, ")", "]") and (lo - 1) in match:
            lo = match[lo - 1]
            continue
        if jslex.is_punct(before, ";", "{", "}"):
            break
        lo -= 1
    return lo, events.statement_end(tokens, match, lo)


def _js_decision(ctx, handler, reads, every=()):
    """(read, line) for the first decision on a plan-like request value, else None. A decision that also tests a plan
    the server holds is none (_js_server_checked)."""
    tokens = ctx.tokens(handler.source)
    match = events.pairs(tokens)
    start, end = handler.body
    bound = set(routedata.bound_names(list(every) or reads))

    def checked(k, context):
        found = _condition_range(tokens, match, k) if context == "condition" else None
        lo, hi = (found[0] + 1, found[1]) if found else _js_statement(tokens, match, k, start)
        return _js_server_checked(tokens, match, lo, hi, bound)
    by_name = {}
    spans = []
    for read in reads:
        if not read.names and read.start is not None and plan_like(read.key):
            spans.append((read.start, read.end, read, _flag(read.key)))
        for name in read.names:
            if plan_like(name) or plan_like(read.key):
                by_name[name] = (read, _flag(name))
    for k in range(start, min(end, len(tokens))):
        token = tokens[k]
        known = by_name.get(token.value)
        if token.kind != "name" or known is None or (k and jslex.is_punct(tokens[k - 1], ".", "?.")):
            continue
        after = tokens[k + 1] if k + 1 < len(tokens) else None
        if jslex.is_punct(after, "=", ":") and not _in_ternary(tokens, k):
            continue
        spans.append((k, k + 1, known[0], known[1]))
    for first, stop, read, flag in sorted(spans, key=lambda span: span[0]):
        if _js_compares(tokens, first, stop, flag) is None:
            continue
        context = _js_context(tokens, match, first, stop)
        if context in ("condition", "ternary") and checked(first, context):
            continue
        if context == "condition" and not _validation(tokens, match, first) \
                and not _filter_branch(tokens, match, first):
            return read, tokens[first].line
        if context == "ternary":
            return read, tokens[first].line
        if isinstance(context, tuple):
            if checked(first, None):
                continue
            name = context[1]
            for k in range(stop, min(end, len(tokens))):
                if tokens[k].value == name and tokens[k].kind == "name" \
                        and not jslex.is_punct(tokens[k - 1], ".", "?.") \
                        and _js_context(tokens, match, k, k + 1) in ("condition", "ternary") \
                        and not _filter_branch(tokens, match, k):
                    return read, tokens[k].line
    return None


def _in_ternary(tokens, k):
    """True when a ':' after tokens[k] closes a ternary, not an object key."""
    j = k - 1
    while j >= 0 and not jslex.is_punct(tokens[j], ";", "{", "}", ","):
        if jslex.is_punct(tokens[j], "?"):
            return True
        j -= 1
    return False


def _paid_literal(token, flag):
    if token.kind == "str":
        return token.value.lower() in PAID_OR_FREE
    return flag and token.kind == "name" and token.value == "true"


def _js_compares(tokens, first, stop, flag):
    """"compare" when the value at tokens[first:stop] is compared with a paid or free value, "flag" when it is a
    yes/no flag, else None."""
    while stop + 1 < len(tokens) and jslex.is_punct(tokens[stop], ".", "?.") and tokens[stop + 1].kind == "name":
        stop += 2
    after = tokens[stop] if stop < len(tokens) else None
    before = tokens[first - 1] if first else None
    if after is not None and jslex.is_punct(after, *_COMPARE) and stop + 1 < len(tokens) \
            and _paid_literal(tokens[stop + 1], flag):
        return "compare"
    if before is not None and jslex.is_punct(before, *_COMPARE) and first >= 2 \
            and _paid_literal(tokens[first - 2], flag):
        return "compare"
    if first >= 4 and jslex.is_punct(before, "(") and tokens[first - 2].value == "includes" \
            and jslex.is_punct(tokens[first - 4], "]"):
        j = first - 4
        while j >= 0 and not jslex.is_punct(tokens[j], "["):
            if _paid_literal(tokens[j], False):
                return "compare"
            j -= 1
    if flag:
        return "flag"
    return None


def _js_context(tokens, match, first, stop):
    """Where a comparison or flag sits: "condition" (an if or while), "ternary" (a ?: whose branches are not both
    fixed values, or && and ||), ("assigned", name) for `const name = ...`, or None (a label, an analytics value,
    an argument)."""
    j = first
    while True:
        j = events.enclosing(tokens, match, j)
        if j is None or not jslex.is_punct(tokens[j], "("):
            break
        if j > 0 and tokens[j - 1].value in ("if", "while"):
            return "condition"
    end = stop
    while end < len(tokens) and not jslex.is_punct(tokens[end], "?", ";", ",", ")", "}", "]", ":", "&&", "||"):
        if tokens[end].kind == "punct" and tokens[end].value in jslex.OPEN and end in match:
            end = match[end]
        end += 1
    if end < len(tokens) and jslex.is_punct(tokens[end], "?"):
        colon = end + 1
        while colon < len(tokens) and not jslex.is_punct(tokens[colon], ":"):
            if tokens[colon].kind == "punct" and tokens[colon].value in jslex.OPEN and colon in match:
                colon = match[colon]
            colon += 1
        fixed = colon == end + 2 and tokens[end + 1].kind in ("str", "num") and colon + 1 < len(tokens) \
            and tokens[colon + 1].kind in ("str", "num")
        return None if fixed else "ternary"
    if end < len(tokens) and jslex.is_punct(tokens[end], "&&", "||"):
        return "ternary"
    k = first - 1
    while k >= 0 and (tokens[k].value == "await" or jslex.is_punct(tokens[k], "!", "(")):
        k -= 1
    if k >= 1 and jslex.is_punct(tokens[k], "=") and tokens[k - 1].kind == "name":
        return ("assigned", tokens[k - 1].value)
    return None


def _condition_range(tokens, match, first):
    j = first
    while True:
        j = events.enclosing(tokens, match, j)
        if j is None:
            return None
        if jslex.is_punct(tokens[j], "(") and j > 0 and tokens[j - 1].value in ("if", "while") and j in match:
            return j, match[j]


def _validation(tokens, match, first):
    """True when the condition names both a free and a paid value: a check that the plan is a known one."""
    found = _condition_range(tokens, match, first)
    if found is None:
        return False
    values = {t.value.lower() for t in tokens[found[0]:found[1]] if t.kind == "str"}
    return bool(values & FREE_VALUES) and bool(values & PAID_VALUES)


def _filter_branch(tokens, match, first):
    """True when the if's branch only adds a query filter (q = q.eq("plan", plan))."""
    found = _condition_range(tokens, match, first)
    if found is None:
        return False
    branch_start = found[1] + 1
    branch_end = events.statement_end(tokens, match, branch_start)
    branch = tokens[branch_start:branch_end]
    if any(t.kind == "name" and t.value in ("return", "json", "send", "Response", "NextResponse") for t in branch):
        return False
    return any(t.kind == "name" and t.value in _FILTER_CALLS for t in branch)


# Python

def _py_decision(handler, reads, every):
    names = {name: read for read in reads for name in read.names}
    attrs = {read.names[0]: read for read in every if read.source == "body" and read.names}
    nodes = {id(read.node): read for read in reads if read.node is not None and not isinstance(read.node, ast.arg)}
    bound = set(routedata.bound_names(every)) | set(names) | set(attrs)
    derived = {}
    for node in ast.walk(handler.body):
        if isinstance(node, ast.Assign) and isinstance(node.value, (ast.Compare, ast.BoolOp)) \
                and _py_server_checked(node.value, bound):
            continue
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Compare):
            hit = _py_compared(node.value, names, attrs, nodes)
            if hit is not None:
                derived.update({t.id: hit for t in node.targets if isinstance(t, ast.Name)})
    for node in ast.walk(handler.body):
        if isinstance(node, (ast.If, ast.While, ast.Assert)):
            if isinstance(node, ast.If) and _py_filter_branch(node) or _py_server_checked(node.test, bound):
                continue
            for part in _operands(node.test):
                if isinstance(part, ast.Compare):
                    if _py_validation(node.test):
                        continue
                    hit = _py_compared(part, names, attrs, nodes)
                    if hit is not None:
                        return hit, node.lineno
                else:
                    if isinstance(part, ast.Name) and part.id in derived:
                        return derived[part.id], node.lineno
                    hit = _py_candidate(part, names, attrs, nodes)
                    if hit is not None and hit[1]:
                        return hit[0], node.lineno
        if isinstance(node, ast.IfExp) and isinstance(node.test, ast.Compare) \
                and not (isinstance(node.body, ast.Constant) and isinstance(node.orelse, ast.Constant)) \
                and not _py_server_checked(node.test, bound):
            hit = _py_compared(node.test, names, attrs, nodes)
            if hit is not None:
                return hit, node.lineno
    return None


def _py_server_checked(test, bound):
    """True when the test also reads a plan the server holds (_held_plan: user.plan, user.is_pro), its root no request
    value, with no `or` that would let the request value decide alone."""
    if any(isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) for node in ast.walk(test)):
        return False
    for node in ast.walk(test):
        if isinstance(node, ast.Attribute):
            parts, inner = [], node
            while isinstance(inner, ast.Attribute):
                parts.insert(0, inner.attr)
                inner = inner.value
            if isinstance(inner, ast.Name) and inner.id not in bound and _held_plan([inner.id] + parts):
                return True
    return False


def _py_compared(compare, names, attrs, nodes):
    sides = [compare.left] + compare.comparators
    hit = next((x for x in (_py_candidate(side, names, attrs, nodes) for side in sides) if x), None)
    if hit is not None and any(_py_paid(side) for side in sides):
        return hit[0]
    return None


def _py_candidate(node, names, attrs, nodes):
    """(read, is a flag) when a node is a plan-like request value, else None."""
    if isinstance(node, ast.Name) and node.id in names:
        return names[node.id], _flag(node.id)
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in attrs \
            and plan_like(node.attr):
        read = attrs[node.value.id]
        return routedata.Read(node.attr, node.lineno, [node.attr], read.source, node=node), _flag(node.attr)
    if id(node) in nodes:
        return nodes[id(node)], False
    return None


def _py_paid(node):
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and node.value.lower() in PAID_OR_FREE
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(_py_paid(element) for element in node.elts)
    return False


def _py_validation(test):
    values = {n.value.lower() for n in ast.walk(test) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    return bool(values & FREE_VALUES) and bool(values & PAID_VALUES)


def _py_filter_branch(node):
    """True when the if's body only adds query filters and does not return."""
    if any(isinstance(n, ast.Return) for statement in node.body for n in ast.walk(statement)):
        return False
    calls = [handlers._name(n) for statement in node.body for n in ast.walk(statement) if isinstance(n, ast.Call)]
    return bool(calls) and any(call in _FILTER_CALLS for call in calls)


def _operands(test):
    """The plain operands of a test: x, not x, x and y, x or y."""
    if isinstance(test, ast.BoolOp):
        return [part for value in test.values for part in _operands(value)]
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _operands(test.operand)
    return [test]
