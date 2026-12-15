"""PAY-003: entitlement checks that fail open (not-free means paid, paid defaults, catch returns true).

Each shape counts only where it decides access: inside a function whose name says it does
(an is, has, can or check verb with a paid word such as pro, premium, plan or access, or
anything about entitlement), or assigned to a name like that. A paid default read from
the request (a pricing page's selected plan) is not an entitlement. A catch that returns
true in a function whose true answer denies access (hasReachedPlanLimit, isFeatureLocked,
is_over_plan_quota, isNotPro: denies) fails closed and is not reported.
"""
import ast
import re

from lib import events, finding, jslex, trace

CHECK_ID = "PAY-003"
_PLAN = re.compile(r"plan|tier|subscription|entitlement|membership", re.I)
_PAID = ("pro", "premium", "paid", "plus", "business", "enterprise", "team", "unlimited")
_VERBS = frozenset(("is", "has", "can", "check", "should"))
_PAID_WORDS = frozenset(("pro", "premium", "paid", "plus", "plan", "tier", "subscribed", "subscriber", "subscription",
                         "active", "access", "member", "membership", "license", "licensed", "feature", "features",
                         "unlocked", "vip", "upgraded", "business", "enterprise"))
_ACCESS_WORDS = frozenset(("pro", "premium", "paid", "unlocked", "access", "vip", "subscribed", "member", "licensed",
                           "allowed"))
# Words that make a true answer a denial (hasReachedPlanLimit, isFeatureLocked, is_over_plan_quota), and those that
# turn the answer round (isNotPro, hasNoAccess): a catch that returns true there fails closed.
_DENY_WORDS = frozenset(("locked", "reached", "exceeded", "exceeds", "exceed", "over", "hit", "exhausted", "beyond",
                         "blocked", "denied", "restricted", "limited", "expired", "lapsed", "canceled", "cancelled",
                         "suspended", "inactive", "unpaid", "overdue", "downgraded", "paywall", "paywalled", "gated",
                         "lacks", "lacking", "missing", "needs", "need"))
_NEGATIONS = frozenset(("not", "no", "non", "without"))
_REQUEST_WORDS = frozenset(("search", "params", "query", "args", "form", "body", "request", "req", "props", "input",
                            "url", "location", "router", "cookies"))
_STOP_WORDS = frozenset(("return", "await", "typeof", "void", "new", "case", "in", "of", "yield", "throw", "else"))
_LOOK_FOR = r"(?i)plan|tier|subscription|entitle"
_SHAPES = {
    "not_free": ("A plan that is not exactly \"free\" counts as paid",
                 "%s grants paid access whenever the plan is not \"free\", so a missing or unknown plan gets in."),
    "paid_default": ("A missing plan is filled in with a paid plan",
                     "%s fills in a missing plan with a paid one, so accounts with no plan get paid access."),
    "catch_true": ("A failed plan lookup counts as paid",
                   "%s returns true from an access check when the plan lookup fails."),
}


def decides_access(name, strict=True):
    """True for names like isPro, hasAccess, canUseFeature, user_is_premium or checkEntitlement.

    Strict (for a catch that returns true): a verb and a paid word, or entitlement. Otherwise
    (for a plan compared with "free" or given a paid default): a verb or an access word alone,
    since the plan in the expression already says what is being decided.
    """
    found = set(events.words(name))
    if any(word.startswith("entitle") for word in found):
        return True
    if strict:
        return bool(_VERBS & found) and bool(_PAID_WORDS & found)
    return bool((_VERBS | _ACCESS_WORDS) & found)


def denies(name):
    """True when a true answer from a function so named denies paid access: it says the limit is reached, the
    feature locked or the plan expired (hasReachedPlanLimit, isFeatureLocked, is_over_plan_quota), or it asks the
    question the other way round (isNotPro, hasNoAccess). Two such words cancel out (isNotLocked)."""
    found = events.words(name)
    return sum(word in _DENY_WORDS or word in _NEGATIONS for word in found) % 2 == 1


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        for line, shape in _js_shapes(ctx.tokens(rel)):
            findings.append(_finding(ctx, spec, rel, line, shape))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            for line, shape in _py_shapes(tree):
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
                     trace.step("impact", "Visitors who are signed out, or whose plan did not load, get paid features")],
        actually=actually % rel,
    )


def _operand(tokens, match, i, step):
    """Tokens of the operand next to the operator at i, read whole: u.plan!, (u.plan as string), getPlan(u)."""
    found, k = [], i + step
    while 0 <= k < len(tokens):
        token = tokens[k]
        if token.kind == "punct" and token.value in (jslex.CLOSE if step < 0 else jslex.OPEN) and k in match:
            low, high = sorted((k, match[k]))
            found += tokens[low:high + 1]
            k = match[k] + step
        elif token.kind in ("name", "str", "num") and token.value not in _STOP_WORDS:
            found.append(token)
            k += step
        elif jslex.is_punct(token, ".", "?.") or (jslex.is_punct(token, "!") and step < 0 and k > 0
                                                   and (tokens[k - 1].kind == "name" or tokens[k - 1].value in jslex.CLOSE)):
            found.append(token)
            k += step
        else:
            break
    return found


def _plan_like(operand):
    return any(token.kind in ("name", "str") and _PLAN.search(token.value) for token in operand)


def _from_request(operand):
    return any(token.kind == "name" and _REQUEST_WORDS & set(events.words(token.value)) for token in operand)


def _assigned_to_access(tokens, i):
    """True when the expression at i is assigned to (or is the property value of) an access-like name."""
    for k in range(i - 1, max(i - 16, -1), -1):
        token = tokens[k]
        if token.kind == "punct" and token.value in (";", "{", "}"):
            return False
        if jslex.is_punct(token, "=", ":") and k > 0 and tokens[k - 1].kind == "name":
            return decides_access(tokens[k - 1].value, strict=False)
    return False


def _access_ranges(tokens, strict, closed=False):
    """Bodies of the functions whose name decides access; with closed, not those where true denies (denies)."""
    return [body for name, bodies in events.js_functions(tokens).items() if decides_access(name, strict)
            and not (closed and denies(name)) for body in bodies]


def _js_shapes(tokens):
    match = events.pairs(tokens)
    ranges = _access_ranges(tokens, strict=False)

    def deciding(i):
        return any(start <= i < end for start, end in ranges) or _assigned_to_access(tokens, i)
    found = []
    for i, token in enumerate(tokens):
        if token.kind != "punct" or not 0 < i < len(tokens) - 1:
            continue
        if token.value in ("!==", "!="):
            for free, other in ((tokens[i + 1], _operand(tokens, match, i, -1)),
                                (tokens[i - 1], _operand(tokens, match, i, 1))):
                if free.kind == "str" and free.value.lower() == "free" and _plan_like(other) and deciding(i):
                    found.append((token.line, "not_free"))
        elif token.value in ("??", "||"):
            right, left = tokens[i + 1], _operand(tokens, match, i, -1)
            if right.kind == "str" and right.value.lower() in _PAID and _plan_like(left) \
                    and (deciding(i) or not _from_request(left)):
                found.append((token.line, "paid_default"))
    for start, end in _access_ranges(tokens, strict=True, closed=True):
        found += [(line, "catch_true") for line in _js_catch_true(tokens, match, start, end)]
    return sorted(set(found))


def _js_catch_true(tokens, match, start, end):
    """Lines of `catch {... return true }` and `.catch(() => true)` inside tokens[start:end]."""
    lines = []
    for i in range(start, end):
        token = tokens[i]
        if token.kind != "name" or token.value != "catch":
            continue
        if i and jslex.is_punct(tokens[i - 1], ".", "?.") and i + 1 < end and jslex.is_punct(tokens[i + 1], "("):
            close = match.get(i + 1, end)
            body = tokens[i + 2:close]
            arrow = next((k for k, t in enumerate(body) if jslex.is_punct(t, "=>")), None)
            if arrow is not None and arrow + 1 < len(body) and body[arrow + 1].kind == "name" \
                    and body[arrow + 1].value == "true":
                lines.append(token.line)
                continue
            if _returns_true(body):
                lines.append(token.line)
            continue
        k = i + 1
        if k < end and jslex.is_punct(tokens[k], "(") and k in match:
            k = match[k] + 1
        if k < end and jslex.is_punct(tokens[k], "{") and k in match and _returns_true(tokens[k + 1:match[k]]):
            lines.append(token.line)
    return lines


def _returns_true(body):
    return any(t.kind == "name" and t.value == "return" and k + 1 < len(body) and body[k + 1].kind == "name"
               and body[k + 1].value == "true" for k, t in enumerate(body))


def _py_text(node):
    """Names, attributes and string subscripts of an expression, joined for a plan-name test."""
    parts = []
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            parts.append(child.id)
        elif isinstance(child, ast.Attribute):
            parts.append(child.attr)
        elif isinstance(child, ast.Constant) and isinstance(child.value, str):
            parts.append(child.value)
    return " ".join(parts)


def _is_free(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.lower() == "free"
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return any(_is_free(item) for item in node.elts)
    return False


def _py_deciding(parents, node):
    """True when node sits in an access function or is assigned to an access-like name."""
    current = node
    while id(current) in parents:
        parent = parents[id(current)]
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return decides_access(parent.name, strict=False)
        if isinstance(parent, ast.Assign) and any(isinstance(target, ast.Name) and decides_access(target.id, strict=False)
                                                  for target in parent.targets):
            return True
        if isinstance(parent, ast.keyword) and parent.arg and decides_access(parent.arg, strict=False):
            return True
        current = parent
    return False


def _py_shapes(tree):
    parents = events.py_parents(tree)
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            sides = [node.left] + list(node.comparators)
            for op, left, right in zip(node.ops, sides, sides[1:]):
                if isinstance(op, (ast.NotEq, ast.NotIn)):
                    for value, other in ((right, left), (left, right)):
                        if _is_free(value) and _PLAN.search(_py_text(other)) and _py_deciding(parents, node):
                            found.append((node.lineno, "not_free"))
        elif isinstance(node, ast.Call) and len(node.args) >= 2:
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            key, default, source = None, None, None
            if name == "get":
                key, default = node.args[0], node.args[1]
                source = node.func.value if isinstance(node.func, ast.Attribute) else None
            elif name == "getattr" and len(node.args) == 3:
                key, default, source = node.args[1], node.args[2], node.args[0]
            if isinstance(key, ast.Constant) and isinstance(key.value, str) and _PLAN.search(key.value) \
                    and isinstance(default, ast.Constant) and isinstance(default.value, str) \
                    and default.value.lower() in _PAID:
                from_request = source is not None and _REQUEST_WORDS & set(events.words(_py_text(source)))
                if _py_deciding(parents, node) or not from_request:
                    found.append((node.lineno, "paid_default"))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and decides_access(node.name) \
                and not denies(node.name):
            for handler in ast.walk(node):
                if isinstance(handler, ast.ExceptHandler) and any(
                        isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Constant) and stmt.value.value is True
                        for stmt in ast.walk(handler)):
                    found.append((handler.lineno, "catch_true"))
    return sorted(set(found))
