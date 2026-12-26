"""PAY-003: entitlement checks that fail open (not-free means paid, paid defaults, catch returns true).

Each shape counts only where it decides access: inside a function whose name says it does
(an is, has, can or check verb with a paid word such as pro, premium, plan or access, or
anything about entitlement), or assigned to a name like that. Names of upgrade and billing
flow helpers (canCancelAtPeriodEnd, isTrialConversion, isSwitchAtPeriodEndCta) and of lists
(paidPlans, useFolderAccessRequests) do not decide access. A comparison with "free" behind a
truthiness test of the same value (`plan && plan !== "free"`) denies a missing plan. A paid
default read from the request (a pricing page's selected plan), or only shown (in a template
string, a JSX attribute such as name, label or key, or an argument of a call that builds a
label, toast, translation, URL query or JSON text), is not an entitlement. A catch that
returns true in a function whose true answer denies access (hasReachedPlanLimit,
isFeatureLocked, is_over_plan_quota, isNotPro: denies) fails closed and is not reported.

A plan that can only hold known values is neither missing nor unknown (_known_plan): a field the Prisma schema makes a
required enum, read from an object named for its model (team.plan when model Team has `plan Plan @default(FREE)`), a
value TypeScript declares to be that enum, or one a function of the file returns only as string literals. It counts
when the value compared with is one of them and none of the others names a lapsed or unpaid state (EXPIRED,
PAST_DUE). A paid default for the tier something needs (MODEL_MIN_TIER[id] ?? "pro") fails closed, one for a plan held
before (previousPlan) grants nothing, and a fallback for a plan's name, JSX text or a function named for display
(getPremiumTierName) is only shown. "active" alone is no paid word in an access check's name (hasActiveSession).
"""
import ast
import re

from lib import events, finding, jslex, trace

CHECK_ID = "PAY-003"
_PLAN = re.compile(r"plan|tier|subscription|entitlement|membership", re.I)
_PAID = ("pro", "premium", "paid", "plus", "business", "enterprise", "team", "unlimited")
_VERBS = frozenset(("is", "has", "can", "check", "should"))
# "active" alone is no paid word (hasActiveSession); hasActiveSubscription and hasActivePlan name the plan.
_PAID_WORDS = frozenset(("pro", "premium", "paid", "plus", "plan", "tier", "subscribed", "subscriber", "subscription",
                         "trial", "access", "member", "membership", "license", "licensed", "feature", "features",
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
# Upgrade and billing flow helpers decide which button, modal or charge to show, not who gets in, unless they also
# name a grant; a name ending in a collection is a list of plans or a fetch, not a decision.
_FLOW_WORDS = frozenset(("cancel", "cancels", "canceling", "cancelling", "conversion", "convert", "converting",
                         "switch", "switching", "continue", "cta", "upgrade", "upgrading", "downgrade", "downgrading",
                         "checkout", "period", "renew", "renewal", "prorate", "proration", "refund", "purchase", "buy",
                         "modal", "button", "banner", "toast"))
_GRANT_WORDS = frozenset(("access", "unlocked", "allowed", "use", "entitled"))
_COLLECTIONS = frozenset(("plans", "tiers", "prices", "products", "options", "items", "list", "requests", "rows",
                          "cards", "invoices", "subscriptions"))
# A fallback only shown: a JSX attribute or a call named for text, a URL or serialised data.
_DISPLAY_WORDS = frozenset(("name", "label", "title", "text", "message", "toast", "format", "stringify", "log", "query",
                            "params", "param", "href", "url", "display", "description", "caption", "heading",
                            "tooltip", "placeholder", "alt", "key", "t", "translate", "print", "aria"))
# A plan's name, and the names of functions that build text: a fallback there is only shown.
_NAME_FIELDS = frozenset(("name", "label", "title", "displayname", "display_name"))
_DISPLAY_FUNCTION_WORDS = frozenset(("name", "label", "title", "text", "display", "format", "caption", "heading",
                                     "description"))
# Words of the tier something needs, where a paid default asks for more and fails closed, and of a plan held before.
_REQUIREMENT_WORDS = frozenset(("min", "minimum", "required", "requires", "require", "requirement", "needed", "lowest"))
_PAST_WORDS = frozenset(("previous", "old", "former", "prior"))
# Words of an enum value that is no paid plan: a value that is not "free" may still be one of these.
_LAPSED_WORDS = frozenset(("none", "unknown", "pending", "incomplete", "past", "due", "free", "cancel", "ended",
                           "deleted", "disabled", "banned", "revoked"))
# Words of an object that holds what a client sent or a token carried, not a row the schema types.
_UNTYPED_WORDS = frozenset(("session", "token", "jwt", "claims", "payload", "metadata", "cookie", "cookies"))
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
    since the plan in the expression already says what is being decided; but not an upgrade or
    billing flow helper (canCancelAtPeriodEnd, isTrialConversion, isSwitchAtPeriodEndCta) unless
    it names a grant such as access, nor a list (paidPlans, useFolderAccessRequests).
    """
    ordered = events.words(name)
    found = set(ordered)
    if any(word.startswith("entitle") for word in found):
        return True
    if strict:
        return bool(_VERBS & found) and bool(_PAID_WORDS & found)
    if _FLOW_WORDS & found and not _GRANT_WORDS & found:
        return False
    if not _VERBS & found and ordered and ordered[-1] in _COLLECTIONS:
        return False
    return bool((_VERBS | _ACCESS_WORDS) & found)


def denies(name):
    """True when a true answer from a function so named denies paid access: it says the limit is reached, the
    feature locked or the plan expired (hasReachedPlanLimit, isFeatureLocked, is_over_plan_quota), or it asks the
    question the other way round (isNotPro, hasNoAccess). Two such words cancel out (isNotLocked)."""
    found = events.words(name)
    return sum(word in _DENY_WORDS or word in _NEGATIONS for word in found) % 2 == 1


def prisma_enums(ctx):
    """({field: {model words: values}}, {enum: values}) from the project's Prisma schema: each field that is a
    required enum in every model holding a field of that name (not `Plan?` nor `Plan[]`), by the words of each such
    model's name, and the values of every enum."""
    enums, models = {}, []
    for rel in ctx.files:
        if not rel.endswith(".prisma") or events.is_test(rel):
            continue
        text = re.sub(r"//[^\n]*", "", ctx.read(rel))
        for name, body in events.prisma_blocks(text, "enum"):
            enums[name] = {line.split()[0] for line in body.splitlines()
                           if line.strip() and not line.strip().startswith("@@")}
        models += events.prisma_blocks(text, "model")
    fields, open_fields = {}, set()
    for model, body in models:
        for line in body.splitlines():
            parts = line.split()
            if len(parts) < 2 or parts[0].startswith("@@"):
                continue
            if parts[1] in enums:
                fields.setdefault(parts[0], {})[tuple(events.words(model))] = enums[parts[1]]
            else:
                open_fields.add(parts[0])     # optional (Plan?), a list (Plan[]) or not an enum
    return {name: held for name, held in fields.items() if name not in open_fields}, enums


def run(ctx, spec):
    findings = []
    prisma = prisma_enums(ctx)
    for rel in events.js_files(ctx):
        for line, shape in _js_shapes(ctx.tokens(rel), prisma):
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


def _assigned_to_access(tokens, i, match=None):
    """True when the expression at i is assigned to (or is the property value of) an access-like name. A bracketed
    group on the way is passed over whole, so the parameters of an arrow function (`(plan: Plan, isTrialing:
    boolean) =>`) are not read as the assignment."""
    k, steps = i - 1, 0
    while k >= 0 and steps < 16:
        token = tokens[k]
        if token.kind == "punct" and token.value in (";", "{", "}"):
            return False
        if match is not None and token.kind == "punct" and token.value in (")", "]") and k in match:
            k = match[k] - 1
            steps += 1
            continue
        if jslex.is_punct(token, "=", ":") and k > 0 and tokens[k - 1].kind == "name":
            return decides_access(tokens[k - 1].value, strict=False)
        k -= 1
        steps += 1
    return False


def _access_ranges(tokens, strict, closed=False):
    """Bodies of the functions whose name decides access; with closed, not those where true denies (denies)."""
    return [body for name, bodies in events.js_functions(tokens).items() if decides_access(name, strict)
            and not (closed and denies(name)) for body in bodies]


def _js_shapes(tokens, prisma=({}, {})):
    match = events.pairs(tokens)
    ranges = _access_ranges(tokens, strict=False)
    functions = events.js_functions(tokens)
    display = [body for name, bodies in functions.items() if _display_function(name) for body in bodies]

    def deciding(i):
        return any(start <= i < end for start, end in ranges) or _assigned_to_access(tokens, i, match)
    found = []
    for i, token in enumerate(tokens):
        if token.kind != "punct" or not 0 < i < len(tokens) - 1:
            continue
        if token.value in ("!==", "!="):
            left_start = _left_start(tokens, match, i)
            for free, other, start in ((tokens[i + 1], tokens[left_start:i], left_start),
                                       (tokens[i - 1], _operand(tokens, match, i, 1), i - 1)):
                if free.kind == "str" and free.value.lower() == "free" and _plan_like(other) and deciding(i) \
                        and not _guarded(tokens, match, start, other) \
                        and not _known_plan(tokens, match, functions, other, free.value, prisma, start):
                    found.append((token.line, "not_free"))
        elif token.value in ("??", "||"):
            right, left = tokens[i + 1], _operand(tokens, match, i, -1)
            if right.kind == "str" and right.value.lower() in _PAID and _plan_like(left) \
                    and not _no_grant(tokens, match, i, left) \
                    and not _only_shown(tokens, match, i, left, display) \
                    and (deciding(i) or not (_from_request(left) or _shown(tokens, match, i))):
                found.append((token.line, "paid_default"))
    for start, end in _access_ranges(tokens, strict=True, closed=True):
        found += [(line, "catch_true") for line in _js_catch_true(tokens, match, start, end)]
    return sorted(set(found))


def _display_function(name):
    """True for a function named for the text it builds: getPremiumTierName, getDisplayNameFromPlan, formatPlan."""
    found = events.words(name)
    return bool(found) and (found[-1] in _DISPLAY_FUNCTION_WORDS or bool({"display", "format"} & set(found)))


def _only_shown(tokens, match, i, left, display):
    """True when the paid fallback at the operator i is only shown: for a plan's name (plan?.name ?? "paid"), as JSX
    text between tags (<dd>{limits.tokens ?? "Unlimited"}</dd>), or inside a function named for display."""
    if len(left) > 1 and left[0].kind == "name" and left[0].value.lower() in _NAME_FIELDS:
        return True             # left is read from the operator back, so its first token is the property read
    if any(start <= i < end for start, end in display):
        return True
    opener = events.enclosing(tokens, match, i)
    if opener is not None and opener > 0 and tokens[opener].value == "{" and jslex.is_punct(tokens[opener - 1], ">"):
        close = match.get(opener)
        return close is not None and close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], "<", "</")
    return False


def _no_grant(tokens, match, i, left):
    """True when the paid default at the operator i is not the plan someone holds now: the tier something needs,
    named on the value it defaults (MODEL_MIN_TIER[id] ?? "pro") or on the name it is given (minTier: x ?? "pro"),
    where asking for more fails closed; or a plan held before (previousPlan: ws.plan ?? "paid")."""
    words = set()
    for token in left:
        if token.kind == "name":
            words.update(events.words(token.value))
    given = set()
    k = _left_start(tokens, match, i) - 1
    if k > 0 and jslex.is_punct(tokens[k], "=", ":") and tokens[k - 1].kind == "name":
        given = set(events.words(tokens[k - 1].value))
    return bool(_REQUIREMENT_WORDS & (words | given) or _PAST_WORDS & given)


def _known_plan(tokens, match, functions, operand, literal, prisma, at):
    """True when the operand compared with literal can only hold known values, literal among them, and none of the
    others names a lapsed or unpaid state (_plan_values)."""
    values = _plan_values(tokens, match, functions, operand, prisma, at)
    return bool(values) and literal in values and not any(
        _LAPSED_WORDS & set(events.words(value)) or _DENY_WORDS & set(events.words(value))
        for value in values if value != literal)


def _plan_values(tokens, match, functions, operand, prisma, at, depth=0):
    """The values the operand can hold, or None when they are not known: a required Prisma enum field read from an
    object named for its model (team.plan); or a const of the file set to one, to a call of a function whose
    declared return type is a Prisma enum or that returns only string literals, or declared as such an enum."""
    fields, enums = prisma
    values = [token.value for token in operand]
    if len(values) >= 3 and all(token.kind == "name" or token.value == "." for token in operand):
        held = fields.get(values[-1])
        words = [word for value in values[:-1] if value != "." for word in events.words(value)]
        if held and not (_UNTYPED_WORDS | _REQUEST_WORDS) & set(words):
            owner = events.words(values[-3])
            for model, found in held.items():
                if tuple(owner[-len(model):]) == model:
                    return found
        return None
    if len(operand) != 1 or operand[0].kind != "name" or depth > 1:
        return None
    name = operand[0].value
    k = _const_in_scope(tokens, match, name, at)
    if k is None or k + 1 >= len(tokens):
        return None
    k += 1
    if jslex.is_punct(tokens[k], ":") and k + 2 < len(tokens) and tokens[k + 1].value in enums \
            and jslex.is_punct(tokens[k + 2], "=", ";"):
        return enums[tokens[k + 1].value]           # const plan: Plan = ...
    if not jslex.is_punct(tokens[k], "="):
        return None
    k += 1
    if k < len(tokens) and tokens[k].kind == "name" and tokens[k].value == "await":
        k += 1
    if k + 1 < len(tokens) and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "(") \
            and (k + 1) in match and len(functions.get(tokens[k].value, ())) == 1:
        return _returned(tokens, match, functions[tokens[k].value][0], enums)
    end = k
    while end < len(tokens) and (tokens[end].kind == "name" or jslex.is_punct(tokens[end], ".")):
        end += 1
    if end < len(tokens) and jslex.is_punct(tokens[end], ";"):
        return _plan_values(tokens, match, functions, tokens[k:end], prisma, k, depth + 1)
    return None


def _const_in_scope(tokens, match, name, at):
    """The index of name in the `const name` it means at tokens[at], or None: the nearest one declared in a block that
    holds tokens[at], with nothing between them that gives the name another meaning there (a let or var, or a
    function around tokens[at] with a parameter of that name)."""
    for k in range(at - 1, 0, -1):
        if tokens[k].kind != "name" or tokens[k].value != name:
            continue
        before = tokens[k - 1]
        if before.kind == "name" and before.value in ("const", "let", "var"):
            opener = events.enclosing(tokens, match, k)
            if opener is not None and not opener < at < match.get(opener, -1):
                continue        # another block's
            return k if before.value == "const" else None
        if _parameter_around(tokens, match, k, at):
            return None
    return None


def _parameter_around(tokens, match, k, at):
    """True when tokens[k] stands in the parameters of a function whose body holds tokens[at]."""
    opener, close = events.enclosing(tokens, match, k), k
    while opener is not None:
        if tokens[opener].value == "(":
            close = match[opener]
        opener = events.enclosing(tokens, match, opener) if tokens[opener].value != "(" else None
    if close == k and not (k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], "=>")):
        return False            # no parentheses around it, and not `plan => ...`
    word = tokens[match[close] - 1].value if close != k and match[close] else ""
    if word in ("if", "while", "for", "switch", "catch"):
        return False
    j = close + 1
    while j < at and not jslex.is_punct(tokens[j], "{", "=>", ";"):
        j += 1                  # a return type
    if j >= at:
        return False
    if jslex.is_punct(tokens[j], "=>"):
        if not jslex.is_punct(tokens[j + 1], "{"):
            holder = events.enclosing(tokens, match, j)
            inside = holder is None or at < match.get(holder, len(tokens))
            return inside and not any(jslex.is_punct(token, ";") for token in tokens[j:at])
        j += 1
    return jslex.is_punct(tokens[j], "{") and at < match.get(j, -1)


def _returned(tokens, match, body, enums):
    """The values a function can return: its declared return type's, when that is a Prisma enum (`): Plan {`); else
    the string literals it returns, when it returns nothing else and ends in such a return. None otherwise."""
    start, end = body
    if start >= 3 and jslex.is_punct(tokens[start - 1], "{") and tokens[start - 2].value in enums \
            and jslex.is_punct(tokens[start - 3], ":"):
        return enums[tokens[start - 2].value]
    inner = tokens[start:end]
    if any(token.kind == "name" and token.value == "function" or jslex.is_punct(token, "=>") for token in inner):
        return None
    found = set()
    for k, token in enumerate(inner):
        if token.kind == "name" and token.value == "return":
            if k + 1 >= len(inner) or inner[k + 1].kind != "str" \
                    or not (k + 2 >= len(inner) or jslex.is_punct(inner[k + 2], ";", "}")):
                return None
            found.add(inner[k + 1].value)
    tail = [token for token in inner if not jslex.is_punct(token, ";")][-2:]
    if len(tail) != 2 or tail[0].value != "return" or tail[1].kind != "str":
        return None             # it may run off its end and return undefined
    return found


def _left_start(tokens, match, i):
    """Index where the operand left of the operator at i starts, read as _operand reads it."""
    k, start = i - 1, i
    while k >= 0:
        token = tokens[k]
        if token.kind == "punct" and token.value in jslex.CLOSE and k in match:
            start = match[k]
            k = match[k] - 1
        elif token.kind in ("name", "str", "num") and token.value not in _STOP_WORDS:
            start = k
            k -= 1
        elif jslex.is_punct(token, ".", "?.") or (jslex.is_punct(token, "!") and k > 0 and (
                tokens[k - 1].kind == "name" or tokens[k - 1].value in jslex.CLOSE)):
            start = k
            k -= 1
        else:
            break
    return start


def _same(left, right):
    """True when two operands read the same value: plan and plan, user?.plan and user.plan!."""
    def norm(tokens):
        return [("." if token.value == "?." else token.value) for token in tokens if token.value != "!"]
    return bool(left) and norm(left) == norm(right)


def _guarded(tokens, match, start, operand):
    """True when the comparison starting at start is joined by && to a truthiness test of the same value
    (`plan && plan !== "free"`, `!!plan && ...`), so a missing plan is denied before it is compared."""
    k = start - 1
    while k > 0 and jslex.is_punct(tokens[k], "&&"):
        begin = _left_start(tokens, match, k)
        if _same(tokens[begin:k], operand):
            return True
        k = begin - 1
    return False


def _shown(tokens, match, i):
    """True when the fallback at the operator i is only shown: inside a template string, a JSX attribute named for
    display (name, label, key), or an argument, perhaps inside an object, of a call that builds text, a URL query
    or JSON (getPlanLabel, toast, t, queryParams, JSON.stringify)."""
    if i + 2 < len(tokens) and tokens[i + 2].kind == "str":
        return True
    start = _left_start(tokens, match, i)
    if start > 0 and tokens[start - 1].kind == "str":
        return True
    open_index = events.enclosing(tokens, match, i)
    while open_index is not None and open_index > 0:
        before = tokens[open_index - 1]
        if tokens[open_index].value == "{":
            if jslex.is_punct(before, "=") and open_index > 1 and tokens[open_index - 2].kind == "name":
                return bool(_DISPLAY_WORDS & set(events.words(tokens[open_index - 2].value)))
            if not jslex.is_punct(before, "(", ",", ":", "["):
                return False
        elif tokens[open_index].value == "(":
            if before.kind != "name":
                return False
            names = [before.value] + ([tokens[open_index - 3].value] if open_index > 2
                                      and jslex.is_punct(tokens[open_index - 2], ".", "?.") else [])
            return any(_DISPLAY_WORDS & set(events.words(name)) for name in names)
        open_index = events.enclosing(tokens, match, open_index)
    return False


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


def _py_guarded(parents, node, operand):
    """True when the comparison is joined by `and` to a truthiness test of the same value: `plan and plan != "free"`."""
    parent = parents.get(id(node))
    if not (isinstance(parent, ast.BoolOp) and isinstance(parent.op, ast.And)):
        return False
    wanted = ast.dump(operand)
    for value in parent.values:
        if value is node:
            return False
        if ast.dump(value) == wanted:
            return True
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
                        if _is_free(value) and _PLAN.search(_py_text(other)) and _py_deciding(parents, node) \
                                and not _py_guarded(parents, node, other):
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
