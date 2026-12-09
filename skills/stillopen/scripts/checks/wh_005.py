"""WH-005: a status column whose allowed values reject some of the statuses Stripe sends.

A constraint counts when it lists at least one Stripe subscription status but not all
eight, on a table or column about subscriptions, billing, Stripe, plans or payments:
`check (status in (...))`, `check (status::text in (...))`, pg_dump's
`check ((status = any (array[...])))`, or a column typed with an enum whose name says so.
It is reported only when code that handles customer.subscription.* events stores the raw
Stripe status under that column's name (`status: sub.status`), so a column that holds the
app's own mapped values is left alone. Values inside SQL comments do not count.
"""
import ast
import re

from lib import events, finding, jslex, trace
from lib.migrations import blank_sql

CHECK_ID = "WH-005"
STRIPE_STATUSES = ("active", "canceled", "incomplete", "incomplete_expired", "past_due", "paused", "trialing", "unpaid")
_CHECK = re.compile(r"\bcheck\s*\(+\s*\"?(\w*status\w*)\"?(?:\s*::\s*\w+)?\s*(?:\bin\s*\(|=\s*any\s*\(\s*\(?\s*array\s*\[)",
                    re.I)
_ENUM = re.compile(r"\bcreate\s+type\s+(?:\"?\w+\"?\.)?\"?(\w+)\"?\s+as\s+enum\s*\(", re.I)
_TABLE = re.compile(r"\b(?:create\s+table(?:\s+if\s+not\s+exists)?|alter\s+table(?:\s+only)?(?:\s+if\s+exists)?)"
                    r"\s+(?:\"?\w+\"?\.)?\"?(\w+)\"?", re.I)
_ABOUT = re.compile(r"sub|billing|stripe|plan|payment", re.I)
_SUBSCRIPTION = re.compile(r"sub", re.I)
_NOT_WRITES = frozenset(("includes", "has", "indexOf", "log", "info", "warn", "error", "debug", "trace", "print",
                         "stringify", "String", "str", "startsWith", "endswith", "startswith", "test", "match", "get",
                         "exception", "warning", "format"))
_LOOK_FOR = r"customer\.subscription\."


def run(ctx, spec):
    writers = _status_writers(ctx)
    if not writers:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
        return finding.from_findings(CHECK_ID, [], spec["passed_note"])
    sql = [rel for rel in ctx.files if rel.endswith(".sql") and not events.is_test(rel)]
    findings = []
    for rel in sql:
        for line, column, missing in _short_constraints(ctx, rel, sql):
            writer = writers.get(column.lower())
            if writer is not None:
                findings.append(_finding(ctx, spec, rel, line, missing, writer))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def sql_strings(text, start, end):
    """String literals in text[start:end], with comments skipped and '' unescaped."""
    values, i = [], start
    while i < end:
        if text.startswith("--", i):
            j = text.find("\n", i)
            i = end if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = end if j < 0 else j + 2
        elif text[i] == "'":
            j, buf = i + 1, []
            while j < len(text):
                if text.startswith("''", j):
                    buf.append("'")
                    j += 2
                elif text[j] == "'":
                    break
                else:
                    buf.append(text[j])
                    j += 1
            values.append("".join(buf))
            i = j + 1
        else:
            i += 1
    return values


def _list_end(blank, start):
    """Index of the bracket closing the list that opens at start."""
    depth, end = 0, start
    while end < len(blank):
        if blank[end] in "([":
            depth += 1
        elif blank[end] in ")]":
            depth -= 1
            if depth == 0:
                return end
        end += 1
    return end


def _missing(values):
    values = {value.lower() for value in values}
    if not values & set(STRIPE_STATUSES):
        return []
    return [status for status in STRIPE_STATUSES if status not in values]


def _short_constraints(ctx, rel, sql):
    """(line, column, missing statuses) for each short status list in one SQL file."""
    raw = ctx.read(rel)
    blank = blank_sql(raw)
    found = []
    for match in _CHECK.finditer(blank):
        start = match.end() - 1
        tables = [table.group(1) for table in _TABLE.finditer(blank, 0, match.start())]
        table = tables[-1] if tables else ""
        column = match.group(1)
        if not (_ABOUT.search(table) or _ABOUT.search(column)):
            continue
        missing = _missing(sql_strings(raw, start, _list_end(blank, start)))
        if missing:
            found.append((blank.count("\n", 0, match.start()) + 1, column, missing))
    for match in _ENUM.finditer(blank):
        name = match.group(1)
        if not _ABOUT.search(name):
            continue
        start = match.end() - 1
        missing = _missing(sql_strings(raw, start, _list_end(blank, start)))
        if not missing:
            continue
        typed = re.compile(r"\b(\w+)\s+(?:\"?\w+\"?\.)?\"?%s\"?\b" % re.escape(name), re.I)
        for other in sql:
            other_blank = blank_sql(ctx.read(other))
            for column in typed.finditer(other_blank):
                if column.group(1).lower() not in ("type", "enum", "as"):
                    found.append((blank.count("\n", 0, match.start()) + 1, column.group(1), missing))
    return found


def _status_writers(ctx):
    """{column key: (path, line)} where subscription-event code stores the raw Stripe status under that key."""
    writers = {}
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        if not any(token.value.startswith("customer.subscription.") for token, _i in events.js_compared(tokens)):
            continue
        holders = {"object"} | _js_holders(tokens)
        match = events.pairs(tokens)
        for i in range(3, len(tokens) - 3):
            before = tokens[i - 1]
            if not (jslex.is_punct(before, ":", "(", ",", "=") and (before.value != ":" or tokens[i - 2].kind in ("name", "str"))):
                continue
            j = i
            while j + 2 < len(tokens) and tokens[j].kind == "name" and jslex.is_punct(tokens[j + 1], ".", "?."):
                j += 2
            after = tokens[j + 1] if j + 1 < len(tokens) else None
            if not (tokens[j].kind == "name" and tokens[j].value == "status" and j > i and tokens[j - 2].kind == "name"
                    and (tokens[j - 2].value in holders or _SUBSCRIPTION.search(tokens[j - 2].value))):
                continue
            if before.value == ":" and jslex.is_punct(after, ",", "}"):
                key = tokens[i - 2].value
            elif before.value in ("(", ",") and jslex.is_punct(after, ")", ","):
                if _js_callee(tokens, match, i) in _NOT_WRITES:
                    continue
                key = "status"
            elif before.value == "=" and i > 2 and jslex.is_punct(tokens[i - 3], ".") and tokens[i - 2].kind == "name":
                key = tokens[i - 2].value
            else:
                continue
            writers.setdefault(key.lower(), (rel, tokens[j].line))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None or not any(node.value.startswith("customer.subscription.") for node in events.py_compared(tree)):
            continue
        holders = {"object"} | _py_holders(tree)
        for node in ast.walk(tree):
            pairs = []
            if isinstance(node, ast.Dict):
                pairs = [(k.value, v) for k, v in zip(node.keys, node.values)
                         if isinstance(k, ast.Constant) and isinstance(k.value, str)]
            elif isinstance(node, ast.Call):
                pairs = [(kw.arg, kw.value) for kw in node.keywords if kw.arg]
                callee = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                if callee not in _NOT_WRITES:
                    pairs += [("status", arg) for arg in node.args]
            elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Attribute):
                    pairs = [(target.attr, node.value)]
                elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
                        and isinstance(target.slice.value, str):
                    pairs = [(target.slice.value, node.value)]
            for key, value in pairs:
                if _py_raw_status(value, holders):
                    writers.setdefault(key.lower(), (rel, value.lineno))
    return writers


def _js_callee(tokens, match, index):
    """The name of the call whose argument list holds tokens[index], or None."""
    opening = events.enclosing(tokens, match, index)
    if opening is None or not jslex.is_punct(tokens[opening], "(") or opening == 0:
        return None
    head = tokens[opening - 1]
    return head.value if head.kind == "name" else None


def _js_holders(tokens):
    """Names assigned from event.data.object (`const sub = event.data.object as Stripe.Subscription`)."""
    names = set()
    for i in range(1, len(tokens) - 6):
        if jslex.is_punct(tokens[i], "=") and tokens[i - 1].kind == "name" and tokens[i + 2].value == "." \
                and tokens[i + 3].value == "data" and tokens[i + 5].value == "object":
            names.add(tokens[i - 1].value)
    return names


def _py_holders(tree):
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            text = ast.dump(node.value)
            if "'data'" in text and "'object'" in text:
                names.add(node.targets[0].id)
    return names


def _py_raw_status(value, holders):
    """True for sub.status, sub["status"], sub.get("status") or event["data"]["object"]["status"]."""
    if isinstance(value, ast.Attribute) and value.attr == "status":
        owner = value.value
    elif isinstance(value, ast.Subscript) and isinstance(value.slice, ast.Constant) and value.slice.value == "status":
        owner = value.value
    elif isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "get" \
            and value.args and isinstance(value.args[0], ast.Constant) and value.args[0].value == "status":
        owner = value.func.value
    else:
        return False
    if isinstance(owner, ast.Name):
        return owner.id in holders or bool(_SUBSCRIPTION.search(owner.id))
    if isinstance(owner, ast.Attribute):
        return owner.attr == "object" or bool(_SUBSCRIPTION.search(owner.attr))
    if isinstance(owner, ast.Subscript) and isinstance(owner.slice, ast.Constant):
        return owner.slice.value == "object"
    return False


def _finding(ctx, spec, rel, line, missing, writer):
    here = ctx.location(rel, line)
    shown = ", ".join(missing)
    steps = [
        trace.step("entry", "Your code stores the status Stripe sends", ctx.location(*writer)),
        trace.step("flaw", "The database only accepts some statuses; it rejects %s" % shown, here),
        trace.step("impact", "When a subscription becomes overdue or paused the update is rejected, and the account "
                             "keeps its old status"),
    ]
    return finding.make_finding(
        spec, [here], "code", key="constraint:%d" % line, trace_steps=steps,
        actually="The status check in %s rejects these Stripe statuses: %s." % (rel, shown),
    )
