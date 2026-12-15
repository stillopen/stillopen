"""WH-005: a status column whose allowed values reject some of the statuses Stripe sends.

A constraint counts when it lists at least one Stripe subscription status but not all
eight, on a table or column about subscriptions, billing, Stripe, plans or payments:
`check (status in (...))`, `check (status::text in (...))`, pg_dump's
`check ((status = any (array[...])))`, or a column typed with an enum whose name says so.
The constraints are those the SQL leaves in the end: the migration files (lib.migrations.files)
replayed in order, so a check dropped and added again (by its name, or by the name PostgreSQL
gives an unnamed one, <table>_<column>_check), an enum given a value by ALTER TYPE ... ADD
VALUE, a column dropped or retyped and a table dropped all count; a project without a
migrations folder has each SQL file read alone. It is reported only when code that handles
customer.subscription.* events (compared, or tested by a prefix such as
`event.type.startsWith("customer.subscription.")`) stores the raw Stripe status under that column's name
(`status: sub.status`) in that table, when the write names one (`.from("subscriptions")`,
`db.insert(subscriptions)`, `prisma.subscription`, `Subscription.objects`), so a column that
holds the app's own mapped values, or another table's status, is left alone. Values inside
SQL comments do not count.
"""
import ast
import re

from checks import wh_008
from lib import events, finding, jslex, migrations, trace
from lib.migrations import blank_sql

CHECK_ID = "WH-005"
STRIPE_STATUSES = ("active", "canceled", "incomplete", "incomplete_expired", "past_due", "paused", "trialing", "unpaid")
_CHECK = re.compile(r"\bcheck\s*\(+\s*\"?(\w*status\w*)\"?(?:\s*::\s*\w+)?\s*(?:\bin\s*\(|=\s*any\s*\(\s*\(?\s*array\s*\[)",
                    re.I)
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
    findings, seen = [], set()
    for rel, line, table, column, missing in _short_constraints(ctx):
        writer = next((place for place, written in writers.get(column.lower(), ())
                       if written is None or same_table(written, table)), None)
        if writer is not None and (rel, line) not in seen:
            seen.add((rel, line))
            findings.append(_finding(ctx, spec, rel, line, missing, writer))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def same_table(written, table):
    """True when a table a write names (subscriptions, Subscription, a Prisma model) is the SQL table: compared
    without case, schema or a plural s, or as the end of a Django table name (billing_subscription)."""
    def bare(name):
        name = name.strip('"').rsplit(".", 1)[-1].lower()
        return name[:-1] if name.endswith("s") and not name.endswith("ss") else name
    written, table = bare(written), bare(table)
    return written == table or table.endswith("_" + written)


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


def _short_constraints(ctx):
    """(path, line, table, column, missing statuses) for each short status list the SQL leaves: the migrations
    replayed in order, or, without a migrations folder, each SQL file alone."""
    ordered = migrations.files(ctx)
    groups = [ordered] if ordered else [[rel] for rel in sorted(ctx.files)
                                         if rel.endswith(".sql") and not events.is_test(rel)]
    found = []
    for group in groups:
        schema = _Schema()
        for rel in group:
            schema.replay(rel, ctx.read(rel))
        for (table, _name), (rel, line, column, values) in sorted(schema.checks.items(), key=lambda item: item[1][:2]):
            missing = _missing(values)
            if missing and (_ABOUT.search(table) or _ABOUT.search(column)):
                found.append((rel, line, table, column, missing))
        for (table, column), kind in sorted(schema.typed.items()):
            if kind not in schema.enums or not _ABOUT.search(kind):
                continue
            rel, line, values = schema.enums[kind]
            missing = _missing(values)
            if missing:
                found.append((rel, line, table, column, missing))
    return found


_NAME = migrations.NAME
_QUALIFIED = migrations.QUALIFIED
_CREATE = re.compile(r"\s*create\s+(?:(?:global\s+|local\s+)?(?:temp|temporary)\s+|unlogged\s+)?table\s+"
                     r"(if\s+not\s+exists\s+)?" + _QUALIFIED + r"\s*\(", re.I)
_ALTER = re.compile(r"\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?" + _QUALIFIED + r"(?:\s*\*)?", re.I)
_DROP_TABLE = re.compile(r"\s*drop\s+table\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?\s*$", re.I | re.S)
_CREATE_ENUM = re.compile(r"\s*create\s+type\s+" + _QUALIFIED + r"\s+as\s+enum\s*\(", re.I)
_ALTER_TYPE = re.compile(r"\s*alter\s+type\s+" + _QUALIFIED + r"\s+", re.I)
_DROP_TYPE = re.compile(r"\s*drop\s+type\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?\s*$", re.I | re.S)
_NOT_COLUMNS = frozenset(("constraint", "primary", "unique", "check", "foreign", "exclude", "like"))


class _Schema:
    """The status checks and enums a run of SQL leaves, replayed statement by statement.

    checks: {(table, constraint name): [path, line, column, values]}; an unnamed check gets the name PostgreSQL
    gives it, <table>_<column>_check (src/backend/catalog/heap.c, AddRelationNewConstraints: "tab_col_check" when the
    expression references one column), with a number added when that name is taken. enums: {type: [path, line,
    values]}. typed: {(table, column): type}."""

    def __init__(self):
        self.checks, self.enums, self.typed, self.tables = {}, {}, {}, set()

    def replay(self, rel, raw):
        blank = blank_sql(raw)
        start = 0
        for end in [match.start() for match in re.finditer(";", blank)] + [len(blank)]:
            if blank[start:end].strip():
                self._statement(rel, raw, blank, start, end)
            start = end + 1

    def _statement(self, rel, raw, blank, start, end):
        text = blank[start:end]
        match = _CREATE.match(text)
        if match:
            table = migrations.ident(match.group(3))
            if match.group(1) and table in self.tables:
                return
            self._forget(table)
            self.tables.add(table)
            opening = start + match.end() - 1
            for part_start, part_end in _parts(blank, opening + 1, _list_end(blank, opening)):
                self._definition(rel, raw, blank, table, part_start, part_end, True)
            return
        match = _ALTER.match(text)
        if match:
            table = migrations.ident(match.group(2))
            for part_start, part_end in _parts(blank, start + match.end(), end):
                table = self._action(rel, raw, blank, table, part_start, part_end)
            return
        match = _DROP_TABLE.match(text)
        if match:
            for name in migrations.split_top(match.group(1)):
                self._forget(migrations.ident(name.strip().rsplit(".", 1)[-1]))
            return
        match = _CREATE_ENUM.match(text)
        if match:
            opening = start + match.end() - 1
            self.enums[migrations.ident(match.group(2))] = [
                rel, _line(blank, start + len(text) - len(text.lstrip())),
                sql_strings(raw, opening, _list_end(blank, opening))]
            return
        match = _ALTER_TYPE.match(text)
        if match:
            self._alter_type(migrations.ident(match.group(2)), raw, blank, start + match.end(), end)
            return
        match = _DROP_TYPE.match(text)
        if match:
            for name in migrations.split_top(match.group(1)):
                self.enums.pop(migrations.ident(name.strip().rsplit(".", 1)[-1]), None)

    def _forget(self, table):
        self.tables.discard(table)
        for key in [key for key in self.checks if key[0] == table]:
            del self.checks[key]
        for key in [key for key in self.typed if key[0] == table]:
            del self.typed[key]

    def _definition(self, rel, raw, blank, table, start, end, column_allowed):
        """A column or table constraint of CREATE TABLE, or what ALTER TABLE ... ADD adds."""
        text = blank[start:end]
        named = re.match(r"\s*constraint\s+(" + _NAME + r")\s+check\b", text, re.I)
        column = re.match(r"\s*(" + _NAME + r")\s+" + _QUALIFIED, text, re.I) if column_allowed else None
        if column and migrations.ident(column.group(1)) not in _NOT_COLUMNS:
            self.typed[(table, migrations.ident(column.group(1)))] = migrations.ident(column.group(3))
            named = re.search(r"\bconstraint\s+(" + _NAME + r")\s+check\b", text, re.I)
        check = _CHECK.search(blank, start, end)
        if check is None:
            return
        name = migrations.ident(named.group(1)) if named else None
        if name is None:
            base = "%s_%s_check" % (table, check.group(1).lower())
            name, number = base, 0
            while (table, name) in self.checks:
                number += 1
                name = "%s%d" % (base, number)
        opening = check.end() - 1
        self.checks[(table, name)] = [rel, _line(blank, check.start()), check.group(1),
                                      sql_strings(raw, opening, _list_end(blank, opening))]

    def _action(self, rel, raw, blank, table, start, end):
        """One action of ALTER TABLE; the table's name after it."""
        text = blank[start:end]
        match = re.match(r"\s*rename\s+to\s+(" + _NAME + r")\s*$", text, re.I)
        if match:
            new = migrations.ident(match.group(1))
            self.checks = {((new if key[0] == table else key[0]), key[1]): value for key, value in self.checks.items()}
            self.typed = {((new if key[0] == table else key[0]), key[1]): value for key, value in self.typed.items()}
            self.tables.discard(table)
            self.tables.add(new)
            return new
        match = re.match(r"\s*rename\s+(?:column\s+)?(" + _NAME + r")\s+to\s+(" + _NAME + r")\s*$", text, re.I)
        if match:
            old, new = migrations.ident(match.group(1)), migrations.ident(match.group(2))
            for key, value in self.checks.items():
                if key[0] == table and value[2].lower() == old:
                    value[2] = new
            if (table, old) in self.typed:
                self.typed[(table, new)] = self.typed.pop((table, old))
            return table
        match = re.match(r"\s*drop\s+constraint\s+(?:if\s+exists\s+)?(" + _NAME + r")", text, re.I)
        if match:
            self.checks.pop((table, migrations.ident(match.group(1))), None)
            return table
        match = re.match(r"\s*drop\s+(?:column\s+)?(?:if\s+exists\s+)?(" + _NAME + r")", text, re.I)
        if match and migrations.ident(match.group(1)) not in ("constraint", "default", "not"):
            column = migrations.ident(match.group(1))
            for key in [key for key, value in self.checks.items() if key[0] == table and value[2].lower() == column]:
                del self.checks[key]
            self.typed.pop((table, column), None)
            return table
        match = re.match(r"\s*alter\s+(?:column\s+)?(" + _NAME + r")\s+(?:set\s+data\s+)?type\s+" + _QUALIFIED,
                         text, re.I)
        if match:
            self.typed[(table, migrations.ident(match.group(1)))] = migrations.ident(match.group(3))
            return table
        match = re.match(r"\s*add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?", text, re.I)
        if match:
            self._definition(rel, raw, blank, table, start + match.end(), end,
                             not re.match(r"\s*(?:constraint|check|primary|unique|foreign|exclude)\b",
                                          text[match.end():], re.I))
        return table

    def _alter_type(self, kind, raw, blank, start, end):
        text = blank[start:end]
        values = sql_strings(raw, start, end)
        if re.match(r"add\s+value\b", text, re.I) and values and kind in self.enums:
            self.enums[kind][2] = self.enums[kind][2] + values[:1]
        elif re.match(r"rename\s+value\b", text, re.I) and len(values) >= 2 and kind in self.enums:
            self.enums[kind][2] = [values[1] if value == values[0] else value for value in self.enums[kind][2]]
        else:
            match = re.match(r"rename\s+to\s+(" + _NAME + r")", text, re.I)
            if match and kind in self.enums:
                new = migrations.ident(match.group(1))
                self.enums[new] = self.enums.pop(kind)
                self.typed = {key: (new if value == kind else value) for key, value in self.typed.items()}


def _parts(blank, start, end):
    """(start, end) of each part of blank[start:end] split at commas outside brackets."""
    found, depth, begin = [], 0, start
    for k in range(start, end):
        ch = blank[k]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            found.append((begin, k))
            begin = k + 1
    found.append((begin, end))
    return found


def _line(blank, offset):
    return blank.count("\n", 0, offset) + 1


def _status_writers(ctx):
    """{column key: [((path, line), table or None)]} where subscription-event code stores the raw Stripe status
    under that key, with the table the write names when it names one."""
    writers = {}
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        if not any(token.value.startswith("customer.subscription.") for token, _i in events.js_compared(tokens)) \
                and not _subscription_prefix(wh_008.js_prefixes(tokens)):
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
            table = None
            if before.value == ":" and jslex.is_punct(after, ",", "}"):
                key = tokens[i - 2].value
                table = _js_write_table(tokens, match, i)
            elif before.value in ("(", ",") and jslex.is_punct(after, ")", ","):
                if _js_callee(tokens, match, i) in _NOT_WRITES:
                    continue
                key = "status"
                table = _js_write_table(tokens, match, i)
            elif before.value == "=" and i > 2 and jslex.is_punct(tokens[i - 3], ".") and tokens[i - 2].kind == "name":
                key = tokens[i - 2].value
            else:
                continue
            writers.setdefault(key.lower(), []).append(((rel, tokens[j].line), table))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None or (not any(node.value.startswith("customer.subscription.") for node in events.py_compared(tree))
                            and not _subscription_prefix(wh_008.py_prefixes(tree))):
            continue
        holders = {"object"} | _py_holders(tree)
        parents = events.py_parents(tree)
        for node in ast.walk(tree):
            pairs, table = [], None
            if isinstance(node, ast.Dict):
                pairs = [(k.value, v) for k, v in zip(node.keys, node.values)
                         if isinstance(k, ast.Constant) and isinstance(k.value, str)]
                owner = parents.get(id(node))
                if isinstance(owner, ast.keyword):
                    owner = parents.get(id(owner))
                table = _py_write_table(owner) if isinstance(owner, ast.Call) else None
            elif isinstance(node, ast.Call):
                pairs = [(kw.arg, kw.value) for kw in node.keywords if kw.arg]
                callee = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                if callee not in _NOT_WRITES:
                    pairs += [("status", arg) for arg in node.args]
                table = _py_write_table(node)
            elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Attribute):
                    pairs = [(target.attr, node.value)]
                elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
                        and isinstance(target.slice.value, str):
                    pairs = [(target.slice.value, node.value)]
            for key, value in pairs:
                if _py_raw_status(value, holders):
                    writers.setdefault(key.lower(), []).append(((rel, value.lineno), table))
    return writers


_TABLE_CALLS = frozenset(("from", "from_", "table", "into", "insertInto", "updateTable"))
_DRIZZLE_WRITES = frozenset(("insert", "update", "upsert"))
_MODEL_WRITES = frozenset(("create", "createMany", "update", "updateMany", "upsert", "update_or_create",
                           "get_or_create", "bulk_create", "filter"))


def _js_write_table(tokens, match, index):
    """The table a write holding tokens[index] names, or None: supabase.from("t"), knex("t"), db.insert(t) or
    db.update(t) (Drizzle), or the model of prisma.t.upsert(...)."""
    k = events.enclosing(tokens, match, index)
    while k is not None and tokens[k].value in ("{", "["):
        k = events.enclosing(tokens, match, k)
    if k is None or not jslex.is_punct(tokens[k], "(") or k == 0 or tokens[k - 1].kind != "name":
        return None
    j, model, callee = k - 1, None, tokens[k - 1].value
    while j >= 0 and tokens[j].kind == "name":
        call = j + 1 < len(tokens) and jslex.is_punct(tokens[j + 1], "(") and (j + 1) in match
        if call and match[j + 1] == j + 3:
            argument = tokens[j + 2]
            head = not (j >= 1 and jslex.is_punct(tokens[j - 1], ".", "?."))
            if argument.kind == "str" and (tokens[j].value in _TABLE_CALLS or head):
                return argument.value
            if argument.kind == "name" and tokens[j].value in _DRIZZLE_WRITES:
                return argument.value
        elif not call and j != k - 1 and model is None and callee in _MODEL_WRITES:
            model = tokens[j].value
        if j >= 2 and jslex.is_punct(tokens[j - 1], ".", "?."):
            previous = j - 2
            if jslex.is_punct(tokens[previous], ")") and previous in match:
                j = match[previous] - 1
                continue
            j = previous
            continue
        break
    return model if model not in (None, "this") else None


def _py_write_table(call):
    """The table a Python write names, or None: supabase.table("t") or .from_("t"), or the model of
    Model.objects.update_or_create(...)."""
    func = call.func
    while isinstance(func, ast.Attribute):
        owner = func.value
        if isinstance(owner, ast.Call):
            inner = owner.func
            name = inner.attr if isinstance(inner, ast.Attribute) else getattr(inner, "id", "")
            if name in _TABLE_CALLS and owner.args and isinstance(owner.args[0], ast.Constant) \
                    and isinstance(owner.args[0].value, str):
                return owner.args[0].value
            func = inner
            continue
        if isinstance(owner, ast.Attribute) and owner.attr == "objects" and isinstance(owner.value, ast.Name):
            return owner.value.id
        func = owner
    return None


def _subscription_prefix(prefixes):
    """True when a tested prefix takes in customer.subscription.* events (customer.subscription., customer.)."""
    return any("customer.subscription.updated".startswith(prefix) for prefix in prefixes)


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
