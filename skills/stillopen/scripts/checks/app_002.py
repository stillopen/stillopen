"""APP-002: request bodies written whole to tables with server-owned columns (mass assignment).

A route (lib.handlers) that writes the request body to the database as it is:
- an insert, update or upsert of the body, of `{ ...body }` or `{**body}`, or of a Pydantic
  body model's model_dump() or dict(), through a Supabase client that skips row-level
  security (with row-level security on, DB-003 reads the policies and column grants);
- a Prisma create, update or upsert with `data: body` or `data: { ...body }`;
- a SQLAlchemy or SQLModel model built with `Model(**body)`.
The body is a whole-body read (`await req.json()`, `req.body`, a FastAPI dict body or
`await request.json()`), the rest of one (`const { id, ...rest } = body`), or a local made
from one just before (`const changes = { ...body, updated_at }`, `data = changes.model_dump()`).
A body that passes through a schema's parse first is a new value and is not followed (Zod
drops keys it does not declare). Keys written after a spread, the keys a rest element's
siblings take out (`const { plan, role, ...changes } = body`), a model_dump's exclude set and
the fields its include set leaves out cannot come from the visitor and are not counted. It is reported when the target
still has server-owned columns: paid columns (as in PAY-008), role and admin columns, owner
and tenant columns (as in PW-011), Stripe ids and verified flags. For a Pydantic model, the
model must declare such a field itself. The table's columns come from the Supabase
migrations, prisma/schema.prisma or the model class; a table whose columns are unknown is
left alone, and so are admin routes. High when a paid or role column is reachable, medium
otherwise.
"""
import ast
import re

from checks import ab_004, pay_008, pw_011
from lib import events, finding, handlers, jslex, routedata, trace

CHECK_ID = "APP-002"
_ROLE = re.compile(r"^(?:is_)?(?:admin|staff|superuser|super_admin|moderator)$|^roles?$|^permissions?$")
_OTHER = frozenset(("stripe_customer_id", "stripe_subscription_id", "email_verified", "is_verified", "verified"))
_WRITES = frozenset(("insert", "update", "upsert", "create", "createMany", "updateMany"))
_PLAIN = {
    "high": dict(severity="high", headline="Users can change fields they should not, such as their plan or role",
                 risk="This route saves the request body to the database as it is, so a user can add %s to the "
                      "request and the database takes them."),
    "owner": dict(severity="medium", headline="Users can set fields they should not, such as who owns a record",
                  risk="This route saves the request body to the database as it is, so a user can add %s to the "
                       "request and write records as someone else."),
    "other": dict(severity="medium", headline="Users can set fields that only the server should set",
                  risk="This route saves the request body to the database as it is, so a user can add %s to the "
                       "request and the database takes them."),
}


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def server_owned(columns):
    """(paid or role columns, owner and tenant columns, other server-owned columns) among a table's columns."""
    high = [c for c in columns if pay_008.paid_column(c) or _ROLE.match(pay_008.snake(c))]
    owner = [c for c in columns if c in pw_011.OWNER_COLUMNS or c in pw_011.TENANT_COLUMNS]
    other = [c for c in columns if pay_008.snake(c) in _OTHER]
    return high, owner, other


def run(ctx, spec):
    tables = routedata.tables(ctx)
    models = ab_004._models(ctx)
    orm = _orm_models(ctx)
    findings = []
    for handler in handlers.handlers(ctx):
        if routedata.admin_only(ctx, handler):
            continue
        reads = routedata.request_reads(ctx, handler)
        raw = {}        # {name holding the body: the keys taken out of it (the siblings of a rest element)}
        for read in reads:
            if (read.key == "*" or read.key.startswith("*")) and not read.wrapped:
                for name in read.names:
                    raw[name] = raw[name] & read.without if name in raw else set(read.without)
        if handler.language == "py":
            for read in reads:
                if read.node is not None and isinstance(read.node, ast.arg) and _dict_body(read.node):
                    raw[read.names[0]] = set()
            sinks = _py_sinks(ctx, handler, raw, reads, models, orm)
        else:
            sinks = _js_sinks(ctx, handler, raw)
        for sink in sinks:
            columns = sink["columns"] if sink["columns"] is not None else tables.get(sink["table"])
            if columns is None:
                continue
            columns = [c for c in columns if c not in sink["overridden"]]
            high, owner, other = server_owned(columns)
            if high or owner or other:
                findings.append(_finding(ctx, spec, handler, sink, high, owner, other))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, handler, sink, high, owner, other):
    route = "%s %s" % (handler.method, handler.path)
    here = ctx.location(handler.source, sink["line"])
    kind = "high" if high else "owner" if owner else "other"
    named = (high or owner or other)[:3]
    table = sink["table"].split(":", 1)[-1]
    plain = dict(_PLAIN[kind])
    plain["risk"] = plain["risk"] % _and(named)
    return finding.make_finding(
        spec, [here], "code", key="%s:%s:%d" % (route, table, sink["line"]),
        actually="%s (%s) writes %s to %s, so a user can set %s." % (route, handler.source, sink["what"], table,
                                                                     _and(named)),
        trace_steps=[trace.step("entry", "%s takes a body from the visitor" % route,
                                ctx.location(handler.file, handler.line)),
                     trace.step("flaw", "It writes %s to %s without picking the fields" % (sink["what"], table), here),
                     trace.step("impact", "A user adds %s to the request and the database takes it" % named[0])],
        **plain)


# Python

def _dict_body(arg):
    names = {handlers._name(n) for n in ast.walk(arg.annotation)} if arg.annotation is not None else set()
    return bool(names & {"dict", "Dict", "Any", "Mapping"}) and not names & {"Depends", "Security"}


def _orm_models(ctx):
    """{class name: columns} for SQLAlchemy and SQLModel classes: Column, mapped_column or Field attributes, or
    every annotated field of a SQLModel class with table=True."""
    found = {}
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        for node in ast.walk(tree) if tree is not None else ():
            if not isinstance(node, ast.ClassDef):
                continue
            table = any(kw.arg == "table" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                        for kw in node.keywords)
            columns = []
            for item in node.body:
                value = getattr(item, "value", None)
                target = item.targets[0] if isinstance(item, ast.Assign) and len(item.targets) == 1 else \
                    item.target if isinstance(item, ast.AnnAssign) else None
                if not isinstance(target, ast.Name):
                    continue
                if table and isinstance(item, ast.AnnAssign) or isinstance(value, ast.Call) and handlers._name(
                        value) in ("Column", "mapped_column", "Field"):
                    columns.append(target.id)
            if columns:
                found[node.name] = columns
    return found


def _py_table(call):
    """(table, client name) of a Supabase write chain: client.table("t").update(...)."""
    node = call.func.value
    table = None
    while isinstance(node, (ast.Call, ast.Attribute)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("table", "from_") \
                and node.args and isinstance(node.args[0], ast.Constant):
            table = node.args[0].value
        node = node.func if isinstance(node, ast.Call) else node.value
    return table, node.id if isinstance(node, ast.Name) else None


def _py_sinks(ctx, handler, raw, reads, models, orm):
    function = handler.body
    params = {read.names[0]: read.node for read in reads if read.node is not None and isinstance(read.node, ast.arg)}
    assigns = {}
    for node in ast.walk(function):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assigns[target.id] = node.value
    found = []
    for node in ast.walk(function):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Attribute) and node.func.attr in _WRITES and node.args:
            table, client = _py_table(node)
            if table is None or not routedata.privileged_supabase(ctx, handler.file, client):
                continue
            body = _py_body(node.args[0], raw, params, models, assigns)
            if body:
                found.append(dict(table=table, line=node.lineno, what=body[0], columns=body[1], overridden=body[2]))
        elif handlers._name(node) in orm and any(kw.arg is None for kw in node.keywords):
            unpacked = [kw.value for kw in node.keywords if kw.arg is None]
            body = _py_body(unpacked[0], raw, params, models, assigns)
            if body:
                columns = body[1] if body[1] is not None else orm[handlers._name(node)]
                found.append(dict(table=handlers._name(node), line=node.lineno, what=body[0], columns=columns,
                                  overridden=body[2]))
    return found


def _constants(node):
    if isinstance(node, (ast.Set, ast.List, ast.Tuple)):
        return {e.value for e in node.elts if isinstance(e, ast.Constant)}
    if isinstance(node, ast.Dict):
        return {k.value for k in node.keys if isinstance(k, ast.Constant)}
    return set()


def _py_body(node, raw, params, models, assigns, depth=0):
    """(description, declared columns or None, keys that cannot come from the visitor) for a request body, else None."""
    if isinstance(node, ast.Name) and node.id in raw:
        return "the request body (%s)" % node.id, None, set(raw[node.id])
    if isinstance(node, ast.Name) and node.id in assigns and depth == 0:
        return _py_body(assigns[node.id], raw, params, models, assigns, depth + 1)
    if isinstance(node, ast.Dict):
        for index, (key, value) in enumerate(zip(node.keys, node.values)):
            if key is None and isinstance(value, ast.Name) and value.id in raw:
                later = {k.value for k in node.keys[index + 1:] if isinstance(k, ast.Constant)}
                return "the request body spread into a dict", None, later | raw[value.id]
        return None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("model_dump", "dict") \
            and isinstance(node.func.value, ast.Name) and node.func.value.id in params:
        arg = params[node.func.value.id]
        excluded, included = set(), None
        for kw in node.keywords:
            if kw.arg == "exclude":
                excluded = _constants(kw.value)
            elif kw.arg == "include" and isinstance(kw.value, (ast.Set, ast.List, ast.Tuple, ast.Dict)) \
                    and _constants(kw.value):
                included = _constants(kw.value)     # only these fields are dumped (a literal; else not known)
        for model in [handlers._name(n) for n in ast.walk(arg.annotation)] if arg.annotation is not None else ():
            for _rel, cls in models.get(model, ()):
                declared = [item.target.id for item in cls.body
                            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)]
                if included is not None:
                    excluded = excluded | {c for c in declared if c not in included}
                high, owner, other = server_owned([c for c in declared if c not in excluded])
                if high or owner or other:
                    return "the %s model, which accepts %s" % (model, _and((high + owner + other)[:3])), declared, \
                        excluded
    return None


# JavaScript

def _js_sinks(ctx, handler, raw):
    tokens = ctx.tokens(handler.source)
    match = events.pairs(tokens)
    start, end = handler.body
    found = []
    for k in range(max(start, 1), min(end, len(tokens)) - 1):
        if not (tokens[k].kind == "name" and tokens[k].value in _WRITES and jslex.is_punct(tokens[k - 1], ".", "?.")
                and jslex.is_punct(tokens[k + 1], "(")):
            continue
        args = jslex.split_args(tokens, k + 1)
        if not args:
            continue
        a, b = args[0]
        entries = jslex.object_entries(tokens, a, b)
        prisma = k >= 4 and jslex.is_punct(tokens[k - 3], ".") and tokens[k - 2].kind == "name" \
            and entries is not None and "data" in entries
        if prisma:
            table = "prisma:" + tokens[k - 2].value
            a, b = entries["data"]
        else:
            root = pw_011._js_root(tokens, match, k - 1)
            if not root or not routedata.privileged_supabase(ctx, handler.source, root):
                continue
            table = _js_table(tokens, match, k - 1)
        if table is None:
            continue
        body = _js_body(tokens, match, a, b, raw, start, k)
        if body:
            found.append(dict(table=table, line=tokens[k].line, what=body[0], columns=None, overridden=body[1]))
    return found


def _js_table(tokens, match, dot):
    """The table named by .from("t") earlier in the same call chain."""
    j = dot - 1
    while j >= 0:
        if jslex.is_punct(tokens[j], ")") and j in match:
            opener = match[j]
            if opener >= 2 and tokens[opener - 1].value in ("from", "table") and tokens[opener + 1].kind == "str":
                return tokens[opener + 1].value
            j = opener - 1
            if j >= 0 and tokens[j].kind == "name" and j >= 1 and jslex.is_punct(tokens[j - 1], ".", "?."):
                j -= 2
                continue
            return None
        return None
    return None


def _is_raw(tokens, a, b, raw):
    """The keys taken out of it when tokens[a:b] is a raw body (a raw name, or req.body), else None."""
    if b - a == 1 and tokens[a].kind == "name" and tokens[a].value in raw:
        return set(raw[tokens[a].value])
    if b - a == 3 and tokens[a].value in ("req", "request") and jslex.is_punct(tokens[a + 1], ".") \
            and tokens[a + 2].value == "body":
        return set()
    return None


def _js_body(tokens, match, a, b, raw, start, before, depth=0):
    """(description, keys that cannot come from the visitor) when tokens[a:b] is the request body, else None."""
    taken = _is_raw(tokens, a, b, raw)
    if taken is not None:
        return "the request body (%s)" % "".join(t.value for t in tokens[a:b]), taken
    taken = _is_raw(tokens, a + 1, b - 1, raw) if b - a >= 3 and jslex.is_punct(tokens[a], "[") else None
    if taken is not None:
        return "the request body (%s)" % "".join(t.value for t in tokens[a + 1:b - 1]), taken
    if jslex.is_punct(tokens[a], "{") and a in match:
        close = match[a]
        for k in range(a + 1, close):
            if jslex.is_punct(tokens[k], "...") and jslex.is_punct(tokens[k - 1], "{", ","):
                stop = jslex.scan_to_comma(tokens, k + 1, close)
                taken = _is_raw(tokens, k + 1, stop, raw)
                if taken is not None:
                    entries = jslex.object_entries(tokens, a, b) or {}
                    later = {key for key, (s, _e) in entries.items() if s > k}
                    return "the request body spread into an object", later | taken
        return None
    if b - a == 1 and tokens[a].kind == "name" and depth == 0:
        name = tokens[a].value
        for i in range(start, before - 3):
            if tokens[i].value in ("const", "let", "var") and tokens[i + 1].value == name \
                    and jslex.is_punct(tokens[i + 2], "=") and jslex.is_punct(tokens[i + 3], "{") and (i + 3) in match:
                return _js_body(tokens, match, i + 3, match[i + 3] + 1, raw, start, before, depth + 1)
    return None
