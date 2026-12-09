"""PW-011: records fetched by id without checking they belong to the user (IDOR).

A route that serves a signed-in user (lib.routedata.serves_user) and reads, changes or
deletes a row through a database client that skips row-level security (a Supabase client
built with the service role or a secret key, or Prisma), filtered by a key the caller
controls (a path parameter or a value read from the request), on a table that has an
owner column (user_id, owner_id, created_by, author_id, customer_id, profile_id,
account_id) or a tenant column (team_id, org_id, workspace_id and the like; from the
Supabase migrations or prisma/schema.prisma). It is reported when the query does not also
filter by such a column with a value the server holds, and neither the route nor a function
it calls compares one with anything. Left alone: tables with no owner column, reads that
also filter on a published or public column, lookups by a secret value (a token, code,
key or hash column), and admin routes.
"""
import ast
import re

from lib import events, finding, handlers, jslex, routedata, trace

CHECK_ID = "PW-011"
OWNER_COLUMNS = frozenset(("user_id", "owner_id", "created_by", "author_id", "customer_id", "profile_id", "account_id",
                           "userId", "ownerId", "createdById", "authorId", "customerId", "profileId", "accountId",
                           "createdBy"))
TENANT_COLUMNS = frozenset(("team_id", "org_id", "organization_id", "workspace_id", "tenant_id", "company_id",
                            "teamId", "orgId", "organizationId", "workspaceId", "tenantId", "companyId"))
_SECRET_WORDS = frozenset(("token", "code", "secret", "hash", "nonce", "key"))
_PUBLIC_WORDS = frozenset(("published", "public", "visibility", "visible", "listed"))
_PARAM = re.compile(r"\[(?:\.\.\.)?([^\]]+)\]|\{([^}:]+)(?::[^}]*)?\}|:(\w+)")
_FILTERS = frozenset(("eq", "match", "filter", "in_", "in"))
_PRISMA_ONE = frozenset(("findUnique", "findUniqueOrThrow", "findFirst", "findFirstOrThrow", "update", "delete",
                         "upsert"))
_WRITE_WORDS = {"update": "change", "upsert": "change", "delete": "delete"}
_PLAIN = {
    "read": dict(headline="Signed-in users can open other people's records by changing the id",
                 risk="This route looks a record up by an id the visitor sends and never checks it belongs to them, "
                      "so anyone signed in can read other users' records by trying other ids."),
    "change": dict(headline="Signed-in users can change other people's records by changing the id",
                   risk="This route updates a record picked by an id the visitor sends and never checks it belongs to "
                        "them, so anyone signed in can change other users' records."),
    "delete": dict(headline="Signed-in users can delete other people's records by changing the id",
                   risk="This route deletes a record picked by an id the visitor sends and never checks it belongs to "
                        "them, so anyone signed in can delete other users' records."),
}


class Query:
    def __init__(self, table, line, action, client, filters):
        self.table, self.line, self.action, self.client, self.filters = table, line, action, client, filters


def run(ctx, spec):
    tables = routedata.tables(ctx)
    defs = events.definitions(ctx)
    findings = []
    for handler in handlers.handlers(ctx):
        if not routedata.serves_user(ctx, handler) or routedata.admin_only(ctx, handler):
            continue
        keys = _caller_keys(ctx, handler)
        for query in _queries(ctx, handler):
            columns = tables.get(query.table, ())
            owners = [c for c in columns if c in OWNER_COLUMNS] + [c for c in columns if c in TENANT_COLUMNS]
            if not owners:
                continue
            filters = [(column, any(_controlled(chain, keys) for chain in chains)) for column, chains in query.filters]
            keyed = [column for column, controlled in filters
                     if controlled and not _SECRET_WORDS & set(events.words(column))]
            if not keyed or any(column in owners and not controlled for column, controlled in filters):
                continue
            if any(_PUBLIC_WORDS & set(events.words(column)) for column, _controlled_ in filters):
                continue
            if _compares_owner(ctx, defs, handler, owners):
                continue
            findings.append(_finding(ctx, spec, handler, query, keyed[0], owners))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def owner_evidence(ctx, file, line, filters_only=False):
    """How the code of the route handler at file:line shows its records are each user's own, or None: it filters a
    table by an owner column with a value the server holds ("filters notes by user_id, a value the server holds"),
    or (unless filters_only) it reads a table that has an owner column ("reads notes, which has an owner column")."""
    tables = routedata.tables(ctx)
    reads = None
    for handler in handlers.handlers(ctx):
        if handler.file != file or handler.line != line:
            continue
        keys = _caller_keys(ctx, handler)
        for query in _queries(ctx, handler):
            owners = [column for column in tables.get(query.table, ()) if column in OWNER_COLUMNS]
            for column, chains in query.filters:
                if column in owners and not any(_controlled(chain, keys) for chain in chains):
                    return "filters %s by %s, a value the server holds" % (query.table, column)
            if owners and reads is None:
                reads = "reads %s, which has an owner column (%s)" % (query.table, owners[0])
    return None if filters_only else reads


def _finding(ctx, spec, handler, query, column, owners):
    route = "%s %s" % (handler.method, handler.path)
    here = ctx.location(handler.source, query.line)
    table = query.table.split(":", 1)[-1]
    verb = {"read": "reads", "change": "changes", "delete": "deletes"}[query.action]
    return finding.make_finding(
        spec, [here], "code", key="%s:%s:%d" % (route, table, query.line),
        actually="%s (%s) %s a row of %s by %s through %s, with no check that it belongs to the signed-in user." % (
            route, handler.source, verb, table, column, query.client),
        trace_steps=[
            trace.step("entry", "%s serves a signed-in user" % route, ctx.location(handler.file, handler.line)),
            trace.step("flaw", "It %s %s by %s, a value the visitor sends, through %s" % (
                verb, table, column, query.client), here),
            trace.step("missing", "Nothing ties the row to the signed-in user",
                       searched=["a filter on %s" % " or ".join(owners), "a comparison of %s with the user" % owners[0]]),
            trace.step("impact", "Anyone signed in can %s rows of %s that belong to other users by trying other ids"
                       % ({"read": "read", "change": "change", "delete": "delete"}[query.action], table))],
        **_PLAIN[query.action])


def _caller_keys(ctx, handler):
    """Names that hold values the caller controls: path parameters and request reads."""
    keys = set()
    for match in _PARAM.finditer(handler.path):
        keys.add(next(group for group in match.groups() if group))
    for read in routedata.request_reads(ctx, handler):
        keys.update(read.names)
    return keys


def _controlled(chain, keys):
    """True for a value the caller controls: params.id, req.query.id, searchParams.get(...), or a name bound to one."""
    if not chain:
        return False
    if chain[0] in keys or chain[0] in ("params", "searchParams", "query"):
        return True
    return chain[0] in ("req", "request") and len(chain) > 1 and chain[1] in (
        "params", "query", "body", "headers", "cookies", "path_params", "query_params")


# Queries

def _queries(ctx, handler):
    if handler.language == "py":
        return _py_queries(ctx, handler.file, handler.body)
    return _js_queries(ctx, handler.source, *handler.body)


def _js_queries(ctx, rel, start, end):
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    found = []
    for k in range(max(start, 2), min(end, len(tokens)) - 3):
        token = tokens[k]
        if token.kind != "name" or not jslex.is_punct(tokens[k - 1], ".", "?.") or not jslex.is_punct(tokens[k + 1], "("):
            continue
        if token.value in ("from", "table") and tokens[k + 2].kind == "str":
            root = _js_root(tokens, match, k - 1)
            if root and routedata.privileged_supabase(ctx, rel, root):
                found.append(_supabase_chain(tokens, match, k, root))
        elif token.value in _PRISMA_ONE and tokens[k - 2].kind == "name" and k >= 4 \
                and jslex.is_punct(tokens[k - 3], ".") and routedata.prisma_client(ctx, rel, tokens[k - 4].value):
            found.append(_prisma_query(tokens, k))
    return [query for query in found if query is not None]


def _js_root(tokens, match, dot):
    """The first name of the receiver chain ending at tokens[dot] ('.'), through calls and line breaks."""
    j = dot - 1
    root = None
    while j >= 0:
        token = tokens[j]
        if token.kind == "name":
            root = token.value
            if j >= 1 and jslex.is_punct(tokens[j - 1], ".", "?."):
                j -= 2
                continue
            return root
        if jslex.is_punct(token, ")") and j in match:
            j = match[j] - 1
            continue
        return root
    return root


def _chains(tokens, start, stop):
    """The member chains in tokens[start:stop]: params.id -> [params, id], user.id -> [user, id]."""
    chains, k = [], start
    while k < stop:
        if tokens[k].kind == "name" and (tokens[k].value == "searchParams"
                                         or not (k > start and jslex.is_punct(tokens[k - 1], ".", "?."))):
            chain = [tokens[k].value]
            j = k + 1
            while j + 1 < stop and jslex.is_punct(tokens[j], ".", "?.") and tokens[j + 1].kind == "name":
                chain.append(tokens[j + 1].value)
                j += 2
            chains.append(chain)
            k = j
            continue
        k += 1
    return chains


def _supabase_chain(tokens, match, k, root):
    table = tokens[k + 2].value
    filters, action = [], "read"
    j = match.get(k + 1, k + 1) + 1
    while j + 2 < len(tokens) and jslex.is_punct(tokens[j], ".", "?.") and tokens[j + 1].kind == "name" \
            and jslex.is_punct(tokens[j + 2], "(") and (j + 2) in match:
        method, close = tokens[j + 1].value, match[j + 2]
        args = jslex.split_args(tokens, j + 2)
        if method in _WRITE_WORDS:
            action = _WRITE_WORDS[method]
        if method in ("eq", "filter", "in") and args and tokens[args[0][0]].kind == "str":
            filters.append((tokens[args[0][0]].value, _chains(tokens, args[-1][0], args[-1][1])))
        elif method == "match" and args:
            entries = jslex.object_entries(tokens, *args[0]) or {}
            filters.extend((key, _chains(tokens, a, b)) for key, (a, b) in entries.items())
        j = close + 1
    return Query(table, tokens[k].line, action, root, filters)


def _prisma_query(tokens, k):
    model = tokens[k - 2].value
    args = jslex.split_args(tokens, k + 1)
    entries = jslex.object_entries(tokens, *args[0]) if args else None
    if not entries or "where" not in entries:
        return None
    where = jslex.object_entries(tokens, *entries["where"]) or {}
    filters = []
    for key, (a, b) in where.items():
        filters.append((key, _chains(tokens, a, b)))
        if jslex.is_punct(tokens[a], "{"):
            for inner, (c, d) in (jslex.object_entries(tokens, a, b) or {}).items():
                filters.append((inner, _chains(tokens, c, d)))
    action = {"update": "change", "upsert": "change", "delete": "delete"}.get(tokens[k].value, "read")
    return Query("prisma:" + model, tokens[k].line, action, "Prisma", filters)


def _py_queries(ctx, rel, function):
    found = []
    parents = {}
    for node in ast.walk(function):
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    for node in ast.walk(function):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("table", "from_") and node.args and isinstance(node.args[0], ast.Constant)):
            continue
        root = node.func.value
        while isinstance(root, (ast.Attribute, ast.Call)):
            root = root.value if isinstance(root, ast.Attribute) else root.func
        if not isinstance(root, ast.Name) or not routedata.privileged_supabase(ctx, rel, root.id):
            continue
        filters, action = [], "read"
        for call in _py_chain_calls(parents, node):
            method = call.func.attr
            if method in _WRITE_WORDS:
                action = _WRITE_WORDS[method]
            if method in ("eq", "filter", "in_") and call.args and isinstance(call.args[0], ast.Constant):
                filters.append((call.args[0].value, [_py_chain(arg) for arg in call.args[1:]]))
            elif method == "match" and call.args and isinstance(call.args[0], ast.Dict):
                for key, value in zip(call.args[0].keys, call.args[0].values):
                    if isinstance(key, ast.Constant):
                        filters.append((key.value, [_py_chain(value)]))
        found.append(Query(node.args[0].value, node.lineno, action, root.id, filters))
    return found


def _py_chain(node):
    """body.id -> [body, id]; str(item_id) -> [item_id]."""
    if isinstance(node, ast.Call) and node.args:
        return _py_chain(node.args[0])
    names = []
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        if isinstance(node, ast.Attribute):
            names.insert(0, node.attr)
        node = node.value
    return [node.id] + names if isinstance(node, ast.Name) else []


def _py_chain_calls(parents, base):
    """The calls chained after base: base.select(...).eq(...).execute()."""
    calls, node = [], base
    while True:
        attribute = parents.get(id(node))
        call = parents.get(id(attribute)) if isinstance(attribute, ast.Attribute) else None
        if not isinstance(call, ast.Call) or call.func is not attribute:
            return calls
        calls.append(call)
        node = call


# Ownership compared in code

def _compares_owner(ctx, defs, handler, owners):
    """True when the route, or a function it calls, compares an owner column with something (row.user_id !== user.id)."""
    bodies = [(handler.source, handler.language, handler.body)]
    for name in handlers._calls(ctx, handler):
        bodies.extend(defs.get(name, ()))
    wanted = set(owners)
    for rel, language, body in bodies:
        if language == "py":
            for node in ast.walk(body):
                if isinstance(node, ast.Compare):
                    for side in [node.left] + node.comparators:
                        for part in ast.walk(side):
                            if isinstance(part, ast.Attribute) and part.attr in wanted \
                                    or isinstance(part, ast.Constant) and part.value in wanted:
                                return True
            continue
        tokens = ctx.tokens(rel)
        start, end = body
        for k in range(start, min(end, len(tokens))):
            if tokens[k].kind in ("name", "str") and tokens[k].value in wanted:
                near = tokens[max(start, k - 6):min(end, k + 6)]
                if any(jslex.is_punct(t, "===", "!==", "==", "!=") for t in near):
                    return True
    return False
