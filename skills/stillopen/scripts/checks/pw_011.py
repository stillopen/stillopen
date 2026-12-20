"""PW-011: records fetched by id without checking they belong to the user (IDOR).

A route that serves a signed-in user (lib.routedata.serves_user) and reads, changes or
deletes a row through a database client that skips row-level security (a Supabase client
built with the service role or a secret key, or Prisma), filtered by a key the caller
controls (a path parameter or a value read from the request), on a table that has an
owner column (user_id, owner_id, created_by, author_id, customer_id, profile_id,
account_id) or a tenant column (team_id, org_id, workspace_id and the like; from the
Supabase migrations or prisma/schema.prisma). It is reported when the query does not also
filter by such a column with a value the server holds, and neither the route nor a function
it calls compares one with anything. A Prisma where is read as a tree (_prisma_where): AND's
members filter every row, OR ties rows only when each branch does, and a relation filter
(some, is, or a to-one relation's fields) with a server-held owner of the related row counts;
every, none, isNot and NOT do not. Left alone: tables with no owner column, reads that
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


# Prisma's scalar filter operators (equals, in, not, ...): an object of these is a filter on one column, not a
# compound unique key. Only equals and in pin the column to the value they hold.
_PRISMA_SCALAR = frozenset(("equals", "in", "notIn", "lt", "lte", "gt", "gte", "contains", "startsWith", "endsWith",
                            "not", "mode", "search", "has", "hasSome", "hasEvery", "isEmpty"))
_PRISMA_PINS = frozenset(("equals", "in"))
_PRISMA_FIELD = re.compile(r"^\s*(\w+)\s+(\w+)(\[\])?\??(.*)$")
_PRISMA_FIELDS = re.compile(r"fields\s*:\s*\[([^\]]*)\]")
_PRISMA_MODELS = re.compile(r"^\s*model\s+(\w+)\s*\{(.*?)^\s*\}", re.S | re.M)
_USER_MODELS = frozenset(("user", "users"))


class Query:
    """A query of a table. filters: (column, chains) of the filters every row it returns meets; loose: those of an OR
    branch or a relation filter, which can make it a lookup by the visitor's key but tie no row to anyone; proof: for
    Prisma, the where clause as a tree _proves reads (None for Supabase)."""

    def __init__(self, table, line, action, client, filters, loose=(), proof=None, at=None):
        self.table, self.line, self.action, self.client, self.filters = table, line, action, client, filters
        self.loose, self.proof = list(loose), proof
        self.at = at        # in JavaScript: the index of Prisma's method name, or of Supabase's from


def run(ctx, spec):
    tables = routedata.tables(ctx)
    findings = []
    for handler in handlers.handlers(ctx):
        if not routedata.serves_user(ctx, handler) or routedata.admin_only(ctx, handler):
            continue
        all_keys = _caller_keys(ctx, handler)
        queries = _queries(ctx, handler)
        verified = _verified_keys(ctx, handler, queries, all_keys, tables)
        for query in queries:
            # A value the route has already confirmed is the user's own (a team looked up with the user as a member,
            # the route stopping when none is found) is a value the server holds from there on.
            keys = all_keys - {name for after, until, names in verified
                               if query.at is not None and after < query.at < until for name in names}
            columns = tables.get(query.table, ())
            owners = [c for c in columns if c in OWNER_COLUMNS] + [c for c in columns if c in TENANT_COLUMNS]
            if not owners:
                continue
            filters = [(column, any(_controlled(chain, keys) for chain in chains)) for column, chains in query.filters]
            loose = [(column, any(_controlled(chain, keys) for chain in chains)) for column, chains in query.loose]
            keyed = [column for column, controlled in filters + loose
                     if controlled and not _SECRET_WORDS & set(events.words(column))]
            if not keyed or any(column in owners and not controlled for column, controlled in filters):
                continue
            if any(_PUBLIC_WORDS & set(events.words(column)) for column, _controlled_ in filters):
                continue
            if query.proof is not None and _proves(query.proof, keys, set(owners)):
                continue
            if _compares_owner(ctx, handler, owners):
                continue
            findings.append(_finding(ctx, spec, handler, query, keyed[0], owners))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _verified_keys(ctx, handler, queries, keys, tables):
    """[(from, to, names)]: caller-controlled names the route confirms are the signed-in user's own, for the queries
    between from (the check) and to (the end of the block the check sits in, so a check in one branch of a handler,
    `if (req.method === "PATCH") {...}`, vouches for nothing in another). A lookup that ties its row to the user and
    filters on such a name, its result held in a name that an `if (!result)` then stops on (return or throw): from
    that check on, the name holds a value the server has vouched for. The lookup is Prisma's, its where read by
    _proves (`team.findUnique({ where: { id: teamId, users: { some: { userId } } } })`, or a membership row by userId
    and teamId), its result `const team = await prisma...`; or Supabase's, filtered on an owner or tenant column by a
    value the server holds, its rows the data a destructuring takes (`const { data: webhook } = await
    supabaseAdmin.from(...)...`). Read until nothing more is vouched for, so a lookup tied to the user by a name
    vouched for earlier vouches in turn: the team confirmed, then a document found by its id and that team, then the
    document's id is the user's own. JavaScript only."""
    if handler.language == "py":
        return []
    tokens = ctx.tokens(handler.source)
    match = events.pairs(tokens)
    found = []
    for _round in range(_VOUCH_ROUNDS):
        added = False
        for query in queries:
            if query.at is None:
                continue
            here = keys - {name for after, until, names in found if after < query.at < until for name in names}
            proof = query.proof if query.proof is not None else (
                "and", [("col", column, chains) for column, chains in query.filters])
            columns = tables.get(query.table, ())
            owners = {c for c in columns if c in OWNER_COLUMNS or c in TENANT_COLUMNS}
            if not _proves(proof, here, owners):
                continue
            names = frozenset(chain[0] for _column, chains in query.filters + query.loose for chain in chains
                              if chain and chain[0] in here)
            held = _assigned_to(tokens, query.at) if query.proof is not None else _supabase_rows(tokens, match,
                                                                                                 query.at)
            guard = _stops_without(tokens, held, query.at, handler.body[1]) if held else None
            if names and guard is not None:
                entry = (guard, _block_end(tokens, guard, handler.body[1]), names)
                if entry not in found:
                    found.append(entry)
                    added = True
        if not added:
            break
    return found


# How many times _verified_keys reads a handler's lookups: each round can vouch for what the last one confirmed.
_VOUCH_ROUNDS = 4


def _supabase_rows(tokens, match, at):
    """The name a Supabase query's rows are put in: webhook in `const { data: webhook } = await
    supabaseAdmin.from(...)`, data in `const { data, error } = ...` (at: the from). None when the result is kept
    whole (`const result = ...`, whose if (!result) never stops), or is not declared there."""
    j = at - 1
    while j >= 1 and jslex.is_punct(tokens[j], ".", "?."):
        j -= 1
        if jslex.is_punct(tokens[j], ")") and j in match:      # supabase.schema("x").from(...)
            j = match[j] - 1
        if tokens[j].kind != "name":
            return None
        j -= 1
    k = j - 1 if tokens[j].value == "await" else j       # the = before the client's name
    if k < 1 or not jslex.is_punct(tokens[k], "=") or not jslex.is_punct(tokens[k - 1], "}") or (k - 1) not in match:
        return None
    opener = match[k - 1]
    if opener < 1 or tokens[opener - 1].value not in ("const", "let", "var"):
        return None
    i = opener + 1
    while i < k - 1:
        stop = jslex.scan_to_comma(tokens, i, k - 1)
        if tokens[i].value == "data" and tokens[i].kind == "name":
            if stop == i + 1:
                return "data"
            if stop == i + 3 and jslex.is_punct(tokens[i + 1], ":") and tokens[i + 2].kind == "name":
                return tokens[i + 2].value
            return None
        i = stop + 1
    return None


def _block_end(tokens, k, limit):
    """The index of the } that closes the innermost block around tokens[k], or limit when there is none."""
    match = events.pairs(tokens)
    opener = events.enclosing(tokens, match, k)
    while opener is not None and not jslex.is_punct(tokens[opener], "{"):
        opener = events.enclosing(tokens, match, opener)
    return match.get(opener, limit) if opener is not None else limit


def _assigned_to(tokens, at):
    """The name a Prisma call's result is put in: `const team = await prisma.team.findUnique(` (at: the method)."""
    k = at - 4          # the client's name: prisma . team . findUnique
    if k >= 1 and tokens[k - 1].value == "await":
        k -= 1
    if k >= 2 and jslex.is_punct(tokens[k - 1], "=") and tokens[k - 2].kind == "name":
        return tokens[k - 2].value
    return None


def _stops_without(tokens, name, start, end):
    """The index of an `if (!name)` (or `!name?.x`, `name === null`, `!name ||`) after start whose statement returns or
    throws, else None."""
    for k in range(start, min(end, len(tokens)) - 3):
        if tokens[k].value != "if" or not jslex.is_punct(tokens[k + 1], "("):
            continue
        close = jslex.matching(tokens, k + 1)
        condition = tokens[k + 2:close]
        negated = any(jslex.is_punct(condition[i], "!") and condition[i + 1].value == name
                      for i in range(len(condition) - 1))
        nulled = any(condition[i].value == name and jslex.is_punct(condition[i + 1], "===", "==")
                     and condition[i + 2].value in ("null", "undefined") for i in range(len(condition) - 2))
        if not (negated or nulled):
            continue
        after = close + 1
        stop = jslex.matching(tokens, after) if jslex.is_punct(tokens[after], "{") else min(end, after + 12)
        if any(token.value in ("return", "throw") for token in tokens[after:stop + 1]):
            return k
    return None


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
            relation = _proving_relation(query.proof, keys) if query.proof is not None else None
            if relation:
                return "filters %s through %s by a value the server holds" % (query.table, relation)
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
            found.append(_prisma_query(tokens, k, _prisma_schema(ctx)))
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
    return Query(table, tokens[k].line, action, root, filters, at=k)


def _prisma_query(tokens, k, schema=None):
    model = tokens[k - 2].value
    args = jslex.split_args(tokens, k + 1)
    entries = jslex.object_entries(tokens, *args[0]) if args else None
    if not entries or "where" not in entries:
        return None
    filters, loose, proof = _prisma_where(tokens, *entries["where"], model, schema or {})
    action = {"update": "change", "upsert": "change", "delete": "delete"}.get(tokens[k].value, "read")
    return Query("prisma:" + model, tokens[k].line, action, "Prisma", filters, loose, proof, at=k)


def _prisma_schema(ctx):
    """{model: {field: (type, foreign key fields)}} from the Prisma schema's files, models named as Prisma Client names
    them (Project -> project)."""
    def build():
        found = {}
        for rel in routedata.prisma_files(ctx):
            for model in _PRISMA_MODELS.finditer(ctx.read(rel)):
                fields = {}
                for line in model.group(2).splitlines():
                    field = _PRISMA_FIELD.match(line.split("//", 1)[0])
                    if field and not field.group(1).startswith("@@"):
                        keys = _PRISMA_FIELDS.search(field.group(4))
                        fields[field.group(1)] = (field.group(2), tuple(
                            name.strip() for name in keys.group(1).split(",") if name.strip()) if keys else ())
                found[_client_name(model.group(1))] = fields
        return found
    return routedata._cached(ctx, "pw_011_prisma_schema", build)


def _client_name(model):
    return model[:1].lower() + model[1:]


def _prisma_where(tokens, a, b, model, schema, depth=0):
    """(filters, loose, proof) of a Prisma where object at tokens[a:b] on model (see Query). The proof tree:
    ("col", column, chains) for a filter on a column; ("and", parts); ("or", branches), which ties a row to the user
    only when every branch does; ("rel", field, owners, inner) for a relation filter that holds only when a related
    row meets inner: `some` and `is`, or a to-one relation's fields given directly (author: { id }). `every` holds
    for a row with no related rows at all, and `none`, `isNot` and `NOT` hold for rows that do not match, so none of
    them ties a row to anyone (Prisma Client reference, relation filters)."""
    entries = jslex.object_entries(tokens, a, b) if depth < 6 else None
    filters, loose, parts = [], [], []
    fields = schema.get(_client_name(model), {})
    for key, (c, d) in (entries or {}).items():
        if key == "AND":
            for element in _prisma_elements(tokens, c, d):
                more = _prisma_where(tokens, *element, model, schema, depth + 1)
                filters += more[0]
                loose += more[1]
                parts.append(more[2])
        elif key == "OR":
            branches = [_prisma_where(tokens, *element, model, schema, depth + 1)
                        for element in _prisma_elements(tokens, c, d)]
            loose += [item for branch in branches for item in branch[0] + branch[1]]
            parts.append(("or", [branch[2] for branch in branches]))
        elif key == "NOT":
            continue
        elif key in fields and _client_name(fields[key][0]) in schema:
            related, keys = fields[key]
            inner = jslex.object_entries(tokens, c, d) or {}
            owners = {column for column in schema[_client_name(related)] if column in OWNER_COLUMNS | TENANT_COLUMNS}
            if set(keys) & (OWNER_COLUMNS | TENANT_COLUMNS) or _client_name(related).lower() in _USER_MODELS:
                owners |= {"id", "email"}       # the owner's own row: owner: { id: session.user.id }
            ops = set(inner) & {"some", "every", "none", "is", "isNot"}
            ranges = [inner[op] for op in ("some", "is") if op in inner] if ops else [(c, d)]
            for e, f in ranges:
                more = _prisma_where(tokens, e, f, related, schema, depth + 1)
                loose += more[0] + more[1]
                parts.append(("rel", key, owners, more[2]))
        else:
            for column, chains in _prisma_column(tokens, key, c, d):
                filters.append((column, chains))
                parts.append(("col", column, chains))
    return filters, loose, ("and", parts)


def _prisma_elements(tokens, c, d):
    """The objects of AND or OR's value: a list of objects, or one object."""
    if jslex.is_punct(tokens[c], "{"):
        return [(c, d)]
    if not jslex.is_punct(tokens[c], "["):
        return []
    close = jslex.matching(tokens, c)
    found, k = [], c + 1
    while k < close:
        stop = jslex.scan_to_comma(tokens, k, close)
        if jslex.is_punct(tokens[k], "{"):
            found.append((k, stop))
        k = stop + 1
    return found


def _prisma_column(tokens, key, c, d):
    """(column, chains) of a filter on a column: id: params.id; id: { equals: x } (only equals and in pin it, so
    ownerId: { not: me } is none); a compound unique key, id_userId: { id, userId }, gives each of its columns. A
    value of undefined filters nothing in Prisma, so it gives none."""
    if not jslex.is_punct(tokens[c], "{"):
        if d - c == 1 and tokens[c].value == "undefined":
            return []
        return [(key, _chains(tokens, c, d))]
    inner = jslex.object_entries(tokens, c, d) or {}
    if inner and set(inner) <= _PRISMA_SCALAR:
        pins = [inner[op] for op in _PRISMA_PINS if op in inner]
        return [(key, [chain for e, f in pins for chain in _chains(tokens, e, f)])] if pins else []
    found = []
    for column, (e, f) in inner.items():    # a compound unique key's columns hold plain values
        if not jslex.is_punct(tokens[e], "{", "[") and column not in _PRISMA_SCALAR:
            found += _prisma_column(tokens, column, e, f)
    return found


def _proves(node, keys, owners):
    """True when the where tree (_prisma_where) ties every row it returns to the signed-in user: a filter on an owner
    or tenant column (of the queried model, or of a related one through a relation filter) with a value the server
    holds, or on a published or public column."""
    kind = node[0]
    if kind == "col":
        column, chains = node[1], node[2]
        if _PUBLIC_WORDS & set(events.words(column)):
            return True
        return column in owners and not any(_controlled(chain, keys) for chain in chains)
    if kind == "and":
        return any(_proves(part, keys, owners) for part in node[1])
    if kind == "or":
        return bool(node[1]) and all(_proves(part, keys, owners) for part in node[1])
    return _proves(node[3], keys, node[2])


def _proving_relation(node, keys):
    """The relation field through which the where tree ties its rows to the user, or None."""
    if node[0] == "and":
        return next((found for found in (_proving_relation(part, keys) for part in node[1]) if found), None)
    if node[0] == "rel" and _proves(node[3], keys, node[2]):
        return node[1]
    return None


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

def _compares_owner(ctx, handler, owners):
    """True when the route, or a function it calls (bound as the language binds names, events.reached), compares an
    owner column with something (row.user_id !== user.id)."""
    bodies = [(handler.source, handler.language, handler.body)]
    for _name, reached in events.reached(ctx, handler.source, handler.body):
        bodies.extend(reached)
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
