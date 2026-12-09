"""SQL migrations read in order, as the database checks need them.

files() finds them, from exactly one source: the SQL files of any migrations/ folder; else, for
a project that keeps its migrations in one file, supabase/migrations.sql; else
supabase/schema.sql. Loose SQL files are never combined, so their names cannot change what is
read. Recon and every check read the same list.

blank_sql blanks comments, string literals and dollar-quoted bodies, keeping offsets and
lines, so a statement inside a comment, a string or a function body never counts. read()
replays the migration files in name order and gives the state they leave: tables with
their columns, row-level security and the commands each grantee (anon, authenticated, public)
holds on the whole table and on some of its columns (anon and authenticated all four by default,
as Supabase grants them, then GRANT, REVOKE and default privileges, on the table and on all
tables in its schema, each grantee and level kept apart; Table.allowed(role) adds public's),
policies (permissive or restrictive,
with ALTER POLICY applied, dropped with their table and renamed with it; CREATE TABLE IF NOT
EXISTS of a table that exists changes nothing), UPDATE grants and revokes, BEFORE UPDATE
triggers and the functions they run, functions with their bodies and EXECUTE grants and
revokes (default privileges included; every definition of a name, its overloads, in
definitions), extensions and storage buckets. A function whose body is BEGIN ATOMIC is read
to the END that closes it, not cut at its first semicolon. The result is cached per context,
since several checks read it.
"""
import bisect
import re
import weakref

from . import events

_DOLLAR = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")
NAME = r'(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)'
QUALIFIED = r"(?:(%s)\s*\.\s*)?(%s)" % (NAME, NAME)
DIRECT_ROLES = ("anon", "authenticated")
GRANTEES = ("anon", "authenticated", "public")
COMMANDS = ("select", "insert", "update", "delete")
EXTENSION_TABLES = {"postgis": ("spatial_ref_sys",)}
_CACHE = weakref.WeakKeyDictionary()
_FILES = weakref.WeakKeyDictionary()
# The one file a project without a migrations folder may keep its schema in, in the order they are taken.
SINGLE_FILES = ("migrations.sql", "schema.sql")


def blank_sql(text):
    """Blank out comments, string literals and dollar-quoted bodies, keeping offsets and lines."""
    out = list(text)
    i, n = 0, len(text)

    def blank(a, b):
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        if text.startswith("--", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            blank(i, end)
            i = end
        elif text[i] == "'":
            j = i + 1
            while j < n:
                if text.startswith("''", j):
                    j += 2
                    continue
                if text[j] == "'":
                    break
                j += 1
            blank(i + 1, j)
            i = j + 1
        else:
            match = _DOLLAR.match(text, i)
            if match:
                end = text.find(match.group(0), match.end())
                end = n if end < 0 else end + len(match.group(0))
                blank(i, end)
                i = end
            else:
                i += 1
    return "".join(out)


def dollar_body(text):
    """(start, end) of the body between the first pair of dollar quotes outside comments and string literals, or
    None."""
    i, n = 0, len(text)
    while i < n:
        if text.startswith("--", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        elif text[i] == "'":
            j = i + 1
            while j < n:
                if text.startswith("''", j):
                    j += 2
                    continue
                if text[j] == "'":
                    break
                j += 1
            i = j + 1
        else:
            match = _DOLLAR.match(text, i)
            if match:
                end = text.find(match.group(0), match.end())
                return match.end(), n if end < 0 else end
            i += 1
    return None


def ident(raw):
    if raw is None:
        return None
    raw = raw.strip()
    return raw[1:-1] if raw.startswith('"') else raw.lower()


def qualified(schema, name):
    return (ident(schema) or "public", ident(name))


def files(ctx):
    """The migration files in the order they run, tests left out (cached per context), from exactly one source:
    the SQL files under a migrations folder, in name order; else supabase/migrations.sql; else supabase/schema.sql
    (the first in name order when several supabase/ folders hold one). Loose SQL files are never combined, so a stale
    dump beside the folder cannot undo a later migration, and name order cannot decide what runs first; a seed file
    or a file of policies alone is not a migration."""
    try:
        cached = _FILES.get(ctx)
    except TypeError:
        cached = None
    if cached is not None:
        return list(cached)
    found = sorted(rel for rel in ctx.files if rel.endswith(".sql") and "migrations/" in "/" + rel
                   and not events.is_test(rel))
    for name in SINGLE_FILES if not found else ():
        single = sorted(rel for rel in ctx.files if ("/" + rel).endswith("/supabase/" + name)
                        and not events.is_test(rel))
        if single:
            found = single[:1]
            break
    try:
        _FILES[ctx] = found
    except TypeError:
        pass
    return list(found)


def version(rel):
    """The version a migration file name starts with: 20260105090000 for 20260105090000_init.sql."""
    match = re.match(r"^(\d+)", rel.rsplit("/", 1)[-1])
    return match.group(1) if match else None


def roles_of(text):
    """Lowercased role names in a TO or FROM list."""
    text = re.split(r"\bwith\s+grant\s+option\b|\bgranted\s+by\b|\bcascade\b|\brestrict\b", text or "",
                    flags=re.I)[0]
    return [ident(part) for part in split_top(text.strip()) if part.strip()]


def split_top(text):
    """Parts of text split at commas outside parentheses and quotes."""
    parts, depth, start, quote = [], 0, 0, None
    for k, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:k])
            start = k + 1
    parts.append(text[start:])
    return parts


class Place:
    def __init__(self, rel, line):
        self.file, self.line = rel, line


class Table(Place):
    def __init__(self, rel, line, columns, privileges=None):
        super().__init__(rel, line)
        self.columns = list(columns)
        self.rls = False
        self.rls_place = None
        # {grantee: the commands granted on the whole table}, for anon, authenticated and public: Supabase grants
        # anon and authenticated all four directly, and public nothing. A grant to public reaches every role, and a
        # revoke from public takes only public's grant away.
        self.privileges = privileges if privileges is not None else {role: set(COMMANDS) for role in DIRECT_ROLES}
        self.privileges.setdefault("public", set())
        # {grantee: the commands granted on some of its columns}: separate from the table's, as Postgres keeps them.
        self.column_privileges = {grantee: set() for grantee in GRANTEES}

    def allowed(self, role):
        """The commands a role may run on the table, on all of it or on some columns: its own grants and public's."""
        found = set()
        for grantee in (role, "public"):
            found |= self.privileges.get(grantee, set()) | self.column_privileges.get(grantee, set())
        return found


class Policy(Place):
    def __init__(self, rel, line, schema, table, name, command, roles, using, with_check, permissive=True):
        super().__init__(rel, line)
        self.schema, self.table, self.name = schema, table, name
        self.command, self.roles = command, roles
        self.using, self.with_check = using, with_check
        self.permissive = permissive        # False for AS RESTRICTIVE, which narrows and grants nothing


class Function(Place):
    def __init__(self, rel, line, schema, name, arguments, returns, definer, search_path, body):
        super().__init__(rel, line)
        self.schema, self.name, self.arguments, self.returns = schema, name, arguments, returns
        self.definer, self.search_path, self.body = definer, search_path, body
        self.executable = {role: True for role in DIRECT_ROLES}


class Trigger(Place):
    def __init__(self, rel, line, name, function):
        super().__init__(rel, line)
        self.name, self.function = name, function


class Bucket(Place):
    def __init__(self, rel, line, bucket_id, public):
        super().__init__(rel, line)
        self.id, self.public = bucket_id, public


class State:
    def __init__(self):
        self.tables = {}
        self.policies = []
        self.update_revoked = {}
        self.update_columns = {}
        self.triggers = {}
        self.functions = {}
        self.definitions = {}       # (schema, name): {its arguments: Function}, each overload's last definition
        self.buckets = {}
        self.versions = []
        self.extensions = set()
        self.default_revoked = {}
        self.default_table_revoked = {}     # {schema or None: {role: commands revoked from new tables}}

    def extension_tables(self):
        return {("public", table) for name in self.extensions for table in EXTENSION_TABLES.get(name, ())}


_STATEMENT = re.compile(r";")
_QNAME = r"(?:%s\s*\.\s*)?%s" % (NAME, NAME)
_SIGNATURE = r"\s*(?:\((?:[^()]|\([^()]*\))*\))?"
_CREATE_TABLE = re.compile(r"^\s*create\s+(?:(?:global\s+|local\s+)?(?:temp|temporary)\s+|unlogged\s+)?table\s+"
                           r"(?:if\s+not\s+exists\s+)?" + QUALIFIED + r"\s*(\(|\bas\b|\bpartition\s+of\b|\bof\b)?",
                           re.I)
_ADD_COLUMN = re.compile(r"\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?(" + NAME + r")", re.I)
_ALTER_TABLE = re.compile(r"^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?" + QUALIFIED, re.I)
_RENAME = re.compile(r"^\s*rename\s+to\s+(" + NAME + r")\s*$", re.I)
_RLS = re.compile(r"\b(enable|disable)\s+row\s+level\s+security\b", re.I)
_DROP_TABLES = re.compile(r"^\s*drop\s+table\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?\s*$", re.I | re.S)
_POLICY = re.compile(r"^\s*create\s+policy\s+(" + NAME + r")\s+on\s+" + QUALIFIED + r"(.*)$", re.I | re.S)
_DROP_POLICY = re.compile(r"^\s*drop\s+policy\s+(?:if\s+exists\s+)?(" + NAME + r")\s+on\s+" + QUALIFIED, re.I)
_ALTER_POLICY = re.compile(r"^\s*alter\s+policy\s+(" + NAME + r")\s+on\s+" + QUALIFIED + r"(.*)$", re.I | re.S)
_RESTRICTIVE = re.compile(r"\bas\s+restrictive\b", re.I)
_FOR = re.compile(r"\bfor\s+(all|select|insert|update|delete)\b", re.I)
_TO = re.compile(r"\bto\s+(.+?)(?=\busing\b|\bwith\s+check\b|$)", re.I | re.S)
_GRANT = re.compile(r"^\s*(grant|revoke)\s+(.+?)\s+on\s+(?:table\s+)?(" + _QNAME + r"(?:\s*,\s*" + _QNAME
                    + r")*)\s+(?:to|from)\s+(.+)$", re.I | re.S)
_ALL_TABLES = re.compile(r"^\s*(grant|revoke)\s+(.+?)\s+on\s+all\s+tables\s+in\s+schema\s+(" + NAME
                         + r")\s+(?:to|from)\s+(.+)$", re.I | re.S)
_FUNCTION_GRANT = re.compile(r"^\s*(grant|revoke)\s+(.+?)\s+on\s+(?:function|routine)\s+" + QUALIFIED
                             + _SIGNATURE + r"\s+(?:to|from)\s+(.+)$", re.I | re.S)
_ALL_FUNCTIONS = re.compile(r"^\s*(grant|revoke)\s+(.+?)\s+on\s+all\s+(?:functions|routines)\s+in\s+schema\s+("
                            + NAME + r")\s+(?:to|from)\s+(.+)$", re.I | re.S)
_DEFAULT_PRIVILEGES = re.compile(r"^\s*alter\s+default\s+privileges\s+(?:for\s+(?:role|user)\s+[^;]+?\s+)?"
                                 r"(?:in\s+schema\s+(" + NAME + r")\s+)?(grant|revoke)\s+(.+?)\s+on\s+"
                                 r"(?:functions|routines)\s+(?:to|from)\s+(.+)$", re.I | re.S)
_DEFAULT_TABLES = re.compile(r"^\s*alter\s+default\s+privileges\s+(?:for\s+(?:role|user)\s+[^;]+?\s+)?"
                             r"(?:in\s+schema\s+(" + NAME + r")\s+)?(grant|revoke)\s+(.+?)\s+on\s+tables\s+"
                             r"(?:to|from)\s+(.+)$", re.I | re.S)
_IF_NOT_EXISTS = re.compile(r"\bif\s+not\s+exists\b", re.I)
_TRIGGER = re.compile(r"^\s*create\s+(?:or\s+replace\s+)?(?:constraint\s+)?trigger\s+(" + NAME
                      + r")\s+(before|after|instead\s+of)\s+(.+?)\s+on\s+" + QUALIFIED + r"(.*)$", re.I | re.S)
_EXECUTES = re.compile(r"\bexecute\s+(?:function|procedure)\s+" + QUALIFIED, re.I)
_FUNCTION = re.compile(r"^\s*create\s+(or\s+replace\s+)?function\s+" + QUALIFIED + r"\s*\(", re.I)
_ALTER_FUNCTION = re.compile(r"^\s*alter\s+function\s+" + QUALIFIED + _SIGNATURE + r"(.*)$", re.I | re.S)
_SEARCH_PATH = re.compile(r'\bset\s+"?search_path"?\b', re.I)
_EXTENSION = re.compile(r"^\s*create\s+extension\s+(?:if\s+not\s+exists\s+)?(" + NAME + r")", re.I)
_BUCKET_INSERT = re.compile(r"^\s*insert\s+into\s+storage\s*\.\s*buckets\s*\(([^)]*)\)\s*values\s*(.+)$",
                            re.I | re.S)
_BUCKET_UPDATE = re.compile(r"^\s*update\s+storage\s*\.\s*buckets\s+set\s+(.+?)\s+where\s+(.+)$", re.I | re.S)


class _Lines:
    """Line numbers by offset, found by bisection rather than by counting each time."""

    def __init__(self, text):
        self.breaks = [k for k, ch in enumerate(text) if ch == "\n"]

    def at(self, offset):
        return bisect.bisect_left(self.breaks, offset) + 1


def _paren_end(text, start):
    """Index of the ')' that closes the '(' at start."""
    depth = 0
    for k in range(start, len(text)):
        if text[k] == "(":
            depth += 1
        elif text[k] == ")":
            depth -= 1
            if depth == 0:
                return k
    return len(text)


_NOT_COLUMNS = frozenset(("constraint", "primary", "unique", "check", "foreign", "exclude", "like"))


def _columns(body):
    found = []
    for part in split_top(body):
        match = re.match(r"\s*(" + NAME + r")", part)
        if match and ident(match.group(1)) not in _NOT_COLUMNS:
            found.append(ident(match.group(1)))
    return found


def _condition(text, keyword):
    """The text inside `using (...)` or `with check (...)` in a policy's tail, or None."""
    match = re.search(r"\b%s\s*\(" % keyword, text, re.I)
    if not match:
        return None
    start = match.end() - 1
    return text[start + 1:_paren_end(text, start)].strip()


def read(ctx):
    """The State the migration files leave, replayed in name order (cached per context)."""
    try:
        cached = _CACHE.get(ctx)
    except TypeError:
        cached = None
    if cached is not None:
        return cached
    state = State()
    for rel in files(ctx):
        raw = ctx.read(rel)
        blank = blank_sql(raw)
        lines = _Lines(blank)
        state.versions.append(version(rel))
        ends = [match.start() for match in _STATEMENT.finditer(blank)] + [len(blank)]
        start, k = 0, 0
        while k < len(ends):
            close = _atomic_end(blank, start, ends[k])
            while close is not None and k + 1 < len(ends) and ends[k] < close:
                k += 1
            _statement(state, rel, raw, blank, lines, start, ends[k])
            start, k = ends[k] + 1, k + 1
    try:
        _CACHE[ctx] = state
    except TypeError:
        pass
    return state


_CREATE_ROUTINE = re.compile(r"\s*create\s+(?:or\s+replace\s+)?(?:function|procedure)\b", re.I)
_BEGIN_ATOMIC = re.compile(r"\bbegin\s+atomic\b", re.I)
_BLOCK_WORD = re.compile(r"\b(?:begin|case|end)\b", re.I)


def _atomic_end(blank, start, end):
    """Where a CREATE FUNCTION whose body is BEGIN ATOMIC ... END ends (just after the END that closes it, CASE ...
    END counted), or None for any other statement."""
    if not _CREATE_ROUTINE.match(blank, start, end):
        return None
    atomic = _BEGIN_ATOMIC.search(blank, start, end)
    if atomic is None:
        return None
    depth = 1
    for word in _BLOCK_WORD.finditer(blank, atomic.end()):
        depth += -1 if word.group(0).lower() == "end" else 1
        if depth == 0:
            return word.end()
    return len(blank)


def _statement(state, rel, raw, blank, lines, start, end):
    text = blank[start:end]
    if not text.strip():
        return
    offset = start + len(text) - len(text.lstrip())
    line = lines.at(offset)
    original = raw[start:end]

    match = _CREATE_TABLE.match(text)
    if match:
        key = qualified(match.group(1), match.group(2))
        if key in state.tables and _IF_NOT_EXISTS.search(text, 0, match.end()):
            return      # the table exists: CREATE TABLE IF NOT EXISTS changes nothing
        columns = []
        if match.group(3) == "(":
            open_paren = match.end() - 1
            columns = _columns(text[open_paren + 1:_paren_end(text, open_paren)])
        revoked = {}
        for schema in (None, key[0]):
            for role, commands in state.default_table_revoked.get(schema, {}).items():
                revoked.setdefault(role, set()).update(commands)
        state.tables[key] = Table(rel, line, columns, {role: set(COMMANDS) - revoked.get(role, set())
                                                      for role in DIRECT_ROLES})
        return
    match = _DROP_TABLES.match(text)
    if match:
        for part in split_top(match.group(1)):     # drop table a, b drops both
            found = re.match(r"\s*" + QUALIFIED + r"\s*$", part)
            if not found:
                continue
            key = qualified(found.group(1), found.group(2))
            state.tables.pop(key, None)
            state.policies = [p for p in state.policies if (p.schema, p.table) != key]     # its policies go with it
            state.update_revoked.pop(key, None)
            state.update_columns.pop(key, None)
        return
    match = _ALTER_TABLE.match(text)
    if match:
        key = qualified(match.group(1), match.group(2))
        table = state.tables.get(key)
        rest = text[match.end():]
        renamed = _RENAME.match(rest)
        if renamed and table is not None:
            new = (key[0], ident(renamed.group(1)))
            state.tables[new] = state.tables.pop(key)
            for policy in state.policies:
                if (policy.schema, policy.table) == key:
                    policy.table = new[1]       # policies follow their table
            for store in (state.update_revoked, state.update_columns):
                if key in store:
                    store[new] = store.pop(key)
            return
        rls = _RLS.search(rest)
        if table is not None and rls:
            table.rls = rls.group(1).lower() == "enable"
            table.rls_place = Place(rel, lines.at(start + match.end() + rls.start()))
        if table is not None:
            for column in _ADD_COLUMN.finditer(rest):
                name = ident(column.group(1))
                if name not in ("constraint",) and name not in table.columns:
                    table.columns.append(name)
        return
    match = _POLICY.match(text)
    if match:
        tail = match.group(4)
        command = _FOR.search(tail)
        to = _TO.search(tail)
        raw_tail = original[len(original) - len(tail):] if tail else ""
        state.policies.append(Policy(
            rel, line, ident(match.group(2)) or "public", ident(match.group(3)), ident(match.group(1)),
            command.group(1).lower() if command else "all", roles_of(to.group(1)) if to else ["public"],
            _condition(raw_tail, "using"), _condition(raw_tail, r"with\s+check"),
            permissive=not _RESTRICTIVE.search(tail)))
        return
    match = _ALTER_POLICY.match(text)
    if match:
        name, key, tail = ident(match.group(1)), qualified(match.group(2), match.group(3)), match.group(4)
        raw_tail = original[len(original) - len(tail):] if tail else ""
        for policy in state.policies:
            if policy.name != name or (policy.schema, policy.table) != key:
                continue
            renamed = re.match(r"^\s*rename\s+to\s+(" + NAME + r")\s*$", tail, re.I)
            if renamed:
                policy.name = ident(renamed.group(1))
                continue
            to = _TO.search(tail)
            if to:
                policy.roles = roles_of(to.group(1))
            using, check = _condition(raw_tail, "using"), _condition(raw_tail, r"with\s+check")
            policy.using = using if using is not None else policy.using
            policy.with_check = check if check is not None else policy.with_check
        return
    match = _DROP_POLICY.match(text)
    if match:
        name, key = ident(match.group(1)), qualified(match.group(2), match.group(3))
        state.policies = [p for p in state.policies if not (p.name == name and (p.schema, p.table) == key)]
        return
    match = _DEFAULT_TABLES.match(text)
    if match:
        schema = ident(match.group(1)) if match.group(1) else None
        commands = privilege_commands(match.group(3))
        revoked = state.default_table_revoked.setdefault(schema, {})
        for role in grantees(roles_of(match.group(4))):
            if match.group(2).lower() == "revoke":
                revoked.setdefault(role, set()).update(commands)
            else:
                revoked.setdefault(role, set()).difference_update(commands)
        return
    match = _DEFAULT_PRIVILEGES.match(text)
    if match:
        if re.search(r"\b(?:execute|all)\b", match.group(3), re.I):
            schema = ident(match.group(1)) if match.group(1) else None
            revoked = state.default_revoked.setdefault(schema, set())
            for role in roles_of(match.group(4)):
                if match.group(2).lower() == "revoke":
                    revoked.add(role)
                else:
                    revoked.discard(role)
        return
    match = _FUNCTION_GRANT.match(text)
    if match:
        function = state.functions.get(qualified(match.group(3), match.group(4)))
        if function is not None and re.search(r"\b(?:execute|all)\b", match.group(2), re.I):
            for role in roles_of(match.group(5)):
                if role in function.executable:
                    function.executable[role] = match.group(1).lower() == "grant"
        return
    match = _ALL_FUNCTIONS.match(text)
    if match:
        schema = ident(match.group(3))
        if re.search(r"\b(?:execute|all)\b", match.group(2), re.I):
            for function in state.functions.values():
                if function.schema == schema:
                    for role in roles_of(match.group(4)):
                        if role in function.executable:
                            function.executable[role] = match.group(1).lower() == "grant"
        return
    match = _ALL_TABLES.match(text)
    if match:
        schema = ident(match.group(3))
        for key in [key for key in state.tables if key[0] == schema]:
            _table_privileges(state.tables[key], match.group(2), roles_of(match.group(4)),
                              match.group(1).lower() == "grant")
        if re.search(r"\b(?:all|update)\b(?!\s*\()", match.group(2), re.I):
            for key in [key for key in state.tables if key[0] == schema]:
                _update_privilege(state, key, roles_of(match.group(4)), match.group(1).lower() == "grant")
        return
    match = _GRANT.match(text)
    if match:
        _table_grant(state, match)
        return
    match = _TRIGGER.match(text)
    if match:
        if match.group(2).lower() == "before" and re.search(r"\bupdate\b", match.group(3), re.I):
            key = qualified(match.group(4), match.group(5))
            executes = _EXECUTES.search(match.group(6))
            function = qualified(executes.group(1), executes.group(2)) if executes else None
            state.triggers.setdefault(key, []).append(Trigger(rel, line, ident(match.group(1)), function))
        return
    match = _FUNCTION.match(text)
    if match:
        open_paren = match.end() - 1
        close = _paren_end(text, open_paren)
        arguments = original[open_paren + 1:close].strip()
        rest = text[close + 1:]
        returns = re.search(r"\breturns\s+(?:setof\s+)?(" + NAME + r"(?:\s*\.\s*" + NAME + r")?)", rest, re.I)
        key = qualified(match.group(2), match.group(3))
        previous = state.functions.get(key)
        function = Function(
            rel, line, key[0], key[1], re.sub(r"\s+", " ", arguments),
            ident(returns.group(1).split(".")[-1]) if returns else None,
            bool(re.search(r"\bsecurity\s+definer\b", rest, re.I)), bool(_SEARCH_PATH.search(rest)), original)
        if previous is not None and match.group(1):
            function.executable = dict(previous.executable)
        else:
            for schema in (None, key[0]):
                for role in state.default_revoked.get(schema, ()):
                    if role in function.executable:
                        function.executable[role] = False
        state.functions[key] = function
        state.definitions.setdefault(key, {})[re.sub(r"\s+", " ", arguments).lower()] = function
        return
    match = _ALTER_FUNCTION.match(text)
    if match:
        function = state.functions.get(qualified(match.group(1), match.group(2)))
        rest = match.group(3)
        if function is not None:
            if re.search(r"\bsecurity\s+definer\b", rest, re.I):
                function.definer = True
            if re.search(r"\bsecurity\s+invoker\b", rest, re.I):
                function.definer = False
            if _SEARCH_PATH.search(rest):
                function.search_path = True
        return
    match = _EXTENSION.match(text)
    if match:
        state.extensions.add(ident(match.group(1)))
        return
    match = _BUCKET_INSERT.match(text)
    if match:
        _buckets(state, rel, lines, original, start, match)
        return
    match = _BUCKET_UPDATE.match(text)
    if match:
        target = re.search(r"\bid\s*=\s*'([^']*)'", original[match.start(2):], re.I)
        public = re.search(r"\bpublic\s*=\s*(true|false)\b", match.group(1), re.I)
        bucket = state.buckets.get(target.group(1)) if target else None
        if bucket is not None and public:
            bucket.public = public.group(1).lower() == "true"


def _update_privilege(state, key, roles, granting):
    revoked = state.update_revoked.setdefault(key, set())
    for role in roles:
        if granting:
            revoked.discard(role)
            state.update_columns.get(key, {}).pop(role, None)
        else:
            revoked.add(role)


def privilege_commands(text, columns=False):
    """The commands a privilege list names on the whole table (columns: on a list of columns, select (body)): all four
    for ALL (PRIVILEGES), else each of SELECT, INSERT, UPDATE and DELETE it holds."""
    found = set()
    for part in split_top(text or ""):
        words = re.findall(r"[a-z]+", part.split("(")[0].lower())
        if bool("(" in part) != columns or not words:
            continue
        found |= set(COMMANDS) if words[0] == "all" else {words[0]} & set(COMMANDS)
    return found


def grantees(roles):
    """The grantees (anon, authenticated, public) a role list names; each holds its own grants."""
    return [role for role in GRANTEES if role in roles]


def _table_privileges(table, privileges, roles, granting):
    for store, columns in ((table.privileges, False), (table.column_privileges, True)):
        commands = privilege_commands(privileges, columns)
        for role in grantees(roles):
            held = store.setdefault(role, set())
            if granting:
                held.update(commands)
            else:
                held.difference_update(commands)


def _table_grant(state, match):
    granting = match.group(1).lower() == "grant"
    privileges = match.group(2)
    roles = roles_of(match.group(4))
    tables = []
    for part in split_top(match.group(3)):
        found = re.match(r"\s*" + QUALIFIED + r"\s*$", part)
        if found:
            tables.append(qualified(found.group(1), found.group(2)))
    for key in tables:
        if key in state.tables:
            _table_privileges(state.tables[key], privileges, roles, granting)
    columns = re.search(r"\bupdate\s*\(([^)]*)\)", privileges, re.I)
    whole = re.search(r"\b(?:all|update)\b(?!\s*\()", privileges, re.I)
    for key in tables:
        if columns and granting:
            for role in roles:
                state.update_columns.setdefault(key, {}).setdefault(role, set()).update(
                    ident(c) for c in columns.group(1).split(","))
        elif whole:
            _update_privilege(state, key, roles, granting)


def _buckets(state, rel, lines, original, start, match):
    names = [ident(part) for part in match.group(1).split(",")]
    values_text = original[match.start(2):]
    parts = re.split(r"\bon\s+conflict\b", values_text, maxsplit=1, flags=re.I)
    conflict = re.search(r"\bpublic\s*=\s*(true|false|excluded\s*\.\s*public)\b", parts[1], re.I) \
        if len(parts) > 1 else None
    k = 0
    text = parts[0]
    while k < len(text):
        if text[k] != "(":
            k += 1
            continue
        close = _paren_end(text, k)
        values = [part.strip() for part in split_top(text[k + 1:close])]
        row = dict(zip(names, values))
        bucket_id = row.get("id", "").strip("'")
        if bucket_id:
            public = row.get("public", "false").lower() == "true"
            if conflict and not conflict.group(1).lower().startswith("excluded"):
                public = public or conflict.group(1).lower() == "true"
            line = lines.at(start + match.start(2) + k)
            state.buckets[bucket_id] = Bucket(rel, line, bucket_id, public)
        k = close + 1
