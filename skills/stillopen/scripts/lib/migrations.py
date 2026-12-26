"""SQL migrations read in order, as the database checks need them.

files() finds them, from exactly one source: the SQL files of any migrations/ folder (an archive
folder inside supabase/migrations aside, which the Supabase CLI never applies, the folders a
wrangler config gives a Cloudflare D1 database, which are SQLite: d1_folders, and a file in
supabase/migrations PostgreSQL refuses, which the CLI applies in one transaction so that none of
it is made: _refused), each folder in name order and a folder that builds on another's tables
or functions after it (_folders_in_order); else, for a project that keeps its migrations in one
file, supabase/migrations.sql; else supabase/schema.sql. Loose SQL files are never combined, so
their names cannot change what is read. Recon and every check read the same list.

blank_sql blanks comments, string literals and dollar-quoted bodies, keeping offsets and
lines, so a statement inside a comment, a string or a function body never counts. read()
replays the migration files in name order and gives the state they leave: tables with
their columns (added, dropped and renamed), row-level security and the commands each grantee
(anon, authenticated, public) holds on the whole table and on some of its columns (anon and
authenticated all four by default, as Supabase grants them, then GRANT, REVOKE and default
privileges, on the table, a list of tables and all tables in one or more schemas, each grantee
and level kept apart, a revoke on the table taking the columns' too; Table.allowed(role) adds
public's); tables renamed or moved to another schema with their policies, grants and triggers;
policies (permissive or restrictive, their conditions read with comments left out, with ALTER
POLICY applied, dropped with their table; CREATE TABLE IF NOT EXISTS of a table that exists
changes nothing); UPDATE grants and revokes; BEFORE UPDATE triggers and the functions they
run (dropped, replaced, disabled and enabled again); functions with their bodies and EXECUTE
held by anon, authenticated and public, each overload apart (definitions holds every one, told
apart by signature(): their input types), through grants and revokes on one, a list or all
functions in a schema (a DO block's loop that revokes from each function a query of pg_proc
finds counts as one, _loop_revokes), drops, renames and moves to another schema; extensions and storage
buckets. A DO block's loop over a literal array whose statements are all EXECUTE format() counts as the
statements it runs for each name (_loop_statements). Default privileges are kept as PostgreSQL keeps them, a global layer and one per
schema added together, for postgres, the role the migrations run as: PostgreSQL grants EXECUTE
to public globally, and Supabase grants anon and authenticated per schema. A statement naming
a function its arguments do not match is read so as never to close more than it can. A
function whose body is BEGIN ATOMIC is read to the END that closes it, not cut at its first
semicolon (statements()). closing() says what one statement takes away, for DB-002. The
result is cached per context, since several checks read it.
"""
import bisect
import json
import posixpath
import re
import weakref

from . import events, supabase_config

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


def blank_sql(text, comments_only=False):
    """Blank out comments, string literals and dollar-quoted bodies, keeping offsets and lines. comments_only: blank
    the comments alone, so a condition keeps its string literals ('admin', 'exports') but loses `-- was: using (true)`."""
    out = list(text)
    i, n = 0, len(text)

    def blank(a, b, literal=False):
        if literal and comments_only:
            return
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
            blank(i + 1, j, literal=True)
            i = j + 1
        else:
            match = _DOLLAR.match(text, i)
            if match:
                end = text.find(match.group(0), match.end())
                end = n if end < 0 else end + len(match.group(0))
                blank(i, end, literal=True)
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
    or a file of policies alone is not a migration. A folder inside supabase/migrations is an archive the Supabase CLI
    never applies, and is left out, as is a file there that PostgreSQL refuses. With more than one migrations folder,
    each keeps its files in name order and a folder that names what only another creates runs after it."""
    try:
        cached = _FILES.get(ctx)
    except TypeError:
        cached = None
    if cached is not None:
        return list(cached)
    found = sorted(rel for rel in ctx.files if rel.endswith(".sql") and "migrations/" in "/" + rel
                   and not events.is_test(rel) and not _below_supabase_migrations(rel))
    d1 = d1_folders(ctx)
    found = [rel for rel in found if not any(rel.startswith(folder + "/") for folder in d1)]
    found = [rel for rel in found if not (_in_supabase_migrations(rel) and _refused(_text(ctx, rel)))]
    found = _folders_in_order(ctx, found)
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


def _text(ctx, rel):
    try:
        return ctx.read(rel)
    except (OSError, ValueError):
        return ""


def _in_supabase_migrations(rel):
    """True for a file directly in supabase/migrations, which the Supabase CLI applies one file at a time, each in a
    single transaction."""
    path = "/" + rel
    at = path.rfind("/supabase/migrations/")
    return at >= 0 and "/" not in path[at + len("/supabase/migrations/"):]


_ROUTINE_PARAMS = re.compile(r"\bcreate\s+(?:or\s+replace\s+)?(?:function|procedure)\s+" + QUALIFIED + r"\s*\(", re.I)
_PARAM_MODE = re.compile(r"^\s*(in|out|inout|variadic)\b", re.I)
_PARAM_DEFAULT = re.compile(r"\bdefault\b|=", re.I)


def _refused(raw):
    """True when PostgreSQL refuses a statement of this file outright, so that in one transaction nothing in it is
    made: a function or procedure that lists an input parameter without a default after one with a default (input
    parameters after one with a default value must also have defaults; _refused_routine)."""
    blank = blank_sql(raw)
    return any(_refused_routine(blank, match) for match in _ROUTINE_PARAMS.finditer(blank))


def _refused_routine(blank, match):
    """True when the CREATE FUNCTION or PROCEDURE _ROUTINE_PARAMS matched lists an input parameter without a default
    after one with a default, which PostgreSQL refuses. Read with comments, literals and bodies blanked; OUT
    parameters are not inputs and are passed over, and a VARIADIC list is left alone."""
    close = _close_paren(blank, match.end() - 1)
    if close is None:
        return False
    params = [part for part in _split_params(blank[match.end():close]) if part.strip()]
    modes = [(_PARAM_MODE.match(part).group(1).lower() if _PARAM_MODE.match(part) else "in") for part in params]
    if "variadic" in modes:
        return False
    defaulted = False
    for part, mode in zip(params, modes):
        if mode == "out":
            continue
        if _PARAM_DEFAULT.search(part):
            defaulted = True
        elif defaulted:
            return True
    return False


def _split_params(text):
    """A parameter list split at its top-level commas: none inside parentheses or brackets, so a default such as
    ARRAY['a', 'b'] or numeric(10, 2) stays whole (literals are blanked already)."""
    parts, depth, start = [], 0, 0
    for k, ch in enumerate(text):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:k])
            start = k + 1
    parts.append(text[start:])
    return parts


def _close_paren(text, at):
    """The index of the parenthesis that closes the one at text[at], or None."""
    depth = 0
    for k in range(at, len(text)):
        if text[k] == "(":
            depth += 1
        elif text[k] == ")":
            depth -= 1
            if depth == 0:
                return k
    return None


# A migrations folder whose name says it was replaced (legacy-migrations, old_migrations, archived-migrations): it ran
# before the folders in use, which build on what it left.
_OLD_FOLDER = re.compile(r"(?i)(?:^|[-_.])(?:legacy|old|archived?|deprecated|backups?|previous)(?:[-_.]|$)")
_CREATES = re.compile(r"\bcreate\s+(?:or\s+replace\s+)?(?:(?:temp|temporary|unlogged)\s+)?(?:table|function|view"
                      r"|materialized\s+view|procedure)\s+(?:if\s+not\s+exists\s+)?" + QUALIFIED, re.I)
_WORD = re.compile(r"[a-z_][a-z0-9_]*")


def _folder_of(rel):
    """The migrations folder a file belongs to: the path to the deepest folder whose name ends in migrations, as
    files() picks them (prisma/migrations for prisma/migrations/20240101_init/migration.sql, supabase/legacy-migrations
    for supabase/legacy-migrations/x.sql)."""
    parts = rel.split("/")[:-1]
    for index in range(len(parts) - 1, -1, -1):
        if parts[index].endswith("migrations"):
            return "/".join(parts[:index + 1])
    return "/".join(parts)


def _folders_in_order(ctx, found):
    """The files with each migrations folder's files kept together and in name order, and the folders in the order
    they must run: a folder whose name says it was replaced (_OLD_FOLDER) first, then a folder that names a table,
    view or function that only another folder creates after it, as a hand-run lockdown script beside
    supabase/migrations does. Where the names give no order, or a circular one, folders keep their path order. Names are read with comments left out but string literals kept, so a lockdown
    loop's `proname IN ('create_agent', ...)` counts."""
    folders = {}
    for rel in found:
        folders.setdefault(_folder_of(rel), []).append(rel)
    if len(folders) < 2:
        return found
    created, words = {}, {}
    for folder, rels in folders.items():
        created[folder], words[folder] = set(), set()
        for rel in rels:
            raw = _text(ctx, rel)
            created[folder] |= {ident(match.group(2)).lower() for match in _CREATES.finditer(blank_sql(raw))}
            words[folder] |= set(_WORD.findall(blank_sql(raw, comments_only=True).lower()))
    after = {folder: {other for other in folders if other != folder
                      and (created[other] - created[folder]) & words[folder]} for folder in folders}
    order = sorted(folder for folder in folders if _OLD_FOLDER.search(folder.rsplit("/", 1)[-1]))
    left = sorted(folder for folder in folders if folder not in order)
    while left:
        ready = [folder for folder in left if after[folder] <= set(order)] or left[:1]
        order.append(ready[0])
        left.remove(ready[0])
    return [rel for folder in order for rel in folders[folder]]


def _below_supabase_migrations(rel):
    """True for a file in a folder inside supabase/migrations (supabase/migrations/old_migrations/x.sql): the Supabase
    CLI applies only the files directly in supabase/migrations, so an archive kept below it never runs."""
    path = "/" + rel
    at = path.rfind("/supabase/migrations/")
    return at >= 0 and "/" in path[at + len("/supabase/migrations/"):]


_WRANGLER = re.compile(r"(?:^|/)wrangler(?:\.[A-Za-z0-9_-]+)?\.(?:toml|jsonc?)$")
_D1_TABLE = re.compile(r"^\s*\[\[\s*(?:env\.[A-Za-z0-9_-]+\.)?d1_databases\s*\]\]\s*(?:#.*)?$")
_TOML_HEADER = re.compile(r"^\s*\[")
_MIGRATIONS_DIR = re.compile(r"""migrations_dir\s*[=:]\s*["']([^"']+)["']""")
_D1_INLINE = re.compile(r"d1_databases\s*=\s*\[(.*?)\]", re.S)
_TRAILING_COMMA = re.compile(r",(\s*[}\]])")


def d1_folders(ctx):
    """The folders that hold Cloudflare D1 migrations, which are SQLite, not Postgres: each migrations_dir a wrangler
    config (wrangler.toml, wrangler.json, wrangler.jsonc, and their variants such as wrangler.production.jsonc) gives
    a d1_databases entry, at its top level or under an env, and `migrations` beside the config for an entry that
    names none, as wrangler does. Paths are taken from the config's folder."""
    folders = set()
    for rel in ctx.files:
        if not _WRANGLER.search(rel) or events.is_test(rel):
            continue
        try:
            text = ctx.read(rel)
        except (OSError, ValueError):
            continue
        base = posixpath.dirname(rel)
        named = _d1_toml(text) if rel.endswith(".toml") else _d1_json(text)
        for folder in named:
            folders.add(posixpath.normpath(posixpath.join(base, folder.strip("/"))))
    return folders


def _d1_toml(text):
    found, entry = [], None
    for line in text.splitlines():
        if _D1_TABLE.match(line):
            if entry is not None:
                found.append(entry or "migrations")
            entry = ""
        elif _TOML_HEADER.match(line) and entry is not None:
            found.append(entry or "migrations")
            entry = None
        elif entry is not None:
            named = _MIGRATIONS_DIR.search(line.split("#", 1)[0])
            if named:
                entry = named.group(1)
    if entry is not None:
        found.append(entry or "migrations")
    for inline in _D1_INLINE.finditer(text):         # d1_databases = [ { binding = "DB", migrations_dir = "x" } ]
        for table in re.findall(r"\{([^}]*)\}", inline.group(1)):
            named = _MIGRATIONS_DIR.search(table)
            found.append(named.group(1) if named else "migrations")
    return found


def _d1_json(text):
    try:
        data = json.loads(_TRAILING_COMMA.sub(r"\1", supabase_config.strip_comments(text)))
    except ValueError:
        return []
    found, stack = [], [data]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "d1_databases" and isinstance(value, list):
                    found += [entry.get("migrations_dir") or "migrations" for entry in value if isinstance(entry, dict)]
                else:
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
    return [folder for folder in found if isinstance(folder, str)]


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
    def __init__(self, rel, line, schema, name, arguments, returns, definer, search_path, body, signature=None):
        super().__init__(rel, line)
        self.schema, self.name, self.arguments, self.returns = schema, name, arguments, returns
        self.definer, self.search_path, self.body = definer, search_path, body
        self.signature = signature          # its input argument types, as PostgreSQL tells overloads apart
        # {grantee: holds EXECUTE}: PostgreSQL grants it to public on every new function, and Supabase to anon and
        # authenticated; public's grant reaches every role.
        self.executable = {role: True for role in GRANTEES}
        # The grantees a statement naming this function granted EXECUTE to and none has taken back since; a grant on
        # all functions in a schema names none of them.
        self.granted = set()

    def callers(self):
        """anon and authenticated, each while it may run the function: by its own grant or by public's."""
        return [role for role in DIRECT_ROLES if self.executable.get(role) or self.executable.get("public")]


class Trigger(Place):
    def __init__(self, rel, line, name, function):
        super().__init__(rel, line)
        self.name, self.function = name, function
        self.enabled = True     # False after alter table ... disable trigger (or enable replica trigger)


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
        # Default privileges for what the migrations create (as postgres), kept as PostgreSQL keeps them: a global
        # layer (None) and one per schema, added together. PostgreSQL's global default grants EXECUTE on functions to
        # public; Supabase's per-schema defaults grant anon and authenticated every command on tables and EXECUTE on
        # functions. A per-schema revoke cannot take away a global grant, nor a global revoke a per-schema one.
        self.table_defaults = {None: {}}           # {schema or None: {grantee: commands}}
        self.function_defaults = {None: {"public"}}     # {schema or None: grantees holding EXECUTE}

    def extension_tables(self):
        return {("public", table) for name in self.extensions for table in EXTENSION_TABLES.get(name, ())}

    def table_layer(self, schema):
        if schema not in self.table_defaults:
            self.table_defaults[schema] = {role: set(COMMANDS) for role in DIRECT_ROLES}
        return self.table_defaults[schema]

    def function_layer(self, schema):
        if schema not in self.function_defaults:
            self.function_defaults[schema] = set(DIRECT_ROLES)
        return self.function_defaults[schema]

    def new_table_privileges(self, schema):
        """{grantee: commands} a table created now in schema starts with."""
        found = {role: set() for role in GRANTEES}
        for layer in (self.table_layer(None), self.table_layer(schema)):
            for role, commands in layer.items():
                found.setdefault(role, set()).update(commands)
        return found

    def new_function_executable(self, schema):
        """{grantee: holds EXECUTE} for a function created now in schema."""
        held = self.function_layer(None) | self.function_layer(schema)
        return {role: role in held for role in GRANTEES}

    def overloads(self, key, signature, opening=False, if_exists=False):
        """The definitions of key a statement naming it with signature (None: no argument list) acts on. An exact match
        of the input types; else, when the name has one definition and the statement would fail without it, that one;
        else every definition for a statement that may open access (opening), none for one that closes it."""
        found = list(self.definitions.get(key, {}).values())
        if not found:
            return []
        if signature is not None:
            matched = [function for function in found if function.signature == signature]
            if matched:
                return matched
        if len(found) == 1 and not (if_exists and signature is not None):
            return found
        return found if opening else []

    def remove_function(self, function):
        key = (function.schema, function.name)
        held = self.definitions.get(key, {})
        for arguments in [arguments for arguments, other in held.items() if other is function]:
            del held[arguments]
        if not held:
            self.definitions.pop(key, None)
        if self.functions.get(key) is function:
            if held:
                self.functions[key] = list(held.values())[-1]
            else:
                self.functions.pop(key, None)

    def add_function(self, function):
        key = (function.schema, function.name)
        held = self.definitions.setdefault(key, {})
        for arguments in [arguments for arguments, other in held.items() if other.signature == function.signature]:
            del held[arguments]
        held[function.arguments.lower()] = function
        self.functions[key] = function


_STATEMENT = re.compile(r";")
_QNAME = r"(?:%s\s*\.\s*)?%s" % (NAME, NAME)
_CREATE_TABLE = re.compile(r"^\s*create\s+(?:(?:global\s+|local\s+)?(?:temp|temporary)\s+|unlogged\s+)?table\s+"
                           r"(?:if\s+not\s+exists\s+)?" + QUALIFIED + r"\s*(\(|\bas\b|\bpartition\s+of\b|\bof\b)?",
                           re.I)
_ADD_COLUMN = re.compile(r"^\s*add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?(" + NAME + r")", re.I)
_DROP_COLUMN = re.compile(r"^\s*drop\s+(?:column\s+)?(?:if\s+exists\s+)?(" + NAME + r")", re.I)
_ALTER_TABLE = re.compile(r"^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?" + QUALIFIED + r"(?:\s*\*)?", re.I)
_RENAME = re.compile(r"^\s*rename\s+to\s+(" + NAME + r")\s*$", re.I)
_RENAME_COLUMN = re.compile(r"^\s*rename\s+(?:column\s+)?(" + NAME + r")\s+to\s+(" + NAME + r")\s*$", re.I)
_SET_SCHEMA = re.compile(r"^\s*set\s+schema\s+(" + NAME + r")\s*$", re.I)
_RLS = re.compile(r"^\s*(enable|disable)\s+row\s+level\s+security\b", re.I)
_TRIGGER_STATE = re.compile(r"^\s*(enable|disable)\s+(?:(replica|always)\s+)?trigger\s+(" + NAME + r")", re.I)
_DROP_TABLES = re.compile(r"^\s*drop\s+table\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?\s*$", re.I | re.S)
_POLICY = re.compile(r"^\s*create\s+policy\s+(" + NAME + r")\s+on\s+" + QUALIFIED + r"(.*)$", re.I | re.S)
_DROP_POLICY = re.compile(r"^\s*drop\s+policy\s+(?:if\s+exists\s+)?(" + NAME + r")\s+on\s+" + QUALIFIED, re.I)
_ALTER_POLICY = re.compile(r"^\s*alter\s+policy\s+(" + NAME + r")\s+on\s+" + QUALIFIED + r"(.*)$", re.I | re.S)
_RESTRICTIVE = re.compile(r"\bas\s+restrictive\b", re.I)
_FOR = re.compile(r"\bfor\s+(all|select|insert|update|delete)\b", re.I)
_TO = re.compile(r"\bto\s+(.+?)(?=\busing\b|\bwith\s+check\b|$)", re.I | re.S)
_GRANT = re.compile(r"^\s*(grant|revoke)\s+(.+?)\s+on\s+(?:table\s+)?(" + _QNAME + r"(?:\s*,\s*" + _QNAME
                    + r")*)\s+(?:to|from)\s+(.+)$", re.I | re.S)
_NAMES = NAME + r"(?:\s*,\s*" + NAME + r")*"
_ALL_TABLES = re.compile(r"^\s*(grant|revoke)\s+(.+?)\s+on\s+all\s+tables\s+in\s+schema\s+(" + _NAMES
                         + r")\s+(?:to|from)\s+(.+)$", re.I | re.S)
_FUNCTION_GRANT = re.compile(r"^\s*(grant|revoke)\s+(.+?)\s+on\s+(?:function|routine|procedure)\s+", re.I | re.S)
_TO_ROLES = re.compile(r"\s*\b(?:to|from)\s+(.+)$", re.I | re.S)
_ALL_FUNCTIONS = re.compile(r"^\s*(grant|revoke)\s+(.+?)\s+on\s+all\s+(?:functions|routines)\s+in\s+schema\s+("
                            + _NAMES + r")\s+(?:to|from)\s+(.+)$", re.I | re.S)
_DEFAULTS = re.compile(r"^\s*alter\s+default\s+privileges\s+(?:for\s+(?:role|user)\s+(" + _NAMES + r")\s+)?"
                       r"(?:in\s+schema\s+(" + _NAMES + r")\s+)?(grant|revoke)\s+(.+?)\s+on\s+"
                       r"(tables|functions|routines|sequences|types|schemas|large\s+objects)\s+(?:to|from)\s+(.+)$",
                       re.I | re.S)
_GRANT_OPTION = re.compile(r"^\s*grant\s+option\s+for\b", re.I)
# A DO block that revokes EXECUTE from the functions of a schema one by one, as a lockdown migration does:
#   FOR f IN SELECT p.oid::regprocedure FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND ... LOOP
#     EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC, anon, authenticated', f);
#   END LOOP;
# read as a revoke on all functions in that schema (_loop_revoke), when the loop holds that statement alone and the
# query's conditions only pick which of them it touches in ways that leave none callable (_LOOP_CONDITIONS).
_DO = re.compile(r"^\s*do\b", re.I)
_LOOP = re.compile(r"\bfor\s+(\w+)\s+in\s+select\s+(.+?)\s+loop\b(.+?)\bend\s+loop\b", re.I | re.S)
_LOOP_QUERY = re.compile(r"^(\w+)\s*\.\s*oid\s*::\s*regprocedure(?:\s*::\s*text)?(?:\s+(?:as\s+)?(\w+))?\s+from\s+"
                         r"(?:pg_catalog\s*\.\s*)?pg_proc\s+(?:as\s+)?(\w+)"
                         r"(?:\s+join\s+(?:pg_catalog\s*\.\s*)?pg_namespace\s+(?:as\s+)?(\w+)\s+on\s+\S+\s*=\s*\S+)?"
                         r"(?:\s+where\s+(.+?))?\s*$", re.I | re.S)
_LOOP_EXECUTE = re.compile(r"^\s*execute\s+format\s*\(\s*'(revoke\s+(?:execute|all(?:\s+privileges)?)\s+on\s+"
                           r"(?:function|routine)\s+%s\s+from\s+([^']+?))'\s*,\s*(\w+)(?:\s*\.\s*(\w+))?\s*\)\s*;?\s*$",
                           re.I | re.S)
_HAS_PRIVILEGE = re.compile(r"^has_function_privilege\s*\(\s*'(?:anon|authenticated|public)'\s*,\s*\w+\s*\.\s*oid\s*,"
                            r"\s*'execute'\s*\)$", re.I)
_IF_NOT_EXISTS = re.compile(r"\bif\s+not\s+exists\b", re.I)
_TRIGGER = re.compile(r"^\s*create\s+(?:or\s+replace\s+)?(?:constraint\s+)?trigger\s+(" + NAME
                      + r")\s+(before|after|instead\s+of)\s+(.+?)\s+on\s+" + QUALIFIED + r"(.*)$", re.I | re.S)
_DROP_TRIGGER = re.compile(r"^\s*drop\s+trigger\s+(?:if\s+exists\s+)?(" + NAME + r")\s+on\s+" + QUALIFIED, re.I)
_EXECUTES = re.compile(r"\bexecute\s+(?:function|procedure)\s+" + QUALIFIED, re.I)
_FUNCTION = re.compile(r"^\s*create\s+(or\s+replace\s+)?function\s+" + QUALIFIED + r"\s*\(", re.I)
_ALTER_FUNCTION = re.compile(r"^\s*alter\s+(?:function|routine)\s+", re.I)
_DROP_FUNCTION = re.compile(r"^\s*drop\s+(?:function|routine|procedure)\s+(if\s+exists\s+)?", re.I)
_SEARCH_PATH = re.compile(r'\bset\s+"?search_path"?\b', re.I)
_RESET_SEARCH_PATH = re.compile(r'\breset\s+(?:all\b|"?search_path"?)|\bset\s+"?search_path"?\s*(?:to|=)\s*default\b',
                                re.I)
_ARG_MODE = re.compile(r"^(in|out|inout|variadic)\s+", re.I)
_MULTIWORD_TYPES = frozenset(("double precision", "character varying", "bit varying", "timestamp with time zone",
                              "timestamp without time zone", "time with time zone", "time without time zone"))
_TYPE_ALIASES = {"int": "integer", "int4": "integer", "int8": "bigint", "int2": "smallint", "bool": "boolean",
                 "varchar": "character varying", "char": "character", "bpchar": "character", "float8": "double precision",
                 "float": "double precision", "float4": "real", "decimal": "numeric", "varbit": "bit varying",
                 "timestamptz": "timestamp with time zone", "timestamp": "timestamp without time zone",
                 "timetz": "time with time zone", "time": "time without time zone"}


def signature(arguments):
    """The input argument types of a routine's argument list, as PostgreSQL tells overloads apart: argument names,
    modes, defaults, OUT arguments, schemas and type modifiers left out, and common aliases (int, int4, varchar,
    timestamptz) spelled one way. ("uuid", "integer") for `p_user uuid, p_amount int default 0`."""
    found = []
    for part in split_top(arguments or ""):
        text = re.sub(r"\s+", " ", part).strip()
        text = re.split(r"\s+default\s+|\s*=", text, maxsplit=1, flags=re.I)[0].strip()
        mode = _ARG_MODE.match(text)
        if mode:
            if mode.group(1).lower() == "out":
                continue
            text = text[mode.end():]
        text = re.sub(r"\([^()]*\)", "", text.replace('"', "")).lower()
        text = re.sub(r"\s*(\[\s*\d*\s*\])", "[]", text).strip()
        if not text:
            continue
        words = text.split(" ")
        array = text.endswith("[]")
        base = text[:-2].strip() if array else text
        if len(words) > 1 and base not in _MULTIWORD_TYPES and base.split(".")[-1] not in _MULTIWORD_TYPES:
            base = " ".join(words[1:])          # the first word names the argument
            base = base[:-2].strip() if array else base
        base = base.rsplit(".", 1)[-1].strip()
        found.append(_TYPE_ALIASES.get(base, base) + ("[]" if array else ""))
    return tuple(found)


_ROUTINE = re.compile(r"\s*" + QUALIFIED + r"\s*")
_COMMA = re.compile(r"\s*,")


def _routines(text, pos):
    """([(key, signature or None)], the offset after them) for the comma-separated routines from pos: `a(uuid, int),
    b`. The list is [] when none can be read."""
    found = []
    while True:
        match = _ROUTINE.match(text, pos)
        if not match:
            return [], pos
        key, pos, args = qualified(match.group(1), match.group(2)), match.end(), None
        if pos < len(text) and text[pos] == "(":
            close = _paren_end(text, pos)
            args, pos = signature(text[pos + 1:close]), close + 1
        found.append((key, args))
        comma = _COMMA.match(text, pos)
        if not comma:
            return found, pos
        pos = comma.end()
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
        for start, end in statements(blank):
            _statement(state, rel, raw, blank, lines, start, end)
    try:
        _CACHE[ctx] = state
    except TypeError:
        pass
    return state


def statements(blank):
    """(start, end) of each statement in SQL whose comments and literals are blanked: cut at each semicolon, with a
    BEGIN ATOMIC function body read whole."""
    ends = [match.start() for match in _STATEMENT.finditer(blank)] + [len(blank)]
    found, start, k = [], 0, 0
    while k < len(ends):
        close = _atomic_end(blank, start, ends[k])
        while close is not None and k + 1 < len(ends) and ends[k] < close:
            k += 1
        found.append((start, ends[k]))
        start, k = ends[k] + 1, k + 1
    return found


def closing(text):
    """What one statement (comments and literals blanked) takes away from the API roles, as DB-002 needs it:
    [(what, kind, target)], what a phrase with a %s for the object ("revokes access to %s", "drops %s", "moves %s out
    of its schema", "makes %s security invoker"), kind "table" or "function" with a (schema, name) target, or "tables"
    or "functions" with a schema. A revoke counts when it names
    anon, authenticated or public and is not `revoke grant option for` alone."""
    match = _ALL_TABLES.match(text)
    if match:
        if match.group(1).lower() == "revoke" and not _GRANT_OPTION.match(match.group(2)) \
                and grantees(roles_of(match.group(4))):
            return [("revokes access to %s", "tables", ident(part)) for part in split_top(match.group(3))]
        return []
    match = _ALL_FUNCTIONS.match(text)
    if match:
        if match.group(1).lower() == "revoke" and _executes(match.group(2)) and grantees(roles_of(match.group(4))):
            return [("revokes access to %s", "functions", ident(part)) for part in split_top(match.group(3))]
        return []
    match = _FUNCTION_GRANT.match(text)
    if match:
        routines, pos = _routines(text, match.end())
        to = _TO_ROLES.match(text, pos)
        if match.group(1).lower() == "revoke" and to and _executes(match.group(2)) and grantees(roles_of(to.group(1))):
            return [("revokes access to %s", "function", key) for key, _args in routines]
        return []
    match = _GRANT.match(text)
    if match:
        if match.group(1).lower() != "revoke" or _GRANT_OPTION.match(match.group(2)) \
                or not grantees(roles_of(match.group(4))):
            return []
        found = []
        for part in split_top(match.group(3)):
            named = re.match(r"\s*" + QUALIFIED + r"\s*$", part)
            if named:
                found.append(("revokes access to %s", "table", qualified(named.group(1), named.group(2))))
        return found
    match = _DROP_FUNCTION.match(text)
    if match:
        return [("drops %s", "function", key) for key, _args in _routines(text, match.end())[0]]
    match = _ALTER_FUNCTION.match(text)
    if match:
        routines, pos = _routines(text, match.end())
        moved = re.match(r"\s*set\s+schema\s+(" + NAME + r")\s*$", text[pos:], re.I)
        if len(routines) == 1 and moved and ident(moved.group(1)) != routines[0][0][0]:
            return [("moves %s out of its schema", "function", routines[0][0])]
        if len(routines) == 1 and re.search(r"\bsecurity\s+invoker\b", text[pos:], re.I):
            return [("makes %s security invoker", "function", routines[0][0])]
    return []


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

    routine = _ROUTINE_PARAMS.match(text, len(text) - len(text.lstrip()))
    if routine and _refused_routine(text, routine):
        return      # PostgreSQL refuses it, so the function is never made
    match = _CREATE_TABLE.match(text)
    if match:
        key = qualified(match.group(1), match.group(2))
        if key in state.tables and _IF_NOT_EXISTS.search(text, 0, match.end()):
            return      # the table exists: CREATE TABLE IF NOT EXISTS changes nothing
        columns = []
        if match.group(3) == "(":
            open_paren = match.end() - 1
            columns = _columns(text[open_paren + 1:_paren_end(text, open_paren)])
        table = Table(rel, line, columns, state.new_table_privileges(key[0]))
        state.tables[key] = table
        revoked = {role for role in DIRECT_ROLES if "update" not in table.privileges.get(role, set())}
        if revoked:     # default privileges that leave UPDATE out count as a revoke of it
            state.update_revoked[key] = revoked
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
            for store in (state.update_revoked, state.update_columns, state.triggers):      # and its triggers
                store.pop(key, None)
        return
    match = _ALTER_TABLE.match(text)
    if match:
        _alter_table(state, rel, lines, start, text, match)
        return
    match = _POLICY.match(text)
    if match:
        tail = match.group(4)
        source = blank_sql(original[match.start(4):], comments_only=True)
        head = _policy_head(tail)
        command = _FOR.search(head)
        to = _TO.search(head)
        state.policies.append(Policy(
            rel, line, ident(match.group(2)) or "public", ident(match.group(3)), ident(match.group(1)),
            command.group(1).lower() if command else "all", roles_of(to.group(1)) if to else ["public"],
            _condition(tail, source, "using"), _condition(tail, source, r"with\s+check"),
            permissive=not _RESTRICTIVE.search(head)))
        return
    match = _ALTER_POLICY.match(text)
    if match:
        name, key, tail = ident(match.group(1)), qualified(match.group(2), match.group(3)), match.group(4)
        source = blank_sql(original[match.start(4):], comments_only=True)
        for policy in state.policies:
            if policy.name != name or (policy.schema, policy.table) != key:
                continue
            renamed = re.match(r"^\s*rename\s+to\s+(" + NAME + r")\s*$", tail, re.I)
            if renamed:
                policy.name = ident(renamed.group(1))
                continue
            to = _TO.search(_policy_head(tail))
            if to:
                policy.roles = roles_of(to.group(1))
            using, check = _condition(tail, source, "using"), _condition(tail, source, r"with\s+check")
            policy.using = using if using is not None else policy.using
            policy.with_check = check if check is not None else policy.with_check
        return
    match = _DROP_POLICY.match(text)
    if match:
        name, key = ident(match.group(1)), qualified(match.group(2), match.group(3))
        state.policies = [p for p in state.policies if not (p.name == name and (p.schema, p.table) == key)]
        return
    match = _DEFAULTS.match(text)
    if match:
        _default_privileges(state, match)
        return
    match = _FUNCTION_GRANT.match(text)
    if match:
        routines, pos = _routines(text, match.end())
        to = _TO_ROLES.match(text, pos)
        if routines and to and _executes(match.group(2)):
            granting = match.group(1).lower() == "grant"
            for key, args in routines:      # grant ... on function a(uuid), b(int) names each
                for function in state.overloads(key, args, opening=granting):
                    for role in grantees(roles_of(to.group(1))):
                        function.executable[role] = granting
                        if granting:
                            function.granted.add(role)
                        else:
                            function.granted.discard(role)
        return
    match = _ALL_FUNCTIONS.match(text)
    if match:
        schemas = {ident(part) for part in split_top(match.group(3))}
        if _executes(match.group(2)):
            for held in state.definitions.values():
                for function in held.values():
                    if function.schema in schemas:
                        for role in grantees(roles_of(match.group(4))):
                            function.executable[role] = match.group(1).lower() == "grant"
                            if match.group(1).lower() == "revoke":
                                function.granted.discard(role)
        return
    if _DO.match(text):
        body = dollar_body(original)
        if body is not None:
            for schemas, spared, only, roles in _loop_revokes(blank_sql(original[body[0]:body[1]], comments_only=True)):
                for held in state.definitions.values():
                    for function in held.values():
                        if (schemas is None or function.schema in schemas) and function.name not in spared \
                                and (only is None or function.name in only):
                            for role in grantees(roles):
                                function.executable[role] = False
                                function.granted.discard(role)
            at_block = _AtLine(line)
            for sql in _loop_statements(original[body[0]:body[1]]):
                sql_blank = blank_sql(sql)
                for sql_start, sql_end in statements(sql_blank):
                    _statement(state, rel, sql, sql_blank, at_block, sql_start, sql_end)
        return
    match = _ALL_TABLES.match(text)
    if match:
        schemas = {ident(part) for part in split_top(match.group(3))}
        if _GRANT_OPTION.match(match.group(2)):
            return      # revoke grant option for ... leaves the privilege itself
        granting = match.group(1).lower() == "grant"
        keys = [key for key in state.tables if key[0] in schemas]
        for key in keys:
            _table_privileges(state.tables[key], match.group(2), roles_of(match.group(4)), granting)
        if re.search(r"\b(?:all|update)\b(?!\s*\()", match.group(2), re.I):
            for key in keys:
                _update_privilege(state, key, roles_of(match.group(4)), granting)
        return
    match = _GRANT.match(text)
    if match:
        if not _GRANT_OPTION.match(match.group(2)):
            _table_grant(state, match)
        return
    match = _TRIGGER.match(text)
    if match:
        key, name = qualified(match.group(4), match.group(5)), ident(match.group(1))
        held = [trigger for trigger in state.triggers.get(key, []) if trigger.name != name]   # or replace swaps it
        if match.group(2).lower() == "before" and re.search(r"\bupdate\b", match.group(3), re.I):
            executes = _EXECUTES.search(match.group(6))
            function = qualified(executes.group(1), executes.group(2)) if executes else None
            held.append(Trigger(rel, line, name, function))
        _set_triggers(state, key, held)
        return
    match = _DROP_TRIGGER.match(text)
    if match:
        key, name = qualified(match.group(2), match.group(3)), ident(match.group(1))
        _set_triggers(state, key, [trigger for trigger in state.triggers.get(key, []) if trigger.name != name])
        return
    match = _FUNCTION.match(text)
    if match:
        open_paren = match.end() - 1
        close = _paren_end(text, open_paren)
        arguments = original[open_paren + 1:close].strip()
        rest = text[close + 1:]
        returns = re.search(r"\breturns\s+(?:setof\s+)?(" + NAME + r"(?:\s*\.\s*" + NAME + r")?)", rest, re.I)
        key = qualified(match.group(2), match.group(3))
        args = signature(text[open_paren + 1:close])
        previous = [other for other in state.definitions.get(key, {}).values() if other.signature == args]
        function = Function(
            rel, line, key[0], key[1], re.sub(r"\s+", " ", arguments),
            ident(returns.group(1).split(".")[-1]) if returns else None,
            bool(re.search(r"\bsecurity\s+definer\b", rest, re.I)), bool(_SEARCH_PATH.search(rest)), original,
            signature=args)
        if previous and match.group(1):
            function.executable = dict(previous[0].executable)     # create or replace keeps its privileges
            function.granted = set(previous[0].granted)
        else:
            function.executable = state.new_function_executable(key[0])
        state.add_function(function)
        return
    match = _ALTER_FUNCTION.match(text)
    if match:
        routines, pos = _routines(text, match.end())
        if len(routines) == 1:
            _alter_function(state, routines[0], text[pos:])
        return
    match = _DROP_FUNCTION.match(text)
    if match:
        routines, pos = _routines(text, match.end())
        if routines and re.match(r"\s*(?:cascade|restrict)?\s*$", text[pos:], re.I):
            for key, args in routines:      # drop function a(uuid), b(int) drops both
                for function in state.overloads(key, args, if_exists=bool(match.group(1))):
                    state.remove_function(function)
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
        where = blank_sql(original[match.start(2):], comments_only=True)
        targets = re.findall(r"\bid\s*=\s*'([^']*)'", where, re.I)
        for listed in re.findall(r"\bid\s+in\s*\(([^)]*)\)", where, re.I):     # where id in ('a', 'b')
            targets.extend(re.findall(r"'([^']*)'", listed))
        public = re.search(r"\bpublic\s*=\s*(true|false)\b", match.group(1), re.I)
        for bucket in [state.buckets.get(target) for target in targets]:
            if bucket is not None and public:
                bucket.public = public.group(1).lower() == "true"


def _alter_table(state, rel, lines, start, text, match):
    key = qualified(match.group(1), match.group(2))
    table = state.tables.get(key)
    rest = text[match.end():]
    renamed, moved = _RENAME.match(rest), _SET_SCHEMA.match(rest)
    if renamed or moved:
        if table is not None:
            _move_table(state, key, (key[0], ident(renamed.group(1))) if renamed else (ident(moved.group(1)), key[1]))
        return
    column = _RENAME_COLUMN.match(rest)
    if column:
        old, new = ident(column.group(1)), ident(column.group(2))
        if table is not None and old in table.columns:
            table.columns[table.columns.index(old)] = new
            for held in state.update_columns.get(key, {}).values():
                if old in held:
                    held.discard(old)
                    held.add(new)
        return
    at = match.end()
    for part in split_top(rest):        # alter table t add column a text, enable row level security, ...
        rls = _RLS.match(part)
        added = _ADD_COLUMN.match(part)
        dropped = _DROP_COLUMN.match(part)
        trigger = _TRIGGER_STATE.match(part)
        if table is not None and rls:
            table.rls = rls.group(1).lower() == "enable"
            table.rls_place = Place(rel, lines.at(start + at + rls.start(1)))
        elif table is not None and added and ident(added.group(1)) not in _NOT_COLUMNS \
                and ident(added.group(1)) not in table.columns:
            table.columns.append(ident(added.group(1)))
        elif table is not None and dropped and ident(dropped.group(1)) != "constraint":
            name = ident(dropped.group(1))
            table.columns = [other for other in table.columns if other != name]
            for held in state.update_columns.get(key, {}).values():
                held.discard(name)
        elif trigger:
            name = ident(trigger.group(3))
            # enable replica fires only while replicating, never for an API request
            enabled = trigger.group(1).lower() == "enable" and (trigger.group(2) or "").lower() != "replica"
            for held in state.triggers.get(key, []):
                if name in ("all", "user") or held.name == name:
                    held.enabled = enabled
        at += len(part) + 1


def _move_table(state, key, new):
    """Rename a table or move it to another schema: its policies, grants and triggers go with it."""
    state.tables[new] = state.tables.pop(key)
    for policy in state.policies:
        if (policy.schema, policy.table) == key:
            policy.schema, policy.table = new
    for store in (state.update_revoked, state.update_columns, state.triggers):
        if key in store:
            store[new] = store.pop(key)


def _policy_head(tail):
    """A policy's clauses before its USING or WITH CHECK condition, where AS, FOR and TO are read."""
    found = re.search(r"\busing\s*\(|\bwith\s+check\s*\(", tail, re.I)
    return tail[:found.start()] if found else tail


def _condition(blank, source, keyword):
    """The text inside `using (...)` or `with check (...)`, or None: found in blank (the policy's tail with comments
    and literals blanked), taken from source (the same text with comments alone blanked)."""
    match = re.search(r"\b%s\s*\(" % keyword, blank, re.I)
    if not match:
        return None
    start = match.end() - 1
    return source[start + 1:_paren_end(blank, start)].strip()


def _executes(privileges):
    """True for a privilege list that holds EXECUTE (or ALL), and is not `grant option for` alone."""
    return not _GRANT_OPTION.match(privileges) and bool(re.search(r"\b(?:execute|all)\b", privileges, re.I))


def _default_privileges(state, match):
    """ALTER DEFAULT PRIVILEGES for tables or functions, in each schema it names or globally. It reaches what the
    migrations create only for postgres (FOR ROLE left out, or naming postgres), the role they run as."""
    owners = {ident(part) for part in split_top(match.group(1))} if match.group(1) else None
    if owners is not None and "postgres" not in owners or _GRANT_OPTION.match(match.group(4)):
        return
    granting = match.group(3).lower() == "grant"
    kind = match.group(5).lower()
    roles = grantees(roles_of(match.group(6)))
    for schema in [ident(part) for part in split_top(match.group(2))] if match.group(2) else [None]:
        if kind == "tables":
            layer = state.table_layer(schema)
            commands = privilege_commands(match.group(4))
            for role in roles:
                held = layer.setdefault(role, set())
                if granting:
                    held.update(commands)
                else:
                    held.difference_update(commands)
        elif kind in ("functions", "routines") and _executes(match.group(4)):
            layer = state.function_layer(schema)
            for role in roles:
                if granting:
                    layer.add(role)
                else:
                    layer.discard(role)


def _set_triggers(state, key, held):
    if held:
        state.triggers[key] = held
    else:
        state.triggers.pop(key, None)


def _alter_function(state, routine, rest):
    key, args = routine
    renamed = re.match(r"\s*rename\s+to\s+(" + NAME + r")\s*$", rest, re.I)
    moved = re.match(r"\s*set\s+schema\s+(" + NAME + r")\s*$", rest, re.I)
    if renamed or moved:
        new = (key[0], ident(renamed.group(1))) if renamed else (ident(moved.group(1)), key[1])
        for function in state.overloads(key, args, opening=new[0] == "public"):
            _move_function(state, function, new)
        return
    definer = re.search(r"\bsecurity\s+definer\b", rest, re.I)
    for function in state.overloads(key, args, opening=bool(definer)):
        if definer:
            function.definer = True
        if re.search(r"\bsecurity\s+invoker\b", rest, re.I):
            function.definer = False
        if _RESET_SEARCH_PATH.search(rest):
            function.search_path = False
        elif _SEARCH_PATH.search(rest):
            function.search_path = True


def _move_function(state, function, new):
    """Rename a function or move it to another schema: its privileges go with it, and so do the triggers it runs."""
    old = (function.schema, function.name)
    state.remove_function(function)
    function.schema, function.name = new
    state.add_function(function)
    if function.returns == "trigger":
        for held in state.triggers.values():
            for trigger in held:
                if trigger.function == old:
                    trigger.function = new


def _update_privilege(state, key, roles, granting):
    revoked = state.update_revoked.setdefault(key, set())
    for role in roles:
        if granting:
            revoked.discard(role)
            state.update_columns.get(key, {}).pop(role, None)
        else:
            revoked.add(role)
            state.update_columns.get(key, {}).pop(role, None)   # a revoke on the table takes it off each column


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


_END_LOOP = re.compile(r"\bend\s+loop\b", re.I)


def _to_last_loop(body):
    """body up to its last END LOOP: a loop's head after it never ends, and looking for its end from each such head
    would read the rest of the body again and again."""
    end = 0
    for match in _END_LOOP.finditer(body):
        end = match.end()
    return body[:min(end + 1, len(body))] if end else ""


def _loop_revokes(body):
    """[(schemas or None for every schema, names it spares, the only names it touches or None, roles)] for each loop
    in a DO block's body that revokes EXECUTE from the functions its query finds, one by one (_LOOP). The loop must
    hold that one revoke, beside which it may only grant to roles that are not anon, authenticated or public (the
    service role, say), and the query read pg_proc (joined to pg_namespace or not) with conditions that only say which
    functions it touches: their schema, their kind, whether they are security definer, whether a role can still run
    them, that an extension owns them, names it leaves out (proname not in (...), proname <> '...') and the names it
    is limited to (proname in (...), proname = '...'). Any other condition, or anything else in the loop, and the loop
    is not read: it may revoke from fewer functions than it seems to."""
    found = []
    for loop in _LOOP.finditer(_to_last_loop(body)):
        name, query, inside = loop.group(1).lower(), loop.group(2), loop.group(3)
        execute = _loop_revoke(inside, name)
        head = _LOOP_QUERY.match(query.strip())
        if not execute or not head or execute.group(3).lower() != name:
            continue
        if execute.group(4) and execute.group(4).lower() != (head.group(2) or "").lower():
            continue        # r.sig must be the column the query names sig
        if not execute.group(4) and head.group(2):
            continue        # a record named, not its column
        schemas, spared, only, known = None, set(), None, True
        for condition in _split_word(head.group(5) or "", "and"):
            condition = _unwrap(condition)
            schema = re.match(r"^(?:\w+\s*\.\s*)?(?:nspname\s*=\s*'([^']+)'|pronamespace\s*=\s*'([^']+)'\s*::\s*"
                              r"regnamespace(?:\s*::\s*oid)?)$", condition, re.I)
            excluded = re.match(r"^(?:\w+\s*\.\s*)?proname\s*(?:not\s+in\s*\(([^)]*)\)|(?:<>|!=)\s*('[^']*'))$",
                                condition, re.I)
            limited = re.match(r"^(?:\w+\s*\.\s*)?proname\s*(?:in\s*\(([^)]*)\)|=\s*('[^']*'))$", condition, re.I)
            if schema:
                named = {(schema.group(1) or schema.group(2)).lower()}
                schemas = named if schemas is None else schemas & named
            elif limited:
                named = {part.strip().strip("'").lower() for part in (limited.group(1) or limited.group(2)).split(",")
                         if part.strip()}
                only = named if only is None else only & named
            elif excluded:
                spared |= {part.strip().strip("'").lower() for part in (excluded.group(1) or excluded.group(2)).split(",")
                           if part.strip()}
            elif re.match(r"^(?:\w+\s*\.\s*)?prokind\s*(?:=\s*'[fp]'|in\s*\(\s*'[fp]'(?:\s*,\s*'[fp]')*\s*\))$",
                          condition, re.I):
                continue
            elif re.match(r"^(?:\w+\s*\.\s*)?prosecdef(?:\s*(?:=|is)\s*true)?$", condition, re.I):
                continue
            elif all(_HAS_PRIVILEGE.match(_unwrap(part)) for part in _split_word(condition, "or")):
                continue
            elif re.match(r"^not\s+exists\s*\(\s*select\b.+\bfrom\s+(?:pg_catalog\s*\.\s*)?pg_depend\b.+\bdeptype\s*=\s*"
                          r"'e'.*\)$", condition, re.I | re.S):
                continue
            else:
                known = False
                break
        if known:
            found.append((schemas, spared, only, roles_of(execute.group(2))))
    return found


_LOOP_GRANT = re.compile(r"^\s*execute\s+format\s*\(\s*'grant\s+(?:execute|all(?:\s+privileges)?)\s+on\s+(?:function|routine)"
                         r"\s+%s\s+to\s+([^']+?)'\s*,\s*(\w+)(?:\s*\.\s*\w+)?\s*\)\s*$", re.I | re.S)


def _loop_revoke(inside, name):
    """The _LOOP_EXECUTE match of the one revoke a loop's body holds, when everything else in it is a grant on the
    same function to roles that are not anon, authenticated or public; else None."""
    revoke = None
    for statement in (part for part in inside.split(";") if part.strip()):
        execute = _LOOP_EXECUTE.match(statement + ";")
        if execute and revoke is None:
            revoke = execute
            continue
        grant = _LOOP_GRANT.match(statement)
        if not grant or grant.group(2).lower() != name or grantees(roles_of(grant.group(1))):
            return None
    return revoke


# A DO block's loop over a literal array whose statements are all EXECUTE format(...), as a migration that sets up
# several tables the same way does:
#   FOREACH t IN ARRAY ARRAY['sales', 'commissions'] LOOP
#     EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
#   END LOOP;
# read as the statements it runs, for each name in turn (_loop_statements).
_FOREACH = re.compile(r"\bforeach\s+(\w+)\s+in\s+array\s+array\s*\[([^\]]*)\]\s*loop\b(.*?)\bend\s+loop\b", re.I | re.S)
_CONTROL = re.compile(r"\b(?:if|case|return|exception|while|exit|continue|raise|loop|for|foreach|goto)\b", re.I)
_EXECUTE_FORMAT = re.compile(r"\s*execute\s+format\s*\(", re.I)
_QUOTED = re.compile(r"^'((?:[^']|'')*)'(?:\s*::\s*(?:text|name|varchar|regclass))?$", re.S)
_DOLLAR_QUOTED = re.compile(r"^\$(\w*)\$(.*)\$\1\$$", re.S)
_PLAIN_IDENT = re.compile(r"^[a-z_][a-z0-9_$]*$")


class _AtLine:
    """Every offset at one line: the statements a DO block's loop runs are placed at the block."""

    def __init__(self, line):
        self.line = line

    def at(self, _offset):
        return self.line


def _top_parts(blank, raw, separator):
    """The parts of raw split where its blanked twin holds separator (',', '||') outside parentheses."""
    parts, depth, start, k = [], 0, 0, 0
    while k < len(blank):
        ch = blank[k]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and blank.startswith(separator, k):
            parts.append(raw[start:k])
            start = k = k + len(separator)
            continue
        k += 1
    parts.append(raw[start:])
    return parts


def _literal(raw):
    """The text of a string literal ('a''b' or $f$...$f$), or None."""
    raw = raw.strip()
    quoted = _QUOTED.match(raw)
    if quoted:
        return quoted.group(1).replace("''", "'")
    dollar = _DOLLAR_QUOTED.match(raw)
    return dollar.group(2) if dollar else None


def _formatted(template, values):
    """PostgreSQL's format() of template with %I, %s, %L and %% filled from values in turn, or None for anything
    else (a position such as %1$s, a width, too few values)."""
    out, i, used = [], 0, 0
    while i < len(template):
        ch = template[i]
        if ch != "%":
            out.append(ch)
            i += 1
            continue
        kind = template[i + 1:i + 2]
        if kind == "%":
            out.append("%")
        elif kind in ("I", "s", "L") and used < len(values):
            value = values[used]
            used += 1
            if kind == "I":
                out.append(value if _PLAIN_IDENT.match(value) else '"%s"' % value.replace('"', '""'))
            elif kind == "s":
                out.append(value)
            else:
                out.append("'%s'" % value.replace("'", "''"))
        else:
            return None
        i += 2
    return "".join(out)


def _loop_statements(body):
    """The statements a DO block's body runs through its loops over literal arrays (_FOREACH), in order: each
    statement of the loop for each name in turn. A loop is read only when nothing in the block decides whether it
    runs (no IF, CASE, RETURN, EXCEPTION, other loop or RAISE) and every statement in it is EXECUTE format() of a
    literal whose other arguments are the loop's variable or literals joined to it with ||; else it is not read,
    since it may do more or less than it seems to."""
    blank = blank_sql(body)
    loops = list(_FOREACH.finditer(_to_last_loop(blank)))
    outside = blank
    for loop in reversed(loops):
        outside = outside[:loop.start()] + outside[loop.end():]
    if not loops or _CONTROL.search(outside):
        return []
    found = []
    for loop in loops:
        name = loop.group(1).lower()
        names = [_literal(part) for part in _top_parts(loop.group(2), body[loop.start(2):loop.end(2)], ",")]
        if not names or any(value is None for value in names):
            continue
        inner_blank, inner_raw = loop.group(3), body[loop.start(3):loop.end(3)]
        if _CONTROL.search(inner_blank):
            continue
        statements_found, readable, start = [], True, 0
        for k in [m.start() for m in re.finditer(";", inner_blank)] + [len(inner_blank)]:
            part_blank, part_raw = inner_blank[start:k], inner_raw[start:k]
            start = k + 1
            if not part_blank.strip():
                continue
            head = _EXECUTE_FORMAT.match(part_blank)
            close = _paren_end(part_blank, head.end() - 1) if head else -1
            if not head or close >= len(part_blank) or part_blank[close + 1:].strip():
                readable = False
                break
            args_blank, args_raw = part_blank[head.end():close], part_raw[head.end():close]
            blanks, raws = _top_parts(args_blank, args_blank, ","), _top_parts(args_blank, args_raw, ",")
            template, pieces = _literal(raws[0]), []
            for arg_blank, arg_raw in zip(blanks[1:], raws[1:]):
                joined = [piece.strip() for piece in _top_parts(arg_blank, arg_raw, "||")]
                if not all(piece.lower() == name or _literal(piece) is not None for piece in joined):
                    pieces = None
                    break
                pieces.append(joined)
            if template is None or pieces is None:
                readable = False
                break
            statements_found.append((template, pieces))
        if not readable or not statements_found:
            continue
        expanded = []
        for value in names:
            for template, pieces in statements_found:
                values = ["".join(value if piece.lower() == name else _literal(piece) for piece in joined)
                          for joined in pieces]
                expanded.append(_formatted(template, values))
        if None not in expanded:
            found.extend(expanded)
    return found


def _split_word(text, word):
    """Parts of text split at a word (and, or) outside parentheses and quotes."""
    parts, depth, start, quote, k = [], 0, 0, False, 0
    pattern = re.compile(r"\b%s\b" % word, re.I)
    while k < len(text):
        ch = text[k]
        if ch == "'":
            quote = not quote
        elif not quote and ch == "(":
            depth += 1
        elif not quote and ch == ")":
            depth -= 1
        elif not quote and depth == 0:
            match = pattern.match(text, k)
            if match and (k == 0 or not (text[k - 1].isalnum() or text[k - 1] == "_")):
                parts.append(text[start:k])
                start = k = match.end()
                continue
        k += 1
    parts.append(text[start:])
    return [part.strip() for part in parts if part.strip()]


def _unwrap(text):
    """text without parentheses around the whole of it."""
    text = text.strip()
    while text.startswith("(") and text.endswith(")") and _paren_end(text, 0) == len(text) - 1:
        text = text[1:-1].strip()
    return text


def _table_privileges(table, privileges, roles, granting):
    for store, columns in ((table.privileges, False), (table.column_privileges, True)):
        commands = privilege_commands(privileges, columns)
        for role in grantees(roles):
            held = store.setdefault(role, set())
            if granting:
                held.update(commands)
            else:
                held.difference_update(commands)
    if not granting:    # a revoke on the table takes the same privileges off each of its columns too
        for role in grantees(roles):
            table.column_privileges.setdefault(role, set()).difference_update(privilege_commands(privileges))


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
        elif columns:
            for role in roles:
                state.update_columns.get(key, {}).get(role, set()).difference_update(
                    ident(c) for c in columns.group(1).split(","))
        elif whole:
            _update_privilege(state, key, roles, granting)


def _buckets(state, rel, lines, original, start, match):
    names = [ident(part) for part in match.group(1).split(",")]
    values_text = blank_sql(original[match.start(2):], comments_only=True)
    parts = re.split(r"\bon\s+conflict\b", values_text, maxsplit=1, flags=re.I)
    conflict = re.search(r"\bpublic\s*=\s*(true|false|excluded\s*\.\s*public)\b", parts[1], re.I) \
        if len(parts) > 1 else None
    nothing = len(parts) > 1 and re.search(r"\bdo\s+nothing\b", parts[1], re.I)     # an existing bucket stays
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
        if bucket_id and not (nothing and bucket_id in state.buckets):
            public = row.get("public", "false").lower() == "true"
            if conflict and not conflict.group(1).lower().startswith("excluded"):
                public = public or conflict.group(1).lower() == "true"
            line = lines.at(start + match.start(2) + k)
            state.buckets[bucket_id] = Bucket(rel, line, bucket_id, public)
        k = close + 1
