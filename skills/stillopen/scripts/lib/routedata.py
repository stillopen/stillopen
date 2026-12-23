"""What a route reads from the request, who it serves, and the tables and clients it uses.

- serves_user(ctx, handler): the route establishes which signed-in user is calling, with a
  call such as getUser, auth(), currentUser or verify_token (AUTH-008's auth_call; API-key
  checks and lookups of another user by id aside), in its body, as Express middleware on the
  route, its router or a mount, or as a FastAPI dependency on the route, its APIRouter or
  the app (Annotated aliases such as CurrentUser are followed).
- admin_only(ctx, handler): the route is for staff: an admin path segment, an admin check
  call (requireAdmin, is_admin, assert_staff), admin middleware, or an admin dependency.
- request_reads(ctx, handler): the values the route reads from the request (query string,
  JSON or form body, headers, cookies; not path parameters), and the local names bound to
  them. A whole-body read (`await req.json()`, `req.body`, a FastAPI dict or model body) has
  the key "*" (the rest of a destructured body too, with the keys its siblings take out of it in
  `without`). TypeScript annotations, `as` casts, `cookies()` and `headers()` stores, and
  destructuring from a stored body are followed.
- tables(ctx): {table: columns} from the Supabase migrations, and {"prisma:" + accessor:
  fields} for the models of the Prisma schema (prisma_files: one schema.prisma, or a folder of .prisma files).
- privileged_supabase(ctx, rel, name) and prisma_client(ctx, rel, name): whether a name used in
  a file is a database client that skips row-level security: a Supabase client built in that
  file or the module it is imported from with the service role or a secret key (directly,
  through a variable, or from a factory named like an admin or service client), or named like
  one; and Prisma clients.
- writes(ctx, handler): the data changes a route's code makes, in its body and through the
  functions of the project it calls, up to DEPTH steps in (defined in its file or imported from
  the project: relative imports, and those the nearest tsconfig.json or jsconfig.json maps through
  its paths or baseUrl, as TypeScript resolves them, _ts_resolve), each with the calls that lead to
  it (Write.trail): Supabase insert, update, upsert and delete on a table (a string, a variable or a
  query kept in a name), and rpc (a database function: one whose definitions the migrations hold, each overload,
  is left out only when every one is shown to only read, with the project's functions it calls, rpc_writes; one
  whose definition is not found may write);
  Prisma, Drizzle, Kysely, Knex,
  Mongoose and MongoDB, Firestore and Django ORM writes; SQLAlchemy add, delete and commit on a
  session and its insert, update and delete statements; raw INSERT, UPDATE, DELETE and MERGE in
  capitals or passed to a query call (a docstring aside); Stripe calls that create, update,
  refund, cancel or delete (creating a Checkout or customer portal session aside, _stripe_session);
  emails sent with Resend, SendGrid, Nodemailer or Postmark; outbound
  requests with a writing method (fetch, axios, requests); and a call to a helper imported from
  elsewhere, which the project does not define, whose name says it changes data. What a logging
  call holds never counts, nor do the shapes of a Knex write, a save and a Model.create() on what a known library
  that only computes in memory or the runtime gives (_js_library_reads: crypto's hashes, next/headers' cookies,
  pdf-lib, new URL(...), new Map(...)), nor a
  Python save into a buffer in memory (_py_saved_in_memory: io.BytesIO(), Django's HttpResponse), nor an add on a
  name only ever given a container built in place (_py_container_name: active_sessions = set()). writes_on_get(ctx, handler) is the same for a GET handler, and for a
  handler of every method the changes outside a branch for another method (on req.method, or on a
  name the handler gives it once: const { method } = req, _js_method_names). definition_writes(function)
  and body_writes(body, language) say what a database function's body may change.
- safety(ctx, handler): the live scan's state for the code specific to a route (GET, HEAD and
  OPTIONS, scanned_methods): its body, its defaults, the dependencies, decorators, middleware and
  wrappers named on it, and the project's functions it calls across files and imports, up to
  SAFETY_DEPTH steps in. "writes" (a write is recognised), "reads" (none, and every call was
  followed into the project or matched a known library call of known effect, _JS_LIBRARIES and
  _PY_LIBRARIES, keyed by module and never by a word in a name), or "unresolved" (a call that
  could not be followed or classified), with what decided it. app_wide(ctx): the code every
  request runs (app-wide middleware and dependencies, Next.js middleware, the entry page), with
  its state; it does not block routes. A precaution, not a proof.
"""
import ast
import json
import posixpath
import re
import weakref

from . import events, jslex, migrations

_CACHE = weakref.WeakKeyDictionary()
_KEY_WORDS = frozenset(("key", "apikey", "secret", "signature", "webhook"))
_SECRET = re.compile(r"SERVICE_ROLE|SERVICE_KEY|SECRET_KEY|SB_SECRET|sb_secret_", re.I)
_PRIVILEGED_NAME = re.compile(r"admin|service", re.I)
_REQUEST_NAMES = frozenset(("req", "request", "r", "ctx", "event"))
_PRISMA_MODEL = re.compile(r"^\s*model\s+(\w+)\s*\{(.*?)^\s*\}", re.S | re.M)
_USER_EXTRA = frozenset(("ensureAuthenticated", "isAuthenticated", "ensureLoggedIn", "requireLogin", "loginRequired",
                         "login_required", "getUserId", "get_user_id", "getCurrentUserId", "get_current_user_id",
                         "requireAuth", "require_auth"))
_ADMIN_WORDS = frozenset(("admin", "admins", "staff", "superuser", "superadmin", "moderator"))
_GATE_VERBS = frozenset(("require", "assert", "ensure", "is", "check", "verify", "only", "must", "has", "can",
                         "protect", "guard"))
_PY_PATH = re.compile(r"\{([^}:]+)")
_JS_KEYWORDS = frozenset(("return", "await", "typeof", "in", "of", "case", "void", "yield", "else", "new", "throw",
                          "delete", "instanceof"))


def _cached(ctx, key, build):
    store = _CACHE.setdefault(ctx, {})
    if key not in store:
        store[key] = build()
    return store[key]


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


# The caller

def is_user_call(name, args=frozenset()):
    """True for a call that establishes the signed-in user (getUser(req), requireAuth), not a lookup by id."""
    from checks import auth_008
    if name in _USER_EXTRA:
        return True
    words = set(events.words(name))
    if words & _KEY_WORDS:
        return False
    if words & {"authenticated", "logged", "signed"} and words & {"ensure", "is", "require", "check"}:
        return True
    return auth_008.auth_call(name, args)


def _admin_name(name, dependency=False):
    words = set(events.words(name))
    return bool(words & _ADMIN_WORDS) and (dependency or bool(words & _GATE_VERBS))


def admin_check_name(name):
    """True for the name of a call that checks for an admin: requireAdmin, isAdmin, verify_admin_access."""
    return _admin_name(name)


def aliases(ctx):
    """{name: annotation} for module-level `Name = Annotated[...]` aliases across the project."""
    def build():
        found = {}
        for rel in events.py_files(ctx):
            tree = ctx.py_ast(rel)
            for node in getattr(tree, "body", ()):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Subscript) \
                        and _name(node.value.value) == "Annotated":
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            found.setdefault(target.id, node.value)
        return found
    return _cached(ctx, "aliases", build)


def _resolved(ctx, annotation):
    if isinstance(annotation, ast.Name) and annotation.id in aliases(ctx):
        return aliases(ctx)[annotation.id]
    return annotation


def _py_dependencies(ctx, node):
    """The targets of Depends(...) and Security(...) on a FastAPI function, its parameters and decorators."""
    roots = [_resolved(ctx, a.annotation) for a in node.args.args + node.args.kwonlyargs if a.annotation is not None]
    roots += list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None] + node.decorator_list
    found = []
    for root in roots:
        for n in ast.walk(root):
            if isinstance(n, ast.Call) and _name(n) in ("Depends", "Security") and n.args:
                found.append(_name(n.args[0]))
    return found


def _router_dependencies(ctx, rel, owner):
    """Dependency names set on the APIRouter (or FastAPI app) called owner in a file."""
    tree = ctx.py_ast(rel)
    found = []
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) \
                and _name(node.value) in ("APIRouter", "FastAPI") \
                and any(isinstance(t, ast.Name) and t.id == owner for t in node.targets):
            for kw in node.value.keywords:
                if kw.arg == "dependencies":
                    found += [_name(n.args[0]) for n in ast.walk(kw.value) if isinstance(n, ast.Call)
                              and _name(n) in ("Depends", "Security") and n.args]
    return found


def _uses(ctx):
    """Every `.use(...)` in the Express files: (file, receiver, names, files the names are imported from)."""
    from . import handlers

    def build():
        found = []
        for rel in events.js_files(ctx):
            tokens = ctx.tokens(rel)
            uses = handlers._uses(tokens)
            if not uses:
                continue
            imports = handlers.js_modules(tokens)
            for use in uses:
                targets = set()
                for name in use["names"]:
                    for module, index in imports.items():
                        if handlers._binds(tokens, index, name):
                            target = handlers.resolve_module(ctx, rel, module)
                            if target:
                                targets.add(target)
                found.append((rel, use["receiver"], use["names"], targets))
        return found
    return _cached(ctx, "uses", build)


def _js_use_names(ctx, handler):
    """Middleware names applied by `.use(...)` to the route's router or app, here or where it is mounted."""
    names = []
    for rel, receiver, use_names, targets in _uses(ctx):
        if (rel == handler.file and receiver == handler.owner) or handler.file in targets:
            names += use_names
    return names


def serves_user(ctx, handler):
    """True when the route establishes which signed-in user is calling."""
    from checks import auth_008
    if handler.language == "py":
        node = handler.body
        deps = _py_dependencies(ctx, node) + _router_dependencies(ctx, handler.file, handler.owner)
        if any(is_user_call(dep) for dep in deps):
            return True
        return any(is_user_call(name, args) for name, _owner, args in auth_008._py_calls([node]))
    tokens = ctx.tokens(handler.source)
    if any(is_user_call(name) for name in handler.middleware + _js_use_names(ctx, handler)):
        return True
    return any(is_user_call(name, args) for name, _owner, args in auth_008._js_calls_with_owner(tokens, *handler.body))


def admin_only(ctx, handler):
    """True for a route meant for staff: an admin path, an admin check, admin middleware or an admin dependency."""
    if {"admin", "admins", "staff"} & set(handler.path.lower().split("/")):
        return True
    return admin_gated(ctx, handler)


def admin_gated(ctx, handler, before=None):
    """True for a route that calls an admin check (requireAdmin(), verify_admin()), or has admin middleware or an
    admin dependency on it or its router: its path alone does not count. before (a token index in JavaScript, a line
    in Python): only a check called before it counts, as middleware and dependencies always run first."""
    from checks import auth_008
    if handler.language == "py":
        deps = _py_dependencies(ctx, handler.body) + _router_dependencies(ctx, handler.file, handler.owner)
        if any(_admin_name(dep, dependency=True) for dep in deps):
            return True
        if before is None:
            return any(_admin_name(name) for name, _owner, _args in auth_008._py_calls([handler.body]))
        return any(isinstance(node, ast.Call) and node.lineno < before and _admin_name(_name(node.func).split(".")[-1])
                   for node in ast.walk(handler.body))
    if any(_admin_name(name, dependency=True) for name in handler.middleware + _js_use_names(ctx, handler)):
        return True
    tokens = ctx.tokens(handler.source)
    if before is None:
        return any(_admin_name(name) for name, _owner, _args in auth_008._js_calls_with_owner(tokens, *handler.body))
    start, end = handler.body
    return any(tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "(") and _admin_name(tokens[k].value)
               for k in range(start, min(end, before, len(tokens) - 1)))


# Request reads

_JS_SOURCE = {"searchParams": "query string", "query": "query string", "headers": "header", "cookies": "cookie",
              "body": "body", "json": "body", "formData": "body"}
_PY_SOURCE = {"query_params": "query string", "headers": "header", "cookies": "cookie"}
_NOT_MODELS = frozenset(("Optional", "Union", "List", "Dict", "Set", "Tuple", "Annotated", "Literal", "Any", "UUID",
                         "Query", "Path", "Header", "Cookie", "Body", "Form", "File", "UploadFile", "Decimal",
                         "EmailStr", "HttpUrl", "Sequence", "Iterable"))


class Read:
    """A value read from the request: its key ("*" for a whole body), source, line and the names bound to it.

    For JavaScript, start and end are the token range of the read expression; for Python, node is the read
    (a function argument or the call). wrapped is True when the names hold a call's result on the read
    (Schema.parse(await req.json())), not the read itself. without, for the rest of a destructured body
    (const { id, plan, ...rest } = body), holds the keys its siblings take out of it, which the rest cannot hold.
    """

    def __init__(self, key, line, names=(), source="body", start=None, end=None, node=None, wrapped=False,
                 without=()):
        self.key, self.line, self.names, self.source = key, line, list(names), source
        self.start, self.end, self.node, self.wrapped = start, end, node, wrapped
        self.without = frozenset(without)

    def __repr__(self):
        return "<Read %s (%s) line %d as %s>" % (self.key, self.source, self.line, self.names)


def request_reads(ctx, handler):
    """[Read] for the values a route reads from the request; key "*" for the whole body."""
    if handler.language == "py":
        return _py_reads(ctx, handler)
    return _js_reads(ctx.tokens(handler.source), *handler.body)


def bound_names(reads):
    """{local name: key} for every name a read is bound to."""
    found = {}
    for read in reads:
        for name in read.names:
            found.setdefault(name, read.key)
    return found


def _js_read_at(tokens, k, stores):
    """(key, end index, source) when tokens[k] starts a request read, else None."""
    token = tokens[k]
    if token.kind != "name" or (k and jslex.is_punct(tokens[k - 1], ".", "?.") and token.value in stores):
        return None
    after = tokens[k + 1] if k + 1 < len(tokens) else None
    # searchParams.get("plan"), headers.get("x-plan"), cookies().get("plan"), or a stored cookies() or headers()
    if token.value in ("searchParams", "headers", "cookies") or token.value in stores:
        j = k + 1
        if j + 1 < len(tokens) and jslex.is_punct(tokens[j], "(") and jslex.is_punct(tokens[j + 1], ")"):
            j += 2
        if j + 3 < len(tokens) and jslex.is_punct(tokens[j], ".", "?.") \
                and tokens[j + 1].value in ("get", "has", "getAll") and jslex.is_punct(tokens[j + 2], "(") \
                and tokens[j + 3].kind == "str":
            return tokens[j + 3].value, j + 5, stores.get(token.value) or _JS_SOURCE[token.value]
    # req.body / req.query / req.headers / req.cookies, with .key, .get("key") or ["key"] after
    if token.value in _REQUEST_NAMES and jslex.is_punct(after, ".") and k + 2 < len(tokens) \
            and tokens[k + 2].value in ("body", "query", "headers", "cookies"):
        source = _JS_SOURCE[tokens[k + 2].value]
        j = k + 3
        if j + 3 < len(tokens) and jslex.is_punct(tokens[j], ".", "?.") and tokens[j + 1].value in ("get", "has") \
                and jslex.is_punct(tokens[j + 2], "(") and tokens[j + 3].kind == "str":
            return tokens[j + 3].value, j + 5, source
        if j + 1 < len(tokens) and jslex.is_punct(tokens[j], ".", "?.") and tokens[j + 1].kind == "name":
            return tokens[j + 1].value, j + 2, source
        if j + 2 < len(tokens) and jslex.is_punct(tokens[j], "[") and tokens[j + 1].kind == "str":
            return tokens[j + 1].value, j + 3, source
        return ("*" if tokens[k + 2].value == "body" else "*" + tokens[k + 2].value), j, source
    # await req.json(), await request.formData()
    if token.value in _REQUEST_NAMES and jslex.is_punct(after, ".") and k + 3 < len(tokens) \
            and tokens[k + 2].value in ("json", "formData") and jslex.is_punct(tokens[k + 3], "("):
        return "*", k + 5, "body"
    return None


def _js_store(tokens, match, k):
    """(name, source) when tokens[k] starts `cookies()`, `headers()` or `...searchParams` stored in a name."""
    token = tokens[k]
    if token.kind != "name":
        return None
    if token.value in ("cookies", "headers") and k + 2 < len(tokens) and jslex.is_punct(tokens[k + 1], "(") \
            and jslex.is_punct(tokens[k + 2], ")") and not (k + 3 < len(tokens) and jslex.is_punct(tokens[k + 3], ".")):
        source = _JS_SOURCE[token.value]
    elif token.value == "searchParams" and not (k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], ".", "?.")):
        source = "query string"
    else:
        return None
    bound, _wrapped = _js_bound(tokens, match, k)
    if bound and bound[0][0] == "=":
        return bound[0][1], source
    return None


def _js_reads(tokens, start, end):
    match = events.pairs(tokens)
    reads = []
    whole = {}
    stores = {}
    k = start
    while k < min(end, len(tokens)):
        token = tokens[k]
        store = _js_store(tokens, match, k)
        if store is not None:
            stores[store[0]] = store[1]
            k += 1
            continue
        hit = _js_read_at(tokens, k, stores)
        if hit is None and token.kind == "name" and token.value in whole and k + 1 < len(tokens) \
                and not (k and jslex.is_punct(tokens[k - 1], ".", "?.")):
            nxt = tokens[k + 1]
            if jslex.is_punct(nxt, ".", "?.") and k + 2 < len(tokens) and tokens[k + 2].kind == "name":
                hit = (tokens[k + 2].value, k + 3, whole[token.value])
            elif jslex.is_punct(nxt, ";", ")") or nxt.line > token.line:
                bound, wrapped = _js_bound(tokens, match, k)
                if bound and not wrapped:
                    hit = ("*", k + 1, whole[token.value])
        if hit is None:
            k += 1
            continue
        key, stop, source = hit
        bound, wrapped = _js_bound(tokens, match, k)
        if key == "*" and bound and bound[0][0] == "=" and not wrapped:
            whole[bound[0][1]] = source
        if key == "*" and bound and bound[0][0] != "=":
            taken = [name for name, _local in bound if name != "..."]
            for name, local in bound:
                reads.append(Read("*" if name == "..." else name, token.line, [local], source, k, stop,
                                  wrapped=wrapped, without=taken if name == "..." else ()))
                if name == "..." and not wrapped:
                    whole[local] = source
        else:
            reads.append(Read(key, token.line, [local for _name, local in bound], source, k, stop, wrapped=wrapped))
        k = max(stop, k + 1)
    return reads


def _js_bound(tokens, match, k):
    """(names, wrapped): the names the expression read at tokens[k] is assigned to.

    Names are [("=", name)] for `const name = ...` (TypeScript annotations skipped), or [(key,
    local)] for a destructuring pattern (key "..." for a rest element); empty when the read is not
    assigned in its statement. wrapped is True when the read is an argument of a call whose
    result is assigned; a grouping parenthesis, as in `(await req.json()) as T`, is not a call.
    """
    j = k - 1
    wrapped = False
    while j >= 0:
        token = tokens[j]
        if token.kind == "punct":
            if token.value in (";", "{", "}"):
                return [], wrapped
            if token.value == "=":
                return _assign_target(tokens, match, j), wrapped
            if token.value in (")", "]") and j in match:
                j = match[j]
            elif token.value in ("(", "["):
                before = tokens[j - 1] if j else None
                if token.value == "(" and before is not None and (
                        before.kind == "name" and before.value not in _JS_KEYWORDS
                        or jslex.is_punct(before, ")", "]", ">")):
                    wrapped = True
        j -= 1
    return [], wrapped


def _assign_target(tokens, match, eq):
    """The names assigned at tokens[eq] ('='): the declared name or pattern, skipping a type annotation."""
    i = eq - 1
    line = tokens[eq].line
    while i >= 0:
        token = tokens[i]
        if token.line < line:
            break
        if token.kind == "name" and token.value in ("const", "let", "var"):
            first = tokens[i + 1]
            if first.kind == "name":
                return [("=", first.value)]
            if jslex.is_punct(first, "{") and (i + 1) in match:
                return list(jslex.destructured(tokens, i + 1))
            return []
        if token.kind == "punct":
            if token.value == ";" or token.value in ("{", "(", "[") and i not in match:
                break
            if token.value in ("}", ")", "]") and i in match:
                opener = match[i]
                block = token.value == "}" and opener > 0 and (
                    jslex.is_punct(tokens[opener - 1], ")", "=>", ";", "{", "}")
                    or tokens[opener - 1].value in ("else", "try", "finally", "do"))
                if block:
                    break
                i = opener - 1
                line = tokens[opener].line
                continue
        line = token.line
        i -= 1
    target = tokens[eq - 1]
    if target.kind == "name":
        return [("=", target.value)]
    if jslex.is_punct(target, "}") and (eq - 1) in match:
        return list(jslex.destructured(tokens, match[eq - 1]))
    return []


def _py_reads(ctx, handler):
    node = handler.body
    path_params = set(_PY_PATH.findall(handler.path))
    reads = []
    for arg in node.args.args + node.args.kwonlyargs:
        if arg.arg in ("self", "cls", "request", "response", "background_tasks", "db", "session") \
                or arg.arg in path_params:
            continue
        default = _default_of(node, arg)
        annotation = _resolved(ctx, arg.annotation) if arg.annotation is not None else None
        parts = [n for root in (annotation, default) if root is not None for n in ast.walk(root)]
        names = {_name(n) for n in parts if isinstance(n, (ast.Name, ast.Attribute, ast.Call))}
        if names & {"Depends", "Security", "Request", "Session", "BackgroundTasks", "Response", "WebSocket"}:
            continue
        models = {name for name in names if name[:1].isupper() and name not in _NOT_MODELS}
        source = "header" if "Header" in names else "cookie" if "Cookie" in names else \
            "body" if names & {"Body", "Form", "File", "UploadFile", "dict", "Dict"} or models else "query string"
        reads.append(Read(arg.arg, arg.lineno, [arg.arg], source, node=arg))
    for child in ast.walk(node):
        found = _py_read(child)
        if found is None:
            continue
        key, source = found
        targets, wrapped = _py_targets(node, child)
        reads.append(Read(key, child.lineno, targets, source, node=child, wrapped=wrapped))
    return reads


def _default_of(function, arg):
    args = function.args
    positional = args.args
    if arg in positional:
        index = positional.index(arg) - (len(positional) - len(args.defaults))
        return args.defaults[index] if index >= 0 else None
    index = args.kwonlyargs.index(arg)
    return args.kw_defaults[index]


def _py_read(node):
    """(key, source) for a Python request read (request.query_params.get("plan"), await request.json()), else None."""
    if isinstance(node, ast.Await) and isinstance(node.value, ast.Call):
        call = node.value
        if isinstance(call.func, ast.Attribute) and call.func.attr in ("json", "form", "body") \
                and _name(call.func.value) in _REQUEST_NAMES:
            return "*", "body"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" \
            and isinstance(node.func.value, ast.Attribute) and node.func.value.attr in _PY_SOURCE \
            and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
        return node.args[0].value, _PY_SOURCE[node.func.value.attr]
    return None


def _py_targets(function, node):
    """(names, wrapped) for the assignment holding a read; wrapped when the read is inside a call's arguments."""
    for statement in ast.walk(function):
        if isinstance(statement, ast.Assign) and any(child is node for child in ast.walk(statement.value)):
            value = statement.value.value if isinstance(statement.value, ast.Await) else statement.value
            wrapped = value is not node and statement.value is not node
            return [t.id for t in statement.targets if isinstance(t, ast.Name)], wrapped
    return [], False


# Tables and clients

def tables(ctx):
    return _cached(ctx, "tables", lambda: _tables(ctx))


def _tables(ctx):
    found = {}
    state = migrations.read(ctx)
    for (schema, name), table in state.tables.items():
        if schema == "public":
            found[name] = list(table.columns)
    for rel in prisma_files(ctx):
        for match in _PRISMA_MODEL.finditer(ctx.read(rel)):
            model, body = match.group(1), match.group(2)
            fields = [line.split()[0] for line in body.splitlines()
                      if line.strip() and not line.strip().startswith(("//", "@@")) and len(line.split()) > 1]
            found["prisma:" + model[0].lower() + model[1:]] = fields
    return found


def prisma_files(ctx):
    """The project's Prisma schema files: every .prisma file outside tests. A schema may be one schema.prisma or, with
    Prisma's multi-file schema, a folder of them (prisma/schema/team.prisma, link.prisma, ...), whose models add up."""
    return [rel for rel in ctx.files if rel.endswith(".prisma") and not events.is_test(rel)]


def _clients(ctx):
    """{file: {"supabase": names, "prisma": names}} for the clients each file builds."""
    return _cached(ctx, "clients", lambda: _build_clients(ctx))


def _build_clients(ctx):
    found = {}
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        supabase, prisma, secrets = set(), set(), set()
        for i in range(len(tokens) - 2):
            if tokens[i].kind != "name" or not jslex.is_punct(tokens[i + 1], "="):
                continue
            end = i + 2
            while end < len(tokens) and not jslex.is_punct(tokens[end], ";") and tokens[end].line == tokens[i].line:
                if tokens[end].kind == "punct" and tokens[end].value in jslex.OPEN:
                    end = jslex.matching(tokens, end)
                end += 1
            value = tokens[i + 2:end]
            names = {t.value for t in value if t.kind in ("name", "str")}
            if any(_SECRET.search(n) for n in names):
                secrets.add(tokens[i].value)
            if "PrismaClient" in names:
                prisma.add(tokens[i].value)
            k = i + 2
            while k < len(tokens) and tokens[k].value in ("new", "await"):
                k += 1
            if k + 1 >= len(tokens) or not jslex.is_punct(tokens[k + 1], "("):
                continue
            callee = tokens[k].value
            inside = {t.value for t in tokens[k + 2:jslex.matching(tokens, k + 1)] if t.kind in ("name", "str")}
            if callee in ("createClient", "createServerClient", "createBrowserClient") and (
                    any(_SECRET.search(n) for n in inside) or inside & secrets):
                supabase.add(tokens[i].value)
            elif _PRIVILEGED_NAME.search(callee) and "client" in callee.lower():
                supabase.add(tokens[i].value)
        found[rel] = {"supabase": supabase, "prisma": prisma}
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        supabase, secrets = set(), set()
        for node in ast.walk(tree) if tree is not None else ():
            if not isinstance(node, ast.Assign):
                continue
            targets = {t.id for t in node.targets if isinstance(t, ast.Name)}
            texts = {n.value for n in ast.walk(node.value) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
            texts |= {_name(n) for n in ast.walk(node.value) if isinstance(n, (ast.Name, ast.Attribute))}
            if any(_SECRET.search(t) for t in texts):
                secrets |= targets
            if isinstance(node.value, ast.Call):
                callee = _name(node.value)
                if callee in ("create_client", "Client", "acreate_client", "create_async_client") and (
                        any(_SECRET.search(t) for t in texts) or texts & secrets):
                    supabase |= targets
                elif _PRIVILEGED_NAME.search(callee) and ("client" in callee.lower() or "supabase" in callee.lower()):
                    supabase |= targets
        found[rel] = {"supabase": supabase, "prisma": set()}
    return found


def _imported_from(ctx, rel, name):
    """The files a name used in rel is imported from (relative JS imports; Python from-imports by module name)."""
    return _cached(ctx, ("imported_from", rel, name), lambda: _imported_from_build(ctx, rel, name))


def _imported_from_build(ctx, rel, name):
    from . import handlers
    found = []
    if rel.endswith(".py"):
        tree = ctx.py_ast(rel)
        for node in ast.walk(tree) if tree is not None else ():
            if isinstance(node, ast.ImportFrom) and node.module and any(
                    (alias.asname or alias.name) == name for alias in node.names):
                stem = node.module.split(".")[-1]
                original = next(alias.name for alias in node.names if (alias.asname or alias.name) == name)
                found += [other if original == name else (other, original) for other in events.py_files(ctx)
                          if posixpath.splitext(posixpath.basename(other))[0] == stem]
        return found
    tokens = ctx.tokens(rel)
    for module in handlers.js_modules(tokens):
        local = jslex.imports_from(tokens, module)
        if name in local:
            target = _js_project_file(ctx, rel, module)
            if target:
                found.append((target, local[name] if local[name] not in ("default", "*") else name))
    return found


# A workspace package of the project, imported by its package.json name (@acme/db, @acme/db/client), as Node resolves
# it once the package manager links it into node_modules (nodejs.org/api/packages.html): its "exports" first (a
# string, or a map of subpaths to targets, each a path, a map of conditions or a list; one * in a subpath pattern),
# else "module", "main" and index for the package itself and the subpath as a file below the package for another,
# at its root or under src/ (an internal TypeScript package that names no entry).
# Only source files count: a target that names a build output the project does not hold (dist/index.js) is looked
# for as source, src/index.ts, as a TypeScript project's own references would find it.
_WORKSPACE_CONDITIONS = ("import", "module", "require", "node", "default", "development", "types")


def _workspace_file(ctx, module):
    """The project file an import of one of the project's workspace packages names, else None."""
    if module.startswith((".", "/", "@/", "~/")) or ":" in module or not module:
        return None
    parts = module.split("/")
    count = 2 if module.startswith("@") else 1
    package, rest = "/".join(parts[:count]), "/".join(parts[count:])
    folder = _workspace_folders(ctx).get(package)
    if folder is None:
        return None
    data = events.package_data(ctx, folder + "/package.json") or {}
    subpath = "./" + rest if rest else "."
    exports = data.get("exports")
    if isinstance(exports, (str, list)) or (isinstance(exports, dict) and exports
                                            and not any(key.startswith(".") for key in exports)):
        exports = {".": exports}       # sugar: the package's one entry, a path or a map of conditions
    if isinstance(exports, dict):
        for target in _export_targets(exports, subpath):
            found = _source_file(ctx, folder, target)
            if found:
                return found
        return None     # a package with exports gives nothing else, as Node refuses any other subpath
    if not rest:
        for field in ("module", "main"):
            if isinstance(data.get(field), str):
                found = _source_file(ctx, folder, data[field])
                if found:
                    return found
        return _source_file(ctx, folder, "./index") or _source_file(ctx, folder, "./src/index")
    return _source_file(ctx, folder, "./" + rest) or _source_file(ctx, folder, "./src/" + rest)


def _workspace_folders(ctx):
    return _cached(ctx, ("workspace_folders",), lambda: events.workspaces(ctx))


def _export_targets(exports, subpath):
    """The targets an exports map gives a subpath, in the order to try them: the exact key, else the pattern with the
    longest prefix before its *, the * filled in."""
    if subpath in exports:
        return _condition_targets(exports[subpath], None)
    best = None
    for key in exports:
        if key.count("*") != 1:
            continue
        head, tail = key.split("*")
        if subpath.startswith(head) and subpath.endswith(tail) and len(subpath) >= len(head) + len(tail) \
                and (best is None or len(head) > len(best[1])):
            best = (key, head, subpath[len(head):len(subpath) - len(tail)])
    if best is None:
        return []
    return _condition_targets(exports[best[0]], best[2])


def _condition_targets(value, star, depth=0):
    if depth > 4:
        return []
    if isinstance(value, str):
        return [value.replace("*", star) if star is not None else value]
    if isinstance(value, list):
        return [target for item in value for target in _condition_targets(item, star, depth + 1)]
    if isinstance(value, dict):
        keys = [key for key in _WORKSPACE_CONDITIONS if key in value] + [
            key for key in value if key not in _WORKSPACE_CONDITIONS]
        return [target for key in keys for target in _condition_targets(value[key], star, depth + 1)]
    return []


def _source_file(ctx, folder, target):
    """The project file a package's target names: itself, with an extension, or its folder's index; for a build
    output (dist/, build/, lib/, out/) the same path under src/ as well."""
    if not isinstance(target, str) or not target.startswith("./") or ".." in target.split("/"):
        return None
    path = posixpath.normpath(posixpath.join(folder, target[2:]))
    stem = re.sub(r"\.(?:d\.ts|d\.mts|d\.cts|js|mjs|cjs|jsx|ts|tsx|mts|cts)$", "", path)
    bases = [stem]
    built = re.match(r"^(.*?/)(?:dist|build|lib|out)/(.*)$", stem[len(folder):] if stem.startswith(folder) else "")
    if built is not None:
        bases.append(folder + built.group(1) + "src/" + built.group(2))
    files = events.file_set(ctx)
    if path in files and not path.endswith((".d.ts", ".d.mts", ".d.cts")) and path.endswith(_TS_EXTS):
        return path
    for base in bases:
        for candidate in [base + ext for ext in _TS_EXTS + (".mts", ".cts")] + [
                base + "/index" + ext for ext in _TS_EXTS]:
            if candidate in files:
                return candidate
    return None


def _aliased(ctx, module, rel=None):
    """A project file for an import that is not relative, as the TypeScript compiler resolves it from the
    tsconfig.json or jsconfig.json nearest to rel (_ts_resolve: its compilerOptions.paths, then its baseUrl), else for
    "@/" and "~/" (when no config maps it) a file at the root or under src/."""
    if module.startswith(".") or not module:
        return None
    found = _ts_resolve(ctx, module, rel)
    if found is not None:
        return found or None
    if not module.startswith(("@/", "~/")):
        return None
    base = module[2:]
    for prefix in ("", "src/"):
        for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.js"):
            if prefix + base + ext in ctx.files:
                return prefix + base + ext
    return None


# TypeScript's module resolution for imports that are not relative (the tsconfig reference, typescriptlang.org/tsconfig:
# paths, baseUrl, extends): a pattern of compilerOptions.paths (one * at most; of those that match, the one with the
# longest prefix) maps the import to its locations in order, relative to baseUrl when it is set, else to the config
# file that holds paths; baseUrl alone resolves the import from that folder, before node_modules. A config that
# extends another (by a relative path) takes its options, and each relative path is resolved from the file it is
# written in. jsconfig.json works the same way for JavaScript projects.
_TS_CONFIGS = ("tsconfig.json", "jsconfig.json")
_TS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")     # a declaration file (.d.ts) holds no code


def _jsonc(text):
    """The value of JSON written with comments and trailing commas, as tsconfig.json allows, else None."""
    out, k, n = [], 0, len(text)
    while k < n:
        ch = text[k]
        if ch == '"':
            j = k + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[k:j + 1])
            k = j + 1
        elif text.startswith("//", k):
            k = text.find("\n", k)
            k = n if k < 0 else k
        elif text.startswith("/*", k):
            k = text.find("*/", k + 2)
            k = n if k < 0 else k + 2
        else:
            out.append(ch)
            k += 1
    cleaned = re.sub(r",(\s*[}\]])", r"\1", "".join(out))
    try:
        return json.loads(cleaned)
    except ValueError:
        return None


def _ts_options(ctx, config, depth=0):
    """{"baseUrl": folder, "paths": (folder, {pattern: [targets]})} of a config file, its extends followed (a
    relative path only), each folder resolved from the file that names it. {} when it cannot be read."""
    def build():
        try:
            value = _jsonc(ctx.read(config)) if config in _file_set(ctx) else None
        except (OSError, ValueError):
            value = None
        if not isinstance(value, dict):
            return {}
        folder = posixpath.dirname(config)
        found = {}
        base = value.get("extends")
        for parent in (base if isinstance(base, list) else [base]):
            if isinstance(parent, str) and parent.startswith(".") and depth < 5:
                path = posixpath.normpath(posixpath.join(folder, parent))
                path = path if path.endswith(".json") else path + ".json"
                found.update(_ts_options(ctx, path, depth + 1))
        options = value.get("compilerOptions")
        if isinstance(options, dict):
            if isinstance(options.get("baseUrl"), str):
                found["baseUrl"] = posixpath.normpath(posixpath.join(folder, options["baseUrl"]))
            if isinstance(options.get("paths"), dict):
                found["paths"] = (folder, options["paths"])
        return found
    return _cached(ctx, ("ts_options", config), build)


def _ts_config(ctx, rel):
    """The tsconfig.json or jsconfig.json that applies to rel: the nearest one in its folder or a folder above it."""
    def configs():
        return frozenset(path for path in _file_set(ctx) if posixpath.basename(path) in _TS_CONFIGS)
    known = _cached(ctx, "ts_configs", configs)
    if not known:
        return None
    folder = posixpath.dirname(rel or "")
    while True:
        for name in _TS_CONFIGS:
            path = posixpath.join(folder, name) if folder else name
            if path in known:
                return path
        if not folder:
            return None
        folder = posixpath.dirname(folder)


def _file_set(ctx):
    return _cached(ctx, "file_set", lambda: frozenset(ctx.files))


def _ts_file(ctx, base):
    """The project file a resolved import path names: itself, with an extension, or its folder's index."""
    base = posixpath.normpath(base)
    if base.startswith("../") or base == "..":
        return None
    known = _file_set(ctx)
    for candidate in [base] + [base + ext for ext in _TS_EXTS] + [base + "/index" + ext for ext in _TS_EXTS]:
        if candidate in known:
            return candidate
    return None


def _ts_resolve(ctx, module, rel):
    """The project file a config maps a non-relative import to, "" when a config maps the import's pattern but no
    file of the project is there (an import a config owns), or None when no config applies to it."""
    config = _ts_config(ctx, rel)
    options = _ts_options(ctx, config) if config else {}
    if not options:
        return None
    base_url = options.get("baseUrl")
    if "paths" in options:
        folder, paths = options["paths"]
        best = None
        for pattern, targets in paths.items():
            if not isinstance(pattern, str) or not isinstance(targets, list) or pattern.count("*") > 1:
                continue
            prefix, star, suffix = pattern.partition("*")
            if (module == pattern if not star else
                    module.startswith(prefix) and module.endswith(suffix) and len(module) >= len(prefix + suffix)):
                if best is None or len(prefix) > len(best[0]):
                    best = (prefix, star, suffix, targets)
        if best is not None:
            prefix, star, suffix, targets = best
            middle = module[len(prefix):len(module) - len(suffix)] if star else ""
            for target in targets:
                if isinstance(target, str):
                    found = _ts_file(ctx, posixpath.join(base_url or folder, target.replace("*", middle, 1)))
                    if found:
                        return found
            return ""
    if base_url is not None:
        return _ts_file(ctx, posixpath.join(base_url, module))
    return None


def _client(ctx, rel, name, kind):
    clients = _clients(ctx)
    if name in clients.get(rel, {}).get(kind, ()):
        return True
    for item in _imported_from(ctx, rel, name):
        other, original = item if isinstance(item, tuple) else (item, name)
        if original in clients.get(other, {}).get(kind, ()):
            return True
    return False


def privileged_supabase(ctx, rel, name):
    """True for a Supabase client name, used in rel, that skips row-level security."""
    return bool(name) and (_client(ctx, rel, name, "supabase") or bool(_PRIVILEGED_NAME.search(name)))


def prisma_client(ctx, rel, name):
    """True for a Prisma client name used in rel."""
    return name == "prisma" or _client(ctx, rel, name, "prisma")


# Writes

_SUPABASE_WRITES = frozenset(("insert", "update", "upsert", "delete"))
_PRISMA_WRITES = frozenset(("create", "createMany", "createManyAndReturn", "update", "updateMany",
                            "updateManyAndReturn", "upsert", "delete", "deleteMany"))
_STRIPE_WRITES = frozenset(("create", "update", "modify", "del", "delete", "cancel", "capture", "confirm", "refund",
                            "pay", "attach", "detach", "expire", "void", "finalize", "void_invoice", "voidInvoice",
                            "finalize_invoice", "finalizeInvoice"))
# Stripe's session objects whose creation changes no customer, subscription or payment: a Checkout Session (it
# expires after 24 hours by default, and makes a customer only when the customer confirms it on Stripe's page) and a
# customer portal session (a short-lived link to the portal). Stripe's API reference: "Create a Checkout Session",
# "Create a portal session". Their expire, and every other resource's create, still change data.
_STRIPE_SESSION_PARENTS = frozenset(("checkout", "billingportal", "billing_portal"))


def _stripe_session(lowered):
    """True for the lowered names of a Stripe call's chain before its method that name a Checkout or customer portal
    session: stripe.checkout.sessions, stripe.billingPortal.sessions, stripe.checkout.Session (Python)."""
    return len(lowered) >= 3 and lowered[-1] in ("sessions", "session") and lowered[-2] in _STRIPE_SESSION_PARENTS
_ORM_WRITES = frozenset(("add", "add_all", "delete", "commit", "merge", "bulk_save_objects", "bulk_insert_mappings",
                         "bulk_update_mappings"))
# Method names that change data on any receiver: Kysely, Mongoose and the MongoDB drivers.
_ALWAYS_WRITES = frozenset((
    "insertInto", "updateTable", "deleteFrom", "replaceInto", "mergeInto", "findByIdAndDelete", "findByIdAndUpdate",
    "findByIdAndRemove", "findOneAndDelete", "findOneAndUpdate", "findOneAndReplace", "findOneAndRemove", "deleteOne",
    "deleteMany", "updateOne", "updateMany", "replaceOne", "insertOne", "insertMany", "bulkWrite", "insert_one",
    "insert_many", "update_one", "update_many", "delete_one", "delete_many", "replace_one", "find_one_and_delete",
    "find_one_and_update", "find_one_and_replace", "bulk_write"))
_DRIZZLE_NEXT = frozenset(("values", "set", "where", "returning", "onConflictDoUpdate", "onConflictDoNothing",
                           "execute", "run"))
_DATABASES = frozenset(("db", "tx", "trx", "database", "drizzle"))
_KNEX_WRITES = frozenset(("insert", "update", "del", "delete", "upsert", "merge", "increment", "decrement",
                          "truncate"))
_FIRESTORE_CALLS = frozenset(("setDoc", "addDoc", "updateDoc", "deleteDoc"))
_FIRESTORE_WRITES = frozenset(("set", "add", "update", "delete", "create"))
_HTTP_WRITES = frozenset(("post", "put", "patch", "delete"))
_HTTP_CLIENTS = frozenset(("axios", "got", "ky", "superagent", "requests", "httpx"))
_BUILTINS = frozenset(("Object", "Map", "Set", "WeakMap", "WeakSet", "Array", "Promise", "Date", "URL", "Response",
                       "Request", "Headers", "Symbol", "Reflect", "Proxy", "JSON", "Math", "Error", "Buffer",
                       "React", "FormData", "Blob", "File", "Intl", "Number", "String", "Boolean"))
_POSTMARK = frozenset(("sendEmail", "sendEmailWithTemplate", "sendEmailBatch", "sendEmailBatchWithTemplates"))
_SESSION = re.compile(r"(?i)session|^db$|^conn$|^connection$|^tx$|^transaction$")
_SENDGRID = re.compile(r"(?i)sendgrid|^sg$|^sgmail$|^sg_?client$")
_LOGGERS = frozenset(("console", "logger", "log", "logging", "winston", "pino", "print"))
_SQL_WRITE = re.compile(r"\A\s*(insert\s+into|update\s+[\w.\"`\[\]]+\s+set|delete\s+from|merge\s+into)\b", re.I)
_SQL_CALLS = frozenset(("query", "execute", "exec", "raw", "unsafe", "prepare", "run", "executeQuery", "$executeRaw",
                        "$queryRaw", "$executeRawUnsafe", "$queryRawUnsafe", "executemany", "exec_driver_sql", "text",
                        "executescript", "sql"))
# A helper the project does not define, imported from elsewhere, whose name says it changes data.
_WRITE_WORDS = frozenset(("delete", "remove", "update", "create", "insert", "save", "send", "charge", "refund",
                          "cancel", "unsubscribe", "revoke", "reset", "confirm", "approve", "archive", "publish"))
_MADE_IN_MEMORY = frozenset(("client", "clients", "hash", "hmac", "context", "element", "router", "app", "server",
                             "logger", "store", "schema", "signer", "cipher", "decipher", "reader", "writer",
                             "stream", "url", "slug", "id", "key", "token", "signature", "instance", "storage",
                             "browser", "handler", "middleware", "selector", "ref", "memo", "state", "response",
                             "request", "error", "headers", "engine", "translator", "formatter", "parser"))
# Words after which a name says what the thing made is made from or for: createTrpcClientFromCtx makes a client.
_MADE_FROM = frozenset(("from", "for", "with", "by", "of", "in", "on"))
_NON_GET = frozenset(("POST", "PUT", "PATCH", "DELETE"))
DEPTH = 3       # functions of the project followed from a route for its writes
SAFETY_DEPTH = 8    # and for the live scan's state (dependencies and their helpers take a few steps)


class Write:
    """A data change a route's code makes: what it is, where (file and line), the function of the project the route
    calls to reach it when it is not in the route's own code (via), where in the route's body it happens (site: a
    token index for JavaScript, a node for Python), so a branch for other methods can be told apart, and where in its
    own file the change is (at: the same kinds; None when only its line is known). trail: the calls that lead to it
    from the route, [(file, where the call is)], the route's own call first ([] for a change in the route's code)."""

    def __init__(self, what, rel, line, via=None, site=None, at=None, trail=None):
        self.what, self.file, self.line, self.via, self.site = what, rel, line, via, site
        self.at = site if at is None and via is None else at
        self.trail = list(trail or ())

    def __repr__(self):
        return "<Write %s at %s:%d%s>" % (self.what, self.file, self.line, " via " + self.via if self.via else "")


# A database function counts as only reading (rpc_writes) on positive evidence: every statement of its body (SQL or
# PL/pgSQL, read whole) is a SELECT, WITH, VALUES, RETURN (QUERY), RAISE, NULL, a variable's assignment or a PL/pgSQL
# PERFORM (a SELECT whose rows are dropped, read as one), inside BEGIN, IF, CASE and EXCEPTION blocks; it calls only
# read-only built-ins, or functions the migrations define whose bodies are shown to only read the same way
# (_RPC_DEPTH deep at most, the one called counted); and no word that changes data is in it.
# Anything else may write: another function, CALL, EXECUTE, a sequence, REFRESH, COPY, LOCK, SELECT INTO a table in
# SQL, a language other than SQL and PL/pgSQL, and any statement it does not read.
_RPC_DEPTH = 6
_READ_HEADS = frozenset(("select", "with", "values", "return", "raise", "null"))
_WRITE_HEADS = {"insert": "an INSERT", "update": "an UPDATE", "delete": "a DELETE", "merge": "a MERGE",
                "truncate": "a TRUNCATE", "alter": "an ALTER", "create": "a CREATE", "drop": "a DROP", "copy": "a COPY",
                "grant": "a GRANT", "revoke": "a REVOKE", "lock": "a LOCK", "refresh": "a REFRESH",
                "call": "a CALL of a procedure, which may write",
                "perform": "a PERFORM, which runs a query for what it does, so it may write",
                "execute": "an EXECUTE of dynamic SQL, which may write"}
_NESTED_WRITES = ("insert", "update", "delete", "merge", "execute", "perform", "call")
_READ_ONLY_CALLS = frozenset((
    # aggregates and window functions
    "count", "sum", "avg", "min", "max", "array_agg", "string_agg", "json_agg", "jsonb_agg", "json_object_agg",
    "jsonb_object_agg", "bool_and", "bool_or", "every", "bit_and", "bit_or", "stddev", "stddev_pop", "stddev_samp",
    "variance", "var_pop", "var_samp", "percentile_cont", "percentile_disc", "mode", "row_number", "rank",
    "dense_rank", "percent_rank", "cume_dist", "ntile", "lag", "lead", "first_value", "last_value", "nth_value",
    # conditions
    "coalesce", "nullif", "greatest", "least",
    # dates and times
    "now", "clock_timestamp", "statement_timestamp", "transaction_timestamp", "timeofday", "date_trunc", "date_part",
    "extract", "age", "make_date", "make_time", "make_timestamp", "make_timestamptz", "make_interval", "to_timestamp",
    "to_date", "to_char", "to_number", "justify_days", "justify_hours", "justify_interval", "date_bin", "isfinite",
    # json and jsonb
    "json_build_object", "jsonb_build_object", "json_build_array", "jsonb_build_array", "to_json", "to_jsonb",
    "row_to_json", "array_to_json", "json_object", "jsonb_object", "jsonb_set", "jsonb_insert", "jsonb_strip_nulls",
    "json_strip_nulls", "json_typeof", "jsonb_typeof", "json_array_length", "jsonb_array_length",
    "json_array_elements", "jsonb_array_elements", "json_array_elements_text", "jsonb_array_elements_text",
    "json_each", "jsonb_each", "json_each_text", "jsonb_each_text", "json_object_keys", "jsonb_object_keys",
    "json_extract_path", "jsonb_extract_path", "json_extract_path_text", "jsonb_extract_path_text", "jsonb_pretty",
    "jsonb_path_query", "jsonb_path_query_array", "jsonb_path_query_first", "jsonb_path_exists", "jsonb_path_match",
    "json_populate_record", "jsonb_populate_record", "json_populate_recordset", "jsonb_populate_recordset",
    "json_to_record", "jsonb_to_record", "json_to_recordset", "jsonb_to_recordset",
    # text
    "lower", "upper", "length", "char_length", "character_length", "octet_length", "concat", "concat_ws", "substr",
    "substring", "trim", "btrim", "ltrim", "rtrim", "replace", "split_part", "position", "strpos", "left", "right",
    "lpad", "rpad", "repeat", "reverse", "initcap", "format", "quote_ident", "quote_literal", "quote_nullable",
    "md5", "sha224", "sha256", "sha384", "sha512", "regexp_replace", "regexp_match", "regexp_matches",
    "regexp_split_to_array", "regexp_split_to_table", "regexp_like", "string_to_array", "array_to_string",
    "translate", "ascii", "chr", "encode", "decode", "starts_with", "overlay", "to_hex",
    # numbers
    "abs", "ceil", "ceiling", "floor", "round", "trunc", "sign", "sqrt", "cbrt", "power", "exp", "ln", "log",
    "log10", "mod", "div", "pi", "degrees", "radians", "width_bucket", "random",
    # arrays
    "array_length", "array_position", "array_positions", "array_remove", "array_append", "array_prepend",
    "array_cat", "array_dims", "array_lower", "array_upper", "array_ndims", "cardinality", "unnest", "array_replace",
    "array_fill", "generate_series", "generate_subscripts",
    # pgcrypto's and uuid-ossp's functions, which only compute a value (a hash, a cipher text, random bytes, an id)
    "digest", "hmac", "crypt", "gen_salt", "gen_random_bytes", "gen_random_uuid", "uuid_generate_v4", "armor",
    "dearmor", "pgp_sym_encrypt", "pgp_sym_decrypt", "pgp_pub_encrypt", "pgp_pub_decrypt", "encrypt", "decrypt",
    # binary strings, and the catalog lookups that only say whether a table, type or function exists
    "get_byte", "get_bit", "to_regclass", "to_regtype", "to_regproc", "to_regprocedure", "to_regnamespace",
    "to_regrole", "pg_typeof",
    # who is asking
    "auth.uid", "auth.jwt", "auth.role", "auth.email", "current_setting",
    # Supabase Storage's path helpers, which only split the object's name at its slashes (the storage schema's
    # migrations in github.com/supabase/storage define them with string_to_array)
    "storage.foldername", "storage.filename", "storage.extension"))
# PL/pgSQL's compiler options, written at the very start of a function's text before its block (PostgreSQL's
# grammar, pl_gram.y: comp_option; the manual, 41.11.1 for #variable_conflict and 41.5.3 for #print_strict_params):
# each tells the compiler how to read the body and runs nothing.
_COMPILER_OPTIONS = {"variable_conflict": frozenset(("error", "use_variable", "use_column")),
                     "print_strict_params": frozenset(("on", "off")), "option": frozenset(("dump",))}
# Words a parenthesis follows that are not a call: SQL's own, and type names with a size (numeric(10, 2)).
_NOT_CALLS = frozenset(("in", "exists", "any", "all", "some", "array", "values", "cast", "filter", "over", "within",
                        "row", "lateral", "using", "on", "and", "or", "not", "as", "from", "join", "where", "select",
                        "when", "then", "else", "case", "return", "query", "is", "between", "like", "ilike", "similar",
                        "distinct", "by", "having", "union", "intersect", "except", "if", "elsif", "into", "limit",
                        "offset", "with", "grouping", "rollup", "cube", "sets", "zone", "default", "numeric",
                        "decimal", "varchar", "char", "character", "varying", "bit", "timestamp", "timestamptz",
                        "time", "timetz", "interval", "float"))
_SQL_TOKEN = re.compile(r'"(?:[^"]|""){0,128}"|[A-Za-z_][A-Za-z0-9_$]*|:=|::|<<|>>|\S')
_AS_QUOTE = re.compile(r"\bas\s+'", re.I)
_ATOMIC = re.compile(r"\bbegin\s+atomic\b", re.I)
_LANGUAGE = re.compile(r"\blanguage\s+", re.I)
_LANGUAGE_NAME = re.compile(r"""['"]?([A-Za-z0-9_]{1,64})""")


def _function_source(statement):
    """The body of a CREATE FUNCTION statement: between its dollar quotes (outside comments), in its quoted AS '...',
    or after BEGIN ATOMIC; None when there is none to read."""
    found = migrations.dollar_body(statement)
    if found:
        return statement[found[0]:found[1]]
    blank = migrations.blank_sql(statement)
    found = _AS_QUOTE.search(blank)
    if found:
        close = blank.find("'", found.end())
        return statement[found.end():close if close >= 0 else len(statement)].replace("''", "'")
    found = _ATOMIC.search(blank)
    return statement[found.end():] if found else None


def _language(statement):
    """The language a CREATE FUNCTION statement names (sql when it names none, as a BEGIN ATOMIC body is)."""
    blank = migrations.blank_sql(statement)
    found = _LANGUAGE.search(blank)
    name = _LANGUAGE_NAME.match(statement, found.end()) if found else None
    return name.group(1).lower() if name else "sql"


def _sql_tokens(blank):
    """(kind, text) for the words (in small letters), quoted names and marks of SQL with its comments and strings
    blanked."""
    out = []
    for match in _SQL_TOKEN.finditer(blank):
        text = match.group(0)
        if len(text) > 1 and text[0] == '"' and text[-1] == '"':
            out.append(("name", text[1:-1].replace('""', '"')))
        elif text[0].isalpha() or text[0] == "_":
            out.append(("word", text.lower()))
        else:
            out.append(("mark", text))
    return out


def _sql_statements(tokens):
    """The statements of a body: its tokens split at each semicolon outside parentheses."""
    out, current, depth = [], [], 0
    for token in tokens:
        if token == ("mark", "("):
            depth += 1
        elif token == ("mark", ")"):
            depth = max(0, depth - 1)
        if token == ("mark", ";") and depth == 0:
            if current:
                out.append(current)
            current = []
        else:
            current.append(token)
    if current:
        out.append(current)
    return out


def _then(tokens, i):
    """The index after the THEN that ends the condition starting at i (CASE ... END and parentheses skipped), or
    None."""
    depth = 0
    for j in range(i, len(tokens)):
        token = tokens[j]
        if token in (("mark", "("), ("word", "case")):
            depth += 1
        elif token in (("mark", ")"), ("word", "end")):
            depth -= 1
        elif token == ("word", "then") and depth == 0:
            return j + 1
    return None


def _block_start(tokens):
    """The index where a statement starts after the PL/pgSQL block words and conditions before it (BEGIN, ELSE,
    EXCEPTION, IF ... THEN, ELSIF ... THEN, WHEN ... THEN, CASE ... before its WHEN, END IF, a <<label>>), or None
    when they cannot be read."""
    i = 0
    while i < len(tokens):
        kind, word = tokens[i]
        if (kind, word) == ("mark", "<<"):
            if i + 2 >= len(tokens) or tokens[i + 2] != ("mark", ">>"):
                return None
            i += 3
        elif kind != "word":
            return i
        elif word in ("begin", "else", "exception"):
            i += 2 if word == "begin" and tokens[i + 1:i + 2] == [("word", "atomic")] else 1
        elif word in ("if", "elsif", "when"):
            i = _then(tokens, i + 1)
            if i is None:
                return None
        elif word == "case":
            i = next((j for j in range(i + 1, len(tokens)) if tokens[j] == ("word", "when")), None)
            if i is None:
                return None
        elif word == "end":
            i += 2 if tokens[i + 1:i + 2] and tokens[i + 1][0] in ("word", "name") else 1
        else:
            return i
    return i


def _assignment(tokens):
    """True for a PL/pgSQL assignment: a variable (a.b, a[1]) then := or =."""
    for k, (kind, text) in enumerate(tokens):
        if (kind, text) in (("mark", ":="), ("mark", "=")):
            return k > 0
        if kind in ("word", "name"):
            if k > 0 and tokens[k - 1] != ("mark", "."):
                return False
        elif text not in (".", "[", "]") and not text.isdigit():
            return False
    return False


def _expression_writes(tokens, plpgsql, follow=None):
    """What the words and calls of a statement may change, or None when they only read. follow(name), given, says
    what a function of the project's own a call names may change, as rpc_writes does: (what, found)."""
    for j, (kind, word) in enumerate(tokens):
        if kind != "word":
            continue
        before = tokens[j - 1] if j else None
        if word in _NESTED_WRITES:
            if word == "update" and before in (("word", "for"), ("word", "key")):
                continue        # SELECT ... FOR UPDATE locks rows and changes none
            return "runs " + _WRITE_HEADS[word]
        if word == "into" and not plpgsql:
            return "runs a SELECT INTO, which makes a table"
    for j, token in enumerate(tokens):
        if token != ("mark", "(") or j == 0 or tokens[j - 1][0] not in ("word", "name"):
            continue
        k = j - 1
        while k >= 2 and tokens[k - 1] == ("mark", ".") and tokens[k - 2][0] in ("word", "name"):
            k -= 2
        name = ".".join(text for _kind, text in tokens[k:j] if text != ".")
        if k > 0 and tokens[k - 1] in (("mark", "::"), ("word", "as")):
            continue            # a type with a size, or an alias's columns
        if k == j - 1 and tokens[k][0] == "word" and name in _NOT_CALLS:
            continue
        if name == "group" and k > 0 and tokens[k - 1] == ("word", "within"):
            continue            # percentile_cont(0.5) WITHIN GROUP (ORDER BY ...), an ordered-set aggregate
        if _cte_header(tokens, k, j):
            continue            # WITH levels(role, lvl) AS (...) names a query's columns
        bare = name[len("pg_catalog."):] if name.startswith("pg_catalog.") else name
        if bare in _READ_ONLY_CALLS:
            continue
        if bare in ("nextval", "setval"):
            return "runs %s (a sequence moves on)" % bare
        what, found = follow(name) if follow is not None else (None, False)
        if found and what is None:
            continue            # a function of the project whose body only reads
        if found:
            return "calls %s, whose body %s" % (name, what)
        return "calls %s, which is not a read-only built-in, so it may write" % name
    return None


def _cte_header(tokens, k, j):
    """True when the name at tokens[k:j] with its parenthesis at tokens[j] heads a common table expression: after
    WITH, RECURSIVE or a comma, with AS and then a parenthesis, MATERIALIZED or NOT after its columns (`with
    levels(role, lvl) as (values ...)`), which a call aliased in a select list (`f(x) as total`) never has."""
    if k == 0 or tokens[k - 1] not in (("word", "with"), ("word", "recursive"), ("mark", ",")):
        return False
    depth, close = 0, None
    for m in range(j, len(tokens)):
        if tokens[m] == ("mark", "("):
            depth += 1
        elif tokens[m] == ("mark", ")"):
            depth -= 1
            if depth == 0:
                close = m
                break
    if close is None or close + 2 >= len(tokens) or tokens[close + 1] != ("word", "as"):
        return False
    return tokens[close + 2] in (("mark", "("), ("word", "materialized"), ("word", "not"))


def _declarations(tokens, follow=None):
    """(the tokens outside PL/pgSQL DECLARE sections, what a declared variable's starting value may change or
    None)."""
    out, i, n = [], 0, len(tokens)
    while i < n:
        if tokens[i] != ("word", "declare"):
            out.append(tokens[i])
            i += 1
            continue
        i += 1
        while i < n and tokens[i] != ("word", "begin"):
            j = i
            while j < n and tokens[j] != ("mark", ";"):
                j += 1
            declared = tokens[i:j]
            at = next((k for k, token in enumerate(declared)
                       if token in (("mark", ":="), ("mark", "="), ("word", "default"))), None)
            found = _expression_writes(declared[at + 1:], True, follow) if at is not None else None
            if found:
                return out, found
            i = j + 1
    return out, None


def _past_compiler_options(tokens):
    """The tokens of a PL/pgSQL body after the compiler options it starts with (#variable_conflict use_variable,
    #print_strict_params on, #option dump). A # followed by anything else is left in place, where it is a statement
    that is not read."""
    i = 0
    while i + 2 < len(tokens) and tokens[i] == ("mark", "#") and tokens[i + 1][0] == "word" \
            and tokens[i + 2][0] == "word" and tokens[i + 2][1] in _COMPILER_OPTIONS.get(tokens[i + 1][1], ()):
        i += 3
    return tokens[i:]


def body_writes(body, language, skip=None, follow=None):
    """What a database function's body may change, as text ("runs an UPDATE"), or None when it only reads (the rules
    above). A PL/pgSQL body's compiler options at its start (#variable_conflict use_variable) are no statements.
    skip, given a statement's tokens from its first word, says when a writing statement does not count for the
    caller (APP-003 passes over an UPDATE that only records a use), and such a statement is passed over whole.
    follow, given, reads the functions of the project the body calls (_expression_writes)."""
    if language not in ("sql", "plpgsql"):
        return "is written in %s, which is not read here, so it may write" % language
    plpgsql = language == "plpgsql"
    tokens = _sql_tokens(migrations.blank_sql(body))
    if plpgsql:
        tokens = _past_compiler_options(tokens)
        tokens, found = _declarations(tokens, follow)
        if found:
            return found
    for statement in _sql_statements(tokens):
        start = _block_start(statement)
        if start is None:
            return "holds a block it does not read, so it may write"
        rest = statement[start:]
        if not rest:
            continue
        kind, head = rest[0]
        if plpgsql and (kind, head) == ("word", "perform"):
            if skip and skip(rest):
                continue
            found = _expression_writes(statement[:start] + rest[1:], plpgsql, follow)    # a SELECT, rows dropped
            if found:
                return found
            continue
        if kind == "word" and head in _WRITE_HEADS:
            if skip and skip(rest):
                continue
            return "runs " + _WRITE_HEADS[head]
        if not ((kind == "word" and head in _READ_HEADS) or (plpgsql and _assignment(rest))):
            return "holds a statement it does not read as a read (one beginning %s), so it may write" % (
                head.upper() if kind == "word" else head)
        found = _expression_writes(statement, plpgsql, follow)      # the conditions before it too (IF f(x) THEN)
        if found:
            return found
    return None


def definition_writes(function, skip=None, follow=None):
    """What one definition of a database function (a migrations.Function) may change, as body_writes says, or None
    when its body only reads; a body that cannot be read may write."""
    body = _function_source(function.body)
    if body is None:
        return "has a body that cannot be read, so it may write"
    return body_writes(body, _language(function.body), skip, follow)


def _function_key(called):
    schema, _dot, name = called.rpartition(".")
    return migrations.qualified(schema or None, name)


def rpc_writes(ctx, called, skip=None, reading=()):
    """(what the body of a database function may change, found): ("runs an UPDATE", True) when a definition of it in
    the migrations may write, (None, True) when every definition (each overload) only reads, (None, False) when none
    is found (a function of another schema is not this one). A function of the project its body calls is read the
    same way, _RPC_DEPTH deep at most, this one counted (reading: the functions being read on the way there); one
    already being read is read where it began, so it does not count twice."""
    if not reading:
        return _cached(ctx, ("rpc_writes", _function_key(called), called.rpartition(".")[2], skip),
                       lambda: _rpc_writes(ctx, called, skip, ())[:2])
    return _rpc_writes_kept(ctx, called, skip, reading)[:2]


def _rpc_writes_kept(ctx, called, skip, reading):
    """_rpc_writes for a function read on the way from another, kept per context when its answer did not depend on
    the way there (settled) and used again wherever the functions read beneath it still fit in _RPC_DEPTH, so a
    helper many functions call is read once."""
    kept = _cached(ctx, "rpc_writes_settled", dict)
    key = (_function_key(called), called.rpartition(".")[2], skip)
    found = kept.get(key)
    if found is not None and len(reading) + found[3] <= _RPC_DEPTH:
        return found
    found = _rpc_writes(ctx, called, skip, reading)
    if found[2]:
        kept[key] = found
    return found


def _rpc_writes(ctx, called, skip, reading):
    """(what, found, settled, height): rpc_writes' answer; whether it holds wherever the function is called from (no
    function on the way there was met again, and the depth was never reached); and how many functions deep its
    reading went, this one counted."""
    key = _function_key(called)
    name = called.rpartition(".")[2]
    definitions = migrations.read(ctx).definitions.get(key, {})
    reading = tuple(reading) + (key,)
    settled, height = [True], [1]

    def follow(other):
        if _function_key(other) in reading:
            settled[0] = False
            return None, True
        if len(reading) >= _RPC_DEPTH:
            settled[0] = False
            return None, False
        what, found, inner, below = _rpc_writes_kept(ctx, other, skip, reading)
        settled[0] = settled[0] and inner
        height[0] = max(height[0], below + 1)
        return what, found
    for arguments, function in definitions.items():
        what = definition_writes(function, skip, follow)
        if what:
            if len(definitions) > 1:
                what += " (as %s(%s), one of %d definitions)" % (name, arguments, len(definitions))
            return what, True, settled[0], height[0]
    return (None, True, settled[0], height[0]) if definitions else (None, False, True, 1)


def _rpc_write(ctx, function):
    """What a Supabase rpc of `function` changes, as a Write's text, or None when its body only reads."""
    if function is None:
        return "a Supabase call to a database function (its definition cannot be read, so it may write)"
    what, found = rpc_writes(ctx, function)
    if not found:
        return "a Supabase call to %s (its definition is not in the migrations, so it may write)" % function
    return "a Supabase call to %s, whose body %s" % (function, what) if what else None


def writes(ctx, handler):
    """[Write] for the data changes a route's code makes, in its own body first, then through the functions of the
    project it calls (defined in its file or imported from the project), up to DEPTH steps in. A helper imported
    from elsewhere that the project does not define counts when its name says it changes data. Logging calls do not
    count."""
    key = ("writes", handler.source, handler.line, handler.method, handler.path)
    return _cached(ctx, key, lambda: _writes(ctx, handler))


def writes_on_get(ctx, handler):
    """writes(), less those under a branch that only runs for another method than GET (if req.method === "POST",
    case "POST":, a guard that returns for GET), for a handler of every method. [] for a handler of another
    method."""
    if handler.method == "GET":
        return writes(ctx, handler)
    if handler.method not in ("ANY", "ALL"):
        return []
    if handler.language == "py":
        methods = _py_route_methods(handler.body)
        if methods is not None and "GET" not in methods:
            return []
        return [item for item in writes(ctx, handler) if not _py_other_method(handler.body, item.site)]
    tokens = ctx.tokens(handler.source)
    match = events.pairs(tokens)
    return [item for item in writes(ctx, handler)
            if item.site is None or not _js_other_method(tokens, match, handler.body, item.site)]


def _writes(ctx, handler):
    if handler.language == "py":
        found = _py_writes(ctx, handler.file, [handler.body])
        called = _py_called(handler.body)
    else:
        tokens = ctx.tokens(handler.source)
        found = _js_writes(ctx, handler.source, tokens, *handler.body)
        called = _js_called(tokens, *handler.body)
    seen = {(handler.source, getattr(handler.body, "lineno", None) or tuple(handler.body))}
    direct = {id(item.site) if handler.language == "py" else item.site for item in found}
    for name, site, line in called:
        if (id(site) if handler.language == "py" else site) in direct:
            continue        # a write in its own right (setDoc(...), delete(Model)), not a helper to follow
        for item in _through(ctx, handler.language, handler.source, name, seen, 1, line, site):
            found.append(Write(item.what, item.file, item.line, via=name, site=site, at=item.at,
                               trail=[(handler.source, site)] + item.trail))
    unique, kept = set(), []
    for item in found:
        if (item.file, item.line, item.what) not in unique:
            unique.add((item.file, item.line, item.what))
            kept.append(item)
    return kept


def _through(ctx, language, rel, name, seen, depth, line, at=None):
    """The writes a call of `name` at a line of rel (at: the call, a token index or a node) leads to, DEPTH steps in
    at most, each with the calls between (Write.trail)."""
    found = []
    definitions = _own_definitions(ctx, language, rel, name)
    if not definitions:
        if _imported(ctx, rel, name) and _says_it_writes(name) and not _constructor(name) \
                and not _from_builder_module(ctx, rel, name):
            found.append(Write("a call to %s, whose name says it changes data" % name, rel, line, at=at))
        return found
    for other, body in definitions:
        mark = (other, getattr(body, "lineno", None) or tuple(body))
        if mark in seen:
            continue
        seen.add(mark)
        if language == "py":
            found += _py_writes(ctx, other, [body])
            called = _py_called(body) if depth < DEPTH else []
        else:
            def live(site, other=other, body=body):
                return not (isinstance(at, int) and isinstance(site, int)
                            and js_dead_branch(ctx, rel, at, other, body, site))
            found += [item for item in _js_writes(ctx, other, ctx.tokens(other), *body) if live(item.at)]
            called = [call for call in (_js_called(ctx.tokens(other), *body) if depth < DEPTH else []) if live(call[1])]
        for inner, inner_site, inner_line in called:
            for item in _through(ctx, language, other, inner, seen, depth + 1, inner_line, inner_site):
                item.trail.insert(0, (other, inner_site))
                found.append(item)
    return found


def _says_it_writes(name):
    """True when a name says it changes data (deleteAccount, sendInvite), unless what it names is made in memory
    (createClient, createTrpcClientFromCtx, createHealthResponse): the word before from, for, with and the like, or
    else the last word."""
    parts = events.words(name)
    if not set(parts) & _WRITE_WORDS:
        return False
    made = next((parts[:i] for i in range(1, len(parts)) if parts[i] in _MADE_FROM), parts)
    return not (made and made[-1] in _MADE_IN_MEMORY)


# Modules whose functions only build values in memory, so a name such as createCipheriv, createHash or create_model
# says nothing about data: Node's built-ins that touch no file, process or network, and Python's standard and
# modelling libraries that do the same.
_JS_BUILDER_MODULES = frozenset(("crypto", "zlib", "path", "url", "util", "buffer", "querystring", "string_decoder",
                                 "events", "assert"))
_PY_BUILDER_MODULES = frozenset(("pydantic", "typing", "typing_extensions", "dataclasses", "enum", "functools",
                                 "itertools", "collections", "hashlib", "hmac", "secrets", "base64", "uuid", "json",
                                 "re", "datetime", "cryptography", "jwt", "jose"))


def _constructor(name):
    """True for a name in CapWords (DeletePayoutAccountModal, ZipArchive): a class or a component, which builds an
    object rather than changing data by what it is called."""
    return name[:1].isupper() and any(ch.islower() for ch in name)


def _from_builder_module(ctx, rel, name):
    """True when rel imports a name from a module whose functions only build values (_JS_BUILDER_MODULES,
    _PY_BUILDER_MODULES)."""
    if rel.endswith(".py"):
        tree = ctx.py_ast(rel)
        for node in ast.walk(tree) if tree is not None else ():
            if isinstance(node, ast.ImportFrom) and node.module and not node.level and any(
                    (alias.asname or alias.name) == name for alias in node.names):
                return node.module.split(".")[0] in _PY_BUILDER_MODULES
        return False
    imported = _js_imports(ctx, rel).get(name)
    return imported is not None and imported[0].split(":", 1)[-1] in _JS_BUILDER_MODULES \
        and (":" not in imported[0] or imported[0].startswith("node:"))


def _imported(ctx, rel, name):
    """True when a name used in rel is imported (from a package or a file of the project)."""
    return name in _cached(ctx, ("imported_names", rel), lambda: _imported_names(ctx, rel))


def _imported_names(ctx, rel):
    if rel.endswith(".py"):
        tree = ctx.py_ast(rel)
        return frozenset(alias.asname or alias.name for node in (ast.walk(tree) if tree is not None else ())
                         if isinstance(node, ast.ImportFrom) for alias in node.names)
    from . import handlers
    tokens = ctx.tokens(rel)
    return frozenset(name for module in handlers.js_modules(tokens) for name in jslex.imports_from(tokens, module))


def _js_called(tokens, start, end):
    """(name, index, line) for each function called in tokens[start:end] by name alone: f(...), await f(...)."""
    found = []
    for k in range(max(start, 1), min(end, len(tokens))):
        before = tokens[k - 2] if k >= 2 else None
        if jslex.is_punct(tokens[k], "(") and tokens[k - 1].kind == "name" and not jslex.is_punct(before, ".", "?.") \
                and not (before is not None and before.value == "function"):
            found.append((tokens[k - 1].value, k - 1, tokens[k - 1].line))
    return found


def _py_called(node):
    """(name, call node, line) for each function called by name in a Python body."""
    return [(child.func.id, child, child.lineno) for child in ast.walk(node)
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name)]


def _own_definitions(ctx, language, rel, name):
    """(file, body) of the project's functions called `name` that rel can reach: its own, and the ones it imports
    from the project."""
    return _cached(ctx, ("own", language, rel, name), lambda: _own_definitions_build(ctx, language, rel, name))


def _own_definitions_build(ctx, language, rel, name):
    if language == "js":        # an import is the binding its module exports under that name, not one named alike
        found = [(path, body) for path, kind, body in events.definitions(ctx).get(name, ())
                 if path == rel and kind == "js"]
        return found + [item for item in _js_imported_function(ctx, rel, name) if item not in found]
    reach = {rel: name}
    for item in _imported_from(ctx, rel, name):
        other, original = item if isinstance(item, tuple) else (item, name)
        reach.setdefault(other, original)
    found = []
    for other, original in reach.items():
        for path, kind, body in events.definitions(ctx).get(original, ()):
            if path == other and kind == language:
                found.append((path, body))
    return found


# JavaScript

def _js_chain(tokens, match, dot):
    """The names of a member chain ending at the dot at tokens[dot], root first: supabase.from("t").update ->
    ["supabase", "from"]. Calls in the chain are stepped over."""
    names = []
    j = dot - 1
    while j >= 0:
        token = tokens[j]
        if jslex.is_punct(token, "!") and j >= 1 and (tokens[j - 1].kind == "name"
                                                       or jslex.is_punct(tokens[j - 1], ")", "]")):
            j -= 1      # prisma!.user: a non-null assertion, a cast
            continue
        if token.kind == "punct" and token.value in (">", ">>", ">>>") and j + 1 < len(tokens) \
                and jslex.is_punct(tokens[j + 1], "(") and _js_generic_open(tokens, j) is not None:
            j = _js_generic_open(tokens, j)     # knex<User>("users"): the call's type arguments
            continue
        if jslex.is_punct(token, ")", "]") and j in match:
            j = match[j] - 1
            continue
        if token.kind != "name":
            break
        names.append(token.value)
        if j >= 1 and jslex.is_punct(tokens[j - 1], ".", "?."):
            j -= 2
            continue
        break
    return list(reversed(names))


def _js_root_called(tokens, match, dot):
    """True when the chain before the dot at tokens[dot] starts with a call: knex("t").where(...)."""
    j = dot - 1
    called = False
    while j >= 0:
        token = tokens[j]
        if jslex.is_punct(token, "!") and j >= 1 and (tokens[j - 1].kind == "name"
                                                       or jslex.is_punct(tokens[j - 1], ")", "]")):
            j -= 1      # prisma!.user: a non-null assertion, a cast
            continue
        if token.kind == "punct" and token.value in (">", ">>", ">>>") and j + 1 < len(tokens) \
                and jslex.is_punct(tokens[j + 1], "(") and _js_generic_open(tokens, j) is not None:
            j = _js_generic_open(tokens, j)     # knex<User>("users"): the call's type arguments
            continue
        if jslex.is_punct(token, ")", "]") and j in match:
            called = jslex.is_punct(token, ")")
            j = match[j] - 1
            continue
        if token.kind != "name":
            return False
        if j >= 1 and jslex.is_punct(tokens[j - 1], ".", "?."):
            called = False
            j -= 2
            continue
        return called


def _js_table(tokens, match, dot):
    """The table a Supabase chain names with .from(t) or .table(t) before the dot at tokens[dot], a string or a
    variable, else None."""
    j = dot - 1
    while j >= 0:
        token = tokens[j]
        if jslex.is_punct(token, ")") and j in match:
            opener = match[j]
            if opener >= 2 and tokens[opener - 1].value in ("from", "table") \
                    and jslex.is_punct(tokens[opener - 2], ".", "?.") and tokens[opener + 1].kind in ("str", "name"):
                return tokens[opener + 1].value
            j = opener - 1
            if j >= 1 and tokens[j].kind == "name" and jslex.is_punct(tokens[j - 1], ".", "?."):
                j -= 2
                continue
            return None
        return None
    return None


def _js_tables_by_name(tokens, start, end, match):
    """{local name: table} for queries kept in a name before they are run: const q = supabase.from("t")."""
    found = {}
    for k in range(start, min(end, len(tokens)) - 3):
        if tokens[k].value in ("const", "let", "var") and tokens[k + 1].kind == "name" \
                and jslex.is_punct(tokens[k + 2], "="):
            stop = events.statement_end(tokens, match, k + 3)
            for j in range(k + 3, min(stop, len(tokens)) - 2):
                if tokens[j].value in ("from", "table") and jslex.is_punct(tokens[j - 1], ".", "?.") \
                        and jslex.is_punct(tokens[j + 1], "(") and tokens[j + 2].kind in ("str", "name"):
                    found[tokens[k + 1].value] = tokens[j + 2].value
                    break
    return found


def _js_logged(tokens, start, end, match):
    """Token ranges of the arguments of logging calls (console.log(...), logger.info(...)) in tokens[start:end]."""
    ranges = []
    for k in range(max(start, 1), min(end, len(tokens))):
        if jslex.is_punct(tokens[k], "(") and tokens[k - 1].kind == "name" and k in match:
            chain = _js_chain(tokens, match, k - 2) if k >= 2 and jslex.is_punct(tokens[k - 2], ".", "?.") else []
            if set(chain + [tokens[k - 1].value]) & _LOGGERS:
                ranges.append((k, match[k]))
    return ranges


def _js_sql_context(tokens, k, text, keyword):
    """True when a string that starts like an SQL write is SQL: its keyword is in capitals, it is a tagged template
    (sql`...`), or it is the first argument of a query call."""
    if keyword == keyword.upper():
        return True
    before = tokens[k - 1] if k else None
    if before is not None and before.kind == "name" and before.value not in ("return", "case", "typeof", "in", "of",
                                                                              "await", "yield", "throw", "new"):
        return True
    return k >= 2 and jslex.is_punct(before, "(") and tokens[k - 2].kind == "name" and tokens[k - 2].value in _SQL_CALLS


def _js_writes(ctx, rel, tokens, start, end):
    match = events.pairs(tokens)
    logged = _js_logged(tokens, start, end, match)
    held = _js_tables_by_name(tokens, start, end, match)
    found = []
    for k in range(max(start, 1), min(end, len(tokens))):
        token = tokens[k]
        if any(a < k < b for a, b in logged):
            continue
        if token.kind == "str":
            sql = _SQL_WRITE.match(token.value)
            if sql and _js_sql_context(tokens, k, token.value, sql.group(1)):
                found.append(Write("an SQL %s" % sql.group(1).split()[0].upper(), rel, token.line, site=k))
            continue
        if token.kind != "name" or k + 1 >= len(tokens) or not jslex.is_punct(tokens[k + 1], "("):
            continue
        if jslex.is_punct(tokens[k - 1], ".", "?."):
            what = _js_write(ctx, rel, tokens, match, k, held)
        else:
            what = _js_call_write(tokens, match, k)
        if what:
            found.append(Write(what, rel, token.line, site=k))
    return found


def _js_call_write(tokens, match, k):
    """What a call by name alone at tokens[k] changes: Firestore's setDoc and the like, fetch with a writing method,
    axios({method}), else None."""
    name = tokens[k].value
    if name in _FIRESTORE_CALLS:
        return "a Firestore %s" % name
    if name in ("fetch", "axios") and (k + 1) in match:
        for a, b in _js_args(tokens, k + 1):
            entries = jslex.object_entries(tokens, a, b)
            if entries and "method" in entries:
                s, e = entries["method"]
                value = tokens[s].value.upper() if e - s == 1 and tokens[s].kind == "str" else ""
                if value in _NON_GET:
                    return "a %s request to another service" % value
    return None


def _js_write(ctx, rel, tokens, match, k, held):
    """What the method call at tokens[k] changes, or None when it changes nothing."""
    name = tokens[k].value
    chain = _js_chain(tokens, match, k - 1)
    lowered = [part.lower() for part in chain]
    if name in _SUPABASE_WRITES:
        table = _js_table(tokens, match, k - 1)
        if table is None and chain and chain[0] in held and len(chain) == 1:
            table = held[chain[0]]
        if table is not None:
            return "a Supabase %s on %s" % (name, table)
    if name == "rpc":
        args = _js_args(tokens, k + 1)
        return _rpc_write(ctx, tokens[args[0][0]].value if args and tokens[args[0][0]].kind == "str" else None)
    if name in _PRISMA_WRITES and len(chain) >= 2:
        client, model = chain[-2], chain[-1]
        if prisma_client(ctx, rel, client) or ("prisma:" + model) in tables(ctx):
            return "a Prisma %s on %s" % (name, model)
    if name in _ALWAYS_WRITES:
        return "a database write (%s)" % name
    if name in ("insert", "update", "delete") and len(chain) == 1 and (k + 1) in match:
        after = match[k + 1] + 1
        if chain[0].lower() in _DATABASES or (after + 1 < len(tokens) and jslex.is_punct(tokens[after], ".")
                                              and tokens[after + 1].value in _DRIZZLE_NEXT):
            return "a Drizzle %s" % name
    if name in _KNEX_WRITES and ("knex" in lowered or (_js_root_called(tokens, match, k - 1)
                                                       and not _js_library_reads(ctx, rel, tokens, match, k))):
        return "a Knex %s" % name
    if name in _FIRESTORE_WRITES and set(lowered) & {"collection", "doc", "document"}:
        return "a Firestore %s" % name
    if name == "save" and not _js_library_reads(ctx, rel, tokens, match, k):
        return "a record saved (save)"
    if name == "create" and chain and chain[-1][:1].isupper() and chain[-1] not in _BUILTINS and len(chain) == 1 \
            and not _js_library_reads(ctx, rel, tokens, match, k):
        return "a record created on %s" % chain[-1]
    if name in _STRIPE_WRITES and any("stripe" in part for part in lowered) \
            and not (name == "create" and _stripe_session(lowered)):
        return "a Stripe call (%s)" % ".".join(chain + [name])
    if name in _HTTP_WRITES and lowered and lowered[0] in _HTTP_CLIENTS and len(chain) == 1:
        return "a %s request to another service" % name.upper()
    if name == "sendMail":
        return "an email sent with Nodemailer"
    if name in _POSTMARK:
        return "an email sent with Postmark"
    if name == "send" and len(chain) >= 2 and lowered[-1] in ("emails", "batch") and "resend" in lowered[0]:
        return "an email sent with Resend"
    if name in ("send", "sendMultiple") and chain and (_SENDGRID.search(chain[-1]) or chain[-1] in _sendgrid_names(
            ctx, rel)):
        return "an email sent with SendGrid"
    return None


def _js_library_reads(ctx, rel, tokens, match, k):
    """True when the method call at tokens[k] is on what a known library gives (_JS_LIBRARIES: a name it exports, or
    an object one of its calls made) and that library's method of the name only reads or computes in memory:
    createHmac(...).update(...) of crypto, cookies().delete(...) of next/headers, a pdf-lib document's save(); or on
    a value the runtime builds in memory (new URL(...).searchParams.delete(...), new Map(...).delete(...)), as the
    live scan reads the runtime's own names (_JS_GLOBALS). The shapes that stand for a Knex builder, a Mongoose
    document's save and a model's create are not writes there. A name of the project, of a package the table does
    not know, the global object (globalThis.knex), fetch, or a name that may hold more than one thing of which one is
    not such, keeps the shape's reading as a write."""
    root_at = _js_root_index(tokens, match, k - 1)
    if root_at is None:
        return False
    binding = _js_binding(ctx, rel, tokens[root_at].value, root_at)
    members = binding[1] if binding[0] == "union" else (binding,)
    return all((member[0] in ("import", "client") and _known(_JS_LIBRARIES, member[1], tokens[k].value) == READ)
               or (member[0] == "global" and member[1] in _JS_GLOBALS and member[1] not in _JS_GLOBAL_OBJECTS
                   and member[1] != "fetch") for member in members)


def _sendgrid_names(ctx, rel):
    return _cached(ctx, ("sendgrid", rel), lambda: set(jslex.imports_from(ctx.tokens(rel), "@sendgrid/mail")))


def _js_method_alias(tokens, k, start, end, names):
    """True when tokens[k] is a bare use of a name that holds the request's method (_js_method_names): not a member
    (x.method), and not followed by a member, a call or an index."""
    token = tokens[k]
    return token.kind == "name" and token.value in names \
        and not (k > start and jslex.is_punct(tokens[k - 1], ".", "?.")) \
        and not (k + 1 < end and jslex.is_punct(tokens[k + 1], ".", "?.", "(", "["))


def _method_test(tokens, start, end, request=None, names=frozenset()):
    """("==" or "!=", METHOD, exact) for a condition in tokens[start:end] that compares the handler's own request's
    method (request.method, or a name in `names` that holds it: const { method } = req) with a string, either side,
    else None. A condition with || (or ??) gives None: either side may hold, so it tells no method apart (if
    (req.method === "POST" || req.method === "GET")); so does a ternary, a true or false, a test of another value's
    method (cfg.method, req.query.method) and a ! anywhere but before the parentheses around the test, which turns it
    round (if (!(req.method === "POST"))). exact is False when && joins it to another test: the branch it guards
    still runs only for that method, but its else, or a guard's return, is not a method's own."""
    if any(jslex.is_punct(tokens[k], "||", "??", "?") or tokens[k].value in ("true", "false")
           for k in range(start, end)):
        return None
    exact = not any(jslex.is_punct(tokens[k], "&&") for k in range(start, end))
    for k in range(start, end):
        if tokens[k].value == "method" and k >= 2 and jslex.is_punct(tokens[k - 1], ".", "?."):
            owner = tokens[k - 2]
            if request is None or owner.kind != "name" or owner.value != request \
                    or (k >= 3 and jslex.is_punct(tokens[k - 3], ".", "?.")):
                return None
            first = k - 2
        elif _js_method_alias(tokens, k, start, end, names):
            first = k
        else:
            continue
        for j in (k + 1, first - 1):
            if start <= j < end and jslex.is_punct(tokens[j], "===", "==", "!==", "!="):
                other_at = j + 1 if j == k + 1 else j - 1
                other = tokens[other_at] if start <= other_at < end else None
                if other is None or other.kind != "str":
                    return None
                low, high = min(other_at, first), max(other_at, k)
                negated = _js_negated(tokens, start, end, low, high)
                if negated is None:
                    return None
                op = "!=" if tokens[j].value in ("!==", "!=") else "=="
                if negated:
                    op = "==" if op == "!=" else "!="
                return op, other.value.upper(), exact
        return None
    return None


def _js_negated(tokens, start, end, low, high):
    """Whether the comparison in tokens[low:high + 1] is turned round within the condition tokens[start:end]: True
    for a ! before parentheses that hold it (!(a === b)), False for none, None for a ! anywhere else."""
    bangs = [k for k in range(start, end) if jslex.is_punct(tokens[k], "!")]
    if not bangs:
        return False
    if len(bangs) == 1:
        k = bangs[0]
        if k + 1 < end and jslex.is_punct(tokens[k + 1], "(") and k + 1 < low:
            depth = 0
            for j in range(k + 1, end):
                if jslex.is_punct(tokens[j], "("):
                    depth += 1
                elif jslex.is_punct(tokens[j], ")"):
                    depth -= 1
                    if depth == 0:
                        return True if j > high else None
    return None


def _non_get(test):
    """True when a method test holds for other methods than GET only."""
    if test is None:
        return False
    op, method = test[0], test[1]
    return (op == "==" and method not in ("GET", "HEAD")) or (op == "!=" and method == "GET")


def _js_request_name(tokens, match, body):
    """The name of the request parameter of the function whose body is `body` (its first one), or None."""
    params = _js_params(tokens, match, body)
    if not params or params[0] >= params[1] or tokens[params[0]].kind != "name":
        return None
    return tokens[params[0]].value


def _js_other_method(tokens, match, body, site):
    """True when tokens[site] runs only for another method than GET: under if (req.method === "POST"), an else of
    if (req.method === "GET"), a case "POST": of a switch on the method, or after a guard that returns for GET. Only
    the handler's own request's method counts (req.method, or a name the body gives it once and for good: const {
    method } = req, const method = req.method; not cfg.method or req.query.method): none does when the handler gives
    the name another value or sets its method (an inner (req) => ..., const req, req.method = ...)."""
    start, end = body
    request = _js_request_name(tokens, match, body)
    if request is None or _js_request_rebound(tokens, match, body, request):
        return False
    names = _js_method_names(tokens, match, body, request)
    k = site
    while True:
        opener = events.enclosing(tokens, match, k)
        if opener is None or opener < start:
            break
        if jslex.is_punct(tokens[opener], "{") and opener > 0:
            before = tokens[opener - 1]
            if jslex.is_punct(before, ")") and (opener - 1) in match:
                paren = match[opener - 1]
                if paren > 0 and tokens[paren - 1].value == "if" and _non_get(
                        _method_test(tokens, paren, opener, request, names)):
                    return True
                if paren > 0 and tokens[paren - 1].value == "switch" and _method_test_switch(tokens, paren, opener,
                                                                                            request, names):
                    labels = _case_before(tokens, match, opener, site)
                    if labels and not labels & {"GET", "HEAD", "*"}:
                        return True
            if before.value == "else":
                test = _if_before_else(tokens, match, opener - 1, request, names)
                if test is not None and test[2] and test[0] == "==" and test[1] in ("GET", "HEAD"):
                    return True
        k = opener
    return _guarded_before(tokens, match, start, site, request, names)


def _js_request_rebound(tokens, match, body, request):
    """True when a handler's body gives its request's name another binding or sets the request's method: a parameter
    of a function written inside it, a declaration, an assignment, a catch, req.method = ...: its method tests are
    then no test of the request's method."""
    start, end = body
    for k in range(max(start, 2), min(end, len(tokens)) - 1):
        token = tokens[k]
        if token.kind != "name" or token.value != request or jslex.is_punct(tokens[k - 1], ".", "?."):
            continue
        after = tokens[k + 1]
        if jslex.is_punct(after, "=", "??=", "||=", "&&=") or tokens[k - 1].value in ("const", "let", "var") \
                or (jslex.is_punct(tokens[k - 1], "(") and tokens[k - 2].value == "catch"):
            return True
        if jslex.is_punct(after, ".", "?.") and k + 3 < len(tokens) and tokens[k + 2].value == "method" \
                and jslex.is_punct(tokens[k + 3], "=", "??=", "||=", "&&="):
            return True
    if _js_declaration(tokens, match, body, request) is not None:
        return True
    for k in range(start, min(end, len(tokens))):
        if jslex.is_punct(tokens[k], "=>"):
            before = tokens[k - 1]
            names = {before.value} if before.kind == "name" else (
                _js_names_in(tokens, match[k - 1] + 1, k - 1) if jslex.is_punct(before, ")") and (k - 1) in match
                else set())
        elif tokens[k].value == "function":
            j = k + 2 if k + 1 < len(tokens) and tokens[k + 1].kind == "name" else k + 1
            names = _js_names_in(tokens, j + 1, match[j]) if j < len(tokens) and jslex.is_punct(tokens[j], "(") \
                and j in match else set()
        else:
            continue
        if request in names:
            return True
    return False


_JS_ASSIGNMENTS = frozenset(("=", "+=", "-=", "*=", "/=", "%=", "**=", "??=", "||=", "&&=", "<<=", ">>=", ">>>=",
                             "&=", "|=", "^="))


def _js_statement_ends(tokens, k, end):
    """True when a declaration's value ends just before tokens[k]: a semicolon, the end of the block or body, or
    (with no semicolon) the start of a new line that does not go on with the value."""
    if k >= end or jslex.is_punct(tokens[k], ";", "}"):
        return True
    return tokens[k].line > tokens[k - 1].line and tokens[k].kind != "punct"


def _js_method_names(tokens, match, body, request):
    """The names a handler's body gives its own request's method, once and for good: const { method } = req, const {
    method: verb } = req, const method = req.method (let and var too), the value being the request alone. A name the
    body binds or sets anywhere else (a second declaration or destructuring, an assignment, ++ or --, a parameter of
    a function, a catch) holds no method."""
    start, end = body[0], min(body[1], len(tokens))
    found = {}
    patterns = []
    for k in range(start, end - 3):
        if tokens[k].kind != "name" or tokens[k].value not in ("const", "let", "var"):
            continue
        j = k + 1
        if jslex.is_punct(tokens[j], "{", "[") and j in match:
            close = match[j]
            patterns.append((j, close))
            if not (jslex.is_punct(tokens[j], "{") and close + 3 <= end and jslex.is_punct(tokens[close + 1], "=")
                    and tokens[close + 2].kind == "name" and tokens[close + 2].value == request
                    and _js_statement_ends(tokens, close + 3, end)):
                continue
            for s, e in _js_elements(tokens, match, j):
                if tokens[s].value != "method" or tokens[s].kind != "name":
                    continue
                if e - s == 1 or (e - s >= 3 and jslex.is_punct(tokens[s + 1], "=")):
                    found.setdefault("method", (s, 0))      # { method } or { method = "GET" }: its pattern counts
                elif e - s == 3 and jslex.is_punct(tokens[s + 1], ":") and tokens[s + 2].kind == "name":
                    found.setdefault(tokens[s + 2].value, (s + 2, 0))
        elif tokens[j].kind == "name" and j + 4 < end and jslex.is_punct(tokens[j + 1], "=") \
                and tokens[j + 2].kind == "name" and tokens[j + 2].value == request \
                and jslex.is_punct(tokens[j + 3], ".", "?.") and tokens[j + 4].value == "method" \
                and _js_statement_ends(tokens, j + 5, end):
            found.setdefault(tokens[j].value, (j, 1))      # const method = req.method: its own binding
    if not found:
        return frozenset()
    params = _js_param_names(tokens, match, body)
    kept = set()
    for name, (at, own) in found.items():
        if name in params or name == request:
            continue
        bindings = own + sum(1 for a, b in patterns if name in _js_names_in(tokens, a + 1, b))
        for k in range(start, end):
            token = tokens[k]
            if token.kind != "name" or token.value != name or k == at \
                    or (k > 0 and jslex.is_punct(tokens[k - 1], ".", "?.")):
                continue
            before = tokens[k - 1] if k > 0 else None
            after = tokens[k + 1] if k + 1 < len(tokens) else None
            declared = before is not None and (
                before.value in ("const", "let", "var") or jslex.is_punct(before, "++", "--")
                or (jslex.is_punct(before, "(") and k >= 2 and tokens[k - 2].value == "catch"))
            assigned = after is not None and (jslex.is_punct(after, "++", "--")
                                              or (after.kind == "punct" and after.value in _JS_ASSIGNMENTS))
            if declared or assigned:
                bindings += 2
        if bindings <= 1:
            kept.add(name)
    return frozenset(kept)


def _method_test_switch(tokens, paren, opener, request=None, names=frozenset()):
    """True for a switch on the handler's own request's method: switch (req.method), or switch (method) on a name
    that holds it (_js_method_names)."""
    inside = [token for token in tokens[paren + 1:opener - 1]]
    if len(inside) == 1 and inside[0].kind == "name" and inside[0].value in names:
        return True
    return request is not None and len(inside) == 3 and inside[0].value == request \
        and jslex.is_punct(inside[1], ".", "?.") and inside[2].value == "method"


def _case_before(tokens, match, opener, site):
    """The labels whose cases reach site in a switch block, falling through: case "GET": case "POST": ... reaches
    for both, and a case before one is cut off only by a break, return, throw or continue at the block's own level.
    "*" stands for default and for a label that is not a string."""
    labels, closed, start = set(), False, True
    k = opener + 1
    while k < site:
        token = tokens[k]
        if token.kind == "punct" and token.value in jslex.OPEN and k in match and match[k] < site:
            k = match[k] + 1
            start = token.value == "{"
            continue
        if token.value in ("case", "default"):
            if closed:
                labels, closed = set(), False
            if token.value == "case" and k + 2 < len(tokens) and tokens[k + 1].kind == "str" \
                    and jslex.is_punct(tokens[k + 2], ":"):
                labels.add(tokens[k + 1].value.upper())
            else:
                labels.add("*")
            while k < site and not jslex.is_punct(tokens[k], ":"):
                k += 1
            start = True
            k += 1
            continue
        if start and token.value in ("break", "return", "throw", "continue"):
            closed = True
        elif start:
            closed = False
        start = jslex.is_punct(token, ";")
        k += 1
    return labels


def _if_before_else(tokens, match, else_index, request=None, names=frozenset()):
    """The method test of the if whose else is at else_index, else None."""
    j = else_index - 1
    if j >= 0 and jslex.is_punct(tokens[j], "}") and j in match:
        j = match[j] - 1
    if j >= 0 and jslex.is_punct(tokens[j], ")") and j in match:
        paren = match[j]
        if paren > 0 and tokens[paren - 1].value == "if":
            return _method_test(tokens, paren, j, request, names)
    return None


def _js_exits(tokens, match, at):
    """True when the statement at tokens[at] always returns or throws: return ...; or a block one of whose own
    statements does (not one inside another if, loop or block)."""
    if at >= len(tokens):
        return False
    if tokens[at].value in ("return", "throw"):
        return True
    if not (jslex.is_punct(tokens[at], "{") and at in match):
        return False
    k, start = at + 1, True
    while k < match[at]:
        token = tokens[k]
        if token.kind == "punct" and token.value in jslex.OPEN and k in match:
            start = token.value == "{"
            k = match[k] + 1
            continue
        if start and token.value in ("return", "throw"):
            return True
        start = jslex.is_punct(token, ";")
        k += 1
    return False


def _guarded_before(tokens, match, start, site, request=None, names=frozenset()):
    """True when, at the body's own level before site, an if on the method alone always returns for GET (if
    (req.method !== "POST") return ...; or if (req.method === "GET") { return ... }). A return under a further
    condition, or a method test joined to another, is no guard."""
    k = start
    while k < site:
        token = tokens[k]
        if token.value == "if" and k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], "(") and (k + 1) in match:
            close = match[k + 1]
            test = _method_test(tokens, k + 1, close, request, names)
            stop = events.statement_end(tokens, match, close + 1)
            returns = _js_exits(tokens, match, close + 1)
            if test is not None and test[2] and returns and stop <= site:
                op, method = test[0], test[1]
                if (op == "!=" and method not in ("GET", "HEAD")) or (op == "==" and method in ("GET", "HEAD")):
                    return True
            k = max(stop, k + 1)
            continue
        if token.kind == "punct" and token.value in jslex.OPEN and k in match and match[k] < site:
            k = match[k] + 1
            continue
        k += 1
    return False


# Python

def _py_chain(node):
    """The names of a call's member chain, root first: client.table("t").update -> ["client", "table", "update"]."""
    names = []
    while True:
        if isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Name):
            names.append(node.id)
            break
        else:
            break
    return list(reversed(names))


def _py_table(call, held=None):
    """The table a Supabase write's chain names with .table(t) or .from_(t), a string or a name, or the table of a
    query kept in a name (held), else None."""
    node = call.func.value if isinstance(call.func, ast.Attribute) else None
    table = _py_chain_table(node)
    if table is not None:
        return table
    while isinstance(node, (ast.Call, ast.Attribute)):
        node = node.func if isinstance(node, ast.Call) else node.value
    if isinstance(node, ast.Name) and held and node.id in held:
        return held[node.id]
    return None


def _py_chain_table(node):
    """The table named by .table(t) or .from_(t) in a chain, a string or a name, else None."""
    while isinstance(node, (ast.Call, ast.Attribute)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("table", "from_") \
                and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                return arg.value
            if isinstance(arg, ast.Name):
                return arg.id
        node = node.func if isinstance(node, ast.Call) else node.value
    return None


def _sqlalchemy_names(ctx, rel):
    """The names a Python file imports from SQLAlchemy or SQLModel."""
    def build():
        found = set()
        for node in ast.walk(ctx.py_ast(rel) or ast.Module(body=[], type_ignores=[])):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] in ("sqlalchemy",
                                                                                                    "sqlmodel"):
                found.update(alias.asname or alias.name for alias in node.names)
        return found
    return _cached(ctx, ("sqlalchemy", rel), build)


def _py_writes(ctx, rel, nodes):
    logged = set()      # what logging calls hold, and strings that are statements of their own (docstrings)
    parents = {}
    held = {}
    for root in nodes:
        logged |= events.docstring_ids(root)
        for node in ast.walk(root):
            for child in ast.iter_child_nodes(node):
                parents[id(child)] = node
            if isinstance(node, ast.Call) and set(_py_chain(node)) & _LOGGERS:
                logged.update(id(child) for child in ast.walk(node))
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                table = _py_chain_table(node.value)
                if table is not None:
                    held.update((target.id, table) for target in node.targets if isinstance(target, ast.Name))
    values = _py_local_values(nodes)
    found = []
    for root in nodes:
        for node in ast.walk(root):
            if id(node) in logged:
                continue
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                sql = _SQL_WRITE.match(node.value)
                if sql and _py_sql_context(parents, node, sql.group(1)):
                    found.append(Write("an SQL %s" % sql.group(1).split()[0].upper(), rel, node.lineno, site=node))
                continue
            if isinstance(node, ast.Call):
                chain = _py_chain(node)
                if chain[-1:] == ["save"] and _py_saved_in_memory(ctx, rel, node, values):
                    continue
                if len(chain) == 2 and chain[1] == "add" and isinstance(node.func, ast.Attribute) \
                        and isinstance(node.func.value, ast.Name) and _py_container_name(ctx, rel, chain[0], values):
                    continue        # active_sessions.add(sid): a set's add, not a session's
                what = _py_write(ctx, rel, node, held)
                if what:
                    found.append(Write(what, rel, node.lineno, site=node))
    return sorted(found, key=lambda item: item.line)


# What a file-like object in memory is made with: a save() into one serialises an image, a workbook or a document into
# memory (or into the answer), and changes no data.
_PY_BUFFERS = frozenset((("io", "BytesIO"), ("io", "StringIO"), ("django.http", "HttpResponse")))


def _py_local_values(nodes):
    """{name: [the values it is given]} in the functions being read: an assignment, a with's target, a := gives its
    value; a parameter, a loop's target, an unpacking, an augmented assignment or a global gives None (not known)."""
    values = {}
    for root in nodes:
        for node in ast.walk(root):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                for arg in _py_all_args(node):
                    values.setdefault(arg.arg, []).append(None)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    for name in ast.walk(target):
                        if isinstance(name, ast.Name):
                            values.setdefault(name.id, []).append(node.value if target is name else None)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and isinstance(node.target, ast.Name):
                values.setdefault(node.target.id, []).append(node.value)
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                for name in ast.walk(node.optional_vars):
                    if isinstance(name, ast.Name):
                        values.setdefault(name.id, []).append(
                            node.context_expr if name is node.optional_vars else None)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension, ast.AugAssign)):
                for name in ast.walk(node.target):
                    if isinstance(name, ast.Name):
                        values.setdefault(name.id, []).append(None)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                for name in node.names:
                    values.setdefault(name, []).append(None)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                values.setdefault(node.name, []).append(None)
    return values


def _py_buffer(ctx, rel, node, values):
    """True for a buffer in memory (_PY_BUFFERS, as the file imports it): io.BytesIO(), BytesIO() from io, Django's
    HttpResponse(), or a name the function only ever gives one of them."""
    if isinstance(node, ast.Name):
        given = values.get(node.id)
        return bool(given) and all(value is not None and not isinstance(value, ast.Name)
                                   and _py_buffer(ctx, rel, value, values) for value in given)
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    imported = None
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        imported = _py_imports(ctx, rel).get(func.value.id)
        made = (imported[0], func.attr) if imported and imported[1] is None else None
    elif isinstance(func, ast.Name):
        imported = _py_imports(ctx, rel).get(func.id)
        made = (imported[0], imported[1]) if imported else None
    else:
        return False
    return bool(imported) and imported[2] == 0 and made in _PY_BUFFERS


_PY_MADE_CONTAINERS = frozenset(("set", "list", "dict", "frozenset", "defaultdict", "OrderedDict", "deque", "Counter"))


def _py_container_name(ctx, rel, name, values):
    """True when a name is only ever given a container built in place: a set, list or dict literal or comprehension,
    or set(), dict(), defaultdict(...) and the like; in the function when it gives the name a value there, else at
    the module's level. Anything else given to it (a parameter, a call's result) is not known to be one."""
    given = values.get(name) if name in values else _py_module_assigned(ctx, rel, name)
    if not given:
        return False
    for value in given:
        if isinstance(value, (ast.Set, ast.List, ast.Dict, ast.SetComp, ast.ListComp, ast.DictComp)):
            continue
        if isinstance(value, ast.Call) and _py_chain(value)[-1:] and _py_chain(value)[-1] in _PY_MADE_CONTAINERS \
                and len(_py_chain(value)) <= 2 and (len(_py_chain(value)) == 1 or _py_chain(value)[0] == "collections"):
            continue
        return False
    return True


def _py_saved_in_memory(ctx, rel, call, values):
    """True for a save() into a buffer in memory (_py_buffer), not a record's: its first argument is one
    (qrcode.make(data).save(buf, format="PNG"), wb.save(stream), img.save(response)), or it is called on a name the
    function only gives a package's object made with one (p = canvas.Canvas(buffer); p.save()). A path, a name given
    anything else, and an object of the project's own classes are not."""
    if call.args:
        return _py_buffer(ctx, rel, call.args[0], values)
    if call.keywords or not isinstance(call.func, ast.Attribute) or not isinstance(call.func.value, ast.Name):
        return False
    given = values.get(call.func.value.id)
    if not given:
        return False
    for value in given:
        if not isinstance(value, ast.Call) or not value.args or not _py_buffer(ctx, rel, value.args[0], values):
            return False
        root = _py_chain(value)[:1]
        if not root or _py_imports(ctx, rel).get(root[0]) is None or _py_imports(ctx, rel)[root[0]][2]:
            return False        # made by a class of the project (or one this file does not import from a package)
    return True


def _py_sql_context(parents, node, keyword):
    """True when a string that starts like an SQL write is SQL: its keyword is in capitals or it is an argument of a
    query call (execute, text, raw and the like)."""
    if keyword == keyword.upper():
        return True
    parent = parents.get(id(node))
    if isinstance(parent, ast.Call) and node in parent.args:
        name = parent.func.attr if isinstance(parent.func, ast.Attribute) else getattr(parent.func, "id", "")
        return name in _SQL_CALLS
    return False


def _py_write(ctx, rel, call, held):
    """What a call changes, or None when it changes nothing."""
    chain = _py_chain(call)
    if not chain:
        return None
    name = chain[-1]
    lowered = [part.lower() for part in chain]
    if isinstance(call.func, ast.Name):
        if name in ("insert", "update", "delete") and name in _sqlalchemy_names(ctx, rel):
            return "a SQLAlchemy %s statement" % name
        return None
    if name in _SUPABASE_WRITES:
        table = _py_table(call, held)
        if table is not None:
            return "a Supabase %s on %s" % (name, table)
    if name == "rpc":
        return _rpc_write(ctx, call.args[0].value if call.args and isinstance(call.args[0], ast.Constant)
                          and isinstance(call.args[0].value, str) else None)
    if name in _ORM_WRITES and any(_SESSION.search(part) for part in chain[:-1]):
        return "a SQLAlchemy %s" % name
    if name in _ALWAYS_WRITES:
        return "a database write (%s)" % name
    if name in _PRISMA_WRITES and len(chain) == 3 and chain[0] == "prisma":
        return "a Prisma %s on %s" % (name, chain[1])
    if name in ("create", "update", "delete", "bulk_create", "bulk_update", "get_or_create", "update_or_create") \
            and "objects" in chain[:-1]:
        return "a Django ORM %s" % name
    if name == "save" and len(chain) >= 2:
        return "a record saved (save)"
    if name in _FIRESTORE_WRITES and set(lowered) & {"collection", "document"}:
        return "a Firestore %s" % name
    if name in _STRIPE_WRITES and any("stripe" in part for part in lowered[:-1]) \
            and not (name == "create" and _stripe_session(lowered[:-1])):
        return "a Stripe call (%s)" % ".".join(chain)
    if name in _HTTP_WRITES and len(chain) == 2 and lowered[0] in _HTTP_CLIENTS:
        return "a %s request to another service" % name.upper()
    if name == "send" and len(chain) >= 2 and lowered[-2] == "emails" and lowered[0] in ("resend", "postmark"):
        return "an email sent with %s" % ("Resend" if lowered[0] == "resend" else "Postmark")
    if name == "send" and (any(_SENDGRID.search(part) for part in chain[:-1]) or "sendgridapiclient" in lowered):
        return "an email sent with SendGrid"
    return None


def _py_route_methods(function):
    """The methods an api_route decorator lists (methods=["GET", "POST"]), else None."""
    for decorator in function.decorator_list:
        if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute) \
                and decorator.func.attr == "api_route":
            for keyword in decorator.keywords:
                if keyword.arg == "methods" and isinstance(keyword.value, (ast.List, ast.Tuple, ast.Set)):
                    return {element.value.upper() for element in keyword.value.elts
                            if isinstance(element, ast.Constant) and isinstance(element.value, str)}
    return None


def _py_method_test(test, requests=("request",)):
    """("==" or "!=", METHOD, exact) for `request.method == "POST"` and the like, else None; as _method_test, an or
    gives None, an and gives exact False, a not turns it round, and only the request's own method counts (a name in
    `requests`, the handler's parameters and Flask's request)."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        found = _py_method_test(test.operand, requests)
        return ("==" if found[0] == "!=" else "!=", found[1], found[2]) if found else None
    if isinstance(test, ast.BoolOp):
        if isinstance(test.op, ast.Or):
            return None
        found = next((item for item in (_py_method_test(value, requests) for value in test.values)
                      if item is not None), None)
        return (found[0], found[1], False) if found else None
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        left, right = test.left, test.comparators[0]
        if isinstance(right, ast.Attribute) and right.attr == "method":
            left, right = right, left
        if isinstance(left, ast.Attribute) and left.attr == "method" and isinstance(right, ast.Constant) \
                and isinstance(right.value, str) and isinstance(left.value, ast.Name) \
                and left.value.id in requests:
            if isinstance(test.ops[0], ast.Eq):
                return "==", right.value.upper(), True
            if isinstance(test.ops[0], ast.NotEq):
                return "!=", right.value.upper(), True
    return None


def _py_other_method(function, site):
    """True when a node runs only for another method than GET: under if request.method == "POST", the else of if
    request.method == "GET", or after a guard that returns for GET. A name the function gives another value (a
    parameter of a function inside it, an assignment, a for or with target) is no request, and no test counts when
    it sets a request's method."""
    if site is None:
        return False
    requests = {arg.arg for arg in function.args.args + function.args.kwonlyargs} | {"request"}
    for node in ast.walk(function):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            requests.discard(node.id)
        elif node is not function and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            requests -= {arg.arg for arg in _py_all_args(node)}
        elif isinstance(node, ast.ExceptHandler) and node.name:
            requests.discard(node.name)
        elif isinstance(node, ast.Attribute) and node.attr == "method" and isinstance(node.ctx, ast.Store):
            return False
    for node in ast.walk(function):
        if not isinstance(node, ast.If):
            continue
        test = _py_method_test(node.test, requests)
        if test is None:
            continue
        inside_body = any(site is child for statement in node.body for child in ast.walk(statement))
        inside_else = any(site is child for statement in node.orelse for child in ast.walk(statement))
        if inside_body and _non_get(test):
            return True
        if inside_else and test == ("==", "GET", True):
            return True
    for statement in function.body:
        if any(site is child for child in ast.walk(statement)):
            break
        if isinstance(statement, ast.If) and any(isinstance(item, (ast.Return, ast.Raise)) for item in statement.body):
            test = _py_method_test(statement.test, requests)
            if test is not None and test[2] and ((test[0] == "!=" and test[1] not in ("GET", "HEAD"))
                                                 or (test[0] == "==" and test[1] in ("GET", "HEAD"))):
                return True
    return False


# Probe safety (decision 1): the code specific to a route decides whether the scan may ask it. A route READS when no
# write is recognised in that code and every call in it was followed into the project or matched a known library call
# of known effect; it WRITES when a write is recognised; it is UNRESOLVED when a call could not be followed or
# classified. Code every request runs (app-wide middleware and dependencies, the site's own pages) is listed with what
# it does (app_wide), and does not block routes. A precaution, not a proof: see references/probes.md.

READS, WRITES, UNRESOLVED = "reads", "writes", "unresolved"
# The methods of the scan's requests (P-06 sends OPTIONS as a browser's preflight, P-03 HEAD to the Supabase API).
SCAN_METHODS = ("GET", "HEAD", "OPTIONS")
# What a known library call does: only reads (or computes in memory), changes data, runs the SQL text it is given
# (judged by sql_reads), or runs the function it is given (followed like a call).
READ, WRITE, SQL, RUNS = "read", "write", "sql", "runs"
FILE = "file"       # writes a file when given a path (df.to_csv("x.csv")), else gives text in memory (df.to_csv())
MODE = "mode"       # opens a file, its mode the second argument (io.open(p, "w")): a write in a writing mode
MODE0 = "mode0"     # the same with the mode the first argument (path.open("w"))
HTTP = "http"       # sends a request, its method the first argument (conn.request("POST", "/")): judged by it
URLOPEN = "urlopen"     # urllib.request.urlopen(url or Request, data): a GET reads, data or another method writes
_ALL_READ = {"*": READ}

# The JavaScript runtime's own names, whose functions and methods only read or compute in memory (what a function
# given to one does is judged where it is given, as for any call).
_JS_GLOBALS = frozenset((
    "console", "JSON", "Math", "Object", "Array", "Number", "String", "Boolean", "Date", "Promise", "Intl", "URL",
    "URLSearchParams", "Response", "Request", "Headers", "crypto", "Buffer", "performance", "Symbol", "Reflect", "Map",
    "Set", "WeakMap", "WeakSet", "RegExp", "Error", "TypeError", "RangeError", "SyntaxError", "TextEncoder",
    "TextDecoder", "Blob", "FormData", "AbortController", "AbortSignal", "Uint8Array", "ArrayBuffer", "DataView",
    "ReadableStream", "BigInt", "globalThis", "parseInt", "parseFloat", "isNaN", "isFinite", "encodeURIComponent",
    "decodeURIComponent", "encodeURI", "decodeURI", "structuredClone", "atob", "btoa", "clearTimeout",
    "clearInterval", "setTimeout", "setInterval", "setImmediate", "queueMicrotask", "requestIdleCallback",
    "undefined", "NaN", "Infinity", "fetch"))
# The global object under its names: globalThis.fetch is fetch.
_JS_GLOBAL_OBJECTS = frozenset(("globalThis", "window", "self", "global"))
# Modules whose call makes middleware or a function of known effect (cors(), rateLimit({...}), express.json()):
# calling or passing what they make counts as their effect. A function any other library makes (promisify(exec),
# cache(fn), debounce(fn)) is judged by what it runs: the function it was given.
_JS_FACTORIES = frozenset(("express", "cors", "helmet", "compression", "cookie-parser", "body-parser", "morgan",
                           "express-rate-limit", "@upstash/ratelimit", "@clerk/express", "next-auth", "pino",
                           "winston"))
# process: these read; any other (exit, kill, chdir) is not known.
_JS_PROCESS_READS = frozenset(("cwd", "hrtime", "memoryUsage", "uptime", "nextTick", "emitWarning", "cpuUsage"))

# Known library calls (decision 1): a short, curated list of package calls of known effect, so normal apps stay
# scannable. Keyed by the module a name comes from ("m/" covers its subpaths); {name: effect}, "*" for any other name.
# A name of a module looks up the function it imports (eq from drizzle-orm); a method of an object the module gives
# (jwt.verify, admin.database().ref(...).push()) looks up the method's name. Everything else from a package is
# unresolved, and no receiver or module is trusted for a word in its name.
_DRIZZLE_OPERATORS = (
    "eq", "ne", "and", "or", "not", "gt", "gte", "lt", "lte", "inArray", "notInArray", "isNull", "isNotNull", "like",
    "ilike", "notLike", "notIlike", "between", "notBetween", "exists", "notExists", "desc", "asc", "count",
    "countDistinct", "sum", "sumDistinct", "avg", "avgDistinct", "min", "max", "arrayContains", "arrayContained",
    "arrayOverlaps", "getTableColumns", "relations", "alias")
_DRIZZLE_CLIENT = dict(
    {name: READ for name in ("select", "selectDistinct", "selectDistinctOn", "from", "where", "orderBy", "limit",
                             "offset", "leftJoin", "innerJoin", "rightJoin", "fullJoin", "groupBy", "having",
                             "findMany", "findFirst", "$count", "with", "$with", "as", "query", "then", "prepare",
                             "drizzle", "pgTable", "mysqlTable", "sqliteTable", "transaction")},
    **{name: WRITE for name in ("insert", "update", "delete")}, execute=SQL, run=SQL)
_PRISMA_CLIENT = dict(
    {name: READ for name in ("findMany", "findFirst", "findUnique", "findFirstOrThrow", "findUniqueOrThrow", "count",
                             "aggregate", "groupBy", "PrismaClient", "$connect", "$disconnect", "$transaction",
                             "$extends", "$on")},
    **{name: WRITE for name in ("create", "createMany", "createManyAndReturn", "update", "updateMany",
                                "updateManyAndReturn", "upsert", "delete", "deleteMany")},
    **{name: SQL for name in ("$queryRawUnsafe", "$executeRawUnsafe")})
_REDIS = dict(
    {name: READ for name in ("get", "mget", "hget", "hgetall", "hmget", "hkeys", "hvals", "hlen", "hexists", "lrange",
                             "llen", "lindex", "smembers", "sismember", "scard", "zrange", "zrangebyscore", "zscore",
                             "zcard", "zrank", "exists", "ttl", "pttl", "type", "keys", "scan", "strlen", "getrange",
                             "Redis", "StrictRedis", "from_url", "createClient", "connect", "quit", "disconnect",
                             "ping", "close", "fromEnv")},
    **{name: WRITE for name in ("set", "setex", "setnx", "psetex", "mset", "msetnx", "append", "incr", "incrby",
                                "incrbyfloat", "decr", "decrby", "getset", "getdel", "getex", "hset", "hmset", "hsetnx",
                                "hincrby", "hincrbyfloat", "hdel", "del", "delete", "unlink", "expire", "expireat",
                                "pexpire", "persist", "rename", "lpush", "rpush", "lpop", "rpop", "lset", "lrem",
                                "ltrim", "sadd", "srem", "spop", "smove", "zadd", "zrem", "zincrby",
                                "zremrangebyscore", "publish", "xadd", "flushdb", "flushall", "eval", "evalsha")})
_SQLITE = dict({name: SQL for name in ("get", "all", "each", "run", "exec", "prepare", "query", "execute")},
               **{name: READ for name in ("Database", "verbose", "close", "serialize", "parallelize", "iterate",
                                          "pluck", "raw", "expand", "columns", "default")})
_FIREBASE = dict(
    {name: READ for name in ("initializeApp", "app", "apps", "credential", "cert", "applicationDefault", "auth",
                             "getAuth", "firestore", "getFirestore", "database", "getDatabase", "verifyIdToken",
                             "verifySessionCookie", "getUser", "getUserByEmail", "getUsers", "collection", "doc",
                             "where", "orderBy", "limit", "limitToFirst", "limitToLast", "startAt", "endAt",
                             "equalTo", "orderByChild", "orderByKey", "orderByValue", "child", "ref", "get", "once",
                             "getDoc", "getDocs", "query", "collectionGroup", "select", "offset")},
    **{name: WRITE for name in ("set", "add", "update", "delete", "remove", "push", "transaction", "create",
                                "createUser", "updateUser", "deleteUser", "setCustomUserClaims",
                                "revokeRefreshTokens", "setDoc", "addDoc", "updateDoc", "deleteDoc", "runTransaction",
                                "batch", "commit", "createCustomToken", "createSessionCookie")})
_ELASTIC = dict(
    {name: READ for name in ("Client", "Elasticsearch", "AsyncElasticsearch", "search", "get", "count", "mget",
                             "msearch", "exists", "info", "ping", "scroll", "close")},
    **{name: WRITE for name in ("index", "create", "update", "delete", "bulk", "delete_by_query", "deleteByQuery",
                                "update_by_query", "updateByQuery", "reindex")})
_MONGO = dict(
    {name: READ for name in ("find", "findOne", "findById", "countDocuments", "estimatedDocumentCount", "aggregate",
                             "distinct", "exists", "lean", "sort", "limit", "skip", "select", "populate", "exec",
                             "toArray", "where", "collection", "db", "model", "Schema", "connect", "find_one",
                             "count_documents", "MongoClient", "Types")},
    **{name: WRITE for name in ("save", "create", "insertOne", "insertMany", "updateOne", "updateMany", "deleteOne",
                                "deleteMany", "replaceOne", "findOneAndUpdate", "findByIdAndUpdate",
                                "findOneAndDelete", "findByIdAndDelete", "findOneAndReplace", "bulkWrite",
                                "insert_one", "insert_many", "update_one", "update_many", "delete_one", "delete_many")})
_SEQUELIZE = dict(
    {name: READ for name in ("findAll", "findOne", "findByPk", "count", "findAndCountAll", "max", "min", "sum",
                             "Sequelize", "Op", "fn", "col", "literal", "where", "authenticate", "define", "init")},
    **{name: WRITE for name in ("create", "bulkCreate", "update", "destroy", "upsert", "increment", "decrement",
                                "save", "sync", "truncate")}, query=SQL)
_STRIPE_CLIENT = {"Stripe": READ, "constructEvent": READ, "constructEventAsync": READ, "construct_event": READ}
_HTTP_CLIENT = dict({name: READ for name in ("get", "head", "options", "create", "Client", "AsyncClient", "Session",
                                             "default", "extend", "close", "aclose", "json", "raise_for_status",
                                             "iter_lines", "iter_bytes", "aread", "read")},
                    **{name: WRITE for name in ("post", "put", "patch", "delete", "request", "stream")})
_JS_LIBRARIES = {
    # JWT verification and password hashing: in memory
    "jsonwebtoken": _ALL_READ, "jose": _ALL_READ, "bcrypt": _ALL_READ, "bcryptjs": _ALL_READ, "argon2": _ALL_READ,
    # query-builder operators build a condition in memory (never drizzle's sql template, judged as SQL)
    "drizzle-orm": dict({name: READ for name in _DRIZZLE_OPERATORS}, **_DRIZZLE_CLIENT),
    "drizzle-orm/": _DRIZZLE_CLIENT,
    # the auth helpers already recognised: Clerk, NextAuth, Supabase's clients
    "@clerk/nextjs/server": {name: READ for name in ("auth", "currentUser", "getAuth", "clerkMiddleware",
                                                     "createRouteMatcher")},
    "@clerk/nextjs": {name: READ for name in ("auth", "currentUser", "getAuth", "clerkMiddleware",
                                              "createRouteMatcher")},
    "@clerk/express": {name: READ for name in ("requireAuth", "getAuth", "clerkMiddleware")},
    "next-auth": {"getServerSession": READ, "default": READ, "auth": READ},
    "next-auth/next": {"getServerSession": READ},
    "next-auth/jwt": {"getToken": READ, "decode": READ},
    "@supabase/ssr": {"createServerClient": READ, "createBrowserClient": READ},
    "@supabase/supabase-js": {"createClient": READ},
    "@supabase/auth-helpers-nextjs": {name: READ for name in (
        "createRouteHandlerClient", "createServerComponentClient", "createPagesServerClient",
        "createMiddlewareClient", "createServerActionClient")},
    # the framework: request stores, navigation, responses (an answer's cookies and headers are the answer's own)
    "next/headers": {name: READ for name in ("cookies", "headers", "draftMode", "get", "getAll", "has", "set",
                                             "delete", "enable", "disable")},
    "next/navigation": {"redirect": READ, "notFound": READ, "permanentRedirect": READ},
    "next/server": dict({name: READ for name in ("NextResponse", "NextRequest", "userAgent", "json", "redirect",
                                                 "next", "rewrite", "headers", "cookies", "get", "getAll", "has",
                                                 "set", "append", "delete")}, after=RUNS),
    "next/cache": {"unstable_noStore": READ, "noStore": READ, "unstable_cache": RUNS, "revalidatePath": WRITE,
                   "revalidateTag": WRITE},
    "express": _ALL_READ, "cors": _ALL_READ, "helmet": _ALL_READ, "compression": _ALL_READ,
    "cookie-parser": _ALL_READ, "body-parser": _ALL_READ, "morgan": _ALL_READ,
    # rate limits: a request count is no data
    "express-rate-limit": _ALL_READ, "@upstash/ratelimit": _ALL_READ,
    "react": _ALL_READ, "react-dom": _ALL_READ, "zod": _ALL_READ, "uuid": _ALL_READ, "nanoid": _ALL_READ, "date-fns": _ALL_READ, "dayjs": _ALL_READ,
    # lodash computes in memory; a function given to one runs where it is given (judged there), but a call by name
    # (invoke, invokeMap, result, method, methodOf, bindKey) or of code in a string (template) is not known
    "lodash": dict(_ALL_READ, **{name: None for name in ("invoke", "invokeMap", "result", "method", "methodOf",
                                                         "bindKey", "template", "mixin", "runInContext")}),
    "crypto": _ALL_READ, "node:crypto": _ALL_READ, "path": _ALL_READ, "node:path": _ALL_READ,
    # pdf-lib builds a document in memory: it is given bytes or a base64 string, and save() gives the document's
    # bytes back (pdf-lib.js.org/docs/api/classes/pdfdocument); writing them anywhere is the caller's own call
    "pdf-lib": _ALL_READ,
    "url": _ALL_READ, "node:url": _ALL_READ, "querystring": _ALL_READ, "util": _ALL_READ, "node:util": _ALL_READ,
    "pino": _ALL_READ, "winston": dict(_ALL_READ, File=WRITE, DailyRotateFile=WRITE),
    # database and service clients: their reads, their writes, and the calls that run SQL text
    "@prisma/client": _PRISMA_CLIENT,
    "pg": {"Pool": READ, "Client": READ, "connect": READ, "release": READ, "end": READ, "query": SQL},
    "mysql2": {"createPool": READ, "createConnection": READ, "getConnection": READ, "release": READ, "end": READ,
               "query": SQL, "execute": SQL},
    "mysql2/promise": {"createPool": READ, "createConnection": READ, "getConnection": READ, "release": READ,
                       "end": READ, "query": SQL, "execute": SQL},
    "sqlite3": _SQLITE, "better-sqlite3": _SQLITE,
    "stripe": _STRIPE_CLIENT,
    "axios": _HTTP_CLIENT, "got": _HTTP_CLIENT, "ky": _HTTP_CLIENT,
    "firebase-admin": _FIREBASE, "firebase-admin/": _FIREBASE, "firebase/": _FIREBASE,
    "@elastic/elasticsearch": _ELASTIC,
    "redis": _REDIS, "ioredis": _REDIS, "@upstash/redis": _REDIS, "@vercel/kv": _REDIS,
    "mongoose": _MONGO, "mongodb": _MONGO, "sequelize": _SEQUELIZE,
    # Knex: knex(config) gives the client, knex("table") a query builder; its reading steps, its writes, raw SQL
    "knex": dict({name: READ for name in (
        "default", "knex", "()", "select", "where", "whereIn", "whereNotIn", "whereNot", "whereNull", "whereNotNull",
        "whereBetween", "whereNotBetween", "whereLike", "whereILike", "orWhere", "andWhere", "first", "pluck",
        "orderBy", "limit", "offset", "join", "leftJoin", "innerJoin", "rightJoin", "groupBy", "having", "count",
        "min", "max", "sum", "avg", "distinct", "from", "as", "column", "columns", "clone", "toSQL", "toString",
        "timeout", "then", "catch", "destroy")},
        **{name: WRITE for name in ("insert", "update", "del", "delete", "increment", "decrement", "truncate",
                                    "upsert", "merge")}, raw=SQL),
    # TypeORM: a repository's reads and writes (an entity listener that runs on load is judged where it is used)
    "typeorm": dict({name: READ for name in ("getRepository", "DataSource", "find", "findOne", "findBy",
                                             "count")},
                    **{name: WRITE for name in ("save", "insert", "remove", "update", "delete", "upsert",
                                                "softDelete", "softRemove", "restore", "recover", "increment",
                                                "decrement", "clear")}),
    "resend": {"Resend": READ, "send": WRITE},
    "@sendgrid/mail": {"setApiKey": READ, "send": WRITE, "sendMultiple": WRITE},
    "nodemailer": {"createTransport": READ, "sendMail": WRITE, "verify": READ},
}
_PY_LIBRARIES = {
    "fastapi": dict({name: READ for name in (
        "Depends", "Query", "Header", "Cookie", "Body", "Path", "Form", "File", "UploadFile", "Security",
        "HTTPException", "Request", "Response", "APIRouter", "FastAPI", "status", "WebSocket", "BackgroundTasks",
        "WebSocketDisconnect")}, add_task=RUNS),
    "fastapi.responses": _ALL_READ, "starlette.responses": _ALL_READ, "fastapi.exceptions": _ALL_READ,
    "starlette.exceptions": _ALL_READ, "starlette.requests": _ALL_READ, "fastapi.encoders": _ALL_READ,
    "starlette.status": _ALL_READ, "fastapi.status": _ALL_READ,
    # framework security schemes read the request's header (Depends(oauth2_scheme))
    "fastapi.security": _ALL_READ,
    # helpers that call what they are given: followed into that function
    "starlette.concurrency": {"run_in_threadpool": RUNS, "iterate_in_threadpool": RUNS},
    "fastapi.concurrency": {"run_in_threadpool": RUNS, "iterate_in_threadpool": RUNS},
    "anyio": {"sleep": READ, "run_sync": RUNS, "to_thread": READ, "Lock": READ, "Event": READ},
    "anyio.to_thread": {"run_sync": RUNS},
    "asyncio": dict({name: READ for name in (
        "sleep", "gather", "wait", "wait_for", "shield", "create_task", "ensure_future", "get_event_loop",
        "get_running_loop", "Lock", "Event", "Semaphore", "BoundedSemaphore", "Queue", "TimeoutError",
        "CancelledError", "timeout", "iscoroutinefunction", "iscoroutine", "run", "Condition", "as_completed",
        "current_task", "all_tasks", "new_event_loop", "set_event_loop", "Future", "Task", "get", "put", "put_nowait",
        "get_nowait", "qsize", "empty", "full", "task_done", "join", "acquire", "release", "locked", "set", "clear",
        "is_set", "cancel", "done", "result")},
        **{name: RUNS for name in ("to_thread", "run_in_executor", "call_soon", "call_later",
                                   "call_soon_threadsafe")}),
    "concurrent.futures": dict({name: READ for name in ("ThreadPoolExecutor", "ProcessPoolExecutor", "shutdown",
                                                        "as_completed", "wait", "result")},
                               submit=RUNS, map=RUNS),
    "functools": dict({name: READ for name in ("lru_cache", "cache", "wraps", "cached_property", "total_ordering",
                                               "singledispatch", "update_wrapper")},
                      partial=RUNS, reduce=RUNS, cmp_to_key=RUNS),
    "itertools": dict(_ALL_READ, starmap=RUNS, accumulate=RUNS, filterfalse=RUNS, takewhile=RUNS, dropwhile=RUNS,
                      groupby=RUNS),
    "os": {name: READ for name in ("getenv", "environ", "path", "getpid", "cpu_count", "urandom", "sep", "linesep",
                                   "name", "getcwd", "fspath", "fsencode", "fsdecode", "stat", "lstat", "listdir",
                                   "scandir", "walk", "access", "getuid", "getgid", "uname", "devnull", "curdir",
                                   "pardir", "extsep")},
    "os.environ": _ALL_READ,       # the process's own environment, in memory
    "os.path": _ALL_READ,
    # building a statement changes nothing (running one is judged where it runs); an engine's connection commits
    "sqlalchemy": dict(_ALL_READ, commit=WRITE, flush=WRITE, add=WRITE, add_all=WRITE, merge=WRITE),
    "sqlalchemy.orm": _ALL_READ, "sqlalchemy.ext.asyncio": _ALL_READ, "sqlmodel": dict(
        {name: READ for name in ("select", "Field", "SQLModel", "Relationship", "Session", "create_engine", "col",
                                 "and_", "or_", "func", "text")}),
    "slowapi": _ALL_READ, "slowapi.util": _ALL_READ, "slowapi.errors": _ALL_READ, "slowapi.middleware": _ALL_READ,
    # the framework's own middleware: CORS, compression, trusted hosts, sessions kept in a signed cookie
    "fastapi.middleware.cors": _ALL_READ, "starlette.middleware.cors": _ALL_READ,
    "fastapi.middleware.gzip": _ALL_READ, "starlette.middleware.gzip": _ALL_READ,
    "fastapi.middleware.trustedhost": _ALL_READ, "starlette.middleware.trustedhost": _ALL_READ,
    "starlette.middleware.sessions": _ALL_READ, "starlette.middleware.httpsredirect": _ALL_READ,
    "fastapi.middleware.httpsredirect": _ALL_READ, "starlette.middleware.base": _ALL_READ,
    "requests": _HTTP_CLIENT, "httpx": _HTTP_CLIENT,
    "stripe": _STRIPE_CLIENT,
    "supabase": {"create_client": READ, "acreate_client": READ, "Client": READ, "AsyncClient": READ},
    "redis": _REDIS, "redis.asyncio": _REDIS,
    "elasticsearch": _ELASTIC,
    "jwt": _ALL_READ, "jose": _ALL_READ, "jose.jwt": _ALL_READ, "passlib.context": _ALL_READ, "bcrypt": _ALL_READ,
    "pydantic": _ALL_READ, "typing": _ALL_READ, "typing_extensions": _ALL_READ, "dataclasses": _ALL_READ,
    "enum": _ALL_READ, "abc": _ALL_READ, "contextlib": dict(_ALL_READ, callback=RUNS, push=RUNS),
    "logging": dict(_ALL_READ, **{name: WRITE for name in ("FileHandler", "RotatingFileHandler",
                                                           "TimedRotatingFileHandler", "WatchedFileHandler")},
                    basicConfig=FILE),     # basicConfig(filename=...) writes a log file
    "logging.handlers": dict(_ALL_READ, **{name: WRITE for name in ("RotatingFileHandler",
                                                                    "TimedRotatingFileHandler",
                                                                    "WatchedFileHandler", "SMTPHandler",
                                                                    "HTTPHandler")}),
    "json": _ALL_READ,
    "re": _ALL_READ, "math": _ALL_READ, "datetime": _ALL_READ, "time": _ALL_READ, "uuid": _ALL_READ,
    "hashlib": _ALL_READ, "hmac": _ALL_READ, "secrets": _ALL_READ, "base64": _ALL_READ, "decimal": _ALL_READ,
    "statistics": _ALL_READ, "string": _ALL_READ, "html": _ALL_READ, "collections": _ALL_READ, "copy": _ALL_READ,
    "textwrap": _ALL_READ, "unicodedata": _ALL_READ, "operator": _ALL_READ, "ipaddress": _ALL_READ,
    "zoneinfo": _ALL_READ, "calendar": _ALL_READ, "random": _ALL_READ, "urllib.parse": _ALL_READ,
    "email.utils": _ALL_READ, "http": {"HTTPStatus": READ, "HTTPMethod": READ, "cookies": READ}, "dateutil": _ALL_READ, "dateutil.parser": _ALL_READ,
    "pytz": _ALL_READ, "numbers": _ALL_READ, "fractions": _ALL_READ, "bisect": _ALL_READ, "heapq": _ALL_READ,
    "struct": _ALL_READ, "binascii": _ALL_READ, "zlib": _ALL_READ, "difflib": _ALL_READ, "warnings": _ALL_READ,
    "traceback": _ALL_READ, "inspect": _ALL_READ, "types": _ALL_READ, "weakref": dict(_ALL_READ, finalize=RUNS),
    "glob": _ALL_READ,
    "fnmatch": _ALL_READ, "csv": _ALL_READ,      # a file is judged where it is opened
    "io": dict(_ALL_READ, open=MODE, FileIO=MODE, open_code=READ),
    "codecs": dict(_ALL_READ, open=MODE),
    "tarfile": dict(_ALL_READ, open=MODE, TarFile=MODE, extractall=WRITE, extract=WRITE, add=WRITE, addfile=WRITE),
    "zipfile": dict(_ALL_READ, ZipFile=MODE, extractall=WRITE, extract=WRITE, write=WRITE, writestr=WRITE),
    "tempfile": dict({name: WRITE for name in ("TemporaryFile", "NamedTemporaryFile", "SpooledTemporaryFile",
                                               "TemporaryDirectory", "mkstemp", "mkdtemp")},
                     gettempdir=READ, gettempprefix=READ),
    "contextvars": _ALL_READ,      # a request's own context, in memory
    "gzip": dict(_ALL_READ, open=MODE, GzipFile=MODE), "bz2": dict(_ALL_READ, open=MODE, BZ2File=MODE),
    "lzma": dict(_ALL_READ, open=MODE, LZMAFile=MODE),
    "http.client": dict({name: READ for name in ("HTTPConnection", "HTTPSConnection", "getresponse", "read",
                                                 "close", "getheader", "getheaders", "HTTPException", "responses")},
                        request=HTTP, putrequest=HTTP),
    # urlopen is judged by what it sends (_py_urlopen_why); its answer is read like a file
    "urllib.request": dict({name: READ for name in ("Request", "quote", "unquote", "read", "readline", "readlines",
                                                    "getcode", "geturl", "info", "getheader", "getheaders",
                                                    "close", "__enter__", "__exit__")}, urlopen=URLOPEN),
    "urllib.error": _ALL_READ, "shlex": _ALL_READ, "pprint": _ALL_READ, "dis": _ALL_READ,
    "threading": dict({name: READ for name in ("Lock", "RLock", "Event", "Condition", "Semaphore", "local",
                                               "current_thread", "get_ident", "acquire", "release", "is_set", "set",
                                               "wait", "clear", "start", "join", "is_alive")},
                      Thread=RUNS, Timer=RUNS),
    "sys": {name: READ for name in ("path", "modules", "version_info", "platform", "argv", "stdout", "stderr",
                                    "getsizeof", "maxsize", "exc_info", "getrecursionlimit", "insert", "append")},
    # data frames and arrays compute in memory; writing one to a path is a write
    "pandas": dict(_ALL_READ, **{name: FILE for name in ("to_csv", "to_json", "to_parquet", "to_pickle", "to_excel",
                                                         "to_feather", "to_hdf", "to_stata", "to_sql", "to_html",
                                                         "to_markdown", "to_latex", "to_xml", "to_orc", "to_string",
                                                         "to_gbq", "savefig", "print_figure", "print_png",
                                                         "print_pdf", "print_svg", "print_jpg", "imsave")},
                   **{name: WRITE for name in ("HDFStore", "ExcelWriter", "StataWriter", "StataWriter117",
                                               "StataWriterUTF8")},
                   read_sql=SQL, read_sql_query=SQL),
    "numpy": dict(_ALL_READ, **{name: FILE for name in ("save", "savez", "savez_compressed", "savetxt", "tofile")}),
    "scipy": _ALL_READ, "scipy.": _ALL_READ,
    "scipy.io": dict(_ALL_READ, savemat=WRITE, mmwrite=WRITE, hb_write=WRITE, netcdf_file=MODE, FortranFile=MODE),
    "scipy.io.wavfile": dict(_ALL_READ, write=WRITE),
    "django.views.decorators.http": _ALL_READ, "django.views.decorators.csrf": _ALL_READ,
    "django.views.decorators.cache": _ALL_READ, "django.http": _ALL_READ, "django.shortcuts": dict(
        {name: READ for name in ("render", "get_object_or_404", "get_list_or_404", "redirect")}),
    "flask": {name: READ for name in ("jsonify", "abort", "make_response", "url_for", "render_template", "request",
                                      "redirect", "Response", "g", "current_app", "Blueprint", "Flask")},
}
# Python's built-in functions and exceptions (the ones that call a function they are given: _PY_CALLBACK_CALLS).
_PY_BUILTINS = frozenset((
    "len", "str", "int", "float", "bool", "dict", "list", "set", "tuple", "frozenset", "sorted", "reversed", "min",
    "max", "sum", "any", "all", "abs", "round", "isinstance", "issubclass", "hasattr", "getattr", "range",
    "enumerate", "zip", "map", "filter", "repr", "format", "iter", "next", "type", "id", "hash", "ord", "chr",
    "divmod", "pow", "bytes", "bytearray", "print", "slice", "callable", "bin", "hex", "oct", "object", "super",
    "vars", "dir", "Exception", "ValueError", "KeyError", "TypeError", "PermissionError", "LookupError",
    "RuntimeError", "NotImplementedError", "AttributeError", "IndexError", "StopIteration", "AssertionError",
    "OSError", "IOError", "TimeoutError", "ConnectionError", "ArithmeticError", "ZeroDivisionError",
    "UnicodeDecodeError", "property", "staticmethod", "classmethod", "memoryview", "complex", "ascii", "self",
    "open", "__import__", "FileNotFoundError", "FileExistsError", "IsADirectoryError", "NotADirectoryError",
    "OverflowError", "UnicodeError", "UnicodeEncodeError", "BrokenPipeError", "ConnectionResetError",
    "ConnectionRefusedError", "StopAsyncIteration", "BaseException", "GeneratorExit", "KeyboardInterrupt", "SystemExit",
    "MemoryError", "RecursionError", "ImportError", "ModuleNotFoundError", "NameError", "UnboundLocalError",
    "FloatingPointError", "EOFError", "BlockingIOError", "InterruptedError", "Warning", "UserWarning",
    "DeprecationWarning", "RuntimeWarning", "FutureWarning", "ExceptionGroup", "BaseExceptionGroup",
    "None", "True", "False", "NotImplemented", "Ellipsis", "__name__", "__file__"))
_PY_CALLBACK_CALLS = frozenset(("map", "filter", "sorted", "min", "max"))
# Callables of the language that only compute, when passed whole (map(str, rows)).
_PY_READ_CALLABLES = frozenset(("str", "int", "float", "bool", "len", "abs", "round", "repr", "dict", "list", "tuple",
                                "set", "sorted", "reversed", "min", "max", "sum", "ord", "chr", "hex", "lower", "upper",
                                "strip"))
# Method names of built-in values (arrays, strings, dates, promises, response bodies, maps, URL search parameters,
# parsers) that only read or compute in memory: they count on a value of the route's own (a parameter, a local, a
# literal, an awaited result), never on an object a package gives or one the analysis cannot place.
_JS_MEMORY_METHODS = frozenset((
    "map", "filter", "reduce", "reduceRight", "find", "findIndex", "findLast", "findLastIndex", "some", "every",
    "includes", "indexOf", "lastIndexOf", "slice", "concat", "join", "flat", "flatMap", "at", "keys", "values",
    "entries", "forEach", "sort", "toSorted", "toReversed", "reverse", "push", "pop", "shift", "unshift", "splice",
    "split", "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toLocaleLowerCase", "toLocaleUpperCase",
    "startsWith", "endsWith", "replace", "replaceAll", "match", "matchAll", "search", "padStart", "padEnd", "charAt",
    "charCodeAt", "codePointAt", "substring", "substr", "localeCompare", "normalize", "repeat", "test", "toString",
    "toFixed", "toPrecision", "toISOString", "toJSON", "toLocaleString", "toLocaleDateString", "toLocaleTimeString",
    "toDateString", "toTimeString", "toUTCString", "getTime", "getFullYear", "getMonth", "getDate", "getDay",
    "getHours", "getMinutes", "getSeconds", "getMilliseconds", "getTimezoneOffset", "getUTCFullYear", "getUTCMonth",
    "getUTCDate", "getUTCDay", "getUTCHours", "getUTCMinutes", "getUTCSeconds", "valueOf", "setDate", "setMonth",
    "setFullYear", "setHours", "setMinutes", "setSeconds", "setMilliseconds", "setTime", "setUTCDate", "setUTCMonth",
    "setUTCFullYear", "setUTCHours", "setUTCMinutes", "setUTCSeconds", "then", "catch", "finally", "json", "text",
    "arrayBuffer", "blob", "formData", "clone", "get", "has", "getAll", "getSetCookie", "parse", "safeParse",
    "parseAsync", "safeParseAsync", "stringify", "digest", "hexdigest", "fill", "copyWithin", "with",
    "toSpliced", "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable"))
# The methods of in-memory state (a Map, a Set, an array, an object kept at the module's level): changing it is no
# data change, as it does not outlive the process.
_JS_STATE_METHODS = _JS_MEMORY_METHODS | frozenset(("set", "delete", "clear", "add"))
# Of a function's parameters that are no request or response of the framework, the methods that only build an answer.
_JS_ANSWER_METHODS = frozenset(("status", "json", "send", "sendStatus", "end", "redirect", "render", "header",
                                "setHeader", "writeHead", "cookie", "clearCookie", "type", "location", "vary",
                                "attachment", "sendFile", "format", "links", "jsonp", "getHeader", "removeHeader"))
_PY_MEMORY_METHODS = frozenset((
    "get", "items", "keys", "values", "copy", "strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize",
    "casefold", "split", "rsplit", "splitlines", "join", "replace", "startswith", "endswith", "format", "format_map",
    "encode", "decode", "isoformat", "strftime", "strptime", "timestamp", "fromisoformat", "fromtimestamp", "now",
    "utcnow", "today", "json", "model_dump", "model_dump_json", "model_validate", "model_validate_json", "dict",
    "parse_obj", "removeprefix", "removesuffix", "index", "find", "rfind", "isdigit", "isalpha", "isalnum",
    "isnumeric", "isspace", "zfill", "ljust", "rjust", "center", "partition", "rpartition", "hex", "hexdigest",
    "digest", "total_seconds", "astimezone", "append", "extend", "sort", "count", "date", "time", "replace",
    "weekday", "isoweekday", "isocalendar", "upper", "most_common", "elements", "issubset", "issuperset", "union",
    "intersection", "difference", "symmetric_difference", "isdisjoint", "to_dict", "dumps", "loads", "group",
    "groups", "groupdict", "span", "start", "end", "fullmatch", "match", "search", "findall", "finditer", "sub",
    "set_cookie", "delete_cookie"))
# The methods of in-memory state kept at a module's level (a dict, a set, a list, a deque, a counter): no data change.
_PY_STATE_METHODS = _PY_MEMORY_METHODS | frozenset((
    "pop", "popitem", "setdefault", "update", "clear", "add", "discard", "remove", "insert", "reverse",
    "appendleft", "popleft", "extendleft", "rotate", "move_to_end", "subtract", "cache_clear", "cache_info"))
_PY_CONTAINERS = frozenset(("dict", "list", "set", "frozenset", "tuple", "defaultdict", "OrderedDict", "Counter",
                            "deque", "ChainMap", "WeakValueDictionary", "WeakKeyDictionary", "WeakSet"))
# Supabase's reading steps, counted on a chain that names a table, a database function, storage or auth.
_SUPABASE_READS = frozenset((
    "from", "select", "eq", "neq", "gt", "gte", "lt", "lte", "like", "ilike", "is", "in", "contains", "containedBy",
    "overlaps", "range", "rangeGt", "rangeGte", "rangeLt", "rangeLte", "rangeAdjacent", "textSearch", "not", "or",
    "order", "limit", "single", "maybeSingle", "csv", "geojson", "explain", "returns", "throwOnError", "abortSignal",
    "likeAllOf", "likeAnyOf", "ilikeAllOf", "ilikeAnyOf", "filter", "match", "schema", "rpc",
    "table", "from_", "not_", "or_", "contained_by", "text_search", "maybe_single", "execute", "in_", "is_",
    "order_by", "count", "head"))
_SUPABASE_MARKS = frozenset(("from", "table", "from_", "rpc", "schema"))
_SUPABASE_AUTH_READS = frozenset(("getUser", "getSession", "getClaims", "getUserById", "listUsers", "getUserIdentities",
                                  "get_user", "get_session", "get_claims", "get_user_by_id", "list_users"))
_STORAGE_READS = frozenset(("download", "list", "getPublicUrl", "createSignedUrl", "createSignedUrls", "exists",
                            "info", "get_public_url", "create_signed_url", "create_signed_urls"))
# Prisma reads, on a model of prisma/schema.prisma; Drizzle's (and Knex's) select builder: select(...).from(...)....
_ORM_READS = frozenset(("findMany", "findFirst", "findUnique", "findFirstOrThrow", "findUniqueOrThrow", "count",
                        "aggregate", "groupBy"))
_SELECT_BUILDER = frozenset(("select", "selectDistinct", "selectDistinctOn", "from", "where", "orderBy", "leftJoin",
                             "innerJoin", "rightJoin", "fullJoin", "groupBy", "having", "limit", "offset", "as",
                             "prepare", "then", "$dynamic"))
_STRIPE_READ_PREFIXES = ("retrieve", "list", "search", "construct")
# Calls and tags that run the SQL text they are given, judged by sql_reads.
_JS_SQL_METHODS = frozenset(("query", "execute", "raw", "unsafe", "$queryRaw", "$queryRawUnsafe", "$executeRaw",
                             "$executeRawUnsafe"))
_JS_SQL_TAGS = frozenset(("sql", "$queryRaw", "$queryRawUnsafe", "$executeRaw", "$executeRawUnsafe"))
_JS_TEXT_TAGS = frozenset(("gql", "graphql", "css", "html", "raw", "dedent"))
# SQLAlchemy calls that run the statement they are given, and the methods of what they answer (a result).
_PY_STATEMENT_METHODS = frozenset(("execute", "exec_driver_sql", "executemany", "executescript", "scalar", "scalars",
                                   "stream", "stream_scalars", "exec"))
_PY_RESULT_METHODS = frozenset(("scalars", "all", "first", "one", "one_or_none", "scalar", "scalar_one",
                                "scalar_one_or_none", "mappings", "fetchone", "fetchall", "fetchmany", "unique",
                                "partitions", "columns", "keys", "tuples", "t", "yield_per", "freeze"))
# SQLAlchemy's session, query and Django's manager: their reading steps.
_PY_ORM_READS = frozenset((
    "query", "filter", "filter_by", "where", "order_by", "limit", "offset", "join", "outerjoin", "options", "all",
    "first", "one", "one_or_none", "scalar", "scalars", "scalar_one", "scalar_one_or_none", "unique", "fetchone",
    "fetchall", "fetchmany", "mappings", "exclude", "values_list", "values", "select_related", "prefetch_related",
    "annotate", "only", "defer", "distinct", "exists", "last", "latest", "earliest", "in_bulk", "iterator", "group_by",
    "having", "subquery", "label", "desc", "asc", "in_", "is_", "like", "ilike", "contains", "between", "count", "get",
    "get_or_none", "close", "rollback", "begin", "get_one", "refresh", "expunge", "expire", "aggregate"))
_PY_SESSION_TYPES = frozenset(("Session", "AsyncSession", "Connection", "AsyncConnection"))
_PY_SESSION_MAKERS = frozenset(("sessionmaker", "async_sessionmaker", "scoped_session", "Session", "AsyncSession"))
# A route handler's parameters the framework gives (the request, the response, background tasks).
_PY_FRAMEWORK_TYPES = frozenset(("Request", "Response", "HTTPConnection", "WebSocket", "BackgroundTasks",
                                 "JSONResponse", "HttpRequest"))
# Bases a data class may have whose making runs no code of the project.
_PY_PLAIN_BASES = frozenset(("object", "BaseModel", "SQLModel", "TypedDict", "NamedTuple", "Enum", "IntEnum",
                             "StrEnum", "Flag", "str", "int", "float", "dict", "list", "tuple", "Exception",
                             "ValueError", "KeyError", "TypeError", "RuntimeError", "LookupError", "Generic",
                             "Protocol", "HTTPException"))
# SQL that changes data wherever it stands in a statement, besides the writes body_writes knows.
_SQL_CHANGES = frozenset(("insert", "update", "delete", "merge", "truncate", "alter", "create", "drop", "copy", "call",
                          "grant", "revoke", "vacuum", "nextval", "setval"))


class _Writes(str):
    """A reason that is a data change (the state WRITES), not a call the analysis could not follow."""


class Safety:
    """What a GET handler does, for the live scan: state is READS, WRITES or UNRESOLVED, and why says what decided it
    (the first data change, or the first call the analysis could not follow or classify)."""

    def __init__(self, state, why=None):
        self.state, self.why = state, why

    def __repr__(self):
        return "<%s%s>" % (self.state, ": " + self.why if self.why else "")


def scanned_methods(handler):
    """The methods of the scan's requests a handler answers: GET and HEAD for a GET handler (the frameworks answer HEAD
    with it), its own for a HEAD or an OPTIONS handler, all three for a handler of every method, none for another."""
    if handler.method == "GET":
        return ("GET", "HEAD")
    if handler.method in ("HEAD", "OPTIONS"):
        return (handler.method,)
    return SCAN_METHODS if handler.method in ("ANY", "ALL") else ()


def safety(ctx, handler):
    """The Safety of the code specific to a route, for a scan's request to it (scanned_methods): its body, the
    project's functions it calls (followed across files and imports, up to DEPTH steps in), its parameters' default
    values, the dependencies, decorators, middleware and wrappers named on that route itself, and the code that runs
    before some routes only and covers it (scoped: middleware mounted on a path, a router's own middleware and
    dependencies, app.param, app.all on its path, Next.js middleware whose matcher leaves out the entry page). WRITES
    when a write is recognised in it; READS when none is and every call was followed into the project or matched a
    known library call of known effect (_JS_LIBRARIES, _PY_LIBRARIES); UNRESOLVED otherwise. Code a visit to the
    entry page runs too (app-wide middleware and dependencies, the site's own pages) is not the route's own: see
    app_wide."""
    key = ("safety", handler.source, handler.line, handler.method, handler.path)
    return _cached(ctx, key, lambda: _safety(ctx, handler))


def _safety(ctx, handler):
    if not scanned_methods(handler):
        return Safety(READS)
    why = _worse([_own_why(ctx, handler), _scoped_why(ctx, handler)])
    if why is None:
        return Safety(READS)
    return Safety(WRITES if isinstance(why, _Writes) else UNRESOLVED, str(why))


def _own_why(ctx, handler):
    """Why a handler's own code (its body, what it names, what it calls) is not shown to only read, or None."""
    found = writes_on_get(ctx, handler) if handler.method in ("GET", "ANY", "ALL") else writes(ctx, handler)
    if found:
        return _Writes("its code changes data on a GET (%s)" % found[0].what)
    seen = {(handler.source, getattr(handler.body, "lineno", None) or tuple(handler.body))}
    every = handler.method in ("ANY", "ALL")
    if handler.language == "py":
        keep = (lambda node: not _py_other_method(handler.body, node)) if every else None
        why = _py_route_why(ctx, handler, seen, keep)
    else:
        tokens = ctx.tokens(handler.source)
        match = events.pairs(tokens)
        keep = (lambda k: not _js_other_method(tokens, match, handler.body, k)) if every else None
        why = _js_handler(ctx, handler, tokens, match, seen, keep)
    return why


def _follow(ctx, language, rel, name, depth, seen, bodies=None):
    """What keeps the project's functions called `name` (or the given (file, body) pairs) from being shown to only
    read, or None: a write in one is a _Writes. Each is followed once; one reached at the depth limit is not followed
    further, so its calls of the project's functions make the route unresolved. What a function gives is kept for the
    next route that reaches it at the same depth, unless it was cut short by a call of one still being followed."""
    if depth >= SAFETY_DEPTH:
        return "it calls %s %d functions in from the route, past the %d the analysis follows" % (
            name, depth + 1, SAFETY_DEPTH)
    memo = _cached(ctx, "follow_memo", dict)
    progress = _cached(ctx, "follow_progress", lambda: {"open": set(), "cut": 0})
    for other, body in bodies if bodies is not None else _own_definitions(ctx, language, rel, name):
        mark = (other, getattr(body, "lineno", None) or tuple(body))
        key = (language, mark, depth)
        if key in memo:
            found, why = memo[key]
        elif mark in seen:
            if mark in progress["open"]:
                progress["cut"] += 1
            continue
        else:
            seen.add(mark)
            progress["open"].add(mark)
            cut = progress["cut"]
            try:
                if language == "py":
                    found = _py_writes(ctx, other, [body])
                    why = None if found else _py_unfollowed(ctx, other, body, depth + 1, seen)
                else:
                    found = _js_writes(ctx, other, ctx.tokens(other), *body)
                    why = None if found else _js_unfollowed(ctx, other, ctx.tokens(other), body, depth + 1, seen)
            finally:
                progress["open"].discard(mark)
            if progress["cut"] == cut or found or why:
                memo[key] = (found, why)
        if found:
            return _Writes("it calls %s, which changes data (%s)" % (name, found[0].what))
        if why:
            return why
    return None


def _library(table, module):
    """The known calls of a module (or of the prefix entry that covers it), or None."""
    if not module:
        return None
    if module in table:
        return table[module]
    for key, value in table.items():
        if key.endswith(("/", ".")) and module.startswith(key):
            return value
    return None


def _known(table, module, name):
    """A known library call's effect (READ, WRITE, SQL, RUNS), or None when the module or the name is not known."""
    calls = _library(table, module)
    if calls is None:
        return None
    return calls.get(name, calls.get("*"))


def _judged(effect, what, module, method=False):
    """None for a known reading call, a _Writes for a writing one, why for an unknown one (RUNS and SQL are judged
    by the caller, which has the arguments)."""
    if effect in (READ, RUNS):
        return None
    if effect == WRITE:
        return _Writes("it calls %s, which changes data (a %s call that writes)" % (what, module))
    if method:
        return "it calls %s, a method of an object from %s that is not known to only read" % (what, module)
    return "it calls %s, imported from %s, whose code is not in the project" % (what, module)


def sql_reads(text):
    """None when SQL text only reads: one statement, starting with SELECT or WITH, with no word that changes data
    anywhere in it (_SQL_CHANGES, SELECT INTO, a write in a WITH) and no call but a read-only built-in. A _Writes
    when a statement changes data; else why it is not shown to only read (several statements, an unknown function, a
    statement it does not read)."""
    tokens = _sql_tokens(migrations.blank_sql(text))
    statements = [statement for statement in _sql_statements(tokens) if statement]
    if not statements:
        return "it runs SQL the analysis cannot read"
    unread = None
    for statement in statements:
        words = [word for kind, word in statement if kind == "word"]
        changed = next((word for word in words if word in _SQL_CHANGES), None)
        if changed == "update" and "for" in words and words.index("update") > 0 \
                and words[words.index("update") - 1] in ("for", "key"):
            unread = unread or "it runs SQL that locks rows (FOR UPDATE)"
            changed = None
        if changed:
            return _Writes("it runs SQL that changes data (%s)" % changed.upper())
        if not words or words[0] not in ("select", "with"):
            unread = unread or "it runs SQL that is not a SELECT"
            continue
        found = _expression_writes(statement, False)
        if found:
            if "SELECT INTO" in found:
                return _Writes("it runs SQL that " + found)
            unread = unread or "it runs SQL that " + found
    if len(statements) > 1:
        return unread or "it runs several SQL statements in one call"
    return unread


# JavaScript

_JS_NOT_CALLEES = frozenset(("if", "for", "while", "switch", "catch", "function", "return", "with", "await",
                             "typeof", "delete", "void", "yield", "in", "of", "case", "else", "do", "throw",
                             "instanceof", "async", "as", "satisfies", "keyof", "extends", "export", "default",
                             "const", "let", "var"))
_JS_TYPE_PUNCT = frozenset((",", ".", "[", "]", "|", "&", "{", "}", ":", ";", "?", "(", ")", "=>", "<", ">", ">>",
                            ">>>"))


def _js_generic_open(tokens, close):
    """The index of the name before `<` when tokens[close] ends a type argument list (fetchJson<User>(...)), else
    None."""
    depth, j, limit = 0, close, max(0, close - 40)
    while j > limit:
        token = tokens[j]
        if token.kind == "punct" and token.value in (">", ">>", ">>>"):
            depth += len(token.value)
        elif jslex.is_punct(token, "<"):
            depth -= 1
            if depth == 0:
                before = tokens[j - 1] if j else None
                return j - 1 if before is not None and before.kind == "name" else None
        elif not (token.kind in ("name", "str", "num") or (token.kind == "punct" and token.value in _JS_TYPE_PUNCT)):
            return None
        j -= 1
    return None


def _js_callee(tokens, match, k):
    """(kind, name, index) for the call whose argument list opens at tokens[k], or None when the parenthesis is
    not a call (a grouping, a definition's parameters, a keyword's condition). kind is "name" (f(...)), "method"
    (a.b(...), name the method), "new" (new X(...)) or "dynamic" (a call of what a call, an index or an expression
    gives, a module loaded while it runs, a parent class's constructor)."""
    prev, at = tokens[k - 1], k - 1
    if jslex.is_punct(prev, "!") and k >= 2 and (tokens[k - 2].kind == "name" or jslex.is_punct(tokens[k - 2], ")",
                                                                                                "]")):
        prev, at = tokens[k - 2], k - 2     # wipe!(...): a non-null assertion before the call
    if prev.kind == "punct" and prev.value in (">", ">>", ">>>"):
        opened = _js_generic_open(tokens, k - 1)
        if opened is None:
            return None
        prev, at = tokens[opened], opened
    before = tokens[at - 1] if at else None
    if prev.kind == "punct":
        if prev.value == ")" and at in match:
            opener = match[at]
            ahead = tokens[opener - 1] if opener else None
            if ahead is not None and (ahead.kind == "name" and ahead.value not in _JS_NOT_CALLEES
                                      or jslex.is_punct(ahead, ")", "]")):
                return "dynamic", "the result of a call", at
            inline = any(tokens[j].value in ("=>", "function") for j in range(opener + 1, at))
            return None if inline else ("dynamic", "a function chosen by an expression", at)
        if prev.value in ("]", "?."):
            return "dynamic", "a function picked from a value", at
        return None
    if prev.kind != "name":
        return None
    if jslex.is_punct(before, ".", "?."):
        return "method", prev.value, at
    if prev.value in ("import", "super"):
        what = "a module loaded while it runs" if prev.value == "import" else "a parent class's constructor"
        return "dynamic", what, at
    if prev.value in _JS_NOT_CALLEES or (before is not None and before.kind == "name" and before.value == "function"):
        return None
    close = match.get(k)
    after = tokens[close + 1] if close is not None and close + 1 < len(tokens) else None
    if jslex.is_punct(after, "{") and (before is None or jslex.is_punct(before, "{", "}", ";", ",")
                                       or before.value in events._MODIFIERS):
        return None     # a method's definition: name(...) { ... }
    if before is not None and before.kind == "name" and before.value == "new":
        return "new", prev.value, at
    return "name", prev.value, at


_JS_NOT_TAGS = _JS_NOT_CALLEES | frozenset(("from", "import", "module", "require", "new", "default"))


def _js_tag(ctx, rel, tokens, k):
    """True when the string at tokens[k] is a template a tag calls (tag`...`): the tokens hold a name then a string,
    as an interpolation's end does (`${id}` then the rest), so the line must show the name right before a
    backtick."""
    tag = tokens[k - 1]
    if tag.kind != "name" or tag.value in _JS_NOT_TAGS:
        return False
    lines = _cached(ctx, ("lines", rel), lambda: ctx.read(rel).splitlines())
    text = lines[tag.line - 1] if 0 < tag.line <= len(lines) else ""
    return bool(re.search(r"(?<![\w$])%s[ \t]{0,8}`" % re.escape(tag.value), text))


def _js_template(tokens, match, k):
    """The text of the template starting at tokens[k]: its strings, each interpolation as ?, up to the end of the
    statement or the call that holds it."""
    parts, j, depth = [], k, 0
    while j < len(tokens):
        token = tokens[j]
        if token.kind == "str":
            parts.append(token.value)
        elif token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and (token.value in jslex.CLOSE or token.value in (";", ",")):
            if depth == 0:
                break
            if token.value in jslex.CLOSE:
                depth -= 1
        j += 1
    return " ? ".join(parts)


def _js_passed(tokens, k):
    """True when tokens[k] is a name passed whole as an argument (items.map(save), then(next)), which the callee may
    call."""
    before, after = tokens[k - 1], tokens[k + 1] if k + 1 < len(tokens) else None
    return tokens[k].kind == "name" and jslex.is_punct(before, "(", ",") and jslex.is_punct(after, ")", ",") \
        and not (k >= 2 and jslex.is_punct(tokens[k - 2], ".", "?."))


def _js_params(tokens, match, span):
    """The token range of the parameter list of the function whose body is `span`, or None: (a, b = f()) before
    `{`, a return type between them, or before `=>`."""
    start = span[0]
    j = start - 2 if start >= 1 and jslex.is_punct(tokens[start - 1], "{") else start - 1
    limit = max(0, j - 40)
    while j > limit and not (jslex.is_punct(tokens[j], ")") and j in match):
        token = tokens[j]
        if not (token.kind in ("name", "str", "num") or (token.kind == "punct" and token.value in _JS_TYPE_PUNCT)):
            return None
        j -= 1
    if j >= 0 and jslex.is_punct(tokens[j], ")") and j in match:
        return match[j] + 1, j
    return None


def _js_own_params(tokens, match, span):
    """The names a function's own parameters bind."""
    own = _js_params(tokens, match, span)
    return _js_names_in(tokens, *own) if own else frozenset()


def _js_names_in(tokens, a, b):
    """The names a parameter list in tokens[a:b] binds, types and default values aside."""
    found, depth, skipping, typed = set(), 0, False, False
    j = a - 1
    while j + 1 < b:
        j += 1
        token = tokens[j]
        if jslex.is_punct(token, "<") and skipping:
            past = jslex.type_arguments_end(tokens, j, b, annotation=typed)
            if past is not None:
                j = past - 1        # (a: Map<K, V>, b): no parameter's end
                continue
        if token.kind == "punct":
            if token.value in jslex.OPEN:
                depth += 1
            elif token.value in jslex.CLOSE:
                depth -= 1
            elif token.value == "," and depth == 0:
                skipping = typed = False
            elif token.value == "=" or (token.value == ":" and depth == 0):
                skipping, typed = True, token.value == ":" and depth == 0
            continue
        if token.kind == "name" and not skipping and token.value not in ("async", "this"):
            found.add(token.value)
    return frozenset(found)


def _js_param_names(tokens, match, span):
    """The names a function's parameters bind (types and default values aside), and those of the functions written
    inside it (arrows and function expressions), whose calls are judged where the function is given."""
    def build():
        found = set()
        own = _js_params(tokens, match, span)
        if own:
            found |= _js_names_in(tokens, *own)
        start, end = span
        for k in range(start, min(end, len(tokens))):
            if not jslex.is_punct(tokens[k], "=>"):
                continue
            before = tokens[k - 1]
            if before.kind == "name":
                found.add(before.value)
            elif jslex.is_punct(before, ")") and (k - 1) in match:
                found |= _js_names_in(tokens, match[k - 1] + 1, k - 1)
        for k in range(start, min(end, len(tokens)) - 1):
            if tokens[k].value == "function":
                j = k + 1
                if j < len(tokens) and tokens[j].kind == "name":
                    j += 1
                if j < len(tokens) and jslex.is_punct(tokens[j], "(") and j in match:
                    found |= _js_names_in(tokens, j + 1, match[j])
        return frozenset(found)
    return build()


def _js_handler(ctx, handler, tokens, match, seen, keep):
    """Why the code specific to a JavaScript route is not shown to only read, or None: the middleware named on the
    route, the wrappers of a pages-router handler, a handler exported as a name (export const GET = handler), its
    parameters' defaults and its body."""
    rel = handler.source
    for a, b in handler.middleware_spans:
        why = _js_expression_why(ctx, handler.file, ctx.tokens(handler.file), a, b, 0, seen, middleware=True)
        if why:
            return why
    for name in handler.wrappers:
        why = _js_ref_why(ctx, handler.file, name, 0, seen, at=None, wrapper=True)
        if why:
            return why
    start, end = handler.body
    body = [token for token in tokens[start:end] if not jslex.is_punct(token, ";")]
    if body and all(token.kind == "name" or jslex.is_punct(token, ".") for token in body) \
            and body[0].kind == "name" and body[-1].kind == "name":
        return _js_ref_why(ctx, rel, ".".join(token.value for token in body if token.kind == "name"), 0, seen,
                           at=start)
    return _js_unfollowed(ctx, rel, tokens, handler.body, 0, seen, keep, framework=True)


def _js_expression_why(ctx, rel, tokens, a, b, depth, seen, middleware=False):
    """A middleware argument: a name or a member (followed as a function given whole), or an expression whose calls
    are judged (cors(), limiter.check(...), a function written in place). TypeScript's casts around it are no part
    of it; in an expression of another shape, each function named in it is judged as one given whole."""
    match = events.pairs(tokens)
    a, b = _js_strip(tokens, match, a, b)
    parts = [token for token in tokens[a:b]]
    if parts and all(token.kind == "name" or jslex.is_punct(token, ".", "?.") for token in parts) \
            and parts[0].kind == "name" and parts[-1].kind == "name":
        return _js_ref_why(ctx, rel, ".".join(token.value for token in parts if token.kind == "name"), depth, seen,
                           at=a, middleware=middleware)
    if a < b and tokens[a].value == "...":
        if a + 1 < b and jslex.is_punct(tokens[a + 1], "[") and match.get(a + 1) == b - 1:
            return _js_expression_why(ctx, rel, tokens, a + 1, b, depth, seen, middleware)
        return "it spreads a list of functions the analysis cannot read"
    if a < b and jslex.is_punct(tokens[a], "[") and match.get(a) == b - 1:
        for s, e in _js_elements(tokens, match, a):
            why = _js_expression_why(ctx, rel, tokens, s, e, depth, seen, middleware)
            if why:
                return why
        return None
    if _js_inline_function(tokens, match, a, b) is None:
        arms = _js_arms(tokens, match, a, b)
        if arms:
            found = []
            for s, e in arms:
                if _js_only_member(tokens, s, e) and tokens[s].kind == "name" and _js_binding(
                        ctx, rel, tokens[s].value, s)[0] in ("global", "value", "param", "framework", "memory"):
                    continue    # a value it tests (process.env.X), no function
                found.append(_js_expression_why(ctx, rel, tokens, s, e, depth, seen, middleware))
            writes = [why for why in found if isinstance(why, _Writes)]
            return writes[0] if writes else next((why for why in found if why), None)
    if b - a == 6 and tokens[a].value == "require" and tokens[a + 2].kind == "str" \
            and jslex.is_punct(tokens[a + 4], ".") and tokens[a + 5].kind == "name":
        module, name = tokens[a + 2].value, tokens[a + 5].value     # require("./track").recordVisit
        target = _js_project_file(ctx, rel, module)
        if target is not None:
            bodies = _js_export_bodies(ctx, _js_resolve_export(ctx, target, name))
            return _follow(ctx, "js", rel, name, depth, seen, bodies=bodies) if bodies else \
                "it passes %s to be called, which %s does not define" % (name, module)
        effect = _known(_JS_LIBRARIES, module, name)
        return None if effect in (READ, RUNS) else _judged(effect, name, module)
    inline = _js_inline_function(tokens, match, a, b)
    if inline is not None:
        found = _js_writes(ctx, rel, tokens, *inline)
        if found:
            return _Writes("its code changes data (%s)" % found[0].what)
        return _js_unfollowed(ctx, rel, tokens, inline, depth, seen, framework=True)
    why = _js_unfollowed(ctx, rel, tokens, (a, b), depth, seen)
    if why:
        return why
    for k in range(a, b):       # { handle: recordVisit }.handle: each function it names may be the one given
        token = tokens[k]
        if token.kind != "name" or token.value in _JS_NOT_FUNCTIONS or (k > a and jslex.is_punct(
                tokens[k - 1], ".", "?.")) or (k + 1 < b and jslex.is_punct(tokens[k + 1], ":", "(")):
            continue
        binding = _js_binding(ctx, rel, token.value, k)
        if binding[0] in ("global", "value", "param", "framework", "memory") \
                and not _own_definitions(ctx, "js", rel, token.value):
            continue
        why = _js_ref_why(ctx, rel, token.value, depth, seen, at=k, middleware=middleware)
        if why:
            return why
    return None


_JS_NOT_FUNCTIONS = frozenset(("true", "false", "null", "undefined", "this", "new", "typeof", "void", "await",
                               "async", "function", "as", "satisfies", "in", "of", "instanceof", "delete", "yield",
                               "keyof", "const"))


def _js_elements(tokens, match, opener):
    """The (start, end) of each element of the list literal opening at tokens[opener]."""
    close = match[opener]
    found, start, k = [], opener + 1, opener + 1
    while k < close:
        if tokens[k].value in jslex.OPEN and k in match:
            k = match[k] + 1
            continue
        past = jslex.type_arguments_end(tokens, k, close) if jslex.is_punct(tokens[k], "<") else None
        if past is not None:
            k = past        # [model<A, B>("x"), y]: two elements
            continue
        if jslex.is_punct(tokens[k], ","):
            if k > start:
                found.append((start, k))
            start = k + 1
        k += 1
    if close > start:
        found.append((start, close))
    return found


def _js_arms(tokens, match, a, b):
    """The parts of a ternary (its condition and both arms) or of a && b, a || b, a ?? b at the top level of
    tokens[a:b], else []."""
    marks, k = [], a
    while k < b:
        if tokens[k].value in jslex.OPEN and k in match:
            k = match[k] + 1
            continue
        if jslex.is_punct(tokens[k], "?", ":", "&&", "||", "??"):
            marks.append(k)
        k += 1
    if not marks:
        return []
    bounds = [a] + [m + 1 for m in marks]
    ends = marks + [b]
    return [(s, e) for s, e in zip(bounds, ends) if e > s]


_JS_CAST_PUNCT = frozenset((".", "|", "&", "[", "]", "<", ">", ">>", ">>>", "=>", ","))


def _js_strip(tokens, match, a, b):
    """tokens[a:b] without what grouping and TypeScript add around a value: (x), x as T, x satisfies T, x! and <T>x."""
    while a < b:
        if jslex.is_punct(tokens[a], "(") and match.get(a) == b - 1:
            a, b = a + 1, b - 1
            continue
        if b - a > 1 and jslex.is_punct(tokens[b - 1], "!"):
            b -= 1
            continue
        cast = _js_cast_start(tokens, match, a, b)
        if cast is not None:
            b = cast
            continue
        if jslex.is_punct(tokens[a], "<"):
            close = _js_type_close(tokens, a, b)
            if close is not None and close + 1 < b:
                a = close + 1
                continue
        break
    return a, b


def _js_cast_start(tokens, match, a, b):
    """The index of the as (or satisfies) from which tokens[a:b] holds only a type (x as unknown as T), else None.
    One inside a bracket that opens the value is no cast of it: [auth as Handler, audit] is a list."""
    start = None
    k = match[a] + 1 if tokens[a].kind == "punct" and tokens[a].value in jslex.OPEN and a in match else a + 1
    while k < b:
        token = tokens[k]
        if token.kind == "punct" and token.value in jslex.OPEN and k in match:
            k = match[k] + 1
            continue
        if token.kind == "name" and token.value in ("as", "satisfies") and not jslex.is_punct(tokens[k - 1], ".",
                                                                                               "?."):
            start = k if start is None else start
        elif start is not None and not (token.kind in ("name", "str", "num")
                                        or (token.kind == "punct" and token.value in _JS_CAST_PUNCT)):
            start = None
        k += 1
    return start


def _js_type_close(tokens, a, b):
    """The index of the > that closes a type argument list opening at tokens[a] (<T>x), else None."""
    depth = 0
    for k in range(a, min(b, a + 40)):
        token = tokens[k]
        if jslex.is_punct(token, "<"):
            depth += 1
        elif token.kind == "punct" and token.value in (">", ">>", ">>>"):
            depth -= len(token.value)
            if depth <= 0:
                return k if depth == 0 else None
        elif not (token.kind in ("name", "str", "num") or (token.kind == "punct" and token.value in _JS_TYPE_PUNCT)):
            return None
    return None


def _js_alternatives(tokens, match, a, b):
    """The values tokens[a:b] may give, each without casts: both arms of a ternary, each side of || and ??, the right
    side of && (a left side that stops it gives no object); else [(a, b)]."""
    a, b = _js_strip(tokens, match, a, b)
    marks, k = [], a
    while k < b:
        token = tokens[k]
        if token.kind == "punct" and token.value in jslex.OPEN and k in match:
            k = match[k] + 1
            continue
        if token.kind == "punct" and token.value in ("?", ":", "||", "??", "&&"):
            marks.append(k)
        k += 1
    questions = [k for k in marks if tokens[k].value == "?"]
    if questions:
        nested, colon = 0, None
        for k in marks:
            if k <= questions[0] or tokens[k].value not in ("?", ":"):
                continue
            if tokens[k].value == "?":
                nested += 1
            elif nested:
                nested -= 1
            else:
                colon = k
                break
        if colon is None:
            return [(a, b)]
        return _js_alternatives(tokens, match, questions[0] + 1, colon) + _js_alternatives(tokens, match, colon + 1, b)
    sides = [k for k in marks if tokens[k].value in ("||", "??")]
    if sides:
        bounds = [a] + [k + 1 for k in sides]
        found = []
        for s, e in zip(bounds, sides + [b]):
            found += _js_alternatives(tokens, match, s, e) if e > s else []
        return found
    ands = [k for k in marks if tokens[k].value == "&&"]
    if ands and ands[-1] + 1 < b:
        return _js_alternatives(tokens, match, ands[-1] + 1, b)
    return [(a, b)]


def _js_global_member(ctx, member, depth):
    """What a member of the global object holds (globalThis.prisma): every value the project gives it (globalThis.x =
    ..., through any name for the global object). One the project never sets in any way it could (no x.member =
    through any receiver, no "member" as a string, no Object.assign, defineProperty or Reflect.set on the global
    object) is undefined, so in a ?? or || only the other side counts; one set in a way the analysis does not read
    may hold anything."""
    if depth >= 6:
        return ("unknown",)
    if _js_never_set(ctx, member):
        return ("undefined",)
    values = []
    for rel, j in _js_global_assignments(ctx).get(member, ()):
        tokens = ctx.tokens(rel)
        head = _js_binding(ctx, rel, tokens[j].value, j, depth + 1)
        if head[0] == "global" and head[1] in _JS_GLOBAL_OBJECTS:
            match = events.pairs(tokens)
            value = (j + 4, _js_value_end(tokens, match, j + 4, len(tokens)))
            values.append(_js_classify(ctx, rel, tokens, match, value, False, depth + 1, j + 4))
    return _js_union(values) if values else ("unknown",)


def _js_never_set(ctx, member):
    """True when nothing in the project's JavaScript could set the global object's member: no member = through any
    receiver, no string naming it, and no Object.assign, Object.defineProperty or Reflect.set at all."""
    assigned, named, wholesale, _bracketed, _through = _js_setters(ctx)
    return not wholesale and member not in assigned and member not in named


def _js_setters(ctx):
    """What the project's JavaScript may set on an object: (members set with .member = through any receiver, every
    string, whether Object.assign, Object.defineProperty or Reflect.set is called anywhere, members set with
    ["member"] =, members set through a receiver that is no plain name: (x as any).member =, a.b.member =)."""
    def build():
        assigned, named, wholesale, bracketed, through = set(), set(), False, set(), set()
        for rel in events.js_files(ctx):
            if events.is_test(rel) or events.is_tooling(rel):
                continue
            tokens = ctx.tokens(rel)
            for j in range(1, len(tokens) - 1):
                token = tokens[j]
                if token.kind == "str":
                    named.add(token.value)
                    if jslex.is_punct(tokens[j - 1], "[") and j + 2 < len(tokens) \
                            and jslex.is_punct(tokens[j + 1], "]") \
                            and jslex.is_punct(tokens[j + 2], "=", "??=", "||=", "&&="):
                        bracketed.add(token.value)
                elif token.kind == "name" and jslex.is_punct(tokens[j - 1], ".", "?.") \
                        and jslex.is_punct(tokens[j + 1], "=", "??=", "||=", "&&="):
                    assigned.add(token.value)
                    if j < 3 or tokens[j - 2].kind != "name" or jslex.is_punct(tokens[j - 3], ".", "?."):
                        through.add(token.value)
                elif token.kind == "name" and token.value in ("assign", "defineProperty", "defineProperties", "set") \
                        and jslex.is_punct(tokens[j - 1], ".") and tokens[j - 2].value in ("Object", "Reflect"):
                    wholesale = True
        return assigned, named, wholesale, bracketed, through
    return _cached(ctx, "js_global_setters", build)


def _js_global_assignments(ctx):
    """{member: [(file, index)]} for each NAME.member = ... (??=, ||=, &&= too) in the project's JavaScript, index the
    NAME's."""
    def build():
        found = {}
        for rel in events.js_files(ctx):
            if events.is_test(rel) or events.is_tooling(rel):
                continue
            tokens = ctx.tokens(rel)
            for j in range(len(tokens) - 4):
                if tokens[j].kind == "name" and jslex.is_punct(tokens[j + 1], ".") and tokens[j + 2].kind == "name" \
                        and jslex.is_punct(tokens[j + 3], "=", "??=", "||=", "&&=") \
                        and not (j and jslex.is_punct(tokens[j - 1], ".", "?.")):
                    found.setdefault(tokens[j + 2].value, []).append((rel, j))
        return found
    return _cached(ctx, "js_global_assignments", build)


def _js_inline_function(tokens, match, a, b):
    """The body range of a function written in tokens[a:b] ((req, res, next) => {...}, function (...) {...}), or
    None."""
    for k in range(a, b):
        if jslex.is_punct(tokens[k], "=>"):
            if k + 1 < b and jslex.is_punct(tokens[k + 1], "{") and (k + 1) in match:
                return k + 2, match[k + 1]
            return k + 1, b
        if tokens[k].value == "function":
            for j in range(k, b):
                if jslex.is_punct(tokens[j], "{") and j in match:
                    return j + 1, match[j]
        if not (tokens[k].kind == "name" or jslex.is_punct(tokens[k], "(", ")", ",", ":", "{", "}", "=")):
            return None
    return None


def _js_ref_why(ctx, rel, name, depth, seen, at=None, middleware=False, wrapper=False):
    """Why a function given whole (a callback, a middleware, a wrapper, a handler exported as a name) is not shown to
    only read, or None: the project's is followed; a known library call's counts by its effect; any other one is
    unresolved. name may be dotted (store.remove)."""
    parts = name.split(".")
    root, method = parts[0], parts[-1]
    binding = _js_binding(ctx, rel, root, at)
    given = "it is wrapped by %s" % name if wrapper else "it passes %s to be called" % name
    if len(parts) == 1:
        if _own_definitions(ctx, "js", rel, name):
            return _follow(ctx, "js", rel, name, depth, seen)
        exported = _js_imported_function(ctx, rel, name)
        if exported:
            return _follow(ctx, "js", rel, name, depth, seen, bodies=exported)
        alias = _js_alias(ctx, rel, name, at) if depth < 6 else None
        if alias is not None and alias != name:
            return _js_ref_why(ctx, rel, alias, depth + 1, seen, at=at, middleware=middleware, wrapper=wrapper)
        held = _js_declared_value(ctx, rel, name, at)
        if held is not None and jslex.is_punct(ctx.tokens(held[0])[held[1][0]], "["):
            file, (a, b) = held      # a list of functions written in place (const mw = [check, log])
            return _js_expression_why(ctx, file, ctx.tokens(file), a, b, depth, seen, middleware=middleware)
        if binding[0] == "module":
            bodies = [(binding[1], body) for body in _js_file_functions(ctx, binding[1]).get(name, ())]
            if bodies:
                return _follow(ctx, "js", rel, name, depth, seen, bodies=bodies)
        if binding[0] == "import":
            effect = _known(_JS_LIBRARIES, binding[1], binding[2])
            if effect in (READ, RUNS):
                return None
            if effect == WRITE:
                return _Writes("%s, a %s call that changes data" % (given, binding[1]))
            return "%s, imported from %s, whose code is not in the project" % (given, binding[1])
        if binding[0] == "client":
            return _js_made_why(ctx, rel, name, at, depth, seen)
        if binding[0] in ("param", "framework"):
            return None     # a function the caller gives: judged where it is given
        if binding[0] == "global" and name in ("fetch", "Request"):
            return "%s, so the method of the request it sends cannot be read" % given
        if binding[0] == "global" and name in _JS_GLOBALS:
            return None
        return "%s, which the project does not define (a value or a callback the analysis cannot follow)" % given
    found = _js_member_definitions(ctx, rel, binding, method)
    if found is not None:
        return _follow(ctx, "js", rel, name, depth, seen, bodies=found) if found else None
    module = binding[1] if binding[0] in ("import", "client") else None
    if module:
        effect = _known(_JS_LIBRARIES, module, method)
        if effect in (READ, RUNS):
            return None
        if effect == WRITE:
            return _Writes("%s, a %s call that changes data" % (given, module))
    if binding[0] == "global" and method in ("fetch", "Request") and binding[1] in _JS_GLOBAL_OBJECTS:
        return "%s, so the method of the request it sends cannot be read" % given
    if binding[0] == "global" and root in _JS_GLOBALS:
        return None
    return "%s, a method whose code the analysis cannot follow" % given


def _js_unfollowed(ctx, rel, tokens, span, depth, seen, keep=None, framework=False):
    """Why the code in tokens[span] (with its function's parameter defaults) is not shown to only read, or None: a
    _Writes for a data change. Each call is judged (f(...), a.b(...), new X(...), a tagged template tag`...`), a
    function passed whole to a call is judged as one (the project's followed, a package's known or unresolved), a
    member a getter of the project computes is followed, and a function the code is given (its parameters) is judged
    where it is given. framework: the function is a route handler or a middleware, whose parameters are the
    framework's request, response and next."""
    match = events.pairs(tokens)
    params = _js_params(tokens, match, span)
    scope = _JsScope(ctx, rel, tokens, match, span, framework)
    for k in range(params[0], params[1]) if params else ():
        if jslex.is_punct(tokens[k], "=") and k + 2 <= params[1] and tokens[k + 1].kind == "name" \
                and (k + 2 == params[1] or jslex.is_punct(tokens[k + 2], ",")):
            why = _js_ref_why(ctx, rel, tokens[k + 1].value, depth, seen, at=k + 1)  # fn = purge
            if why:
                return why
    for part in ([params] if params else []) + [span]:
        why = _js_calls_why(ctx, rel, tokens, match, part, depth, seen, keep, scope)
        if why:
            return why
    return None


class _JsScope:
    """The function being judged: its parameters (and those of the functions written inside it), so a call of one
    is known to be a function its caller gives, and whether they are the framework's (a handler's, a middleware's)."""

    def __init__(self, ctx, rel, tokens, match, span, framework):
        self.span, self.framework = span, framework
        self.params = _js_param_names(tokens, match, span)


def _js_calls_why(ctx, rel, tokens, match, span, depth, seen, keep, scope):
    start, end = span
    for k in range(max(start, 1), min(end, len(tokens))):
        token = tokens[k]
        if token.kind == "name" and _js_passed(tokens, k):
            if keep is not None and not keep(k):
                continue
            why = _js_passed_why(ctx, rel, tokens, match, k, depth, seen, scope)
            if why:
                return why
            continue
        if token.kind == "name" and k >= 2 and jslex.is_punct(tokens[k - 1], ".") and tokens[k - 2].kind == "name" \
                and not (k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], "(", "=")):
            why = _js_getter_why(ctx, rel, tokens, match, k, depth, seen)
            if why:
                return why
        if token.kind == "str" and _js_tag(ctx, rel, tokens, k):
            if keep is not None and not keep(k - 1):
                continue
            tag = tokens[k - 1].value
            if tag in _JS_SQL_TAGS:
                why = sql_reads(_js_template(tokens, match, k))
                if why:
                    return why
                continue
            if tag in _JS_TEXT_TAGS:
                continue
            return "it calls %s with a template, which the analysis does not follow" % tag
        if not jslex.is_punct(token, "("):
            continue
        callee = _js_callee(tokens, match, k)
        if callee is None:
            continue
        kind, name, at = callee
        if keep is not None and not keep(at):
            continue
        if kind == "dynamic":
            return "it calls %s, which the analysis cannot follow" % name
        if kind == "new":
            why = _js_new_why(ctx, rel, tokens, match, k, name, at)
        elif kind == "method":
            chain = _js_chain(tokens, match, at - 1)
            why = _js_method_why(ctx, rel, tokens, match, chain, name, k, depth, seen, scope)
        else:
            why = _js_name_call_why(ctx, rel, tokens, match, k, name, at, depth, seen, scope)
        if why:
            return why
    return None


def _js_passed_why(ctx, rel, tokens, match, k, depth, seen, scope):
    """A name passed whole to a call (items.map(save), Array.from(ids, f), new Promise(f)), which the callee may call:
    the project's function is followed, a package's is known or unresolved, a value is no function to judge."""
    name = tokens[k].value
    if name in scope.params:
        return None
    if _own_definitions(ctx, "js", rel, name):
        return _follow(ctx, "js", rel, name, depth, seen)
    binding = _js_binding(ctx, rel, name, k)
    if binding[0] == "import":
        effect = _known(_JS_LIBRARIES, binding[1], binding[2])
        if effect in (READ, RUNS):
            return None
        if effect == WRITE:
            return _Writes("it passes %s to be called, a %s call that changes data" % (name, binding[1]))
        return "it passes %s to be called, imported from %s, whose code is not in the project" % (name, binding[1])
    if binding[0] == "global" and binding[1] in ("fetch", "Request"):
        return "it passes %s to be called, so the method of the request it sends cannot be read" % name
    if binding[0] == "class" and _js_constructors(ctx, binding[1], name):
        paren = events.enclosing(tokens, match, k)
        callee = _js_callee(tokens, match, paren) if paren is not None and jslex.is_punct(tokens[paren], "(") \
            else None
        if callee is not None and not _own_definitions(ctx, "js", rel, callee[1]):
            return "it gives %s to %s, which may make one, and its constructor the analysis does not follow" % (
                name, callee[1])    # getRepository(User): a library given a class may make one
    return None


def _js_new_why(ctx, rel, tokens, match, k, name, at):
    if name == "Request":
        return _js_request_why(tokens, match, k)
    binding = _js_binding(ctx, rel, name, at)
    if binding[0] == "global" and name in _JS_GLOBALS:
        return None
    if binding[0] == "import":
        effect = _known(_JS_LIBRARIES, binding[1], binding[2])
        return None if effect in (READ, RUNS) else _judged(effect, "new " + name, binding[1])
    if _own_definitions(ctx, "js", rel, "constructor") and binding[0] in ("class", "module", "object"):
        return "it makes a new %s, whose constructor the analysis does not follow" % name
    if binding[0] == "class":
        return None if not _js_constructors(ctx, binding[1], name) else \
            "it makes a new %s, whose constructor the analysis does not follow" % name
    return "it makes a new %s, whose code the analysis does not follow" % name


def _js_constructors(ctx, rel, name):
    """True when the class `name` in rel has a constructor of its own."""
    tokens = ctx.tokens(rel)
    for i in range(len(tokens) - 2):
        if tokens[i].value == "class" and tokens[i + 1].value == name:
            j = i + 2
            while j < len(tokens) and not jslex.is_punct(tokens[j], "{"):
                if tokens[j].value == "extends":
                    return True     # its parent's constructor runs too
                j += 1
            end = jslex.matching(tokens, j) if j < len(tokens) else j
            return any(tokens[m].value == "constructor" for m in range(j, end))
    return False


def _js_name_call_why(ctx, rel, tokens, match, k, name, at, depth, seen, scope):
    """f(...): the project's function is followed; a function the code is given (a parameter) is judged where it is
    given; a known library call counts by its effect; fetch and axios by their method; anything else is unresolved."""
    if _own_definitions(ctx, "js", rel, name):
        return _follow(ctx, "js", rel, name, depth, seen)
    exported = _js_imported_function(ctx, rel, name) if name not in scope.params else []
    if exported:
        return _follow(ctx, "js", rel, name, depth, seen, bodies=exported)
    if name in scope.params:
        return None
    if name in ("fetch", "axios", "got", "ky"):
        binding = _js_binding(ctx, rel, name, at)
        if name == "fetch" or binding[0] == "import":
            return _js_fetch_why(tokens, match, k, name)
    if name == "require":
        return None
    alias = _js_alias(ctx, rel, name, at)
    if alias is not None:
        if alias == "fetch" or alias.split(".")[-1] == "fetch" and alias.split(".")[0] in _JS_GLOBAL_OBJECTS:
            return _js_fetch_why(tokens, match, k, "fetch")
        return _js_ref_why(ctx, rel, alias, depth, seen, at=at)
    binding = _js_binding(ctx, rel, name, at)
    if binding[0] == "global" and name in _JS_GLOBALS:
        return None
    if binding[0] == "import":
        effect = _known(_JS_LIBRARIES, binding[1], binding[2])
        if effect == SQL:
            return _js_sql_argument(ctx, rel, tokens, match, k, name)
        return _judged(effect, name, binding[1])
    if binding[0] == "client":
        made = _js_made_why(ctx, rel, name, at, depth, seen)
        if made and made.endswith(_MADE_UNREAD) and _known(_JS_LIBRARIES, binding[1], "()") == READ:
            return None     # a query builder the client gives (knex("users")), judged by its steps
        return made
    if binding[0] in ("param", "framework"):
        return None
    if binding[0] == "import-project":
        return "it calls %s, imported from %s, whose code is not in the project" % (name, binding[1])
    return "it calls %s, which the project does not define (a value or a callback the analysis cannot follow)" % name


def _js_sql_argument(ctx, rel, tokens, match, k, what):
    """The SQL a call runs, from its first argument: a string or a template, or a constant of the module holding one;
    else why it cannot be read."""
    if k + 1 >= len(tokens) or jslex.is_punct(tokens[k + 1], ")"):
        return None
    first = tokens[k + 1]
    if first.kind == "str":
        return sql_reads(_js_template(tokens, match, k + 1))
    if first.kind == "name" and k + 2 < len(tokens) and jslex.is_punct(tokens[k + 2], ")", ","):
        text = _js_constant_text(tokens, first.value)
        if text is not None:
            return sql_reads(text)
    return "it calls %s with SQL the analysis cannot read" % what


def _js_constant_text(tokens, name):
    """The text of `const NAME = "..."` (or a template) at the module's level, else None."""
    depth = 0
    for i, token in enumerate(tokens[:-3]):
        if token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            depth -= 1
        elif depth == 0 and token.value in ("const", "let", "var") and tokens[i + 1].value == name \
                and jslex.is_punct(tokens[i + 2], "=") and tokens[i + 3].kind == "str":
            return _js_template(tokens, events.pairs(tokens), i + 3)
    return None


def _js_request_method(tokens, match, a, b):
    """The method an options object in tokens[a:b] gives: "GET" when it names none, the method when it names one as
    a string, or None when it cannot be read (a variable, a spread, a getter or a method written in it, not an object
    literal). TypeScript's casts around it or its method are no part of it."""
    match = events.pairs(tokens)
    a, b = _js_strip(tokens, match, a, b)
    if b <= a or not jslex.is_punct(tokens[a], "{"):
        return None
    method = "GET"
    for s, e in _js_elements(tokens, match, a) if a in match else []:
        first = tokens[s]
        if first.value == "..." or jslex.is_punct(first, "["):
            return None         # a spread or a computed key: the method cannot be read
        if e - s > 1 and ((first.value in ("get", "set", "async") and not jslex.is_punct(tokens[s + 1], ":", "(", ","))
                          or (first.kind in ("name", "str") and jslex.is_punct(tokens[s + 1], "("))):
            return None         # a getter or a method written in the options: what it gives cannot be read
        if first.kind in ("name", "str") and first.value == "method":
            if e - s == 1:
                return None     # { method }: a variable
            vs, ve = _js_strip(tokens, match, s + 2, e) if jslex.is_punct(tokens[s + 1], ":") else (e, e)
            if ve - vs != 1 or tokens[vs].kind != "str" or _js_is_template(tokens, vs):
                return None
            method = tokens[vs].value.upper()      # a key named twice keeps the last
    return method


def _js_is_template(tokens, k):
    """True when the string at tokens[k] holds an interpolation (the lexer keeps a template's parts apart)."""
    return k + 1 < len(tokens) and tokens[k + 1].kind == "str"


def _js_method_judged(method, what):
    """None for a reading method, a _Writes for a writing one, why for one that cannot be read."""
    if method in ("GET", "HEAD", "OPTIONS"):
        return None
    if method is None:
        return "it calls %s with a method that cannot be read" % what
    return _Writes("it sends a %s request with %s" % (method, what))


def _js_request_why(tokens, match, k):
    """For new Request(url, init) whose argument list opens at tokens[k]."""
    args = _js_args(tokens, k)
    return _js_method_judged(_js_request_method(tokens, match, *args[1]) if len(args) > 1 else "GET", "a Request")


def _js_fetch_why(tokens, match, k, name):
    """fetch(url), fetch(url, init), fetch(new Request(url, init)), axios(config): None when the method is GET, HEAD
    or OPTIONS (or not given), a _Writes when it names another, why when it cannot be read."""
    args = _js_args(tokens, k)
    if not args:
        return None
    if any(tokens[s].value == "..." for s, _e in args):
        return "it calls %s with arguments spread from a list, so its method cannot be read" % name
    if name == "axios" and len(args) == 1:
        a, b = args[0]
        if jslex.is_punct(tokens[a], "{"):
            return _js_method_judged(_js_request_method(tokens, match, a, b), name)
        return None
    a, b = args[0]
    if tokens[a].value == "new" and a + 1 < b and tokens[a + 1].value == "Request":
        return None     # the Request's own options are judged where it is made
    if len(args) == 1:
        return None
    return _js_method_judged(_js_request_method(tokens, match, *args[1]), name)


def _js_root_index(tokens, match, dot):
    """The index of the name a member chain ending at the dot at tokens[dot] starts with, or None."""
    j = dot - 1
    while j >= 0:
        token = tokens[j]
        if jslex.is_punct(token, "!") and j >= 1 and (tokens[j - 1].kind == "name"
                                                       or jslex.is_punct(tokens[j - 1], ")", "]")):
            j -= 1      # prisma!.user: a non-null assertion, a cast
            continue
        if token.kind == "punct" and token.value in (">", ">>", ">>>") and j + 1 < len(tokens) \
                and jslex.is_punct(tokens[j + 1], "(") and _js_generic_open(tokens, j) is not None:
            j = _js_generic_open(tokens, j)     # knex<User>("users"): the call's type arguments
            continue
        if jslex.is_punct(token, ")", "]") and j in match:
            j = match[j] - 1
            continue
        if token.kind != "name":
            return None
        if j >= 1 and jslex.is_punct(tokens[j - 1], ".", "?."):
            j -= 2
            continue
        return j
    return None


def _js_shape_reads(ctx, chain, name):
    """True for a method of a known read-only builder, told by the chain it ends (its API's shape, not a name):
    Supabase's reading steps on a chain that names a table, a database function, auth or storage; a select builder
    (select(...).from(...), Drizzle's and Knex's); a Prisma read on a model of prisma/schema.prisma."""
    lowered = [part.lower() for part in chain]
    if (set(chain) & _SUPABASE_MARKS or name in _SUPABASE_MARKS) and name in _SUPABASE_READS:
        return True
    if name in _SUPABASE_AUTH_READS and "auth" in lowered[1:]:
        return True
    if name in _STORAGE_READS and "storage" in lowered[1:]:
        return True
    if name in _SELECT_BUILDER and any(part in ("select", "selectDistinct", "selectDistinctOn") for part in chain[1:]):
        return True
    if name in ("select", "selectDistinct", "selectDistinctOn") and len(chain) == 1:
        return True     # db.select(): the builder starts
    if name in _ORM_READS and len(chain) >= 2 and ("prisma:" + chain[-1]) in tables(ctx):
        return True
    return False


def _js_method_why(ctx, rel, tokens, match, chain, name, k, depth, seen, scope, binding=None):
    """Why the method call at tokens[k] (its argument list) is not shown to only read, or None. In order: SQL it runs
    (sql_reads); a method of the project's object or module (followed); what a library's object was made with (the
    functions given to the calls that made it, Prisma's $extends hooks); a known read-only builder's step
    (_js_shape_reads); then by what its receiver is: the runtime's own objects, a known library's object (its known
    calls), in-memory state (any method of a Map, a Set, an array or an object kept at the module's level), a value
    of the route's own (the methods of built-in values), the framework's request and response; else unresolved. A
    receiver that may hold more than one thing (a ?? b, a let given another value) is judged as each, the worse
    deciding."""
    root_at = _js_root_index(tokens, match, k - 2)
    root = tokens[root_at].value if root_at is not None else ""
    if binding is None:
        binding = _js_binding(ctx, rel, root, root_at) if root else ("value",)
    if binding[0] == "union":
        return _worse([_js_method_why(ctx, rel, tokens, match, chain, name, k, depth, seen, scope, binding=member)
                       for member in binding[1]])
    what = ".".join(chain[-3:] + [name])
    module = binding[1] if binding[0] in ("import", "client") else None
    if name in _JS_SQL_METHODS and (k + 1) < len(tokens) and not jslex.is_punct(tokens[k + 1], ")"):
        if tokens[k + 1].kind == "str" or tokens[k + 1].kind == "name" and _js_constant_text(
                tokens, tokens[k + 1].value) is not None:
            return _js_sql_argument(ctx, rel, tokens, match, k, what)
        if name.startswith(("$queryRaw", "$executeRaw")) or name in ("query", "unsafe"):
            return "it calls %s with SQL the analysis cannot read" % what
    if name == "rpc":
        return None     # writes() reads the database function's body: one that may write is a write already
    if name in ("call", "apply", "bind") and chain:
        if root_at is not None and _js_only_member(tokens, root_at, k - 2):
            return _js_ref_why(ctx, rel, ".".join(chain), depth, seen, at=root_at)
        return "it calls %s on a function a call gave, which the analysis cannot follow" % name
    if binding[0] == "global" and binding[1] in _JS_GLOBAL_OBJECTS:
        if len(chain) == 1:
            if name in ("fetch", "Request"):
                return _js_fetch_why(tokens, match, k, "fetch") if name == "fetch" else \
                    _js_request_why(tokens, match, k)
            return None if name in _JS_GLOBALS else "it calls %s.%s, which is not known to only read" % (root, name)
        if chain[1] not in _JS_GLOBALS:
            return "it calls %s, which is not known to only read" % what
    found = _js_member_definitions(ctx, rel, binding, name) if len(chain) == 1 else None
    if found:
        return _follow(ctx, "js", rel, name, depth, seen, bodies=found)
    if binding[0] == "client" and module not in _JS_FACTORIES and root and not (
            name in _JS_MEMORY_METHODS and _known(_JS_LIBRARIES, module, name) is None
            and _library(_JS_LIBRARIES, module) is not None):
        made = _js_made_why(ctx, rel, root, root_at, depth, seen, name)
        if made and not made.endswith(_MADE_UNREAD):
            return made     # a function it was made with may run (z.object().transform(f), $extends hooks)
    if _js_shape_reads(ctx, chain, name):
        return None
    if binding[0] == "global":
        if root == "process":
            return None if name in _JS_PROCESS_READS else "it calls %s, which is not known to only read" % what
        return None
    if module:
        effect = _known(_JS_LIBRARIES, module, name)
        if name == "aggregate" and module in ("mongoose", "mongodb"):
            pipeline = _js_pipeline_why(ctx, rel, tokens, match, k)
            if pipeline:
                return pipeline
        if effect == SQL:
            if "prepare" in chain[1:]:
                return None     # a prepared statement's SQL is judged where it is prepared
            return _js_sql_argument(ctx, rel, tokens, match, k, what)
        if effect is None and module in ("stripe",) and name.startswith(_STRIPE_READ_PREFIXES) \
                and not set(events.words(name)) & _WRITE_WORDS:
            return None
        if effect is None and module in ("axios", "got", "ky") and name in ("get", "head", "options"):
            return None
        if effect is None and binding[0] == "client" and _library(_JS_LIBRARIES, module) is not None \
                and name in _JS_MEMORY_METHODS:
            return None     # a value a known library's call gave (a body, a row): its built-in methods
        if effect == READ and module == "typeorm" and name in ("find", "findOne", "findBy", "count") \
                and _js_typeorm_listeners(ctx):
            return "it calls %s, and an entity listener of the project (afterLoad) runs on what it loads" % what
        return None if effect in (READ, RUNS) else _judged(effect, what, module, method=True)
    if binding[0] == "memory":
        return None if name in _JS_STATE_METHODS else "it calls %s, a method not known to only read" % what
    if binding[0] in ("value", "param", "framework"):
        if name in _JS_MEMORY_METHODS or binding[0] == "framework" or (
                binding[0] == "param" and name in _JS_ANSWER_METHODS) or (
                binding[0] == "value" and name in _JS_STATE_METHODS):
            return None
        return "it calls %s, a method not known to only read" % what
    if binding[0] in ("module", "object", "class"):
        return "it calls %s, a method the project's %s does not define" % (what, root)
    if binding[0] == "import-project":
        return "it calls %s, a method of an object imported from %s, whose code is not in the project" % (
            what, binding[1])
    return "it calls %s, a method of %s, which the analysis cannot place" % (what, root or "a value")


def _js_pipeline_why(ctx, rel, tokens, match, k):
    """An aggregate pipeline given at the argument list opening at tokens[k]: one with a $out or $merge stage writes
    a collection; one the analysis cannot read whole (a stage held in a name, a spread, a pipeline from a call) is
    unresolved; none given (the builder: its .out() and .merge() are calls judged as such) reads."""
    args = _js_args(tokens, k)
    if not args:
        return None
    file, (a, b) = rel, _js_strip(tokens, match, *args[0])
    those, pairs = tokens, match
    if b - a == 1 and tokens[a].kind == "name":
        held = _js_declared_value(ctx, rel, tokens[a].value, a)
        if held is not None:
            file, (a, b) = held
            those = ctx.tokens(file)
            pairs = events.pairs(those)
            a, b = _js_strip(those, pairs, a, b)
    if not (a < b and jslex.is_punct(those[a], "[") and pairs.get(a) == b - 1):
        return "it runs an aggregate pipeline the analysis cannot read whole"
    for s, e in _js_elements(those, pairs, a):
        s, e = _js_strip(those, pairs, s, e)
        if not (s < e and jslex.is_punct(those[s], "{") and pairs.get(s) == e - 1):
            return "it runs an aggregate pipeline the analysis cannot read whole"
        if any(those[j].value in ("$out", "$merge") for j in range(s, e) if those[j].kind in ("name", "str")):
            return _Writes("it runs an aggregate pipeline with a $out or $merge stage, which writes a collection")
        if any(those[j].value == "..." for j in range(s, e)):
            return "it runs an aggregate pipeline the analysis cannot read whole"
    return None


def _js_typeorm_listeners(ctx):
    """True when the project has TypeORM code that runs when an entity is loaded (@AfterLoad, a subscriber's
    afterLoad): a repository's read may then run it."""
    def build():
        return any(token.kind == "name" and token.value in ("AfterLoad", "afterLoad")
                   for rel in events.js_files(ctx) for token in ctx.tokens(rel))
    return _cached(ctx, "js_typeorm_listeners", build)


def _js_getter_why(ctx, rel, tokens, match, k, depth, seen):
    """A member read (stats.hits) that a getter of the project's object computes (get hits() {...}): followed. A
    getter of an object the analysis cannot place is not seen (see references/probes.md)."""
    root_at = _js_root_index(tokens, match, k - 1)
    if root_at is None or root_at != k - 2:
        return None
    binding = _js_binding(ctx, rel, tokens[root_at].value, root_at)
    if binding[0] not in ("module", "object", "class", "memory"):
        return None
    where = binding[1] if binding[0] != "memory" else rel
    getters = _js_getters(ctx, where).get(tokens[k].value)
    if not getters:
        return None
    return _follow(ctx, "js", rel, "%s.%s" % (tokens[root_at].value, tokens[k].value), depth, seen,
                   bodies=[(where, body) for body in getters])


def _js_getters(ctx, rel):
    """{name: [body]} for the getters a file defines (get name() {...})."""
    def build():
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
        found = {}
        for i in range(len(tokens) - 3):
            if tokens[i].value == "get" and tokens[i + 1].kind == "name" and jslex.is_punct(tokens[i + 2], "(") \
                    and (i + 2) in match:
                close = match[i + 2]
                if close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], "{") and (close + 1) in match:
                    found.setdefault(tokens[i + 1].value, []).append((close + 2, match[close + 1]))
        return found
    return _cached(ctx, ("js_getters", rel), build)


def _js_file_functions(ctx, rel):
    """{name: [body]} for a file's functions, with those it exports as exports.name = function (...) {...} or
    module.exports.name = (...) => {...}."""
    def build():
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
        found = {name: list(bodies) for name, bodies in events.js_functions(tokens).items()}
        for i in range(len(tokens) - 4):
            if tokens[i].value in ("exports",) and jslex.is_punct(tokens[i + 1], ".") \
                    and tokens[i + 2].kind == "name" and jslex.is_punct(tokens[i + 3], "="):
                end = i + 4
                while end < len(tokens) and not jslex.is_punct(tokens[end], ";") and tokens[end].line <= \
                        tokens[i].line + 200:
                    if tokens[end].value in jslex.OPEN and end in match:
                        end = match[end] + 1
                        break
                    end += 1
                body = _js_inline_function(tokens, match, i + 4, min(end + 1, len(tokens)))
                if body:
                    found.setdefault(tokens[i + 2].value, []).append(body)
        return found
    return _cached(ctx, ("js_file_functions", rel), build)


def _js_member_definitions(ctx, rel, binding, name):
    """[(file, body)] of the functions called `name` that a member call reaches on a binding of the project: a module
    (import * as visits), an object or a class instance it defines (import { visits }, a module-level object
    literal). [] when the binding is the project's but defines no such function, None when it is not the project's.
    Another module's member is the function it exports under that name, as the module system resolves it."""
    if binding[0] not in ("module", "object", "class"):
        return None
    other = binding[1]
    if binding[0] == "module" and other != rel:
        return _js_export_bodies(ctx, _js_resolve_export(ctx, other, name))
    if binding[0] == "object" and len(binding) > 2:
        tokens = ctx.tokens(other)
        members = _js_object_members(tokens, events.pairs(tokens), binding[2][0])
        if "..." in members or _js_member_may_be_set(ctx, other, binding[2], name):
            return None     # { view, ...h }, api.view = writer: what the member holds cannot be told
        entry = members.get(name)
        if entry is not None and entry[0] == "body":
            return [(other, entry[1])]
        if entry is not None and entry[0] == "name":
            return _own_definitions(ctx, "js", other, entry[1])
        return []       # a member the object does not have
    own = [(other, body) for body in _js_file_functions(ctx, other).get(name, ())]
    if own or binding[0] != "class":
        return own
    # a method the class inherits: one of a class it extends that its file imports from the project
    return [(base, body) for base in _js_base_files(ctx, other) for body in _js_file_functions(ctx, base).get(name, ())]


def _js_base_files(ctx, rel):
    """The project files that define the classes rel's classes extend, when rel imports them (class
    SlackOAuthProvider extends OAuthProvider, with OAuthProvider from "../oauth-provider")."""
    tokens = ctx.tokens(rel)
    imports = _js_imports(ctx, rel)
    found = []
    for k in range(1, len(tokens) - 1):
        if tokens[k].value == "extends" and tokens[k].kind == "name" and tokens[k + 1].kind == "name" \
                and tokens[k + 1].value in imports:
            target = events.js_module_file(ctx, rel, imports[tokens[k + 1].value][0])
            if target is not None and target != rel and target not in found:
                found.append(target)
    return found


def _js_member_may_be_set(ctx, rel, span, member):
    """True when something in the project may set an object literal's member after it is made: x.member = ... where x
    may be that object (or a receiver the analysis cannot place), x["member"] = ..., or Object.assign,
    Object.defineProperty or Reflect.set anywhere."""
    _assigned, _named, wholesale, bracketed, through = _js_setters(ctx)
    if wholesale or member in bracketed or member in through:
        return True
    for other, j in _js_global_assignments(ctx).get(member, ()):
        receiver = _js_binding(ctx, other, ctx.tokens(other)[j].value, j)
        members = receiver[1] if receiver[0] == "union" else (receiver,)
        if any(item[:3] == ("object", rel, span) or item[0] in ("param", "unknown", "cycle", "import-project")
               for item in members):
            return True
    return False


def _js_object_members(tokens, match, opener):
    """{key: entry} for an object literal opening at tokens[opener]: ("body", span) for a function written in it
    (key() {...}, key: () => {...}), ("name", name) for one it names (key, key: name), ("value",) for any other;
    "..." when it spreads another object."""
    found = {}
    for s, e in _js_elements(tokens, match, opener) if opener in match else []:
        first = tokens[s]
        if first.value == "...":
            found["..."] = ("value",)
            continue
        k = s
        while k < e and tokens[k].value in ("async", "get", "set", "*") and k + 1 < e \
                and not jslex.is_punct(tokens[k + 1], ":", ",", "("):
            k += 1
        key = tokens[k].value if tokens[k].kind in ("name", "str", "num") else None
        if key is None:
            continue
        if e - k == 1:
            found[key] = ("name", key)          # { view }
        elif jslex.is_punct(tokens[k + 1], ":"):
            vs, ve = _js_strip(tokens, match, k + 2, e)
            inline = _js_inline_function(tokens, match, vs, ve)
            if inline is not None:
                found[key] = ("body", inline)
            elif ve - vs == 1 and tokens[vs].kind == "name":
                found[key] = ("name", tokens[vs].value)
            else:
                found[key] = ("value",)
        elif jslex.is_punct(tokens[k + 1], "(") and jslex.is_punct(tokens[e - 1], "}") and (e - 1) in match:
            found[key] = ("body", (match[e - 1] + 1, e - 1))     # key(...) {...}, a return type between
    return found


# What a JavaScript name is, where it is used: ("param",) a parameter of the function it is in; ("framework",) a route
# handler's or a middleware's request, response or next; ("value",) a local value (a literal, an awaited result, a
# computation); ("memory",) state kept at the module's level (a Map, a Set, an array, an object literal);
# ("object", file) an object literal of the project, ("class", file) a class of the project or an instance of one,
# ("module", file) a module of the project (import * as m); ("import", module, name) a name a package exports;
# ("client", module) an object a package's call gives (new Database(), admin.database().ref(...)); ("import-project",
# module) a name imported from a path of the project that is not found; ("global", name); ("unknown",).

def _js_spans(ctx, rel):
    """[(name, (start, end), kind)] for the functions of a file: kind "named" (a function, method or const of the
    project, with its name), "handler" (a route handler's body) or "inline" (an arrow function or function
    expression with no name, such as a callback)."""
    def build():
        from . import handlers
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
        spans = [(name, tuple(body), "named") for name, bodies in events.js_functions(tokens).items()
                 for body in bodies]
        known = {body for _name, body, _kind in spans}
        for h in handlers.handlers(ctx):
            if h.source == rel and h.language == "js" and tuple(h.body) not in known:
                spans.append((None, tuple(h.body), "handler"))
                known.add(tuple(h.body))
        for k in range(len(tokens) - 1):
            opener = None
            if jslex.is_punct(tokens[k], "=>") and jslex.is_punct(tokens[k + 1], "{"):
                opener = k + 1
            elif tokens[k].value == "function" and jslex.is_punct(tokens[k + 1], "(") and (k + 1) in match:
                after = match[k + 1] + 1
                opener = after if after < len(tokens) and jslex.is_punct(tokens[after], "{") else None
            if opener is not None and opener in match and (opener + 1, match[opener]) not in known:
                spans.append((None, (opener + 1, match[opener]), "inline"))
        return spans
    return _cached(ctx, ("js_spans", rel), build)


def _js_enclosing(ctx, rel, site):
    """[(name, span, kind)] of the functions holding tokens[site], innermost first."""
    inside = [item for item in _js_spans(ctx, rel) if item[1][0] <= site < item[1][1]]
    return sorted(inside, key=lambda item: item[1][1] - item[1][0])


def _js_imports(ctx, rel):
    """{local name: (module, original name)} for every import and require of a file (type-only imports aside):
    import x from "m" -> "default", import * as x -> "*", import { a as x } -> "a", const x = require("m") -> "*",
    const { a: x } = require("m") -> "a"."""
    def build():
        from . import handlers
        tokens = ctx.tokens(rel)
        found = {}
        for module in handlers.js_modules(tokens):
            for local, original in jslex.imports_from(tokens, module).items():
                found.setdefault(local, (module, original))
        return found
    return _cached(ctx, ("js_imports", rel), build)


def _js_project_file(ctx, rel, module):
    """The project file an import names (relative, an alias such as "@/lib/x", or a workspace package of the project
    such as "@acme/db"), else None."""
    from . import handlers
    return handlers.resolve_module(ctx, rel, module) or _aliased(ctx, module, rel) or _workspace_file(ctx, module)


def _js_binding(ctx, rel, name, at, depth=0):
    """What `name` is where tokens[at] of rel uses it (at None: at the module's level). Each is worked out once, from
    its own declaration (a name met again while it is being worked out, a cycle, is a value)."""
    key = ("js_binding", rel, name, _js_scope_key(ctx, rel, at))
    return _bound(ctx, key, lambda: _js_bind(ctx, rel, name, at, 0), cycle=("cycle",))


def _bound(ctx, key, build, cycle=("value",)):
    """_cached, for a name's binding: one still being worked out (a cycle) is `cycle`, and is not kept. For JavaScript
    it is ("cycle",): a value that is the name itself again (globalThis.prisma = prisma) adds nothing to it."""
    store = _CACHE.setdefault(ctx, {})
    if key in store:
        return store[key]
    working = store.setdefault("binding_open", set())
    if key in working:
        return cycle
    working.add(key)
    try:
        store[key] = build()
    finally:
        working.discard(key)
    return store[key]


def _js_scope_key(ctx, rel, at):
    if at is None:
        return None
    inside = _js_enclosing(ctx, rel, at)
    return inside[0][1] if inside else None


def _js_bind(ctx, rel, name, at, depth):
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    if at is not None:
        for _fname, span, kind in _js_enclosing(ctx, rel, at):
            if name in _js_own_params(tokens, match, span):
                return ("framework",) if kind == "handler" or span in _js_framework_spans(ctx, rel) else ("param",)
            if name in _js_param_names(tokens, match, span):
                return ("param",)       # a parameter of a function written inside this one
            declared = _js_declaration(tokens, match, span, name)
            if declared is not None:
                if _js_required(tokens, declared) and name in _js_imports(ctx, rel):
                    return _js_import_binding(ctx, rel, name, depth)
                given = _js_destructured_global(ctx, rel, tokens, match, declared, name, at) \
                    or _js_classify(ctx, rel, tokens, match, declared, True, depth, at)
                return _js_reassigned(ctx, rel, tokens, match, span, name, given, True, depth)
    declared = _js_declaration(tokens, match, (0, len(tokens)), name, top=True)
    if declared is not None and not (_js_required(tokens, declared) and name in _js_imports(ctx, rel)):
        given = _js_destructured_global(ctx, rel, tokens, match, declared, name, None) \
            or _js_classify(ctx, rel, tokens, match, declared, False, depth)
        return _js_reassigned(ctx, rel, tokens, match, (0, len(tokens)), name, given, False, depth)
    if name in _js_imports(ctx, rel):
        return _js_import_binding(ctx, rel, name, depth)
    if _js_class_defined(ctx, rel, name):
        return ("class", rel)
    if name in _JS_GLOBALS or name in ("process", "window", "document", "self", "global"):
        return ("global", name)
    if name in events.js_functions(tokens):
        return ("module", rel)      # a function of this file
    return ("unknown",)


def _js_import_binding(ctx, rel, name, depth):
    """What an imported (or required) name is: the binding its module exports under that name, as the module system
    resolves it; a whole module; a package's name; or a path of the project that is not found."""
    module, original = _js_imports(ctx, rel)[name]
    target = _js_project_file(ctx, rel, module)
    if target is not None:
        whole = _js_exports(ctx, target).get("whole") if original == "*" and target != rel else None
        if whole is not None and depth < 4:
            return _js_export_binding(ctx, _js_resolve_entry(ctx, target, whole, depth), depth)
        if original in ("*",) or depth >= 4 or target == rel:
            return ("module", target)
        return _js_export_binding(ctx, _js_resolve_export(ctx, target, original), depth)
    if module.startswith(("@/", "~/", ".")):
        return ("import-project", module)
    return ("import", module, original)


def _js_required(tokens, declared):
    """True when a declaration's value is require("module") alone (const x = require("m"), const { a } = ...)."""
    a, b = declared
    return b - a == 4 and tokens[a].value == "require" and jslex.is_punct(tokens[a + 1], "(") \
        and tokens[a + 2].kind == "str" and jslex.is_punct(tokens[a + 3], ")")


def _js_destructured_global(ctx, rel, tokens, match, declared, name, at):
    """For a name destructured from the global object (const { fetch: f } = globalThis): the member it takes, else
    None."""
    pattern = _js_pattern(tokens, match, declared[0])
    a, b = _js_strip(tokens, match, *declared)
    if pattern is None or b - a != 1 or tokens[a].kind != "name":
        return None
    head = _js_binding(ctx, rel, tokens[a].value, at)
    if head[0] != "global" or head[1] not in _JS_GLOBAL_OBJECTS:
        return None
    key = _js_destructured_key(tokens, match, pattern, name)
    if key is None:
        return ("unknown",)
    return ("global", key) if key in _JS_GLOBALS else _js_global_member(ctx, key, 1)


def _js_reassigned(ctx, rel, tokens, match, span, name, given, local, depth):
    """What a let or var name holds, judged by every value it is given in its scope (name = ..., name ??= ...): all of
    them, the worse deciding where it is used (_js_union). A const, or a name given no other value, is its
    declaration's value."""
    if _js_declaration_keyword(tokens, match, span, name, top=not local) == "const":
        return given
    values = _js_assignments(ctx, rel, tokens, match, span, name)
    if not values:
        return given
    members = [given] + [_js_classify(ctx, rel, tokens, match, value, local, depth + 1, value[0]) for value in values]
    spans = [_js_declaration(tokens, match, span, name, top=not local)] + values
    kept = [member for member, value in zip(members, spans) if value is None or not _js_nothing(tokens, match, *value)]
    return _js_union(kept or members)


def _js_assignments(ctx, rel, tokens, match, span, name):
    """The (start, end) of each value `name = ...` (or ??=, ||=, &&=) gives the name declared in span, outside the
    functions inside it that declare a name of their own so called."""
    found = []
    start, end = span
    for j in range(max(start, 1), min(end, len(tokens)) - 1):
        token = tokens[j]
        if token.kind != "name" or token.value != name or not jslex.is_punct(tokens[j + 1], "=", "??=", "||=", "&&="):
            continue
        before = tokens[j - 1]
        if jslex.is_punct(before, ".", "?.", "(", ",", "{") or before.value in ("const", "let", "var"):
            continue        # a member, a parameter's default, a key or a declaration
        shadowed = any(inner != span and start <= inner[0] and (
            name in _js_own_params(tokens, match, inner) or _js_declaration(tokens, match, inner, name) is not None)
            for _fname, inner, _kind in _js_enclosing(ctx, rel, j))
        if not shadowed:
            found.append((j + 2, _js_value_end(tokens, match, j + 2, end)))
    return found


def _js_args(tokens, open_index):
    """The arguments of the call whose '(' is at tokens[open_index], a TypeScript type argument list stepped over
    whole: f(model<A, B>("x"), y) has two."""
    return jslex.split_args(tokens, open_index, types=True)


def _js_value_end(tokens, match, start, limit):
    """The end of the value an assignment gives, from tokens[start]: a ;, the end of what holds it, or a new line that
    starts a statement."""
    k = start
    while k < min(limit, len(tokens)):
        token = tokens[k]
        past = jslex.type_arguments_end(tokens, k, limit) if jslex.is_punct(token, "<") else None
        if past is not None:
            k = past        # model<IUser, UserModel>(...): no value's end
            continue
        if jslex.is_punct(token, ";", ",") or (token.kind == "punct" and token.value in jslex.CLOSE):
            return k
        if k > start and token.line > tokens[k - 1].line and token.kind == "name" \
                and token.value in _JS_STATEMENT_WORDS:
            return k
        k = match[k] + 1 if token.kind == "punct" and token.value in jslex.OPEN and k in match else k + 1
    return k


_JS_STATEMENT_WORDS = frozenset(("const", "let", "var", "export", "function", "if", "for", "while", "return",
                                 "switch", "try", "throw", "class", "import", "do"))


def _js_declaration_keyword(tokens, match, span, name, top=False):
    """const, let or var: the keyword of the declaration _js_declaration finds, else None."""
    declared = _js_declaration(tokens, match, span, name, top)
    if declared is None:
        return None
    for j in range(declared[0] - 1, max(span[0], declared[0] - 200) - 1, -1):
        if tokens[j].value in ("const", "let", "var") and tokens[j].kind == "name":
            return tokens[j].value
    return None


def _js_union(members):
    """What a name may hold when it may hold any of members: the one they all are, else ("union", members), each judged
    where it is used and the worse deciding. A cycle (the name's own value again) adds nothing, nor does a member of
    the global object the project never sets (undefined) beside another."""
    flat = []
    for member in members:
        for item in (member[1] if member[0] == "union" else (member,)):
            if item[0] not in ("cycle", "undefined") and item not in flat:
                flat.append(item)
    if not flat:
        return ("undefined",) if any(member[0] == "undefined" for member in members) else ("cycle",)
    return flat[0] if len(flat) == 1 else ("union", tuple(flat))


def _js_nothing(tokens, match, a, b):
    """True when tokens[a:b] is a literal no method can change data through: null, undefined, a boolean, a number or
    a plain string."""
    a, b = _js_strip(tokens, match, a, b)
    return b - a == 1 and (tokens[a].value in ("null", "undefined", "true", "false") or tokens[a].kind in (
        "str", "num"))


def _js_declared_value(ctx, rel, name, at):
    """(file, (start, end)) of the value a name is declared with where tokens[at] uses it, else None. A name imported
    from the project is its export's value, as the module system resolves it."""
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    if at is not None:
        for _fname, span, _kind in _js_enclosing(ctx, rel, at):
            declared = _js_declaration(tokens, match, span, name)
            if declared is not None:
                return rel, declared
    declared = _js_declaration(tokens, match, (0, len(tokens)), name, top=True)
    if declared is not None and not (_js_required(tokens, declared) and name in _js_imports(ctx, rel)):
        return rel, declared
    imported = _js_imports(ctx, rel).get(name)
    target = _js_project_file(ctx, rel, imported[0]) if imported is not None else None
    if target is None or target == rel:
        return None
    whole = _js_exports(ctx, target).get("whole") if imported[1] == "*" else None
    if imported[1] == "*" and whole is None:
        return None
    resolved = _js_resolve_entry(ctx, target, whole, 0) if whole is not None else _js_resolve_export(
        ctx, target, imported[1])
    if resolved is None:
        return None
    if resolved[0] == "span":
        return resolved[1], resolved[2]
    if resolved[0] == "local" and resolved[1] != rel:
        return _js_declared_value(ctx, resolved[1], resolved[2], None)
    return None


def _js_made_why(ctx, rel, name, at, depth, seen, member=None):
    """For a call of a name holding what a library's call made (const run = promisify(exec); const load =
    cache(async (id) => {...})): judged by what it runs, the functions that call was given (the receiver of
    f.bind(...)), else unresolved. A factory's product (cors(), rateLimit({...})) counts as its module's effect. A
    client extended with Prisma's $extends(...) is judged by its hooks (_js_extends_why), and one made from another
    of the project's (const db = base.$extends(...)) by what that one was made with too. A name imported from the
    project is judged where its module declares it."""
    found = _js_declared_value(ctx, rel, name, at)
    if found is None:
        return "it calls %s, %s" % (name, _MADE_UNREAD)
    file, (a, b) = found
    tokens = ctx.tokens(file)
    match = events.pairs(tokens)
    a, b = _js_strip(tokens, match, a, b)
    while a < b and tokens[a].value in ("await", "new"):
        a += 1
    head = tokens[a].value if a < b else ""
    binding = _js_binding(ctx, file, head, a) if head else ("unknown",)
    if binding[0] in ("import", "client") and _library(_JS_LIBRARIES, binding[1]) is not None \
            and binding[1] in _JS_FACTORIES:
        return None
    if binding[0] in ("import", "client") and _library(_JS_LIBRARIES, binding[1]) is None:
        return "it calls %s, which %s made, whose code is not in the project" % (name, binding[1])
    parens = [k for k in range(a, b) if jslex.is_punct(tokens[k], "(") and k in match and k
              and _js_call_name(tokens, k) is not None]
    judged = []
    client = _js_root_declaration(ctx, rel, name, at)
    if client is not None:
        own = _js_binding(ctx, rel, name, at)
        prisma = ("client", "@prisma/client") in (own[1] if own[0] == "union" else (own,))
        middleware = _js_middleware_why(ctx, client, depth, seen, prisma)
        if middleware:
            judged.append(middleware)       # a client none is given to is judged by what made it, as before
    if binding[0] == "client" and head != name and depth < SAFETY_DEPTH and tokens[a].kind == "name" \
            and _js_declared_value(ctx, file, head, a) is not None:
        inner = _js_made_why(ctx, file, head, a, depth + 1, seen, member)
        if inner and not inner.endswith(_MADE_UNREAD):
            judged.append(inner)
    if not parens:
        return judged[0] if judged else "it calls %s, %s" % (name, _MADE_UNREAD)
    paren = parens[0]
    called = _js_call_name(tokens, paren)
    if called >= 1 and tokens[called].value == "bind" and jslex.is_punct(tokens[called - 1], "."):
        receiver = [tokens[j].value for j in range(a, called - 1) if tokens[j].kind == "name"]
        judged.append(_js_ref_why(ctx, file, ".".join(receiver), depth, seen, at=a) if receiver else
                      "it calls %s, a function a call made, whose code the analysis cannot follow" % name)
    for paren in parens:         # every function the calls that made it were given (cache(f), z...transform(f))
        called = _js_call_name(tokens, paren)
        maker = _js_call_module(ctx, file, tokens, match, called)
        if tokens[called].value == "$extends" or (tokens[called].value == "extend" and maker == "typeorm"):
            judged.append(_js_extends_why(ctx, file, tokens, match, paren, depth, seen))
            continue
        if tokens[called].value in ("model", "discriminator") and maker == "mongoose":
            judged.append(_js_mongoose_hooks_why(ctx, file, tokens, match, paren, depth, seen, member))
            continue
        for s, e in _js_args(tokens, paren):
            if _js_inline_function(tokens, match, s, e) is not None:
                judged.append(_js_expression_why(ctx, file, tokens, s, e, depth, seen))
            elif e > s and tokens[s].kind == "name" and all(
                    tokens[j].kind == "name" or jslex.is_punct(tokens[j], ".") for j in range(s, e)):
                target = _js_binding(ctx, file, tokens[s].value, s)
                if target[0] == "class" and e - s == 1:     # a class given to it (getRepository(User)): it may make one
                    judged.append("it gives %s to a library that may make one, whose constructor the analysis does "
                                  "not follow" % tokens[s].value
                                  if _js_constructors(ctx, target[1], tokens[s].value) else None)
                elif _own_definitions(ctx, "js", file, tokens[e - 1].value) or target[0] in (
                        "import", "module", "object", "class"):
                    judged.append(_js_expression_why(ctx, file, tokens, s, e, depth, seen))
    if not judged:
        return "it calls %s, %s" % (name, _MADE_UNREAD)
    return _worse(judged)


_MADE_UNREAD = "a function a library made, whose code the analysis cannot follow"


def _js_call_name(tokens, paren):
    """The index of the name a call whose argument list opens at tokens[paren] is made by, type arguments skipped
    (model<IUser>(...), getRepository<User>(...)), else None."""
    if paren < 1:
        return None
    before = tokens[paren - 1]
    if before.kind == "punct" and before.value in (">", ">>", ">>>"):
        return _js_generic_open(tokens, paren - 1)
    return paren - 1 if before.kind == "name" else None


def _js_after_type_arguments(tokens, k):
    """The index after the type arguments opening at tokens[k] (pre<IUser>("find", ...)), or k when there are none."""
    if k < len(tokens) and jslex.is_punct(tokens[k], "<"):
        close = _js_type_close(tokens, k, len(tokens))
        if close is not None:
            return close + 1
    return k


def _js_call_module(ctx, rel, tokens, match, called):
    """The library a call's receiver comes from (mongoose for model(...), mongoose.model(...),
    conn.model<...>(...), createConnection().model(...)), else None."""
    root = called
    if called >= 1 and jslex.is_punct(tokens[called - 1], ".", "?."):
        root = _js_root_index(tokens, match, called - 1)
    if root is None:
        return None
    binding = _js_binding(ctx, rel, tokens[root].value, root)
    for item in (binding[1] if binding[0] == "union" else (binding,)):
        if item[0] in ("import", "client"):
            return item[1]
    return None


def _js_middleware_why(ctx, client, depth, seen, prisma=True):
    """What runs with every call of a client declared at `client`: Prisma's middleware (x.$use(f)) and listeners
    (x.$on("query", f)) given to it, through any name for it, or to a receiver the analysis cannot place; each
    function followed, and one that is not a function written in place or a name of the project's unresolved."""
    found = []
    for other, j, opener in _js_middleware_sites(ctx):
        those = ctx.tokens(other)
        pairs = events.pairs(those)
        receiver = _js_root_declaration(ctx, other, those[j].value, j)
        if receiver is None and (not prisma or _js_binding(ctx, other, those[j].value, j)[0] not in (
                "param", "unknown", "framework", "cycle")):
            continue
        if receiver is not None and receiver != client:
            continue
        for s, e in _js_args(those, opener):
            found.append(_js_hook_argument_why(ctx, other, those, pairs, s, e, depth, seen))
    return _worse(found)


def _js_middleware_sites(ctx):
    """[(file, index)] of each X.$use(...) and X.$on(...) in the project's JavaScript, index X's."""
    def build():
        found = []
        for other in events.js_files(ctx):
            if events.is_test(other) or events.is_tooling(other):
                continue
            those = ctx.tokens(other)
            pairs = events.pairs(those)
            for j in range(len(those) - 3):
                opener = _js_after_type_arguments(those, j + 3)
                if those[j].kind == "name" and jslex.is_punct(those[j + 1], ".") \
                        and those[j + 2].value in ("$use", "$on") and opener < len(those) \
                        and jslex.is_punct(those[opener], "(") and opener in pairs \
                        and not (j and jslex.is_punct(those[j - 1], ".", "?.")):
                    found.append((other, j, opener))
        return found
    return _cached(ctx, "js_middleware_sites", build)


def _js_mongoose_hooks_why(ctx, rel, tokens, match, paren, depth, seen, member=None):
    """mongoose.model(name, schema) at the argument list opening at tokens[paren]: the schema's hooks and plugins
    run with the model's calls (schema.pre("find", f), schema.post(...), schema.plugin(p)), and so do the plugins
    every schema gets (mongoose.plugin(p)); a static or method the schema defines under the name called
    (schema.statics.find = f, schema.static("find", f), schema.methods.x = f) runs in its place. The schema is found
    through any name for it; a hook on a receiver the analysis cannot place that names a Mongoose operation may be
    on it. Each function given is followed, and one that is not a function written in place or a name of the
    project's (require("audit"), makeAudit("User")) leaves the model unresolved."""
    args = _js_args(tokens, paren)
    schema = args[1] if len(args) > 1 else None
    if schema is None:
        return "it uses a Mongoose model whose schema the analysis cannot read"
    if schema[1] - schema[0] == 1 and tokens[schema[0]].kind == "name":
        origins = _js_schema_origins(ctx, rel, tokens[schema[0]].value, schema[0], 0)
    else:       # model("User", makeSchema<IUser>()): the schema made in place
        origins = _js_schema_made(ctx, rel, tokens, match, schema, None, 0)
    if origins is None:
        return "it uses a Mongoose model whose schema the analysis cannot follow to where it is made"
    found = []
    for other, j, kind, key, opener in _js_hook_sites(ctx):
        those = ctx.tokens(other)
        pairs = events.pairs(those)
        receiver = _js_root_declaration(ctx, other, those[j].value, j)
        binding = _js_binding(ctx, other, those[j].value, j)
        placed = receiver is not None or binding[0] not in ("param", "unknown", "framework", "cycle")
        own = receiver in origins or (not placed and kind in ("hook", "plugin", "static")
                                      and _js_hook_names_operation(those, opener))
        every = kind == "plugin" and binding[:2] == ("import", "mongoose")
        if not (own or every):
            continue
        if kind == "assign":        # schema.statics.find = f (or ["find"], or a key it cannot read): in place of find
            if key[0] == member or key[0] is None:
                found.append(_js_hook_argument_why(ctx, other, those, pairs, *key[1], depth, seen))
            continue
        if kind == "class":         # schema.loadClass(class { static find() {...} })
            found.append(_js_loaded_class_why(ctx, other, those, pairs, key, member, depth, seen))
            continue
        if kind == "object":        # schema.statics = {...}: one of its members may be the one called
            found.append(_js_statics_why(ctx, other, those, pairs, key, member, depth, seen))
            continue
        if kind == "static" and key is not None and key != member:
            continue        # a static or method of another name
        for s, e in _js_args(those, opener):
            found.append(_js_hook_argument_why(ctx, other, those, pairs, s, e, depth, seen))
    return _worse(found)


def _js_schema_origins(ctx, rel, name, at, depth):
    """{(file, (start, end))} of the declarations a schema passes through from where it is made to where the model
    takes it: through other names for it, and through the project's functions that make and return it (const schema
    = makeSchema(), where makeSchema's s = new Schema(...) is returned). None when its origin cannot be followed
    whole (a package's function, a return of another shape)."""
    found = _js_root_declaration(ctx, rel, name, at)
    if found is None or depth > 6:
        return None
    file, span = found
    tokens = ctx.tokens(file)
    return _js_schema_made(ctx, file, tokens, events.pairs(tokens), span, found, depth)


def _js_schema_made(ctx, file, tokens, match, span, found, depth):
    """_js_schema_origins for the value in tokens[span] (declared at found, or None when written in place)."""
    a, b = _js_strip(tokens, match, *span)
    if found is None:
        found = (file, span)
    if a < b and (tokens[a].value == "new" or (jslex.is_punct(tokens[b - 1], ")") and (b - 1) in match
                                               and _js_call_name(tokens, match[b - 1]) is not None
                                               and tokens[_js_call_name(tokens, match[b - 1])].value == "Schema")):
        return {found}      # made here: new Schema(...), mongoose.Schema(...)
    if not (a < b and tokens[a].kind == "name" and a + 1 < b and jslex.is_punct(tokens[a + 1], "(")
            and match.get(a + 1) == b - 1):
        return None     # a call with type arguments too: a generic function is no function the analysis reads
    bodies = _own_definitions(ctx, "js", file, tokens[a].value)
    if not bodies:
        return None
    origins = {found}
    for other, (start, end) in bodies:
        those = ctx.tokens(other)
        pairs = events.pairs(those)
        if start and not jslex.is_punct(those[start - 1], "{"):
            returned = [(start, end)]       # an arrow's expression
        else:
            returned = [(k + 1, min(events.statement_end(those, pairs, k + 1), end)) for k in range(start, end)
                        if those[k].value == "return" and _js_enclosing(ctx, other, k)
                        and _js_enclosing(ctx, other, k)[0][1] == (start, end)]
        if not returned:
            return None
        for s, e in returned:
            s, e = _js_strip(those, pairs, s, e)
            while e > s and jslex.is_punct(those[e - 1], ";"):
                e -= 1
            if e - s == 1 and those[s].kind == "name":
                inner = _js_schema_origins(ctx, other, those[s].value, s, depth + 1)
                if inner is None:
                    return None
                origins |= inner
            elif not (s < e and those[s].value == "new"):
                return None
    return origins


def _js_loaded_class_why(ctx, rel, tokens, match, span, member, depth, seen):
    """schema.loadClass(cls): the class's method of the name called runs in its place; a class the analysis cannot
    read is unresolved."""
    a, b = _js_strip(tokens, match, *span)
    if b - a == 1 and tokens[a].kind == "name":
        bodies = _own_definitions(ctx, "js", rel, member) if member else []
        return _follow(ctx, "js", rel, member, depth, seen, bodies=bodies) if bodies else None
    if not (a < b and tokens[a].value == "class"):
        return "it uses a Mongoose model whose schema loads a class the analysis cannot read"
    opener = next((k for k in range(a, b) if jslex.is_punct(tokens[k], "{") and match.get(k) == b - 1), None)
    if opener is None:
        return "it uses a Mongoose model whose schema loads a class the analysis cannot read"
    for k in range(opener + 1, b - 1):
        if tokens[k].kind == "name" and tokens[k].value == member and jslex.is_punct(tokens[k + 1], "(") \
                and (k + 1) in match and match[k + 1] + 1 < b and jslex.is_punct(tokens[match[k + 1] + 1], "{"):
            body = match[k + 1] + 1
            return _js_span_why(ctx, rel, tokens, (body + 1, match[body]))
    return None


def _js_statics_why(ctx, rel, tokens, match, span, member, depth, seen):
    """schema.statics = { ... } (or methods): the member of that name, followed; a value that is no object literal,
    or one that spreads another, is unresolved."""
    a, b = _js_strip(tokens, match, *span)
    if not (a < b and jslex.is_punct(tokens[a], "{") and match.get(a) == b - 1):
        return "it uses a Mongoose model whose schema's statics or methods the analysis cannot read"
    members = _js_object_members(tokens, match, a)
    if "..." in members:
        return "it uses a Mongoose model whose schema's statics or methods the analysis cannot read"
    entry = members.get(member)
    if entry is None:
        return None
    if entry[0] == "body":
        return _js_span_why(ctx, rel, tokens, entry[1])
    if entry[0] == "name":
        return _js_ref_why(ctx, rel, entry[1], depth, seen)
    return "it uses a Mongoose model whose schema's %s the analysis cannot read" % member


_MONGOOSE_OPERATIONS = frozenset((
    "find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace", "findOneAndRemove", "count",
    "countDocuments", "estimatedDocumentCount", "distinct", "aggregate", "save", "validate", "init", "remove",
    "deleteOne", "deleteMany", "updateOne", "updateMany", "update", "replaceOne", "insertMany", "bulkWrite"))


def _js_hook_names_operation(tokens, paren):
    """True when a hook's first argument names a Mongoose operation (pre("find", f), a list of them, a regular
    expression)."""
    args = _js_args(tokens, paren)
    if not args:
        return False
    a, b = args[0]
    if tokens[a].kind == "regex":
        return True
    names = [tokens[k].value for k in range(a, b) if tokens[k].kind == "str"]
    return any(name in _MONGOOSE_OPERATIONS for name in names)


def _js_hook_argument_why(ctx, rel, tokens, match, s, e, depth, seen):
    """One argument given to a schema's hook, plugin, static or method: a name of an operation, a list of them, a
    regular expression or options with no function in them gives nothing to run; a function written in place or a
    name of the project's is followed; anything else (a package's plugin, require(...), a call that makes one) is
    unresolved."""
    a, b = _js_strip(tokens, match, s, e)
    if a >= b:
        return None
    if b - a == 1 and tokens[a].kind in ("str", "num", "regex") or tokens[a].value in ("true", "false"):
        return None
    if jslex.is_punct(tokens[a], "[", "{") and match.get(a) == b - 1 and not _js_has_functions(tokens, a, b) \
            and all(tokens[k].kind != "name" or tokens[k].value in ("true", "false", "null", "undefined")
                    or jslex.is_punct(tokens[k + 1], ":") for k in range(a + 1, b - 1)):
        return None         # ["find", "findOne"], { document: false, query: true }
    if _js_inline_function(tokens, match, a, b) is not None:
        return _js_expression_why(ctx, rel, tokens, a, b, depth, seen)
    if tokens[a].kind == "name" and _js_only_member(tokens, a, b) or (
            b - a == 6 and tokens[a].value == "require" and tokens[a + 2].kind == "str"
            and _js_project_file(ctx, rel, tokens[a + 2].value) is not None):
        return _js_expression_why(ctx, rel, tokens, a, b, depth, seen)
    return "it uses a Mongoose model whose schema has a hook or plugin the analysis cannot follow"


def _js_root_declaration(ctx, rel, name, at):
    """(file, (start, end)) of the value a name holds, through other names for it (const s = schema), else None."""
    for _step in range(6):
        found = _js_declared_value(ctx, rel, name, at)
        if found is None:
            return None
        file, (a, b) = found
        tokens = ctx.tokens(file)
        match = events.pairs(tokens)
        s, e = _js_strip(tokens, match, a, b)
        if not (e - s == 1 and tokens[s].kind == "name") or _js_pattern(tokens, match, a) is not None:
            return found
        rel, name, at = file, tokens[s].value, s
    return None


def _js_hook_sites(ctx):
    """[(file, index, kind, key)] of each place a Mongoose schema may get code that runs with its model's calls:
    X.pre(...), X.post(...) and X.plugin(...) ("hook", "plugin"); X.static(...), X.method(...) ("static", the name
    given, or None when it cannot be read); X.statics.name = ..., X.methods["name"] = ... ("assign", (name or None,
    value span)); X.statics = ..., X.methods = ..., Object.assign(X.statics, ...) ("object", value span);
    X.loadClass(cls) ("class", its span). index is X's."""
    def build():
        found = []
        for other in events.js_files(ctx):
            if events.is_test(other) or events.is_tooling(other):
                continue
            those = ctx.tokens(other)
            pairs = events.pairs(those)
            for j in range(len(those) - 3):
                if those[j].kind != "name" or not jslex.is_punct(those[j + 1], ".") \
                        or (j and jslex.is_punct(those[j - 1], ".", "?.")):
                    continue
                word = those[j + 2].value
                opener = _js_after_type_arguments(those, j + 3)
                if word in ("pre", "post", "plugin", "static", "method") and opener < len(those) \
                        and jslex.is_punct(those[opener], "(") and opener in pairs:
                    key = None
                    if word in ("static", "method"):
                        args = _js_args(those, opener)
                        key = those[args[0][0]].value if args and args[0][1] - args[0][0] == 1 \
                            and those[args[0][0]].kind == "str" else None
                    found.append((other, j, "plugin" if word == "plugin" else "static" if word in (
                        "static", "method") else "hook", key, opener))
                elif word in ("statics", "methods") and j + 5 < len(those):
                    if jslex.is_punct(those[j + 3], ".") and those[j + 4].kind == "name" \
                            and jslex.is_punct(those[j + 5], "="):
                        end = _js_value_end(those, pairs, j + 6, len(those))
                        found.append((other, j, "assign", (those[j + 4].value, (j + 6, end)), None))
                    elif jslex.is_punct(those[j + 3], "[") and (j + 3) in pairs \
                            and pairs[j + 3] + 1 < len(those) and jslex.is_punct(those[pairs[j + 3] + 1], "="):
                        close = pairs[j + 3]
                        key = those[j + 4].value if close == j + 5 and those[j + 4].kind == "str" else None
                        end = _js_value_end(those, pairs, close + 2, len(those))
                        found.append((other, j, "assign", (key, (close + 2, end)), None))
                    elif jslex.is_punct(those[j + 3], "="):
                        end = _js_value_end(those, pairs, j + 4, len(those))
                        found.append((other, j, "object", (j + 4, end), None))
                elif word == "loadClass" and jslex.is_punct(those[j + 3], "(") and (j + 3) in pairs:
                    args = _js_args(those, j + 3)
                    found.append((other, j, "class", args[0] if args else (j + 4, j + 4), j + 3))
                elif word == "assign" and those[j].value == "Object" and jslex.is_punct(those[j + 3], "(") \
                        and (j + 3) in pairs:
                    args = _js_args(those, j + 3)       # Object.assign(schema.statics, {...})
                    if args and those[args[0][0]].kind == "name":
                        for span in args[1:]:
                            found.append((other, args[0][0], "object", span, None))
        return found
    return _cached(ctx, "js_hook_sites", build)


_EXTENDS_UNREAD = "it uses a client extended ($extends, extend) with functions the analysis cannot follow"


def _worse(found):
    """The worse of reasons: a data change before a call that could not be followed, either before none."""
    return next((why for why in found if isinstance(why, _Writes)), None) or next((why for why in found if why), None)


def _js_extends_why(ctx, rel, tokens, match, paren, depth, seen):
    """Prisma's $extends(...) or a TypeORM repository's extend(...) at the argument list opening at tokens[paren]: the
    functions its object gives (query, model, result and client hooks; a repository's own methods, find among them)
    run with the client's calls, so each is followed; an extension the analysis cannot read (a name, a call such as
    defineExtension(...), a spread) leaves the client unresolved."""
    args = _js_args(tokens, paren)
    if len(args) != 1:
        return _EXTENDS_UNREAD
    a, b = _js_strip(tokens, match, *args[0])
    if not (a < b and jslex.is_punct(tokens[a], "{") and match.get(a) == b - 1):
        return _EXTENDS_UNREAD
    return _js_hooks_why(ctx, rel, tokens, match, a, depth, seen, 0)


def _js_hooks_why(ctx, rel, tokens, match, opener, depth, seen, level):
    """The functions an object literal opening at tokens[opener] holds, at any depth, each followed; a value it holds
    that is neither a literal, an object, a function written in place nor a name of one is unresolved."""
    found = []
    for s, e in _js_elements(tokens, match, opener):
        colon = next((k for k in range(s, e) if jslex.is_punct(tokens[k], ":")), None)
        inside_parens = colon is not None and any(jslex.is_punct(tokens[k], "(") for k in range(s, colon))
        if tokens[s].value == "..." or level > 6:
            return _EXTENDS_UNREAD
        if colon is None or inside_parens:      # a method written in place: name(...) {...}
            body = next(((k + 1, match[k]) for k in range(s, e) if jslex.is_punct(tokens[k], "{") and k in match
                         and k > s and jslex.is_punct(tokens[k - 1], ")")), None)
            if body is None:
                return _EXTENDS_UNREAD
            found.append(_js_span_why(ctx, rel, tokens, body))
            continue
        vs, ve = _js_strip(tokens, match, colon + 1, e)
        if vs < ve and jslex.is_punct(tokens[vs], "{") and match.get(vs) == ve - 1:
            found.append(_js_hooks_why(ctx, rel, tokens, match, vs, depth, seen, level + 1))
        elif _js_nothing(tokens, match, vs, ve):
            continue
        elif _js_inline_function(tokens, match, vs, ve) is not None or (
                vs < ve and tokens[vs].kind == "name" and _js_only_member(tokens, vs, ve)):
            found.append(_js_expression_why(ctx, rel, tokens, vs, ve, depth, seen))
        else:
            return _EXTENDS_UNREAD
    return _worse(found)


def _js_alias(ctx, rel, name, at):
    """The name a local or module-level name is another name for (const f = wipe; const g = obj.run as Fn; const
    { run: h } = obj gives obj.run), else None."""
    found = _js_declared_value(ctx, rel, name, at)
    if found is None or found[0] != rel:
        return None
    file, (start, end) = found
    tokens = ctx.tokens(file)
    match = events.pairs(tokens)
    a, b = _js_strip(tokens, match, start, end)
    if not (b > a and tokens[a].kind == "name" and tokens[b - 1].kind == "name" and _js_only_member(tokens, a, b)):
        return None
    whole = ".".join(tokens[j].value for j in range(a, b) if tokens[j].kind == "name")
    pattern = _js_pattern(tokens, match, start)
    if pattern is None:
        return whole if tokens[a].value != name else None
    key = _js_destructured_key(tokens, match, pattern, name)
    return "%s.%s" % (whole, key) if key else None


def _js_pattern(tokens, match, value_start):
    """The index of the { or [ of the destructuring a declaration whose value starts at value_start binds names with
    (const { a } = obj), else None."""
    eq = value_start - 1
    if eq < 1 or not jslex.is_punct(tokens[eq], "=") or not jslex.is_punct(tokens[eq - 1], "}", "]") \
            or (eq - 1) not in match:
        return None
    opener = match[eq - 1]
    return opener if opener >= 1 and tokens[opener - 1].value in ("const", "let", "var") else None


def _js_destructured_key(tokens, match, opener, name):
    """The property a destructuring { key: name } or { name } binds name from, else None (a default, a rest, a nested
    or an array pattern)."""
    if not jslex.is_punct(tokens[opener], "{"):
        return None
    for s, e in _js_elements(tokens, match, opener):
        if e - s == 1 and tokens[s].value == name:
            return name
        if e - s == 3 and tokens[s + 2].value == name and jslex.is_punct(tokens[s + 1], ":") \
                and tokens[s].kind in ("name", "str"):
            return tokens[s].value
    return None


def _js_imported_function(ctx, rel, name):
    """[(file, body)] of the project function a name imported in rel stands for, its export resolved as the module
    system does (_js_resolve_export): a default export, a rename, a barrel's export * or export { a as b } from."""
    imported = _js_imports(ctx, rel).get(name)
    if imported is None:
        return []
    module, original = imported
    target = _js_project_file(ctx, rel, module)
    if target is None or original == "*" or target == rel:
        return []
    return _js_export_bodies(ctx, _js_resolve_export(ctx, target, original))


def _js_export_bodies(ctx, resolved):
    """[(file, body)] of the function a resolved export is: the file's own function of that name, or the function a
    default export writes in place."""
    if resolved is None:
        return []
    if resolved[0] == "local":
        if _js_destructured_from_call(ctx, resolved[1], resolved[2]):
            return []       # const { signIn } = NextAuth({...}): what the call gives, not a method called signIn
        return [(resolved[1], body) for body in _js_file_functions(ctx, resolved[1]).get(resolved[2], ())]
    if resolved[0] == "span":
        tokens = ctx.tokens(resolved[1])
        inline = _js_inline_function(tokens, events.pairs(tokens), *_js_strip(tokens, events.pairs(tokens),
                                                                             *resolved[2]))
        return [(resolved[1], inline)] if inline else []
    return []


def _js_export_binding(ctx, resolved, depth):
    """What a resolved export is, as _js_bind's kinds: unknown when no binding gives it."""
    if resolved is None:
        return ("unknown",)
    if resolved[0] == "local":
        return _js_binding(ctx, resolved[1], resolved[2], None, depth + 1)
    if resolved[0] == "span":
        tokens = ctx.tokens(resolved[1])
        return _js_classify(ctx, resolved[1], tokens, events.pairs(tokens), resolved[2], False, depth + 1)
    if resolved[0] == "module":
        return resolved
    return ("import", resolved[1], resolved[2])


def _js_resolve_export(ctx, rel, name, depth=0):
    """Where the export `name` of a project file comes from, as the module system resolves it: ("local", file, name)
    for a binding a file declares, ("span", file, (start, end)) for a default export written in place, ("module",
    file) for a namespace, ("package", module, name) for a package's. An explicit export or re-export (by its alias)
    comes before export *; only exported names count (a local name the file does not export is not one), a default
    is never re-exported by export *, and a name two export * give is ambiguous. None when no export gives it."""
    if depth > 8:
        return None
    return _cached(ctx, ("js_export", rel, name), lambda: _js_resolve_export_build(ctx, rel, name, depth))


def _js_resolve_export_build(ctx, rel, name, depth):
    exports = _js_exports(ctx, rel)
    entry = exports["names"].get(name)
    if entry is not None:
        return _js_resolve_entry(ctx, rel, entry, depth)
    if name == "default":
        return None
    found = []
    for module in exports["stars"]:
        target = _js_project_file(ctx, rel, module)
        given = ("package", module, name) if target is None else (
            _js_resolve_export(ctx, target, name, depth + 1) if target != rel else None)
        if given is not None and given not in found:
            found.append(given)       # a package's export * may give any name
    return found[0] if len(found) == 1 else None


def _js_resolve_entry(ctx, rel, entry, depth):
    """Where one entry of a file's exports comes from (see _js_resolve_export)."""
    if entry[0] == "local":
        imported = _js_imports(ctx, rel).get(entry[1]) if not _js_declares(ctx, rel, entry[1]) else None
        if imported is not None:      # import { a } from "./x"; export { a }
            return _js_resolve_import(ctx, rel, imported[0], imported[1], depth + 1)
        return ("local", rel, entry[1])
    if entry[0] == "from":
        return _js_resolve_import(ctx, rel, entry[1], entry[2], depth + 1)
    if entry[0] == "ns":
        target = _js_project_file(ctx, rel, entry[1])
        return ("module", target) if target else ("package", entry[1], "*")
    return ("span", rel, entry[1])


def _js_resolve_import(ctx, rel, module, original, depth):
    target = _js_project_file(ctx, rel, module)
    if target is None:
        return None if module.startswith(("@/", "~/", ".")) else ("package", module, original)
    if original == "*":
        return ("module", target)
    return _js_resolve_export(ctx, target, original, depth) if target != rel else None


def _js_destructured_from_call(ctx, rel, name):
    """True when a file declares name at its own level by destructuring what a call gives
    (`export const { handlers, signIn, auth } = NextAuth({...})`): the binding is the call's product, so a method of
    the same name in the call's arguments (the config's callbacks.signIn) is not it."""
    def build():
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
        found = set()
        depth_zero = _js_top_level_indexes(tokens, match)
        for i in depth_zero:
            if tokens[i].value not in ("const", "let", "var") or i + 1 >= len(tokens) \
                    or not jslex.is_punct(tokens[i + 1], "{") or (i + 1) not in match:
                continue
            k = match[i + 1] + 1
            if k >= len(tokens) or not jslex.is_punct(tokens[k], "="):
                continue
            k += 1
            while k < len(tokens) and tokens[k].value in ("await", "new"):
                k += 1
            while k + 1 < len(tokens) and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "."):
                k += 2
            if k + 1 < len(tokens) and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "("):
                found |= {local for _key, local in jslex.destructured(tokens, i + 1)}
        return frozenset(found)
    return name in _cached(ctx, ("js_destructured_from_call", rel), build)


def _js_top_level_indexes(tokens, match):
    """The indexes of a file's tokens that sit at its own level, outside every bracket."""
    found, k = [], 0
    while k < len(tokens):
        found.append(k)
        if tokens[k].kind == "punct" and tokens[k].value in jslex.OPEN and k in match:
            k = match[k]
        k += 1
    return found


def _js_declares(ctx, rel, name):
    """True when a file declares name at its own level: a function, a class, a const, let or var."""
    tokens = ctx.tokens(rel)
    return name in events.js_functions(tokens) or _js_class_defined(ctx, rel, name) or _js_declaration(
        tokens, events.pairs(tokens), (0, len(tokens)), name, top=True) is not None


def _js_exports(ctx, rel):
    """What a JavaScript file exports: {"names": {exported name: entry}, "stars": [module of each export *]}, entry
    ("local", name) for a binding of the file, ("from", module, name) for export { name } from, ("ns", module) for
    export * as ns from, or ("span", (start, end)) for a default export written in place. Type-only exports aside;
    CommonJS's exports.name = ... and module.exports = {...} count too."""
    return _cached(ctx, ("js_exports", rel), lambda: _js_exports_build(ctx.tokens(rel)))


def _js_exports_build(tokens):
    match = events.pairs(tokens)
    names, stars = {}, []
    size = len(tokens)
    for i, token in enumerate(tokens):
        if token.kind != "name" or token.value != "export" or i + 1 >= size \
                or (i and jslex.is_punct(tokens[i - 1], ".", "?.")):
            continue
        k = i + 1
        if tokens[k].value == "type" and k + 1 < size and (tokens[k + 1].kind == "name"
                                                            or jslex.is_punct(tokens[k + 1], "{", "*")):
            continue        # export type ...: no value
        if tokens[k].value == "default":
            names["default"] = _js_default_export(tokens, match, k + 1)
            continue
        if jslex.is_punct(tokens[k], "*"):
            if k + 2 < size and tokens[k + 1].value == "from" and tokens[k + 2].kind == "str":
                stars.append(tokens[k + 2].value)
            elif k + 4 < size and tokens[k + 1].value == "as" and tokens[k + 3].value == "from" \
                    and tokens[k + 4].kind == "str":
                names[tokens[k + 2].value] = ("ns", tokens[k + 4].value)
            continue
        if jslex.is_punct(tokens[k], "{") and k in match:
            close = match[k]
            source = tokens[close + 2].value if close + 2 < size and tokens[close + 1].value == "from" \
                and tokens[close + 2].kind == "str" else None
            for s, e in _js_elements(tokens, match, k):
                if tokens[s].value == "type" and e - s in (2, 4):
                    continue        # export { type T }
                local = exported = tokens[s].value
                if e - s == 3 and tokens[s + 1].value == "as":
                    exported = tokens[s + 2].value
                elif e - s != 1:
                    continue
                names[exported] = ("from", source, local) if source else ("local", local)
            continue
        while k < size and tokens[k].value in ("async", "declare", "abstract"):
            k += 1
        if k + 1 < size and tokens[k].value in ("function", "class", "enum"):
            k += 2 if jslex.is_punct(tokens[k + 1], "*") else 1
            if k < size and tokens[k].kind == "name":
                names[tokens[k].value] = ("local", tokens[k].value)
        elif k + 1 < size and tokens[k].value in ("const", "let", "var"):
            first = tokens[k + 1]
            if first.kind == "name":
                names[first.value] = ("local", first.value)
            elif jslex.is_punct(first, "{", "[") and (k + 1) in match:
                for bound in _js_names_in(tokens, k + 2, match[k + 1]):
                    names[bound] = ("local", bound)
    for i in range(size - 4):        # CommonJS
        if tokens[i].value == "exports" and jslex.is_punct(tokens[i + 1], ".") and tokens[i + 2].kind == "name" \
                and jslex.is_punct(tokens[i + 3], "=") \
                and (i < 2 or not jslex.is_punct(tokens[i - 1], ".") or tokens[i - 2].value == "module"):
            end = _js_value_end(tokens, match, i + 4, size)
            single = end - (i + 4) == 1 and tokens[i + 4].kind == "name"
            names.setdefault(tokens[i + 2].value, ("local", tokens[i + 4].value) if single else ("span", (i + 4, end)))
        elif tokens[i].value == "module" and jslex.is_punct(tokens[i + 1], ".") and tokens[i + 2].value == "exports" \
                and jslex.is_punct(tokens[i + 3], "="):
            start = i + 4
            if jslex.is_punct(tokens[start], "{") and start in match:
                for s, e in _js_elements(tokens, match, start):
                    if e - s == 1 and tokens[s].kind == "name":
                        names.setdefault(tokens[s].value, ("local", tokens[s].value))
                    elif e - s == 3 and tokens[s].kind in ("name", "str") and jslex.is_punct(tokens[s + 1], ":") \
                            and tokens[s + 2].kind == "name":
                        names.setdefault(tokens[s].value, ("local", tokens[s + 2].value))
                    elif e - s > 2 and tokens[s].kind in ("name", "str") and jslex.is_punct(tokens[s + 1], ":"):
                        names.setdefault(tokens[s].value, ("span", (s + 2, e)))
                    elif tokens[s].kind == "name" and e - s > 1:
                        names.setdefault(tokens[s].value, ("local", tokens[s].value))   # a method: load() {...}
            end = _js_value_end(tokens, match, start, size)
            single = end - start == 1 and tokens[start].kind == "name"
            whole = ("local", tokens[start].value) if single else ("span", (start, end))
            names.setdefault("default", whole)
            names.setdefault("\0whole", whole)
    whole = names.pop("\0whole", None)
    return {"names": names, "stars": stars, "whole": whole}


def _js_default_export(tokens, match, j):
    """The entry of export default at tokens[j]: a function or class it names, a name it gives, or what it writes in
    place."""
    size = len(tokens)
    k = j
    while k < size and tokens[k].value in ("async", "abstract"):
        k += 1
    if k + 1 < size and tokens[k].value in ("function", "class"):
        named = k + 2 if jslex.is_punct(tokens[k + 1], "*") else k + 1
        if named < size and tokens[named].kind == "name" and tokens[named].value not in ("extends", "implements"):
            return ("local", tokens[named].value)
    end = _js_value_end(tokens, match, j, size)
    a, b = _js_strip(tokens, match, j, end)
    if b - a == 1 and tokens[a].kind == "name":
        return ("local", tokens[a].value)
    return ("span", (j, end))


def _js_class_defined(ctx, rel, name):
    tokens = ctx.tokens(rel)
    return any(tokens[i].value == "class" and tokens[i + 1].value == name for i in range(len(tokens) - 1))


def _js_framework_spans(ctx, rel):
    """The bodies of rel's functions the framework calls with its request, response and next: route handlers, the
    middleware named on a route or given to .use(), Next.js's middleware."""
    def build():
        from . import handlers
        found = set()
        names = set()
        for h in handlers.handlers(ctx):
            if h.source == rel and h.language == "js":
                found.add(tuple(h.body))
            if h.file == rel and h.language == "js":
                names.update(h.middleware)
        for use in handlers._uses(ctx.tokens(rel)):
            names.update(use["names"])
        names.add("middleware")
        bodies = events.js_functions(ctx.tokens(rel))
        for name in names:
            found.update(tuple(body) for body in bodies.get(name, ()))
        return frozenset(found)
    return _cached(ctx, ("js_framework_spans", rel), build)


def _js_declaration(tokens, match, span, name, top=False):
    """The token range of what `const|let|var name = ...` (or a destructuring that binds name) holds in span, the
    first one (top: at the span's own level only), else None."""
    start, end = span
    depth = 0
    for i in range(start, min(end, len(tokens)) - 2):
        token = tokens[i]
        if top and token.kind == "punct":
            if token.value in jslex.OPEN:
                depth += 1
            elif token.value in jslex.CLOSE:
                depth -= 1
            continue
        if depth or token.value not in ("const", "let", "var"):
            continue
        first = tokens[i + 1]
        eq = None
        if first.kind == "name" and first.value == name:
            eq = i + 2
            while eq < end and not jslex.is_punct(tokens[eq], "=", ";", ","):    # a type annotation
                skipped = jslex.type_arguments_end(tokens, eq, end, annotation=True) \
                    if jslex.is_punct(tokens[eq], "<") else None
                eq = skipped if skipped is not None else (
                    match.get(eq, eq) + 1 if tokens[eq].value in jslex.OPEN else eq + 1)
        elif jslex.is_punct(first, "{", "[") and (i + 1) in match:
            close = match[i + 1]
            if any(tokens[j].kind == "name" and tokens[j].value == name for j in range(i + 2, close)):
                eq = close + 1
        if eq is None or eq >= end or not jslex.is_punct(tokens[eq], "="):
            continue
        b = eq + 1
        while b < end and not jslex.is_punct(tokens[b], ";") and not (
                tokens[b].line > tokens[eq].line and tokens[b].value in ("const", "let", "var", "export", "function")) \
                and not (b > eq + 1 and tokens[b].line > tokens[b - 1].line and tokens[b].kind == "name"
                         and tokens[b].value in _JS_STATEMENT_WORDS):
            b = match[b] + 1 if tokens[b].kind == "punct" and tokens[b].value in jslex.OPEN and b in match else b + 1
        return eq + 1, b
    return None


_JS_RANK = {"union": 7, "client": 6, "class": 5, "object": 4, "module": 4, "unknown": 3, "import-project": 3,
            "framework": 2, "param": 2, "memory": 1, "value": 0, "global": 0, "cycle": 0}


def _js_classify(ctx, rel, tokens, match, declared, local, depth, at=None):
    """What a declaration's value makes the name (see _js_bind). It is in-memory state (or a local value) only when
    the code provably builds it: a literal, an array or object written in place, new Map, Set or another built-in,
    an awaited result, a computation on values. The call of a project function gives what that function returns; a
    package's call or constructor gives an object of that package; anything else is unknown."""
    a, b = _js_strip(tokens, match, *declared)
    plain = ("value",) if local else ("memory",)
    if a >= b:
        return plain
    if tokens[a].value == "function" or (tokens[a].value == "async" and a + 1 < b
                                         and tokens[a + 1].value == "function") or _js_arrow_head(tokens, match, a, b):
        return plain        # a function written in place: its code is read where it is called
    alternatives = _js_alternatives(tokens, match, a, b)
    if len(alternatives) > 1:       # a ?? b, a || b, c ? a : b: each may be the value, the worse deciding
        if depth >= 6:
            return ("unknown",)
        kept = [span for span in alternatives if not _js_nothing(tokens, match, *span)] or alternatives
        return _js_union([_js_classify(ctx, rel, tokens, match, span, local, depth + 1, at) for span in kept])
    first = tokens[a]
    if first.value == "await":
        given = _js_classify(ctx, rel, tokens, match, (a + 1, b), local, depth + 1, at) if depth < 6 else plain
        return _js_union([item if item[0] in ("client", "unknown", "class", "import-project", "cycle") else ("value",)
                          for item in (given[1] if given[0] == "union" else (given,))])
    if first.kind == "name" and _js_only_member(tokens, a, b) and first.value not in ("this", "new", "typeof"):
        head = _js_binding(ctx, rel, first.value, at, depth + 1) if depth < 6 else ("unknown",)
        names = [tokens[j].value for j in range(a, b) if tokens[j].kind == "name"]
        if len(names) == 1 and head[0] in ("cycle", "union"):
            return head         # the name's own value again, or a name that may hold more than one thing
        if head[0] == "global" and head[1] in _JS_GLOBAL_OBJECTS:
            if len(names) == 1:
                return head     # the global object under another name (const g = globalThis as any)
            if names[1] in _JS_GLOBALS:
                return ("global", names[1]) if len(names) == 2 else plain
            return _js_global_member(ctx, names[1], depth + 1) if len(names) == 2 else ("unknown",)
    if first.value == "require" and a + 2 < b and tokens[a + 2].kind == "str":
        module = tokens[a + 2].value
        target = _js_project_file(ctx, rel, module)
        if a + 4 < b and jslex.is_punct(tokens[a + 4], "("):
            return ("unknown",) if target is not None or module.startswith((".", "@/", "~/")) else ("client", module)
        if target is not None:
            return ("module", target)
        return ("import", module, "*")
    if jslex.is_punct(first, "{") and match.get(a) == b - 1:
        if _js_has_functions(tokens, a, b) or any(entry[0] == "name" and _own_definitions(ctx, "js", rel, entry[1])
                                                  for entry in _js_object_members(tokens, match, a).values()):
            return ("object", rel, (a, b))
        return plain
    picks = []
    for k in range(a, b):       # what the value is made of: the most telling one decides
        token = tokens[k]
        if token.kind != "name" or (k and jslex.is_punct(tokens[k - 1], ".", "?.")):
            continue
        after = tokens[k + 1] if k + 1 < b else None
        past = jslex.type_arguments_end(tokens, k + 1, b) if jslex.is_punct(after, "<") else None
        if past is not None and past < b and jslex.is_punct(tokens[past], "("):
            after = tokens[past]        # [model<IUser, Model<IUser>>("User", schema)]: called, as without them
        made = k and tokens[k - 1].value == "new"
        called = jslex.is_punct(after, "(")
        if not (called or jslex.is_punct(after, ".", "?.") or made or k == a):
            continue
        if token.value in ("new", "await", "require", "typeof", "void", "as", "satisfies", "true", "false", "null",
                           "undefined", "this"):
            continue
        inner = _js_binding(ctx, rel, token.value, at, depth + 1) if depth < 6 else ("unknown",)
        if inner[0] == "global" and inner[1] in _JS_GLOBAL_OBJECTS and jslex.is_punct(after, ".", "?.") \
                and k + 2 < b and tokens[k + 2].kind == "name" and tokens[k + 2].value not in _JS_GLOBALS:
            picks.append(_js_global_member(ctx, tokens[k + 2].value, depth + 1))   # globalThis.cache.get(...)
        elif inner[0] in ("import", "client"):
            picks.append(("client", inner[1]))
        elif inner[0] == "class":
            picks.append(inner if made else ("unknown",))
        elif inner[0] in ("module", "object"):
            if a == k and _js_only_member(tokens, a, b):
                picks.append(inner)
            elif called and not made:
                bodies = _js_file_functions(ctx, inner[1]).get(token.value, ()) if inner[0] == "module" else ()
                picks.append(_js_function_gives(ctx, inner[1], bodies, depth + 1) if bodies else ("unknown",))
            elif jslex.is_punct(after, ".") and k + 3 < b and tokens[k + 2].kind == "name" \
                    and jslex.is_punct(tokens[k + 3], "("):
                bodies = _js_file_functions(ctx, inner[1]).get(tokens[k + 2].value, ())
                picks.append(_js_function_gives(ctx, inner[1], bodies, depth + 1) if bodies else ("unknown",))
            else:
                picks.append(("unknown",))
        elif inner[0] == "global":
            picks.append(plain)
        elif inner[0] in ("value", "param", "framework", "memory", "cycle"):
            picks.append(("value",) if local else plain)
        else:
            picks.append(("unknown",))
    if picks:
        return max(picks, key=lambda item: _JS_RANK.get(item[0], 0))
    if jslex.is_punct(first, "{"):
        if _js_has_functions(tokens, a, b):
            return ("object", rel)
        return plain
    if first.kind in ("str", "num") or jslex.is_punct(first, "[", "(", "!", "-", "+", "`"):
        return plain
    return ("unknown",)


def _js_arrow_head(tokens, match, a, b):
    """True when tokens[a:b] starts with an arrow function: (a, b) => or name =>, async ones too."""
    k = a + 1 if tokens[a].value == "async" else a
    if k < b and tokens[k].kind == "name" and k + 1 < b and jslex.is_punct(tokens[k + 1], "=>"):
        return True
    return k < b and jslex.is_punct(tokens[k], "(") and k in match and match[k] + 1 < b \
        and jslex.is_punct(tokens[match[k] + 1], "=>", ":")


def _js_function_gives(ctx, rel, bodies, depth):
    """What calling the project's functions gives: the most telling of what they return (an arrow's expression, or
    each return statement's value), else unknown."""
    if depth > 6:
        return ("unknown",)
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    picks = []
    for start, end in bodies:
        if start and not jslex.is_punct(tokens[start - 1], "{"):
            picks.append(_js_classify(ctx, rel, tokens, match, (start, end), True, depth + 1, start))
            continue
        for k in range(start, min(end, len(tokens))):
            if tokens[k].kind == "name" and tokens[k].value == "return":
                stop = events.statement_end(tokens, match, k + 1)
                picks.append(_js_classify(ctx, rel, tokens, match, (k + 1, min(stop, end)), True, depth + 1, k))
    if not picks:
        return ("value",)
    return max(picks, key=lambda item: _JS_RANK.get(item[0], 0))


def _js_only_member(tokens, a, b):
    return all(tokens[k].kind == "name" or jslex.is_punct(tokens[k], ".", "?.") for k in range(a, b))


def _js_has_functions(tokens, a, b):
    """Whether tokens[a:b] writes a function in place or calls one (f(...), f<T>(...) too)."""
    return any(tokens[k].value in ("function", "=>", "get", "set") or (
        tokens[k].kind == "name" and k + 1 < b and (jslex.is_punct(tokens[k + 1], "(") or jslex.is_punct(
            tokens[k + 1], "<") and jslex.type_arguments_end(tokens, k + 1, b) is not None)) for k in range(a, b))


# Python

_SQLALCHEMY_SESSION = dict(
    {name: READ for name in _PY_ORM_READS | frozenset((
        "Session", "AsyncSession", "sessionmaker", "async_sessionmaker", "scoped_session", "selectinload",
        "joinedload", "subqueryload", "lazyload", "load_only", "defer", "undefer", "aliased", "contains_eager",
        "with_polymorphic", "relationship", "declarative_base", "DeclarativeBase", "Mapped", "mapped_column",
        "registry", "create_async_engine", "connect", "begin_nested", "no_autoflush", "__enter__", "__exit__",
        "__aenter__", "__aexit__"))},
    **{name: WRITE for name in ("add", "add_all", "delete", "merge", "commit", "flush", "bulk_save_objects",
                                "bulk_insert_mappings", "bulk_update_mappings")})
_PY_LIBRARIES.update({"sqlalchemy.orm": _SQLALCHEMY_SESSION, "sqlalchemy.ext.asyncio": _SQLALCHEMY_SESSION,
                      "pathlib": dict(
                          {name: READ for name in (
                              "Path", "PurePath", "PurePosixPath", "exists", "is_file", "is_dir", "stat", "read_text",
                              "read_bytes", "glob", "rglob", "iterdir", "resolve", "absolute", "with_suffix",
                              "with_name", "with_stem", "relative_to", "joinpath", "as_posix", "expanduser", "parent",
                              "parents", "name", "suffix", "stem", "is_absolute", "match", "samefile", "lstat",
                              "is_symlink", "cwd", "home", "owner", "group", "read", "readline", "readlines",
                              "seek", "tell", "close", "write", "writelines", "flush", "__enter__", "__exit__")},
                          **{name: WRITE for name in ("write_text", "write_bytes", "unlink", "mkdir", "rmdir",
                                                      "rename", "replace", "touch", "chmod", "symlink_to",
                                                      "hardlink_to")}, open=MODE0)})


def _py_module_call_gives(ctx, rel, node, function, depth):
    """What a call of a project module's function gives when a chain starts with one (mod.fn() or mod.fn().x), or
    None."""
    while isinstance(node, (ast.Attribute, ast.Subscript)) or (isinstance(node, ast.Call) and not (
            isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name))):
        node = node.value if isinstance(node, (ast.Attribute, ast.Subscript)) else node.func
        if isinstance(node, ast.Name):
            return None
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)) or depth > 8:
        return None
    binding = _py_binding(ctx, rel, node.func.value.id, function)
    if binding[0] != "module" or not binding[1]:
        return None
    bodies = [(path, body) for path, kind, body in events.definitions(ctx).get(node.func.attr, ())
              if path == binding[1] and kind == "py"]
    return _py_function_gives(ctx, bodies, depth + 1) if bodies else None


def _py_root_call(node):
    """The call a member chain starts with (load_rows() in load_rows().values()), or None."""
    while True:
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                return node
            node = node.func
        elif isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        else:
            return None


def _py_root(node):
    """The node a member chain starts at: a Name, or None when it starts at another expression ((a or b).get())."""
    while True:
        if isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        elif isinstance(node, ast.Name):
            return node
        else:
            return None


def _py_route_why(ctx, handler, seen, keep):
    """Why the code specific to a Python route is not shown to only read, or None: its own decorators (its
    registration aside), its own dependencies (Depends and Security on its parameters and in its decorators, followed
    through theirs, the code after a yield included) and its body. Its app's dependencies and middleware are every
    request's (app_wide); its router's are judged with it (_scoped_why)."""
    return _py_unfollowed(ctx, handler.file, handler.body, 0, seen, keep, framework=True)


def _py_imports(ctx, rel):
    """{local name: (module, original name or None, level)} for every import of a Python file, inside functions too:
    import a.b as x -> ("a.b", None, 0), from .m import y as z -> ("m", "y", 1)."""
    def build():
        found = {}
        tree = ctx.py_ast(rel)
        for node in ast.walk(tree) if tree is not None else ():
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        found.setdefault(alias.asname, (alias.name, None, 0))
                    else:
                        found.setdefault(alias.name.split(".")[0], (alias.name.split(".")[0], None, 0))
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    found.setdefault(alias.asname or alias.name, (node.module or "", alias.name, node.level))
        return found
    return _cached(ctx, ("py_imports", rel), build)


def _py_local_import(function, name):
    """(module, original name or None, level) of the last import of name in a function's own body, else None: it
    is the name's binding there."""
    found = None
    for node in ast.walk(function):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                local = alias.asname or (alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name)
                if local == name and (found is None or node.lineno >= found[0]):
                    entry = (alias.asname and alias.name or local, None, 0) if isinstance(node, ast.Import) \
                        else (node.module or "", alias.name, node.level)
                    found = (node.lineno, entry)
    return found[1] if found else None


def _py_module_imports(ctx, rel):
    """({name: (module, original name or None, level)}, conflicts) for the imports at a file's own level: the last
    one of a name is in effect where the module's code is done (a later import replaces an earlier one), and a name
    imported differently in an if or try branch (a fallback) is a conflict, as which one is in effect cannot be
    told."""
    def build():
        effect, branched, conflicts = {}, {}, set()
        tree = ctx.py_ast(rel)

        def top(statements, inside):
            for node in statements:
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    for alias in node.names:
                        if isinstance(node, ast.Import):
                            local = alias.asname or alias.name.split(".")[0]
                            entry = (alias.name if alias.asname else local, None, 0)
                        else:
                            local, entry = alias.asname or alias.name, (node.module or "", alias.name, node.level)
                        if inside:
                            branched.setdefault(local, set()).add(entry)
                        effect[local] = entry
                elif isinstance(node, (ast.If, ast.Try)) or type(node).__name__ == "TryStar":
                    top(node.body + node.orelse + getattr(node, "finalbody", [])
                        + [item for handler in getattr(node, "handlers", []) for item in handler.body], True)
        top(getattr(tree, "body", []), False)
        for name, entries in branched.items():
            if len(entries | {effect[name]}) > 1:
                conflicts.add(name)
        return effect, frozenset(conflicts)
    return _cached(ctx, ("py_module_imports", rel), build)


def _py_project_module(ctx, rel, module, level):
    """The project file a Python module path names from rel (relative with level; absolute against rel's folder and
    the ones above it, then anywhere in the project), else None."""
    key = ("py_module", rel, module, level)

    def build():
        files = _cached(ctx, "py_file_set", lambda: set(events.py_files(ctx)))
        parts = [part for part in (module or "").split(".") if part]
        folder = posixpath.dirname(rel)
        if level:
            for _ in range(level - 1):
                folder = posixpath.dirname(folder)
            bases = [folder]
        else:
            bases, here = [], folder
            while True:
                bases.append(here)
                if not here:
                    break
                here = posixpath.dirname(here)
        for base in bases:
            stem = posixpath.join(base, *parts) if parts else base
            for candidate in (stem + ".py", posixpath.join(stem, "__init__.py")):
                candidate = candidate.lstrip("/")
                if candidate in files:
                    return candidate
        if not level and parts and _library(_PY_LIBRARIES, parts[0]) is None:
            tail = "/".join(parts)
            matches = sorted(other for other in files
                             if other == tail + ".py" or other.endswith("/" + tail + ".py")
                             or other.endswith("/" + tail + "/__init__.py"))
            if len(matches) == 1:
                return matches[0]
        return None
    return _cached(ctx, key, build)


def _py_scope_key(function):
    return (function.name, function.lineno, function.col_offset) if function is not None else None


def _py_binding(ctx, rel, name, function=None, depth=0):
    """What a Python name is where `function` (None: the module) uses it, as _js_bind's kinds; a class of the project
    or an instance of one is ("class", file, class name). Each is worked out once (see _bound)."""
    key = ("py_binding", rel, name, _py_scope_key(function))
    return _bound(ctx, key, lambda: _py_bind(ctx, rel, name, function, 0))


def _py_all_args(function):
    args = function.args
    found = list(getattr(args, "posonlyargs", [])) + list(args.args) + list(args.kwonlyargs)
    return found + [arg for arg in (args.vararg, args.kwarg) if arg]


def _py_defaults(function):
    """{argument name: default node} for a function's parameters."""
    args = function.args
    positional = list(getattr(args, "posonlyargs", [])) + list(args.args)
    pairs = list(zip(positional[len(positional) - len(args.defaults):], args.defaults))
    pairs += [(arg, default) for arg, default in zip(args.kwonlyargs, args.kw_defaults) if default is not None]
    return {arg.arg: default for arg, default in pairs}


def _py_bind(ctx, rel, name, function, depth):
    if function is not None:
        for arg in _py_all_args(function):
            if arg.arg == name:
                return _py_param_binding(ctx, rel, function, arg, depth)
        for inner in ast.walk(function):
            if inner is not function and isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                for arg in _py_all_args(inner):
                    if arg.arg == name:     # a function written inside this one: its parameter, by its type
                        given = _py_param_binding(ctx, rel, inner, arg, depth) if not isinstance(
                            inner, ast.Lambda) else ("param",)
                        return given if given[0] == "client" else ("param",)
        if not any(isinstance(node, ast.Global) and name in node.names for node in ast.walk(function)):
            values = _py_assigned(function, name)
            if values:
                values += [value for value in _py_assigned(function, name, appended=True) if value not in values]
                return _py_pick([_py_classify(ctx, rel, value, function, True, depth) for value in values])
            for node in ast.walk(function):
                if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)) and any(
                        isinstance(target, ast.Name) and target.id == name for target in ast.walk(node.target)):
                    sides = [side for side in _py_sides(node.iter) if not _py_nothing(side) and not (
                        isinstance(side, (ast.List, ast.Tuple, ast.Set)) and not side.elts)] or [node.iter]
                    walked = [_py_classify(ctx, rel, side, function, True, depth + 1) for side in sides] \
                        if depth < 4 else []     # x if c else []: an empty side gives no item
                    return _py_union(walked) if walked and all(item[0] == "client" for item in walked) \
                        else ("value",)
                if isinstance(node, ast.ExceptHandler) and node.name == name:
                    return ("value",)
    tree = ctx.py_ast(rel)
    local = _py_local_import(function, name) if function is not None else None
    outer = _py_enclosing(ctx, rel, function) if function is not None and local is None else None
    if outer is not None:
        found = _py_binding(ctx, rel, name, outer)
        if found[0] != "unknown":
            return found
    values = _py_module_assigned(ctx, rel, name) if local is None else []
    if values:
        return _py_pick([_py_classify(ctx, rel, value, None, False, depth) for value in values])
    effect, conflicts = _py_module_imports(ctx, rel)
    if local is None and name in conflicts:
        return ("unknown",)     # imported differently in a branch: which one is in effect cannot be told
    imported = local or effect.get(name) or _py_imports(ctx, rel).get(name)
    if imported is not None:
        module, original, level = imported
        if original is None:
            target = _py_project_module(ctx, rel, module, level)
            return ("module", target) if target else ("import", module, None)
        sub = _py_project_module(ctx, rel, (module + "." if module else "") + original, level)
        if sub is not None:
            return ("module", sub)
        target = _py_project_module(ctx, rel, module, level) if module else None
        if target is not None:
            if depth < 4 and target != rel:
                inner = _py_binding(ctx, target, original, None, depth + 1)
                return inner if inner[0] != "unknown" else ("module", target)
            return ("module", target)
        if level:
            return ("import-project", "." * level + module)
        return ("import", module, original)
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.ClassDef) and node.name == name:
            return ("class", rel, name)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return ("module", rel)
    if name in _PY_BUILTINS or name in _PY_CONTAINERS:
        return ("builtin", name)
    return ("unknown",)


def _py_enclosing(ctx, rel, function):
    """The function a function is written inside, or None."""
    def build():
        tree = ctx.py_ast(rel)
        found = {}
        for node in ast.walk(tree) if tree is not None else ():
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for inner in ast.walk(node):
                    if inner is not node and isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        key = _py_scope_key(inner)
                        known = found.get(key)
                        if known is None or known.lineno < node.lineno:
                            found[key] = node     # the innermost one
        return found
    return _cached(ctx, ("py_enclosing", rel), build).get(_py_scope_key(function))


def _py_param_binding(ctx, rel, function, arg, depth):
    """What a parameter is: the framework's request, response or background tasks (by its type); a database session
    (Session, AsyncSession, or a dependency that gives one); what a dependency of the project gives; else a value the
    caller gives."""
    annotation = _resolved(ctx, arg.annotation) if arg.annotation is not None else None
    default = _py_defaults(function).get(arg.arg)
    types = []
    if annotation is not None:
        if isinstance(annotation, ast.Subscript) and _name(annotation.value) == "Annotated":
            inner = annotation.slice
            inner = getattr(inner, "value", inner)
            elements = inner.elts if isinstance(inner, ast.Tuple) else [inner]
            types.append(elements[0])
            default = next((element for element in elements[1:] if isinstance(element, ast.Call)
                            and _name(element) in ("Depends", "Security")), default)
        else:
            types.append(annotation)
    for kind in types:
        type_name = _name(kind)
        if type_name in _PY_SESSION_TYPES:
            return ("client", "sqlalchemy.orm")
        if type_name == "BackgroundTasks":
            return ("client", "fastapi")
        if type_name in _PY_FRAMEWORK_TYPES:
            return ("framework",)
        named = _py_annotation_binding(ctx, rel, kind, depth + 1) if depth < 4 else None
        if named is not None and named[0] in ("client", "class"):
            return named
    if isinstance(default, ast.Call) and _name(default) in ("Depends", "Security") and default.args \
            and depth < 4:
        given = _py_dependency_gives(ctx, rel, default.args[0], depth)
        if given is not None:
            return given
        return ("value",)
    return ("param",)


def _py_dependency_gives(ctx, rel, node, depth):
    """What a dependency of the project gives (what its function yields or returns), or None."""
    name = node.id if isinstance(node, ast.Name) else None
    if name is None:
        return None
    for other, body in _own_definitions(ctx, "py", rel, name):
        for inner in ast.walk(body):
            if isinstance(inner, (ast.Yield, ast.Return)) and inner.value is not None:
                given = _py_classify(ctx, other, inner.value, body, True, depth + 1)
                if given[0] != "value":
                    return given
    return None


def _py_assigned(function, name, appended=False):
    """The values `name` is assigned in a function (Assign, AnnAssign, a with's `as`, a walrus); appended: and, for a
    list or a set the function makes, what it appends to it."""
    values = []
    for node in ast.walk(function):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    values.append(node.value)
                elif isinstance(target, (ast.Tuple, ast.List)) and any(
                        isinstance(item, ast.Name) and item.id == name for item in target.elts):
                    if isinstance(node.value, (ast.Tuple, ast.List)) and len(node.value.elts) == len(target.elts):
                        values.append(next(value for item, value in zip(target.elts, node.value.elts)
                                           if isinstance(item, ast.Name) and item.id == name))
                    else:
                        values.append(ast.Tuple(elts=[], ctx=ast.Load()))     # unpacked: a value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name \
                and node.value is not None:
            values.append(node.value)
        elif isinstance(node, ast.NamedExpr) and node.target.id == name:
            values.append(node.value)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.optional_vars, ast.Name) and item.optional_vars.id == name:
                    values.append(item.context_expr)
        elif appended and isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args \
                and node.func.attr in ("append", "add", "insert") and isinstance(node.func.value, ast.Name) \
                and node.func.value.id == name:
            values.append(node.args[-1])        # what a list or a set made here holds
    return values


def _py_module_assigned(ctx, rel, name):
    """The values a module-level name is assigned: at the module's level (in its if and try blocks too) and in its
    functions that declare it global."""
    def build():
        found = {}
        tree = ctx.py_ast(rel)

        def top(statements):
            for node in statements:
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        for item in ([target] if isinstance(target, ast.Name) else getattr(target, "elts", [])):
                            if isinstance(item, ast.Name):
                                found.setdefault(item.id, []).append(
                                    node.value if isinstance(target, ast.Name) else ast.Tuple(elts=[], ctx=ast.Load()))
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                    found.setdefault(node.target.id, []).append(node.value)
                elif isinstance(node, (ast.If, ast.Try)):
                    top(node.body + node.orelse + getattr(node, "finalbody", [])
                        + [item for handler in getattr(node, "handlers", []) for item in handler.body])
        top(getattr(tree, "body", []))
        for node in ast.walk(tree) if tree is not None else ():
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names = {n for inner in ast.walk(node) if isinstance(inner, ast.Global) for n in inner.names}
                for global_name in names:
                    found.setdefault(global_name, []).extend(_py_assigned(node, global_name))
        return found
    return _cached(ctx, ("py_module_assigned", rel), build).get(name, [])


_PY_RANK = {"union": 6, "client": 5, "class": 4, "object": 4, "module": 3, "framework": 2, "memory": 1, "value": 0}


def _py_sides(node):
    """The values a or b, a and b and x if c else y may give (nested ones flattened), else [node]."""
    if isinstance(node, ast.BoolOp):
        return [side for value in node.values for side in _py_sides(value)]
    if isinstance(node, ast.IfExp):
        return _py_sides(node.body) + _py_sides(node.orelse)
    return [node]


def _py_nothing(node):
    """True for a literal no method can change data through: None, a boolean, a number or a string."""
    return isinstance(node, ast.Constant) and (node.value is None or isinstance(node.value, (bool, int, float, str)))


def _py_union(members):
    """What a name may hold when it may hold any of members: the one they all are, else ("union", members), each
    judged where it is used, the worse deciding."""
    flat = []
    for member in members:
        for item in (member[1] if member[0] == "union" else (member,)):
            if item not in flat:
                flat.append(item)
    if not flat:
        return ("value",)
    return flat[0] if len(flat) == 1 else ("union", tuple(flat))


def _py_pick(bindings):
    """Of the things a name may hold, the one that matters most: an object a package gives over in-memory state."""
    return max(bindings, key=lambda binding: _PY_RANK.get(binding[0], 0)) if bindings else ("value",)


def _py_classify(ctx, rel, node, function, local, depth):
    """What a value makes the name it is given to (see _py_bind)."""
    plain = ("value",) if local else ("memory",)
    if node is None or depth > 12:
        return plain
    if isinstance(node, ast.Await):
        return _py_classify(ctx, rel, node.value, function, local, depth + 1)
    if isinstance(node, (ast.BoolOp, ast.IfExp)):    # a or b, a and b, x if c else y: either side, the worse deciding
        sides = _py_sides(node)
        kept = [side for side in sides if not _py_nothing(side)] or sides
        return _py_union([_py_classify(ctx, rel, side, function, local, depth + 1) for side in kept])
    if isinstance(node, ast.BinOp):
        return _py_pick([_py_classify(ctx, rel, value, function, local, depth + 1) for value in (node.left,
                                                                                                node.right)])
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
        item = _py_classify(ctx, rel, node.value if isinstance(node, ast.DictComp) else node.elt, function, True,
                            depth + 1)
        return item if item[0] == "client" else plain
    if isinstance(node, (ast.List, ast.Set, ast.Tuple)) and node.elts:
        items = [_py_classify(ctx, rel, item, function, True, depth + 1) for item in node.elts]
        return items[0] if all(item == items[0] for item in items) and items[0][0] == "client" else plain
    if isinstance(node, ast.UnaryOp):
        inner = _py_classify(ctx, rel, node.operand, function, local, depth + 1)
        return inner if inner[0] == "client" else plain
    if isinstance(node, (ast.Constant, ast.Dict, ast.List, ast.Set, ast.Tuple, ast.ListComp, ast.DictComp,
                         ast.SetComp, ast.GeneratorExp, ast.JoinedStr, ast.Lambda)):
        return plain
    loaded = _py_import_call(_py_root_call(node))
    if loaded is not None:
        target = _py_project_module(ctx, rel, loaded, 0)
        base = ("module", target) if target else ("import", loaded, None)
        rest = _py_chain(node)[1:]
        if base[0] == "import":
            return ("client", loaded)
        if rest:
            inner = _py_binding(ctx, target, rest[0], None, depth + 1)
            return inner if inner[0] != "unknown" else plain
        return base
    if isinstance(node, ast.Compare):
        return _py_pick([_py_classify(ctx, rel, value, function, local, depth + 1)
                         for value in [node.left] + node.comparators if not isinstance(value, ast.Constant)]) \
            if not all(isinstance(value, ast.Constant) for value in [node.left] + node.comparators) else plain
    chain = _py_chain(node) if isinstance(node, (ast.Call, ast.Attribute, ast.Name, ast.Subscript)) else []
    if isinstance(node, (ast.Call, ast.Attribute, ast.Subscript)) and _py_root(node) is None:
        base = node
        while isinstance(base, (ast.Call, ast.Attribute, ast.Subscript)):
            base = base.func if isinstance(base, ast.Call) else base.value
        inner = _py_classify(ctx, rel, base, function, local, depth + 1)
        return inner if inner[0] == "client" else plain
    if not chain or _py_root(node) is None:
        return plain
    gives = _py_module_call_gives(ctx, rel, node, function, depth)
    if gives is not None:
        return gives if gives[0] in ("client", "class") or isinstance(node, ast.Call) else plain
    called = _py_root_call(node)
    if called is not None and isinstance(called.func, ast.Name) and depth < 5:
        bodies = _own_definitions(ctx, "py", rel, called.func.id)
        if bodies:
            gives = _py_function_gives(ctx, bodies, depth + 1)
            return gives if len(chain) == 1 or gives[0] == "client" else plain
    root = _py_binding(ctx, rel, chain[0], function, depth + 1)
    if root[0] == "builtin":
        if isinstance(node, ast.Call) and chain == ["open"]:
            return ("client", "io")
        if isinstance(node, ast.Call) and len(chain) == 1 and node.args and chain[0] in (
                "sorted", "list", "reversed", "tuple", "set", "frozenset", "min", "max", "next", "iter", "filter"):
            walked = _py_classify(ctx, rel, node.args[-1] if chain[0] == "filter" else node.args[0], function, True,
                                  depth + 1)
            return walked if walked[0] == "client" else plain
        return plain
    if root[0] in ("import", "client"):
        if isinstance(node, ast.Call) and _py_effect(root, chain) == RUNS:
            return plain        # what a function it ran gave
        return ("client", _py_module_named(root, chain))
    if root[0] == "class":
        if isinstance(node, ast.Call) and len(chain) == 1:
            return root     # an instance of the project's class
        return plain
    if root[0] == "module":
        if len(chain) == 1 and not isinstance(node, ast.Call):
            return root
        if len(chain) >= 2:
            inner = _py_binding(ctx, root[1], chain[1], None, depth + 1)
            if len(chain) == 2 and not isinstance(node, ast.Call):
                return inner if inner[0] != "unknown" else plain
            if inner[0] == "class" and len(chain) == 2:
                return inner
            if inner[0] in ("client",):
                return inner
        return plain
    if _py_session_maker(ctx, rel, chain[0]) and isinstance(node, ast.Call):
        return ("client", "sqlalchemy.orm")
    if root[0] in ("framework", "memory", "object"):
        return root if len(chain) == 1 and not isinstance(node, ast.Call) else plain
    return plain


def _py_annotation_binding(ctx, rel, annotation, depth=0):
    """What a type annotation names, or None: a known library's type (Path, Session, Limiter), a class of the
    project, or a built-in type (a value). Optional[X] and X | None name X; list[...] and the like a value."""
    if annotation is None or depth > 4:
        return None
    if isinstance(annotation, ast.Subscript):
        head = _name(annotation.value)
        if head in ("Optional", "Union", "Annotated"):
            inner = getattr(annotation.slice, "value", annotation.slice)
            first = inner.elts[0] if isinstance(inner, ast.Tuple) else inner
            return _py_annotation_binding(ctx, rel, first, depth + 1)
        return ("value",)
    if isinstance(annotation, ast.BinOp):
        return _py_annotation_binding(ctx, rel, annotation.left, depth + 1)
    chain = _py_chain(annotation) if isinstance(annotation, (ast.Name, ast.Attribute)) else []
    if not chain:
        return None
    binding = _py_binding(ctx, rel, chain[0], None, depth + 1)
    if binding[0] == "builtin" or chain[0] in ("dict", "list", "set", "tuple", "str", "int", "float", "bool",
                                               "bytes", "Any"):
        return ("value",)
    if binding[0] in ("import", "client"):
        if binding[1] in ("typing", "typing_extensions"):
            return ("value",)
        return ("client", binding[1])
    if binding[0] == "class":
        return binding
    if binding[0] == "module" and len(chain) == 2:
        inner = _py_binding(ctx, binding[1], chain[1], None, depth + 1)
        return inner if inner[0] in ("class", "client") else None
    return None


def _py_function_gives(ctx, bodies, depth):
    """What calling the project's functions gives: what their return annotation names, else the most telling of
    what they return (an object a package gives over a value)."""
    picks = []
    for other, body in bodies:
        named = _py_annotation_binding(ctx, other, getattr(body, "returns", None))
        if named is not None:
            picks.append(named)
            continue
        if depth > 4:
            continue
        for node in ast.walk(body):
            if isinstance(node, (ast.Return, ast.Yield)) and node.value is not None:
                picks.append(_py_classify(ctx, other, node.value, body, True, depth + 1))
    return _py_pick(picks) if picks else ("value",)


def _py_import_call(node):
    """The module a literal __import__("m") or importlib.import_module("m") loads, else None."""
    if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant) \
            and isinstance(node.args[0].value, str) and _name(node) in ("__import__", "import_module"):
        return node.args[0].value
    return None


def _py_session_maker(ctx, rel, name):
    """True for a session factory of the project (SessionLocal = sessionmaker(...)): making a session changes
    nothing."""
    files = [rel] + [item if isinstance(item, str) else item[0] for item in _imported_from(ctx, rel, name)]
    for other in files:
        tree = ctx.py_ast(other)
        for node in getattr(tree, "body", ()):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) \
                    and _name(node.value) in _PY_SESSION_MAKERS \
                    and any(isinstance(target, ast.Name) and target.id == name for target in node.targets):
                return True
    return False


class _PyScope:
    """The function being judged: its parameters' names (and those of the functions written inside it), whose calls
    are judged where the function is given."""

    def __init__(self, function):
        self.function = function
        self.params = {arg.arg for inner in ast.walk(function)
                       if isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
                       for arg in _py_all_args(inner)}


def _py_unfollowed(ctx, rel, function, depth, seen, keep=None, framework=False):
    """Why a Python function's code is not shown to only read, or None (a _Writes for a data change): its decorators
    (its registration as a route aside), its own FastAPI dependencies (followed through theirs), its calls (a function
    passed to a call that runs it judged as a call), the attributes it sets on an object that may be saved, and the
    properties of the project's objects it reads. Default values other than Depends run once, when the module
    loads."""
    scope = _PyScope(function)
    why = _py_around_why(ctx, rel, function, depth, seen, scope)
    if why:
        return why
    calls = [node for statement in function.body for node in ast.walk(statement) if isinstance(node, ast.Call)]
    for call in sorted(calls, key=lambda node: (node.lineno, node.col_offset)):
        if keep is not None and not keep(call):
            continue
        why = _py_call_why(ctx, rel, call, depth, seen, scope)
        if why:
            return why
    for statement in function.body:
        for node in ast.walk(statement):
            if keep is not None and not keep(node):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(
                node, (ast.AugAssign, ast.AnnAssign)) else []
            for target in targets:
                why = _py_attribute_set_why(ctx, rel, function, target)
                if why:
                    return why
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load) and isinstance(node.value, ast.Name):
                why = _py_property_why(ctx, rel, function, node, depth, seen)
                if why:
                    return why
    return None


def _py_attribute_set_why(ctx, rel, function, target):
    """An attribute set on an object that may be saved (user.visits += 1 on a row a session loaded: SQLAlchemy
    writes it on commit), or None. The framework's request and response, self, in-memory state and the project's own
    objects made in the code are no such object."""
    if not isinstance(target, ast.Attribute):
        return None
    chain = _py_chain(target)
    if not chain or chain[0] in ("self", "cls"):
        return None
    binding = _py_binding(ctx, rel, chain[0], function)
    if all(member[0] in ("framework", "memory", "class", "object", "module")
           for member in (binding[1] if binding[0] == "union" else (binding,))):
        return None
    if binding[0] == "value" and not _py_assigned(function, chain[0]):
        return None
    if binding[0] == "value" and all(isinstance(value, (ast.Dict, ast.List, ast.Set, ast.Tuple, ast.Constant))
                                     for value in _py_assigned(function, chain[0])):
        return None
    return "it sets %s, an attribute of an object that may be saved" % ".".join(chain)


def _py_property_why(ctx, rel, function, node, depth, seen):
    """An attribute read that the project's class computes (a property, or __getattr__ for one it does not define):
    followed. One of an object the analysis cannot place is not seen (see references/probes.md)."""
    binding = _py_binding(ctx, rel, node.value.id, function)
    found = []
    for member in (binding[1] if binding[0] == "union" else (binding,)):
        if member[0] != "class" or len(member) < 3:
            continue
        computed = _py_computed_attribute(ctx, member[1], member[2], node.attr)
        if computed:
            found.append(_follow(ctx, "py", rel, "%s.%s" % (node.value.id, node.attr), depth, seen, bodies=computed))
    return _worse(found)


def _py_class_nodes(ctx, rel, name, depth=0):
    """[(file, ClassDef)] for a class of the project and its bases that are the project's."""
    found = []
    for other, node in _py_classes(ctx).get(name, ()):
        if other != rel and rel is not None:
            continue
        found.append((other, node))
        if depth < 4:
            for base in node.bases:
                base_name = _name(base)
                if base_name and base_name not in _PY_PLAIN_BASES:
                    found += _py_class_nodes(ctx, None, base_name, depth + 1)
    return found


def _py_class_methods(ctx, rel, cls, name):
    """[(file, FunctionDef)] for the method `name` of a class of the project (or of its project bases)."""
    return [(other, item) for other, node in _py_class_nodes(ctx, rel, cls) for item in node.body
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == name]


def _py_computed_attribute(ctx, rel, cls, attr):
    """[(file, FunctionDef)] for the code reading attr of an instance of a project class runs: a property of that
    name, or __getattr__ when the class defines no such attribute."""
    defined = False
    for other, node in _py_class_nodes(ctx, rel, cls):
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == attr:
                if any(_name(decorator) in ("property", "cached_property") for decorator in item.decorator_list):
                    return [(other, item)]
                defined = True
            elif isinstance(item, (ast.Assign, ast.AnnAssign)) and any(
                    isinstance(target, ast.Name) and target.id == attr
                    for target in (item.targets if isinstance(item, ast.Assign) else [item.target])):
                defined = True
    if defined:
        return []
    return _py_class_methods(ctx, rel, cls, "__getattr__") + _py_class_methods(ctx, rel, cls, "__getattribute__")


def _py_around_why(ctx, rel, function, depth, seen, scope):
    """The decorators and own FastAPI dependencies of a Python function."""
    for decorator in function.decorator_list:
        why = _py_decorator_why(ctx, rel, function, decorator, depth, seen)
        if why:
            return why
    for node in _py_own_dependencies(ctx, function):
        why = _py_dependency_why(ctx, rel, function, node, depth, seen)
        if why:
            return why
    return None


def _py_own_dependencies(ctx, function):
    """The targets of Depends(...) and Security(...) on a function's parameters (their defaults and Annotated types,
    aliases followed) and in its decorators (dependencies=[...] on its route)."""
    roots = [_resolved(ctx, a.annotation) for a in _py_all_args(function) if a.annotation is not None]
    roots += list(function.args.defaults) + [d for d in function.args.kw_defaults if d is not None]
    roots += function.decorator_list
    found = []
    for root in roots:
        for node in ast.walk(root):
            if isinstance(node, ast.Call) and _name(node) in ("Depends", "Security") and node.args:
                found.append(node.args[0])
    return found


def _py_dependency_why(ctx, rel, function, node, depth, seen):
    """A dependency of the route's own: the project's function or class is followed; a known library's (a security
    scheme, OAuth2PasswordBearer and the like) counts; any other is unresolved."""
    if isinstance(node, ast.Call):
        return _py_call_why(ctx, rel, node, depth, seen, _PyScope(function))
    chain = _py_chain(node)
    if not chain:
        return "it depends on code the analysis cannot follow"
    label = ".".join(chain)
    if len(chain) == 1 and _own_definitions(ctx, "py", rel, chain[0]):
        return _follow(ctx, "py", rel, chain[0], depth, seen)
    binding = _py_binding(ctx, rel, chain[0], None)
    if binding[0] == "module" and len(chain) == 2:
        bodies = [(path, body) for path, kind, body in events.definitions(ctx).get(chain[1], ())
                  if path == binding[1] and kind == "py"]
        if bodies:
            return _follow(ctx, "py", rel, label, depth, seen, bodies=bodies)
        binding = _py_binding(ctx, binding[1], chain[1], None)
    if binding[0] == "class":
        return _py_make_why(ctx, rel, binding, label, depth, seen)
    if binding[0] in ("import", "client"):
        effect = _py_effect(binding, chain)
        if effect in (READ, RUNS):
            return None
        if effect == WRITE:
            return _Writes("it depends on %s, a %s call that changes data" % (label, binding[1]))
        return "it depends on %s, imported from %s, whose code is not in the project" % (label, binding[1])
    return "it depends on %s, whose code is not in the project" % label


def _py_decorator_why(ctx, rel, function, decorator, depth, seen):
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    chain = _py_chain(target) if isinstance(target, (ast.Attribute, ast.Name)) else []
    if not chain:
        return "it is wrapped by a decorator the analysis cannot follow"
    name = chain[-1]
    if len(chain) > 1 and name in _PY_ROUTE_DECORATORS:
        return None     # its registration as a route (its own dependencies are judged with the function's)
    if len(chain) == 1 and _own_definitions(ctx, "py", rel, name):
        return _follow(ctx, "py", rel, name, depth, seen)
    binding = _py_binding(ctx, rel, chain[0], None)
    if binding[0] == "builtin":
        return None
    if binding[0] == "module" and len(chain) == 2:
        bodies = [(path, body) for path, kind, body in events.definitions(ctx).get(name, ())
                  if path == binding[1] and kind == "py"]
        if bodies:
            return _follow(ctx, "py", rel, ".".join(chain), depth, seen, bodies=bodies)
        binding = _py_binding(ctx, binding[1], chain[1], None)
    if binding[0] == "class" and len(binding) > 2 and len(chain) == 2:
        bodies = _py_class_methods(ctx, binding[1], binding[2], name)
        if bodies:
            return _follow(ctx, "py", rel, ".".join(chain), depth, seen, bodies=bodies)
        known = _py_class_library(ctx, binding[1], binding[2])
        if known is not None:
            binding = ("client", known)
    if binding[0] in ("import", "client"):
        effect = _py_effect(binding, chain)
        if effect in (READ, RUNS):
            return None
        return "it is wrapped by %s, from %s, whose code is not in the project" % (".".join(chain), binding[1])
    return "it is wrapped by %s, whose code is not in the project" % ".".join(chain)


# A function's registration with the framework (as a route, a middleware, an exception or event handler).
_PY_ROUTE_DECORATORS = frozenset(("get", "post", "put", "patch", "delete", "head", "options", "api_route", "route",
                                  "websocket", "trace", "middleware", "exception_handler", "on_event"))


def _py_module_named(binding, chain):
    """The module a chain through an import names, as the table knows it: from http import client and
    client.HTTPSConnection, or import http.client and http.client.HTTPSConnection, are http.client."""
    if binding[0] == "import" and binding[2] is not None:
        longer = binding[1] + "." + binding[2]
        if _library(_PY_LIBRARIES, longer) is not None and longer not in ("typing.cast",):
            return longer
        return binding[1]
    if binding[0] == "import":
        rest = chain[1:-1] if len(chain) > 1 else []
        for cut in range(len(rest), 0, -1):
            candidate = ".".join([binding[1]] + rest[:cut])
            if _library(_PY_LIBRARIES, candidate) is not None:
                return candidate
    return binding[1]


def _py_effect(binding, chain):
    """A known library call's effect for a call through a binding: a name a module exports (from M import f: f(...)),
    a module's function (M.a.f(...), the longest module path the table knows), or a method of an object the module
    gives (its name)."""
    module = binding[1]
    if binding[0] == "import" and binding[2] is not None:
        if len(chain) == 1:
            return _known(_PY_LIBRARIES, module, binding[2])
        if _library(_PY_LIBRARIES, module + "." + binding[2]) is not None:
            return _known(_PY_LIBRARIES, module + "." + binding[2], chain[-1])
        return _known(_PY_LIBRARIES, module, chain[-1])
    if binding[0] == "import":
        rest = chain[1:]
        for cut in range(len(rest) - 1, -1, -1):
            candidate = ".".join([module] + rest[:cut])
            if _library(_PY_LIBRARIES, candidate) is not None:
                return _known(_PY_LIBRARIES, candidate, rest[-1] if rest else chain[-1])
        return None
    return _known(_PY_LIBRARIES, module, chain[-1])


def _py_takes_callbacks(call, effect):
    func = call.func
    if effect == RUNS:
        return True
    return isinstance(func, ast.Name) and func.id in _PY_CALLBACK_CALLS


def _py_ref_why(ctx, rel, node, depth, seen, function):
    """Why a Python function given to be called (map(f, rows), run_in_threadpool(f), partial(f)) is not shown to
    only read: the project's is followed, a known library's counts by its effect, another package's is unresolved;
    a value is no function to judge."""
    if isinstance(node, ast.Name):
        if _own_definitions(ctx, "py", rel, node.id):
            return _follow(ctx, "py", rel, node.id, depth, seen)
        if node.id in _PY_READ_CALLABLES:
            return None
        held = [side for value in (_py_assigned(function, node.id) if function is not None else [])
                for side in _py_sides(value) if not _py_nothing(side)
                and not (isinstance(side, ast.Name) and side.id == node.id)]
        if held and depth < SAFETY_DEPTH and all(isinstance(side, (ast.Name, ast.Attribute)) for side in held) \
                and any(isinstance(value, (ast.BoolOp, ast.IfExp)) for value in _py_assigned(function, node.id)):
            return _worse([_py_ref_why(ctx, rel, side, depth + 1, seen, function) for side in held])
    chain = _py_chain(node)
    if not chain:
        return None
    binding = _py_binding(ctx, rel, chain[0], function)
    if binding[0] == "module" and len(chain) == 2:
        bodies = [(path, body) for path, kind, body in events.definitions(ctx).get(chain[1], ())
                  if path == binding[1] and kind == "py"]
        if bodies:
            return _follow(ctx, "py", rel, ".".join(chain), depth, seen, bodies=bodies)
    if binding[0] == "class" and len(chain) == 2 and len(binding) > 2:
        bodies = _py_class_methods(ctx, binding[1], binding[2], chain[1])
        if bodies:
            return _follow(ctx, "py", rel, ".".join(chain), depth, seen, bodies=bodies)
    if binding[0] == "import":
        effect = _py_effect(binding, chain)
        if effect in (READ, RUNS):
            return None
        if effect == WRITE:
            return _Writes("it passes %s to be called, a %s call that changes data" % (".".join(chain), binding[1]))
        return "it passes %s to be called, imported from %s, whose code is not in the project" % (
            ".".join(chain), binding[1])
    if binding[0] == "client" and len(chain) > 1:
        effect = _py_effect(binding, chain)
        if effect in (READ, RUNS):
            return None
        return "it passes %s to be called, whose code the analysis cannot follow" % ".".join(chain)
    return None


def _py_call_why(ctx, rel, call, depth, seen, scope):
    """Why a Python call is not shown to only read, or None; then the functions it is given, when it runs them."""
    why, effect = _py_call_itself(ctx, rel, call, depth, seen, scope)
    if why:
        return why
    every = effect == "project" or _py_takes_callbacks(call, effect)
    for arg in list(call.args) + [keyword.value for keyword in call.keywords]:
        if isinstance(arg, (ast.Name, ast.Attribute)) and (every or _py_project_function(ctx, rel, arg,
                                                                                         scope.function)):
            why = _py_ref_why(ctx, rel, arg, depth, seen, scope.function)
            if why:
                return why
    return None


def _py_project_function(ctx, rel, node, function):
    """True when a name or member given to a call is the project's function or class method (df.apply(f)): the call
    may call it, as any function given whole may be."""
    chain = _py_chain(node)
    return bool(chain) and _py_binding(ctx, rel, chain[0], function)[0] in ("module", "class")


def _py_call_itself(ctx, rel, call, depth, seen, scope):
    """(why or None, effect) for a call."""
    func = call.func
    if isinstance(func, ast.Name):
        name = func.id
        if _own_definitions(ctx, "py", rel, name):
            return _follow(ctx, "py", rel, name, depth, seen), "project"
        if name in scope.params:
            return None, None       # a function the caller gives: judged where it is given
        held = [side for value in (_py_assigned(scope.function, name) if scope.function is not None else [])
                for side in _py_sides(value) if not _py_nothing(side)]
        if held and all(isinstance(value, ast.Lambda) for value in held):
            return None, READ       # a lambda: its code is read where it is written
        if held and all(isinstance(value, ast.Name) and _own_definitions(ctx, "py", rel, value.id) for value in held):
            for value in held:
                why = _follow(ctx, "py", rel, value.id, depth, seen)
                if why:
                    return why, "project"
            return None, "project"
        binding = _py_binding(ctx, rel, name, scope.function)
        if name == "text" and call.args and binding[0] in ("import", "unknown"):
            return _py_sql_why(ctx, rel, call.args[0]), READ
        if name == "select" and binding[0] in ("import", "unknown"):
            return _py_select_why(call), READ
        if name == "open" and binding[0] == "builtin":
            return _py_open_why(call), READ
        if name == "__import__" and binding[0] == "builtin":
            return (None if _py_import_call(call) else "it calls __import__ with a module chosen while it runs"), READ
        if binding[0] == "builtin":
            return None, READ
        if binding[0] == "class":
            return (_py_make_why(ctx, rel, binding, name, depth, seen) if len(binding) > 2 else None), READ
        if _py_session_maker(ctx, rel, name):
            return None, READ
        if binding[0] == "client":
            return _py_made_why(ctx, rel, name, scope.function, depth, seen), None
        if binding[0] in ("import", "client"):
            effect = _py_effect(binding, [name])
            if effect in (SQL, MODE, MODE0, FILE, HTTP, URLOPEN) and _py_unpacked(call):
                return _UNPACKED % name, effect
            if effect == SQL:
                return _py_sql_why(ctx, rel, call.args[0] if call.args else _py_keyword(call, "sql")), SQL
            if effect in (MODE, MODE0, FILE):
                return _py_file_why(call, effect, name, 0 if effect == MODE0 else 1), READ
            if effect == HTTP:
                return _py_http_why(call, name), READ
            if effect == URLOPEN:
                return _py_urlopen_why(ctx, rel, call, scope.function, name), READ
            return _judged(effect, name, binding[1]), effect
        if binding[0] == "framework":
            return None, READ
        if binding[0] == "import-project":
            return "it calls %s, imported from %s, which is not found in the project" % (name, binding[1]), None
        return "it calls %s, which the project does not define (a value or a callback the analysis cannot follow)" \
            % name, None
    if isinstance(func, ast.Attribute):
        chain = _py_chain(call)
        return _py_method_why(ctx, rel, call, chain or [func.attr], depth, seen, scope)
    return "it calls a function chosen while it runs, which the analysis cannot follow", None


def _py_file_why(call, effect, what, position):
    """MODE: a file opened in a writing mode is a write (its mode at args[position] or mode=); FILE: a frame written
    to a path (an argument given) is a write."""
    if effect == FILE:
        written = call.args or any(keyword.arg in ("path", "path_or_buf", "file", "fname", "name", "con", "filename",
                                                   "buf", "excel_writer", "path_or_buffer", "destination_table")
                                   for keyword in call.keywords)
        return _Writes("it writes a file (%s)" % what) if written else None
    mode = call.args[position] if len(call.args) > position else next(
        (keyword.value for keyword in call.keywords if keyword.arg == "mode"), None)
    if mode is None or isinstance(mode, ast.Constant) and isinstance(mode.value, str) \
            and not set(mode.value) & set("wax+"):
        return None
    return (_Writes("it opens a file to write (%s)" % what) if isinstance(mode, ast.Constant)
            else "it opens a file with a mode the analysis cannot read")


def _py_made_why(ctx, rel, name, function, depth, seen):
    """For a call of a name holding what a library's call made (f = cast(Any, purge); p = partial(save, 1)): judged by
    what it runs, the functions that call was given; a name for another function (f = os.remove) is that function;
    anything else is unresolved."""
    values = (_py_assigned(function, name) if function is not None else []) or _py_module_assigned(ctx, rel, name)
    judged = []
    for value in values:
        if isinstance(value, ast.Await):
            value = value.value
        if isinstance(value, (ast.Name, ast.Attribute)):
            why = _py_ref_why(ctx, rel, value, depth, seen, function)
            if why is None and isinstance(value, ast.Attribute):
                chain = _py_chain(value)
                binding = _py_binding(ctx, rel, chain[0], function) if chain else ("unknown",)
                if binding[0] in ("import", "client") and _py_effect(binding, chain) not in (READ, RUNS):
                    why = "it calls %s, which is %s, not known to only read" % (name, ".".join(chain))
            judged.append(why)
        elif isinstance(value, ast.Call):
            given = [arg for arg in list(value.args) + [keyword.value for keyword in value.keywords]
                     if isinstance(arg, (ast.Name, ast.Attribute, ast.Lambda))]
            for arg in given:
                if isinstance(arg, ast.Lambda):
                    for inner in ast.walk(arg.body):
                        if isinstance(inner, ast.Call):
                            judged.append(_py_call_why(ctx, rel, inner, depth, seen, _PyScope(function or arg)))
                else:
                    chain = _py_chain(arg)
                    target = _py_binding(ctx, rel, chain[0], function) if chain else ("unknown",)
                    if target[0] in ("value", "memory", "builtin", "framework") and not (
                            isinstance(arg, ast.Name) and _own_definitions(ctx, "py", rel, arg.id)):
                        continue        # a value given to it, no function
                    judged.append(_py_ref_why(ctx, rel, arg, depth, seen, function) or (
                        None if target[0] not in ("unknown",) else
                        "it calls %s, made from %s, which the analysis cannot place" % (name, ".".join(chain))))
    if not judged:
        return "it calls %s, a function a library made, whose code the analysis cannot follow" % name
    return next((why for why in judged if why), None)


def _py_http_why(call, what):
    """conn.request("POST", "/"): judged by its method, a literal one only."""
    method = call.args[0] if call.args else next((keyword.value for keyword in call.keywords
                                                  if keyword.arg == "method"), None)
    if isinstance(method, ast.Constant) and isinstance(method.value, str):
        if method.value.upper() in ("GET", "HEAD", "OPTIONS"):
            return None
        return _Writes("it sends a %s request (%s)" % (method.value.upper(), what))
    return "it calls %s with a method the analysis cannot read" % what


def _py_unpacked(call):
    """True when a call takes arguments unpacked from a value (f(*args), f(**options)): which of them it gets cannot
    be read."""
    return any(isinstance(arg, ast.Starred) for arg in call.args) or any(
        keyword.arg is None for keyword in call.keywords)


_UNPACKED = "it calls %s with arguments unpacked from a value, which the analysis cannot read"


def _py_keyword(call, name, position=None):
    """The value a call gives a parameter, by position or by name, else None."""
    if position is not None and len(call.args) > position:
        return call.args[position]
    return next((keyword.value for keyword in call.keywords if keyword.arg == name), None)


def _py_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def _py_urlopen_why(ctx, rel, call, function, what):
    """urllib.request.urlopen(url, data=None): a GET to another service reads. Data, or a Request with data or with
    a method other than GET or HEAD, sends a request that writes; a target the analysis cannot see (a parameter, a
    Request it does not build) is unresolved."""
    data = _py_keyword(call, "data", 1)
    if data is not None and not _py_none(data):
        return _Writes("it sends data with %s (a POST request to another service)" % what)
    target = _py_keyword(call, "url", 0)
    return _py_url_target_why(ctx, rel, target, function, what, 0)


def _py_url_target_why(ctx, rel, node, function, what, depth):
    if node is not None and _py_text(node, function, depth):
        return None         # a URL as text: a GET
    if isinstance(node, ast.Call) and _py_urllib_request(ctx, rel, node, function):
        return _py_request_why(node, what)
    if isinstance(node, ast.Name) and function is not None and depth < 4 and node.id not in {
            arg.arg for arg in _py_all_args(function)} and not _py_changed(function, node.id, ("data", "method")):
        values = _py_assigned(function, node.id)
        if values:
            return _worse([_py_url_target_why(ctx, rel, value, function, what, depth + 1) for value in values])
    return "it calls %s with a request the analysis cannot read" % what


def _py_urllib_request(ctx, rel, call, function):
    """True when a call makes urllib.request's Request: through the binding in effect where it is used (a function's
    own import first), never a Request another module gives."""
    chain = _py_chain(call)
    if not chain or chain[-1] != "Request":
        return False
    binding = _py_binding(ctx, rel, chain[0], function)
    if binding[0] != "import":
        return False
    if len(chain) == 1:
        return binding[1:3] == ("urllib.request", "Request")
    return _py_module_named(binding, chain) == "urllib.request"


def _py_request_why(call, what):
    """A urllib Request: one with data, or with a method other than GET or HEAD, writes."""
    if _py_unpacked(call):
        return _UNPACKED % "a Request"
    data = _py_keyword(call, "data", 1)
    if data is not None and not _py_none(data):
        return _Writes("it sends data with %s (a request with a body, to another service)" % what)
    method = _py_keyword(call, "method", 5)
    if method is None or _py_none(method):
        return None
    if isinstance(method, ast.Constant) and isinstance(method.value, str):
        return None if method.value.upper() in ("GET", "HEAD") else _Writes(
            "it sends a %s request with %s" % (method.value.upper(), what))
    return "it calls %s with a method the analysis cannot read" % what


def _py_text(node, function, depth=0):
    """True for text the code builds: a string, an f-string, text joined with + or %, a name only ever given text."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _py_text(node.left, function, depth) or (isinstance(node.op, ast.Add)
                                                       and _py_text(node.right, function, depth))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _py_text(node.func.value, function, depth)
    if isinstance(node, ast.Name) and function is not None and depth < 4 and node.id not in {
            arg.arg for arg in _py_all_args(function)}:
        values = _py_assigned(function, node.id)
        return bool(values) and all(_py_text(value, function, depth + 1) for value in values)
    return False


def _py_changed(function, name, attributes):
    """True when a function sets one of the given attributes on a name (req.data = ...)."""
    return any(isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store) and node.attr in attributes
               and isinstance(node.value, ast.Name) and node.value.id == name for node in ast.walk(function))


def _py_open_why(call):
    """open(path) reads; open(path, "w") (or "a", "x", "+") writes a file."""
    if _py_unpacked(call):
        return _UNPACKED % "open"
    mode = call.args[1] if len(call.args) > 1 else next((keyword.value for keyword in call.keywords
                                                         if keyword.arg == "mode"), None)
    if mode is None:
        return None
    if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
        return _Writes("it opens a file to write") if set(mode.value) & set("wax+") else None
    return "it opens a file with a mode the analysis cannot read"


def _py_make_why(ctx, rel, binding, label, depth, seen):
    """Making an instance of a project class: plain (no code of its own, every base the project's, a plain one or a
    known library's) counts; its __init__, __new__ and __post_init__ (and a base's) are followed; a base whose code is
    not in the project is unresolved."""
    plain = _py_plain_class(ctx, binding[1], binding[2])
    if not plain:
        return None
    if "code is not in the project" in plain:
        return plain
    bodies = [body for method in ("__new__", "__init__", "__post_init__") + _PY_IMPLICIT
              for body in _py_class_methods(ctx, binding[1], binding[2], method)]
    bodies += [(other, item) for other, node in _py_class_nodes(ctx, binding[1], binding[2]) for item in node.body
               if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
               and any(_name(decorator) in ("property", "cached_property") for decorator in item.decorator_list)]
    return _follow(ctx, "py", rel, label, depth, seen, bodies=bodies) if bodies else None


# Methods Python runs on an instance without a call naming them (with, for, [], ==, f"{x}", del, await, ...): once
# the route makes an instance, any of them may run, so they are followed with __init__, as its properties are.
_PY_IMPLICIT = ("__enter__", "__exit__", "__aenter__", "__aexit__", "__iter__", "__next__", "__aiter__", "__anext__",
                "__await__", "__getitem__", "__setitem__", "__delitem__", "__contains__", "__len__", "__bool__",
                "__eq__", "__ne__", "__lt__", "__le__", "__gt__", "__ge__", "__hash__", "__str__", "__repr__",
                "__format__", "__bytes__", "__index__", "__int__", "__float__", "__del__", "__call__",
                "__getattr__", "__getattribute__", "__setattr__", "__delattr__", "__get__", "__set__")


def _py_sql_why(ctx, rel, node):
    """The SQL a statement holds: a string, text('...'), or a module constant holding one of those."""
    if isinstance(node, ast.Call) and _name(node) == "text" and node.args:
        node = node.args[0]
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return sql_reads(node.value)
    if isinstance(node, ast.Name):
        values = _py_module_assigned(ctx, rel, node.id)
        if len(values) == 1:
            value = values[0]
            if isinstance(value, ast.Call) and _name(value) == "text" and value.args:
                value = value.args[0]
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                return sql_reads(value.value)
            if isinstance(value, ast.Call) and _name(value) == "select":
                return _py_select_why(value)
    return "it runs SQL the analysis cannot read"


def _py_select_why(call):
    """select(...) builds a read; a func.<name>(...) in it runs that database function, which must be a read-only
    built-in."""
    for node in ast.walk(call):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            chain = _py_chain(node)
            if chain[:1] == ["func"] and chain[-1].lower() not in _READ_ONLY_CALLS:
                return "it runs the database function %s, which is not a read-only built-in" % chain[-1]
    return None


def _py_statement_why(ctx, rel, call, first=None):
    """For a call that runs a statement (execute, scalar, scalars, ...): its first argument (or the one given)
    judged: SQL text, a module constant holding text or a select, a select(...) builder."""
    first = call.args[0] if first is None else first
    if isinstance(first, ast.Call) and _name(first) == "text":
        return _py_sql_why(ctx, rel, first)
    if isinstance(first, ast.Constant) or isinstance(first, ast.Name) and len(_py_module_assigned(ctx, rel,
                                                                                                    first.id)) == 1:
        return _py_sql_why(ctx, rel, first)
    root = first
    while isinstance(root, ast.Call) and isinstance(root.func, ast.Attribute):
        root = root.func.value
    if isinstance(root, ast.Call) and _name(root) == "select":
        return _py_select_why(first)
    return "it runs a statement the analysis cannot read"


def _py_shape_reads(ctx, rel, call, chain):
    """True for a method of a known read-only builder, told by the chain it ends: Supabase's reading steps on a chain
    that names a table, a database function, auth or storage; a result of a statement the code ran (execute(...)
    .scalars().all()); a Django manager's reads on a model of the project."""
    name = chain[-1]
    lowered = [part.lower() for part in chain]
    if name in _SUPABASE_AUTH_READS and "auth" in lowered[1:]:
        return True
    if name in _STORAGE_READS and "storage" in lowered[1:]:
        return True
    if (set(chain[:-1]) & _SUPABASE_MARKS or name in _SUPABASE_MARKS) and name in _SUPABASE_READS:
        return True     # a supabase-py chain: its writing steps (insert, update, delete) are writes already
    if name in _PY_RESULT_METHODS and any(part in _PY_STATEMENT_METHODS for part in chain[1:-1]):
        return True
    if "objects" in chain[1:-1] and name in _PY_ORM_READS and chain[0] in _py_classes(ctx):
        return True
    return False


def _py_held_query_reads(ctx, rel, call, chain, function):
    """True for a step of a query held in a name (q = sb.table("t").select("*"); q = q.eq("a", 1); q.execute()) when
    every value the name is given is a call: a chain that starts elsewhere, each with this call's steps a known
    read-only builder's (_py_shape_reads), or the name's own query with steps added. Each step added (q.eq(...)) is
    a call of its own, judged the same way, and a writing one (q.insert(...)) is a write already (writes())."""
    root = chain[0]
    values = [value for value in _py_assigned(function, root) if not _py_none(value)]
    if not values or root in {arg.arg for arg in _py_all_args(function)} \
            or not all(isinstance(value, ast.Call) for value in values):
        return False
    held = [_py_chain(value) for value in values]
    bases = [kept for kept in held if kept and kept[0] != root]
    if not bases or not all(held):
        return False
    return all(_py_shape_reads(ctx, rel, call, kept + chain[1:]) for kept in bases)


def _py_method_why(ctx, rel, call, chain, depth, seen, scope, binding=None):
    """(why or None, effect) for a method call. In order: a statement it runs (SQL text, a select); a function of the
    project's module or a method of the project's class (followed; __getattr__ for one the class does not define); a
    known read-only builder's step (_py_shape_reads); then by what its receiver is: a known library's module or
    object (its known calls), in-memory state kept at the module's level (any method of a dict, a set, a list), a
    value of the code's own (the methods of built-in values), the framework's request and response; else
    unresolved."""
    name = chain[-1]
    what = ".".join(chain[-4:])
    if name in _PY_STATEMENT_METHODS and call.args and not (set(chain[:-1]) & _SUPABASE_MARKS):
        return _py_statement_why(ctx, rel, call), READ
    if name == "rpc":
        return None, READ     # writes() reads the database function's body
    root = chain[0] if _py_root(call) is not None else ""
    if binding is None:
        binding = _py_binding(ctx, rel, root, scope.function) if root else _py_classify(
            ctx, rel, call.func.value, scope.function, True, 0)
    if binding[0] == "union":
        found = [_py_method_why(ctx, rel, call, chain, depth, seen, scope, binding=member) for member in binding[1]]
        effects = {effect for _why, effect in found}
        return _worse([why for why, _effect in found]), (effects.pop() if len(effects) == 1 else None)
    loaded = _py_import_call(_py_root_call(call.func.value))
    called = _py_root_call(call.func.value)
    module_gives = _py_module_call_gives(ctx, rel, call.func.value, scope.function, 0)
    if module_gives is not None and module_gives[0] in ("client", "class", "value"):
        binding, chain = module_gives, ["(%s)" % ".".join(chain[:2])] + chain[2:]
    elif loaded is not None:
        binding = _py_classify(ctx, rel, call.func.value, scope.function, True, 0)
        chain = ["(%s)" % loaded] + chain[1:]
    elif called is not None and isinstance(called.func, ast.Name) and binding[0] in ("module", "unknown") \
            and _own_definitions(ctx, "py", rel, called.func.id):
        binding = _py_function_gives(ctx, _own_definitions(ctx, "py", rel, called.func.id), 0)
        if binding[0] == "value" and len(chain) == 2:
            binding = ("value",)
    if binding[0] == "module":
        target, rest = binding[1], chain[1:]
        if len(rest) == 1:
            bodies = [(path, body) for path, kind, body in events.definitions(ctx).get(name, ())
                      if path == target and kind == "py"]
            if bodies:
                return _follow(ctx, "py", rel, what, depth, seen, bodies=bodies), "project"
            if any(node.name == name for node in getattr(ctx.py_ast(target), "body", ())
                   if isinstance(node, ast.ClassDef)):
                inner = ("class", target, name)
                return _py_make_why(ctx, rel, inner, what, depth, seen), READ
        if len(rest) >= 2:
            inner = _py_binding(ctx, target, rest[0], None)
            if inner[0] not in ("unknown",):
                binding, chain = inner, [rest[0]] + rest[1:]
    if binding[0] == "class" and len(binding) > 2 and len(chain) == 3:
        typed = _py_class_attribute(ctx, binding[1], binding[2], chain[1])
        if typed is not None:
            binding, chain = typed, [chain[1], name]
    if binding[0] == "class" and len(binding) > 2 and len(chain) == 2:
        bodies = _py_class_methods(ctx, binding[1], binding[2], name)
        if not bodies and not any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == name
                                  for _other, node in _py_class_nodes(ctx, binding[1], binding[2])
                                  for item in node.body):
            bodies = _py_class_methods(ctx, binding[1], binding[2], "__getattr__")
        if bodies:
            return _follow(ctx, "py", rel, what, depth, seen, bodies=bodies), "project"
    if _py_shape_reads(ctx, rel, call, chain):
        return None, READ
    if root and binding[0] in ("value", "client") and scope.function is not None \
            and _py_held_query_reads(ctx, rel, call, chain, scope.function):
        return None, READ
    if binding[0] == "import" and any(isinstance(node, ast.Call) for node in ast.walk(call.func.value)):
        given = _py_classify(ctx, rel, call.func.value, scope.function, True, 0)
        if given[0] == "client":    # a method of what a module's call gave (os.getenv(...).strip()), not the module's
            binding, chain = given, ["(%s)" % ".".join(chain[:-1]), name]
    if binding[0] in ("import", "client"):
        effect = _py_effect(binding, chain)
        if effect is None and binding[1] == "stripe" and name.startswith(_STRIPE_READ_PREFIXES) \
                and not set(events.words(name)) & _WRITE_WORDS:
            effect = READ
        if effect in (SQL, MODE, MODE0, FILE, HTTP, URLOPEN) and _py_unpacked(call):
            return _UNPACKED % what, effect
        if effect == SQL:
            statement = call.args[0] if call.args else _py_keyword(call, "sql")
            if statement is None:
                return (None if not call.keywords else "it calls %s with SQL the analysis cannot read" % what), SQL
            return _py_statement_why(ctx, rel, call, statement), SQL
        if effect in (MODE, MODE0, FILE):
            return _py_file_why(call, effect, what, 0 if effect == MODE0 else 1), READ
        if effect == HTTP:
            return _py_http_why(call, what), READ
        if effect == URLOPEN:
            return _py_urlopen_why(ctx, rel, call, scope.function, what), READ
        if effect is None and binding[0] == "client" and _library(_PY_LIBRARIES, binding[1]) is not None \
                and name in _PY_MEMORY_METHODS:
            return None, READ   # a value a known library's call gave (a response body, a row): its built-in methods
        return _judged(effect, what, binding[1], method=len(chain) > 1 and binding[0] == "client"), effect
    if binding[0] == "builtin":
        return None, READ
    if binding[0] == "memory":
        return (None if name in _PY_STATE_METHODS else "it calls %s, a method not known to only read" % what), None
    if binding[0] == "framework":
        return None, READ
    if binding[0] in ("value", "param") or not root:
        if name in _PY_MEMORY_METHODS or (binding[0] == "value" and name in _PY_STATE_METHODS):
            return None, READ
        return "it calls %s, a method not known to only read" % what, None
    if binding[0] == "class" and len(binding) > 2:
        known = _py_class_library(ctx, binding[1], binding[2])
        if known is not None:
            effect = _known(_PY_LIBRARIES, known, name)
            return _judged(effect, what, known, method=True), effect
        return "it calls %s, a method the project's class does not define" % what, None
    if binding[0] == "import-project":
        return "it calls %s, on a module imported from %s, which is not found in the project" % (
            what, binding[1]), None
    return "it calls %s, a method of %s, which the analysis cannot place" % (what, root), None


def _py_classes(ctx):
    """{class name: [(file, ClassDef)]} across the project's Python files."""
    def build():
        found = {}
        for rel in events.py_files(ctx):
            tree = ctx.py_ast(rel)
            for node in ast.walk(tree) if tree is not None else ():
                if isinstance(node, ast.ClassDef):
                    found.setdefault(node.name, []).append((rel, node))
        return found
    return _cached(ctx, "py_classes", build)


def _py_class_attribute(ctx, rel, cls, attr):
    """What an attribute of a project class's instance is: by its annotation in the class (rows: pd.DataFrame), else
    by what its methods set it to (self.body = body: a value its caller gives), or None."""
    for other, node in _py_class_nodes(ctx, rel, cls):
        for item in node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) and item.target.id == attr:
                return _py_annotation_binding(ctx, other, item.annotation)
    for other, node in _py_class_nodes(ctx, rel, cls):
        for method in node.body:
            if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for inner in ast.walk(method):
                if isinstance(inner, ast.Assign) and any(
                        isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                        and target.value.id == "self" and target.attr == attr for target in inner.targets):
                    found = _py_classify(ctx, other, inner.value, method, True, 1)
                    return ("value",) if found[0] in ("param", "framework") else found
    return None


def _py_class_library(ctx, rel, cls):
    """The known library a project class's base comes from (class AppLimiter(Limiter)), else None."""
    for other, node in _py_class_nodes(ctx, rel, cls):
        for base in node.bases:
            chain = _py_chain(base)
            if chain:
                binding = _py_binding(ctx, other, chain[0], None)
                if binding[0] in ("import", "client") and _library(_PY_LIBRARIES, binding[1]) is not None:
                    return binding[1]
    return None


def _py_known_base(ctx, rel, base):
    """True for a base class a known library gives (DeclarativeBase, Base = declarative_base(), BaseModel)."""
    chain = _py_chain(base)
    if not chain:
        return False
    binding = _py_binding(ctx, rel, chain[0], None)
    return binding[0] in ("import", "client") and _library(_PY_LIBRARIES, binding[1]) is not None


def _py_plain_class(ctx, rel, name, depth=0):
    """None when `name` is no class of the project rel can reach; "" when making one runs none of the project's code
    (no method of its own nor in its bases, every base one of the project or a plain built-in one); else why not."""
    reach = {rel} | {item if isinstance(item, str) else item[0] for item in _imported_from(ctx, rel, name)}
    classes = [(other, node) for other, node in _py_classes(ctx).get(name, ()) if other in reach]
    if not classes:
        return None
    for other, node in classes:
        if any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) for item in node.body):
            return "it makes a %s, whose methods the analysis does not follow" % name
        for base in node.bases:
            base_name = _name(base)
            if base_name in _PY_PLAIN_BASES:
                continue
            inherited = _py_plain_class(ctx, other, base_name, depth + 1) if base_name and depth < DEPTH else None
            if inherited is None and base_name and _py_known_base(ctx, other, base):
                continue
            if inherited is None:
                return "it makes a %s, whose base %s's code is not in the project" % (name, base_name or "class")
            if inherited:
                return "it makes a %s, whose base %s has methods the analysis does not follow" % (name, base_name)
    return ""


# Code every request runs (decision 1): code counts as app-wide only when a visit to the entry page runs it too:
# app-wide middleware and dependencies, Next.js's middleware when its matcher covers /, and the site's own entry page.
# Any visitor's request runs it, and the scan's requests run it no more than a visit does, so it does not block
# routes: the plan lists it, and says when it writes. Code that runs before some routes only (middleware mounted on a
# path, a router's own middleware and dependencies, app.param, app.all on a path, Next.js middleware whose matcher
# leaves / out) is those routes' own: _Scoped, judged with each route it covers.

class AppWide:
    """Code a visit to the entry page runs too: what it is ("app.use(logRequest)"), where, and its state (READS,
    WRITES, UNRESOLVED) with why. app: the Next.js app it belongs to (its middleware or entry page), whose entry
    page alone runs it; None for code of the project's other servers."""

    def __init__(self, what, rel, line, state, why=None, app=None):
        self.what, self.file, self.line, self.state, self.why = what, rel, line, state, why
        self.app = app

    def as_dict(self):
        return {"what": self.what, "file": self.file, "line": self.line, "state": self.state,
                "reason": self.why or ""}

    def __repr__(self):
        return "<app-wide %s %s:%d %s>" % (self.what, self.file, self.line, self.state)


def app_wide(ctx):
    """[AppWide] for the code a visit to the entry page runs too, in file order."""
    return _around(ctx)[0]


def _state(why):
    if why is None:
        return READS, None
    return (WRITES if isinstance(why, _Writes) else UNRESOLVED), str(why)


def _js_span_why(ctx, rel, tokens, span, framework=True):
    """Code written in place (a middleware's body): a write in it, else its calls."""
    found = _js_writes(ctx, rel, tokens, *span)
    if found:
        return _Writes("its code changes data (%s)" % found[0].what)
    return _js_unfollowed(ctx, rel, tokens, span, 0, set(), framework=framework)


def _py_function_why(ctx, rel, function):
    found = _py_writes(ctx, rel, [function])
    if found:
        return _Writes("its code changes data (%s)" % found[0].what)
    return _py_unfollowed(ctx, rel, function, 0, set())


class _Scoped:
    """Code that runs before the routes it covers only (rule 8): what it is, where, why it is not shown to only read
    (None when it reads), and covers(handler): True, False, or None when the analysis cannot tell."""

    def __init__(self, what, rel, line, why, covers):
        self.what, self.file, self.line, self.why, self.covers = what, rel, line, why, covers

    def __repr__(self):
        return "<scoped %s %s:%d>" % (self.what, self.file, self.line)


def scoped(ctx):
    """[_Scoped] for the code that runs before some routes only."""
    return _around(ctx)[1]


def _around(ctx):
    return _cached(ctx, "around", lambda: _around_build(ctx))


def _scoped_why(ctx, handler):
    """Why the scoped code that covers a route is not shown to only read, or None. Scoped code whose paths the
    analysis cannot match leaves every route it may cover unresolved, unless it reads."""
    found = []
    for item in scoped(ctx):
        if item.why is None:
            continue
        covered = item.covers(handler)
        if covered is False:
            continue
        where = "%s (%s line %d)" % (item.what, item.file, item.line)
        if covered is None:
            found.append("%s may run before it, on paths the analysis cannot match to this route's: %s" % (
                where, item.why))
        elif isinstance(item.why, _Writes):
            found.append(_Writes("%s runs before it: %s" % (where, item.why)))
        else:
            found.append("%s runs before it: %s" % (where, item.why))
    return _worse(found)


def _around_build(ctx):
    """([AppWide], [_Scoped]): the code a visit to the entry page runs too, and the code that runs before some
    routes only."""
    from . import handlers, routes
    wide, scoped_ = [], []
    for rel in events.js_files(ctx):
        if events.is_test(rel) or events.is_tooling(rel):
            continue
        tokens = ctx.tokens(rel)
        if handlers._uses_express(tokens):
            for call in _js_router_calls(ctx, rel, tokens):
                whys = [_js_expression_why(ctx, rel, tokens, a, b, 0, set(), middleware=True) for a, b in call["spans"]]
                if call["kind"] == "app":
                    wide += [AppWide(call["what"], rel, call["line"], *_state(why)) for why in whys]
                else:
                    scoped_.append(_Scoped(call["what"], rel, call["line"], _worse(whys),
                                           lambda handler, c=call, r=rel: _express_covers(c, r, handler)))
        app = routes.middleware_app(ctx, rel)
        if app is not None:
            from checks import auth_008
            matchers, _line = auth_008._matchers(tokens)
            label = "Next.js %s" % rel.rsplit("/", 1)[-1]
            for _name, body, line in _js_exported_bodies(tokens, ("middleware", "proxy", "default")):
                why = _js_span_why(ctx, rel, tokens, body)
                if _matcher_covers_root(matchers):
                    wide.append(AppWide(label, rel, line, *_state(why), app=app))
                else:
                    scoped_.append(_Scoped(label, rel, line, why,
                                           lambda handler, m=matchers, a=app: _middleware_covers(m, handler, a)))
    for h in handlers.handlers(ctx):        # app.all("/x", fn): it runs before the other routes on its path
        if h.framework == "express" and h.method == "ALL" and h.path not in ("*", "/*", "/(.*)"):
            scoped_.append(_Scoped('%s.all("%s")' % (h.owner or "app", h.local_path), h.file, h.line,
                                   _own_why(ctx, h), lambda handler, a=h: _express_all_covers(ctx, a, handler)))
    for rel in routes.entry_pages(ctx):
        tokens = ctx.tokens(rel)
        for name, body, line in _js_exported_bodies(tokens, ("default", "generateMetadata", "getServerSideProps",
                                                             "getInitialProps")):
            why = _js_span_why(ctx, rel, tokens, body)
            wide.append(AppWide("the entry page / (%s in %s)" % (name, rel.rsplit("/", 1)[-1]), rel, line,
                                *_state(why), app=routes.app_of(ctx, rel)[0]))
    for rel in events.py_files(ctx):
        if events.is_test(rel) or events.is_tooling(rel):
            continue
        more_wide, more_scoped = _py_around(ctx, rel)
        wide += more_wide
        scoped_ += more_scoped
    return sorted(wide, key=lambda item: (item.file, item.line)), scoped_


def _js_router_calls(ctx, rel, tokens):
    """The Express calls whose functions run before routes, as {what, line, spans, kind, receiver, router, paths,
    param}. kind "app": a visit to the entry page runs them too (X.use(fn) on the app, a use on "/", X.all or X.get
    of "*" or "/*"); "prefix": X.use(path or paths, fn); "router": a router's own router.use(fn) (or its all("*")),
    for its routes; "param": X.param(name, fn), for the routes with :name; "unsure": a use or param whose path or
    name the analysis cannot read. A router mounted by name is no function: its routes are judged one by one."""
    from . import handlers
    match = events.pairs(tokens)
    routers = handlers._routers(tokens)
    found = []
    for i in range(len(tokens) - 3):
        if not (tokens[i].kind == "name" and jslex.is_punct(tokens[i + 1], ".") and jslex.is_punct(tokens[i + 3], "(")
                and (i + 3) in match):
            continue
        verb, receiver = tokens[i + 2].value, tokens[i].value
        args = _js_args(tokens, i + 3)
        router = receiver in routers
        kind, paths, param = ("router" if router else "app"), None, None
        if verb == "use":
            read = _js_use_paths(tokens, match, *args[0]) if args else None
            if read is not None:
                args = args[1:]
                if read == "unsure":
                    kind = "unsure"
                elif any(path.strip("/") for path in read):
                    kind, paths = "prefix", read
        elif verb == "param" and len(args) >= 2:
            first = args[0]
            if first[1] - first[0] == 1 and tokens[first[0]].kind == "str":
                kind, param = "param", tokens[first[0]].value
            else:
                kind = "unsure"
            args = args[1:]
        elif verb in ("all", "get") and args and tokens[args[0][0]].kind == "str" \
                and tokens[args[0][0]].value in ("*", "/*", "(.*)"):
            args = args[1:]
        else:
            continue
        spans = [(a, b) for a, b in args if not _js_router_name(tokens, a, b)]
        if spans:
            shown = [_js_label(tokens, match, a, b) for a, b in _js_args(tokens, i + 3)]
            found.append(dict(what="%s.%s(%s)" % (receiver, verb, ", ".join(shown)), line=tokens[i].line,
                              spans=spans, kind=kind, receiver=receiver, router=router, paths=paths, param=param))
    return found


def _js_use_paths(tokens, match, a, b):
    """The mount path (or paths) use()'s first argument gives: [path] for a string or a constant holding one, the
    paths of a list of strings, "unsure" for one the analysis cannot read (a regular expression, a template, a list
    of other things); None when it is no path but a function."""
    if b - a == 1 and tokens[a].kind == "str":
        return [tokens[a].value]
    if b - a == 1 and tokens[a].kind == "regex":
        return "unsure"
    if tokens[a].kind == "str":
        return "unsure"         # a template with an interpolation
    if jslex.is_punct(tokens[a], "[") and match.get(a) == b - 1:
        elements = _js_elements(tokens, match, a)
        if elements and all(e - s == 1 and tokens[s].kind == "str" for s, e in elements):
            return [tokens[s].value for s, _e in elements]
        if any(tokens[s].kind in ("str", "regex") for s, _e in elements):
            return "unsure"
        return None
    if b - a == 1 and tokens[a].kind == "name":
        text = _js_constant_text(tokens, tokens[a].value)
        if text is not None:
            return [text] if " ? " not in text else "unsure"
    return None


_EXPRESS_PATTERN = re.compile(r"[()?+*\\]")


def _express_path_covers(pattern, path, prefix):
    """True when an Express path pattern matches a route's path (use()'s at its start, segment by segment), False
    when it does not, None when the analysis cannot tell (a regular expression, an optional or a repeated part). A
    parameter on either side stands for any segment."""
    wanted = [part for part in pattern.split("/") if part]
    parts = [part for part in path.split("/") if part]
    for i, part in enumerate(wanted):
        if part.startswith("*"):
            return True
        if _EXPRESS_PATTERN.search(part):
            return None
        if i >= len(parts):
            return False
        other = parts[i]
        if part.startswith(":") or other.startswith(":") or _EXPRESS_PATTERN.search(other):
            continue
        if part.lower() != other.lower():
            return False
    return True if prefix else len(parts) == len(wanted)


def _express_covers(call, rel, handler):
    """Whether an Express use() or param() of _js_router_calls covers a route: a router's, the routes of that router
    (by their path in it); the app's, every Express route (by its whole path)."""
    if handler.framework != "express":
        return False
    if call["router"]:
        if handler.file != rel or handler.owner != call["receiver"]:
            return False
        path = handler.local_path
    else:
        path = handler.path
    if call["kind"] == "router":
        return True
    if call["kind"] == "unsure":
        return None
    if call["kind"] == "param":
        name = call["param"]
        return any(part == ":" + name or part.startswith((":%s(" % name, ":%s?" % name)) for part in path.split("/"))
    found = [_express_path_covers(pattern, path, True) for pattern in call["paths"]]
    return True if True in found else (None if None in found else False)


def _express_all_covers(ctx, every, handler):
    """Whether app.all(path, fn) (or a router's) runs before another route: one on the same path, of the same
    router."""
    from . import handlers
    if handler is every or handler.framework != "express":
        return False
    if every.owner in handlers._routers(ctx.tokens(every.file)):
        if handler.file != every.file or handler.owner != every.owner:
            return False
        return _express_path_covers(every.local_path, handler.local_path, False)
    return _express_path_covers(every.path, handler.path, False)


def _matcher_covers_root(matchers):
    """True when a Next.js middleware's matcher (None: every path) covers the entry page, /."""
    from checks import auth_008
    if matchers is None:
        return True
    for pattern in matchers:
        try:
            regex = auth_008.matcher_regex(pattern)
            if re.fullmatch(regex, "/") or re.fullmatch(regex, ""):
                return True
        except re.error:
            return True
    return False


def _middleware_covers(matchers, handler, app=""):
    """Whether Next.js middleware whose matcher leaves out / runs for a route: the route is of the middleware's app
    and its matcher covers the route's path; None for a matcher the analysis cannot read."""
    from checks import auth_008
    if not _same_app(handler, app):
        return False
    if not matchers:
        return None
    return auth_008._covers({"matchers": matchers}, handler.path)


def _same_app(handler, app):
    """True when the handler is a Next.js route of this app: an app's middleware runs before its own routes only."""
    return handler.framework == "nextjs" and handler.app == app


def _js_label(tokens, match, a, b):
    """A short label for an argument: a string, a name or member, "a function" for one written in place, name(...)
    for a call."""
    if b - a == 1:
        return '"%s"' % tokens[a].value if tokens[a].kind == "str" else tokens[a].value
    if _js_inline_function(tokens, match, a, b) is not None:
        return "a function"
    if all(token.kind == "name" or jslex.is_punct(token, ".") for token in tokens[a:b]):
        return "".join(token.value for token in tokens[a:b])
    if tokens[a].kind == "name":
        head = [tokens[a].value]
        k = a + 1
        while k + 1 < b and jslex.is_punct(tokens[k], ".") and tokens[k + 1].kind == "name":
            head.append(tokens[k + 1].value)
            k += 2
        return ".".join(head) + "(...)"
    return "an expression"


def _js_router_name(tokens, a, b):
    """True for a router mounted by name (app.use("/api", router)): its routes are judged one by one."""
    from . import handlers
    return b - a == 1 and tokens[a].kind == "name" and tokens[a].value in handlers._routers(tokens)


def _js_exported_bodies(tokens, names):
    """(name, body, line) for exported functions of the given names ("default": the default export, a function
    written in place or one named in the file)."""
    found = []
    bodies = events.js_functions(tokens)
    match = events.pairs(tokens)
    for i in range(len(tokens) - 2):
        if tokens[i].value != "export":
            continue
        k = i + 1
        if tokens[k].value == "default" and "default" in names:
            j = k + 1
            while j < len(tokens) and tokens[j].value in ("async", "function"):
                j += 1
            if j < len(tokens) and tokens[j].kind == "name" and tokens[j].value in bodies:
                found.append(("default", bodies[tokens[j].value][0], tokens[i].line))
            elif j < len(tokens):
                end = j
                while end < len(tokens) and not jslex.is_punct(tokens[end], ";") and tokens[end].value != "export":
                    end = match[end] + 1 if tokens[end].value in jslex.OPEN and end in match else end + 1
                inline = _js_inline_function(tokens, match, j, end)
                found.append(("default", inline or (j, end), tokens[i].line))
            continue
        while k < len(tokens) and tokens[k].value in ("async", "function", "const", "let"):
            k += 1
        if k < len(tokens) and tokens[k].value in names and tokens[k].value in bodies:
            found.append((tokens[k].value, bodies[tokens[k].value][0], tokens[i].line))
    return found


def _py_around(ctx, rel):
    """FastAPI's code around routes, as ([AppWide], [_Scoped]): every request's (@app.middleware("http") functions,
    app.add_middleware(Class), the dependencies of FastAPI(...)), and a router's own (the dependencies of
    APIRouter(...) and of include_router(...), for the routes of that router and of the routers it includes)."""
    tree = ctx.py_ast(rel)
    wide, scoped_ = [], []
    assigned = {}
    for node in ast.walk(tree) if tree is not None else ():
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            assigned[id(node.value)] = [target.id for target in node.targets if isinstance(target, ast.Name)]
    for node in ast.walk(tree) if tree is not None else ():
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute) \
                        and decorator.func.attr == "middleware":
                    why = _py_function_why(ctx, rel, node)
                    wide.append(AppWide("@%s.middleware %s" % (_name(decorator.func.value), node.name), rel,
                                        node.lineno, *_state(why)))
        if not isinstance(node, ast.Call) or not isinstance(node.func, (ast.Attribute, ast.Name)):
            continue
        called = _name(node.func)
        if called == "add_middleware" and node.args:
            why = _py_middleware_class_why(ctx, rel, node.args[0])
            wide.append(AppWide("%s.add_middleware(%s)" % (_name(node.func.value), ".".join(_py_chain(node.args[0]))),
                                rel, node.lineno, *_state(why)))
        elif called in ("FastAPI", "APIRouter", "include_router"):
            for keyword in node.keywords:
                if keyword.arg != "dependencies":
                    continue
                for inner in ast.walk(keyword.value):
                    if isinstance(inner, ast.Call) and _name(inner) in ("Depends", "Security") and inner.args:
                        why = _py_dependency_why(ctx, rel, None, inner.args[0], 0, set())
                        label = "%s(dependencies=[Depends(%s)])" % (called, ".".join(_py_chain(inner.args[0])))
                        if called == "FastAPI":
                            wide.append(AppWide(label, rel, node.lineno, *_state(why)))
                            continue
                        if called == "APIRouter":
                            routers = [(rel, name) for name in assigned.get(id(node), [])] or [None]
                        else:
                            routers = [_py_router_ref(ctx, rel, node.args[0] if node.args else next(
                                (item.value for item in node.keywords if item.arg == "router"), None))]
                        scoped_.append(_Scoped(label, rel, node.lineno, why,
                                               lambda handler, r=routers: _py_router_covers(ctx, r, handler)))
    return wide, scoped_


def _py_router_ref(ctx, rel, node):
    """(file, name) of the router a node names in rel (router, users.router, an imported one), else None."""
    if isinstance(node, ast.Name):
        if _py_module_assigned(ctx, rel, node.id):
            return rel, node.id
        imported = _py_imports(ctx, rel).get(node.id)
        if imported is not None and imported[1] is not None:
            target = _py_project_module(ctx, rel, imported[0], imported[2])
            return (target, imported[1]) if target else None
        return None
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        binding = _py_binding(ctx, rel, node.value.id, None)
        return (binding[1], node.attr) if binding[0] == "module" else None
    return None


def _py_router_includes(ctx):
    """{(file, router): [(file, router) or None]}: the routers each router includes (X.include_router(Y)), None for
    one the analysis cannot place."""
    def build():
        found = {}
        for rel in events.py_files(ctx):
            tree = ctx.py_ast(rel)
            for node in ast.walk(tree) if tree is not None else ():
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and node.func.attr == "include_router" and isinstance(node.func.value, ast.Name):
                    child = node.args[0] if node.args else next(
                        (item.value for item in node.keywords if item.arg == "router"), None)
                    found.setdefault((rel, node.func.value.id), []).append(_py_router_ref(ctx, rel, child))
        return found
    return _cached(ctx, "py_router_includes", build)


def _py_router_covers(ctx, routers, handler):
    """Whether a FastAPI route is one of the given routers' (or of a router they include): True, False, or None when
    one of them cannot be placed."""
    if handler.framework != "fastapi":
        return False
    includes = _py_router_includes(ctx)
    reach, todo, unsure = set(), list(routers), False
    while todo:
        item = todo.pop()
        if item is None:
            unsure = True
        elif item not in reach and len(reach) < 500:
            reach.add(item)
            todo.extend(includes.get(item, ()))
    own = (handler.file, handler.owner)
    if own in reach:
        return True
    imported = _py_imports(ctx, handler.file).get(handler.owner) if handler.owner else None
    if imported is not None and imported[1] is not None:        # from .deps import router; @router.get(...)
        target = _py_project_module(ctx, handler.file, imported[0], imported[2])
        if (target, imported[1]) in reach:
            return True
    return None if unsure else False


def _py_middleware_class_why(ctx, rel, node):
    """A middleware class given to add_middleware: the project's (its dispatch and __call__ followed), a known
    library's, or another package's (unresolved)."""
    chain = _py_chain(node)
    if not chain:
        return "it adds middleware the analysis cannot follow"
    binding = _py_binding(ctx, rel, chain[0], None)
    if binding[0] == "class" and len(binding) > 2:
        bodies = _py_class_methods(ctx, binding[1], binding[2], "dispatch") + _py_class_methods(
            ctx, binding[1], binding[2], "__call__")
        return _follow(ctx, "py", rel, chain[-1], 0, set(), bodies=bodies) if bodies else None
    if binding[0] in ("import", "client"):
        effect = _py_effect(binding, chain)
        return None if effect in (READ, RUNS) else "it adds %s, from %s, whose code is not in the project" % (
            ".".join(chain), binding[1])
    return "it adds %s, whose code is not in the project" % ".".join(chain)


# Guards on a handler's path: a check that must run, and stop the handler when it fails, before a sensitive operation
# (AUTH-004's check of the current password, WH-001's check of a webhook's signature).

ON_PATH, IGNORED = "on_path", "ignored"
_RETURNS = "returns"
# Why a guard on the path does not count, beyond its failure being ignored: its failure stops the code on some paths
# only (a return under a further condition, a catch that throws again only for some errors); the code stops when
# it passes and goes on when it fails; or which of its outcomes stops the code could not be told.
PARTIAL, INVERTED, UNCLEAR = "partial", "inverted", "unclear"
# The check sits in a branch the operation does not need (if (secret && signature) { verify } else { trust it }),
# so it runs on some paths to the operation only.
SOME_PATHS = "some_paths"
_STOPS = ("gate", "return", "throw")
# A name that holds a check's failure, true when it failed (error, authError, invalid); any other name holding its
# result (ok, valid, data, user) is taken as true when it passed.
_FAILURE_NAME = re.compile(r"err(or)?s?$|fail(ed|ure)?$|^(is_?)?(invalid|wrong|mismatch|not_?valid)", re.I)


def _failure_name(name):
    return bool(name) and bool(_FAILURE_NAME.search(name))


class Guard:
    """Where a guard was found and what it counts for: verdict ON_PATH (on the handler's path before the operation,
    its result used), IGNORED (on the path, but it does not stop the operation when it fails) or None (no guard on the
    path); file and line of the guard; why an IGNORED guard does not count: None (its failure ignored: an empty catch
    or a result never read), PARTIAL, INVERTED or UNCLEAR; elsewhere, (file, line, how) of a guard off the path, how
    being "unrelated" (in a function the route never reaches) or "middleware" (in middleware or a dependency the
    analysis does not follow from the route). For a helper that returns its guard's result (_RETURNS), failing says
    whether the value it returns is true when the guard failed (None: not known)."""

    def __init__(self, verdict=None, place=None, elsewhere=None, why=None, failing=None):
        self.verdict, self.place, self.elsewhere, self.why, self.failing = verdict, place, elsewhere, why, failing

    def __repr__(self):
        return "<guard %s at %s%s>" % (self.verdict, self.place, " (%s)" % self.why if self.why else "")


def guarded(ctx, rel, site, js_guard, py_guard, js_throws=None, py_throws=None):
    """The Guard of a sensitive operation at `site` in rel (a token index in JavaScript, a node in Python). A guard
    counts only on the handler's own path and on every path to the operation (it dominates it: not in a branch the
    operation is not in, a loop, or a closure never called): in the function holding the operation, before it, in a
    function of the project called before it (the call graph writes() follows, DEPTH steps in), or, when that
    function is a helper, in each of its callers before the call. Its failure must stop the operation on every path:
    a condition on its result whose branch for a failure leaves the function on every path through it (_js_exit: a
    return, or a throw no catch swallows; not one under a further condition), or that holds the operation where only
    a pass reaches it; or the guard throwing by itself (js_throws, py_throws, or a try with a catch around it) where
    no catch swallows it. Which branch a failure takes is read from the condition (_js_value, _py_value): a result
    named for a failure (error) is true when the guard failed, any other (ok, data, the guard's own answer) when it
    passed. In a function called first, only a throw out of it stops the caller, or a result it returns that the
    caller stops on. Logging the result is no use. A guard that does not count says why (Guard.why). js_guard(tokens,
    index) (the name token of a call) and py_guard(call) say what a guard is."""
    js_throws = js_throws or _js_never_throws
    py_throws = py_throws or _py_never_throws
    if rel.endswith(".py"):
        found = _py_guarded(ctx, rel, site, py_guard, py_throws, 0)
    else:
        found = _js_guarded(ctx, rel, site, js_guard, js_throws, 0)
    if found.verdict != ON_PATH:    # a Guard of its own: the one found is kept for the next question
        found = Guard(found.verdict, found.place, _guard_elsewhere(ctx, rel, js_guard, py_guard), found.why,
                      found.failing)
    return found


def _js_never_throws(_tokens, _k):
    return False


def _py_never_throws(_call):
    return False


def _better(first, second):
    """Of two Guards, the one that says more: on the path, then ignored, then none."""
    rank = {ON_PATH: 2, IGNORED: 1, None: 0}
    return first if rank[first.verdict] >= rank[second.verdict] else second


# JavaScript

def _js_innermost(ctx, rel, site):
    inside = _js_enclosing(ctx, rel, site)
    return (inside[0][0], inside[0][1]) if inside else (None, None)


def _js_guarded(ctx, rel, site, is_guard, throws, depth):
    """The Guard before tokens[site]: in its function, and through an inline function (a callback) in the one that
    holds it; for a named function that is no handler, in each of its callers too. Worked out once for each
    question: the changes a route makes share their steps, and a helper's callers are asked about for each."""
    return _cached(ctx, ("js_guarded", rel, site, is_guard, throws, depth),
                   lambda: _js_guarded_build(ctx, rel, site, is_guard, throws, depth))


def _js_guarded_build(ctx, rel, site, is_guard, throws, depth):
    found = Guard()
    for name, span, kind in _js_enclosing(ctx, rel, site):
        inner = _js_guard_in(ctx, rel, span, site, is_guard, throws, 0, {(rel, span)}, True)
        if inner.verdict == ON_PATH:
            return inner
        found = _better(found, inner)
        if kind == "inline":
            continue
        if kind == "named" and depth < DEPTH:
            callers = _js_callers(ctx, rel, name, span)
            results = [_js_guarded(ctx, other, at, is_guard, throws, depth + 1) for other, at in callers]
            if results and all(result.verdict == ON_PATH for result in results):
                return results[0]
            for result in results:
                found = _better(found, result) if result.verdict != ON_PATH else found
        break
    return found


def _js_callers(ctx, rel, name, span):
    """[(file, index)] of each call of the function `name` defined at span in rel, from code that reaches it."""
    def build():
        found = []
        for other, k in _js_call_sites(ctx).get(name, ()):
            if (rel, span) in [(path, tuple(body)) for path, body in _own_definitions(ctx, "js", other, name)] \
                    and not (other == rel and span[0] <= k < span[1]):
                found.append((other, k))
        return found
    return list(_cached(ctx, ("js_callers", rel, name, tuple(span)), build))


def _js_call_sites(ctx):
    """{name: [(file, index)]} of every call by a bare name in the app's JavaScript (not a method's, not the name of a
    function being declared), in file and token order: read once, for _js_callers to look each name up in."""
    def build():
        sites = {}
        for other in events.js_files(ctx):
            tokens = ctx.tokens(other)
            for k in range(1, len(tokens) - 1):
                token = tokens[k]
                if token.kind == "name" and jslex.is_punct(tokens[k + 1], "(") \
                        and not jslex.is_punct(tokens[k - 1], ".", "?.") and tokens[k - 1].value != "function":
                    sites.setdefault(token.value, []).append((other, k))
        return sites
    return _cached(ctx, "js_call_sites", build)


def _js_try_block(tokens, opener):
    """True when the `{` at tokens[opener] opens a try block."""
    return opener > 0 and tokens[opener - 1].value == "try"


def _js_dominates(tokens, match, k, span, site):
    """True when the code at tokens[k] runs on every path to tokens[site] (site None: to the function's end): every
    block that holds it, inside the function, holds the site too or is a try block (which runs until it throws). A
    branch the site is not in, a loop, a callback or a closure never called does not dominate."""
    opener = events.enclosing(tokens, match, k)
    while opener is not None and opener >= span[0]:
        if jslex.is_punct(tokens[opener], "{") and not _js_try_block(tokens, opener):
            if site is None or not opener < site < match.get(opener, opener):
                return False
        opener = events.enclosing(tokens, match, opener)
    return True


def _js_in_try(tokens, match, k, span):
    """True when tokens[k] sits in a try block with a catch, inside the function: its author expects it to throw."""
    opener = events.enclosing(tokens, match, k)
    while opener is not None and opener >= span[0]:
        if jslex.is_punct(tokens[opener], "{") and _js_try_block(tokens, opener):
            after = match.get(opener, opener) + 1
            if after < len(tokens) and tokens[after].value == "catch":
                return True
        opener = events.enclosing(tokens, match, opener)
    return False


def _js_paren(tokens, match, k):
    return k < len(tokens) and jslex.is_punct(tokens[k], "(") and k in match


def _js_brace(tokens, match, k):
    return k < len(tokens) and jslex.is_punct(tokens[k], "{") and k in match


def _js_escape(tokens, match, at, span):
    """Where a throw at tokens[at] leads: "throw" when it leaves the function; at a catch around it, how that catch
    leaves the function on every path (_js_exit: "return", or "throw" when it throws again whatever happens), PARTIAL
    when it leaves on some paths only (it throws again or returns under a further condition), None when it swallows
    the throw. A try with no catch lets it through."""
    opener = events.enclosing(tokens, match, at)
    while opener is not None and opener >= span[0]:
        if jslex.is_punct(tokens[opener], "{") and _js_try_block(tokens, opener):
            after = match.get(opener, opener) + 1
            if after < len(tokens) and tokens[after].value == "catch":
                body = after + 1
                if _js_paren(tokens, match, body):
                    body = match[body] + 1
                if not _js_brace(tokens, match, body):
                    return None
                kind = _js_exit(tokens, match, body, span)
                if kind:
                    return kind
                return PARTIAL if _js_some_exit(tokens, body, match[body]) else None
        opener = events.enclosing(tokens, match, opener)
    return "throw"


def _js_catch_returns(tokens, match, at, span):
    """What the catch that a throw at tokens[at] reaches returns: the truth of each value it returns (_js_literal_truth),
    [] when no catch is reached or it returns nothing."""
    opener = events.enclosing(tokens, match, at)
    while opener is not None and opener >= span[0]:
        if jslex.is_punct(tokens[opener], "{") and _js_try_block(tokens, opener):
            after = match.get(opener, opener) + 1
            if after < len(tokens) and tokens[after].value == "catch":
                body = after + 1
                if _js_paren(tokens, match, body):
                    body = match[body] + 1
                if not _js_brace(tokens, match, body):
                    return []
                values = []
                for m in range(body + 1, match[body]):
                    if tokens[m].kind == "name" and tokens[m].value == "return":
                        hi = _js_simple_end(tokens, match, m + 1, match[body])
                        if hi > m + 1 and jslex.is_punct(tokens[hi - 1], ";"):
                            hi -= 1
                        values.append(_js_literal_truth(tokens, match, m + 1, hi))
                return values
        opener = events.enclosing(tokens, match, opener)
    return []


def _js_literal_truth(tokens, match, lo, hi):
    """The truth of the value tokens[lo:hi] when it is plain to see: nothing, null, undefined or false (False), true,
    an object or array literal or a new object (True); None for anything else."""
    if lo >= hi:
        return False
    first = tokens[lo]
    if hi - lo == 1 and first.kind == "name" and first.value in _JS_LITERALS:
        return bool(_JS_LITERALS[first.value])
    if jslex.is_punct(first, "{", "[") and match.get(lo) == hi - 1:
        return True
    if first.kind == "name" and first.value == "new":
        return True
    return None


# Where a statement ends, and how it leaves the function

_JS_STATEMENT_WORDS = frozenset(("if", "return", "throw", "const", "let", "var", "try", "for", "while", "do", "switch",
                                 "function", "class", "break", "continue", "await"))


def _js_simple_end(tokens, match, at, end):
    """Index just past the simple statement at tokens[at], before end: past its ';', at a closing bracket, or at a line
    break that ends it (after a name or a literal; after a closing bracket, before a word that starts a statement)."""
    k = at
    while k < end:
        token = tokens[k]
        if jslex.is_punct(token, ";"):
            return k + 1
        if token.kind == "punct" and token.value in jslex.CLOSE:
            return k
        if k > at and token.line > tokens[k - 1].line:
            before = tokens[k - 1]
            if before.kind != "punct" or (before.value in (")", "]", "}") and token.kind == "name"
                                          and token.value in _JS_STATEMENT_WORDS):
                return k
        k = match[k] + 1 if (token.kind == "punct" and token.value in jslex.OPEN and k in match) else k + 1
    return min(k, end)


def _js_statement_end(tokens, match, at, end):
    """Index just past the statement at tokens[at], before end, a compound one whole: a block, an if with its else, a
    try with its catch and finally, a loop, a switch, a function or class declaration."""
    if at >= end:
        return at
    token = tokens[at]
    if _js_brace(tokens, match, at):
        return match[at] + 1
    word = token.value if token.kind == "name" else None
    if word == "if" and _js_paren(tokens, match, at + 1):
        after = _js_statement_end(tokens, match, match[at + 1] + 1, end)
        if after < end and tokens[after].value == "else":
            return _js_statement_end(tokens, match, after + 1, end)
        return after
    if word in ("for", "while"):
        k = at + 2 if at + 1 < end and tokens[at + 1].value == "await" else at + 1
        if _js_paren(tokens, match, k):
            return _js_statement_end(tokens, match, match[k] + 1, end)
    if word == "do":
        k = _js_statement_end(tokens, match, at + 1, end)
        if k < end and tokens[k].value == "while" and _js_paren(tokens, match, k + 1):
            k = match[k + 1] + 1
            return k + 1 if k < end and jslex.is_punct(tokens[k], ";") else k
        return k
    if word == "try" and _js_brace(tokens, match, at + 1):
        k = match[at + 1] + 1
        if k < end and tokens[k].value == "catch":
            k += 1
            if _js_paren(tokens, match, k):
                k = match[k] + 1
            if _js_brace(tokens, match, k):
                k = match[k] + 1
        if k < end and tokens[k].value == "finally" and _js_brace(tokens, match, k + 1):
            k = match[k + 1] + 1
        return k
    if word == "switch" and _js_paren(tokens, match, at + 1) and _js_brace(tokens, match, match[at + 1] + 1):
        return match[match[at + 1] + 1] + 1
    if word in ("function", "class") or (word == "async" and at + 1 < end and tokens[at + 1].value == "function"):
        k = at + 1
        while k < end and not jslex.is_punct(tokens[k], "{"):
            k = match[k] + 1 if (tokens[k].kind == "punct" and tokens[k].value in ("(", "[") and k in match) else k + 1
        return match[k] + 1 if k < end and k in match else k
    return _js_simple_end(tokens, match, at, end)


def _weakest(*kinds):
    """How a set of paths leaves the function when every one does: "throw" when all throw out of it, "return" when all
    leave and one returns; None when one goes on."""
    if not kinds or any(kind not in ("return", "throw") for kind in kinds):
        return None
    return "return" if "return" in kinds else "throw"


def _js_exit(tokens, match, at, span):
    """How the statement at tokens[at] leaves the function on every path through it: "throw" (each path throws out of
    the function), "return" (each path leaves, and one returns: a return, or a catch that turns the throw into one), or
    None when a path goes on after it (an if without an else, an arm that does not leave, a loop, a catch that
    swallows the throw). A return or throw under a further condition is no exit for the statement that holds it."""
    end = span[1]
    if at is None or at >= end:
        return None
    token = tokens[at]
    if _js_brace(tokens, match, at):
        k, close, returned = at + 1, match[at], False
        while k < close:
            kind = _js_exit(tokens, match, k, span)
            if kind:
                return "return" if returned else kind
            after = max(_js_statement_end(tokens, match, k, close), k + 1)
            returned = returned or any(tokens[m].kind == "name" and tokens[m].value == "return"
                                       for m in range(k, after))
            k = after
        return None
    if token.kind != "name":
        return None
    if token.value == "return":
        return "return"
    if token.value == "throw":
        kind = _js_escape(tokens, match, at, span)
        return kind if kind in ("return", "throw") else None
    if token.value == "if" and _js_paren(tokens, match, at + 1):
        then = match[at + 1] + 1
        after = _js_statement_end(tokens, match, then, end)
        if after < end and tokens[after].value == "else":
            return _weakest(_js_exit(tokens, match, then, span), _js_exit(tokens, match, after + 1, span))
        return None
    if token.value == "try" and _js_brace(tokens, match, at + 1):
        k, handler = match[at + 1] + 1, None
        if k < end and tokens[k].value == "catch":
            handler = k + 1
            if _js_paren(tokens, match, handler):
                handler = match[handler] + 1
            if not _js_brace(tokens, match, handler):
                return None
            k = match[handler] + 1
        if k < end and tokens[k].value == "finally" and _js_brace(tokens, match, k + 1):
            final = _js_exit(tokens, match, k + 1, span)
            if final:
                return final
        body = _js_exit(tokens, match, at + 1, span)
        return body if handler is None else _weakest(body, _js_exit(tokens, match, handler, span))
    return None


def _js_some_exit(tokens, lo, hi):
    """True when tokens[lo:hi] hold a return or a throw: a path that leaves, if not every one."""
    return any(tokens[m].kind == "name" and tokens[m].value in ("return", "throw")
               for m in range(lo, min(hi, len(tokens))))


# Which way a condition goes when the guard fails

_JS_LITERALS = {"null": None, "undefined": None, "true": True, "false": False}
# Operators that join a call's value with another one.
_JS_JOINS = ("??", "||", "&&", "?", "+", "-", "*", "/", "%", "|", "&", "^", "===", "!==", "==", "!=", "<", ">", "<=",
             ">=")


def _negate(value):
    return None if value is None else not value


def _any_true(values):
    if any(value is True for value in values):
        return True
    return False if all(value is False for value in values) else None


def _all_true(values):
    if any(value is False for value in values):
        return False
    return True if all(value is True for value in values) else None


def _js_top(tokens, match, lo, hi):
    """The indexes of tokens[lo:hi] outside brackets (an opening bracket's own index included)."""
    k = lo
    while k < hi:
        yield k
        token = tokens[k]
        k = match[k] + 1 if (token.kind == "punct" and token.value in jslex.OPEN and k in match) else k + 1


def _js_split(tokens, match, lo, hi, op):
    """The (start, end) parts of tokens[lo:hi] between the operators `op` outside brackets."""
    parts, start = [], lo
    for k in _js_top(tokens, match, lo, hi):
        if jslex.is_punct(tokens[k], op):
            parts.append((start, k))
            start = k + 1
    parts.append((start, hi))
    return parts


def _js_value(tokens, match, lo, hi, atoms):
    """The truth of the expression tokens[lo:hi] when the guard fails: True, False, or None when it cannot be told.
    atoms {(start, end): truth} give it for the expressions that hold the guard's result, or test the value it
    guards; ||, &&, !, await, brackets and comparisons with null, undefined, true and false are read, and nothing
    else."""
    if lo >= hi:
        return None
    if (lo, hi) in atoms:
        return atoms[(lo, hi)]
    for op, combine in (("||", _any_true), ("&&", _all_true)):
        parts = _js_split(tokens, match, lo, hi, op)
        if len(parts) > 1:
            return combine([_js_value(tokens, match, a, b, atoms) for a, b in parts])
    compared = [k for k in _js_top(tokens, match, lo, hi) if jslex.is_punct(tokens[k], "===", "==", "!==", "!=")]
    if compared:
        if len(compared) > 1:
            return None
        k = compared[0]
        for this, other in (((lo, k), (k + 1, hi)), ((k + 1, hi), (lo, k))):
            if other[1] - other[0] == 1 and tokens[other[0]].kind == "name" \
                    and tokens[other[0]].value in _JS_LITERALS:
                value = _js_value(tokens, match, this[0], this[1], atoms)
                same = tokens[k].value in ("===", "==")
                if _JS_LITERALS[tokens[other[0]].value] is True:
                    return value if same else _negate(value)
                return _negate(value) if same else value
        return None
    first = tokens[lo]
    if jslex.is_punct(first, "!"):
        return _negate(_js_value(tokens, match, lo + 1, hi, atoms))
    if first.kind == "name" and first.value == "await":
        return _js_value(tokens, match, lo + 1, hi, atoms)
    if jslex.is_punct(first, "(") and match.get(lo) == hi - 1:
        return _js_value(tokens, match, lo + 1, hi - 1, atoms)
    return None


def _js_atom(tokens, match, k, failing):
    """((start, end), truth when the guard fails) of the expression at tokens[k] that holds a guard's result, for
    _js_value: a name with the properties read from it (error.message, data.user), or the guard call with its
    receiver; None when it is called or indexed after that (error.toString()). failing: the name's or call's truth when
    the guard fails; a property named for a failure (result.error) is true then, whatever holds it."""
    start, end = k, k + 1
    if _js_paren(tokens, match, end):
        while start >= 2 and jslex.is_punct(tokens[start - 1], ".", "?.") and tokens[start - 2].kind == "name":
            start -= 2
        end = match[end] + 1
    while end + 1 < len(tokens) and jslex.is_punct(tokens[end], ".", "?.") and tokens[end + 1].kind == "name":
        if _failure_name(tokens[end + 1].value):
            failing = True
        end += 2
    if end < len(tokens) and jslex.is_punct(tokens[end], "(", "["):
        return None
    return (start, end), failing


def _js_condition_of(tokens, match, k, span):
    """Index of the '(' of the if or while whose condition holds tokens[k], through the brackets of calls and groups
    around it, or None."""
    opener = events.enclosing(tokens, match, k)
    while opener is not None and opener >= span[0] and jslex.is_punct(tokens[opener], "("):
        if opener > 0 and tokens[opener - 1].value in ("if", "while") and opener in match:
            return opener
        opener = events.enclosing(tokens, match, opener)
    return None


def _js_condition_exit(tokens, match, k, span, site, atoms):
    """How an if (or while) whose condition holds tokens[k] stops the code after it when the guard fails, the
    condition's truth then read from atoms (_js_value): "gate" when the operation sits in the branch a failure never
    takes; how the branch a failure takes leaves the function on every path ("return", "throw"); INVERTED when instead
    the branch a pass takes leaves, or a failure is what runs the operation; PARTIAL when the failure's branch leaves
    on some paths only; UNCLEAR when the condition's truth on failure cannot be told; None when k is in no condition,
    or the failure's branch goes on."""
    opener = _js_condition_of(tokens, match, k, span)
    if opener is None:
        return None
    end, close = span[1], match[opener]
    then = close + 1
    then_end = _js_statement_end(tokens, match, then, end)
    other = other_end = None
    if tokens[opener - 1].value == "if" and then_end < end and tokens[then_end].value == "else":
        other = then_end + 1
        other_end = _js_statement_end(tokens, match, other, end)
    value = _js_value(tokens, match, opener + 1, close, atoms)
    if value is None:
        return UNCLEAR
    if site is not None and then <= site < then_end:
        return "gate" if value is False else INVERTED
    if site is not None and other is not None and other <= site < other_end:
        return "gate" if value is True else INVERTED
    taken, taken_end, passed = (then, then_end, other) if value else (other, other_end, then)
    kind = _js_exit(tokens, match, taken, span) if taken is not None else None
    if kind:
        return kind
    if passed is not None and _js_exit(tokens, match, passed, span):
        return INVERTED
    if taken is not None and _js_some_exit(tokens, taken, taken_end):
        return PARTIAL
    return None


def _js_return_expr(tokens, match, m, span):
    """(lo, hi) of the value returned by the return statement that holds tokens[m] (return !error), or None."""
    for j in range(m - 1, span[0] - 1, -1):
        token = tokens[j]
        if token.kind == "punct" and token.value in (";", "{", "}"):
            return None
        if token.kind == "name" and token.value == "return":
            hi = _js_simple_end(tokens, match, j + 1, span[1])
            if hi > j + 1 and jslex.is_punct(tokens[hi - 1], ";"):
                hi -= 1
            return j + 1, hi
    return None


def _why(how):
    """Why a guard whose use is `how` does not count, for Guard.why."""
    return how if how in (PARTIAL, INVERTED, UNCLEAR) else None


def _agreed(values):
    """The one truth all values share, or None."""
    return values[0] if values and all(value == values[0] for value in values) else None


def _js_use(tokens, match, k, span, limit, site, throws, failing=False, local=True):
    """(how, returned): how the result of the guard call whose name is at tokens[k] stops the code after it when it
    fails, and, when it is returned (_RETURNS), whether the value returned then is true (None: not told). How:
    "gate", "return" or "throw" (_js_condition_exit on the call or a name it is assigned to; or the guard throwing by
    itself, or in a try, where no catch swallows it: _js_escape); _RETURNS (the result is returned, or a catch around
    it returns); INVERTED, PARTIAL or UNCLEAR (UNCLEAR only for a guard that does not throw, since what a throwing one
    returns is not how it fails); or None (ignored: never read, read only to log it, or its failure swallowed). In the
    function holding the operation (local) a stop comes first; in one called before it, a throw, then _RETURNS.
    failing: the truth of the call's own value when the guard fails."""
    start = span[0]
    root = k
    while root >= 2 and jslex.is_punct(tokens[root - 1], ".", "?.") and tokens[root - 2].kind == "name":
        root -= 2
    j = root - 1
    while j >= start and tokens[j].kind == "name" and tokens[j].value == "await":
        j -= 1
    atoms, uses = {}, [k]
    atom = _js_atom(tokens, match, k, failing)
    if atom:
        atoms[atom[0]] = atom[1]
    if j >= start and jslex.is_punct(tokens[j], "="):
        close = match.get(k + 1, k + 1)
        # a name assigned more than the call (verify() ?? JSON.parse(body)) holds a value whose truth is not told
        whole = not (close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], *_JS_JOINS))
        failing_of = {name: True if _failure_name(name) or _failure_name(key) else failing if whole else None
                      for key, name in _assign_target(tokens, match, j)}
        for m in range(close + 1, min(limit, len(tokens))):
            if tokens[m].kind == "name" and tokens[m].value in failing_of \
                    and not jslex.is_punct(tokens[m - 1], ".", "?."):
                uses.append(m)
                atom = _js_atom(tokens, match, m, failing_of[tokens[m].value])
                if atom:
                    atoms[atom[0]] = atom[1]
    exits, returned = [], []
    for m in uses:
        how = _js_condition_exit(tokens, match, m, span, site, atoms)
        if how is None:
            expr = _js_return_expr(tokens, match, m, span)
            if expr is not None:
                how = _RETURNS
                returned.append(_js_value(tokens, match, expr[0], expr[1], atoms))
        exits.append(how)
    if throws or _js_in_try(tokens, match, k, span):
        escape = _js_escape(tokens, match, k, span)
        exits.append(escape)
        if escape == "return":
            caught = _js_catch_returns(tokens, match, k, span)
            if caught:
                exits.append(_RETURNS)
                returned.extend(caught)
    if throws:
        exits = [how for how in exits if how != UNCLEAR]
    order = (_STOPS + (_RETURNS,)) if local else (("throw", _RETURNS) + _STOPS)
    for how in order + (INVERTED, PARTIAL, UNCLEAR):
        if how in exits:
            return how, _agreed(returned)
    return None, None


def _js_guard_in(ctx, rel, span, before, is_guard, throws, depth, seen, local):
    """The Guard in a function's tokens before `before` (its whole body when None), following the project's functions
    it calls there. local: the function holding the operation, which a guard must reach on every path (dominate) and
    whose failure must stop (return, throw out, or gate it); in a function it calls, only a throw out of it stops the
    caller (or a result the caller gates)."""
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    start, end = span
    stop = min(end, before) if before is not None else end
    limit = end
    if local:     # a use counts up to the end of the operation itself (a call's arguments: handle(event))
        called = stop + 1 < len(tokens) and jslex.is_punct(tokens[stop + 1], "(") and stop + 1 in match
        limit = match[stop + 1] + 1 if called else stop + 1
    site = before if local else None
    best = Guard()
    for k in range(max(start, 1), stop):
        if tokens[k].kind != "name" or k + 1 >= len(tokens) or not jslex.is_punct(tokens[k + 1], "("):
            continue
        if is_guard(tokens, k):
            if not _js_dominates(tokens, match, k, span, site):
                best = _better(best, Guard(IGNORED, (rel, tokens[k].line), why=SOME_PATHS))
                continue
            use, returned = _js_use(tokens, match, k, span, limit, site, throws(tokens, k),
                                    _failure_name(tokens[k].value), local)
            if use == "throw" or (local and use in ("return", "gate")):
                return Guard(ON_PATH, (rel, tokens[k].line))
            if use == _RETURNS and not local:
                return Guard(_RETURNS, (rel, tokens[k].line), failing=returned)
            best = _better(best, Guard(IGNORED, (rel, tokens[k].line), why=_why(use)))
            continue
        if jslex.is_punct(tokens[k - 1], ".", "?.") or tokens[k - 1].value == "function" or depth >= DEPTH \
                or not _js_dominates(tokens, match, k, span, site):
            continue
        for other, body in _own_definitions(ctx, "js", rel, tokens[k].value):
            mark = (other, tuple(body))
            if mark in seen:
                continue
            seen.add(mark)
            inner = _js_guard_in(ctx, other, tuple(body), None, is_guard, throws, depth + 1, seen, False)
            if inner.verdict == ON_PATH:
                # the helper throws on failure: the call must not sit where a catch swallows it
                escape = _js_escape(tokens, match, k, span)
                if escape == "throw" or (local and escape == "return"):
                    return inner
                inner = Guard(IGNORED, inner.place, why=_why(escape))
            elif inner.verdict == _RETURNS:
                use, _returned = _js_use(tokens, match, k, span, limit, site, False, inner.failing, local)
                if use == "throw" or (local and use in ("return", "gate")):
                    return Guard(ON_PATH, inner.place)
                inner = Guard(IGNORED, inner.place, why=_why(use))
            best = _better(best, inner)
    return best

# Python

def _py_functions_of(ctx, rel):
    tree = ctx.py_ast(rel)
    return [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))] \
        if tree is not None else []


def _py_innermost(ctx, rel, site):
    inside = [node for node in _py_functions_of(ctx, rel)
              if node.lineno <= site.lineno <= (getattr(node, "end_lineno", None) or node.lineno)
              and any(child is site for child in ast.walk(node))]
    return max(inside, key=lambda node: node.lineno) if inside else None


def _at(node):
    return (node.lineno, node.col_offset)


def _py_guarded(ctx, rel, site, is_guard, throws, depth):
    """The Guard before the node site, in its function and, unless it is on the path there, in each of its callers
    (as _js_guarded), worked out once for each question."""
    return _cached(ctx, ("py_guarded", rel, site, is_guard, throws, depth),
                   lambda: _py_guarded_build(ctx, rel, site, is_guard, throws, depth))


def _py_guarded_build(ctx, rel, site, is_guard, throws, depth):
    function = _py_innermost(ctx, rel, site)
    if function is None:
        return Guard()
    found = _py_guard_in(ctx, rel, function, site, is_guard, throws, 0, {(rel, function.lineno)}, True)
    if found.verdict == ON_PATH or depth >= DEPTH:
        return found
    callers = [(other, call) for other in events.py_files(ctx) for call in _py_calls_of(ctx, other, function.name)
               if any(path == rel and body is function
                      for path, body in _own_definitions(ctx, "py", other, function.name))
               and not (other == rel and any(child is call for child in ast.walk(function)))]
    if not callers:
        return found
    results = [_py_guarded(ctx, other, call, is_guard, throws, depth + 1) for other, call in callers]
    if all(result.verdict == ON_PATH for result in results):
        return results[0]
    for result in results:
        found = _better(found, result) if result.verdict != ON_PATH else found
    return found


def _py_calls_of(ctx, rel, name):
    """The calls of `name` by a bare name in a file, in the order ast.walk meets them."""
    def build():
        tree = ctx.py_ast(rel)
        found = {}
        for node in ast.walk(tree) if tree is not None else ():
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                found.setdefault(node.func.id, []).append(node)
        return found
    return _cached(ctx, ("py_calls", rel), build).get(name, [])


def _py_contains(node, target):
    return any(child is target for child in ast.walk(node))


def _py_dominates(function, node, site):
    """True when node runs on every path to site (site None: to the function's end): every if, loop, handler, else
    or nested function that holds it, inside the function, holds the site too. An if's test and a try's body run."""
    parents = events.py_parents(function)
    current = node
    while id(current) in parents and current is not function:
        parent = parents[id(current)]
        if isinstance(parent, (ast.If, ast.While)) and current is not parent.test:
            if site is None or not _py_contains(parent, site):
                return False
        elif isinstance(parent, (ast.For, ast.AsyncFor, ast.ExceptHandler, ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.Lambda)) and parent is not function:
            if site is None or not _py_contains(parent, site):
                return False
        elif isinstance(parent, ast.Try) and any(current is item for item in parent.orelse):
            if site is None or not _py_contains(parent, site):
                return False
        current = parent
    return True


_PY_PARENTS = {}


def _py_parents(function):
    """events.py_parents of a function, kept for the functions asked last."""
    entry = _PY_PARENTS.get(id(function))
    if entry is None or entry[0] is not function:
        if len(_PY_PARENTS) > 256:
            _PY_PARENTS.clear()
        entry = _PY_PARENTS[id(function)] = (function, events.py_parents(function))
    return entry[1]


def _py_aborts(statement):
    """True for a statement that is a call of abort(): Flask's, which raises."""
    if not (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)):
        return False
    return _name(statement.value.func) == "abort"


def _py_escape(function, node):
    """Where a raise at node leads (see _js_escape): "throw" out of the function; at the excepts around it, how they
    leave the function when every one does on every path ("return", or "throw" when all raise again); PARTIAL when
    one leaves on some paths only; None when one swallows it."""
    parents = _py_parents(function)
    current = node
    while id(current) in parents and current is not function:
        parent = parents[id(current)]
        if isinstance(parent, ast.Try) and any(current is item for item in parent.body) and parent.handlers:
            kinds = [_py_exit(function, handler.body) for handler in parent.handlers]
            if all(kinds):
                return _weakest(*kinds)
            return PARTIAL if any(_py_some_exit(handler.body) for handler in parent.handlers) else None
        current = parent
    return "throw"


def _py_handler_returns(function, node):
    """What the excepts that a raise at node reaches return: the truth of each value they return (_py_literal_truth),
    [] when none is reached or they return nothing."""
    parents = _py_parents(function)
    current = node
    while id(current) in parents and current is not function:
        parent = parents[id(current)]
        if isinstance(parent, ast.Try) and any(current is item for item in parent.body) and parent.handlers:
            return [_py_literal_truth(item.value) for handler in parent.handlers for statement in handler.body
                    for item in ast.walk(statement) if isinstance(item, ast.Return)]
        current = parent
    return []


def _py_literal_truth(node):
    """The truth of a returned value when it is plain to see (nothing, a constant, a literal collection), else None."""
    if node is None:
        return False
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.Dict):
        return bool(node.keys)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return bool(node.elts)
    return None


def _py_in_try(function, node):
    """True when node sits in a try body with an except, inside the function: its author expects it to raise."""
    parents = _py_parents(function)
    current = node
    while id(current) in parents and current is not function:
        parent = parents[id(current)]
        if isinstance(parent, ast.Try) and parent.handlers and any(current is item for item in parent.body):
            return True
        current = parent
    return False


def _py_some_exit(statements):
    """True when the statements hold a return, a raise or an abort(): a path that leaves, if not every one."""
    return any(isinstance(node, (ast.Return, ast.Raise)) or (isinstance(node, ast.stmt) and _py_aborts(node))
               for statement in statements for node in ast.walk(statement))


def _py_exit(function, statements):
    """How a list of statements leaves the function on every path through it (see _js_exit)."""
    returned = False
    for statement in statements:
        kind = _py_statement_exit(function, statement)
        if kind:
            return "return" if returned else kind
        returned = returned or any(isinstance(node, ast.Return) for node in ast.walk(statement))
    return None


def _py_statement_exit(function, statement):
    if isinstance(statement, ast.Return):
        return "return"
    if isinstance(statement, ast.Raise) or _py_aborts(statement):
        kind = _py_escape(function, statement)
        return kind if kind in ("return", "throw") else None
    if isinstance(statement, ast.If):
        return _weakest(_py_exit(function, statement.body), _py_exit(function, statement.orelse)) \
            if statement.orelse else None
    if isinstance(statement, (ast.With, ast.AsyncWith)):
        return _py_exit(function, statement.body)
    if isinstance(statement, ast.Try):
        final = _py_exit(function, statement.finalbody)
        if final:
            return final
        body = _py_exit(function, statement.body)
        if not statement.handlers:
            return body
        return _weakest(body, *[_py_exit(function, handler.body) for handler in statement.handlers])
    return None


def _py_value(node, atoms):
    """The truth of an expression when the guard fails (see _js_value): atoms {id(node): truth} give it for the
    expressions that hold the guard's result, or test the value it guards; not, and, or, await and comparisons with
    None, True and False are read, and nothing else."""
    if id(node) in atoms:
        return atoms[id(node)]
    if isinstance(node, ast.Await):
        return _py_value(node.value, atoms)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _negate(_py_value(node.operand, atoms))
    if isinstance(node, ast.BoolOp):
        values = [_py_value(value, atoms) for value in node.values]
        return _all_true(values) if isinstance(node.op, ast.And) else _any_true(values)
    if isinstance(node, ast.Compare) and len(node.ops) == 1 \
            and isinstance(node.ops[0], (ast.Is, ast.Eq, ast.IsNot, ast.NotEq)):
        for this, other in ((node.left, node.comparators[0]), (node.comparators[0], node.left)):
            if isinstance(other, ast.Constant) and (other.value is None or isinstance(other.value, bool)):
                value = _py_value(this, atoms)
                same = isinstance(node.ops[0], (ast.Is, ast.Eq))
                if other.value is True:
                    return value if same else _negate(value)
                return _negate(value) if same else value
    return None


def _py_atom(parents, node, failing):
    """(node, truth when the guard fails) of the expression holding a guard's result at node (see _js_atom): with the
    attributes and string keys read from it; None when it is called or indexed otherwise."""
    while True:
        parent = parents.get(id(node))
        if isinstance(parent, ast.Attribute) and parent.value is node:
            name = parent.attr
        elif isinstance(parent, ast.Subscript) and parent.value is node and isinstance(parent.slice, ast.Constant) \
                and isinstance(parent.slice.value, str):
            name = parent.slice.value
        elif (isinstance(parent, ast.Call) and parent.func is node) or \
                (isinstance(parent, ast.Subscript) and parent.value is node):
            return None
        else:
            return node, failing
        node = parent
        if _failure_name(name):
            failing = True


def _py_statement_of(parents, node):
    while node is not None and not isinstance(node, ast.stmt):
        node = parents.get(id(node))
    return node


def _py_condition_exit(function, node, site, atoms):
    """As _js_condition_exit, for an if, while or assert whose test holds node."""
    parents = _py_parents(function)
    current = node
    while id(current) in parents and current is not function:
        parent = parents[id(current)]
        if isinstance(parent, (ast.If, ast.While)) and current is parent.test:
            value = _py_value(parent.test, atoms)
            if value is None:
                return UNCLEAR
            if site is not None and any(_py_contains(item, site) for item in parent.body):
                return "gate" if value is False else INVERTED
            if site is not None and any(_py_contains(item, site) for item in parent.orelse):
                return "gate" if value is True else INVERTED
            taken, passed = (parent.body, parent.orelse) if value else (parent.orelse, parent.body)
            kind = _py_exit(function, taken)
            if kind:
                return kind
            if passed and _py_exit(function, passed):
                return INVERTED
            return PARTIAL if _py_some_exit(taken) else None
        if isinstance(parent, ast.Assert) and current is parent.test:
            value = _py_value(parent.test, atoms)
            if value is None:
                return UNCLEAR
            return INVERTED if value else _py_escape(function, parent)
        if isinstance(parent, ast.stmt):
            return None
        current = parent
    return None


def _py_guard_in(ctx, rel, function, before, is_guard, throws, depth, seen, local):
    calls = sorted((node for statement in function.body for node in ast.walk(statement) if isinstance(node, ast.Call)),
                   key=_at)
    limit = None
    if before is not None and local:        # a use counts up to the end of the operation itself
        limit = (getattr(before, "end_lineno", None) or before.lineno, getattr(before, "end_col_offset", None) or 0)
    site = before if local else None
    best = Guard()
    for call in calls:
        if before is not None and _at(call) >= _at(before):
            break
        if is_guard(call):
            if not _py_dominates(function, call, site):
                best = _better(best, Guard(IGNORED, (rel, call.lineno), why=SOME_PATHS))
                continue
            use, returned = _py_use(function, call, limit, site, throws(call), _failure_name(_name(call.func)), local)
            if use == "throw" or (local and use in ("return", "gate")):
                return Guard(ON_PATH, (rel, call.lineno))
            if use == _RETURNS and not local:
                return Guard(_RETURNS, (rel, call.lineno), failing=returned)
            best = _better(best, Guard(IGNORED, (rel, call.lineno), why=_why(use)))
            continue
        if not isinstance(call.func, ast.Name) or depth >= DEPTH or not _py_dominates(function, call, site):
            continue
        for other, body in _own_definitions(ctx, "py", rel, call.func.id):
            mark = (other, body.lineno)
            if mark in seen:
                continue
            seen.add(mark)
            inner = _py_guard_in(ctx, other, body, None, is_guard, throws, depth + 1, seen, False)
            if inner.verdict == ON_PATH:
                escape = _py_escape(function, call)
                if escape == "throw" or (local and escape == "return"):
                    return inner
                inner = Guard(IGNORED, inner.place, why=_why(escape))
            elif inner.verdict == _RETURNS:
                use, _returned = _py_use(function, call, limit, site, False, inner.failing, local)
                if use == "throw" or (local and use in ("return", "gate")):
                    return Guard(ON_PATH, inner.place)
                inner = Guard(IGNORED, inner.place, why=_why(use))
            best = _better(best, inner)
    return best


def _py_use(function, call, limit, site, throws, failing=False, local=True):
    """(how, returned) of a guard call in a Python function (see _js_use); an assert is a condition that raises."""
    parents = _py_parents(function)
    atoms, uses = {}, [call]
    atom = _py_atom(parents, call, failing)
    if atom:
        atoms[id(atom[0])] = atom[1]
    node = call
    while id(node) in parents and node is not function:
        parent = parents[id(node)]
        if isinstance(parent, (ast.Assign, ast.AnnAssign)) and node is parent.value:
            targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
            value = _py_value(parent.value, atoms)
            failing_of = {item.id: True if _failure_name(item.id) else value
                          for target in targets for item in ast.walk(target) if isinstance(item, ast.Name)}
            for item in ast.walk(function):
                if isinstance(item, ast.Name) and item.id in failing_of and isinstance(item.ctx, ast.Load) \
                        and _at(item) > _at(parent) and (limit is None or _at(item) < limit):
                    uses.append(item)
                    atom = _py_atom(parents, item, failing_of[item.id])
                    if atom:
                        atoms[id(atom[0])] = atom[1]
            break
        if isinstance(parent, ast.stmt):
            break
        node = parent
    exits, returned = [], []
    for use in uses:
        how = _py_condition_exit(function, use, site, atoms)
        if how is None:
            statement = _py_statement_of(parents, use)
            if isinstance(statement, ast.Return) and statement.value is not None:
                how = _RETURNS
                returned.append(_py_value(statement.value, atoms))
        exits.append(how)
    if throws or _py_in_try(function, call):
        escape = _py_escape(function, call)
        exits.append(escape)
        if escape == "return":
            caught = _py_handler_returns(function, call)
            if caught:
                exits.append(_RETURNS)
                returned.extend(caught)
    if throws:
        exits = [how for how in exits if how != UNCLEAR]
    order = (_STOPS + (_RETURNS,)) if local else (("throw", _RETURNS) + _STOPS)
    for how in order + (INVERTED, PARTIAL, UNCLEAR):
        if how in exits:
            return how, _agreed(returned)
    return None, None

# Guards off the path

def _guard_elsewhere(ctx, rel, js_guard, py_guard):
    """(file, line, how) of a guard off the route's path: "middleware" when one in the project sits in Next.js
    middleware, in a function used as Express middleware or as a FastAPI dependency (code that may run before the
    route, which the analysis does not follow); else "unrelated" for one in the same file as the operation; None when
    there is neither."""
    found = _guards_anywhere(ctx, js_guard, py_guard)
    middleware = next((place for place in found if place[2]), None)
    if middleware is not None:
        return middleware[0], middleware[1], "middleware"
    return next(((other, line, "unrelated") for other, line, _middleware in found if other == rel), None)


def _guards_anywhere(ctx, js_guard, py_guard):
    """[(file, line, in middleware)] of every call js_guard or py_guard says is a guard, JavaScript first, each in
    file and code order: read once for each pair of guards, as each change a check asks about would read it again."""
    def build():
        from . import routes
        used = _middleware_names(ctx)
        found = []
        for other in events.js_files(ctx):
            tokens = ctx.tokens(other)
            for k in range(1, len(tokens) - 1):
                if tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "(") and js_guard(tokens, k):
                    name, _span = _js_innermost(ctx, other, k)
                    found.append((other, tokens[k].line,
                                  routes.middleware_app(ctx, other) is not None or name in used))
        for other in events.py_files(ctx):
            tree = ctx.py_ast(other)
            for call in sorted((node for node in ast.walk(tree) if isinstance(node, ast.Call)), key=_at) \
                    if tree is not None else ():
                if py_guard(call):
                    function = _py_innermost(ctx, other, call)
                    found.append((other, call.lineno, function is not None and function.name in used))
        return found
    return _cached(ctx, ("guards_anywhere", js_guard, py_guard), build)


def _middleware_names(ctx):
    """Names of functions used as Express middleware (in .use() or a route's list) or as FastAPI dependencies."""
    def build():
        from . import handlers
        names = set()
        for handler in handlers.handlers(ctx):
            names.update(handler.middleware)
            if handler.language == "py":
                names.update(_py_dependencies(ctx, handler.body))
        for _rel, _receiver, use_names, _targets in _uses(ctx):
            names.update(use_names)
        for rel in events.py_files(ctx):
            tree = ctx.py_ast(rel)
            for node in ast.walk(tree) if tree is not None else ():
                if isinstance(node, ast.Call) and _name(node) in ("Depends", "Security") and node.args:
                    names.add(_name(node.args[0]))
        return names
    return _cached(ctx, "middleware_names", build)


# A gate on a secret the request must carry (js_secret_gated): a scheduler's or another server's call proves itself
# with a shared secret in a header (Authorization: Bearer CRON_SECRET, x-cron-secret), which a link, a preview, a
# crawler or another site's page cannot send.

_SECRET_COMPARES = frozenset(("timingSafeEqual", "safeEqual", "secureCompare", "constantTimeEqual",
                              "timingSafeCompare", "safeCompare"))
_SECRET_HOLDERS = frozenset(("secret", "key", "token", "password", "apikey", "auth", "authorization"))
_SECRET_CHECK_DEPTH = 2


def js_secret_gated(ctx, rel, site):
    """True when tokens[site] of rel runs only after the request has shown a secret. In a function holding it, at
    that function's top level and before the statement that holds it, one of:

    - an if whose condition fails the request on a missing or wrong secret, and whose branch leaves the function on
      every path (a return, or a throw): a header or value compared with !== or != to a Bearer string or a secret
      (`auth !== \\`Bearer ${process.env.CRON_SECRET}\\``), a negated timing-safe comparison, or a negated call of a
      function of the project that makes such a comparison (`!isAuthorizedCron(req)`). Every term joined by || must
      test for a failure in this way (a missing secret, `!process.env.CRON_SECRET`, is one); a condition joined by &&
      is not read, since it may skip the check (only in production, say);
    - a name given the result of such a function, then tested by an if whose branch leaves the function
      (`const denied = validateCronRequest(req); if (denied) return denied;`);
    - a call of such a function, on its own, whose code throws (`await verifyVercelSignature(req);`).

    A route handler passed to a wrapper (`export const GET = withCron(async () => ...)`) counts when the wrapper's
    code calls such a function. The functions are those of the project, bound as the language binds them, followed
    _SECRET_CHECK_DEPTH steps."""
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    enclosing = _js_enclosing(ctx, rel, site)
    for _name, span, _kind in enclosing:
        if _js_gate_before(ctx, rel, tokens, match, span, site):
            return True
    if enclosing:
        start = enclosing[-1][1][0]
        if start + 1 < len(tokens) and tokens[start].kind == "name" and jslex.is_punct(tokens[start + 1], "("):
            return _js_wrapper_gates(ctx, rel, tokens, start)        # the handler is the call: withCron(...)
        paren = events.enclosing(tokens, match, start - 1) if start > 0 else None
        if paren is not None and paren >= 1 and jslex.is_punct(tokens[paren], "(") and tokens[paren - 1].kind == "name":
            return _js_wrapper_gates(ctx, rel, tokens, paren - 1)    # the handler is passed to it
    return False


def _js_gate_before(ctx, rel, tokens, match, span, site, lo=None, hi=None, results=None, test=None, stops=None):
    """True when a statement before tokens[site], in the block that holds it (the function's top level, then a try,
    a plain block or an if's or else's branch holding it, in turn), is a gate (js_secret_gated). A statement
    earlier in the same block runs on every path to the site. test(a, b) says whether an if's condition at
    tokens[a:b] holds only when the request failed (default: it failed to show a secret, _js_failure_test); stops(k,
    end), when given, whether another statement at tokens[k:end] throws when the request fails."""
    results = set() if results is None else results
    if test is None:
        def test(a, b):
            return _js_failure_test(ctx, rel, tokens, match, a, b)
    k, hi = (span[0] if lo is None else lo), (span[1] if hi is None else hi)
    while k < hi:
        end = js_statement_end(tokens, match, k, hi)
        token = tokens[k]
        if k <= site < end:
            for a, b in _js_blocks(tokens, match, k, end):
                if a <= site < b:
                    return _js_gate_before(ctx, rel, tokens, match, span, site, a, b, results, test, stops)
            return False
        if stops is not None and token.value != "if" and stops(k, end):
            return True
        if token.value == "if" and token.kind == "name" and _js_paren(tokens, match, k + 1):
            a, b = k + 2, match[k + 1]
            if _js_exit(tokens, match, match[k + 1] + 1, span) in ("return", "throw") and (
                    test(a, b)
                    or (results and set(_js_free_words(tokens, a, b)) & results)):
                return True
        elif token.value in ("const", "let", "var") and token.kind == "name" and k + 3 < end \
                and tokens[k + 1].kind == "name" and jslex.is_punct(tokens[k + 2], "="):
            call = _js_first_call(tokens, k + 3, end)
            if call and _js_secret_check(ctx, rel, tokens, *call)[0]:
                results.add(tokens[k + 1].value)
        else:
            call = _js_first_call(tokens, k, end)
            if call and call[2] in (k, k + 1) and all(t.value != "=" for t in tokens[k:call[2]]):
                is_check, throws = _js_secret_check(ctx, rel, tokens, *call)
                if is_check and throws:
                    return True
        k = end
    return False


def js_statement_end(tokens, match, k, hi):
    """Where the statement at tokens[k] ends, before hi, with a call chain that goes on at the start of the next
    line (`await supabase\n  .from("users")\n  .select("id")`) kept in it."""
    end = max(_js_statement_end(tokens, match, k, hi), k + 1)
    while end < hi and jslex.is_punct(tokens[end], ".", "?."):
        end = max(_js_statement_end(tokens, match, end, hi), end + 1)
    return end


def _js_blocks(tokens, match, k, end):
    """(start, end) of the inside of each block a statement at tokens[k] holds directly: a plain block, a try's
    block (not its catch or finally, which run on a failure), and the branches of an if and its else."""
    token = tokens[k]
    if jslex.is_punct(token, "{") and k in match:
        return [(k + 1, match[k])]
    if token.value == "try" and k + 1 < end and jslex.is_punct(tokens[k + 1], "{") and (k + 1) in match:
        return [(k + 2, match[k + 1])]
    blocks = []
    while token.value == "if" and _js_paren(tokens, match, k + 1):
        then = match[k + 1] + 1
        if then < end and jslex.is_punct(tokens[then], "{") and then in match:
            blocks.append((then + 1, match[then]))
            after = match[then] + 1
        else:
            break
        if after < end and tokens[after].value == "else":
            nxt = after + 1
            if nxt < end and jslex.is_punct(tokens[nxt], "{") and nxt in match:
                blocks.append((nxt + 1, match[nxt]))
                break
            k, token = nxt, tokens[nxt] if nxt < end else token
            continue
        break
    return blocks


def _js_first_call(tokens, a, b):
    """(name, receiver chain, index of the name) of the first call in tokens[a:b] past an await, else None."""
    k = a
    while k < b and tokens[k].value == "await":
        k += 1
    for j in range(k, b - 1):
        if tokens[j].kind == "name" and jslex.is_punct(tokens[j + 1], "("):
            chain, m = [], j - 1
            while m >= 1 and jslex.is_punct(tokens[m], ".", "?.") and tokens[m - 1].kind == "name":
                chain.insert(0, tokens[m - 1].value)
                m -= 2
            return tokens[j].value, tuple(chain), j
        if tokens[j].kind == "name" and tokens[j].value not in ("await", "new", "void") \
                and not jslex.is_punct(tokens[j + 1], "."):
            return None
    return None


def _js_free_words(tokens, a, b):
    return [t.value for i, t in enumerate(tokens[a:b], a) if t.kind == "name"
            and not (i > 0 and jslex.is_punct(tokens[i - 1], ".", "?."))]


def _js_split_top(tokens, match, a, b, op):
    """Parts of tokens[a:b] split at `op` outside brackets, as (start, end) pairs."""
    parts, start, k = [], a, a
    while k < b:
        token = tokens[k]
        if token.kind == "punct" and token.value in jslex.OPEN and k in match:
            k = match[k] + 1
            continue
        if jslex.is_punct(token, op):
            parts.append((start, k))
            start = k + 1
        k += 1
    parts.append((start, b))
    return parts


def _js_strip_parens(tokens, match, a, b):
    while a < b and jslex.is_punct(tokens[a], "(") and match.get(a) == b - 1:
        a, b = a + 1, b - 1
    return a, b


def _js_failure_test(ctx, rel, tokens, match, a, b):
    """True when the condition tokens[a:b] holds only when the request failed to show a secret (js_secret_gated)."""
    if len(_js_split_top(tokens, match, a, b, "&&")) > 1:
        return False
    terms = [_js_strip_parens(tokens, match, *part) for part in _js_split_top(tokens, match, a, b, "||")]
    secret_seen = False
    for s, e in terms:
        if s >= e:
            return False
        if jslex.is_punct(tokens[s], "!"):
            inner = _js_strip_parens(tokens, match, s + 1, e)
            call = _js_first_call(tokens, *inner)
            if call and (call[0] in _SECRET_COMPARES or _js_secret_check(ctx, rel, tokens, *call)[0]):
                secret_seen = True
            continue        # !authHeader, !process.env.CRON_SECRET: a missing value fails the request too
        if _js_mismatch(tokens, match, s, e):
            # a !== or != fails the request on a mismatch (a length too); one between the request and a secret
            # (a Bearer string, CRON_SECRET) is the secret's own test
            secret_seen = secret_seen or _js_compares_secret(tokens, s, e)
            continue
        return False
    return secret_seen


def _js_mismatch(tokens, match, s, e):
    """True for one comparison with !== or != at the top level of tokens[s:e]."""
    ops = [k for k in range(s, e) if jslex.is_punct(tokens[k], "!==", "!=")]
    return len(ops) == 1 and len(_js_split_top(tokens, match, s, e, tokens[ops[0]].value)) == 2


def _js_compares_secret(tokens, s, e):
    """True when tokens[s:e] set a secret against the request's credential: one side is a secret (a Bearer string, a
    name with secret in it, CRON_SECRET or cronSecret, or an environment value named for a secret, key, token or
    password: process.env.INTERNAL_API_KEY), and the other reads the header that carries it (headers.get(...),
    authHeader, an Authorization header, x-cron-secret, x-api-key) or is a Bearer string. A token checked for being a
    string, or an id compared with another, is not one."""
    words, strings = set(), []
    for t in tokens[s:e]:
        if t.kind == "name":
            words |= set(events.words(t.value))
        elif t.kind == "str":
            strings.append(t.value.strip().lower())
    bearer = any(value.startswith("bearer") for value in strings)
    env_secret = any(tokens[k].value == "env" and k + 2 < e and jslex.is_punct(tokens[k + 1], ".")
                     and set(events.words(tokens[k + 2].value)) & {"secret", "key", "token", "password", "apikey"}
                     for k in range(s, e))
    header = any(value == "authorization" or (value.startswith("x-") and set(value[2:].split("-")) & _SECRET_HOLDERS)
                 for value in strings)
    secret_side = bearer or "secret" in words or env_secret
    request_side = bearer or header or bool(words & {"headers", "header", "authorization"})
    return secret_side and request_side


# An OAuth or OpenID Connect callback's state check (js_state_gated, py_state_gated): the state in the provider's
# redirect is matched with the copy the app put in a cookie when this browser began the sign-in, and the request is
# refused when they differ (RFC 6749 section 10.12, RFC 9700 section 4.7.1). A link, a preview, a crawler or another
# site's page cannot carry the state a victim's browser holds in its cookie, so what follows runs only to finish a
# sign-in that browser began.
_QUERY_WORDS = frozenset(("query", "search", "params", "param", "args"))
# Where an app keeps the states it issued until the provider sends the browser back (js_state_gated): a store a call
# reads one back from by its value, as redis.getdel(`oauth:state:${state}`) does.
_STATE_STORES = frozenset(("redis", "kv", "cache", "upstash", "getdel", "prisma", "db", "database", "supabase", "knex"))
# Words of a call that only reads the state's text: decoding or parsing it checks nothing.
_STATE_READERS = frozenset(("decode", "parse", "deserialize", "unpack", "split", "from", "to", "encode", "atob"))
# Authlib's OAuth clients (Starlette, Flask, Django): authorize_access_token checks the callback's state against the one
# authorize_redirect saved in this browser's session and raises MismatchingStateError when they differ
# (docs.authlib.org/en/latest/oauth2/client/web/).
_AUTHLIB_TOKEN = "authorize_access_token"


def js_state_gated(ctx, rel, site):
    """True when tokens[site] of rel runs only after the state in the request's query has been checked: before it, in
    a function holding it and on its path (as js_secret_gated reads a gate), one of

    - an if whose branch leaves the function (a return, or a throw) and whose condition fails the request on a
      missing value (`!state`) or a mismatch, every term joined by ||, one of them a !== or != between the query's
      state (`url.searchParams.get("state")`, `req.query.state`, `const { state } = parse(getSearchParams(req.url))`)
      and a cookie's value (`cookies().get("oauth_state")?.value`, `req.cookies.get(...)`), each side written in
      place or a name declared with it, or `!found` for a name declared with a lookup of the state the app stored
      (_js_state_lookup: `await redis.get(`slack:state:${state}`)`, `await getStoredOAuthState(state)`);
    - a call, alone or giving a value, maybe in a try whose catch leaves too, to a function of the project named for
      the state and given the query's (`await consumeOAuthState({ state, userId })`), or to one that throws on such
      an if at its own top level (`await provider.exchangeCodeForToken(req)`, which takes the state from Redis and
      throws when it is unknown)."""
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)

    def test(a, b):
        return _js_state_test(ctx, rel, tokens, match, a, b)

    def stops(k, end):
        return _js_state_stop(ctx, rel, tokens, match, k, end)
    return any(_js_gate_before(ctx, rel, tokens, match, span, site, test=test, stops=stops)
               for _name, span, _kind in _js_enclosing(ctx, rel, site))


def _js_state_test(ctx, rel, tokens, match, a, b):
    if len(_js_split_top(tokens, match, a, b, "&&")) > 1:
        return False
    seen = False
    for s, e in [_js_strip_parens(tokens, match, *part) for part in _js_split_top(tokens, match, a, b, "||")]:
        if s >= e:
            return False
        if jslex.is_punct(tokens[s], "!"):
            # !state, !storedState: a missing value fails the request too; !found or !validation.success, for a
            # lookup of the stored state or a check of it, fails it when the state is not one the app issued
            inner = _js_strip_parens(tokens, match, s + 1, e)
            root = inner[0] if inner[0] < inner[1] and tokens[inner[0]].kind == "name" else None
            plain = root is not None and all(jslex.is_punct(tokens[j], ".", "?.") if (j - inner[0]) % 2 else
                                             tokens[j].kind == "name" for j in range(inner[0], inner[1]))
            seen = seen or (plain and _js_state_lookup(ctx, rel, tokens, match, tokens[root].value, a))
            continue
        if not _js_mismatch(tokens, match, s, e):
            return False
        op = next(k for k in range(s, e) if jslex.is_punct(tokens[k], "!==", "!="))
        sides = {_js_state_side(ctx, rel, tokens, s, op, a), _js_state_side(ctx, rel, tokens, op + 1, e, a)}
        seen = seen or sides == {"query", "cookie"}
    return seen


def _js_state_side(ctx, rel, tokens, s, e, at, follow=True, named=None):
    """"query" for the request's state (a query parameter named state), "cookie" for a cookie's value, else None: the
    expression tokens[s:e], or the value a lone name there is declared with in rel (a name with state in it read from
    the query: const { code, state } = schema.parse(getSearchParams(req.url)))."""
    if follow and e - s == 1 and tokens[s].kind == "name":
        declared = _js_declared_value(ctx, rel, tokens[s].value, at)
        if declared is None or declared[0] != rel:
            return None
        return _js_state_side(ctx, rel, tokens, declared[1][0], declared[1][1], at, False, tokens[s].value)
    words = set()
    for token in tokens[s:e]:
        if token.kind == "name":
            words |= set(events.words(token.value))
    if words & {"cookie", "cookies"}:
        return "cookie"
    names = {token.value for token in tokens[s:e] if token.kind in ("name", "str")}
    stated = "state" in names or (named is not None and "state" in events.words(named))
    return "query" if words & _QUERY_WORDS and stated else None


def _js_call_at(tokens, match, i, end):
    """(name, receiver chain, index of the name, index of its "(") of the call the expression at tokens[i:end] is,
    past an await (a.b.name(...), name<T>(...)), else None."""
    while i < end and tokens[i].value == "await":
        i += 1
    chain = []
    while i + 2 < end and tokens[i].kind == "name" and jslex.is_punct(tokens[i + 1], ".", "?.") \
            and tokens[i + 2].kind == "name":
        chain.append(tokens[i].value)
        i += 2
    if i >= end or tokens[i].kind != "name":
        return None
    paren = i + 1
    if paren < end and jslex.is_punct(tokens[paren], "<"):
        paren = jslex.type_arguments_end(tokens, paren, end)
        if paren is None:
            return None
    if paren < end and jslex.is_punct(tokens[paren], "(") and paren in match:
        return tokens[i].value, tuple(chain), i, paren
    return None


def _js_state_lookup(ctx, rel, tokens, match, name, at):
    """True when a name is declared in rel with a lookup or a check of a state the app stored: a call given the query's
    state (_js_carries_query_state) that is on a store (_STATE_STORES) or to a function named for the state, not one
    that only decodes it (_STATE_READERS), or a call given a cookie's value beside it, which compares the two
    (validateOAuthCallback({ receivedState: searchParams.get("state"), storedState }))."""
    declared = _js_declared_value(ctx, rel, name, at)
    if declared is None or declared[0] != rel:
        return False
    found = _js_call_at(tokens, match, *declared[1])
    if found is None:
        return False
    called, chain, _k, paren = found
    words = set(events.words(called))
    for part in chain:
        words |= set(events.words(part))
    if words & _STATE_READERS or not _js_carries_query_state(ctx, rel, tokens, match, paren + 1, match[paren], at):
        return False
    return bool(words & (_STATE_STORES | {"state"})) \
        or _js_carries_query_state(ctx, rel, tokens, match, paren + 1, match[paren], at, side="cookie")


def _js_carries_query_state(ctx, rel, tokens, match, a, b, at, depth=0, side="query"):
    """True when tokens[a:b] read the query's state (_js_state_side; with side="cookie", a cookie's value): in place,
    as an argument or an object's member, by a name, or by a name declared in rel with a value that does (const key =
    `oauth:state:${state}`)."""
    if _js_state_side(ctx, rel, tokens, a, b, at, False) == side:
        return True
    for s, e in _js_parts(tokens, match, a, b):
        if (s, e) != (a, b) and _js_state_side(ctx, rel, tokens, s, e, at, False) == side:
            return True
    for k in range(a, b):
        token = tokens[k]
        if token.kind != "name" or (k > 0 and jslex.is_punct(tokens[k - 1], ".", "?.")):
            continue
        if k + 1 < b and jslex.is_punct(tokens[k + 1], ":") and k > 0 and jslex.is_punct(tokens[k - 1], "{", ","):
            continue        # a key: { state: value } reads value
        if _js_state_side(ctx, rel, tokens, k, k + 1, at) == side:
            return True
        if depth < 1:
            declared = _js_declared_value(ctx, rel, token.value, at)
            if declared is not None and declared[0] == rel and _js_carries_query_state(
                    ctx, rel, tokens, match, declared[1][0], declared[1][1], at, depth + 1, side):
                return True
    return False


def _js_parts(tokens, match, a, b):
    """The values tokens[a:b] holds: each argument split at its commas, and each member's value of an object literal
    among them, in turn ({ code, receivedState: searchParams.get("state") } gives searchParams.get("state"))."""
    found = []
    for s, e in _js_split_top(tokens, match, a, b, ","):
        s, e = _js_strip_parens(tokens, match, s, e)
        if s < e and jslex.is_punct(tokens[s], "{") and match.get(s) == e - 1:
            for ks, ke in _js_split_top(tokens, match, s + 1, e - 1, ","):
                colon = next((j for j in range(ks, ke) if jslex.is_punct(tokens[j], ":")), None)
                if colon is not None and colon == ks + 1:
                    found.extend(_js_parts(tokens, match, colon + 1, ke))
                elif ks < ke:
                    found.append((ks, ke))
        elif s < e:
            found.append((s, e))
    return found


def _js_state_stop(ctx, rel, tokens, match, k, end, depth=0):
    """True when the statement at tokens[k:end] throws unless the query's state is one the app issued: a call, alone
    or giving a value, to a function of the project named for the state and given the query's, or to one whose own
    top level throws on a failed state test (_js_state_test) before anything else leaves it; or a try whose block holds
    such a statement and whose catch leaves the function too."""
    if tokens[k].value == "try" and k + 1 < end and jslex.is_punct(tokens[k + 1], "{") and (k + 1) in match:
        close = match[k + 1]
        after = close + 1
        if after < end and tokens[after].value == "catch":
            j = after + 1
            if j < end and jslex.is_punct(tokens[j], "(") and j in match:
                j = match[j] + 1
            if not (j < end and jslex.is_punct(tokens[j], "{") and j in match) \
                    or _js_exit(tokens, match, j, (k, end)) not in ("return", "throw"):
                return False
        i = k + 2
        while i < close:
            stop = js_statement_end(tokens, match, i, close)
            if _js_state_stop(ctx, rel, tokens, match, i, stop, depth):
                return True
            i = stop
        return False
    i = k
    if tokens[i].value in ("const", "let", "var") and i + 1 < end:
        i = match[i + 1] + 1 if jslex.is_punct(tokens[i + 1], "{", "[") and (i + 1) in match else i + 2
        while i < end and not jslex.is_punct(tokens[i], "="):
            i = match[i] + 1 if tokens[i].value in jslex.OPEN and i in match else i + 1
        i += 1
    elif tokens[i].kind == "name" and i + 1 < end and jslex.is_punct(tokens[i + 1], "="):
        i += 2      # oauthState = await consumeOAuthState(...)
    found = _js_call_at(tokens, match, i, end)
    if found is None:
        return False
    name, chain, at, paren = found
    words = set(events.words(name))
    if "state" in words and not words & _STATE_READERS \
            and _js_carries_query_state(ctx, rel, tokens, match, paren + 1, match[paren], at):
        return True
    if depth:
        return False
    for other, language, body in events.resolve(ctx, rel, name, chain, at, guess=False):
        if language == "js" and _js_throws_on_state(ctx, other, body):
            return True
    return False


def _js_throws_on_state(ctx, rel, body):
    """True when a function's body (a token span of rel), at its own top level and before any other statement that
    may leave it, throws on a failed state test: if (!contextId) throw new Error("Invalid or expired state")."""
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    start, end = body
    k = start
    while k < end:
        stop = js_statement_end(tokens, match, k, end)
        token = tokens[k]
        if token.value == "if" and token.kind == "name" and _js_paren(tokens, match, k + 1):
            if _js_exit(tokens, match, match[k + 1] + 1, body) == "throw" \
                    and _js_state_test(ctx, rel, tokens, match, k + 2, match[k + 1]):
                return True
        elif token.value in ("return", "throw") or _js_state_stop(ctx, rel, tokens, match, k, stop, 1):
            return token.value != "return"
        k = stop
    return False


def py_state_gated(ctx, rel, site):
    """True when the node site of rel runs only after the state in the request's query has been checked: before it,
    in the function holding it and in each block on its path, an if whose body ends in a raise or a return and whose
    test fails the request on a missing value (`state is None`, `not state`) or a mismatch, every term joined by
    `or`, one of them a != between the query's state (a parameter named state, which FastAPI reads from the query, or
    `request.query_params.get("state")`, `request.args.get("state")`) and a cookie's value
    (`request.cookies.get(...)`), each side written in place or a name given it earlier in the function; or a call of
    Authlib's authorize_access_token (_AUTHLIB_TOKEN), alone or giving a value, maybe in a try whose every except
    raises or returns."""
    function = _py_function_holding(ctx, rel, site)
    if function is None:
        return False
    params = {arg.arg for arg in function.args.args + function.args.kwonlyargs}
    assigned = {}
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            assigned.setdefault(node.targets[0].id, node.value)

    def side(node, follow=True):
        if isinstance(node, ast.Call) and _name(node.func) == "str" and len(node.args) == 1:
            node = node.args[0]
        if isinstance(node, ast.Name):
            if node.id == "state" and node.id in params and node.id not in assigned:
                return "query"
            return side(assigned[node.id], False) if follow and node.id in assigned else None
        words = set()
        texts = set()
        for inner in ast.walk(node):
            if isinstance(inner, ast.Attribute):
                words |= set(events.words(inner.attr))
            elif isinstance(inner, ast.Name):
                words |= set(events.words(inner.id))
            elif isinstance(inner, ast.Constant) and isinstance(inner.value, str):
                texts.add(inner.value)
        if words & {"cookie", "cookies"}:
            return "cookie"
        return "query" if words & _QUERY_WORDS and "state" in texts else None

    def failure(test):
        terms = test.values if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) else [test]
        seen = False
        for term in terms:
            if isinstance(term, ast.UnaryOp) and isinstance(term.op, ast.Not):
                continue
            if isinstance(term, ast.Compare) and len(term.ops) == 1 and isinstance(term.ops[0], ast.Is) \
                    and isinstance(term.comparators[0], ast.Constant) and term.comparators[0].value is None:
                continue
            if isinstance(term, ast.Compare) and len(term.ops) == 1 and isinstance(term.ops[0], ast.NotEq):
                seen = seen or {side(term.left), side(term.comparators[0])} == {"query", "cookie"}
                continue
            return False
        return seen

    def leaves(body):
        return bool(body) and isinstance(body[-1], (ast.Raise, ast.Return))

    def holds(node):
        return any(inner is site for inner in ast.walk(node))

    def checks_state(statement):
        # Authlib's authorize_access_token, alone or giving a value, maybe in a try whose every except leaves
        if isinstance(statement, ast.Try):
            return all(leaves(handler.body) for handler in statement.handlers) \
                and any(checks_state(inner) for inner in statement.body)
        value = statement.value if isinstance(statement, (ast.Expr, ast.Assign, ast.AnnAssign)) else None
        if isinstance(value, ast.Await):
            value = value.value
        return isinstance(value, ast.Call) and _name(value.func) == _AUTHLIB_TOKEN

    block = function.body
    while block:
        holder = next((statement for statement in block if holds(statement)), None)
        if holder is None:
            return False
        for statement in block[:block.index(holder)]:
            if isinstance(statement, ast.If) and failure(statement.test) and leaves(statement.body):
                return True
            if checks_state(statement):
                return True
        if isinstance(holder, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return False
        # the block of the statement that holds the site: an if's, a with's, a loop's or a try's own body (an except
        # runs only on a failure, and is not followed)
        block = next((part for part in (getattr(holder, "body", None), getattr(holder, "orelse", None),
                                        getattr(holder, "finalbody", None))
                      if isinstance(part, list) and any(holds(statement) for statement in part)), None)
    return False


def _py_function_holding(ctx, rel, site):
    """The innermost function of rel whose code holds the node site, else None."""
    def build():
        tree = ctx.py_ast(rel)
        found = {}
        functions = [node for node in (ast.walk(tree) if tree is not None else ())
                     if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for function in sorted(functions, key=lambda node: (node.end_lineno or node.lineno) - node.lineno,
                               reverse=True):
            for inner in ast.walk(function):
                found[id(inner)] = function     # the innermost is written last
        return found
    return _cached(ctx, ("py_function_holding", rel), build).get(id(site))


def _js_secret_check(ctx, rel, tokens, name, chain, at, depth=0):
    """(compares a secret, throws) for the project's functions a call reaches: a timing-safe comparison, or a
    comparison (===, !==, ==, !=) of a secret with something the request carries, in its code or in a function it
    calls, _SECRET_CHECK_DEPTH steps in."""
    if name in _SECRET_COMPARES:
        return True, False
    key = ("js_secret_check", rel, name, tuple(chain), at if chain else None, depth)
    return _cached(ctx, key, lambda: _js_secret_check_build(ctx, rel, name, chain, at, depth))


def _js_secret_check_build(ctx, rel, name, chain, at, depth):
    found, throws = False, False
    for other, language, body in events.resolve(ctx, rel, name, chain, at, guess=False):
        if language != "js":
            continue
        other_tokens = ctx.tokens(other)
        start, end = body
        throws = throws or any(t.kind == "name" and t.value == "throw" for t in other_tokens[start:end])
        for k in range(start, min(end, len(other_tokens))):
            token = other_tokens[k]
            if token.kind == "name" and token.value in _SECRET_COMPARES and k + 1 < end \
                    and jslex.is_punct(other_tokens[k + 1], "("):
                found = True
            elif jslex.is_punct(token, "===", "!==", "==", "!=") and _js_compares_secret(
                    other_tokens, max(start, k - 12), min(end, k + 12)):
                found = True
        if not found and depth + 1 < _SECRET_CHECK_DEPTH:
            for inner, inner_chain, k in events.js_call_sites(other_tokens, start, end):
                if _js_secret_check(ctx, other, other_tokens, inner, inner_chain, k, depth + 1)[0]:
                    found = True
                    break
    return found, throws


def _js_wrapper_gates(ctx, rel, tokens, at):
    """True when the wrapper named at tokens[at], which a route handler is passed to (withCron(async () => {...})),
    calls a secret check (_js_secret_check) in its code."""
    for other, language, body in events.resolve(ctx, rel, tokens[at].value, (), at, guess=False):
        if language != "js":
            continue
        other_tokens = ctx.tokens(other)
        for inner, inner_chain, k in events.js_call_sites(other_tokens, *body):
            if _js_secret_check(ctx, other, other_tokens, inner, inner_chain, k)[0]:
                return True
    return False

def js_dead_branch(ctx, call_rel, call_at, callee_rel, callee_body, site):
    """True when tokens[site] of callee_rel cannot run for the call at tokens[call_at] of call_rel: it sits under an if,
    in the called function, whose condition has a term, joined with &&, on a parameter the call leaves out, which that
    parameter's default makes false. checkAuth(callback, isGetMethod = true) holds its emails under
    `if (isBasicUsageExceeded && !isGetMethod && user)`, and a route that calls checkAuth(callback) never reaches them.
    Only a default of true or false is read, and only the terms !name, name, name === true or false and name !==
    true or false."""
    defaults = _js_unpassed_defaults(ctx, call_rel, call_at, callee_rel, callee_body)
    if not defaults:
        return False
    tokens = ctx.tokens(callee_rel)
    match = events.pairs(tokens)
    k = site
    while True:
        opener = events.enclosing(tokens, match, k)
        if opener is None or opener < callee_body[0]:
            return False
        if jslex.is_punct(tokens[opener], "{") and opener >= 1 and jslex.is_punct(tokens[opener - 1], ")") \
                and (opener - 1) in match and match[opener - 1] >= 1 and tokens[match[opener - 1] - 1].value == "if":
            a, b = match[opener - 1] + 1, opener - 1
            for s, e in _js_split_top(tokens, match, a, b, "&&"):
                if _js_term_value(tokens, match, s, e, defaults) is False:
                    return True
        k = opener


def _js_unpassed_defaults(ctx, call_rel, call_at, callee_rel, callee_body):
    """{name: True or False} for the parameters of the function whose body is callee_body that have a true or false
    default and that the call at tokens[call_at] of call_rel does not pass."""
    key = ("js_unpassed", call_rel, call_at, callee_rel, tuple(callee_body))
    return _cached(ctx, key, lambda: _js_unpassed_build(ctx, call_rel, call_at, callee_rel, callee_body))


def _js_unpassed_build(ctx, call_rel, call_at, callee_rel, callee_body):
    call_tokens = ctx.tokens(call_rel)
    if call_at is None or call_at + 1 >= len(call_tokens) or not jslex.is_punct(call_tokens[call_at + 1], "("):
        return {}
    passed = len([arg for arg in jslex.split_args(call_tokens, call_at + 1) if arg[1] > arg[0]])
    tokens = ctx.tokens(callee_rel)
    match = events.pairs(tokens)
    brace = callee_body[0] - 1
    if brace < 1 or not jslex.is_punct(tokens[brace], "{"):
        return {}
    k = brace - 1
    if jslex.is_punct(tokens[k], "=>"):
        k -= 1
    while k >= 0 and not (jslex.is_punct(tokens[k], ")") and k in match):     # past a return type
        if brace - k > 30:
            return {}
        k -= 1
    if k < 0:
        return {}
    found = {}
    for index, (a, b) in enumerate(jslex.split_args(tokens, match[k])):
        if index < passed or a >= b or tokens[a].kind != "name":
            continue
        equals = [m for m in range(a, b) if jslex.is_punct(tokens[m], "=")]
        if len(equals) == 1 and equals[0] + 2 == b and tokens[b - 1].value in ("true", "false"):
            found[tokens[a].value] = tokens[b - 1].value == "true"
    return found


def _js_term_value(tokens, match, s, e, defaults):
    """The value of one term of a condition when its parameter keeps its default, else None (not known)."""
    s, e = _js_strip_parens(tokens, match, s, e)
    if e - s == 1 and tokens[s].value in defaults:
        return defaults[tokens[s].value]
    if e - s == 2 and jslex.is_punct(tokens[s], "!") and tokens[s + 1].value in defaults:
        return not defaults[tokens[s + 1].value]
    if e - s == 3 and tokens[s].value in defaults and tokens[s + 2].value in ("true", "false") \
            and jslex.is_punct(tokens[s + 1], "===", "==", "!==", "!="):
        same = defaults[tokens[s].value] == (tokens[s + 2].value == "true")
        return same if tokens[s + 1].value in ("===", "==") else not same
    return None
