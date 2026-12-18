"""Route handlers across frameworks, and whether a rate limit covers each one.

handlers(ctx) gives every Next.js route handler (app and pages routers), FastAPI path
operation and Express route, with its body: a token range for JavaScript, a function node
for Python. Express routes are read only in files that use Express (an import or require
of "express"), so other libraries' `x.post("/path", fn)` calls (MSW mocks, jQuery,
Fastify, Hono) are not taken for routes. A handler given by name is the function the name is
bound to (the file's own, else its import's export; never another file's of the same name),
or the function a pass-through of the project wraps (`catchAsync(async (req, res) => ...)`).
A router mounted with `app.use("/prefix", router)` or `app.use("/prefix", require("./routes"))`
gives its routes that prefix, joined with the prefixes of the routers above it, and a loop over
a literal list (`routes.forEach((r) => router.use(r.path, r.route))`) mounts each element.

converters(ctx) gives the path converters of the project's Starlette and FastAPI routes, and
answers_first(ctx, first, other) whether a framework tries one handler before another for a
path both routes' patterns fit (stage 5e, decision 2).

limited(ctx, handler) says whether a rate limit covers it:
- a limiter decorator or dependency on the route, its APIRouter, its include_router or
  the FastAPI app: slowapi `@limiter.limit`, fastapi-limiter `RateLimiter`, or a
  dependency whose name says limiter or throttle;
- Express middleware on the route, or `.use()` of a limiter on the app (in the same
  folder) or a router that serves it (its own or one that mounts it), with a prefix that covers
  its path; with successes=True, not a limiter built with skipSuccessfulRequests: true, which
  counts only requests that fail (express-rate-limit's docs); a limiter is a
  name that says so, or one built from a limiter library, express-rate-limit and
  express-slow-down included, whatever its name (`const authLimit = rateLimit({...})`);
- a limiter call in the route or one step into the functions it calls (lib.events.resolve):
  a call whose name says rate limit, or `.limit()`, `.consume()`, `.protect()` and the like on a limiter (a
  name that says limiter, or one built from @upstash/ratelimit, @unkey/ratelimit, arcjet
  or rate-limiter-flexible, or an object literal holding such limiters) anywhere along its
  receiver's names and indexes (`ratelimit.free.limit(id)`, `ratelimit[plan].limit(id)`),
  up to a call (`db.select().limit(1)` is no limiter);
- a slowapi Limiter with default limits behind SlowAPIMiddleware, for the routes in that
  app's folder;
- asgi-ratelimit's RateLimitMiddleware (`from ratelimit import RateLimitMiddleware`), for the
  FastAPI routes in the folder of the file that builds it whose path one of its config's
  patterns matches (re.match, as the middleware matches them), and whose method its rules
  allow (a pattern whose every Rule names a method covers only those). The config is read
  through dict literals, `**` spreads, `x if c else y`, `a | b` and the names they use, in
  the function that builds it and then the module, every value a name is given counting
  (`rules = PRODUCTION if prod else {}` covers what PRODUCTION does);
- Next.js middleware (or proxy.ts) that calls a limiter, directly or one step in, whose
  matcher covers the path. A limiter called only inside `if (...)` conditions that name
  paths covers only those paths.
"""
import ast
import posixpath
import re
import weakref

from . import events, jslex, routes

_EXPRESS_VERBS = frozenset(("get", "post", "put", "patch", "delete", "all"))
_PY_VERBS = frozenset(("get", "post", "put", "patch", "delete", "api_route", "head", "options"))
_LIMIT_WORDS = re.compile(r"(?i)rate_?limit|ratelimit|limiter|throttl|slow_?down")
_LIMIT_METHODS = frozenset(("limit", "consume", "hit", "blockEffect", "penalty", "protect"))
_LIMITER_MODULES = ("@upstash/ratelimit", "@unkey/ratelimit", "arcjet", "rate-limiter-flexible", "express-rate-limit",
                    "express-slow-down")
_JS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_CACHE = weakref.WeakKeyDictionary()


class Handler:
    """A route handler. middleware: the names in an Express route's middleware arguments; middleware_spans: those
    arguments' token ranges in file. wrappers: the functions a pages-router handler is wrapped in (export default
    withVisit(handler)), outermost first. at: an Express route's first token (its router's name), by which the order
    of registration is known; params: how many parameters its handler takes when written in place, else None."""

    def __init__(self, framework, rel, line, method, path, language, body, middleware=(), owner=None, source=None,
                 local_path=None, middleware_spans=(), wrappers=(), app=None):
        self.framework, self.file, self.line, self.method, self.path = framework, rel, line, method, path
        self.app = app              # a Next.js handler's app folder ("" for the project's root; routes.next_apps)
        self.language, self.body, self.middleware = language, body, list(middleware)
        self.owner, self.source = owner, source or rel
        self.local_path = local_path if local_path is not None else path
        self.middleware_spans, self.wrappers = list(middleware_spans), list(wrappers)
        self.at, self.params = None, None
        self.function = None        # an Express handler written in place: its token range

    def __repr__(self):
        return "<%s %s %s %s:%d>" % (self.framework, self.method, self.path, self.file, self.line)


def _cached(ctx, key, build):
    store = _CACHE.setdefault(ctx, {})
    if key not in store:
        store[key] = build()
    return store[key]


def handlers(ctx):
    return _cached(ctx, "handlers", lambda: _handlers(ctx))


def fastapi_routers(ctx):
    """The project's FastAPI routers and how they are included (checks.auth_008._FastApi), read once a project."""
    from checks import auth_008
    return _cached(ctx, "fastapi_routers", lambda: auth_008._FastApi(ctx, events.definitions(ctx)))


def _handlers(ctx):
    from checks import auth_008  # the route readers live with the check that introduced them
    found = []
    for route in routes.next_routes(ctx):
        rel = route["file"]
        if events.is_test(rel) or events.is_tooling(rel):
            continue
        tokens = ctx.tokens(rel)
        listed = [(method, line, body, rel, ()) for method, line, body in auth_008._js_handlers(tokens, route)]
        if route["router"] == "app":
            listed += _reexported(ctx, rel, tokens, route, {method for method, _line, _body, _source, _w in listed})
        elif not listed:
            listed = [(method, line, body, rel, wrappers) for method, line, body, wrappers in _pages_default(tokens)]
        for method, line, body, source, wrappers in listed:
            found.append(Handler("nextjs", rel, line, method, route["path"], "js", body, source=source,
                                 wrappers=wrappers, app=route["app"]))
    fastapi = fastapi_routers(ctx)
    for rel, line, method, path, node, _protected in auth_008._fastapi_routes(ctx, fastapi):
        found.append(Handler("fastapi", rel, line, method, path, "py", node, owner=_py_owner(node)))
    found.extend(_express_routes(ctx))
    return found


def _reexported(ctx, rel, tokens, route, found):
    """(method, line, body, source, ()) for an app-router handler whose code is in another file of the project:
    re-exported (export { GET } from "m", export { default as GET } from "m") or exported under a name it imports
    (import { handler } from "m"; export { handler as GET })."""
    listed = []
    aliases = routes.exported_aliases(tokens)
    again = routes.reexported(tokens)
    for item in route["methods"]:
        method = item["method"]
        if method in found:
            continue
        if method in again:
            module, name = again[method]
        elif method in aliases:
            name = aliases[method]
            module = next((module for module, index in js_modules(tokens).items() if _binds(tokens, index, name)),
                          None)
            original = jslex.imports_from(tokens, module).get(name) if module else None
            name = original or name
        else:
            continue
        from . import routedata
        target = resolve_module(ctx, rel, module) if module else None
        if target is None and module:
            target = routedata._aliased(ctx, module, rel)   # tsconfig/jsconfig paths and baseUrl, then @/ and ~/
        if target is None:
            continue
        exported = routedata._js_export_bodies(ctx, routedata._js_resolve_export(ctx, target, name))
        if exported:        # the function the module exports under that name, as the module system resolves it
            listed.append((method, item["line"], exported[0][1], exported[0][0], ()))
            continue
        other = ctx.tokens(target)
        bodies = events.js_functions(other)
        if name == "default":
            name = _default_name(other)
        if name in bodies:
            listed.append((method, item["line"], bodies[name][0], target, ()))
    return listed


def _default_name(tokens):
    """The name of a module's default export: export default [async] function name, or export default name."""
    for i in range(len(tokens) - 2):
        if tokens[i].value == "export" and tokens[i + 1].value == "default":
            k = i + 2
            while k < len(tokens) and tokens[k].value in ("async", "function"):
                k += 1
            return tokens[k].value if k < len(tokens) and tokens[k].kind == "name" else None
    return None


def _pages_default(tokens):
    """Pages-router handlers the shared reader skips, with what wraps them: `export default async (req, res) => {}`
    and `export default wrapper(fn)` (wrappers nested any depth: withA(withB(fn)))."""
    match = events.pairs(tokens)
    for i in range(len(tokens) - 3):
        if tokens[i].value != "export" or tokens[i + 1].value != "default":
            continue
        k = i + 2
        if tokens[k].value == "async":
            k += 1
        if k < len(tokens) and jslex.is_punct(tokens[k], "(") and k in match:
            close = match[k]
            if close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], "=>"):
                body = events._arrow_body(tokens, close + 2, match)
                return [("ANY", tokens[i].line, body, ())] if body else []
        wrappers = []
        while k + 1 < len(tokens) and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "(") \
                and (k + 1) in match:
            wrappers.append(tokens[k].value)
            bodies = events.js_functions(tokens)
            args = jslex.split_args(tokens, k + 1)
            for a, b in args:
                if b - a == 1 and tokens[a].kind == "name" and tokens[a].value in bodies:
                    return [("ANY", tokens[i].line, bodies[tokens[a].value][0], tuple(wrappers))]
                if jslex.is_punct(tokens[a], "(") or tokens[a].value in ("async", "function"):
                    body = _function_body(tokens, a, b, match)
                    if body:
                        return [("ANY", tokens[i].line, body, tuple(wrappers))]
            if not args:
                break
            k = args[0][0]
        return []
    return []


def _py_owner(node):
    for decorator in node.decorator_list:
        if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute) \
                and decorator.func.attr in _PY_VERBS:
            return _name(decorator.func.value)
    return None


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


# Express

def _uses_express(tokens):
    return bool(jslex.imports_from(tokens, "express"))


def js_modules(tokens):
    """{module string: index} for the modules a file imports or requires (type-only imports left out)."""
    found = {}
    for i, token in enumerate(tokens):
        if token.kind != "str" or not i:
            continue
        before = tokens[i - 1]
        if before.kind == "name" and before.value == "from":
            k = i - 2
            while k > 0 and not (tokens[k].kind == "name" and tokens[k].value == "import") \
                    and not jslex.is_punct(tokens[k], ";"):
                k -= 1
            if k >= 0 and tokens[k].value == "import" and k + 1 < len(tokens) and tokens[k + 1].value == "type":
                continue
            found.setdefault(token.value, i)
        elif jslex.is_punct(before, "(") and i >= 2 and tokens[i - 2].value in ("require", "import"):
            found.setdefault(token.value, i)
    return found


def resolve_module(ctx, rel, module):
    """The project file a relative import names, else None."""
    if not module.startswith("."):
        return None
    base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), module))
    known = _cached(ctx, "files", lambda: set(ctx.files))
    for candidate in [base] + [base + ext for ext in _JS_EXTS] + [base + "/index" + ext for ext in _JS_EXTS]:
        if candidate in known:
            return candidate
    return None


def _express_routes(ctx):
    found = []
    defs = events.definitions(ctx)
    files = [rel for rel in events.js_files(ctx) if _uses_express(ctx.tokens(rel))]
    for rel in files:
        found.extend(_express(ctx, defs, rel, ctx.tokens(rel)))
    mounts = _mounts(ctx, files, found)
    _CACHE.setdefault(ctx, {})["express_mounts"] = mounts
    for handler in found:
        prefix, chain = _full_prefix(mounts, (handler.file, handler.owner))
        handler.chain = chain
        if prefix:
            handler.path = prefix + ("" if handler.local_path == "/" else handler.local_path)
    return found


def _mounts(ctx, files, found):
    """{(file, router name or None for the router a file exports): (prefix, (file, name) of the app or router that
    mounts it)} for every `X.use(prefix?, router)`, a prefix of / or none mounting at the parent's own path, and for
    the mounts a loop makes over a literal list (`routes.forEach((r) => router.use(r.path, r.route))`)."""
    mounts = {}

    def put(key, entry):        # a mount with a path wins over one without: app.use(router) for its middleware
        if key not in mounts or (not mounts[key][0] and entry[0]):
            mounts[key] = entry
    for rel in files:
        tokens = ctx.tokens(rel)
        imports = js_modules(tokens)
        owners = {h.owner for h in found if h.file == rel}
        for use in _uses(tokens) + _looped_uses(tokens):
            prefix = (use["prefix"] or "").rstrip("/")
            if use["prefix"] is not None and not use["prefix"].startswith("/"):
                continue
            parent = (rel, use["receiver"])
            for module in use["modules"]:
                target = _module_file(ctx, rel, module)
                if target is not None and target != rel:
                    put((target, None), (prefix, parent))
            for name in use["names"]:
                if name in owners:
                    if name != use["receiver"]:
                        put((rel, name), (prefix, parent))
                    continue
                for module, index in imports.items():
                    if _binds(tokens, index, name):
                        target = _module_file(ctx, rel, module)
                        if target is not None and target != rel:
                            put((target, None), (prefix, parent))
    return mounts


def _module_file(ctx, rel, module):
    return resolve_module(ctx, rel, module) or (events.js_module_file(ctx, rel, module)
                                                if not module.startswith(".") else None)


def _full_prefix(mounts, key):
    """(the whole prefix a router's routes take, the (file, name) of each router and app above it, its own first):
    the prefixes of the routers that mount it, outermost first. A router mounted where the analysis cannot follow
    keeps the prefixes it can."""
    parts, chain, seen = [], [key], set()
    while len(chain) < 16:
        entry = mounts.get(key) or (mounts.get((key[0], None)) if key[1] is not None else None)
        if entry is None or key in seen:
            break
        seen.add(key)
        prefix, key = entry
        parts.insert(0, prefix)
        chain.append(key)
    return "".join(parts), chain


def _looped_uses(tokens):
    """The mounts a loop over a literal list makes, as _uses gives them: `LIST.forEach((r) => router.use(r.path,
    r.route))`, its destructured form (`({ path, route }) => ...`) or `for (const r of LIST)`, where LIST is a
    `const LIST = [{ path: "/auth", route: authRoute }, ...]` of the file. Each element gives one mount."""
    match = events.pairs(tokens)
    found = []
    for use in _uses(tokens):
        args = jslex.split_args(tokens, use["start"] - 1)
        if len(args) < 2:
            continue
        keys = [_member_or_name(tokens, a, b) for a, b in args[:2]]
        if None in keys:
            continue
        loop = _loop_around(tokens, match, use["start"] - 4)
        if loop is None:
            continue
        listed, bound = loop
        if keys[0][0] in bound and keys[1][0] in bound:     # destructured: ({ path, route }) => use(path, route)
            fields = (bound[keys[0][0]], bound[keys[1][0]])
        elif keys[0][0] == keys[1][0] and keys[0][0] in bound.get("\0whole", ()) and keys[0][1] and keys[1][1]:
            fields = (keys[0][1], keys[1][1])
        else:
            continue
        for item in _literal_list(tokens, match, listed):
            path, router = item.get(fields[0]), item.get(fields[1])
            if path and path[0] == "str" and router and router[0] == "name":
                found.append(dict(receiver=use["receiver"], prefix=path[1], names=[router[1]], line=use["line"],
                                  start=use["start"], end=use["end"], modules=[]))
    return found


def _member_or_name(tokens, a, b):
    """(name, member or None) for an argument that is `name` or `name.member`, else None."""
    if b - a == 1 and tokens[a].kind == "name":
        return tokens[a].value, None
    if b - a == 3 and tokens[a].kind == "name" and jslex.is_punct(tokens[a + 1], ".") and tokens[a + 2].kind == "name":
        return tokens[a].value, tokens[a + 2].value
    return None


def _loop_around(tokens, match, at):
    """(list name, {bound name: field}) for the loop over a named list that holds tokens[at]: LIST.forEach(callback)
    or for (const x of LIST). The callback's single parameter is under the key "\0whole"; a destructured one maps
    each name to its field. None when tokens[at] is not in such a loop."""
    k = at
    while True:
        k = events.enclosing(tokens, match, k)
        if k is None:
            return None
        if jslex.is_punct(tokens[k], "(") and k >= 3 and tokens[k - 1].value == "forEach" \
                and jslex.is_punct(tokens[k - 2], ".") and tokens[k - 3].kind == "name":
            params = _callback_params(tokens, match, k + 1)
            return (tokens[k - 3].value, params) if params is not None else None
        if jslex.is_punct(tokens[k], "{") and k >= 1 and jslex.is_punct(tokens[k - 1], ")") and (k - 1) in match:
            opener = match[k - 1]
            head = tokens[opener + 1:k - 1]
            if opener >= 1 and tokens[opener - 1].value == "for" and len(head) == 4 \
                    and head[0].value in ("const", "let", "var") and head[1].kind == "name" and head[2].value == "of" \
                    and head[3].kind == "name":
                return head[3].value, {"\0whole": (head[1].value,)}


def _callback_params(tokens, match, k):
    """The parameters of a callback written at tokens[k]: (r) => ..., r => ..., function (r) {...}, ({ a, b }) =>."""
    if k < len(tokens) and tokens[k].value == "function":
        k += 1
        if k < len(tokens) and tokens[k].kind == "name":
            k += 1
    if k + 1 < len(tokens) and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "=>"):
        return {"\0whole": (tokens[k].value,)}
    if k >= len(tokens) or not jslex.is_punct(tokens[k], "(") or k not in match:
        return None
    inner = tokens[k + 1:match[k]]
    if len(inner) == 1 and inner[0].kind == "name":
        return {"\0whole": (inner[0].value,)}
    if inner and jslex.is_punct(inner[0], "{"):
        return {local: key for key, local in jslex.destructured(tokens, k + 1)}
    return None


def _literal_list(tokens, match, name):
    """[{key: ("str", value) or ("name", value)}] for `const name = [{...}, ...]` in a file, else []."""
    for i in range(1, len(tokens) - 2):
        if tokens[i - 1].value in ("const", "let", "var") and tokens[i].value == name \
                and jslex.is_punct(tokens[i + 1], "=") and jslex.is_punct(tokens[i + 2], "[") and (i + 2) in match:
            items = []
            for a, b in _list_elements(tokens, match, i + 2):
                if not (jslex.is_punct(tokens[a], "{") and match.get(a) == b - 1):
                    continue
                entry = {}
                for s, e in _list_elements(tokens, match, a):
                    if e - s == 3 and tokens[s].kind in ("name", "str") and jslex.is_punct(tokens[s + 1], ":") \
                            and tokens[s + 2].kind in ("str", "name"):
                        entry[tokens[s].value] = (tokens[s + 2].kind, tokens[s + 2].value)
                    elif e - s == 1 and tokens[s].kind == "name":
                        entry[tokens[s].value] = ("name", tokens[s].value)
                items.append(entry)
            return items
    return []


def _binds(tokens, index, name):
    """True when the import or require whose module string is at index binds name."""
    k = index - 1
    while k >= 0 and not jslex.is_punct(tokens[k], ";") and tokens[k].line >= tokens[index].line - 3:
        if tokens[k].kind == "name" and tokens[k].value == name:
            return True
        if tokens[k].value in ("import", "const", "let", "var"):
            break
        k -= 1
    return False


def _generic_end(tokens, start):
    """Index after a <...> type argument list starting at start, else start."""
    if start >= len(tokens) or not jslex.is_punct(tokens[start], "<"):
        return start
    level, k = 0, start
    while k < len(tokens):
        if jslex.is_punct(tokens[k], "<"):
            level += 1
        elif jslex.is_punct(tokens[k], ">"):
            level -= 1
        elif jslex.is_punct(tokens[k], ">>"):
            level -= 2
        elif jslex.is_punct(tokens[k], ";") or k - start > 200:
            return start
        k += 1
        if level <= 0:
            return k
    return start


def _express(ctx, defs, rel, tokens):
    """Express routes: app.post("/path", middleware..., handler) and app.route("/path").post(handler)."""
    match = events.pairs(tokens)
    found = []
    for i in range(len(tokens) - 3):
        if not (jslex.is_punct(tokens[i + 1], ".") and tokens[i + 2].value in _EXPRESS_VERBS):
            continue
        paren = _generic_end(tokens, i + 3)
        if paren >= len(tokens) or not jslex.is_punct(tokens[paren], "(") or paren not in match:
            continue
        args = jslex.split_args(tokens, paren)
        owner, path, rest, at = None, None, args, i
        if tokens[i].kind == "name" and args and tokens[args[0][0]].kind == "str" \
                and args[0][1] - args[0][0] == 1 and tokens[args[0][0]].value.startswith("/"):
            owner, path, rest = tokens[i].value, tokens[args[0][0]].value, args[1:]
        elif jslex.is_punct(tokens[i], ")") and i in match:
            opener = match[i]
            while opener >= 3 and tokens[opener - 1].value in _EXPRESS_VERBS and jslex.is_punct(tokens[opener - 2], ".") \
                    and jslex.is_punct(tokens[opener - 3], ")") and (opener - 3) in match:
                opener = match[opener - 3]
            if opener >= 3 and tokens[opener - 1].value == "route" and jslex.is_punct(tokens[opener - 2], ".") \
                    and tokens[opener - 3].kind == "name" and tokens[opener + 1].kind == "str":
                owner, path, at = tokens[opener - 3].value, tokens[opener + 1].value, opener - 3
        if path is None or not rest:
            continue
        if jslex.is_punct(tokens[rest[-1][0]], "[") and match.get(rest[-1][0]) == rest[-1][1] - 1:
            listed = _list_elements(tokens, match, rest[-1][0])     # app.get(path, [mw, handler])
            if not listed:
                continue
            rest = rest[:-1] + listed
        start, stop = rest[-1]
        body = _function_body(tokens, start, stop, match)
        source = rel
        params = _param_count(tokens, start, stop, match) if body is not None else None
        if body is None:
            resolved = _named_handler(ctx, defs, rel, tokens, start, stop)
            if resolved is None:
                continue
            source, body = resolved
        middleware = [t.value for a, b in rest[:-1] for t in tokens[a:b] if t.kind == "name"]
        handler = Handler("express", rel, tokens[i].line, tokens[i + 2].value.upper(), path, "js", body, middleware,
                          owner=owner, source=source, middleware_spans=rest[:-1])
        handler.at, handler.params = at, params
        handler.function = (start, stop) if body is not None and source == rel else None
        found.append(handler)
    return found


def _list_elements(tokens, match, opener):
    """The (start, end) of each element of the list literal opening at tokens[opener]."""
    close = match[opener]
    found, start, k = [], opener + 1, opener + 1
    while k < close:
        if tokens[k].value in jslex.OPEN and k in match:
            k = match[k] + 1
            continue
        if jslex.is_punct(tokens[k], ","):
            if k > start:
                found.append((start, k))
            start = k + 1
        k += 1
    if close > start:
        found.append((start, close))
    return found


def _function_body(tokens, start, stop, match):
    """The body token range of a function expression in tokens[start:stop], else None."""
    for k in range(start, stop):
        if jslex.is_punct(tokens[k], "=>"):
            if k + 1 < stop and jslex.is_punct(tokens[k + 1], "{") and (k + 1) in match:
                return k + 2, match[k + 1]
            return k + 1, stop
        if tokens[k].value == "function":
            for j in range(k, stop):
                if jslex.is_punct(tokens[j], "{") and j in match:
                    return j + 1, match[j]
    return None


def _named_handler(ctx, defs, rel, tokens, start, stop):
    """(file, body) for a handler given by name (login, auth.login, wrap(login)), else None: a function of the file,
    or the one its import stands for, its export resolved as the module system does. A name that holds a function
    wrapped in a pass-through of the project (`const login = catchAsync(async (req, res) => {...})`, where catchAsync
    only calls what it is given) is that function. Another file's function is never taken for its name alone."""
    names = [t.value for t in tokens[start:stop] if t.kind == "name"]
    if not names:
        return None
    candidates = [(other, body) for other, language, body in defs.get(names[-1], ()) if language == "js"]
    same = [c for c in candidates if c[0] == rel]
    if same:
        return same[0]
    from . import routedata
    member = len(names) == 2 and jslex.is_punct(tokens[start + 1], ".")
    if not member:
        wrapped = _wrapped_function(ctx, rel, names[-1])
        if wrapped:
            return wrapped
    exported = routedata._js_imported_function(ctx, rel, names[-1])
    resolved = None
    if not exported and member:         # auth.login, auth a module
        found = routedata._js_imports(ctx, rel).get(names[0])
        target = _module_file(ctx, rel, found[0]) if found and found[1] == "*" else None
        resolved = routedata._js_resolve_export(ctx, target, names[1]) if target else None
        exported = routedata._js_export_bodies(ctx, resolved) if resolved else []
    elif not exported:
        found = routedata._js_imports(ctx, rel).get(names[-1])
        target = _module_file(ctx, rel, found[0]) if found and found[1] not in ("*",) else None
        resolved = routedata._js_resolve_export(ctx, target, found[1]) if target else None
        exported = routedata._js_export_bodies(ctx, resolved) if resolved else []
    if exported:            # the function the module exports under that name, as the module system resolves it
        return exported[0]
    if resolved is not None and resolved[0] == "local":
        return _wrapped_function(ctx, resolved[1], resolved[2])
    return None


def _wrapped_function(ctx, rel, name):
    """(file, body) of the function written in `const name = wrapper(async (req, res) => {...})` at the top of rel,
    when the wrapper is a function of the project that calls its first parameter (catchAsync, asyncHandler), else
    None."""
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    for i in range(1, len(tokens) - 4):
        if not (tokens[i - 1].value in ("const", "let", "var") and tokens[i].value == name
                and jslex.is_punct(tokens[i + 1], "=") and tokens[i + 2].kind == "name"
                and jslex.is_punct(tokens[i + 3], "(") and (i + 3) in match):
            continue
        if events.enclosing(tokens, match, i) is not None:
            continue
        args = jslex.split_args(tokens, i + 3)
        if len(args) != 1 or not _passes_through(ctx, rel, tokens[i + 2].value, i + 2):
            return None
        body = _function_body(tokens, args[0][0], args[0][1], match)
        return (rel, body) if body is not None else None
    return None


def _passes_through(ctx, rel, wrapper, at):
    """True when a wrapper of the project calls the function it is given: (fn) => (req, res, next) =>
    Promise.resolve(fn(req, res, next)).catch(next)."""
    for other, _language, body in events.resolve(ctx, rel, wrapper, (), at):
        tokens = ctx.tokens(other)
        match = events.pairs(tokens)
        first = _first_param(tokens, match, body)
        if first and any(tokens[k].value == first and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "(")
                         and not jslex.is_punct(tokens[k - 1], ".", "?.") for k in range(body[0], body[1] - 1)):
            return True
    return False


def _first_param(tokens, match, body):
    """The name of a function's first parameter, from the tokens before its body."""
    k = body[0] - 1
    if jslex.is_punct(tokens[k], "{"):
        k -= 1
    if jslex.is_punct(tokens[k], "=>"):
        k -= 1
    if tokens[k].kind == "name":
        return tokens[k].value
    if jslex.is_punct(tokens[k], ")") and k in match and match[k] + 1 < k and tokens[match[k] + 1].kind == "name":
        return tokens[match[k] + 1].value
    return None


def _uses(tokens):
    """`X.use(prefix?, names...)` calls: {receiver, prefix, names, line, start, end}."""
    match = events.pairs(tokens)
    found = []
    for i in range(len(tokens) - 3):
        if tokens[i].kind == "name" and jslex.is_punct(tokens[i + 1], ".") and tokens[i + 2].value == "use" \
                and jslex.is_punct(tokens[i + 3], "(") and (i + 3) in match:
            args = jslex.split_args(tokens, i + 3)
            prefix = None
            if args and args[0][1] - args[0][0] == 1 and tokens[args[0][0]].kind == "str":
                prefix = tokens[args[0][0]].value
                args = args[1:]
            names = [tokens[a].value for a, b in args if b - a == 1 and tokens[a].kind == "name"]
            modules = [tokens[a + 2].value for a, b in args if b - a == 4 and tokens[a].value == "require"
                       and jslex.is_punct(tokens[a + 1], "(") and tokens[a + 2].kind == "str"]
            found.append(dict(receiver=tokens[i].value, prefix=prefix, names=names, line=tokens[i].line,
                              start=i + 4, end=match[i + 3], modules=modules))
    return found


def _routers(tokens):
    """Names assigned an Express router: `const r = express.Router()` or `Router()`."""
    found = set()
    for i in range(len(tokens) - 3):
        if tokens[i].kind == "name" and jslex.is_punct(tokens[i + 1], "="):
            k = i + 2
            while k < len(tokens) and k < i + 8 and not jslex.is_punct(tokens[k], ";"):
                if tokens[k].value == "Router" and k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], "("):
                    found.add(tokens[i].value)
                    break
                k += 1
    return found


# Rate limits

def limiter_names(ctx):
    """JavaScript names bound to a limiter library: imported from it, or built from what it exports."""
    return _cached(ctx, "limiter_names", lambda: _limiter_names(ctx))


def _limiter_names(ctx):
    names = set()
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        local = set()
        for module in js_modules(tokens):
            if module in _LIMITER_MODULES or module.startswith("@arcjet/"):
                local.update(jslex.imports_from(tokens, module))
        if not local:
            continue
        names |= local
        for i in range(len(tokens) - 3):
            if tokens[i].value in ("const", "let", "var") and tokens[i + 1].kind == "name" \
                    and jslex.is_punct(tokens[i + 2], "="):
                k = i + 3
                if jslex.is_punct(tokens[k], "{") and _holds_limiters(tokens, k, local):
                    names.add(tokens[i + 1].value)
                    continue
                while k < len(tokens) and tokens[k].value in ("new", "await"):
                    k += 1
                if k < len(tokens) and tokens[k].value in local:
                    names.add(tokens[i + 1].value)
    return names


def _holds_limiters(tokens, opener, local):
    """True for an object literal at tokens[opener] whose properties hold limiters built from a limiter library, as
    Upstash's multiple limits: `{ free: new Ratelimit({...}), paid: new Ratelimit({...}) }`."""
    depth = 0
    for k in range(opener, min(len(tokens) - 1, opener + 4096)):
        if tokens[k].value in jslex.OPEN and tokens[k].kind == "punct":
            depth += 1
        elif tokens[k].value in jslex.CLOSE and tokens[k].kind == "punct":
            depth -= 1
            if depth == 0:
                return False
        elif depth == 1 and jslex.is_punct(tokens[k], ":"):
            j = k + 1
            while j < len(tokens) and tokens[j].value in ("new", "await"):
                j += 1
            if j + 1 < len(tokens) and tokens[j].value in local and jslex.is_punct(tokens[j + 1], "("):
                return True
    return False


def _py_assigned_limiters(tree):
    """Module-level names assigned a limiter: `rl = RateLimiter(...)`."""
    found = set()
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and _LIMIT_WORDS.search(
                _name(node.value)):
            found.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return found


def _py_limit_calls(nodes, assigned=frozenset()):
    """True when the nodes call a limiter, or hand one to Depends."""
    for root in nodes:
        for node in ast.walk(root):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = _name(func)
            if _LIMIT_WORDS.search(name):
                return True
            if isinstance(func, ast.Attribute) and name in _LIMIT_METHODS:
                if any(_LIMIT_WORDS.search(owner) or owner in assigned for owner in _py_receiver(func.value)):
                    return True
            if name in ("Depends", "Security") and node.args:
                target = _name(node.args[0]) if isinstance(node.args[0], (ast.Name, ast.Attribute)) else ""
                if target and (_LIMIT_WORDS.search(target) or target in assigned):
                    return True
    return False


def _py_receiver(node):
    """The names along a receiver made of names, attributes and indexes, up to a call, whose function's name ends it:
    limiters["free"] -> [limiters], get_limiter().hit -> [get_limiter], table.select().limit -> [select]."""
    found = []
    while len(found) < 16:
        if isinstance(node, ast.Attribute):
            found.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Call):
            found.append(_name(node.func))
            break
        elif isinstance(node, ast.Name):
            found.append(node.id)
            break
        else:
            break
    return found


def _py_limited(node, assigned=frozenset()):
    """A limiter decorator, or a limiter in the route's dependencies or parameter defaults."""
    for decorator in node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        name = _name(target)
        if name in ("limit", "shared_limit") or _LIMIT_WORDS.search(name):
            return True
        if isinstance(decorator, ast.Call):
            for kw in decorator.keywords:
                if kw.arg == "dependencies" and _py_limit_calls([kw.value], assigned):
                    return True
    defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
    annotations = [a.annotation for a in node.args.args + node.args.kwonlyargs if a.annotation is not None]
    return _py_limit_calls(defaults + annotations, assigned)


def _js_limit_index(tokens, start, end, names):
    """Index of the first limiter call in tokens[start:end], else None. A limit method counts on a limiter anywhere
    along its receiver's names: limiter.limit(id), ratelimit.free.limit(id), ratelimit[plan].limit(id)."""
    for k in range(start, min(end, len(tokens) - 1)):
        token = tokens[k]
        if token.kind != "name" or not jslex.is_punct(tokens[k + 1], "("):
            continue
        if _LIMIT_WORDS.search(token.value):
            return k
        if token.value in _LIMIT_METHODS and k > 1 and jslex.is_punct(tokens[k - 1], ".", "?.") \
                and any(_LIMIT_WORDS.search(name) or name in names for name in _receiver(tokens, k - 1)):
            return k
    return None


def _receiver(tokens, dot):
    """The names along the member chain before tokens[dot] (a . or ?.), nearest first: [free, ratelimit] for
    ratelimit.free.limit(, [ratelimit] for ratelimit[plan].limit(. It stops at a call or anything but a name, a dot
    or an index."""
    found, k = [], dot - 1
    while k >= 0 and len(found) < 16:
        if jslex.is_punct(tokens[k], "]"):
            depth, j = 0, k
            while j >= 0 and k - j < 64:
                if jslex.is_punct(tokens[j], "]"):
                    depth += 1
                elif jslex.is_punct(tokens[j], "["):
                    depth -= 1
                    if not depth:
                        break
                j -= 1
            if j < 0 or depth:
                break
            k = j - 1
            if k >= 0 and jslex.is_punct(tokens[k], "?."):
                k -= 1
            continue
        if tokens[k].kind != "name":
            break
        found.append(tokens[k].value)
        if k < 2 or not jslex.is_punct(tokens[k - 1], ".", "?."):
            break
        k -= 2
    return found


def _calls(ctx, handler):
    if handler.language == "py":
        return events.py_calls([handler.body])
    return events.js_calls(ctx.tokens(handler.source), *handler.body)


def _assigned(ctx, rel):
    return _cached(ctx, ("assigned", rel), lambda: _py_assigned_limiters(ctx.py_ast(rel)))


def _body_limited(ctx, handler, successes=False):
    names = limiter_names(ctx)
    if handler.language == "py":
        assigned = _assigned(ctx, handler.file)
        if _py_limited(handler.body, assigned) or _py_limit_calls(handler.body.body, assigned):
            return True
    else:
        if any((_LIMIT_WORDS.search(name) or name in names)
               and not (successes and skips_successes(ctx, handler.file, name)) for name in handler.middleware):
            return True
        if _js_limit_index(ctx.tokens(handler.source), handler.body[0], handler.body[1], names) is not None:
            return True
    for _name, bodies in events.reached(ctx, handler.source, handler.body):
        for other, language, body in bodies:
            if language == "py" and _py_limit_calls([body], _assigned(ctx, other)):
                return True
            if language == "js" and _js_limit_index(ctx.tokens(other), body[0], body[1], names) is not None:
                return True
    return False


def skips_successes(ctx, rel, name, depth=0):
    """True when a limiter name used in rel is built with skipSuccessfulRequests: true (express-rate-limit,
    express-slow-down), in rel or in the project file it is imported from. Such a limiter counts only the requests
    that fail (by default those answered with 400 or above, its documentation says), so it never limits a request
    that works, such as one that sends an email."""
    if depth > 4:
        return False
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    for i in range(1, len(tokens) - 2):
        if tokens[i - 1].value in ("const", "let", "var") and tokens[i].value == name \
                and jslex.is_punct(tokens[i + 1], "="):
            return _skip_flag(tokens, i + 2, events.statement_end(tokens, match, i + 2))
    from . import routedata
    imported = routedata._js_imports(ctx, rel).get(name)
    if imported is None:
        return False
    target = _module_file(ctx, rel, imported[0])
    if target is None or target == rel:
        return False
    resolved = routedata._js_resolve_export(ctx, target, "default" if imported[1] == "*" else imported[1])
    if resolved is None or resolved[0] != "local":
        if resolved is not None and resolved[0] == "span":
            other = ctx.tokens(resolved[1])
            return _skip_flag(other, *resolved[2])
        return False
    return skips_successes(ctx, resolved[1], resolved[2], depth + 1)


def _skip_flag(tokens, start, end):
    """True when tokens[start:end] set skipSuccessfulRequests to true."""
    return any(tokens[k].value == "skipSuccessfulRequests" and tokens[k].kind in ("name", "str")
               and jslex.is_punct(tokens[k + 1], ":") and tokens[k + 2].value == "true"
               for k in range(start, min(end, len(tokens) - 2)))


def _under(rel, folder):
    return folder == "" or rel.startswith(folder + "/")


def _prefix_covers(prefix, path):
    if not prefix:
        return True
    stem = prefix.rstrip("*").rstrip("/")
    return stem == "" or path == stem or path.startswith(stem + "/")


def global_limits(ctx):
    """What limits many routes at once; see limited()."""
    return _cached(ctx, "globals", lambda: _global_limits(ctx))


def _global_limits(ctx):
    found = {"fastapi_folders": [], "fastapi_routers": set(), "fastapi_edges": set(), "express": [],
             "middleware": {}, "asgi": []}
    fastapi = fastapi_routers(ctx)
    defaults, middleware = [], []
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        patterns = _asgi_ratelimit_patterns(tree)
        if patterns:
            found["asgi"].append(dict(folder=posixpath.dirname(rel), patterns=patterns))
        assigned = _assigned(ctx, rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                call = node.value
                limited_deps = any(kw.arg == "dependencies" and _py_limit_calls([kw.value], assigned)
                                   for kw in call.keywords)
                if _name(call) == "APIRouter" and limited_deps:
                    found["fastapi_routers"].update((rel, t.id) for t in node.targets if isinstance(t, ast.Name))
                if _name(call) == "FastAPI" and limited_deps:
                    found["fastapi_folders"].append(posixpath.dirname(rel))
            if not isinstance(node, ast.Call):
                continue
            name = _name(node)
            if name == "Limiter" and any(kw.arg in ("default_limits", "application_limits") for kw in node.keywords):
                defaults.append(posixpath.dirname(rel))
            if name == "add_middleware" and node.args and _name(node.args[0]) in (
                    "SlowAPIMiddleware", "SlowAPIASGIMiddleware"):
                middleware.append(posixpath.dirname(rel))
            if name == "include_router" and node.args and isinstance(node.func, ast.Attribute) and any(
                    kw.arg == "dependencies" and _py_limit_calls([kw.value], assigned) for kw in node.keywords):
                child = fastapi.router_key(rel, node.args[0])       # bound by file, as auth_008 binds it
                parent = fastapi.router_key(rel, node.func.value, defined=False)
                if child is not None and parent is not None:
                    found["fastapi_edges"].add((child, parent))
    for folder in middleware:
        if any(_under(other + "/x", folder) or _under(folder + "/x", other) for other in defaults):
            found["fastapi_folders"].append(folder)
    names = limiter_names(ctx)
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        if _uses_express(tokens):
            routers = _routers(tokens)
            for use in _uses(tokens):
                limiters = []
                for a, b in jslex.split_args(tokens, use["start"] - 1):
                    if any(t.kind == "name" and (_LIMIT_WORDS.search(t.value) or t.value in names)
                           for t in tokens[a:b]):
                        limiters.append(_skip_flag(tokens, a, b) or (
                            b - a == 1 and skips_successes(ctx, rel, tokens[a].value)))
                if limiters:
                    found["express"].append(dict(file=rel, prefix=use["prefix"], receiver=use["receiver"],
                                                 router=use["receiver"] in routers, successes=not all(limiters)))
        app = routes.middleware_app(ctx, rel)
        if app is not None:
            index = _middleware_limit(ctx, rel, tokens, names)
            if index is not None:
                from checks import auth_008
                matchers, _line = auth_008._matchers(tokens)
                found["middleware"][app] = dict(matchers=matchers, prefixes=_condition_paths(tokens, index))
    return found


def _middleware_limit(ctx, rel, tokens, names):
    """Index of the limiter call in a middleware file, or of the call into a function that makes one (resolved where
    it is called, events.resolve)."""
    index = _js_limit_index(tokens, 0, len(tokens), names)
    if index is not None:
        return index
    for name, chain, k in events.js_call_sites(tokens):
        for other, language, body in events.resolve(ctx, rel, name, chain, k):
            if language == "js" and _js_limit_index(ctx.tokens(other), body[0], body[1], names) is not None:
                return k
    return None


def _condition_paths(tokens, index):
    """Paths named in the `if (...)` conditions around tokens[index]; empty when it runs unconditionally."""
    match = events.pairs(tokens)
    found = []
    k = index
    while True:
        k = events.enclosing(tokens, match, k)
        if k is None:
            return found
        if jslex.is_punct(tokens[k], "{") and k > 0 and jslex.is_punct(tokens[k - 1], ")") and (k - 1) in match:
            opener = match[k - 1]
            if opener > 0 and tokens[opener - 1].value == "if":
                found.extend(t.value for t in tokens[opener:k] if t.kind == "str" and t.value.startswith("/"))


_ASGI_MODULE = "ratelimit"        # asgi-ratelimit's import name


def _asgi_ratelimit_patterns(tree):
    """[(path pattern, methods or None)] of the asgi-ratelimit RateLimitMiddleware a module builds: the keys of its
    config (the fourth argument, or `config=`), each with the methods its Rules name, or None when one names none."""
    imported = any(isinstance(node, ast.ImportFrom) and node.module and node.level == 0
                   and node.module.split(".")[0] == _ASGI_MODULE
                   and any(alias.name == "RateLimitMiddleware" for alias in node.names)
                   for node in ast.walk(tree)) or any(
        isinstance(node, ast.Import) and any(alias.name.split(".")[0] == _ASGI_MODULE for alias in node.names)
        for node in ast.walk(tree))
    if not imported:
        return []
    found = []
    scopes = [tree] + [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for scope in scopes:
        for node in _own_nodes(scope):
            if not (isinstance(node, ast.Call) and _name(node) == "RateLimitMiddleware"):
                continue
            config = node.args[3] if len(node.args) > 3 else next(
                (kw.value for kw in node.keywords if kw.arg == "config"), None)
            if config is not None:
                found.extend(_config_patterns(config, scope, tree, 0))
    return found


def _own_nodes(scope):
    """The nodes of a module or function, not those inside the functions, classes and lambdas it defines."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def _config_patterns(node, scope, tree, depth):
    """[(pattern, methods or None)] a config expression can hold."""
    if depth > 8:
        return []
    if isinstance(node, ast.Dict):
        found = []
        for key, value in zip(node.keys, node.values):
            if key is None:
                found.extend(_config_patterns(value, scope, tree, depth + 1))     # {**BASE, ...}
            elif isinstance(key, ast.Constant) and isinstance(key.value, str):
                found.append((key.value, _rule_methods(value)))
        return found
    if isinstance(node, ast.IfExp):
        return _config_patterns(node.body, scope, tree, depth + 1) + _config_patterns(node.orelse, scope, tree,
                                                                                     depth + 1)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _config_patterns(node.left, scope, tree, depth + 1) + _config_patterns(node.right, scope, tree,
                                                                                     depth + 1)
    if isinstance(node, ast.Name):
        values = _assigned_values(scope, node.id) if scope is not tree else []
        if not values:
            values, scope = _assigned_values(tree, node.id), tree
        found = []
        for value in values:
            found.extend(_config_patterns(value, scope, tree, depth + 1))
        return found
    return []


def _assigned_values(scope, name):
    """Every value a module or function gives a name in its own code (an assignment in any branch counts)."""
    found = []
    for node in _own_nodes(scope):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            found.append(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name \
                and node.value is not None:
            found.append(node.value)
    return found


def _rule_methods(node):
    """The methods a list of asgi-ratelimit Rules limits, upper case, or None when one of them names none (it limits
    every method) or the list is not written out."""
    if not isinstance(node, (ast.List, ast.Tuple)) or not node.elts:
        return None
    methods = set()
    for rule in node.elts:
        if not (isinstance(rule, ast.Call) and _name(rule) == "Rule"):
            return None
        method = next((kw.value for kw in rule.keywords if kw.arg == "method"), None)
        if not (isinstance(method, ast.Constant) and isinstance(method.value, str)):
            return None
        methods.add(method.value.upper())
    return frozenset(methods)


def _asgi_limited(handler, limits):
    """True when an asgi-ratelimit pattern in the handler's app folder matches its path and method."""
    sample = re.sub(r"\{[^}]*\}", "x", handler.path or "")
    for use in limits.get("asgi", ()):
        if not _under(handler.file, use["folder"]):
            continue
        for pattern, methods in use["patterns"]:
            try:
                matched = re.match(pattern, sample)
            except re.error:
                continue
            if matched and (methods is None or handler.method in methods or handler.method == "ANY"):
                return True
    return False


def limited(ctx, handler, globals_=None, successes=False):
    """True when a rate limit covers the handler. successes: the abuse is a request that works (an email sent, a
    model called), so a limiter that counts only failed requests (skipSuccessfulRequests) does not cover it."""
    from checks import auth_008
    limits = globals_ if globals_ is not None else global_limits(ctx)
    if handler.framework == "fastapi":
        if any(_under(handler.file, folder) for folder in limits["fastapi_folders"]):
            return True
        if _fastapi_limited(ctx, (handler.file, handler.owner), limits):
            return True
        if _asgi_limited(handler, limits):
            return True
    if handler.framework == "express":
        chain = getattr(handler, "chain", None) or [(handler.file, handler.owner)]
        for use in limits["express"]:
            if successes and not use.get("successes", True):
                continue
            if use["router"]:
                if (use["file"], use["receiver"]) in chain[1:] and _prefix_covers(
                        _mounted_prefix(ctx, use) + (use["prefix"] or ""), handler.path):
                    return True     # a limiter on a router that mounts this route's router
                if handler.file == use["file"] and handler.owner == use["receiver"] \
                        and _prefix_covers(use["prefix"], handler.local_path):
                    return True
            elif _under(handler.file, posixpath.dirname(use["file"])) and _prefix_covers(use["prefix"], handler.path):
                return True
    middleware = limits["middleware"].get(handler.app) if handler.framework == "nextjs" else None
    if middleware is not None:
        if auth_008._covers(middleware, handler.path) and (
                not middleware["prefixes"] or any(handler.path.startswith(p) for p in middleware["prefixes"])):
            return True
    return _body_limited(ctx, handler, successes)


def _fastapi_limited(ctx, key, limits, seen=()):
    """True when every way the app reaches a router passes a rate limit: the router's own dependencies, or those of
    an include_router on the way (an edge from the router included to the one it is included in)."""
    if key in limits["fastapi_routers"]:
        return True
    parents = fastapi_routers(ctx).parents.get(key)
    if not parents or key in seen or len(seen) > 8:
        return False
    return all((key, parent) in limits["fastapi_edges"] or _fastapi_limited(ctx, parent, limits, seen + (key,))
               for parent, _prefix, _protected in parents)


def _mounted_prefix(ctx, use):
    """The whole prefix the router a .use() is called on takes where it is mounted."""
    return _full_prefix(_CACHE.get(ctx, {}).get("express_mounts") or {}, (use["file"], use["receiver"]))[0]


# Which handler answers a path two routes' patterns fit (stage 5e, decision 2)

# Starlette's own converters (starlette.convertors), as FastAPI's routes use them: {name: regex}, copied exactly from
# its source (the same in Starlette 0.52 and 1.0).
STARLETTE_CONVERTERS = {"str": "[^/]+", "path": ".*", "int": "[0-9]+", "float": r"[0-9]+(\.[0-9]+)?",
                        "uuid": "[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}"}
_REGISTER = "register_url_convertor"
_CONVERTORS_MODULE = "starlette.convertors"
_UNSAFE_REGEX = re.compile(r"\\[1-9]|\(\?P[<=]|\(\?[aiLmsux-]+[):]")   # back references, named groups, flags
_ROUTES_CHANGED = re.compile(r"\.routes\s*(?:\.\s*(?:insert|sort|reverse|append|extend|remove|pop|clear)\s*\(|"
                             r"\[[^\]]*\]\s*=(?!=)|=(?!=)|\+=)")
# What adds a route the analysis does not read as a FastAPI handler in order: calls, Starlette's route classes, and
# route decorators other than get, post, put, patch and delete.
_UNSEEN_CALLS = frozenset(("mount", "add_api_route", "add_route", "add_websocket_route", "add_api_websocket_route",
                           "host"))
_UNSEEN_CLASSES = frozenset(("Route", "Mount", "Host", "WebSocketRoute", "APIRoute", "Router"))
_UNSEEN_DECORATORS = frozenset(("api_route", "head", "options", "route", "websocket", "trace"))
_ROUTE_DECORATORS = _PY_VERBS | _UNSEEN_DECORATORS
# Express middleware that never answers a route itself, allowed before a route whose order is relied on.
_PLAIN_MIDDLEWARE = frozenset(("cors", "helmet", "morgan", "compression", "cookie-parser", "body-parser",
                               "express-rate-limit"))
_EXPRESS_PARSERS = frozenset(("json", "urlencoded", "text", "raw"))
# Next.js's own page extensions, when next.config does not set pageExtensions.
_NEXT_EXTENSIONS = frozenset(("tsx", "ts", "jsx", "js"))
# What lets an Express handler pass its request on to a later route: next in any form, the arguments object,
# re-dispatching (app.handle, router.handle, a changed req.url), and code run by name.
_PASSES_ON = frozenset(("next", "arguments", "handle", "redirect", "eval", "Function", "Reflect", "apply", "call",
                        "bind"))
_REROUTES = frozenset(("url", "originalUrl", "baseUrl", "path", "method"))
_NOT_AFTER = frozenset(("else", "return", "do", "in", "of", "typeof", "new", "await", "yield", "void", "case", "throw",
                        "delete", "export", "default", "extends", "instanceof"))


def converters(ctx):
    """{name: regex} for the path converters of the project's Starlette and FastAPI routes ({id:int}): Starlette's own
    (STARLETTE_CONVERTERS), and each the project registers with register_url_convertor(name, Class()), under another
    name or through a function of its own that passes its arguments on, whose class sets `regex` to a literal string at
    its top and has no __init__, __new__, __getattr__ or `regex` method of its own or in its bases, which are Starlette's
    Convertor or such classes of the project, and whose `regex` nothing else sets (Class.regex = ..., setattr, or
    self.regex or cls.regex in one of its methods). None for a converter the analysis cannot read that way, one
    registered twice with different regexes, or one of Starlette's registered again; every name is None when the project
    registers a name it gives at run time, changes CONVERTOR_TYPES itself (under any name) or sets the regex of one of
    Starlette's converters. A name not listed is not known either."""
    return _cached(ctx, "converters", lambda: _converters(ctx))


def _converters(ctx):
    trees = [(rel, ctx.py_ast(rel)) for rel in events.py_files(ctx)]
    trees = [(rel, tree) for rel, tree in trees if tree is not None]
    classes = {}
    for _rel, tree in trees:
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                classes.setdefault(node.name, []).append(node)
    wrappers, inside = {}, set()    # {function: (index of the name, index of the instance)}; their own calls
    for _rel, tree in trees:
        registrars = _registrars(tree)
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            params = [arg.arg for arg in node.args.args]
            for call in ast.walk(node):
                if isinstance(call, ast.Call) and _is_registrar(call.func, registrars) and len(call.args) == 2 \
                        and not call.keywords and all(isinstance(arg, ast.Name) and arg.id in params
                                                      for arg in call.args):
                    wrappers[node.name] = (params.index(call.args[0].id), params.index(call.args[1].id))
                    inside.add(id(call))
    elsewhere, dynamic = _regex_set_elsewhere(trees)
    found = {}
    for _rel, tree in trees:
        registrars, bases, tables = _registrars(tree), _convertor_bases(tree), _convertor_tables(tree)
        own = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
        for node in ast.walk(tree):
            if _changes_convertor_types(node, tables):
                dynamic = True
            if not isinstance(node, ast.Call) or id(node) in inside:
                continue
            if _is_registrar(node.func, registrars):
                where = (0, 1)
            elif isinstance(node.func, (ast.Name, ast.Attribute)) and _name(node.func) in wrappers:
                where = wrappers[_name(node.func)]
            else:
                continue
            if len(node.args) <= max(where) or not isinstance(node.args[where[0]], ast.Constant) \
                    or not isinstance(node.args[where[0]].value, str):
                dynamic = True      # a name given at run time may be any converter's
                continue
            made = node.args[where[1]]
            regex = None
            if isinstance(made, ast.Call) and isinstance(made.func, (ast.Name, ast.Attribute)):
                name = _name(made.func)
                kept = [own[name]] if name in own else classes.get(name, [])
                regex = _class_regex(kept[0], classes, bases) if len(kept) == 1 and name not in elsewhere else None
            found.setdefault(node.args[where[0]].value, []).append(regex)
    out = dict(STARLETTE_CONVERTERS)
    for name, regexes in found.items():
        same = len(set(regexes)) == 1 and regexes[0] is not None
        out[name] = regexes[0] if same and name not in STARLETTE_CONVERTERS else None
    return {name: None for name in out} if dynamic else out


def _registrars(tree):
    """The names a module calls register_url_convertor by (an import's alias included)."""
    found = {_REGISTER}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == _CONVERTORS_MODULE:
            found.update(alias.asname or alias.name for alias in node.names if alias.name == _REGISTER)
    return found


def _is_registrar(func, registrars):
    return (isinstance(func, ast.Name) and func.id in registrars) or (
        isinstance(func, ast.Attribute) and func.attr == _REGISTER)


def _convertor_bases(tree):
    """The names a module gives Starlette's Convertor class (an import's alias included)."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == _CONVERTORS_MODULE:
            found.update(alias.asname or alias.name for alias in node.names if alias.name == "Convertor")
    return found


def _convertor_tables(tree):
    """The names a module gives Starlette's converter table, CONVERTOR_TYPES (an import's alias included)."""
    found = {"CONVERTOR_TYPES"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("starlette"):
            found.update(alias.asname or alias.name for alias in node.names if alias.name == "CONVERTOR_TYPES")
    return found


def _changes_convertor_types(node, tables=("CONVERTOR_TYPES",)):
    """True for code that changes Starlette's converter table itself (by any of the names in `tables`): TABLE[...] = x,
    or a call of one of its methods that change it."""
    if isinstance(node, (ast.Assign, ast.AugAssign, ast.Delete)):
        targets = node.targets if isinstance(node, (ast.Assign, ast.Delete)) else [node.target]
        return any(isinstance(target, ast.Subscript) and _name(target.value) in tables for target in targets)
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
        and _name(node.func.value) in tables and node.func.attr in ("update", "setdefault", "pop", "clear")


def _regex_targets(node):
    """The names whose `regex` the node sets: X.regex = v (or +=, or annotated), setattr(X, "regex", v)."""
    if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        return [_name(part.value) for target in targets for part in ast.walk(target)
                if isinstance(part, ast.Attribute) and part.attr == "regex"]
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "setattr" \
            and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and node.args[1].value == "regex":
        return [_name(node.args[0])]
    return []


def _regex_set_elsewhere(trees):
    """(the project's classes whose regex is set outside their own top: Class.regex = ..., or self.regex or cls.regex in
    one of their methods; True when the regex of one of Starlette's own converters is set)."""
    found, starlette = set(), False
    for _rel, tree in trees:
        imported = {alias.asname or alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                    and (node.module or "").startswith("starlette") for alias in node.names}
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and any(
                    name in ("self", "cls") for item in node.body if isinstance(item, (ast.FunctionDef,
                                                                                       ast.AsyncFunctionDef))
                    for inner in ast.walk(item) for name in _regex_targets(inner)):
                found.add(node.name)
            for name in _regex_targets(node):
                if name in imported or name.endswith("Convertor"):
                    starlette = True
                elif name not in ("self", "cls"):
                    found.add(name)
    return found, starlette


def _class_regex(node, classes, bases, depth=0):
    """The literal regex a converter class sets at its top, when nothing it has or inherits can give another: else
    None."""
    sets = [item for item in node.body if isinstance(item, (ast.Assign, ast.AnnAssign)) and any(
        isinstance(target, ast.Name) and target.id == "regex"
        for target in (item.targets if isinstance(item, ast.Assign) else [item.target]))]
    if len(sets) != 1 or not isinstance(sets[0].value, ast.Constant) or not isinstance(sets[0].value.value, str):
        return None
    regex = sets[0].value.value
    if not _plain_class(node, classes, bases, depth) or _UNSAFE_REGEX.search(regex):
        return None
    try:
        re.compile(regex)
    except re.error:
        return None
    return regex


def _plain_class(node, classes, bases, depth):
    """True for a class whose instances keep its class attributes: no decorator or metaclass, no __init__, __new__,
    __getattr__, __getattribute__ or `regex` method of its own, and every base Starlette's Convertor (by the module's
    own name for it), object, or a project class that is plain too."""
    if node.decorator_list or node.keywords or depth > 8:
        return False
    if any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name in (
            "__init__", "__new__", "__getattr__", "__getattribute__", "__setattr__", "regex") for item in node.body):
        return False
    for base in node.bases:
        value = base.value if isinstance(base, ast.Subscript) else base
        if isinstance(value, ast.Name) and (value.id in bases or value.id == "object"):
            continue
        if isinstance(value, ast.Attribute) and value.attr == "Convertor":
            continue
        kept = classes.get(_name(value), []) if isinstance(value, ast.Name) else []
        if len(kept) != 1 or not _plain_class(kept[0], classes, bases, depth + 1):
            return False
    return True


def answers_first(ctx, first, other):
    """True when the framework tries handler `first` before handler `other` for a GET of any path both match, so that
    `first` answers it; False when it does not, or when the analysis cannot tell.
    - Next.js, in one router (app or pages): a static segment before a dynamic one, a dynamic one before a catch-all,
      a catch-all before an optional one (next_more_specific), in one app, unless the app rewrites requests
      (rewrites in its next.config, or a rewrite in its middleware).
    - FastAPI: routes on one router, in one file, both at the module's top level, each with one route decorator on a
      router named plainly (@router.get, not @api.router.get), in the order they are added, unless the router's name is
      given another value in that file, the project changes a route list itself, or the project adds routes the
      analysis does not read in order (_fastapi_unseen: app.mount, add_api_route, a Starlette Route or Mount,
      @x.api_route, @x.head ...).
    - Express: routes on the app itself (owner = express(), in the file), in one file, in the order they are
      registered, when every registration and .use() in the file sits at its top level and starts its statement
      (_express_flat), `first` has no middleware of its own, its handler is written in place and takes no `next` (so
      it can never pass the request on), the file has no app.param, and nothing mounted may answer first
      (_express_mounted)."""
    if first.framework != other.framework or first.method not in ("GET", "ANY", "ALL"):
        return False
    if first.framework == "nextjs":
        kind = routes.next_router(ctx, first.file)
        return kind is not None and kind == routes.next_router(ctx, other.file) and not _next_rewrites(ctx, first.app) \
            and _next_served_alike(ctx, first, other) and next_more_specific(first.path, other.path)
    if first.framework == "fastapi":
        return _fastapi_first(ctx, first, other)
    if first.framework == "express":
        return _express_first(ctx, first, other)
    return False


def _next_kind(segment):
    """0 for a static segment, 1 for [id], 2 for [...rest], 3 for [[...rest]]."""
    if segment.startswith("[[...") and segment.endswith("]]"):
        return 3
    if segment.startswith("[...") and segment.endswith("]"):
        return 2
    return 1 if segment.startswith("[") and segment.endswith("]") else 0


def next_more_specific(first, other):
    """True when Next.js tries route path `first` before `other`: at the first segment where they differ, `first`'s is
    the more specific (static, then [id], then [...rest], then [[...rest]]). Two static segments that differ, two
    catch-alls, or paths alike to their end: False (not known, or no path fits both)."""
    a = [part for part in first.split("/") if part]
    b = [part for part in other.split("/") if part]
    for one, two in zip(a, b):
        k1, k2 = _next_kind(one), _next_kind(two)
        if k1 != k2:
            return k1 < k2
        if (k1 == 0 and one != two) or k1 >= 2:
            return False
    return False


def _next_served_alike(ctx, first, other):
    """True when Next.js serves both handlers' route files or neither: their extensions are the same and one of its
    own (tsx, ts, jsx or js), and the app's next.config does not set pageExtensions (which may leave either out)."""
    extension = first.file.rsplit(".", 1)[-1]
    return extension == other.file.rsplit(".", 1)[-1] and extension in _NEXT_EXTENSIONS \
        and not _next_page_extensions(ctx, first.app)


def _next_page_extensions(ctx, app):
    return _cached(ctx, ("next_page_extensions", app), lambda: any(
        routes.next_config_app(ctx, rel) == app and "pageExtensions" in ctx.read(rel) for rel in ctx.files))


def _next_rewrites(ctx, app):
    return _cached(ctx, ("next_rewrites", app), lambda: any(
        (routes.next_config_app(ctx, rel) == app and "rewrites" in ctx.read(rel))
        or (routes.middleware_app(ctx, rel) == app and "rewrite" in ctx.read(rel)) for rel in ctx.files))


def _fastapi_first(ctx, first, other):
    if first.file != other.file or not first.owner or first.owner != other.owner or first.line >= other.line:
        return False
    if not (_py_single_route(first) and _py_single_route(other)) or _fastapi_unseen(ctx):
        return False
    top, assigned = _py_module_level(ctx, first.file)
    return first.line in top and other.line in top and assigned.get(first.owner, 0) <= 1 and not _routes_changed(ctx)


def _py_single_route(handler):
    """True when a FastAPI handler's function has one route decorator, on a router named plainly (@router.get, not
    @api.router.get): only then is its owner the router it is added to."""
    found = [item for item in getattr(handler.body, "decorator_list", ()) if isinstance(item, ast.Call)
             and isinstance(item.func, ast.Attribute) and item.func.attr in _ROUTE_DECORATORS]
    return len(found) == 1 and isinstance(found[0].func.value, ast.Name)


def _fastapi_unseen(ctx):
    """True when the project adds a route the analysis does not read as a FastAPI handler in order: a call such as
    app.mount(...), add_api_route(...) or add_route(...), a Starlette Route, Mount, Host or Router, or a route decorator
    other than get, post, put, patch and delete (@x.api_route, @x.head, @x.options, @x.route)."""
    def build():
        for rel in events.py_files(ctx):
            tree = ctx.py_ast(rel)
            for node in ast.walk(tree) if tree is not None else ():
                if isinstance(node, ast.Call) and isinstance(node.func, (ast.Name, ast.Attribute)) and (
                        _name(node.func) in _UNSEEN_CLASSES
                        or (isinstance(node.func, ast.Attribute) and node.func.attr in _UNSEEN_CALLS)):
                    return True
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                        isinstance(target, ast.Attribute) and target.attr in _UNSEEN_DECORATORS
                        for target in (item.func if isinstance(item, ast.Call) else item
                                       for item in node.decorator_list)):
                    return True
        return False
    return _cached(ctx, "fastapi_unseen", build)


def _py_module_level(ctx, rel):
    """(the lines of the functions defined at a module's top level, {name: how often the module's top level assigns
    it})."""
    def build():
        tree = ctx.py_ast(rel)
        lines, assigned = set(), {}
        for node in getattr(tree, "body", ()):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                lines.add(node.lineno)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(
                node, (ast.AnnAssign, ast.AugAssign)) else []
            for target in targets:
                for name in ast.walk(target):
                    if isinstance(name, ast.Name):
                        assigned[name.id] = assigned.get(name.id, 0) + 1
        return lines, assigned
    return _cached(ctx, ("module_level", rel), build)


def _routes_changed(ctx):
    """True when the project changes a route list itself (app.router.routes.insert(...), routes[0] = ...)."""
    return _cached(ctx, "routes_changed", lambda: any(_ROUTES_CHANGED.search(ctx.read(rel))
                                                      for rel in events.py_files(ctx)))


def _express_first(ctx, first, other):
    if first.file != other.file or not first.owner or first.owner != other.owner or first.at is None \
            or other.at is None or first.at >= other.at:
        return False
    if first.middleware or first.middleware_spans or first.params is None or first.params > 2:
        return False
    if _express_passes_on(ctx, first):
        return False
    return _express_flat(ctx, first.file) and not _express_params(ctx, first.file) \
        and _express_app(ctx, first.file, first.owner) and not _express_mounted(ctx, first)


def _express_passes_on(ctx, handler):
    """True when an Express handler written in place may pass its request on to a later route, or the analysis cannot
    tell: it names next in any form (req.next, res.req.next, a destructured next), arguments, a re-dispatch (handle),
    a redirect or code run by name (call, apply, bind, Reflect, eval, Function); it changes the request's url, path or
    method; a parameter is not a plain name; or it uses its request or response other than by a named member (passed
    to a function, assigned to a name, or indexed: req["ne" + "xt"])."""
    if handler.function is None:
        return True
    tokens = ctx.tokens(handler.file)
    start, stop = handler.function
    k = start + (1 if tokens[start].value == "async" else 0)
    if tokens[k].value == "function":
        k += 2 if k + 1 < stop and tokens[k + 1].kind == "name" else 1
    if jslex.is_punct(tokens[k], "("):
        params = jslex.split_args(tokens, k)
        if any(b - a != 1 or tokens[a].kind != "name" for a, b in params):
            return True
        names, body = {tokens[a].value for a, _b in params}, jslex.matching(tokens, k) + 1
    else:
        names, body = {tokens[k].value}, k + 1
    for i in range(body, stop):
        token = tokens[i]
        if token.kind == "name" and token.value in _PASSES_ON:
            return True
        if token.kind == "name" and token.value in _REROUTES and jslex.is_punct(tokens[i - 1], ".", "?.") \
                and i + 1 < stop and jslex.is_punct(tokens[i + 1], "="):
            return True
        if token.kind == "name" and token.value in names:
            after = tokens[i + 1] if i + 1 < stop else None
            if after is None or not jslex.is_punct(after, ".", "?.") or not (
                    i + 2 < stop and tokens[i + 2].kind == "name"):
                return True
    return False


def _express_flat(ctx, rel):
    """True when every Express route registration and every .use() in a file sits at its top level, never in a block
    or a function (an arrow without braces included), and starts its statement (not after if (...), else, && or =>)."""
    def build():
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
        starts = [handler.at for handler in handlers(ctx) if handler.framework == "express" and handler.file == rel]
        starts += [use["start"] - 4 for use in _uses(tokens)]
        return all(at is not None and events.enclosing(tokens, match, at) is None
                   and _starts_statement(tokens, match, at) for at in starts)
    return _cached(ctx, ("express_flat", rel), build)


def _starts_statement(tokens, match, at):
    """True when tokens[at] starts a statement: after nothing, ; or }, or on a new line after the end of one (not after
    the condition of if, while, for or with, nor after an operator or a keyword that needs what follows)."""
    if at == 0:
        return True
    before = tokens[at - 1]
    if jslex.is_punct(before, ";", "}"):
        return True
    if before.line == tokens[at].line:
        return False
    if jslex.is_punct(before, ")"):
        opener = match.get(at - 1)
        return opener is not None and not (opener > 0 and tokens[opener - 1].value in ("if", "while", "for", "with"))
    if jslex.is_punct(before, "]"):
        return True
    return before.kind in ("name", "str", "num") and before.value not in _NOT_AFTER


def _express_app(ctx, rel, owner):
    """True when `owner` is the Express app a file makes itself, once (owner = express(), or require("express")()),
    not a router another file may mount after other things."""
    tokens = ctx.tokens(rel)
    made = [i for i in range(len(tokens) - 2) if tokens[i].kind == "name" and tokens[i].value == owner
            and jslex.is_punct(tokens[i + 1], "=")]
    if len(made) != 1:
        return False
    after = [token.value for token in tokens[made[0] + 2:made[0] + 8]]
    return after[:3] == ["express", "(", ")"] or after[:6] == ["require", "(", "express", ")", "(", ")"]


def _express_mounted(ctx, first):
    """True when something .use() registers may answer the route's path before it: in the route's file, a .use()
    before it with a path or with anything but a plain middleware (a parser of express's, or a call of cors, helmet,
    morgan, compression, cookie-parser, body-parser or express-rate-limit) or a function written in place; anywhere,
    a .use() whose path covers the route's path, or any .use() in a file that imports the route's file."""
    return _cached(ctx, ("express_mounted", first.file, first.at, first.path), lambda: _mounted(ctx, first))


def _mounted(ctx, first):
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        if not _uses_express(tokens):
            continue
        plain = {name for module in _PLAIN_MIDDLEWARE for name in jslex.imports_from(tokens, module)}
        importers = rel != first.file and any(resolve_module(ctx, rel, module) == first.file
                                              for module in js_modules(tokens))
        for use in _uses(tokens):
            if use["prefix"] is not None and (_prefix_covers(use["prefix"], first.path)
                                              or _prefix_covers(use["prefix"], first.local_path)):
                return True
            if importers:
                return True
            if rel == first.file and use["start"] - 4 < first.at and not all(
                    _plain_use(tokens, a, b, plain) for a, b in jslex.split_args(tokens, use["start"] - 1)
                    if not (b - a == 1 and tokens[a].kind == "str")):
                return True
    return False


def _plain_use(tokens, a, b, plain):
    """True for a .use() argument that never answers a route itself: a function written in place, express.json() and
    the other parsers, or a call of a plain middleware imported by name (cors(), helmet())."""
    if tokens[a].value in ("async", "function") or (jslex.is_punct(tokens[a], "(") and any(
            jslex.is_punct(token, "=>") for token in tokens[a:b])) or (
            b - a >= 2 and tokens[a].kind == "name" and jslex.is_punct(tokens[a + 1], "=>")):
        return True
    if b - a >= 5 and tokens[a].value == "express" and jslex.is_punct(tokens[a + 1], ".") \
            and tokens[a + 2].value in _EXPRESS_PARSERS and jslex.is_punct(tokens[a + 3], "("):
        return True
    return b - a >= 3 and tokens[a].value in plain and jslex.is_punct(tokens[a + 1], "(")


def _express_params(ctx, rel):
    """True when a file calls app.param or router.param, whose callback may pass a request on to the next route."""
    def build():
        tokens = ctx.tokens(rel)
        return any(tokens[k].value == "param" and jslex.is_punct(tokens[k - 1], ".")
                   and jslex.is_punct(tokens[k + 1], "(") for k in range(1, len(tokens) - 1))
    return _cached(ctx, ("express_params", rel), build)


def _param_count(tokens, start, stop, match):
    """How many parameters the function written in tokens[start:stop] takes, or None when it is not one written in
    place or takes the rest of its arguments (...args)."""
    k = start
    if k < stop and tokens[k].value == "async":
        k += 1
    if k < stop and tokens[k].value == "function":
        k += 1
        if k < stop and tokens[k].kind == "name":
            k += 1
    elif not (k < stop and jslex.is_punct(tokens[k], "(") and k in match and match[k] + 1 < stop
              and jslex.is_punct(tokens[match[k] + 1], "=>")):
        return 1 if k + 1 < stop and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "=>") else None
    if not (k < stop and jslex.is_punct(tokens[k], "(") and k in match):
        return None
    args = jslex.split_args(tokens, k)
    return None if any(tokens[a].value == "..." for a, _b in args) else len(args)
