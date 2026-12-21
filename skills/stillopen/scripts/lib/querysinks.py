"""Functions of the project that put an argument of theirs in a URL's query string, so a check can read their calls.

    def _get(http, path, **params):
        return http(f"{BASE}/{path}?{urlencode(params)}")

    _get(http, "me", access_token=token)

The token reaches the address one function away from where it is written. A Sink says which arguments of a function
end up there whole: its keyword arguments (**params), a dict or object parameter, or a member of an object parameter
({ path, params }). An argument is followed through what builds one object from another: a spread or a merge, `or {}`
and `?? {}`, a comprehension or Object.entries that drops empty values, a copy, a const or a name given it. It is
followed HOPS functions deep: a helper that hands its argument to another helper is a sink too.

Not a sink, or not for that key:

- the argument goes in a request body or a header;
- the function takes the key out first (params.pop("access_token"), del, delete, `const { token, ...rest } = params`),
  or filters by the names of keys;
- the function sends the argument in the address for some methods and in the body for others, and the call does not
  show a method that uses the address (a "GET" it passes, or the parameter's default).

The places that make a query string are the check's own (SEC-004), given as functions, so both read them alike.
"""
import ast

from lib import events, jslex, routedata

HOPS = 2
_IN_ADDRESS = frozenset(("GET", "HEAD", "DELETE"))
_IN_BODY = frozenset(("POST", "PUT", "PATCH"))
_PY_BODIES = frozenset(("data", "json", "content", "body"))
_JS_BODIES = frozenset(("body", "data", "json", "form"))
# Method names any object may have: one on a receiver the analysis cannot place is not taken for the project's own.
_COMMON = frozenset(("get", "post", "put", "patch", "delete", "request", "head", "options", "fetch", "send", "call",
                     "run", "execute", "query", "list", "search", "create", "update"))


class Sink:
    """rel, line: where the function puts them in the address. params: {parameter: its place}, a position in Python and
    (position, member or None) in JavaScript. keywords: True when Python's **kwargs go there. dropped: {parameter or
    None for **kwargs: the keys taken out first}. either: the same argument may go in a body instead. default: the
    HTTP method a parameter defaults to, or None."""

    def __init__(self, rel, name, line, params, keywords, dropped, either, default):
        self.rel, self.name, self.line, self.params, self.keywords = rel, name, line, params, keywords
        self.dropped, self.either, self.default = dropped, either, default

    def in_address(self, methods):
        """True when a call that writes these method names (upper case) puts the argument in the address."""
        if not self.either:
            return True
        named = [method for method in methods if method in _IN_ADDRESS | _IN_BODY] or [self.default]
        return all(method in _IN_ADDRESS for method in named)


# Python

def py_sinks(ctx, query_values):
    """{id of a function node: Sink}. query_values(nodes) gives (value node, line) for each value that the nodes of one
    scope put in a query string."""
    return routedata._cached(ctx, ("query_sinks", "py"), lambda: _py_build(ctx, query_values))


def _py_build(ctx, query_values):
    functions = []
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            functions += [(rel, node) for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef,
                                                                                    ast.AsyncFunctionDef))]
    found = {}
    for _hop in range(HOPS):
        names = {sink.name for sink in found.values()}
        fresh = {}
        for rel, function in functions:
            if id(function) in found:
                continue
            sink = _py_sink(ctx, rel, function, query_values, found, names)
            if sink is not None:
                fresh[id(function)] = sink
        if not fresh:
            break
        found.update(fresh)
    return found


def _py_own(function):
    """The nodes of a function's own code, none of a function inside it."""
    nodes, stack = [], list(function.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        nodes.append(node)
        stack.extend(ast.iter_child_nodes(node))
    return nodes


def _py_sink(ctx, rel, function, query_values, sinks, names):
    args = function.args
    ordered = [arg.arg for arg in args.posonlyargs + args.args]
    own = set(ordered) | {arg.arg for arg in args.kwonlyargs}
    if args.kwarg is not None:
        own.add(args.kwarg.arg)
    if not own:
        return None
    nodes = _py_own(function)
    given = {}
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name):
                    given.setdefault(target.id, []).append((node.lineno, node.value))
    places = list(query_values(nodes))
    for node in nodes:
        if isinstance(node, ast.Call) and routedata._name(node.func) in names:
            for sink, _keywords, whole in py_given(ctx, rel, node, sinks):
                if not sink.either:
                    places += [(value, node.lineno) for value, _dropped in whole]
    reached = {}
    for value, line in places:
        for name in _py_carried(value, line, given, own):
            reached[name] = min(line, reached.get(name, line))
    if not reached:
        return None
    dropped = {}
    for node in nodes:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "pop" \
                and isinstance(node.func.value, ast.Name) and node.args and isinstance(node.args[0], ast.Constant):
            dropped.setdefault(node.func.value.id, set()).add(node.args[0].value)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) \
                        and isinstance(target.slice, ast.Constant):
                    dropped.setdefault(target.value.id, set()).add(target.slice.value)
    either = any(isinstance(node, ast.keyword) and node.arg in _PY_BODIES and _py_mentions(node.value, reached, given)
                 for node in nodes)
    keywords = args.kwarg is not None and args.kwarg.arg in reached
    params = {name: ordered.index(name) if name in ordered else None for name in reached
              if not (keywords and name == args.kwarg.arg)}
    if keywords:
        dropped[None] = dropped.get(args.kwarg.arg, set())
    defaults = [node.value for node in list(args.defaults) + args.kw_defaults if isinstance(node, ast.Constant)
                and isinstance(node.value, str)]
    default = next((value.upper() for value in defaults if value.upper() in _IN_ADDRESS | _IN_BODY), None)
    return Sink(rel, function.name, min(reached.values()), params, keywords, dropped, either, default)


def _py_carried(node, line, given, own, depth=0):
    """The names among own whose whole content the expression holds."""
    if depth > 6 or node is None:
        return set()

    def of(*parts):
        found = set()
        for part in parts:
            found |= _py_carried(part, line, given, own, depth + 1)
        return found
    if isinstance(node, ast.Name):
        before = [value for at, value in given.get(node.id, ()) if at < line]
        if before:
            earlier = {name: [(at, value) for at, value in values if value is not before[-1]] if name == node.id
                       else values for name, values in given.items()}
            return _py_carried(before[-1], line, earlier, own, depth + 1)
        return {node.id} if node.id in own else set()
    if isinstance(node, ast.BoolOp):
        return of(*node.values)
    if isinstance(node, ast.IfExp):
        return of(node.body, node.orelse)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return of(node.left, node.right)
    if isinstance(node, ast.Dict):
        return of(*[value for key, value in zip(node.keys, node.values) if key is None])
    if isinstance(node, (ast.DictComp, ast.ListComp, ast.GeneratorExp)):
        if any(isinstance(part, ast.Constant) and isinstance(part.value, str) and part.value
               for test in node.generators[0].ifs for part in ast.walk(test)):
            return set()        # keeps or leaves out keys by name: which ones is not worked out
        return of(node.generators[0].iter)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("items", "copy") and not node.args:
            return of(node.func.value)
        if isinstance(node.func, ast.Name) and node.func.id in ("dict", "list", "sorted", "tuple"):
            return of(*(node.args + [keyword.value for keyword in node.keywords if keyword.arg is None]))
    return set()


def _py_mentions(node, names, given):
    for part in ast.walk(node):
        if isinstance(part, ast.Name):
            if part.id in names or any(isinstance(inner, ast.Name) and inner.id in names
                                       for _at, value in given.get(part.id, ()) for inner in ast.walk(value)):
                return True
    return False


def py_given(ctx, rel, call, sinks):
    """[(sink, [(key, value)], [(dict node, keys dropped)])] for a call of one of the sinks: the keyword arguments and
    the whole dicts it puts in the address."""
    sites = [(name, chain) for name, chain, node in events.py_call_sites([call]) if node is call]
    if not sites:
        return []
    name, chain = sites[0]
    bodies = events.resolve(ctx, rel, name, chain, guess=False)
    if not bodies and chain and name not in _COMMON:
        bodies = events.resolve(ctx, rel, name, chain)
        if not all(id(body) in sinks for _path, _language, body in bodies):
            return []           # a method of that name that puts nothing in an address: which one runs is not known
    found = []
    for _path, language, body in bodies:
        sink = sinks.get(id(body)) if language == "py" else None
        if sink is None:
            continue
        values = [value for value in call.args] + [keyword.value for keyword in call.keywords]
        methods = {value.value.upper() for value in values if isinstance(value, ast.Constant)
                   and isinstance(value.value, str)}
        if not sink.in_address(methods):
            continue
        args = body.args
        ordered = [arg.arg for arg in args.posonlyargs + args.args]
        shift = 1 if chain and ordered[:1] in (["self"], ["cls"]) else 0
        named = set(ordered) | {arg.arg for arg in args.kwonlyargs}
        pairs, whole = [], []
        for keyword in call.keywords:
            if keyword.arg in sink.params:
                whole.append((keyword.value, sink.dropped.get(keyword.arg, frozenset())))
            elif sink.keywords and keyword.arg is None:
                whole.append((keyword.value, sink.dropped.get(None, frozenset())))
            elif sink.keywords and keyword.arg not in named and keyword.arg not in sink.dropped.get(None, ()):
                pairs.append((keyword.arg, keyword.value))
        if not any(isinstance(arg, ast.Starred) for arg in call.args):
            for param, place in sink.params.items():
                if place is not None and 0 <= place - shift < len(call.args):
                    whole.append((call.args[place - shift], sink.dropped.get(param, frozenset())))
        if pairs or whole:
            found.append((sink, pairs, whole))
    return found


# JavaScript and TypeScript

def js_sinks(ctx, in_address, in_body):
    """{(file, body span): Sink}. in_address(tokens, k) and in_body(tokens, k): whether the expression that starts at k
    goes into an address, or sits in a request body."""
    return routedata._cached(ctx, ("query_sinks", "js"), lambda: _js_build(ctx, in_address, in_body))


def _js_build(ctx, in_address, in_body):
    functions = []
    for rel in events.js_files(ctx):
        for name, bodies in routedata._js_file_functions(ctx, rel).items():
            functions += [(rel, name, tuple(body)) for body in bodies]
    found = {}
    for _hop in range(HOPS):
        names = {sink.name for sink in found.values()}
        fresh = {}
        for rel, name, body in functions:
            if (rel, body) in found:
                continue
            sink = _js_sink(ctx, rel, name, body, in_address, in_body, found, names)
            if sink is not None:
                fresh[(rel, body)] = sink
        if not fresh:
            break
        found.update(fresh)
    return found


def _js_places(tokens, match, a, b):
    """({name: (position, member or None)}, default HTTP method) of the parameter list in tokens[a:b]."""
    places, default, position, k = {}, None, 0, a
    while k < b:
        end, j, equals = b, k, None
        while j < b:
            if jslex.is_punct(tokens[j], "<"):
                past = jslex.type_arguments_end(tokens, j, b, annotation=True)
                if past is not None:
                    j = past
                    continue
            if tokens[j].kind == "punct" and tokens[j].value in jslex.OPEN and j in match:
                j = match[j] + 1
                continue
            if jslex.is_punct(tokens[j], ","):
                end = j
                break
            if jslex.is_punct(tokens[j], "=") and equals is None:
                equals = j
            j += 1
        if jslex.is_punct(tokens[k], "{"):
            for member, local in jslex.destructured(tokens, k):
                places[local] = (position, member)
        elif tokens[k].kind == "name":
            places[tokens[k].value] = (position, None)
        if equals is not None and equals + 1 < end and tokens[equals + 1].kind == "str" \
                and tokens[equals + 1].value.upper() in _IN_ADDRESS | _IN_BODY:
            default = tokens[equals + 1].value.upper()
        position += 1
        k = end + 1
    return places, default


def _js_sink(ctx, rel, name, body, in_address, in_body, sinks, names):
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    listed = routedata._js_params(tokens, match, body)
    if listed is None or listed[0] >= listed[1]:
        return None
    places, default = _js_places(tokens, match, *listed)
    if not places:
        return None
    start, end = body[0], min(body[1], len(tokens))
    spans = _js_query_spans(tokens, match, start, end, in_address, in_body)
    if names:
        for k in range(start, end):
            if tokens[k].kind == "name" and tokens[k].value in names:
                for sink, given in js_given(ctx, rel, k, sinks):
                    if not sink.either:
                        spans += [(a, b, tokens[k].line) for a, b, _dropped in given]
    reached, dropped = {}, {}
    for a, b, line in spans:
        for found, keys in _js_carried(tokens, match, body, a, b, places).items():
            reached[found] = min(line, reached.get(found, line))
            dropped.setdefault(found, set()).update(keys)
    if not reached:
        return None
    for k in range(start, end - 3):
        if tokens[k].kind == "name" and tokens[k].value == "delete" and tokens[k + 1].value in reached \
                and jslex.is_punct(tokens[k + 2], ".", "?."):
            dropped[tokens[k + 1].value].add(tokens[k + 3].value)
    either = any(tokens[k].kind == "name" and tokens[k].value in reached and in_body(tokens, k)
                 or tokens[k].kind == "name" and tokens[k].value in _JS_BODIES and jslex.is_punct(tokens[k + 1], ":")
                 and tokens[k + 2].value in reached for k in range(start, end - 2))
    return Sink(rel, name, min(reached.values()), {found: places[found] for found in reached}, False, dropped, either,
                default)


_JS_QUERY = frozenset(("params", "searchParams", "query"))
_JS_CLIENTS = frozenset(("axios", "ky", "got", "ofetch", "$fetch", "get", "post", "put", "patch", "delete", "head",
                         "request", "create", "extend"))


def _js_query_spans(tokens, match, start, end, in_address, in_body):
    """[(a, b, line)]: the values tokens[start:end] put in a query string whole. A URLSearchParams made of one that goes
    into an address (or the name holding it does), an HTTP client's params, searchParams or query, and Object.entries
    of one whose pairs are set on a URL's searchParams or such a URLSearchParams."""
    spans, held = [], {}
    for k in range(start, end - 2):
        token = tokens[k]
        if token.kind != "name":
            continue
        if token.value == "URLSearchParams" and tokens[k - 1].value == "new" and jslex.is_punct(tokens[k + 1], "("):
            args = jslex.split_args(tokens, k + 1)
            made = k - 1
            if jslex.is_punct(tokens[made - 1], "=") and tokens[made - 2].kind == "name" \
                    and not jslex.is_punct(tokens[made - 3], ".", "?."):
                held.setdefault(tokens[made - 2].value, []).extend((a, b, token.line) for a, b in args[:1])
            elif args and in_address(tokens, made):
                spans.append(args[0] + (token.line,))
        elif token.value in _JS_QUERY and _js_client_option(tokens, match, k) and not in_body(tokens, k):
            if jslex.is_punct(tokens[k + 1], ":"):
                spans.append((k + 2, jslex.scan_to_comma(tokens, k + 2, end), token.line))
            elif jslex.is_punct(tokens[k + 1], ",", "}"):
                spans.append((k, k + 1, token.line))
    used = {name for name in held for k in range(max(start, 1), end) if tokens[k].kind == "name"
            and tokens[k].value == name and not jslex.is_punct(tokens[k - 1], ".", "?.") and in_address(tokens, k)}
    for name in used:
        spans += held[name]
    for k in range(start, end - 3):
        if not (tokens[k].value == "Object" and jslex.is_punct(tokens[k + 1], ".") and tokens[k + 2].value == "entries"
                and jslex.is_punct(tokens[k + 3], "(") and k + 3 in match):
            continue
        for j in range(match[k + 3], min(end, match[k + 3] + 80) - 3):
            if tokens[j].value in ("set", "append") and jslex.is_punct(tokens[j - 1], ".") \
                    and jslex.is_punct(tokens[j + 1], "(") and tokens[j + 2].kind == "name" \
                    and (tokens[j - 2].value == "searchParams" or tokens[j - 2].value in used):
                spans.append((k + 4, match[k + 3], tokens[k].line))
                break
    return spans


def _js_client_option(tokens, match, k):
    """True when tokens[k] is a key of an object given to an HTTP client's call: axios.get(url, { params })."""
    opener = events.enclosing(tokens, match, k)
    if opener is None or not jslex.is_punct(tokens[opener], "{") or not jslex.is_punct(tokens[k - 1], "{", ","):
        return False
    call = events.enclosing(tokens, match, opener)
    return call is not None and jslex.is_punct(tokens[call], "(") and call > 0 and tokens[call - 1].value in _JS_CLIENTS \
        and not jslex.is_punct(tokens[match.get(call, call) + 1] if match.get(call, call) + 1 < len(tokens) else None,
                               "=>", "{")


def _js_carried(tokens, match, body, a, b, places, depth=0):
    """{parameter: keys taken out} for the parameters whose whole content tokens[a:b] holds."""
    a, b = routedata._js_strip(tokens, match, a, b)
    if depth > 6 or a >= b:
        return {}

    def of(spans):
        found = {}
        for x, y in spans:
            for name, keys in _js_carried(tokens, match, body, x, y, places, depth + 1).items():
                found[name] = found.get(name, set()) | keys
        return found
    arms = _js_split(tokens, match, a, b, ("??", "||"))
    if len(arms) > 1:
        return of(arms)
    if b - a == 1:
        if tokens[a].kind != "name":
            return {}
        name = tokens[a].value
        rest = _js_rest(tokens, match, body, name)
        if rest is not None:
            value, keys = rest
            return {} if value is None else {found: taken | keys for found, taken in of([value]).items()}
        value = routedata._js_declaration(tokens, match, body, name)
        if value is not None and value[0] < a:
            return of([value])
        return {name: set()} if name in places else {}
    if jslex.is_punct(tokens[a], "{") and match.get(a) == b - 1:
        spreads, k = [], a + 1
        while k < b - 1:
            stop = jslex.scan_to_comma(tokens, k, b - 1)
            if jslex.is_punct(tokens[k], "..."):
                spreads.append((k + 1, stop))
            k = stop + 1
        return of(spreads)
    if tokens[a].value == "Object" and b - a > 4 and jslex.is_punct(tokens[a + 1], ".") \
            and tokens[a + 2].value in ("assign", "entries", "fromEntries") and jslex.is_punct(tokens[a + 3], "("):
        close = match.get(a + 3, b)
        if any(tokens[k].kind == "str" and tokens[k].value for k in range(close, b)):
            return {}           # filtered by the names of keys: which ones is not worked out
        return of(jslex.split_args(tokens, a + 3))
    return {}


def _js_split(tokens, match, a, b, operators):
    parts, start, k = [], a, a
    while k < b:
        if tokens[k].kind == "punct" and tokens[k].value in jslex.OPEN and k in match:
            k = match[k] + 1
            continue
        if jslex.is_punct(tokens[k], *operators):
            parts.append((start, k))
            start = k + 1
        k += 1
    return parts + [(start, b)]


def _js_rest(tokens, match, body, name):
    """(value span or None, keys taken out) when a pattern in the body binds name: the rest of an object (`const {
    token, ...query } = params`) holds the object without those keys, and one member of it is not the object."""
    for k in range(body[0], min(body[1], len(tokens)) - 2):
        if tokens[k].value in ("const", "let", "var") and jslex.is_punct(tokens[k + 1], "{") and k + 1 in match:
            close = match[k + 1]
            at = next((j for j in range(k + 2, close) if tokens[j].kind == "name" and tokens[j].value == name), None)
            if at is None or not jslex.is_punct(tokens[close + 1], "="):
                continue
            if not jslex.is_punct(tokens[at - 1], "..."):
                return None, set()
            end = events.statement_end(tokens, match, close + 2)
            while end > close + 2 and jslex.is_punct(tokens[end - 1], ";"):
                end -= 1
            return (close + 2, end), {member for member, _local in jslex.destructured(tokens, k + 1)}
    return None


def js_given(ctx, rel, k, sinks):
    """[(sink, [(a, b, keys dropped)])] for the call at the name tokens[k]: the arguments it puts in the address."""
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    paren = k + 1
    if jslex.is_punct(tokens[paren] if paren < len(tokens) else None, "<"):
        paren = jslex.type_arguments_end(tokens, paren) or paren
    if paren >= len(tokens) or not jslex.is_punct(tokens[paren], "(") or paren not in match \
            or (k and tokens[k - 1].value == "function"):
        return []
    chain, j = [], k
    while j >= 2 and jslex.is_punct(tokens[j - 1], ".", "?."):
        if tokens[j - 2].kind != "name":
            chain.insert(0, None)
            break
        chain.insert(0, tokens[j - 2].value)
        j -= 2
    found = []
    for path, language, body in events.resolve(ctx, rel, tokens[k].value, tuple(chain), k, guess=False):
        sink = sinks.get((path, tuple(body))) if language == "js" else None
        if sink is None:
            continue
        args = jslex.split_args(tokens, paren, types=True)
        methods = {tokens[j].value.upper() for j in range(paren, match[paren]) if tokens[j].kind == "str"}
        if not sink.in_address(methods):
            continue
        given = []
        for param, (position, member) in sink.params.items():
            if position >= len(args):
                continue
            a, b = args[position]
            if member is not None:
                entry = (jslex.object_entries(tokens, *routedata._js_strip(tokens, match, a, b)) or {}).get(member)
                if entry is None:
                    continue
                a, b = entry
            given.append((a, b, sink.dropped.get(param, set())))
        if given:
            found.append((sink, given))
    return found
