"""What the code puts in something it sends: every value that makes up a request's payload, wherever it was written.

    async function notify(userId, title, body) {
      const payload = JSON.stringify({ title, body });
      await webpush.sendNotification(device, payload);
    }
    notify(reply.userId, "New reply", reply.text.slice(0, 200));

flows() starts at the places a check names (the arguments of sendNotification) and gives the values found there, through
the local names they were given and what was pushed on or set in them; then, for the values that are parameters of the
function, what each of its callers passes, up to `hops` calls away. Each Value knows the calls it goes through on the
way (hash, truncate, encrypt), so a check can tell a hashed value from a raw one in either language.

A value only tested or compared (`body ? "New reply" : "New file"`, `text.length`), or given to a lookup
(`findUnique({ where: { id: user.id } })`), is not sent, and is left out. A name bound by destructuring or a loop is not
followed.
"""
import ast

from . import events, jslex, routedata

# Methods that give back the text they are called on, or a part of it.
_CUTS = frozenset(("slice", "substring", "substr", "trim", "toString", "replace", "replaceAll", "normalize", "toLowerCase",
                   "toUpperCase", "padEnd", "padStart", "encode", "strip", "lower", "upper", "split", "at", "hex", "title"))
# Words of a call that asks for something: what it is given is not part of what comes back.
_ASKS = frozenset(("find", "select", "query", "get", "fetch", "load", "read", "where", "eq", "lookup", "exists", "insert",
                   "delete", "count", "execute", "filter", "list", "retrieve", "require", "import"))
_TESTS = frozenset(("===", "!==", "==", "!=", "<", ">", "<=", ">=", "&&", "?"))
_DECLARES = frozenset(("const", "let", "var"))


class Value:
    """line, chain: the names of the expression, `reply.text` is ("reply", "text"). param: (position, member or None) when
    it comes from a parameter of its function. inside: the words of the calls it goes through. rel: its file."""

    def __init__(self, rel, line, chain, param, inside):
        self.rel, self.line, self.chain, self.param, self.inside = rel, line, tuple(chain), param, frozenset(inside)

    @property
    def text(self):
        return ".".join(self.chain)


class Site:
    """A place that sends something. line: the call's. parts: the token spans (JavaScript) or nodes (Python) it sends. what:
    the check's own note."""

    def __init__(self, rel, line, at, parts, what=None):
        self.rel, self.line, self.at, self.parts, self.what = rel, line, at, parts, what


def flows(ctx, sites, hops=2):
    """[(site, path, values)] for each site and each chain of calls that leads to it. path: [(file, line)] of the calls
    between the values and the site, nearest the values first; empty at the site itself."""
    found = []
    for site in sites:
        reader = _reader(ctx, site.rel)
        values = reader.values(site.at, site.parts)
        found.append((site, [], values))
        _climb(ctx, site, reader, site.at, values, [], hops, found, set())
    return found


def strings(ctx, site):
    """The string literals that make up what a site sends."""
    return _reader(ctx, site.rel).strings(site.at, site.parts)


def _climb(ctx, site, reader, at, values, path, hops, found, seen):
    carried = [value for value in values if value.param is not None]
    owner = reader.function(at) if carried and hops else None
    if owner is None or (reader.rel, owner[0], owner[2]) in seen:
        return
    seen = seen | {(reader.rel, owner[0], owner[2])}
    for other, call, line, given in reader.callers(ctx, owner, {value.param for value in carried}):
        outer = _reader(ctx, other)
        passed = []
        for value in carried:
            for item in outer.values(call, given.get(value.param, ())):
                passed.append(Value(item.rel, item.line, item.chain, item.param, item.inside | value.inside))
        if passed:
            here = [(other, line)] + path
            found.append((site, here, passed))
            _climb(ctx, site, outer, call, passed, here, hops - 1, found, seen)


def _reader(ctx, rel):
    return routedata._cached(ctx, ("payloads", rel), lambda: (_Python if rel.endswith(".py") else _Js)(ctx, rel))


def _calling(ctx, name, suffix):
    """Files of the language that mention name."""
    files = events.py_files(ctx) if suffix == ".py" else events.js_files(ctx)
    return [rel for rel in files if name in ctx.read(rel)]


class _Js:
    def __init__(self, ctx, rel):
        self.ctx, self.rel, self.tokens = ctx, rel, ctx.tokens(rel)
        self.match = events.pairs(self.tokens)
        self.given = self._given()

    def _given(self):
        """{name: [(index, start, end)]}: every value a name is given in the file."""
        tokens, match, found = self.tokens, self.match, {}
        for k in range(1, len(tokens) - 2):
            if tokens[k].kind != "name" or jslex.is_punct(tokens[k - 1], ".", "?."):
                continue
            j = k + 1
            if tokens[k - 1].value in _DECLARES and jslex.is_punct(tokens[j], ":"):
                while j < len(tokens) and not jslex.is_punct(tokens[j], "=", ";"):
                    j = match[j] + 1 if j in match and match[j] > j else j + 1
            else:
                while j + 1 < len(tokens) and jslex.is_punct(tokens[j], ".") and tokens[j + 1].kind == "name":
                    j += 2
                if j > k + 1 and tokens[j - 1].value in ("push", "unshift") and jslex.is_punct(tokens[j], "(") and j in match:
                    found.setdefault(tokens[k].value, []).append((k, j + 1, match[j]))
                    continue
            if j < len(tokens) and jslex.is_punct(tokens[j], "="):
                found.setdefault(tokens[k].value, []).append((k, j + 1, events.statement_end(tokens, match, j + 1)))
        return found

    def _scope(self, at):
        around = routedata._js_enclosing(self.ctx, self.rel, at)
        return around[-1][1] if around else (0, len(self.tokens))

    def _values_of(self, name, at):
        """The spans a name holds where it is used: given in the function around, else at the top of the file."""
        a, b = self._scope(at)
        spans = self.given.get(name, ())
        return [(x, y) for k, x, y in spans if a <= k < b] or \
            [(x, y) for k, x, y in spans if not routedata._js_enclosing(self.ctx, self.rel, k)]

    def _spans(self, at, spans):
        """The spans, and those of the local names in them, each once."""
        found, queue, seen = [], list(spans), set()
        while queue:
            a, b = queue.pop(0)
            found.append((a, b))
            for k in range(a, b):
                token = self.tokens[k]
                if token.kind == "name" and token.value not in seen and not jslex.is_punct(self.tokens[k - 1], ".", "?.") \
                        and not (jslex.is_punct(self.tokens[k + 1], ":") and jslex.is_punct(self.tokens[k - 1], "{", ",")):
                    seen.add(token.value)
                    queue += [span for span in self._values_of(token.value, at) if span not in found]
        return found

    def strings(self, at, spans):
        return [self.tokens[k].value for a, b in self._spans(at, spans) for k in range(a, b) if self.tokens[k].kind == "str"]

    def function(self, at):
        """(name, places of its parameters, body span) of the innermost named function around, or None."""
        inside = [(name, tuple(body)) for name, bodies in events.js_functions(self.tokens).items() for body in bodies
                  if body[0] <= at < body[1]]
        if not inside:
            return None
        name, body = min(inside, key=lambda item: item[1][1] - item[1][0])
        return name, self._places(body), body

    def _places(self, body):
        from . import querysinks
        listed = routedata._js_params(self.tokens, self.match, body)
        return querysinks._js_places(self.tokens, self.match, *listed)[0] if listed and listed[0] < listed[1] else {}

    def values(self, at, spans):
        tokens, match, found = self.tokens, self.match, []
        owner = self.function(at)
        places = owner[1] if owner else {}
        for a, b in self._spans(at, spans):
            k = a
            while k < b:
                token = tokens[k]
                if token.kind != "name" or jslex.is_punct(tokens[k - 1], ".", "?."):
                    k += 1
                    continue
                start, chain, called = k, [token.value], False
                k += 1
                while k + 1 < len(tokens) and (jslex.is_punct(tokens[k], ".", "?.") or jslex.is_punct(tokens[k], "!")
                                               and jslex.is_punct(tokens[k + 1], ".")):
                    k += 1
                    if tokens[k].kind == "name":
                        chain.append(tokens[k].value)
                        k += 1
                end = k
                if jslex.is_punct(tokens[k], "(") and k in match:
                    if len(chain) < 2 or chain[-1] not in _CUTS:
                        continue
                    chain.pop()
                    called = True
                    end = match[k] + 1
                    while end + 2 < len(tokens) and jslex.is_punct(tokens[end], ".", "?.") and tokens[end + 1].value in _CUTS \
                            and jslex.is_punct(tokens[end + 2], "(") and end + 2 in match:
                        end = match[end + 2] + 1
                after, before = tokens[end] if end < len(tokens) else None, tokens[start - 1]
                if jslex.is_punct(after, ":") and jslex.is_punct(before, "{", ",") and not called or chain[-1] == "length" \
                        or after is not None and after.kind == "punct" and after.value in _TESTS and end < b \
                        or jslex.is_punct(before, "!", "===", "!==", "==", "!="):
                    continue
                if len(chain) == 1 and self._values_of(chain[0], at):
                    continue            # a local name: what it holds is read instead
                place = places.get(chain[0]) if not self._values_of(chain[0], at) else None
                if place is not None and place[1] is None and len(chain) > 1:
                    place = (place[0], chain[1])
                inside = self._inside(start, a)
                if not inside & _ASKS:
                    found.append(Value(self.rel, tokens[start].line, chain, place, inside))
        return found

    def _inside(self, at, start):
        """The words of the calls around tokens[at], back to start: hash and create for createHash("sha256").update(id)."""
        words, k = set(), at
        while True:
            k = events.enclosing(self.tokens, self.match, k)
            if k is None or k < start:
                return words
            if jslex.is_punct(self.tokens[k], "(") and self.tokens[k - 1].kind == "name":
                j = k - 1
                while j > 0:
                    if self.tokens[j].kind == "name":
                        words |= set(events.words(self.tokens[j].value))
                    if not jslex.is_punct(self.tokens[j - 1], ".", "?."):
                        break
                    j -= 2
                    if jslex.is_punct(self.tokens[j], ")") and j in self.match:
                        j = self.match[j] - 1

    def callers(self, ctx, owner, wanted):
        """[(file, index of the call, line, {place: spans})] for each call of the function that gives a wanted place."""
        name, _places, body = owner
        found = []
        for rel in _calling(ctx, name, ".js"):
            tokens = ctx.tokens(rel)
            reader = None
            for called, chain, k in events.js_call_sites(tokens):
                if called != name or not any(path == self.rel and tuple(span) == body for path, language, span
                                             in events.resolve(ctx, rel, called, chain, k) if language == "js"):
                    continue
                reader = reader or _reader(ctx, rel)
                args, given = jslex.split_args(tokens, k + 1), {}
                for position, member in wanted:
                    if position < len(args):
                        span = args[position] if member is None else reader._member(k, args[position], member)
                        if span is not None:
                            given[(position, member)] = [span]
                if given:
                    found.append((rel, k, tokens[k].line, given))
        return found

    def _member(self, at, span, member):
        """The span of one member of an object given as an argument, written there or in a local name."""
        a, b = span
        if b - a == 1 and self.tokens[a].kind == "name":
            held = self._values_of(self.tokens[a].value, at)
            if len(held) != 1:
                return None
            a, b = held[0]
        if not jslex.is_punct(self.tokens[a], "{") or a not in self.match:
            return None
        return jslex.object_entries(self.tokens, a, b).get(member)


class _Python:
    def __init__(self, ctx, rel):
        self.ctx, self.rel = ctx, rel
        self.tree = ctx.py_ast(rel)
        self.parents = events.py_parents(self.tree)

    def _around(self, node):
        found = []
        while node is not None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found.append(node)
            node = self.parents.get(id(node))
        return found

    def function(self, at):
        around = self._around(at)
        if not around:
            return None
        args = around[0].args
        ordered = [arg.arg for arg in args.posonlyargs + args.args]
        if ordered[:1] in (["self"], ["cls"]):
            ordered = ordered[1:]
        places = {name: (position, None) for position, name in enumerate(ordered)}
        places.update({arg.arg: (None, arg.arg) for arg in args.kwonlyargs})
        return around[0].name, places, around[0]

    def _values_of(self, name, at):
        around = self._around(at)
        for scope in ([around[-1]] if around else []) + [self.tree]:
            nodes = ast.walk(scope) if scope is not self.tree else iter(self.tree.body)
            found = []
            for node in nodes:
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                    for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                        while isinstance(target, (ast.Subscript, ast.Attribute)):
                            target = target.value
                        if isinstance(target, ast.Name) and target.id == name:
                            found.append(node.value)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and node.func.attr in ("append", "update", "extend") \
                        and isinstance(node.func.value, ast.Name) and node.func.value.id == name:
                    found += list(node.args) + [keyword.value for keyword in node.keywords]
            if found:
                return found
        return []

    def _nodes(self, at, nodes):
        found, queue, seen = [], list(nodes), set()
        while queue:
            node = queue.pop(0)
            found.append(node)
            for part in ast.walk(node):
                if isinstance(part, ast.Name) and part.id not in seen:
                    seen.add(part.id)
                    queue += [value for value in self._values_of(part.id, at) if value not in found]
        return found

    def strings(self, at, nodes):
        return [part.value for node in self._nodes(at, nodes) for part in ast.walk(node)
                if isinstance(part, ast.Constant) and isinstance(part.value, str)]

    def values(self, at, nodes):
        owner = self.function(at)
        places, found = owner[1] if owner else {}, []
        for node in self._nodes(at, nodes):
            self._read(node, at, places, frozenset(), found)
        return found

    def _read(self, node, at, places, inside, found):
        if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)):
            chain = []
            line = node.lineno
            while isinstance(node, (ast.Attribute, ast.Subscript)):
                if isinstance(node, ast.Attribute):
                    chain.insert(0, node.attr)
                elif isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                    chain.insert(0, node.slice.value)
                node = node.value
            if not isinstance(node, ast.Name):
                self._read(node, at, places, inside, found)
                return
            chain.insert(0, node.id)
            held = self._values_of(chain[0], at)
            if len(chain) == 1 and held:
                return
            place = places.get(chain[0]) if not held else None
            if place is not None and place[1] is None and len(chain) > 1:
                place = (place[0], chain[1])
            found.append(Value(self.rel, line, chain, place, inside))
            return
        if isinstance(node, ast.Call):
            func = node.func
            words = set(events.words(func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")))
            if isinstance(func, ast.Attribute):
                self._read(func.value, at, places, inside, found)
                if func.attr == "get" and node.args and isinstance(node.args[0], ast.Constant) \
                        and isinstance(node.args[0].value, str) and found and found[-1].line == node.lineno:
                    last = found.pop()
                    place = (last.param[0], node.args[0].value) if last.param and last.param[1] is None else last.param
                    found.append(Value(self.rel, last.line, last.chain + (node.args[0].value,), place, inside))
            if words == {"len"} or words == {"bool"} or words & _ASKS:
                return
            for value in list(node.args) + [keyword.value for keyword in node.keywords]:
                self._read(value, at, places, inside | words, found)
            return
        if isinstance(node, ast.IfExp):
            self._read(node.body, at, places, inside, found)
            self._read(node.orelse, at, places, inside, found)
            return
        if isinstance(node, (ast.Compare, ast.Constant)) or isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return
        for child in ast.iter_child_nodes(node):
            self._read(child, at, places, inside, found)

    def callers(self, ctx, owner, wanted):
        name, places, body = owner
        named = {place: param for param, place in places.items()}
        found = []
        for rel in _calling(ctx, name, ".py"):
            tree = ctx.py_ast(rel)
            if tree is None:
                continue
            for called, chain, node in events.py_call_sites([tree]):
                if called != name or not any(function is body for _path, language, function
                                             in events.resolve(ctx, rel, called, chain) if language == "py"):
                    continue
                given = {}
                for place in wanted:
                    position, member = place
                    whole = place if position is None else (position, None)
                    value = next((keyword.value for keyword in node.keywords if keyword.arg == named.get(whole)), None)
                    if value is None and position is not None and position < len(node.args) \
                            and not any(isinstance(arg, ast.Starred) for arg in node.args):
                        value = node.args[position]
                    if value is not None and position is not None and member is not None:
                        value = _py_member(value, member)
                    if value is not None:
                        given[place] = [value]
                if given:
                    found.append((rel, node, node.lineno, given))
        return found


def _py_member(node, member):
    if isinstance(node, ast.Dict):
        return next((value for key, value in zip(node.keys, node.values) if isinstance(key, ast.Constant)
                     and key.value == member), None)
    return ast.copy_location(ast.Attribute(value=node, attr=member, ctx=ast.Load()), node) \
        if isinstance(node, (ast.Name, ast.Attribute)) else None
