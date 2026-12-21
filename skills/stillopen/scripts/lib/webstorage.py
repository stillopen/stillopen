"""What the project keeps in the browser's storage (localStorage, sessionStorage), and what it takes out again.

A list of keys to clear at sign-out proves nothing by being there: a key added later may not be on it. So removals are
read as the keys they name, and compared with the keys written:

- a key is a literal, a const or a member of a const object (from another file too), a template or a concatenation, or
  what a one-line function of the project returns (`draftKey(id)`). A part the code fills in at run time is any text
  (ANY), so `draft:${id}` is met by a removal of `draft:${other}`; a key of nothing else is not known;
- a removal of a loop's variable takes out what the loop goes over: an array (its spreads followed), Object.values of a
  const object, or every key in the storage, kept to those an `if` or a filter names (startsWith, a regex, includes,
  ===, a list's includes, or some() over a list of prefixes);
- a function of the project that writes or removes the key it is given counts where it is called, with that key, one
  such function inside another too. An adapter handed to a library ({ removeItem: (key) => localStorage.removeItem(key)
  }) says nothing of the app's own keys, and neither do tests and minified files.

A removal that cannot be read this way (a key from elsewhere, a condition that keeps some keys) counts as removing
everything, so nothing is reported on a guess. So does a removal on an object that is not plainly one of the two
storages, for both.
"""
import collections
import re

from lib import events, jslex, querysinks, routedata

AREAS = ("localStorage", "sessionStorage")
ANY = "\0"
# key: its text, ANY for each part only known at run time. shown: as the code writes it. value: the token range of what
# is stored, or None. at: the index of the call's name.
Write = collections.namedtuple("Write", "rel line area key shown value at")
# A loop that takes out several keys: where the list is (rel, line), the name it has in the code or "", and Removed.
Cleanup = collections.namedtuple("Cleanup", "rel line name area removed sign_out")
# A read that finds its value expired and leaves without removing it: the line of the test, the key, the function.
Expired = collections.namedtuple("Expired", "rel line key shown area value")
_SIGN_OUT = re.compile(r"signout|logout|signedout|loggedout|signoff")
_CLEARS = frozenset(("clear", "cleared", "wipe", "purge", "reset", "cleanup"))
_DEPTH = 5
_ROUNDS = 3         # functions given a key inside functions given a key
_ADAPTER = frozenset(("removeItem", "remove", "del", "delete", "deleteItem"))


class Removed:
    """The keys some code removes: exact ones, those that start with a text, those a regex matches, or all."""

    def __init__(self):
        self.exact, self.starts, self.patterns, self.everything = set(), set(), [], False

    def add(self, other):
        self.exact |= other.exact
        self.starts |= other.starts
        self.patterns += other.patterns
        self.everything = self.everything or other.everything

    def covers(self, key):
        return self.everything or key in self.exact or any(key.startswith(start) for start in self.starts) \
            or any(pattern.search(key) for pattern in self.patterns)

    def many(self):
        return not self.everything and (len(self.exact) > 1 or bool(self.starts) or bool(self.patterns))


def scan(ctx):
    """Storage(writes, removed, cleanups, expired) for the project's JavaScript. removed: {area: Removed}."""
    return routedata._cached(ctx, ("web_storage",), lambda: _Scan(ctx).run())


Storage = collections.namedtuple("Storage", "writes removed cleanups expired")


def _all():
    found = Removed()
    found.everything = True
    return found


class _Scan:
    def __init__(self, ctx):
        self.ctx = ctx
        self.writes, self.cleanups = [], []
        self.removed = {area: Removed() for area in AREAS}
        self.setters, self.removers = {}, {}      # (file, span) of a function given the key -> how
        self.reads = []

    def run(self):
        self.files = [rel for rel in events.js_files(self.ctx) if ".min." not in rel]
        for rel in self.files:
            tokens = self.ctx.tokens(rel)
            for i in range(2, len(tokens) - 1):
                if tokens[i].kind == "name" and tokens[i].value in ("setItem", "removeItem", "clear", "getItem") \
                        and jslex.is_punct(tokens[i - 1], ".", "?.") and jslex.is_punct(tokens[i + 1], "("):
                    self.site(rel, tokens, i)
                elif tokens[i].value == "delete" and tokens[i + 1].value in AREAS and i + 3 < len(tokens):
                    self.deleted(rel, tokens, i + 1)
        self.wrapped()
        return Storage(self.writes, self.removed, self.cleanups, self.expired())

    def site(self, rel, tokens, i):
        method, owner = tokens[i].value, tokens[i - 2]
        area = owner.value if owner.kind == "name" and owner.value in AREAS else self.alias(rel, tokens, i - 2)
        if method == "clear":
            if area or (owner.kind == "name" and "storage" in events.words(owner.value)):
                self.take([area] if area else AREAS, _all())
            return
        args = jslex.split_args(tokens, i + 1)
        if not args:
            return
        if method == "removeItem":
            self.removal(rel, tokens, i, [area] if area else AREAS, args[0])
        elif area and method == "getItem":
            self.reads.append((rel, i, area, args[0]))
        elif area:
            self.store(rel, tokens, i, area, args[0], args[1] if len(args) > 1 else None)

    def store(self, rel, tokens, i, area, key, value):
        """A key written at tokens[i], by setItem or by a function given the key."""
        place = self.parameter(rel, tokens, i, key)
        if place is None:
            return self.wrote(rel, tokens, i, area, key, value)
        span, key_place, places = place
        value_place = next((places[tokens[k].value] for k in range(*(value or (0, 0)))
                            if tokens[k].kind == "name" and tokens[k].value in places
                            and places[tokens[k].value] != key_place), None)
        self.setters.setdefault((rel, span), (key_place, value_place, area, tokens[i].line, i, value, tokens[key[0]].value))
        return None

    def alias(self, rel, tokens, k):
        """The storage a name stands for (const store = window.localStorage), else None."""
        if tokens[k].kind != "name":
            return None
        held = routedata._js_declared_value(self.ctx, rel, tokens[k].value, k)
        if held is None:
            return None
        other = self.ctx.tokens(held[0])
        found = [token.value for token in other[held[1][0]:held[1][1]] if token.value in AREAS]
        return found[0] if len(found) == 1 else None

    def wrote(self, rel, tokens, i, area, key, value):
        for text in self.texts(rel, *key):
            shown = tokens[key[0]].value if key[1] - key[0] == 1 and tokens[key[0]].kind == "name" else None
            plain = text.replace(ANY, "*")
            shown = '"%s"' % plain if shown is None else shown if shown == text else "%s (%s)" % (shown, plain)
            self.writes.append(Write(rel, tokens[i].line, area, text, shown, value, i))

    def take(self, areas, removed):
        for area in areas:
            self.removed[area].add(removed)

    def deleted(self, rel, tokens, k):
        removed = Removed()
        if jslex.is_punct(tokens[k + 1], "."):
            removed.exact.add(tokens[k + 2].value)
        else:
            removed = _of(self.texts(rel, k + 2, jslex.matching(tokens, k + 1))) if jslex.is_punct(tokens[k + 1], "[") \
                else _all()
        self.take([tokens[k].value], removed)

    # Keys

    def texts(self, rel, a, b, depth=0):
        """The texts a key may be, each arm of a `? :` or a `??` its own; [] when one of them is not known."""
        tokens = self.ctx.tokens(rel)
        match = events.pairs(tokens)
        a, b = routedata._js_strip(tokens, match, a, b)
        if b - a == 1 and tokens[a].kind == "name" and depth <= _DEPTH:
            held = routedata._js_declared_value(self.ctx, rel, tokens[a].value, a)
            if held is not None and not (held[0] == rel and held[1][0] <= a < held[1][1]):
                return self.texts(held[0], *held[1], depth=depth + 1)
        cut = next((k for k in range(a, b) if jslex.is_punct(tokens[k], "?")
                    and events.enclosing(tokens, match, k) == events.enclosing(tokens, match, a)), None)
        arms = [(a, b)] if cut is None else querysinks._js_split(tokens, match, cut + 1, b, (":",))
        arms = [arm for part in arms for arm in querysinks._js_split(tokens, match, *part, ("??", "||"))]
        arms = [querysinks._js_split(tokens, match, *arm, ("&&",))[-1] for arm in arms]      # id && `draft:${id}`
        found = [self.text(rel, *arm) for arm in arms
                 if not (arm[1] - arm[0] == 1 and tokens[arm[0]].value in ("null", "undefined", "") and len(arms) > 1)]
        return [] if None in found else found

    def text(self, rel, a, b, depth=0):
        """The string tokens[a:b] gives, ANY for each part filled in at run time; None when nothing in it is known. A
        name in capitals that cannot be followed stands for itself, so its writes and removals still meet."""
        tokens = self.ctx.tokens(rel)
        match = events.pairs(tokens)
        a, b = routedata._js_strip(tokens, match, a, b)
        if a >= b or depth > _DEPTH:
            return None
        if b - a == 1 and tokens[a].kind == "name":
            return self.named(rel, a, depth) or (tokens[a].value if tokens[a].value.isupper() else None)
        known, k = "", a
        while k < b:
            token = tokens[k]
            if token.kind in ("str", "num"):
                known += token.value
                k += 1
            elif jslex.is_punct(token, "+") and k > a:
                k += 1
            elif token.kind == "name":
                end = k + 1
                while end + 1 < b and jslex.is_punct(tokens[end], ".", "?.") and tokens[end + 1].kind == "name":
                    end += 2
                call = end < b and jslex.is_punct(tokens[end], "(")
                part = self.returned(rel, k, end, depth) if call else self.named(rel, k, depth) if end == k + 1 \
                    else self.member(rel, k, end, depth)
                known += part or ANY
                k = end
                while k < b and jslex.is_punct(tokens[k], "(", "[", ".", "?."):      # .toString(), [0]
                    k = match[k] + 1 if k in match else k + 2
            else:
                return None
        return re.sub(ANY + "+", ANY, known) if known.strip(ANY) else None

    def named(self, rel, k, depth):
        held = routedata._js_declared_value(self.ctx, rel, self.ctx.tokens(rel)[k].value, k)
        if held is None or (held[0] == rel and held[1][0] <= k < held[1][1]):
            return None
        return self.text(held[0], held[1][0], held[1][1], depth + 1)

    def member(self, rel, k, end, depth):
        """KEYS.draft, where KEYS is a const object of the project."""
        tokens = self.ctx.tokens(rel)
        span = self.entries(rel, k)
        if span is None or end - k != 3 or tokens[k + 2].value not in span[1]:
            return None
        return self.text(span[0], *span[1][tokens[k + 2].value], depth=depth + 1)

    def entries(self, rel, k):
        held = routedata._js_declared_value(self.ctx, rel, self.ctx.tokens(rel)[k].value, k)
        if held is None:
            return None
        other = self.ctx.tokens(held[0])
        entries = jslex.object_entries(other, *routedata._js_strip(other, events.pairs(other), *held[1]))
        return (held[0], entries) if entries else None

    def returned(self, rel, k, end, depth):
        """The text a project function that only returns one gives: draftKey(id) => `draft:${id}`."""
        tokens = self.ctx.tokens(rel)
        chain = tuple(tokens[j].value for j in range(k, end - 1, 2))
        for other, language, (a, b) in events.resolve(self.ctx, rel, tokens[end - 1].value, chain, end - 1, guess=False):
            body = self.ctx.tokens(other)
            if language == "js" and a < b:
                at = a + 1 if jslex.is_punct(body[a], "{") else a
                if at < b and body[at].value == "return":
                    a, b = at + 1, next((j for j in range(at + 1, b) if jslex.is_punct(body[j], ";", "}")), b)
                elif body[a - 1].value != "=>":
                    return None
                return self.text(other, a, b, depth + 1)
        return None

    # Functions given the key

    def parameter(self, rel, tokens, at, span):
        """(function span, the key's place, {name: place}) when the key is a parameter of a function around tokens[at]."""
        if span[1] - span[0] != 1 or tokens[span[0]].kind != "name":
            return None
        match = events.pairs(tokens)
        for name, body, _kind in routedata._js_enclosing(self.ctx, rel, at):
            listed = routedata._js_params(tokens, match, body)
            places = querysinks._js_places(tokens, match, *listed)[0] if listed else {}
            if tokens[span[0]].value in places:
                return tuple(body), places[tokens[span[0]].value], places
        return None

    def wrapped(self):
        """The calls of the functions given a key: each writes or removes the key it is given, or is itself given it."""
        done, called = set(), set()
        for _round in range(_ROUNDS):
            fresh = {target for target in list(self.setters) + list(self.removers) if target not in done}
            done |= fresh
            named = {name for rel, span in fresh for name, body, _kind in routedata._js_enclosing(self.ctx, rel, span[0])
                     if name and tuple(body) == span}
            for rel in self.files if named else ():
                tokens = self.ctx.tokens(rel)
                for k in range(len(tokens) - 1):
                    if tokens[k].kind == "name" and tokens[k].value in named and tokens[k - 1].value != "function":
                        self.call(rel, tokens, k, fresh, called)
        for target, (_key, _value, area, line, i, value, name) in self.setters.items():
            if target not in called:        # nothing seen calls it: the write itself, under the parameter's name
                self.writes.append(Write(target[0], line, area, name, name, value, i))

    def call(self, rel, tokens, k, targets, called):
        paren = k + 1
        if jslex.is_punct(tokens[paren], "<"):
            paren = jslex.type_arguments_end(tokens, paren) or paren
        if paren >= len(tokens) or not jslex.is_punct(tokens[paren], "("):
            return
        chain = [tokens[k - 2].value] if k > 1 and jslex.is_punct(tokens[k - 1], ".", "?.") else []
        args = jslex.split_args(tokens, paren, types=True)
        for other, _language, body in events.resolve(self.ctx, rel, tokens[k].value, tuple(chain), k, guess=False):
            target = (other, tuple(body))
            if target not in targets or other == rel and (
                    routedata._js_params(tokens, events.pairs(tokens), body) or (0,))[0] == paren + 1:
                continue        # another function, or this one's own declaration: save(key, value) { ... }
            if target in self.setters:
                key_place, value_place, area = self.setters[target][:3]
                key = self.argument(tokens, args, key_place)
                if key is not None:
                    called.add(target)
                    self.store(rel, tokens, k, area, key, self.argument(tokens, args, value_place))
            if target in self.removers:
                place, areas, listed = self.removers[target]
                given = self.argument(tokens, args, place)
                if given is None:
                    self.take(areas, _all())
                elif listed:
                    self.over(rel, tokens, k, areas, given + (k,), "")
                else:
                    self.removal(rel, tokens, k, areas, given)

    @staticmethod
    def argument(tokens, args, place):
        if place is None or place[0] >= len(args):
            return None
        if place[1] is None:
            return args[place[0]]
        return (jslex.object_entries(tokens, *args[place[0]]) or {}).get(place[1])

    # Removals

    def removal(self, rel, tokens, i, areas, key):
        """One key removed at tokens[i], by removeItem or by a function given the key."""
        source = self.source(rel, tokens, i, key)
        if source is not None:
            return self.over(rel, tokens, i, areas, source, tokens[key[0]].value)
        if self.adapter(tokens, i, key):
            return None
        given = self.parameter(rel, tokens, i, key)
        if given is not None:
            self.removers.setdefault((rel, given[0]), (given[1], areas, False))
            return None
        return self.take(areas, _of(self.texts(rel, *key)))

    def over(self, rel, tokens, i, areas, source, name):
        """Every key a loop goes over (source, as self.source gives it), removed at tokens[i]."""
        removed, place = self.listed(rel, *source[:2]) if source[0] is not None else (_all(), None)
        if removed is None:         # a name the code gets from elsewhere: a function given the whole list, or unknown
            loop = self.parameter(rel, tokens, i, source[:2])
            if loop is None:
                return self.take(areas, _all())
            self.removers.setdefault((rel, loop[0]), (loop[1], areas, True))
            return None
        if removed.everything and name:
            removed = self.kept_to(rel, tokens, source[2], i, name)
        self.take(areas, removed)
        if removed.many():
            where, line, called = place or (rel, tokens[i].line, "")
            for area in areas:
                self.cleanups.append(Cleanup(where, line, called, area, removed, self.signs_out(rel, i, called)))
        return None

    @staticmethod
    def adapter(tokens, i, key):
        """True when the key is a parameter of a member named as a storage's own around tokens[i] (removeItem: (key) =>
        ..., removeItem(key) { ... }): a library calls it, with the library's keys."""
        if key[1] - key[0] != 1 or tokens[key[0]].kind != "name":
            return False
        for j in range(i - 1, max(0, i - 60), -1):
            if tokens[j].value not in _ADAPTER or not jslex.is_punct(tokens[j - 1], "{", ","):
                continue
            opener = next((k for k in range(j + 1, j + 5) if jslex.is_punct(tokens[k], "(")), None)
            if opener is None:
                return False
            close = jslex.matching(tokens, opener)
            return close < i and any(tokens[k].value == tokens[key[0]].value for k in range(opener + 1, close))
        return False

    def source(self, rel, tokens, i, key):
        """(a, b[, start]) of what a loop goes over when its variable is the key, (None, None, start) when that is every
        key in the storage, else None. start: where the loop begins, for the conditions between it and the removal."""
        if key[1] - key[0] != 1 or tokens[key[0]].kind != "name":
            return None
        name, match = tokens[key[0]].value, events.pairs(tokens)
        for k in range(i, max(-1, i - 400), -1):
            if tokens[k].kind != "name" or tokens[k].value != name or k + 1 >= len(tokens):
                continue
            before, after = tokens[k - 1] if k else None, tokens[k + 1]
            if before is not None and before.value in ("const", "let", "var"):
                if after.value in ("of", "in") and jslex.is_punct(tokens[k - 2], "("):
                    close = match.get(k - 2, k)
                    if after.value == "in" or tokens[k + 2].value in AREAS:
                        return None, None, close
                    return k + 2, close, close
                if jslex.is_punct(after, "=") and any(token.value == "key" for token in tokens[k + 2:k + 8]):
                    return None, None, k
                return None
            arrow = k + 1 if jslex.is_punct(after, "=>") else k + 2
            opener = k - 1 if jslex.is_punct(after, "=>") else k - 2
            if arrow < len(tokens) and jslex.is_punct(tokens[arrow], "=>") and opener > 2 \
                    and jslex.is_punct(tokens[opener], "(") and tokens[opener - 1].value in ("forEach", "map") \
                    and jslex.is_punct(tokens[opener - 2], ".", "?.") and opener < i < match.get(opener, 0):
                return self.receiver(tokens, match, opener - 2) + (arrow,)
        return None

    @staticmethod
    def receiver(tokens, match, dot):
        """The token range of the expression a method is called on, ending at tokens[dot]."""
        k = dot - 1
        while k >= 0:
            if jslex.is_punct(tokens[k], ")", "]", "}") and k in match:
                k = match[k] - 1
                if k >= 0 and tokens[k].kind != "name" or k < 0 or jslex.is_punct(tokens[k + 1], "["):
                    if k >= 0 and not jslex.is_punct(tokens[k], "."):
                        return k + 1, dot
                continue
            if tokens[k].kind == "name" and k and jslex.is_punct(tokens[k - 1], ".", "?."):
                k -= 2
                continue
            return (k if tokens[k].kind == "name" else k + 1), dot
        return 0, dot

    def listed(self, rel, a, b, _start=None, depth=0):
        """(Removed, (file, line, name)) for the keys a list expression holds: (None, None) when it is a name the code
        gets from elsewhere, everything when it goes over the storage itself or cannot be read."""
        tokens = self.ctx.tokens(rel)
        match = events.pairs(tokens)
        a, b = routedata._js_strip(tokens, match, a, b)
        if a >= b or depth > _DEPTH:
            return _all(), None
        cut = next((k for k in range(a, b - 1) if jslex.is_punct(tokens[k], ".") and tokens[k + 1].value == "filter"
                    and events.enclosing(tokens, match, k) == events.enclosing(tokens, match, a)), None)
        if cut is not None:
            found, place = self.listed(rel, a, cut, depth=depth + 1)
            if found is not None and found.everything and cut + 3 < b:
                name = next((tokens[k].value for k in range(cut + 3, b) if tokens[k].kind == "name"), "")
                found = self.kept_to(rel, tokens, cut + 3, b, name)
            return found, place
        here = (rel, tokens[a].line, "")
        if tokens[a].kind == "name" and b - a == 1:
            held = routedata._js_declared_value(self.ctx, rel, tokens[a].value, a)
            if held is None:
                return None, None
            found, _place = self.listed(held[0], *held[1], depth=depth + 1)
            return found, (held[0], self.ctx.tokens(held[0])[held[1][0]].line, tokens[a].value)
        if tokens[a].value == "new" and tokens[a + 1].value == "Set" and jslex.is_punct(tokens[b - 1], ")"):
            args = jslex.split_args(tokens, match[b - 1])
            return self.listed(rel, *args[0], depth=depth + 1) if args else (_all(), None)
        if tokens[a].value in ("Object", "Array") and a + 4 < b and jslex.is_punct(tokens[a + 3], "("):
            args = jslex.split_args(tokens, a + 3)
            if tokens[a + 2].value == "values" and args and args[0][1] - args[0][0] == 1:
                entries = self.entries(rel, args[0][0])
                return (self.every([(entries[0], span) for span in entries[1].values()]), here) if entries \
                    else (_all(), None)
            if tokens[a + 2].value == "from" and args:
                return self.listed(rel, *args[0], depth=depth + 1)
            return _all(), None         # Object.keys(localStorage)
        if jslex.is_punct(tokens[a], "[") and match.get(a) == b - 1:
            found, plain, k = Removed(), [], a + 1
            while k < b - 1:
                stop = jslex.scan_to_comma(tokens, k, b - 1)
                if jslex.is_punct(tokens[k], "..."):
                    inner, _place = self.listed(rel, k + 1, stop, depth=depth + 1)
                    found.add(inner or _all())
                elif stop > k:
                    plain.append((rel, (k, stop)))
                k = stop + 1
            found.add(self.every(plain))
            return found, here
        return _all(), None

    def every(self, spans):
        found = Removed()
        for rel, span in spans:
            found.add(_of(self.texts(rel, *span)))
        return found

    def kept_to(self, rel, tokens, a, b, name):
        """The keys that the conditions in tokens[a:b] keep a loop over the storage's own keys to. Everything when there
        is none, or one that keeps keys back (a negation, a continue)."""
        found, match = Removed(), events.pairs(tokens)
        for k in range(a, b):
            token = tokens[k]
            if token.value == "continue" or (jslex.is_punct(token, "!") and not jslex.is_punct(tokens[k + 1], "!")
                                             and tokens[k + 1].value != name) \
                    or (jslex.is_punct(token, "!") and tokens[k + 1].value == name and jslex.is_punct(tokens[k + 2], ".")) \
                    or jslex.is_punct(token, "!==", "!="):
                return _all()
            if token.kind != "name" or k + 2 >= len(tokens):
                continue
            if token.value in ("startsWith", "includes", "indexOf") and tokens[k - 2].value == name \
                    and jslex.is_punct(tokens[k + 1], "("):
                span = (k + 2, match.get(k + 1, k + 2))
                text = self.text(rel, *span)
                listed = self.some(rel, tokens, k, span) if text is None else None
                if listed is not None and not listed.everything and not listed.patterns:
                    found.starts |= listed.exact | listed.starts
                elif text is None:
                    return _all()
                elif token.value == "startsWith":
                    found.starts.add(text.split(ANY)[0])
                else:
                    found.patterns.append(re.compile(re.escape(text.split(ANY)[0])))
            elif token.value in ("includes", "has") and tokens[k + 2].value == name and jslex.is_punct(tokens[k + 1], "("):
                listed, _place = self.listed(rel, *self.receiver(tokens, match, k - 1))
                found.add(listed or _all())
            elif token.value == "test" and tokens[k + 2].value == name:
                pattern = self.regex(rel, k - 2)
                if pattern is None:
                    return _all()
                found.patterns.append(pattern)
            elif token.value == name and jslex.is_punct(tokens[k + 1], "===", "=="):
                found.add(_of(self.texts(rel, k + 2, k + 3)))
        return found if found.exact or found.starts or found.patterns or found.everything else _all()

    def some(self, rel, tokens, k, span):
        """The list whose elements `PREFIXES.some((p) => key.startsWith(p))` tries at tokens[k]."""
        name, match = tokens[span[0]].value, events.pairs(tokens)
        for j in range(k, max(3, k - 30), -1):
            if tokens[j].value == "some" and jslex.is_punct(tokens[j - 1], ".") \
                    and any(token.value == name for token in tokens[j + 1:j + 4]):
                return self.listed(rel, *self.receiver(tokens, match, j - 1))[0]
        return None

    def regex(self, rel, k):
        tokens = self.ctx.tokens(rel)
        if tokens[k].kind == "name":
            held = routedata._js_declared_value(self.ctx, rel, tokens[k].value, k)
            if held is None:
                return None
            tokens, k = self.ctx.tokens(held[0]), held[1][0]
        if tokens[k].kind != "regex":
            return None
        try:
            return re.compile(tokens[k].value)
        except re.error:
            return None

    def signs_out(self, rel, i, name):
        """True when a loop that removes keys is part of signing out, or of clearing the user's data: by its list's
        name, the functions around it, its file, or a file that calls one of those functions and signs out."""
        around = [found for found, _body, _kind in routedata._js_enclosing(self.ctx, rel, i) if found]
        for label in around + [name, rel.rsplit("/", 1)[-1].rsplit(".", 1)[0]]:
            found = events.words(label)
            if _SIGN_OUT.search("".join(found)) or set(found) & _CLEARS:
                return True
        for other in self.files:
            names = {token.value for token in self.ctx.tokens(other) if token.kind == "name"}
            if names & set(around) and any(_SIGN_OUT.search(value.lower()) for value in names):
                return True
        return False

    # Values past their time

    def expired(self):
        found = []
        for rel, i, area, key in self.reads:
            tokens = self.ctx.tokens(rel)
            text = next(iter(self.texts(rel, *key)), None)
            around = [body for _name, body, _kind in routedata._js_enclosing(self.ctx, rel, i)]
            if text is None or not around:
                continue
            start, end = around[0]
            line = self.leaves(rel, tokens, i, start, end)
            if line is not None:
                values = [write for write in self.writes if (write.key, write.area) == (text, area)]
                found.append(Expired(rel, line, text, '"%s"' % text.replace(ANY, "*"), area, values))
        return found

    def leaves(self, rel, tokens, i, start, end):
        """The line of a test, after the read at tokens[i], that finds the value too old and leaves the function with
        nothing removed by then, or that returns it only while fresh in a function that never removes it."""
        match = events.pairs(tokens)
        for k in range(i, min(end, len(tokens)) - 2):
            if tokens[k].value != "if" or not jslex.is_punct(tokens[k + 1], "(") or k + 1 not in match:
                continue
            close = match[k + 1]
            age = _age(tokens, match, k + 2, close)
            if age is None:
                continue
            stop = match.get(close + 1, close + 1) if jslex.is_punct(tokens[close + 1], "{") \
                else events.statement_end(tokens, match, close + 1) - 1
            back = next((j for j in range(close + 1, min(stop + 1, end)) if tokens[j].value in ("return", "throw")), None)
            if back is None:
                continue
            nothing = tokens[back].value == "throw" or jslex.is_punct(tokens[back + 1], ";", "}") \
                or tokens[back + 1].value in ("null", "undefined", "false") or tokens[back + 1].line > tokens[back].line
            if age == "expired" and not self.removes(rel, tokens, start, stop) \
                    or age == "fresh" and not nothing and not self.removes(rel, tokens, start, end):
                return tokens[k].line
        return None

    def removes(self, rel, tokens, a, b):
        """True when the code in tokens[a:b], or a project function it calls, takes something out of the storage."""
        for k in range(a, min(b, len(tokens) - 1)):
            if tokens[k].value in ("removeItem", "setItem") or tokens[k].value == "delete" \
                    and tokens[k + 1].value in AREAS or tokens[k].value == "clear" and tokens[k - 2].value in AREAS:
                return True
        for name, chain, k in events.js_call_sites(tokens, a, b):
            for other, language, (x, y) in events.resolve(self.ctx, rel, name, chain, k, guess=False):
                if language == "js" and any(token.value == "removeItem" for token in self.ctx.tokens(other)[x:y]):
                    return True
        return False


def _of(texts):
    """Removed for the texts a key may be: everything when there is none, since the key is then not known."""
    if not texts:
        return _all()
    found = Removed()
    for text in texts:
        if ANY in text:
            found.patterns.append(re.compile("^%s$" % ".+".join(re.escape(part) for part in text.split(ANY)), re.S))
        else:
            found.exact.add(text)
    return found


def _is_now(tokens, k):
    return (tokens[k].value == "Date" and k + 2 < len(tokens) and tokens[k + 2].value == "now") or (
        tokens[k].value == "Date" and tokens[k - 1].value == "new" and jslex.is_punct(tokens[k + 1], "(")
        and jslex.is_punct(tokens[k + 2], ")")) or (tokens[k].kind == "name" and tokens[k].value in ("now", "NOW"))


def _sign(tokens, match, a, b, depth=0):
    """+1 when the current time adds to the number tokens[a:b] gives, -1 when it is taken from it, else 0."""
    for k in range(a, b):
        if _is_now(tokens, k):
            first = k - 1 if tokens[k - 1].value == "new" else k
            return -1 if first > a and jslex.is_punct(tokens[first - 1], "-") else 1
        if tokens[k].kind == "name" and b - a == 1 and depth == 0:
            for j in range(k - 1, 1, -1):       # const age = Date.now() - saved.at
                if tokens[j].value == tokens[k].value and tokens[j - 1].value in ("const", "let") \
                        and jslex.is_punct(tokens[j + 1], "="):
                    return _sign(tokens, match, j + 2, events.statement_end(tokens, match, j + 2), 1)
    return 0


def _age(tokens, match, a, b):
    """"expired" when a condition holds for a stored time too long ago (Date.now() - saved.at > HOUR, saved.expiresAt <
    now, isExpired(saved)), "fresh" when it holds for one that is not, else None. A stored time ahead of the clock
    (now < saved.at) reads as fresh: that is a clock set back, not an expiry."""
    k = a
    while k < b:
        if tokens[k].kind == "name" and {"expired", "stale"} & set(events.words(tokens[k].value)):
            return "fresh" if k and jslex.is_punct(tokens[k - 1], "!") else "expired"
        if jslex.is_punct(tokens[k], ">", ">=", "<", "<="):
            left, right = k, k + 1
            while left > a and not jslex.is_punct(tokens[left - 1], "&&", "||"):
                left -= 1
            while right < b and not jslex.is_punct(tokens[right], "&&", "||"):
                right += 1
            above, below = ((left, k), (k + 1, right)) if tokens[k].value[0] == ">" else ((k + 1, right), (left, k))
            weight = _sign(tokens, match, *above) - _sign(tokens, match, *below)
            if weight:
                return "expired" if weight > 0 else "fresh"
        k += 1
    return None
