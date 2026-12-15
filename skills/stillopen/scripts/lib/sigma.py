"""Sigma detection rules: validate one, compile its detection, match events.

An event is a dict of field values plus `_raw`, the record's text, which keyword
searches read. Strings match case-insensitively with `*` and `?` wildcards; numbers
and booleans compare as their text; an event field holding a list matches when any
item does. See docs/hunt.md for the supported subset; everything else raises
RuleError with the reason, so a rule never half-works.
"""
import ipaddress
import re

from lib.fieldpath import MISSING, dig

LEVELS = ("informational", "low", "medium", "high", "critical")
DEFAULT_LEVEL = "medium"
SKIPPED_STATUSES = ("deprecated", "unsupported")
MODIFIERS = ("contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "expand", "exists",
             "cased", "gt", "gte", "lt", "lte")
_NUMERIC = ("gt", "gte", "lt", "lte")
_PLACEHOLDER = re.compile(r"^%([A-Za-z0-9_.-]+)%$")
_WORDS = ("and", "or", "not", "of", "them")


class RuleError(ValueError):
    """The rule uses something this engine does not support, or is malformed."""


class _Nothing:
    """The value of an optional placeholder left unset (hunt_rules): its selection matches no event."""

    def __repr__(self):
        return "<nothing>"


NOTHING = _Nothing()


class MissingPlaceholder(RuleError):
    def __init__(self, names):
        self.names = sorted(set(names))
        super().__init__("needs %s" % ", ".join(self.names))


def lookup(event, field):
    if field in event:
        return event[field]
    return dig(event, field)


def text_of(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _address(text):
    """An address from 198.51.100.7, ::ffff:198.51.100.7, 198.51.100.7:443 or [2001:db8::1]:443."""
    text = text.strip()
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1:
        text = text.split(":")[0]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def level_of(doc):
    level = doc.get("level", DEFAULT_LEVEL)
    if level not in LEVELS:
        raise RuleError("unknown level %r" % (level,))
    return level


def check_detection_rule(doc):
    """Raise RuleError when a detection rule is malformed."""
    if not isinstance(doc, dict):
        raise RuleError("a rule must be a mapping")
    if not isinstance(doc.get("title"), str) or not doc["title"].strip():
        raise RuleError("a rule needs a title")
    logsource = doc.get("logsource")
    if not isinstance(logsource, dict) or not any(isinstance(logsource.get(k), str)
                                                  for k in ("category", "product", "service")):
        raise RuleError("a rule needs a logsource with a category, product or service")
    detection = doc.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("a rule needs a detection section")
    if "timeframe" in detection:
        raise RuleError("unsupported: timeframe (use a correlation rule)")
    if isinstance(detection.get("condition"), list):
        raise RuleError("unsupported: a condition written as a list")
    if not isinstance(detection.get("condition"), str):
        raise RuleError("the detection needs a condition")
    level_of(doc)


STAR, ONE = "*wildcard*", "?wildcard?"
REGEX_LIMIT = 8192


def _wild_tokens(value, cased):
    """A wildcard value as characters, STAR and ONE. Backslash escapes *, ? and itself.
    Without `cased` each character is case-folded, as the text it is compared with is: a
    fold can give two characters (the German sharp s gives ss), and each is its own token."""
    out = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\" and value[index + 1:index + 2] in ("*", "?", "\\"):
            char = value[index + 1]
            out.extend([char] if cased else list(char.casefold()))
            index += 2
            continue
        if char == "*":
            out.append(STAR)
        elif char == "?":
            out.append(ONE)
        else:
            out.extend([char] if cased else list(char.casefold()))
        index += 1
    return out


def glob(tokens, text):
    """Wildcard match in at most len(tokens) * len(text) steps, so no value can make it hang."""
    p = t = 0
    star, mark = -1, 0
    while t < len(text):
        if p < len(tokens) and tokens[p] is not STAR and (tokens[p] is ONE or tokens[p] == text[t]):
            p += 1
            t += 1
        elif p < len(tokens) and tokens[p] is STAR:
            star, mark = p, t
            p += 1
        elif star >= 0:
            p, mark = star + 1, mark + 1
            t = mark
        else:
            return False
    while p < len(tokens) and tokens[p] is STAR:
        p += 1
    return p == len(tokens)


def _string_matcher(value, mods, lowered=False):
    """A text test. Without `cased`, case is ignored by case-folding both sides. With
    `lowered`, such a test takes text already folded (the per-event cache's), and says so in
    its `lowered` attribute."""
    cased = "cased" in mods
    direct = cased or lowered
    tokens = _wild_tokens(value, cased)
    if "contains" in mods:
        tokens = [STAR] + tokens + [STAR]
    elif "startswith" in mods:
        tokens = tokens + [STAR]
    elif "endswith" in mods:
        tokens = [STAR] + tokens
    lead = bool(tokens) and tokens[0] is STAR
    trail = len(tokens) > 1 and tokens[-1] is STAR
    middle = tokens[1 if lead else 0:len(tokens) - 1 if trail else len(tokens)]
    if not any(token is STAR or token is ONE for token in middle):
        needle = "".join(middle)
        if lead and trail:
            test = (lambda text: needle in text) if direct else (lambda text: needle in text.casefold())
        elif trail:
            test = (lambda text: text.startswith(needle)) if direct else (
                lambda text: text.casefold().startswith(needle))
        elif lead:
            test = (lambda text: text.endswith(needle)) if direct else (lambda text: text.casefold().endswith(needle))
        else:
            test = (lambda text: text == needle) if direct else (lambda text: text.casefold() == needle)
    else:
        test = (lambda text: glob(tokens, text)) if direct else (lambda text: glob(tokens, text.casefold()))
    test.lowered = lowered and not cased
    return test


def _value_matcher(value, mods, field, lowered=False):
    test = _value_test(value, mods, field, lowered)
    if not hasattr(test, "lowered"):
        test.lowered = False
    return test


def _value_test(value, mods, field, lowered):
    if any(mod in mods for mod in _NUMERIC):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise RuleError("%s: %s needs a number" % (field, "|".join(mods)))
        limit = float(value)
        compare = {"gt": lambda x: x > limit, "gte": lambda x: x >= limit,
                   "lt": lambda x: x < limit, "lte": lambda x: x <= limit}[[m for m in mods if m in _NUMERIC][0]]

        def numeric(text):
            try:
                return compare(float(text))
            except ValueError:
                return False
        return numeric
    if "cidr" in mods:
        return _cidr_matcher(value, field)
    if "re" in mods:
        if not isinstance(value, str):
            raise RuleError("%s: re needs text" % field)
        flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
        try:
            regex = re.compile(value, flags)
        except re.error as exc:
            raise RuleError("%s: bad regular expression (%s)" % (field, exc))
        return lambda text: regex.search(text[:REGEX_LIMIT]) is not None
    if isinstance(value, (dict, list)):
        raise RuleError("%s: a value cannot be a nested list or mapping" % field)
    return _string_matcher(text_of(value), mods, lowered)


def _cidr_matcher(value, field):
    try:
        network = ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        raise RuleError("%s: %r is not an address range" % (field, value))

    def inside(text):
        address = _address(text)
        if address is not None and address.version != network.version and getattr(address, "ipv4_mapped", None):
            address = address.ipv4_mapped
        return address is not None and address.version == network.version and address in network
    return inside


def _is_network(value):
    """True for a placeholder value written as an address range, such as 198.51.100.0/24."""
    if not isinstance(value, str) or "/" not in value:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return True


def _expand(values, field, placeholders, used):
    out = []
    missing = []
    for value in values:
        match = _PLACEHOLDER.match(value) if isinstance(value, str) else None
        if not match:
            raise RuleError("%s: expand needs a value written as %%name%%" % field)
        name = match.group(1)
        used.add(name)
        if placeholders.get(name) is NOTHING:
            continue
        if name not in placeholders or placeholders[name] in (None, [], ""):
            missing.append(name)
            continue
        found = placeholders[name]
        out += list(found) if isinstance(found, (list, tuple)) else [found]
    if missing:
        raise MissingPlaceholder(missing)
    return out


def _field_matcher(key, raw_values, placeholders, fields, used):
    parts = key.split("|")
    field, mods = parts[0], parts[1:]
    if not field:
        raise RuleError("unsupported: a key with no field name (%s)" % key)
    for mod in mods:
        if mod not in MODIFIERS:
            raise RuleError("unsupported modifier %s" % mod)
    for flag in ("i", "m", "s"):
        if flag in mods and "re" not in mods:
            raise RuleError("%s: %s only goes with re" % (field, flag))
    fields.add(field)
    values = raw_values if isinstance(raw_values, list) else [raw_values]
    if not values:
        raise RuleError("%s: an empty list of values" % field)
    if "exists" in mods:
        if len(values) != 1 or not isinstance(values[0], bool):
            raise RuleError("%s: exists needs true or false" % field)
        want = values[0]
        # Presence only: the Sigma modifiers appendix says exists "only verifies the presence of a field, not its
        # value, be it empty or null".
        return lambda event: (lookup(event, field) is not MISSING) == want
    if "expand" in mods:
        values = _expand(values, field, placeholders, used)
        if not values:
            return lambda event: False   # only optional placeholders left unset: nothing to match
        rest = [mod for mod in mods if mod != "expand"]
        matchers = []
        for value in values:
            if not rest and _is_network(value):
                matchers.append(_cidr_matcher(value, field))
            else:
                matchers.append(_value_matcher(value, rest, field, lowered=True))
        nulls = False
    else:
        nulls = any(value is None for value in values)
        matchers = [_value_matcher(value, mods, field, lowered=True) for value in values if value is not None]
    every = "all" in mods
    tests = [(m, getattr(m, "lowered", False)) for m in matchers]

    def match(event):
        found = texts(event, field)
        if found is ABSENT:
            return nulls and not every
        empty, originals, lowered = found
        if empty and nulls and not every:
            return True
        if every:
            for m, low in tests:
                for text in (lowered if low else originals):
                    if m(text):
                        break
                else:
                    return False
            return True
        for m, low in tests:
            for text in (lowered if low else originals):
                if m(text):
                    return True
        return False
    return match


class _Key:
    """A dict key no log record can hold: records only have text keys."""

    def __init__(self, name):
        self.name = name

    def __repr__(self):
        return "<%s>" % self.name


ABSENT = ("absent",)
CACHE = _Key("sigma texts cache")
_RAW_KEY = _Key("raw text")


def texts(event, field):
    """ABSENT when the field is missing, null or an empty list; else (is the value "", its
    texts, those texts case-folded). Kept in the event's CACHE dict when it has one, so each
    field is read and folded once per event however many rules test it. CACHE is not text,
    so no log record can supply a cache of its own."""
    cache = event.get(CACHE)
    if cache is not None:
        found = cache.get(field)
        if found is not None:
            return found
    got = lookup(event, field)
    if got is MISSING or got is None or got == []:
        found = ABSENT
    else:
        originals = [text_of(item) for item in (got if isinstance(got, list) else [got])
                     if not isinstance(item, (dict, list)) and item is not None]
        found = (got == "", originals, [text.casefold() for text in originals])
    if cache is not None:
        cache[field] = found
    return found


def _raw_lower(event):
    cache = event.get(CACHE)
    if cache is not None:
        found = cache.get(_RAW_KEY)
        if found is not None:
            return found
    found = event.get("_raw", "").casefold()
    if cache is not None:
        cache[_RAW_KEY] = found
    return found


def _keyword_matcher(words):
    matchers = []
    for word in words:
        if isinstance(word, (dict, list)) or word is None:
            raise RuleError("keywords must be plain values")
        matchers.append(_string_matcher(text_of(word), ("contains",), lowered=True))

    def keyword(event):
        raw = _raw_lower(event)
        for m in matchers:
            if m(raw):
                return True
        return False
    return keyword


def all_of(tests):
    """A test that holds when every one of `tests` holds, without a generator per call."""
    if len(tests) == 1:
        return tests[0]
    if len(tests) == 2:
        first, second = tests
        return lambda event: first(event) and second(event)

    def every(event):
        for test in tests:
            if not test(event):
                return False
        return True
    return every


def any_of(tests):
    """A test that holds when any one of `tests` holds, without a generator per call."""
    if len(tests) == 1:
        return tests[0]
    if len(tests) == 2:
        first, second = tests
        return lambda event: first(event) or second(event)

    def some(event):
        for test in tests:
            if test(event):
                return True
        return False
    return some


def _selection(name, body, placeholders, fields, used, keywords):
    if isinstance(body, dict):
        if not body:
            raise RuleError("%s is empty" % name)
        checks, missing = [], []
        for key, value in body.items():
            try:
                checks.append(_field_matcher(key, value, placeholders, fields, used))
            except MissingPlaceholder as exc:
                missing += exc.names
        if missing:
            raise MissingPlaceholder(missing)
        return all_of(checks)
    if isinstance(body, list) and body and all(isinstance(item, dict) for item in body):
        return any_of([_selection(name, item, placeholders, fields, used, keywords) for item in body])
    if isinstance(body, list) and body and not any(isinstance(item, (dict, list)) for item in body):
        keywords.append(name)
        return _keyword_matcher(body)
    if isinstance(body, (str, int)) and not isinstance(body, bool):
        keywords.append(name)
        return _keyword_matcher([body])
    raise RuleError("%s must be a mapping, a list of mappings or a list of keywords" % name)


def _tokens(text):
    return re.findall(r"\(|\)|[^\s()]+", text)


def _names_for(pattern, names):
    if pattern.lower() == "them":
        found = [name for name in names if not name.startswith("_")]
    else:
        regex = re.compile("^" + ".*".join(re.escape(part) for part in pattern.split("*")) + "$")
        found = [name for name in names if regex.match(name)]
    if not found:
        raise RuleError("condition: %s matches no search identifier" % pattern)
    return found


def parse_condition(text, names):
    """A condition string as a nested tuple tree over the given search identifiers."""
    tokens = _tokens(text)
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def take():
        token = peek()
        if token is None:
            raise RuleError("condition ends too early: %s" % text)
        pos[0] += 1
        return token

    def or_expr():
        node = and_expr()
        while (peek() or "").lower() == "or":
            take()
            node = ("or", node, and_expr())
        return node

    def and_expr():
        node = not_expr()
        while (peek() or "").lower() == "and":
            take()
            node = ("and", node, not_expr())
        return node

    def not_expr():
        if (peek() or "").lower() == "not":
            take()
            return ("not", not_expr())
        return atom()

    def atom():
        token = take()
        if token == "(":
            node = or_expr()
            if take() != ")":
                raise RuleError("condition: missing )")
            return node
        if token.lower() in ("1", "any", "all") and (peek() or "").lower() == "of":
            take()
            members = _names_for(take(), names)
            return ("all" if token.lower() == "all" else "any", members)
        if token.lower() in _WORDS or token == ")" or token[0].isdigit():
            raise RuleError("condition: unexpected %s" % token)
        if token not in names:
            raise RuleError("condition: unknown search identifier %s" % token)
        return ("id", token)

    if not tokens:
        raise RuleError("the condition is empty")
    tree = or_expr()
    if peek() is not None:
        raise RuleError("condition: unexpected %s" % peek())
    return tree


def _evaluate(node, selections):
    kind = node[0]
    if kind == "id":
        check = selections[node[1]]
        return check
    if kind == "not":
        inner = _evaluate(node[1], selections)
        return lambda event: not inner(event)
    if kind in ("and", "or"):
        left, right = _evaluate(node[1], selections), _evaluate(node[2], selections)
        if kind == "and":
            return lambda event: left(event) and right(event)
        return lambda event: left(event) or right(event)
    members = [selections[name] for name in node[1]]
    return all_of(members) if kind == "all" else any_of(members)


class Compiled:
    """A compiled detection: `match(event)`, plus the fields and placeholders it uses, and
    `pin`: (field, case-folded values) when no event can match unless that field holds one
    of the values, else None. The hunt indexes rules by it; it never decides a match."""

    def __init__(self, match, fields, placeholders, keywords, pin=None):
        self.match = match
        self.fields = tuple(sorted(fields))
        self.placeholders = tuple(sorted(placeholders))
        self.keywords = tuple(keywords)
        self.pin = pin


def _plain(value):
    """The case-folded text a plain test compares equal to, or None when the value is not a
    plain one (null, a list or mapping, a wildcard or a backslash escape). Folded as the
    matcher folds it, so the index and the match always agree."""
    if value is None or isinstance(value, (dict, list)):
        return None
    text = text_of(value)
    if "*" in text or "?" in text or "\\" in text:
        return None
    return text.casefold()


def _selection_pins(body):
    """{field: values} a selection needs: every field it tests, with no modifier but cased,
    against plain values only. A list of mappings needs what all its options need."""
    if isinstance(body, dict):
        out = {}
        for key, raw in body.items():
            parts = key.split("|")
            field, mods = parts[0], parts[1:]
            values = raw if isinstance(raw, list) else [raw]
            plain = [_plain(value) for value in values]
            if field and values and all(mod == "cased" for mod in mods) and None not in plain:
                out[field] = frozenset(plain)
        return out
    if isinstance(body, list) and body and all(isinstance(item, dict) for item in body):
        return _any_pins([_selection_pins(item) for item in body])
    return {}


def _all_pins(parts):
    """What every part needs. A field two parts both pin keeps the smaller set: each is
    needed, and a list-valued field can satisfy both with different items."""
    out = {}
    for pins in parts:
        for field, values in pins.items():
            if field not in out or len(values) < len(out[field]):
                out[field] = values
    return out


def _any_pins(parts):
    """What any one part needs: the fields every part pins, with all their values."""
    out = dict(parts[0]) if parts else {}
    for pins in parts[1:]:
        out = {field: values | pins[field] for field, values in out.items() if field in pins}
    return out


def _tree_pins(node, selections):
    kind = node[0]
    if kind == "id":
        return selections[node[1]]
    if kind == "not":
        return {}
    if kind == "and":
        return _all_pins([_tree_pins(node[1], selections), _tree_pins(node[2], selections)])
    if kind == "or":
        return _any_pins([_tree_pins(node[1], selections), _tree_pins(node[2], selections)])
    members = [selections[name] for name in node[1]]
    return _all_pins(members) if kind == "all" else _any_pins(members)


def pin_of(detection, tree):
    """The pin with the fewest values (then the first field by name), or None."""
    names = [name for name in detection if name != "condition"]
    pins = _tree_pins(tree, {name: _selection_pins(detection[name]) for name in names})
    if not pins:
        return None
    field = min(pins, key=lambda name: (len(pins[name]), name))
    return field, pins[field]


def compile_detection(detection, placeholders=None):
    """Compile a detection section. Raises RuleError or MissingPlaceholder."""
    placeholders = placeholders or {}
    names = [name for name in detection if name != "condition"]
    fields, used, keywords = set(), set(), []
    selections = {}
    missing = []
    for name in names:
        try:
            selections[name] = _selection(name, detection[name], placeholders, fields, used, keywords)
        except MissingPlaceholder as exc:
            missing += exc.names
    tree = parse_condition(detection["condition"], names)
    if missing:
        raise MissingPlaceholder(missing)
    return Compiled(_evaluate(tree, selections), fields, used, keywords, pin_of(detection, tree))


def compile_rule(doc, placeholders=None):
    check_detection_rule(doc)
    return compile_detection(doc["detection"], placeholders)
