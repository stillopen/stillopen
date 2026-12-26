"""A comment- and string-aware tokenizer for JavaScript and TypeScript.

Comments are dropped. String and template-literal text becomes "str" tokens, and
`${...}` expressions inside templates are tokenized as code. A pattern that appears
only in a comment or a string therefore never looks like code to a check.

Token kinds: name, num, str, regex, punct. Lines are 1-based.
An apostrophe inside a word (Don't, it's in JSX text) is skipped: in code, no string can
follow a plain name with nothing between them.
Known limits: another quote inside JSX text (`<p>'quoted'</p>`) opens a string that ends at
the end of that line; `/` after `}` is read as the start of a regular expression, and `/`
after the `)` of an if or while condition as a division.
"""
import collections

Token = collections.namedtuple("Token", "kind value line")

OPEN = frozenset(("(", "[", "{"))
CLOSE = frozenset((")", "]", "}"))
_PUNCTS = sorted(
    (
        ">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=",
        "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=",
        "*=", "/=", "%=", "&=", "|=", "^=", "**", "<<", ">>",
    ),
    key=len,
    reverse=True,
)
_REGEX_AFTER_WORDS = frozenset((
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw",
    "case", "do", "else", "await", "yield",
))
# Words a string may follow with no space between (return'x', import a from'x', in minified code).
_STRING_AFTER_WORDS = _REGEX_AFTER_WORDS | frozenset(("from", "import", "export"))


# After this many slashes on one line that open no regular expression, the rest of its slashes are divisions: each such
# try reads to the line's end, so without a limit one long line of them takes minutes.
_UNCLOSED = 50


def _id_start(ch):
    return ch.isalpha() or ch in "_$" or ord(ch) > 127


def _id_char(ch):
    return ch.isalnum() or ch in "_$" or ord(ch) > 127


def tokenize(src):
    src = src.replace("\r\n", "\n").replace("\r", "\n")
    tokens = []
    n = len(src)
    i = 0
    line = 1
    depth = 0
    templates = []
    failed = [0, 0]     # [line, how many regular expressions begun on it never closed]
    if src.startswith("#!"):
        end = src.find("\n")
        i = n if end < 0 else end

    def regex_allowed():
        if not tokens:
            return True
        last = tokens[-1]
        if last.kind == "punct":
            return last.value not in (")", "]")
        if last.kind == "name":
            return last.value in _REGEX_AFTER_WORDS
        return False

    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch.isspace() or ch == "\ufeff":
            i += 1
            continue
        if src.startswith("//", i):
            end = src.find("\n", i)
            i = n if end < 0 else end
            continue
        if src.startswith("/*", i):
            end = src.find("*/", i + 2)
            end = n if end < 0 else end + 2
            line += src.count("\n", i, end)
            i = end
            continue
        if ch == "'" and tokens and tokens[-1].kind == "name" and _id_char(src[i - 1]) \
                and tokens[-1].value not in _STRING_AFTER_WORDS and i + 1 < n and _id_char(src[i + 1]):
            i += 1      # an apostrophe in JSX text (Don't, it's): no string can follow a plain name in code
            continue
        if ch in "'\"":
            start, j, buf = line, i + 1, []
            while j < n and src[j] != ch and src[j] != "\n":
                if src[j] == "\\" and j + 1 < n:
                    if src[j + 1] == "\n":
                        line += 1
                    buf.append(src[j:j + 2])
                    j += 2
                    continue
                buf.append(src[j])
                j += 1
            tokens.append(Token("str", "".join(buf), start))
            i = j + 1 if j < n and src[j] == ch else j
            continue
        if ch == "`" or (ch == "}" and templates and templates[-1] == depth):
            if ch == "}":
                templates.pop()
            start, j, buf = line, i + 1, []
            while j < n:
                c = src[j]
                if c == "\\" and j + 1 < n:
                    if src[j + 1] == "\n":
                        line += 1
                    buf.append(src[j:j + 2])
                    j += 2
                    continue
                if c == "`":
                    j += 1
                    break
                if src.startswith("${", j):
                    templates.append(depth)
                    j += 2
                    break
                if c == "\n":
                    line += 1
                buf.append(c)
                j += 1
            tokens.append(Token("str", "".join(buf), start))
            i = j
            continue
        if ch == "/" and (failed[0] != line or failed[1] < _UNCLOSED) and regex_allowed():
            j, buf, in_class, closed = i + 1, [], False, False
            while j < n and src[j] != "\n":
                c = src[j]
                if c == "\\" and j + 1 < n:
                    buf.append(src[j:j + 2])
                    j += 2
                    continue
                if c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    closed = True
                    break
                buf.append(c)
                j += 1
            if closed and buf:
                j += 1
                while j < n and _id_char(src[j]):
                    j += 1
                tokens.append(Token("regex", "".join(buf), line))
                i = j
                continue
            failed = [line, failed[1] + 1 if failed[0] == line else 1]
        if ch.isdigit() or (ch == "." and i + 1 < n and src[i + 1].isdigit()):
            j = i + 1
            while j < n and (_id_char(src[j]) or src[j] == "."):
                j += 1
            tokens.append(Token("num", src[i:j], line))
            i = j
            continue
        if _id_start(ch):
            j = i + 1
            while j < n and _id_char(src[j]):
                j += 1
            tokens.append(Token("name", src[i:j], line))
            i = j
            continue
        for punct in _PUNCTS:
            if src.startswith(punct, i):
                tokens.append(Token("punct", punct, line))
                i += len(punct)
                break
        else:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            tokens.append(Token("punct", ch, line))
            i += 1
    return tokens


def is_punct(token, *values):
    return token is not None and token.kind == "punct" and token.value in values


# How far a bracket's end is looked for step by step before the file's whole bracket map is used (pairs).
_NEAR = 200
_PAIRS = collections.OrderedDict()
_PAIRS_KEPT = 64


def pairs(tokens):
    """{index of an opening bracket: index of its closer} and the reverse, in one pass. The maps of the last token
    lists are kept, each with its list, which stays alive while it is kept, so no other list can take its id. A map is
    shared: its callers only read it."""
    kept = _PAIRS.get(id(tokens))
    if kept is not None and kept[0] is tokens:
        _PAIRS.move_to_end(id(tokens))
        return kept[1]
    found, stack = {}, []
    for i, token in enumerate(tokens):
        if token.kind != "punct":
            continue
        if token.value in OPEN:
            stack.append(i)
        elif token.value in CLOSE and stack:
            j = stack.pop()
            found[j], found[i] = i, j
    _PAIRS[id(tokens)] = (tokens, found)
    if len(_PAIRS) > _PAIRS_KEPT:
        _PAIRS.popitem(last=False)
    return found


def matching(tokens, index):
    """Index of the bracket that closes tokens[index], or the last index if unbalanced."""
    level = 0
    for j in range(index, len(tokens)):
        if j - index == _NEAR and is_punct(tokens[index], *OPEN):
            return pairs(tokens).get(index, len(tokens) - 1)
        token = tokens[j]
        if token.kind != "punct":
            continue
        if token.value in OPEN:
            level += 1
        elif token.value in CLOSE:
            level -= 1
            if level == 0:
                return j
    return len(tokens) - 1


_TYPE_PUNCTS = frozenset((",", ".", "|", "&", "=>", "<", ">", ">>", ">>>", "(", ")", "[", "]", "{", "}", ":", ";",
                          "?"))
_TYPE_INSIDE = frozenset((":", ";", "?"))       # only inside a (...), [...] or {...}, or ? : after extends
_TYPE_DEPTH = 20        # no type nests deeper; a line of a < b < c ... is no type
_TYPE_BEFORE = frozenset(("(", ",", "=", ":", "?", "=>", "[", "{", "|", "&", "<"))
_TYPE_AFTER = frozenset(("(", ",", ")", "]", "}", ";", ".", "?.", "=", "=>", "|", "&", "||", "&&", "??", ":", "?",
                         ">", ">>", ">>>", "==", "===", "!=", "!=="))
_NOT_TYPE_WORDS = frozenset(("if", "else", "for", "while", "do", "return", "switch", "case", "try", "catch",
                             "finally", "throw", "class", "let", "var", "const", "export", "import", "function",
                             "await", "yield", "delete", "instanceof", "new"))


def type_arguments_end(tokens, index, end=None, annotation=False, parameters=False):
    """The index just past the TypeScript type argument (or parameter) list whose '<' is at tokens[index]:
    f<A, B>(...), Map<K, V> in an annotation, <T,>(x) => ...; else None. Only what can be nothing but a type counts:
    a '<' after a name or where a value starts; inside, names, strings, numbers and type punctuation, brackets
    balanced, ':' ';' '?' only inside a bracket (or '?' ':' after extends); then '(' or a token no value starts with
    ('[' and '{' too in an annotation, Map<K, V>[]). Anything else may be a comparison (a < b, c > d) or a
    statement and gives None, so a caller that splits on commas keeps two parts, never one that hides the second.
    With parameters, where a declaration's type parameters stand (function f<T>(, a method's), a parameter's
    default counts too: <TItem, TMeta = unknown>."""
    end = len(tokens) if end is None else min(end, len(tokens))
    if index >= end or not is_punct(tokens[index], "<"):
        return None
    before = tokens[index - 1] if index else None
    if before is not None and not (before.kind == "name" or is_punct(before, *_TYPE_BEFORE)):
        return None
    depth, brackets, extends = 0, [], False
    for k in range(index, min(end, index + 200)):
        token = tokens[k]
        if token.kind == "name":
            if token.value in _NOT_TYPE_WORDS:
                return None
            extends = extends or token.value == "extends"
            continue
        if token.kind in ("str", "num"):
            continue
        if parameters and is_punct(token, "=") and depth == 1 and not brackets and k > index \
                and (tokens[k - 1].kind == "name" or is_punct(tokens[k - 1], ">", "]", ")", "}")):
            continue        # a type parameter's default: <TItem, TMeta = unknown>
        if token.kind != "punct" or token.value not in _TYPE_PUNCTS:
            return None
        value = token.value
        if value in OPEN:
            brackets.append(value)
        elif value in CLOSE:
            if not brackets or "([{"[")]}".index(value)] != brackets.pop():
                return None
        elif value in _TYPE_INSIDE and not brackets and not (value != ";" and extends):
            return None
        elif value == "<":
            depth += 1
            if depth > _TYPE_DEPTH:
                return None
        elif value in (">", ">>", ">>>"):
            depth -= len(value)
            if depth < 0 or (depth == 0 and brackets):
                return None
            if depth == 0:
                after = tokens[k + 1] if k + 1 < len(tokens) else None
                if after is None or is_punct(after, *_TYPE_AFTER) or (annotation and is_punct(after, "[", "{")):
                    return k + 1
                return None
    return None


def scan_to_comma(tokens, start, end, types=False):
    """First top-level ',' or unmatched closer in tokens[start:end], else end. With types, a TypeScript type
    argument list (type_arguments_end) is stepped over whole: its commas are no argument's end."""
    level = 0
    k = start - 1
    while k + 1 < end:
        k += 1
        token = tokens[k]
        if token.kind != "punct":
            continue
        if types and token.value == "<":
            skipped = type_arguments_end(tokens, k, end)
            if skipped is not None:
                k = skipped - 1
                continue
        if token.value in OPEN:
            if k - start >= _NEAR:
                close = pairs(tokens).get(k)
                if close is not None and close < end:
                    k = close       # the bracket's inside holds no comma of this level
                    continue
            level += 1
        elif token.value in CLOSE:
            if level == 0:
                return k
            level -= 1
        elif token.value == "," and level == 0:
            return k
    return end


def split_args(tokens, open_index, types=False):
    """Top-level argument ranges (start, stop) of the call whose '(' is at open_index (types: see scan_to_comma)."""
    close = matching(tokens, open_index)
    args = []
    start = open_index + 1
    while start < close:
        stop = scan_to_comma(tokens, start, close, types)
        args.append((start, stop))
        start = stop + 1
    return args


def object_entries(tokens, start, end):
    """Top-level keys of an object literal at tokens[start:end] -> (value_start, value_stop).

    Returns None when the range is not an object literal. Shorthand keys map to
    their own token. Spreads and methods are skipped.
    """
    if start >= end or not is_punct(tokens[start], "{"):
        return None
    close = matching(tokens, start)
    entries = {}
    k = start + 1
    while k < close:
        stop = scan_to_comma(tokens, k, close)
        token = tokens[k]
        if token.kind in ("name", "str", "num"):
            if k + 1 < stop and is_punct(tokens[k + 1], ":"):
                entries.setdefault(token.value, (k + 2, stop))
            elif k + 1 == stop and token.kind == "name":
                entries.setdefault(token.value, (k, k + 1))
        k = stop + 1
    return entries


def destructured(tokens, open_index):
    """(source_key, local_name) pairs for an object pattern whose '{' is at open_index."""
    close = matching(tokens, open_index)
    pairs = []
    k = open_index + 1
    while k < close:
        stop = scan_to_comma(tokens, k, close)
        part = tokens[k:stop]
        if part and is_punct(part[0], "..."):
            if len(part) > 1 and part[1].kind == "name":
                pairs.append(("...", part[1].value))
        elif part and part[0].kind in ("name", "str"):
            if len(part) >= 3 and is_punct(part[1], ":") and part[2].kind == "name":
                pairs.append((part[0].value, part[2].value))
            elif part[0].kind == "name":
                pairs.append((part[0].value, part[0].value))
        k = stop + 1
    return pairs


def _callee_end(tokens, paren):
    """Index of the last callee token before '(' at paren, skipping <TypeArgs>."""
    j = paren - 1
    if j < 0 or not is_punct(tokens[j], ">", ">>"):
        return j
    level = 0
    while j >= 0:
        token = tokens[j]
        if token.kind == "punct":
            if token.value == ">":
                level += 1
            elif token.value == ">>":
                level += 2
            elif token.value == "<":
                level -= 1
            elif token.value in ("(", ")", ";", "{", "}", "=>"):
                return paren - 1
        if level == 0:
            return j - 1
        j -= 1
    return paren - 1


def find_member_calls(tokens, chain):
    """Indexes of '(' for calls whose callee ends with the dotted chain.

    ("checkout", "sessions", "create") matches stripe.checkout.sessions.create(...)
    and also a call with TypeScript type arguments. Function declarations are skipped.
    """
    width = 2 * len(chain) - 1
    found = []
    for i, token in enumerate(tokens):
        if not is_punct(token, "("):
            continue
        end = _callee_end(tokens, i)
        begin = end - width + 1
        if begin < 0:
            continue
        ok = True
        for m, part in enumerate(chain):
            name = tokens[begin + 2 * m]
            if name.kind != "name" or name.value != part:
                ok = False
                break
            if m + 1 < len(chain) and not is_punct(tokens[begin + 2 * m + 1], ".", "?."):
                ok = False
                break
        if not ok:
            continue
        before = tokens[begin - 1] if begin > 0 else None
        if before is not None and before.kind == "name" and before.value == "function":
            continue
        found.append(i)
    return found


def called_names(tokens):
    """(name, line) for every call, using the last name before '(' (methods too)."""
    calls = []
    for i, token in enumerate(tokens):
        if not is_punct(token, "("):
            continue
        end = _callee_end(tokens, i)
        if end < 0 or tokens[end].kind != "name":
            continue
        before = tokens[end - 1] if end > 0 else None
        if before is not None and before.kind == "name" and before.value == "function":
            continue
        close = matching(tokens, i)
        after = tokens[close + 1] if close + 1 < len(tokens) else None
        if is_punct(after, "{"):
            continue
        calls.append((tokens[end].value, tokens[end].line))
    return calls


def has_directive(tokens, text):
    """True when a leading directive string (such as "use client") is present."""
    k = 0
    while k < len(tokens) and tokens[k].kind == "str":
        if tokens[k].value == text:
            return True
        k += 1
        if k < len(tokens) and is_punct(tokens[k], ";"):
            k += 1
    return False


def imports_from(tokens, module):
    """Local name -> imported name for ES imports and require() of one module.

    Default imports map to "default", namespaces and whole-module requires to "*".
    """
    names = {}
    for i, token in enumerate(tokens):
        if token.kind != "name":
            continue
        if token.value == "import":
            k = i + 1
            while k < len(tokens) and not (tokens[k].kind == "name" and tokens[k].value == "from") \
                    and not is_punct(tokens[k], ";"):
                k += 1
            if k + 1 < len(tokens) and tokens[k].value == "from" and tokens[k + 1].kind == "str" \
                    and tokens[k + 1].value == module:
                _bindings(tokens, i + 1, k, names)
        elif token.value == "require" and i + 2 < len(tokens) and is_punct(tokens[i + 1], "(") \
                and tokens[i + 2].kind == "str" and tokens[i + 2].value == module:
            if i >= 2 and is_punct(tokens[i - 1], "="):
                target = tokens[i - 2]
                if target.kind == "name":
                    names[target.value] = "*"
                elif is_punct(target, "}"):
                    open_index = _matching_back(tokens, i - 2)
                    for source, local in destructured(tokens, open_index):
                        names[local] = source
    return names


def _bindings(tokens, start, end, names):
    k = start
    if k < end and tokens[k].kind == "name" and tokens[k].value == "type":
        k += 1
    while k < end:
        token = tokens[k]
        if is_punct(token, "{"):
            close = matching(tokens, k)
            m = k + 1
            while m < close:
                stop = scan_to_comma(tokens, m, close)
                parts = [t.value for t in tokens[m:stop] if t.kind == "name" and t.value != "type"]
                if len(parts) == 1:
                    names[parts[0]] = parts[0]
                elif len(parts) == 3 and parts[1] == "as":
                    names[parts[2]] = parts[0]
                m = stop + 1
            k = close + 1
        elif is_punct(token, "*"):
            if k + 2 < end and tokens[k + 1].value == "as":
                names[tokens[k + 2].value] = "*"
                k += 3
            else:
                k += 1
        elif token.kind == "name":
            names[token.value] = "default"
            k += 1
        else:
            k += 1


def _matching_back(tokens, close_index):
    level = 0
    for j in range(close_index, -1, -1):
        token = tokens[j]
        if token.kind != "punct":
            continue
        if token.value in CLOSE:
            level += 1
        elif token.value in OPEN:
            level -= 1
            if level == 0:
                return j
    return 0
