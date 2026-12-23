"""Where code compares values with event names, which files are webhook handlers, and shared code helpers.

A string counts as compared when it sits in an equality test (===, ==, !==, !=), a case
label or an array a membership test reads (`[...].includes(x)`, `NAMES.has(x)`) in
JavaScript, or in a comparison (including `in` a tuple, list, set or a module-level name
for one) or a match case in Python. Comments and docstrings never count.

The checks that use these helpers leave test files out (`code_files`), follow a branch
into the functions it calls one step (`definitions` by name; `resolve` and `reached` as the
language binds the name: the file's own function, else the one it imports, never another
file's of the same name), and report "could not check" when a Python file that might hold a
finding does not parse (`unparsed`).
"""
import ast
import builtins
import collections
import re
import sys
import weakref

from lib import finding, jslex, routes

STRIPE_EVENT = re.compile(
    r"^(?:checkout\.session|customer\.subscription|customer|invoice|invoiceitem|payment_intent|payment_method"
    r"|charge|setup_intent|subscription_schedule|product|price|plan|coupon|promotion_code|quote|credit_note"
    r"|refund|payout|transfer|account|billing_portal|entitlements|mandate|tax_rate|radar|review|source"
    r"|application_fee|balance|file|topup)\.[a-z_]+(?:\.[a-z_]+)*$"
)
STRIPE_EVENT_TEXT = r"[\"'](?:checkout\.session|customer\.subscription|invoice|payment_intent|charge)\.[a-z_]+"
_EQUALITY = ("===", "==", "!==", "!=")
_MEMBER_TESTS = ("includes", "has", "indexOf")
_BEFORE_LITERAL = frozenset(("return", "in", "of", "case", "await", "yield", "typeof", "void", "throw", "new",
                             "else", "do", "delete"))
_JS_BODY = ("json", "text", "body", "formData", "arrayBuffer", "rawBody")
_JS_READERS = ("buffer", "getRawBody", "rawBody", "text", "json")
_JS_CONSTRUCT = ("constructEvent", "constructEventAsync")
_PY_BODY = {"request": ("json", "body", "get_json", "get_data", "data", "form", "stream"),
            "req": ("json", "body", "get_json", "get_data", "data", "form", "stream"),
            "json": ("loads",)}
_PY_CONSTRUCT = ("construct_event",)
_TEST_PATH = re.compile(
    r"(?:^|/)(?:__tests__|__mocks__|tests?|specs?|e2e|cypress|playwright)/"
    r"|\.(?:(?:client|server|unit|int|integration|e2e|component|api|browser)?test|spec|e2e|cy|stories|story)\.[cm]?[jt]sx?$"
    r"|(?:^|/)(?:vitest|jest|playwright)[.-]setup\.[cm]?[jt]sx?$|(?:^|/)setupTests\.[jt]sx?$"
    r"|(?:^|/)test_[^/]*\.py$|_test\.py$|(?:^|/)conftest\.py$")
_CACHE = weakref.WeakKeyDictionary()
_KEYWORDS = frozenset(("if", "for", "while", "switch", "catch", "function", "return", "with", "await", "typeof",
                       "new", "delete", "void", "yield", "super", "import"))
_MODIFIERS = frozenset(("async", "static", "public", "private", "protected", "get", "set", "override", "readonly"))


def is_test(rel):
    """True for test files and folders (__tests__, tests, e2e, *.test.ts, *.clienttest.tsx, test_*.py and so on), what
    sets a test runner up (vitest.setup.ts), and component stories (*.stories.tsx), which no user is served."""
    return bool(_TEST_PATH.search(rel))


TOOLING_DIRS = (".claude/", ".cursor/", ".vscode/", ".idea/", ".windsurf/", ".devcontainer/")


def is_tooling(rel):
    """True for editor and assistant tooling (.claude/, .cursor/, .vscode/ and the like), which is not the app."""
    return rel.startswith(TOOLING_DIRS)


def js_files(ctx):
    """JavaScript and TypeScript files of the app: tests and editor tooling left out."""
    return [rel for rel in ctx.js_files() if not is_test(rel) and not is_tooling(rel)]


def py_files(ctx):
    """Python files of the app: tests and editor tooling left out."""
    return [rel for rel in ctx.py_files() if not is_test(rel) and not is_tooling(rel)]


def unparsed(ctx, pattern):
    """Python files, tests left out, that do not parse here and mention pattern, so they could hide a finding."""
    return [rel for rel in py_files(ctx) if ctx.py_ast(rel) is None and re.search(pattern, ctx.read(rel))]


def not_parsed(check_id, files):
    """The could-not-check result for Python files this interpreter cannot parse."""
    shown = ", ".join(files[:3]) + (" and %d more" % (len(files) - 3) if len(files) > 3 else "")
    return finding.result(check_id, "could_not_check", "%s did not parse with Python %d.%d, so %s not checked." % (
        shown, sys.version_info[0], sys.version_info[1], "it was" if len(files) == 1 else "they were"))


def words(name):
    """The lowercase words of an identifier or string: isProUser, is_pro_user and IS_PRO_USER give is, pro, user."""
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", name)
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", spaced)
    return [word.lower() for word in re.split(r"[^A-Za-z0-9]+", spaced) if word]


# The bracket maps of the last token lists pairs() was given: the analysis asks for one file's again at each step of a
# walk, and on a project of large files matching them anew each time took most of a run. Each is kept with its list,
# which stays alive while it is kept, so no other list can take its id; only the last few are kept. A map is shared:
# its callers only read it.
_PAIRS = collections.OrderedDict()
_PAIRS_KEPT = 64


def pairs(tokens):
    """{index of an opening bracket: index of its closer} and the reverse, in one pass."""
    kept = _PAIRS.get(id(tokens))
    if kept is not None and kept[0] is tokens:
        _PAIRS.move_to_end(id(tokens))
        return kept[1]
    found = _pairs(tokens)
    _PAIRS[id(tokens)] = (tokens, found)
    if len(_PAIRS) > _PAIRS_KEPT:
        _PAIRS.popitem(last=False)
    return found


def _pairs(tokens):
    found, stack = {}, []
    for i, token in enumerate(tokens):
        if token.kind != "punct":
            continue
        if token.value in jslex.OPEN:
            stack.append(i)
        elif token.value in jslex.CLOSE and stack:
            j = stack.pop()
            found[j], found[i] = i, j
    return found


def js_compared(tokens):
    """(token, index) for every string used in an equality test, a case label or a membership test."""
    found = []
    for i, token in enumerate(tokens):
        if token.kind != "str":
            continue
        before = tokens[i - 1] if i else None
        after = tokens[i + 1] if i + 1 < len(tokens) else None
        if (before is not None and ((before.kind == "punct" and before.value in _EQUALITY)
                                    or (before.kind == "name" and before.value == "case"))) \
                or (after is not None and after.kind == "punct" and after.value in _EQUALITY):
            found.append((token, i))
    known = {i for _token, i in found}
    found += [(token, i) for token, i in _js_members(tokens) if i not in known]
    return sorted(found, key=lambda item: item[1])


def _js_members(tokens):
    """Strings in array literals that `.includes(`, `.has(` or `.indexOf(` reads, directly or by const name."""
    tested = set()
    for i in range(1, len(tokens) - 2):
        if jslex.is_punct(tokens[i], ".", "?.") and tokens[i + 1].kind == "name" \
                and tokens[i + 1].value in _MEMBER_TESTS and jslex.is_punct(tokens[i + 2], "(") \
                and tokens[i - 1].kind == "name":
            tested.add(tokens[i - 1].value)
    match = pairs(tokens)
    found = []
    for i, token in enumerate(tokens):
        if not jslex.is_punct(token, "[") or i not in match:
            continue
        before = tokens[i - 1] if i else None
        if before is not None and ((before.kind in ("name", "str", "num") and before.value not in _BEFORE_LITERAL)
                                   or jslex.is_punct(before, ")", "]")):
            continue
        close = match[i]
        after = tokens[close + 1:close + 3]
        direct = len(after) == 2 and jslex.is_punct(after[0], ".", "?.") and after[1].kind == "name" \
            and after[1].value in _MEMBER_TESTS
        if direct or _assigned_name(tokens, i) in tested:
            found += [(tokens[k], k) for k in range(i + 1, close) if tokens[k].kind == "str"]
    return found


def _assigned_name(tokens, open_index):
    """NAME for `NAME = [`, `const NAME: T[] = [` or `NAME = new Set([`, else None."""
    k = open_index - 1
    if k >= 0 and jslex.is_punct(tokens[k], "("):
        k -= 1
        if k >= 0 and jslex.is_punct(tokens[k], ">"):
            while k >= 0 and not jslex.is_punct(tokens[k], "<"):
                k -= 1
            k -= 1
        if k < 1 or tokens[k].value != "Set" or tokens[k - 1].value != "new":
            return None
        k -= 2
    if k < 1 or not jslex.is_punct(tokens[k], "="):
        return None
    for back in range(k - 1, max(k - 10, -1), -1):
        if tokens[back].kind == "name" and tokens[back].value in ("const", "let", "var", "readonly", "static"):
            nxt = tokens[back + 1]
            return nxt.value if nxt.kind == "name" else None
    return tokens[k - 1].value if tokens[k - 1].kind == "name" else None


def docstring_ids(tree):
    return {id(node.value) for node in ast.walk(tree)
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)}


def _module_collections(tree):
    """{NAME: [string nodes]} for module-level NAME = (..), [..], {..}, set(..) or frozenset(..)."""
    found = {}
    for node in getattr(tree, "body", []):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
            continue
        value = node.value
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) \
                and value.func.id in ("set", "frozenset", "tuple", "list") and len(value.args) == 1:
            value = value.args[0]
        if isinstance(value, (ast.Tuple, ast.List, ast.Set)):
            found[node.targets[0].id] = [item for item in value.elts
                                         if isinstance(item, ast.Constant) and isinstance(item.value, str)]
    return found


def py_compared(tree):
    """Constant string nodes used in a comparison, a membership test or a match case."""
    found = []
    named = _module_collections(tree)

    def take(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            found.append(node)
        elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            for item in node.elts:
                take(item)
        elif isinstance(node, ast.Name) and node.id in named:
            found.extend(named[node.id])
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            for part in [node.left] + list(node.comparators):
                take(part)
        elif type(node).__name__ == "MatchValue":
            take(node.value)
    unique = {id(node): node for node in found}
    return sorted(unique.values(), key=lambda node: (node.lineno, node.col_offset))


def py_code_words(tree):
    """Every name, attribute and string constant in the code, docstrings left out."""
    docs = docstring_ids(tree)
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            found.add(node.value)
        elif isinstance(node, ast.keyword) and node.arg:
            found.add(node.arg)
        elif isinstance(node, ast.alias):
            found.add(node.name.split(".")[-1])
            if node.asname:
                found.add(node.asname)
    return found


def js_code_words(tokens):
    """Every name and string value in the code."""
    return {token.value for token in tokens if token.kind in ("name", "str")}


def js_reads_request(tokens):
    """The line where a JavaScript handler reads the request body, or None.

    `req.text()`, `request.json()`, `req.body`, `JSON.parse(...)`, `buffer(req)` (micro, the pages
    router) and any `stripe.webhooks.constructEvent(...)` call count.
    """
    receivers = {"req", "request"} | set(routes.handler_params(tokens))
    for i in range(len(tokens) - 2):
        head, second, third = tokens[i], tokens[i + 1], tokens[i + 2]
        if head.kind != "name":
            continue
        if second.kind == "punct" and second.value in (".", "?.") and third.kind == "name":
            if (head.value in receivers and third.value in _JS_BODY) or (head.value == "JSON" and third.value == "parse"):
                return head.line
        if jslex.is_punct(second, "("):
            if head.value in _JS_CONSTRUCT:
                return head.line
            if head.value in _JS_READERS and third.kind == "name" and third.value in receivers \
                    and not jslex.is_punct(tokens[i - 1] if i else None, ".", "?."):
                return head.line
    return None


def py_reads_request(tree):
    """The line where a Python handler reads the request body, or None.

    `request.body` (Django), `request.data` and `request.json` (Flask), `await request.body()` and
    `request.json()` (Starlette, FastAPI), `json.loads(...)` and any `stripe.Webhook.construct_event(...)`.
    """
    lines = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                and node.attr in _PY_BODY.get(node.value.id, ()):
            lines.append(node.lineno)
        elif isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if name in _PY_CONSTRUCT:
                lines.append(node.lineno)
    return min(lines) if lines else None


def js_stripe_handler(tokens):
    """(read line, compared Stripe event tokens) for a JavaScript webhook handler, or None."""
    found = [token for token, _i in js_compared(tokens) if STRIPE_EVENT.match(token.value)]
    read = js_reads_request(tokens)
    return (read, found) if found and read else None


def py_stripe_handler(tree):
    """(read line, compared Stripe event nodes) for a Python webhook handler, or None."""
    found = [node for node in py_compared(tree) if STRIPE_EVENT.match(node.value)]
    read = py_reads_request(tree)
    return (read, found) if found and read else None


def enclosing(tokens, match, index):
    """Index of the innermost unclosed bracket before index, or None."""
    k = index - 1
    while k >= 0:
        token = tokens[k]
        if token.kind == "punct" and token.value in jslex.CLOSE and k in match:
            k = match[k] - 1
            continue
        if token.kind == "punct" and token.value in jslex.OPEN:
            return k
        k -= 1
    return None


def statement_end(tokens, match, start):
    """Index just past the statement starting at start: its block, or up to ';' or a new line."""
    if start < len(tokens) and jslex.is_punct(tokens[start], "{") and start in match:
        return match[start] + 1
    k = start
    while k < len(tokens):
        token = tokens[k]
        if jslex.is_punct(token, ";"):
            return k + 1
        if token.kind == "punct" and token.value in jslex.CLOSE:
            return k
        if k > start and token.line > tokens[k - 1].line and tokens[k - 1].kind != "punct":
            return k
        k = match[k] + 1 if (token.kind == "punct" and token.value in jslex.OPEN and k in match) else k + 1
    return k


def js_branch_range(tokens, match, index):
    """(start, end) token range of the code that runs when the comparison at index holds.

    A case label runs to the next label; an if or while condition runs its statement, or for a
    negated test (`!==`, `![...].includes`) the rest of the enclosing block; anything else runs
    to the end of the enclosing block. match is pairs(tokens).
    """
    before = tokens[index - 1] if index else None
    if before is not None and before.kind == "name" and before.value == "case":
        k = index + 1
        while k < len(tokens):
            token = tokens[k]
            if jslex.is_punct(token, ":"):
                k += 1
            elif token.kind == "name" and token.value in ("case", "default"):
                k += 1
                while k < len(tokens) and not jslex.is_punct(tokens[k], ":"):
                    k += 1
            else:
                break
        start = k
        while k < len(tokens):
            token = tokens[k]
            if token.kind == "punct" and token.value in jslex.OPEN and k in match:
                k = match[k] + 1
                continue
            if (token.kind == "punct" and token.value in jslex.CLOSE) or \
                    (token.kind == "name" and token.value in ("case", "default")):
                break
            k += 1
        return start, k
    negative = any(jslex.is_punct(tokens[j], "!==", "!=") for j in (index - 1, index + 1) if 0 <= j < len(tokens))
    open_index = enclosing(tokens, match, index)
    while open_index is not None and tokens[open_index].value in ("(", "["):
        head = tokens[open_index - 1] if open_index else None
        if tokens[open_index].value == "(" and head is not None and head.kind == "name" and head.value in ("if", "while"):
            if open_index + 2 < len(tokens) and jslex.is_punct(tokens[open_index + 1], "!") \
                    and jslex.is_punct(tokens[open_index + 2], "["):
                negative = not negative
            then_end = statement_end(tokens, match, match[open_index] + 1)
            if not negative:
                return match[open_index] + 1, then_end
            block = enclosing(tokens, match, open_index)
            return then_end, (match[block] if block is not None and block in match else len(tokens))
        open_index = enclosing(tokens, match, open_index)
    block = enclosing(tokens, match, index)
    return index + 1, (match[block] if block is not None and block in match else len(tokens))


def js_calls(tokens, start=0, end=None):
    """Names called in tokens[start:end] (the last name before each '('), declarations left out."""
    end = len(tokens) if end is None else end
    names = []
    for i in range(max(start, 1), end):
        if not jslex.is_punct(tokens[i], "(") or tokens[i - 1].kind != "name":
            continue
        before = tokens[i - 2] if i > 1 else None
        if before is not None and before.kind == "name" and before.value == "function":
            continue
        names.append(tokens[i - 1].value)
    return names


def js_functions(tokens):
    """{name: [(start, end)]}: body token ranges of functions declared in a JavaScript file.

    `function NAME(...) {...}`, `const NAME = (...) => {...}` or `=> expr`, `const NAME = function`,
    and class or object methods `NAME(...) {...}`. TypeScript's type parameters (`function NAME<T>(`,
    `const NAME = <T,>(`, `NAME<T>(...) {`) and a declared type (`const NAME: Handler = async (...) =>`)
    are stepped over.
    """
    match = pairs(tokens)
    found = {}
    for i, token in enumerate(tokens):
        if token.kind != "name":
            continue
        name, paren = None, None
        declared = _declared_value(tokens, i, match)
        if token.value == "function" and i + 2 < len(tokens) and tokens[i + 1].kind == "name" \
                and jslex.is_punct(_past_type_parameters(tokens, i + 2), "("):
            name, paren = tokens[i + 1].value, _type_parameters_end(tokens, i + 2)
        elif declared is not None:
            k = declared
            if tokens[k].kind == "name" and tokens[k].value == "async":
                k += 1
            if k < len(tokens) and tokens[k].kind == "name" and tokens[k].value == "function":
                k += 1
                if k < len(tokens) and tokens[k].kind == "name":
                    k += 1
            k = _type_parameters_end(tokens, k)
            if k < len(tokens) and jslex.is_punct(tokens[k], "("):
                name, paren = token.value, k
            elif k + 1 < len(tokens) and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "=>"):
                name, paren = token.value, None
                body = _arrow_body(tokens, k + 2, match)
                if body:
                    found.setdefault(name, []).append(body)
                continue
        elif i + 1 < len(tokens) and jslex.is_punct(_past_type_parameters(tokens, i + 1), "(") and i \
                and token.value not in _KEYWORDS \
                and (jslex.is_punct(tokens[i - 1], "{", "}", ";", ",") or tokens[i - 1].value in _MODIFIERS):
            opener = _type_parameters_end(tokens, i + 1)
            close = match.get(opener)
            if close is not None and close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], "{", ":"):
                name, paren = token.value, opener
        if name is None or paren is None or paren not in match:
            continue
        k = match[paren] + 1
        if k < len(tokens) and jslex.is_punct(tokens[k], ":"):
            k = _past_return_type(tokens, k + 1, match)
        if k < len(tokens) and jslex.is_punct(tokens[k], "=>"):
            body = _arrow_body(tokens, k + 1, match)
        elif k < len(tokens) and jslex.is_punct(tokens[k], "{") and k in match:
            body = (k + 1, match[k])
        else:
            body = None
        if body:
            found.setdefault(name, []).append(body)
    return found


def _past_return_type(tokens, k, match):
    """The index of the { or => that follows a TypeScript return type starting at tokens[k] (or of a ; that ends a
    declaration), its brackets stepped over: Promise<{ contextId: K }>, { ok: boolean }, string[], x is Foo. A { where
    a type starts (first, or after | & , : ?) is an object type; any other is the body."""
    starts = True
    while k < len(tokens) and not jslex.is_punct(tokens[k], "=>", ";"):
        token = tokens[k]
        if jslex.is_punct(token, "{"):
            if not starts or k not in match:
                return k
            k, starts = match[k] + 1, False
        elif jslex.is_punct(token, "<"):
            end = jslex.type_arguments_end(tokens, k, annotation=True)
            k, starts = (end, False) if end is not None else (k + 1, True)
        elif jslex.is_punct(token, "(", "[") and k in match:
            k, starts = match[k] + 1, False
        else:
            starts = jslex.is_punct(token, "|", "&", ",", ":", "?") or (token.kind == "name" and token.value in (
                "keyof", "typeof", "readonly", "is", "asserts", "infer", "new", "unique"))
            k += 1
    return k


def _type_parameters_end(tokens, k):
    """k, or the index past a TypeScript type parameter list that opens at tokens[k] and is followed by '(' (its
    parameters' defaults read too: <T, U = unknown>)."""
    if k < len(tokens) and jslex.is_punct(tokens[k], "<"):
        end = jslex.type_arguments_end(tokens, k, parameters=True)
        if end is not None and end < len(tokens) and jslex.is_punct(tokens[end], "("):
            return end
    return k


def _past_type_parameters(tokens, k):
    """The token at k, or the one past a type parameter list that opens there (_type_parameters_end); None at the
    end of the file."""
    k = _type_parameters_end(tokens, k)
    return tokens[k] if k < len(tokens) else None


def _declared_value(tokens, i, match):
    """The index where the value starts when tokens[i] is the name a const, let or var declares (`const NAME = `, or
    `const NAME: Type = `, its type stepped over to the '=' outside any bracket), else None."""
    if not i or tokens[i - 1].kind != "name" or tokens[i - 1].value not in ("const", "let", "var") \
            or i + 2 >= len(tokens):
        return None
    if jslex.is_punct(tokens[i + 1], "="):
        return i + 2
    if not jslex.is_punct(tokens[i + 1], ":"):
        return None
    k = i + 2
    while k < min(len(tokens), i + 200):
        if jslex.is_punct(tokens[k], "="):
            return k + 1 if k + 1 < len(tokens) else None
        if jslex.is_punct(tokens[k], ";", ")", "]", "}") or (tokens[k].kind == "name" and tokens[k].value in (
                "const", "let", "var", "function", "return", "export", "import")):
            return None
        if jslex.is_punct(tokens[k], "(", "[", "{") and k in match:
            k = match[k]
        k += 1
    return None


def _arrow_body(tokens, start, match):
    if start >= len(tokens):
        return None
    if jslex.is_punct(tokens[start], "{") and start in match:
        return start + 1, match[start]
    end = start
    while end < len(tokens) and not jslex.is_punct(tokens[end], ";"):
        if end in match and tokens[end].value in jslex.OPEN:
            end = match[end]
        elif tokens[end].kind == "punct" and tokens[end].value in jslex.CLOSE:
            break
        end += 1
    return start, end


def py_functions(tree):
    """{name: [FunctionDef or AsyncFunctionDef]} for every function in a Python module."""
    found = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found.setdefault(node.name, []).append(node)
    return found


def definitions(ctx):
    """{function name: [(path, language, body)]} across the code, tests left out; cached per context.

    body is a (start, end) token range in JavaScript and a FunctionDef in Python.
    """
    cached = _CACHE.get(ctx)
    if cached is not None:
        return cached
    found = {}
    for rel in js_files(ctx):
        for name, bodies in js_functions(ctx.tokens(rel)).items():
            found.setdefault(name, []).extend((rel, "js", body) for body in bodies)
    for rel in py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            for name, nodes in py_functions(tree).items():
                found.setdefault(name, []).extend((rel, "py", node) for node in nodes)
    _CACHE[ctx] = found
    return found


# Which function a call reaches, bound as the language binds names

_RESOLVED = weakref.WeakKeyDictionary()
_JS_SELF = ("this", "super")
_PY_SELF = ("self", "cls")
_PY_BUILTINS = frozenset(dir(builtins))


def js_call_sites(tokens, start=0, end=None):
    """(name, receiver chain, index of the name) for each call in tokens[start:end]: `f(` gives (), `a.b.f(` gives
    ("a", "b"), and a receiver made by a call (`getClient().f(`) starts with None. Declarations are left out."""
    end = len(tokens) if end is None else min(end, len(tokens))
    found = []
    for k in range(max(start + 1, 1), end):
        if not jslex.is_punct(tokens[k], "(") or tokens[k - 1].kind != "name":
            continue
        if k > 1 and tokens[k - 2].kind == "name" and tokens[k - 2].value == "function":
            continue
        chain, j = [], k - 1
        while j >= 2 and jslex.is_punct(tokens[j - 1], ".", "?."):
            if tokens[j - 2].kind == "name":
                chain.insert(0, tokens[j - 2].value)
                j -= 2
                continue
            chain.insert(0, None)       # a call, an index or a literal: not a name the analysis can place
            break
        found.append((tokens[k - 1].value, tuple(chain), k - 1))
    return found


def py_call_sites(nodes):
    """(name, receiver chain, call node) for each call inside the nodes: `f()` gives (), `a.b.f()` gives ("a", "b"),
    and a receiver made by a call or an index starts with None."""
    found = []
    for root in nodes:
        for node in ast.walk(root):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name):
                found.append((func.id, (), node))
            elif isinstance(func, ast.Attribute):
                chain, value = [], func.value
                while isinstance(value, ast.Attribute):
                    chain.insert(0, value.attr)
                    value = value.value
                chain.insert(0, value.id if isinstance(value, ast.Name) else None)
                found.append((func.attr, tuple(chain), node))
    return found


def resolve(ctx, rel, name, receiver=(), at=None, guess=True):
    """[(path, language, body)] of the project's functions a call in rel reaches, found as the language binds names,
    never by name alone across the project (two route files each with their own handlePOST stay apart):

    - `name(...)`: a function rel defines itself (in Python one at its top level or nested, not a method), else the
      one it imports, its export resolved as the module system does (a rename, a default export, a barrel's
      re-export; `from m import name`, a package's __init__ re-export or `import *` in Python). An import from a
      path the analysis cannot place (a tsconfig baseUrl or paths entry, a workspace package) is looked up by that
      path in the project, then among the functions the project exports under that name, unless the module is a
      package a package.json lists.
    - `receiver.name(...)`: on this, self or cls, a method of rel; on a module or object of the project (`import *
      as auth`, `const auth = require("./auth")`, `from app import crud`, `import app.crud as crud`), the function
      it exports or holds under that name; on a package's object, nothing; on anything else (an instance, a
      parameter, this.service), a method of a class of the project with that name.

    receiver is the chain of names before the call (js_call_sites, py_call_sites); at is the name's token index in
    JavaScript, which places a receiver in its scope. guess False leaves out the two lookups by name (a class's
    method for an instance not placed, an export for an import not placed), keeping only what the binding shows."""
    key = (rel, name, tuple(receiver), at if receiver else None, guess)
    store = _RESOLVED.setdefault(ctx, {})
    if key not in store:
        store[key] = []         # a cycle (a re-export of itself) reaches nothing
        found = _py_resolve(ctx, rel, name, tuple(receiver), 0, guess) if rel.endswith(".py") \
            else _js_resolve(ctx, rel, name, tuple(receiver), at, guess)
        unique, seen = [], set()
        for item in found:
            mark = (item[0], id(item[2]) if item[1] == "py" else tuple(item[2]))
            if mark not in seen:
                seen.add(mark)
                unique.append(item)
        store[key] = unique
    return store[key]


def reached(ctx, rel, body):
    """[(name, [(path, language, body)])] for each call in a function body of rel (a token range in JavaScript, a
    function node in Python), each call resolved as resolve() does: the functions one step in."""
    if rel.endswith(".py"):
        return [(name, resolve(ctx, rel, name, chain)) for name, chain, _node in py_call_sites([body])]
    return [(name, resolve(ctx, rel, name, chain, k)) for name, chain, k in js_call_sites(ctx.tokens(rel), *body)]


def _js_resolve(ctx, rel, name, receiver, at, guess=True):
    from lib import routedata
    if not receiver:
        own = routedata._js_file_functions(ctx, rel).get(name)
        if own:
            return [(rel, "js", body) for body in own]
        return _js_imported(ctx, rel, name, guess)
    if receiver[0] in _JS_SELF and len(receiver) == 1:
        return [(rel, "js", body) for body in routedata._js_file_functions(ctx, rel).get(name, ())]
    root = receiver[0]
    if root is None or root in _JS_SELF:
        return _methods(ctx, "js", name) if guess else []
    imported = routedata._js_imports(ctx, rel).get(root)
    if imported is None and root in _JS_GLOBAL_OBJECTS:
        return []
    if imported is not None and js_module_file(ctx, rel, imported[0]) is None:
        return []           # a package's object: stripe.customers.create, supabase.auth.signUp
    if len(receiver) == 1:
        found = _js_member(ctx, rel, root, name, at)
        if found is not None:
            return found
    elif imported is not None and imported[1] == "*" and None not in receiver:
        target = js_module_file(ctx, rel, imported[0])
        for part in receiver[1:]:           # api.auth.login(), api a namespace whose auth is a module
            resolved = routedata._js_resolve_export(ctx, target, part) if target else None
            target = resolved[1] if resolved is not None and resolved[0] == "module" else None
        if target is not None:
            return [(path, "js", body) for path, body in routedata._js_export_bodies(
                ctx, routedata._js_resolve_export(ctx, target, name))]
    return _methods(ctx, "js", name) if guess else []


_JS_GLOBAL_OBJECTS = frozenset(("console", "JSON", "Math", "Object", "Array", "Promise", "Date", "Number", "String",
                                "Reflect", "process", "window", "document", "globalThis", "crypto", "Buffer", "URL",
                                "Intl", "navigator", "localStorage", "sessionStorage", "res", "req", "request",
                                "response", "NextResponse", "Response", "headers", "cookies"))


def _js_member(ctx, rel, root, name, at):
    """The functions `root.name(...)` reaches when root is a module, object or class instance of the project, else
    None."""
    from lib import routedata
    imported = routedata._js_imports(ctx, rel).get(root)
    if imported is not None:
        module, original = imported
        target = js_module_file(ctx, rel, module)
        if target is None:
            return None
        if original == "*":
            bodies = routedata._js_export_bodies(ctx, routedata._js_resolve_export(ctx, target, name))
            if bodies:
                return [(path, "js", body) for path, body in bodies]
        else:
            resolved = routedata._js_resolve_export(ctx, target, original)
            if resolved is None:
                return []
            if resolved[0] == "module":
                return [(path, "js", body) for path, body in routedata._js_export_bodies(
                    ctx, routedata._js_resolve_export(ctx, resolved[1], name))]
            if resolved[0] == "local":
                binding = routedata._js_binding(ctx, resolved[1], resolved[2], None)
                found = routedata._js_member_definitions(ctx, resolved[1], binding, name)
                if found is not None:
                    return [(path, "js", body) for path, body in found]
    binding = routedata._js_binding(ctx, rel, root, at)
    found = routedata._js_member_definitions(ctx, rel, binding, name)
    if found is not None:
        return [(path, "js", body) for path, body in found]
    if binding[0] in ("import", "client", "global"):
        return []
    return None


def _js_imported(ctx, rel, name, guess=True):
    """The project function an imported name stands for (see resolve)."""
    from lib import routedata
    imported = routedata._js_imports(ctx, rel).get(name)
    if imported is None:
        return []
    module, original = imported
    target = js_module_file(ctx, rel, module)
    if target is None:
        if not guess or _declared_package(ctx, module) or original in ("*", "default"):
            return []
        return [item for item in definitions(ctx).get(original, ()) if item[1] == "js"
                and original in routedata._js_exports(ctx, item[0])["names"]]
    if target == rel:
        return []
    if original == "*":         # const f = require("./f"), called whole: what module.exports holds
        original = "default"
    found = routedata._js_export_bodies(ctx, routedata._js_resolve_export(ctx, target, original))
    return [(path, "js", body) for path, body in found]


def js_module_file(ctx, rel, module):
    """The project file an import names: relative, an alias such as "@/lib/x", a path from the project's root or
    src/ (a tsconfig baseUrl), or a file of a workspace package the project holds (its package.json name)."""
    from lib import routedata
    found = routedata._js_project_file(ctx, rel, module)
    if found is not None or module.startswith((".", "/")) or ":" in module:
        return found
    files = _file_set(ctx)
    exts = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
    bases = [module, "src/" + module]
    for package, folder in _workspaces(ctx).items():
        if module == package or module.startswith(package + "/"):
            rest = module[len(package):].lstrip("/")
            for base in (folder, folder + "/src"):
                bases.append((base + "/" + rest).strip("/") if rest else base + "/index")
    for base in bases:
        for candidate in [base + ext for ext in exts] + [base + "/index" + ext for ext in exts]:
            if candidate in files:
                return candidate
    return None


def _file_set(ctx):
    store = _RESOLVED.setdefault(ctx, {})
    if "\0files" not in store:
        store["\0files"] = frozenset(ctx.files)
    return store["\0files"]


def _package_files(ctx):
    store = _RESOLVED.setdefault(ctx, {})
    if "\0packages" not in store:
        import json
        found = []
        for path in ctx.files:
            if path.split("/")[-1] == "package.json" and "node_modules/" not in path:
                try:
                    data = json.loads(ctx.read(path))
                except ValueError:
                    continue
                if isinstance(data, dict):
                    found.append((path, data))
        store["\0packages"] = found
    return store["\0packages"]


def _workspaces(ctx):
    """{package name: folder} for the packages of the project (a package.json with a name, below the root)."""
    found = {}
    for path, data in _package_files(ctx):
        if "/" in path and isinstance(data.get("name"), str):
            found.setdefault(data["name"], path.rsplit("/", 1)[0])
    return found


def workspaces(ctx):
    """{package name: folder} for the project's own packages below its root (node_modules aside)."""
    return _workspaces(ctx)


def package_data(ctx, path):
    """The parsed package.json at a project path, else None."""
    return next((data for found, data in _package_files(ctx) if found == path), None)


def file_set(ctx):
    """The project's files, as a frozenset."""
    return _file_set(ctx)


def _declared_package(ctx, module):
    """True when a package.json of the project lists the package a module belongs to."""
    parts = module.split("/")
    package = "/".join(parts[:2]) if module.startswith("@") else parts[0]
    for _path, data in _package_files(ctx):
        for field in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            if isinstance(data.get(field), dict) and package in data[field]:
                return True
    return package.startswith("node:") or package in _NODE_MODULES


_NODE_MODULES = frozenset(("fs", "path", "crypto", "http", "https", "url", "util", "os", "stream", "events", "zlib",
                           "child_process", "querystring", "buffer", "assert", "net", "dns", "tls", "readline"))


def _methods(ctx, language, name):
    """The project's methods called name: functions written in a class's body (a JavaScript class, a Python class),
    which an instance the analysis cannot place may reach."""
    store = _RESOLVED.setdefault(ctx, {})
    if "\0methods" not in store:
        found = {}
        for rel in js_files(ctx):
            tokens = ctx.tokens(rel)
            for method, body in _js_class_methods(tokens):
                found.setdefault(("js", method), []).append((rel, "js", body))
        for rel in py_files(ctx):
            tree = ctx.py_ast(rel)
            for node in ast.walk(tree) if tree is not None else ():
                if isinstance(node, ast.ClassDef):
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            found.setdefault(("py", item.name), []).append((rel, "py", item))
        store["\0methods"] = found
    return list(store["\0methods"].get((language, name), ()))


def _js_class_methods(tokens):
    """(name, body) for the methods written in the class bodies of a file."""
    match = pairs(tokens)
    bodies = js_functions(tokens)
    spans = []
    for i in range(len(tokens) - 1):
        if tokens[i].kind == "name" and tokens[i].value == "class":
            k = i + 1
            while k < len(tokens) and not jslex.is_punct(tokens[k], "{") and k < i + 64:
                k += 1
            if k < len(tokens) and k in match:
                spans.append((k, match[k]))
    found = []
    for name, ranges in bodies.items():
        for body in ranges:
            for opener, closer in spans:
                if opener < body[0] < closer and enclosing(tokens, match, _js_head(tokens, match, body)) == opener:
                    found.append((name, body))
                    break
    return found


def _js_head(tokens, match, body):
    """The index of the token before a function's parameters (its name in a method)."""
    k = body[0] - 1
    if jslex.is_punct(tokens[k], "{"):
        k -= 1
    while k > 0 and not jslex.is_punct(tokens[k], ")"):
        k -= 1
    return match.get(k, k) - 1


def _py_resolve(ctx, rel, name, receiver, depth, guess=True):
    from lib import routedata
    tree = ctx.py_ast(rel)
    if tree is None or depth > 6:
        return []
    if not receiver:
        own = _py_top_functions(tree).get(name)
        if own:
            return [(rel, "py", node) for node in own]
        return _py_imported(ctx, rel, name, depth)
    root = receiver[0]
    if root in _PY_SELF and len(receiver) == 1:
        return [(rel, "py", node) for node in _py_class_functions(tree).get(name, ())]
    if root is None or root in _PY_SELF:
        return _methods(ctx, "py", name) if guess else []
    if len(receiver) == 1:
        found = _py_member(ctx, rel, root, name, depth)
        if found is not None:
            return found
    elif None not in receiver:
        imported = routedata._py_imports(ctx, rel).get(root)
        if imported is not None:            # app.crud.authenticate(), import app.crud; or from app import api
            module, original, level = imported
            dotted = ".".join(part for part in ((module or None), original) + receiver[1:] if part)
            target = routedata._py_project_module(ctx, rel, dotted, level)
            if target is not None and target != rel:
                return _py_resolve(ctx, target, name, (), depth + 1)
    if not guess or root in _PY_BUILTINS or _py_package_root(ctx, rel, root):
        return []
    return _methods(ctx, "py", name)


def _py_top_functions(tree):
    """{name: [function]} for functions a bare name can reach in a module: those at its top level and those nested in
    other functions, not the methods of a class."""
    found = {}

    def visit(node, in_class):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if not in_class:
                    found.setdefault(child.name, []).append(child)
                visit(child, False)
            elif isinstance(child, ast.ClassDef):
                visit(child, True)
            else:
                visit(child, in_class)
    visit(tree, False)
    return found


def _py_class_functions(tree):
    found = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    found.setdefault(item.name, []).append(item)
    return found


def _py_imported(ctx, rel, name, depth):
    from lib import routedata
    imported = routedata._py_imports(ctx, rel).get(name)
    if imported is None:
        found = []
        tree = ctx.py_ast(rel)
        for node in ast.walk(tree) if tree is not None else ():
            if isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names):
                target = routedata._py_project_module(ctx, rel, node.module or "", node.level)
                if target is not None and target != rel:
                    found += _py_resolve(ctx, target, name, (), depth + 1)
        return found
    module, original, level = imported
    if original is None:
        return []           # import x: a module, not a function
    target = routedata._py_project_module(ctx, rel, module, level)
    if target is None or target == rel:
        return []
    return _py_resolve(ctx, target, original, (), depth + 1)


def _py_member(ctx, rel, root, name, depth):
    """The functions `root.name(...)` reaches when root is a module or a class of the project, else None."""
    from lib import routedata
    imported = routedata._py_imports(ctx, rel).get(root)
    tree = ctx.py_ast(rel)
    if imported is None:
        classes = [node for node in getattr(tree, "body", ()) if isinstance(node, ast.ClassDef) and node.name == root]
        if classes:
            return [(rel, "py", item) for node in classes for item in node.body
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == name]
        return None
    module, original, level = imported
    if original is None:
        target = routedata._py_project_module(ctx, rel, module, level)
        return _py_resolve(ctx, target, name, (), depth + 1) if target is not None and target != rel else None
    whole = routedata._py_project_module(ctx, rel, ((module + ".") if module else "") + original, level)
    if whole is not None and whole != rel:
        return _py_resolve(ctx, whole, name, (), depth + 1)
    target = routedata._py_project_module(ctx, rel, module, level)
    if target is None or target == rel:
        return None
    other = ctx.py_ast(target)
    classes = [node for node in getattr(other, "body", ()) if isinstance(node, ast.ClassDef) and node.name == original]
    if classes:
        return [(target, "py", item) for node in classes for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == name]
    return None


def _py_package_root(ctx, rel, root):
    """True when a name is imported from a package, not from the project."""
    from lib import routedata
    imported = routedata._py_imports(ctx, rel).get(root)
    if imported is None:
        return False
    module, original, level = imported
    if level:
        return False
    full = ((module + ".") if module else "") + (original or "")
    return routedata._py_project_module(ctx, rel, module, 0) is None and \
        routedata._py_project_module(ctx, rel, full.strip("."), 0) is None


def py_calls(nodes):
    """Names called anywhere inside the given nodes (functions and methods alike)."""
    names = []
    for root in nodes:
        for node in ast.walk(root):
            if isinstance(node, ast.Call):
                name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
                if name:
                    names.append(name)
    return names


def py_parents(tree):
    """{id(node): parent} for every node in a module."""
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    return parents
