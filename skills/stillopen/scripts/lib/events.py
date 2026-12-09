"""Where code compares values with event names, which files are webhook handlers, and shared code helpers.

A string counts as compared when it sits in an equality test (===, ==, !==, !=), a case
label or an array a membership test reads (`[...].includes(x)`, `NAMES.has(x)`) in
JavaScript, or in a comparison (including `in` a tuple, list, set or a module-level name
for one) or a match case in Python. Comments and docstrings never count.

The checks that use these helpers leave test files out (`code_files`), follow a branch
into the functions it calls one step (`definitions`), and report "could not check" when
a Python file that might hold a finding does not parse (`unparsed`).
"""
import ast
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
    r"|\.(?:test|spec|e2e|cy)\.[cm]?[jt]sx?$|(?:^|/)test_[^/]*\.py$|_test\.py$|(?:^|/)conftest\.py$")
_CACHE = weakref.WeakKeyDictionary()
_KEYWORDS = frozenset(("if", "for", "while", "switch", "catch", "function", "return", "with", "await", "typeof",
                       "new", "delete", "void", "yield", "super", "import"))
_MODIFIERS = frozenset(("async", "static", "public", "private", "protected", "get", "set", "override", "readonly"))


def is_test(rel):
    """True for test files and folders (__tests__, tests, e2e, *.test.ts, test_*.py and so on)."""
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


def pairs(tokens):
    """{index of an opening bracket: index of its closer} and the reverse, in one pass."""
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
    and class or object methods `NAME(...) {...}`.
    """
    match = pairs(tokens)
    found = {}
    for i, token in enumerate(tokens):
        if token.kind != "name":
            continue
        name, paren = None, None
        if token.value == "function" and i + 2 < len(tokens) and tokens[i + 1].kind == "name" \
                and jslex.is_punct(tokens[i + 2], "("):
            name, paren = tokens[i + 1].value, i + 2
        elif i + 2 < len(tokens) and jslex.is_punct(tokens[i + 1], "=") and i \
                and tokens[i - 1].kind == "name" and tokens[i - 1].value in ("const", "let", "var"):
            k = i + 2
            if tokens[k].kind == "name" and tokens[k].value == "async":
                k += 1
            if k < len(tokens) and tokens[k].kind == "name" and tokens[k].value == "function":
                k += 1
                if k < len(tokens) and tokens[k].kind == "name":
                    k += 1
            if k < len(tokens) and jslex.is_punct(tokens[k], "("):
                name, paren = token.value, k
            elif k + 1 < len(tokens) and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "=>"):
                name, paren = token.value, None
                body = _arrow_body(tokens, k + 2, match)
                if body:
                    found.setdefault(name, []).append(body)
                continue
        elif i + 1 < len(tokens) and jslex.is_punct(tokens[i + 1], "(") and i and token.value not in _KEYWORDS \
                and (jslex.is_punct(tokens[i - 1], "{", "}", ";", ",") or tokens[i - 1].value in _MODIFIERS):
            close = match.get(i + 1)
            if close is not None and close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], "{", ":"):
                name, paren = token.value, i + 1
        if name is None or paren is None or paren not in match:
            continue
        k = match[paren] + 1
        if k < len(tokens) and jslex.is_punct(tokens[k], ":"):
            while k < len(tokens) and not jslex.is_punct(tokens[k], "{", "=>", ";"):
                k += 1
        if k < len(tokens) and jslex.is_punct(tokens[k], "=>"):
            body = _arrow_body(tokens, k + 1, match)
        elif k < len(tokens) and jslex.is_punct(tokens[k], "{") and k in match:
            body = (k + 1, match[k])
        else:
            body = None
        if body:
            found.setdefault(name, []).append(body)
    return found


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
