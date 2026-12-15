"""WH-002: webhook signing secrets that fall back to empty, and signatures compared in non-constant time.

Empty fallback: a value whose name is a webhook, signing or endpoint secret (from any
object: process.env, import.meta.env, a typed env, settings) with `?? ""` or `|| ""`, a
Python `.get(NAME, "")`, `getattr(settings, NAME, "")`, `os.getenv(NAME, "")`, `or ""` (after
one of those, or after settings.NAME or NAME itself), or a settings class field defaulting
to "". A fallback is guarded when the code stops when it is empty: the variable it is
assigned to, or `obj.KEY` for a property `KEY: ... ?? ""`, tested (`!secret`,
`secret === ""`, `!secret.length`, `secret.length === 0`, `!secret.trim()`) in an if whose
branch throws, raises, returns or exits, or passed to assert() and the like (a test that
only logs guards nothing); or a zod schema that rejects an empty string parsing it
(`.min(1)`, `.nonempty()`, `.length(n)`, `.startsWith("whsec_")`; .parse throws, .safeParse
does not). A class field is guarded by a raise on its being empty in the class's
model_validator or root_validator, in a field_validator that runs on the default (a
BaseSettings class, or validate_default), or in the module (`if not settings.NAME: raise`).

Timing: in a file that computes an HMAC (createHmac, crypto.subtle.sign, hmac.new), a
signature, digest, HMAC or expected value compared with ==, ===, != or !==, when the file
never uses timingSafeEqual, crypto.subtle.verify or compare_digest. Comparisons with a
literal (null, a number, "") or a length are not signature comparisons.
"""
import ast
import re

from checks.wh_003 import js_statement_end
from lib import events, finding, jslex, trace

CHECK_ID = "WH-002"
SECRET_NAME = re.compile(r"(?:WEBHOOK|SIGNING|ENDPOINT|WHSEC)\w*SECRET|SECRET\w*(?:WEBHOOK|SIGNING)|WHSEC", re.I)
SIGNATURE_WORDS = frozenset(("sig", "signature", "signatures", "digest", "hmac", "mac", "expected", "computed", "hash"))
_EQUALITY = ("===", "==", "!==", "!=")
_STOP = (";", ",", "{", "}", "&&", "||", "?", ":", "=", "=>", "(", "[")
_LITERALS = frozenset(("null", "undefined", "true", "false", "typeof"))
_SIZES = frozenset(("length", "byteLength", "size"))
_GUARD_CALLS = frozenset(("assert", "invariant", "required", "ok"))
# zod's string checks that reject "" (zod's API documentation: .nonempty() is an alias for .min(1)); .parse and
# .parseAsync throw a ZodError when a check fails, .safeParse returns a result instead.
_ZOD_PARSE = frozenset(("parse", "parseAsync"))
_PY_MODEL_VALIDATORS = frozenset(("model_validator", "root_validator"))
_PY_FIELD_VALIDATORS = frozenset(("field_validator", "validator"))
_LOOK_FOR = r"(?i)secret|hmac"
_SHAPES = {
    "empty": ("The signing secret falls back to an empty string when it is not set",
              "%s reads the webhook signing secret with an empty-string fallback."),
    "timing": ("The signature is compared with an ordinary equality test",
               "%s compares a computed signature with == or === instead of a constant-time function."),
}


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        for line, shape in _js_shapes(ctx.tokens(rel)):
            findings.append(_finding(ctx, spec, rel, line, shape))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            for line, shape in _py_shapes(tree):
                findings.append(_finding(ctx, spec, rel, line, shape))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, rel, line, shape):
    here = ctx.location(rel, line)
    text, actually = _SHAPES[shape]
    impact = ("Anyone can sign a forged message with an empty key, and it passes the check" if shape == "empty" else
              "The time each comparison takes can reveal the expected signature")
    return finding.make_finding(
        spec, [here], "code", key="%s:%d" % (shape, line),
        trace_steps=[trace.step("flaw", text, here), trace.step("impact", impact)],
        actually=actually % rel,
    )


def _secret_before(tokens, i):
    """True when tokens[i] ends a secret's name: NAME, obj.NAME or obj["NAME"]."""
    token = tokens[i]
    if token.kind == "name":
        return bool(SECRET_NAME.search(token.value))
    if jslex.is_punct(token, "]") and i >= 2 and tokens[i - 1].kind == "str" and jslex.is_punct(tokens[i - 2], "["):
        return bool(SECRET_NAME.search(tokens[i - 1].value))
    return False


def _assigned(tokens, i):
    """The name an expression at i is assigned to (`const NAME = ...`), or None."""
    for k in range(i - 1, max(i - 14, 0), -1):
        if tokens[k].kind == "punct" and tokens[k].value in (";", "{", "}"):
            return None
        if jslex.is_punct(tokens[k], "=") and tokens[k - 1].kind == "name":
            return tokens[k - 1].value
    return None


def _js_guarded(tokens, name, match=None, member=False):
    """True when the code stops when NAME is empty: `if (!NAME) throw ...` (or return, or process.exit), with the test
    `!NAME`, `NAME === ""`, `!NAME.length`, `NAME.length === 0` or `!NAME.trim()`; `assert(NAME)` and the like; or a
    zod schema that rejects "" parsing it (`.min(1).parse(NAME)`). member: NAME is a property, tested as `obj.NAME`."""
    match = events.pairs(tokens) if match is None else match
    for k, token in enumerate(tokens):
        if token.kind != "name" or token.value != name or k == 0:
            continue
        start = k
        while start >= 2 and jslex.is_punct(tokens[start - 1], ".", "?.") and tokens[start - 2].kind == "name":
            start -= 2
        if (start != k) != member or start == 0:
            continue                    # a property where a variable is meant, or the reverse
        before = tokens[start - 1]
        after = tokens[k + 1] if k + 1 < len(tokens) else None
        if jslex.is_punct(before, "(") and k > 1 and tokens[k - 2].kind == "name" and tokens[k - 2].value in _GUARD_CALLS:
            return True
        if jslex.is_punct(before, "(") and jslex.is_punct(after, ")") \
                and _js_parsed_nonempty(tokens, match, start - 1, None):
            return True
        tested = (jslex.is_punct(before, "!") and not jslex.is_punct(after, ".", "?.", "(")) \
            or (jslex.is_punct(after, "===", "==") and k + 2 < len(tokens) and tokens[k + 2].kind == "str"
                and tokens[k + 2].value == "") \
            or _js_empty_member(tokens, k, jslex.is_punct(before, "!"))
        if tested and _js_stops_when(tokens, match, k):
            return True
    return False


def _js_stops_when(tokens, match, index):
    """True when tokens[index] sits in the condition of an if whose branch throws, returns or exits."""
    k = events.enclosing(tokens, match, index)
    while k is not None and jslex.is_punct(tokens[k], "("):
        if k >= 1 and tokens[k - 1].kind == "name" and tokens[k - 1].value == "if" and k in match:
            end = js_statement_end(tokens, match, match[k] + 1)
            branch = tokens[match[k] + 1:end]
            return any(t.kind == "name" and t.value in ("throw", "return") for t in branch) \
                or "exit" in events.js_calls(tokens, match[k] + 1, end)
        k = events.enclosing(tokens, match, k)
    return False


def _js_empty_member(tokens, k, negated):
    """True for an emptiness test through a member of tokens[k]: `!NAME.length`, `!NAME.trim()` (negated), or
    `NAME.length === 0`, `NAME.length < 1`, `NAME.trim() === ""`."""
    if k + 2 >= len(tokens) or not jslex.is_punct(tokens[k + 1], ".", "?.") or tokens[k + 2].kind != "name":
        return False
    member, j = tokens[k + 2].value, k + 3
    if member == "trim" and j + 1 < len(tokens) and jslex.is_punct(tokens[j], "(") and jslex.is_punct(tokens[j + 1], ")"):
        j += 2
    elif member != "length":
        return False
    following = tokens[j] if j < len(tokens) else None
    if negated:
        return not jslex.is_punct(following, ".", "?.", "(", "[")
    if j + 1 >= len(tokens):
        return False
    value = tokens[j + 1]
    if member == "length":
        return (jslex.is_punct(following, "===", "==", "<=") and value.kind == "num" and value.value == "0") \
            or (jslex.is_punct(following, "<") and value.kind == "num" and value.value == "1")
    return jslex.is_punct(following, "===", "==") and value.kind == "str" and value.value == ""


def _js_nonempty_rule(tokens, start, end, key=None):
    """True when tokens[start:end] holds a zod check that rejects "": .min(n) or .length(n) with n of 1 or more,
    .nonempty(), or .startsWith("x"). With key, only the check on that property of an object schema counts."""
    if key is not None:
        for k in range(start, end - 1):
            if tokens[k].kind in ("name", "str") and tokens[k].value == key and jslex.is_punct(tokens[k + 1], ":"):
                stop = k + 2
                depth = 0
                while stop < end:
                    token = tokens[stop]
                    if token.kind == "punct" and token.value in jslex.OPEN:
                        depth += 1
                    elif token.kind == "punct" and token.value in jslex.CLOSE:
                        if depth == 0:
                            break
                        depth -= 1
                    elif depth == 0 and jslex.is_punct(token, ","):
                        break
                    stop += 1
                return _js_nonempty_rule(tokens, k + 2, stop)
        return False
    for k in range(max(start, 1), end - 2):
        if not (jslex.is_punct(tokens[k - 1], ".", "?.") and tokens[k].kind == "name"
                and jslex.is_punct(tokens[k + 1], "(")):
            continue
        argument = tokens[k + 2]
        if tokens[k].value == "nonempty":
            return True
        if tokens[k].value in ("min", "length") and argument.kind == "num":
            try:
                if float(argument.value) >= 1:
                    return True
            except ValueError:
                continue
        if tokens[k].value == "startsWith" and argument.kind == "str" and argument.value:
            return True
    return False


def _js_parsed_nonempty(tokens, match, open_index, key):
    """True when the bracket at open_index holds the argument of a zod .parse(...) or .parseAsync(...) whose
    schema rejects "" (for key, on that property): the schema written in place or a name defined in the file."""
    if not jslex.is_punct(tokens[open_index], "(") or open_index < 2 or tokens[open_index - 1].value not in _ZOD_PARSE \
            or not jslex.is_punct(tokens[open_index - 2], ".", "?."):
        return False
    k = open_index - 3
    while k >= 0:
        token = tokens[k]
        if jslex.is_punct(token, ")", "]") and k in match:
            k = match[k] - 1
            continue
        if token.kind == "name" and k >= 1 and jslex.is_punct(tokens[k - 1], ".", "?."):
            k -= 2
            continue
        break
    start = k
    if start < 0 or tokens[start].kind != "name":
        return False
    if start == open_index - 3:             # schema.parse(...): find `const schema = ...`
        for d in range(len(tokens) - 2):
            if tokens[d].kind == "name" and tokens[d].value in ("const", "let", "var") \
                    and tokens[d + 1].value == tokens[start].value and jslex.is_punct(tokens[d + 2], "="):
                return _js_nonempty_rule(tokens, d + 3, js_statement_end(tokens, match, d + 3), key)
        return False
    return _js_nonempty_rule(tokens, start, open_index - 2, key)


def _property_key(tokens, match, i):
    """KEY when the fallback after tokens[i] is the value of a property (`{ KEY: process.env.X ?? "" }`), else None."""
    open_index = events.enclosing(tokens, match, i)
    if open_index is None or not jslex.is_punct(tokens[open_index], "{"):
        return None
    for k in range(i, open_index, -1):
        if jslex.is_punct(tokens[k], ",", "{"):
            return None
        if jslex.is_punct(tokens[k], ":") and tokens[k - 1].kind in ("name", "str"):
            return tokens[k - 1].value
    return None


def _js_fallback_parsed(tokens, match, i):
    """True when the fallback after tokens[i] is an argument of a zod parse that rejects "": in place
    (`z.string().min(1).parse(X ?? "")`) or as a property of a parsed object (`schema.parse({ KEY: X ?? "" })`)."""
    open_index = events.enclosing(tokens, match, i)
    if open_index is not None and jslex.is_punct(tokens[open_index], "(") \
            and _js_parsed_nonempty(tokens, match, open_index, None):
        return True
    if open_index is None or not jslex.is_punct(tokens[open_index], "{"):
        return False
    key = None
    for k in range(i, open_index, -1):
        if jslex.is_punct(tokens[k], ",", "{"):
            break
        if jslex.is_punct(tokens[k], ":") and tokens[k - 1].kind in ("name", "str"):
            key = tokens[k - 1].value
            break
    outer = events.enclosing(tokens, match, open_index)
    return key is not None and outer is not None and _js_parsed_nonempty(tokens, match, outer, key)


def _js_shapes(tokens):
    found = []
    match = events.pairs(tokens)
    for i, token in enumerate(tokens[:-2]):
        if not jslex.is_punct(tokens[i + 1], "??", "||") or not _secret_before(tokens, i):
            continue
        fallback = tokens[i + 2]
        after = tokens[i + 3] if i + 3 < len(tokens) else None
        template = after is not None and after.kind == "name" and after.line == fallback.line and after.value != "as"
        if fallback.kind == "str" and fallback.value == "" and not template:
            if _js_fallback_parsed(tokens, match, i):
                continue
            name, key = _assigned(tokens, i), _property_key(tokens, match, i)
            if not ((name is not None and _js_guarded(tokens, name, match))
                    or (key is not None and _js_guarded(tokens, key, match, member=True))):
                found.append((tokens[i + 1].line, "empty"))
    names = {token.value for token in tokens if token.kind == "name"}
    hmac_used = "createHmac" in names or any(
        tokens[k].value == "subtle" and jslex.is_punct(tokens[k + 1], ".") and tokens[k + 2].value == "sign"
        for k in range(len(tokens) - 2))
    constant_time = "timingSafeEqual" in names or any(
        tokens[k].value == "subtle" and jslex.is_punct(tokens[k + 1], ".") and tokens[k + 2].value == "verify"
        for k in range(len(tokens) - 2))
    if hmac_used and not constant_time:
        for i, token in enumerate(tokens):
            if token.kind == "punct" and token.value in _EQUALITY:
                left, right = _operand(tokens, i, -1), _operand(tokens, i, 1)
                if not (_literal(left) or _literal(right)) and (_signature(left) or _signature(right)):
                    found.append((token.line, "timing"))
    return sorted(set(found))


def _operand(tokens, i, step):
    """Tokens on one side of the operator at i (step -1 left, +1 right), up to the operand's end."""
    found, j, depth = [], i + step, 0
    opens, closes = ((")", "]"), ("(", "[")) if step < 0 else (("(", "["), (")", "]"))
    while 0 <= j < len(tokens) and len(found) < 16:
        token = tokens[j]
        if token.kind == "punct" and token.value in opens:
            depth += 1
        elif token.kind == "punct" and token.value in closes:
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and token.kind == "punct" and token.value in _STOP:
            break
        elif depth == 0 and token.kind == "name" and token.value in ("return", "if", "await"):
            break
        found.append(token)
        j += step
    return found if step > 0 else found[::-1]


def _literal(operand):
    """True for null, undefined, true, false, typeof x, numbers, "" and lengths."""
    if not operand:
        return True
    if len(operand) == 1 and (operand[0].kind == "num" or (operand[0].kind == "str" and operand[0].value == "")
                              or operand[0].value in _LITERALS):
        return True
    if operand[0].kind == "name" and operand[0].value == "typeof":
        return True
    return operand[-1].kind == "name" and operand[-1].value in _SIZES


def _signature(operand):
    return any(token.kind in ("name", "str") and SIGNATURE_WORDS & set(events.words(token.value)) for token in operand)


def _py_text(node):
    parts = []
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            parts.append(child.id)
        elif isinstance(child, ast.Attribute):
            parts.append(child.attr)
        elif isinstance(child, ast.Constant) and isinstance(child.value, str):
            parts.append(child.value)
    return parts


def _empty(node):
    return isinstance(node, ast.Constant) and node.value == ""


def _secret_get(node):
    """True when node reads a secret with a default: x.get(NAME, ...), os.getenv(NAME, ...), getattr(x, NAME, ...)."""
    if not isinstance(node, ast.Call):
        return None
    name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
    if name in ("get", "getenv") and node.args and isinstance(node.args[0], ast.Constant) \
            and isinstance(node.args[0].value, str) and SECRET_NAME.search(node.args[0].value):
        return node.args[1] if len(node.args) > 1 else None
    if name == "getattr" and len(node.args) == 3 and isinstance(node.args[1], ast.Constant) \
            and isinstance(node.args[1].value, str) and SECRET_NAME.search(node.args[1].value):
        return node.args[2]
    return None


def _py_guarded(tree, name):
    """True when the module stops when the variable NAME is empty: an if testing `not NAME`, `NAME == ""` or
    `len(NAME) == 0` that raises, returns or exits."""
    return _py_raises_when_empty([tree], lambda node: isinstance(node, ast.Name) and node.id == name, stops=True)


def _py_empty_test(test, refers):
    """True when test holds for an empty value of what refers(node) picks: not X, X == "", len(X) == 0, len(X) < 1,
    or any of them joined by or. `X is None` is no test for "", the value a fallback gives."""
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        return any(_py_empty_test(value, refers) for value in test.values)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return refers(test.operand)
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return False
    left, op, right = test.left, test.ops[0], test.comparators[0]
    if refers(left) and isinstance(op, ast.Eq) and _empty(right):
        return True
    sized = isinstance(left, ast.Call) and isinstance(left.func, ast.Name) and left.func.id == "len" \
        and len(left.args) == 1 and refers(left.args[0])
    return sized and isinstance(right, ast.Constant) and (
        (isinstance(op, (ast.Eq, ast.LtE)) and right.value == 0) or (isinstance(op, ast.Lt) and right.value == 1))


def _py_raises_when_empty(roots, refers, stops=False):
    """True when an if in roots raises when what refers(node) picks is empty (stops: or returns, or exits)."""
    def stopping(item):
        if isinstance(item, ast.Raise):
            return True
        if not stops:
            return False
        return isinstance(item, ast.Return) or (isinstance(item, ast.Call) and _decorator_name(item) == "exit")
    return any(isinstance(node, ast.If) and _py_empty_test(node.test, refers)
               and any(stopping(item) for statement in node.body for item in ast.walk(statement))
               for root in roots for node in ast.walk(root))


def _decorator_name(decorator):
    func = decorator.func if isinstance(decorator, ast.Call) else decorator
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")


def _py_field_guarded(tree, cls, field):
    """True when a settings class field is checked for being empty with a raise: in the class's model_validator or
    root_validator (they run on every instance, defaults included); in a field_validator or validator on the field
    that runs on its default (a BaseSettings class validates defaults, as does validate_default=True or v1's
    always=True); or in the module (`if not settings.FIELD: raise`)."""
    def on_field(node):
        if isinstance(node, ast.Attribute):
            return node.attr == field
        if isinstance(node, ast.Subscript):
            return isinstance(node.slice, ast.Constant) and node.slice.value == field
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" \
            and bool(node.args) and isinstance(node.args[0], ast.Constant) and node.args[0].value == field
    keywords = {(item.arg, getattr(item.value, "value", None)) for item in ast.walk(cls) if isinstance(item, ast.keyword)}
    settings = any(_decorator_name(base) == "BaseSettings" for base in cls.bases)
    defaults_validated = ("validate_default", True) in keywords or (settings and ("validate_default", False)
                                                                   not in keywords)
    for function in cls.body:
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in function.decorator_list:
            name = _decorator_name(decorator)
            if name in _PY_MODEL_VALIDATORS and _py_raises_when_empty([function], on_field):
                return True
            if name not in _PY_FIELD_VALIDATORS or not isinstance(decorator, ast.Call):
                continue
            named = {arg.value for arg in decorator.args if isinstance(arg, ast.Constant)}
            always = any(item.arg == "always" and getattr(item.value, "value", None) is True
                         for item in decorator.keywords)
            params = [arg.arg for arg in function.args.args if arg.arg not in ("self", "cls")]
            if (field in named or "*" in named) and params and (defaults_validated or always) and _py_raises_when_empty(
                    [function], lambda node, value=params[0]: isinstance(node, ast.Name) and node.id == value):
                return True
    outside = [node for node in tree.body if node is not cls]
    return _py_raises_when_empty(outside, lambda node: isinstance(node, ast.Attribute) and node.attr == field,
                                 stops=True)


def _py_shapes(tree):
    parents = events.py_parents(tree)
    found = []
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "hmac":
            imported |= {alias.asname or alias.name for alias in node.names if alias.name in ("new", "HMAC")}
    calls = set()
    for node in ast.walk(tree):
        empty = None
        if isinstance(node, ast.Call):
            func = node.func
            owner = func.value if isinstance(func, ast.Attribute) else None
            calls.add((getattr(owner, "id", ""), func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")))
            default = _secret_get(node)
            empty = node if default is not None and _empty(default) else None
        elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) and len(node.values) == 2 \
                and _empty(node.values[1]) and (
                    (isinstance(node.values[0], ast.Call)
                     and (_secret_get(node.values[0]) is not None or _env_name(node.values[0])))
                    or (isinstance(node.values[0], ast.Attribute) and SECRET_NAME.search(node.values[0].attr))
                    or (isinstance(node.values[0], ast.Name) and SECRET_NAME.search(node.values[0].id))):
            empty = node
        elif isinstance(node, (ast.AnnAssign, ast.Assign)) and isinstance(parents.get(id(node)), ast.ClassDef):
            targets = [node.target] if isinstance(node, ast.AnnAssign) else node.targets
            fields = [target.id for target in targets if isinstance(target, ast.Name) and SECRET_NAME.search(target.id)]
            if node.value is not None and _empty(node.value) and fields \
                    and not _py_field_guarded(tree, parents[id(node)], fields[0]):
                found.append((node.lineno, "empty"))
        if empty is not None:
            assigned = parents.get(id(empty))
            target = assigned.targets[0] if isinstance(assigned, ast.Assign) and len(assigned.targets) == 1 else None
            if not (isinstance(target, ast.Name) and _py_guarded(tree, target.id)):
                found.append((empty.lineno, "empty"))
    hmac_used = any((owner == "hmac" and name in ("new", "HMAC")) or (not owner and name in imported)
                    for owner, name in calls)
    constant_time = any(name == "compare_digest" for _owner, name in calls)
    if hmac_used and not constant_time:
        for node in ast.walk(tree):
            if isinstance(node, ast.Compare) and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
                parts = [node.left] + list(node.comparators)
                if any(_py_literal(part) for part in parts):
                    continue
                if any(SIGNATURE_WORDS & set(w for text in _py_text(part) for w in events.words(text)) for part in parts):
                    found.append((node.lineno, "timing"))
    return sorted(set(found))


def _env_name(node):
    """True for os.getenv(NAME) or os.environ.get(NAME) with a secret's name and no default."""
    name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
    return name in ("get", "getenv") and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) \
        and isinstance(node.args[0].value, str) and bool(SECRET_NAME.search(node.args[0].value))


def _py_literal(node):
    if isinstance(node, ast.Constant) and (node.value is None or isinstance(node.value, (bool, int, float))
                                           or node.value == ""):
        return True
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "len"
