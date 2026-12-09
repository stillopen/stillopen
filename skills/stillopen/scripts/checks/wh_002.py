"""WH-002: webhook signing secrets that fall back to empty, and signatures compared in non-constant time.

Empty fallback: a value whose name is a webhook, signing or endpoint secret (from any
object: process.env, import.meta.env, a typed env, settings) with `?? ""` or `|| ""`, a
Python `.get(NAME, "")`, `getattr(settings, NAME, "")`, `os.getenv(NAME, "")`, `or ""`, or
a settings class field defaulting to "". A fallback whose variable is checked for being
empty afterwards (`if (!secret) throw`) is guarded.

Timing: in a file that computes an HMAC (createHmac, crypto.subtle.sign, hmac.new), a
signature, digest, HMAC or expected value compared with ==, ===, != or !==, when the file
never uses timingSafeEqual, crypto.subtle.verify or compare_digest. Comparisons with a
literal (null, a number, "") or a length are not signature comparisons.
"""
import ast
import re

from lib import events, finding, jslex, trace

CHECK_ID = "WH-002"
SECRET_NAME = re.compile(r"(?:WEBHOOK|SIGNING|ENDPOINT|WHSEC)\w*SECRET|SECRET\w*(?:WEBHOOK|SIGNING)|WHSEC", re.I)
SIGNATURE_WORDS = frozenset(("sig", "signature", "signatures", "digest", "hmac", "mac", "expected", "computed", "hash"))
_EQUALITY = ("===", "==", "!==", "!=")
_STOP = (";", ",", "{", "}", "&&", "||", "?", ":", "=", "=>", "(", "[")
_LITERALS = frozenset(("null", "undefined", "true", "false", "typeof"))
_SIZES = frozenset(("length", "byteLength", "size"))
_GUARD_CALLS = frozenset(("assert", "invariant", "required", "ok"))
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


def _js_guarded(tokens, name):
    """True when the code checks NAME for being empty: `!NAME`, `NAME === ""`, `assert(NAME)`."""
    for k, token in enumerate(tokens):
        if token.kind != "name" or token.value != name or k == 0:
            continue
        before = tokens[k - 1]
        after = tokens[k + 1] if k + 1 < len(tokens) else None
        if jslex.is_punct(before, "!") and not jslex.is_punct(after, ".", "?.", "("):
            return True
        if jslex.is_punct(after, "===", "==") and k + 2 < len(tokens) and tokens[k + 2].kind == "str" \
                and tokens[k + 2].value == "":
            return True
        if jslex.is_punct(before, "(") and k > 1 and tokens[k - 2].kind == "name" and tokens[k - 2].value in _GUARD_CALLS:
            return True
    return False


def _js_shapes(tokens):
    found = []
    for i, token in enumerate(tokens[:-2]):
        if not jslex.is_punct(tokens[i + 1], "??", "||") or not _secret_before(tokens, i):
            continue
        fallback = tokens[i + 2]
        after = tokens[i + 3] if i + 3 < len(tokens) else None
        template = after is not None and after.kind == "name" and after.line == fallback.line and after.value != "as"
        if fallback.kind == "str" and fallback.value == "" and not template:
            name = _assigned(tokens, i)
            if name is None or not _js_guarded(tokens, name):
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
    for node in ast.walk(tree):
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not) and isinstance(node.operand, ast.Name) \
                and node.operand.id == name:
            return True
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id == name \
                and any(_empty(part) for part in node.comparators):
            return True
    return False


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
                and _empty(node.values[1]) and isinstance(node.values[0], ast.Call) \
                and (_secret_get(node.values[0]) is not None or _env_name(node.values[0])):
            empty = node
        elif isinstance(node, (ast.AnnAssign, ast.Assign)) and isinstance(parents.get(id(node)), ast.ClassDef):
            targets = [node.target] if isinstance(node, ast.AnnAssign) else node.targets
            if node.value is not None and _empty(node.value) and any(
                    isinstance(target, ast.Name) and SECRET_NAME.search(target.id) for target in targets):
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
