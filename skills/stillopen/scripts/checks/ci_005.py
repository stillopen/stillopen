"""CI-005: a security test that never runs.

A test about signing in, access, redaction, paywalls, webhooks, rate limits or tenant isolation, told by its name or
its file's, that is skipped:

- always: it.skip, test.skip("name", ...), describe.skip, xit, xdescribe, test.skip() with nothing to test, and in
  Python @pytest.mark.skip, @unittest.skip or a pytest.skip() the test reaches before anything else;
- by a variable of the environment, for every value the project's CI files give it, or for no value when none sets it:
  skipIf(!process.env.X), test.skip(process.env.X !== "true", ...), @pytest.mark.skipif(not os.environ.get("X")), an
  early `if (!process.env.X) return`, or a skip while DANGEROUS_BYPASS_RATE_LIMITS is "true" in a CI file that sets it
  so. A constant of the test file given the variable counts as the variable.

The suite passes, and the protection the test was written for is not checked.

Not reported: a test skipped by a feature flag or a constant of the code (it has a twin for the other case); a test
skipped on an operating system or a missing binary; tests that are not about security; and a project with no CI files,
where it cannot be told where the tests run. One finding for each test file.
"""
import ast
import re

from lib import events, finding, jslex, trace

CHECK_ID = "CI-005"
_SECURITY = frozenset(("auth", "authz", "authn", "authorization", "authorize", "authorized", "unauthorized", "authenticate",
                       "authenticated", "authentication", "access", "permission", "permissions", "rbac", "redact", "redaction",
                       "redacted", "paywall", "entitlement", "entitlements", "webhook", "webhooks", "signature", "rls", "policy",
                       "policies", "tenant", "tenants", "isolation", "idor", "csrf", "session", "sessions", "ratelimit",
                       "security", "privacy", "consent", "mfa", "otp", "password", "passwords", "login", "signin", "forbidden",
                       "scim", "sso", "oauth", "jwt", "secret", "secrets", "deny", "denies", "denied"))
_PAIRS = (("rate", "limit"), ("rate", "limits"), ("sign", "in"), ("row", "level"), ("2", "fa"))
_JS_TESTS = frozenset(("it", "test", "describe", "suite", "context", "specify"))
_ALWAYS = frozenset(("xit", "xdescribe", "xtest", "xcontext", "xspecify"))
_CI_FILES = re.compile(r"^(?:\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|bitbucket-pipelines\.ya?ml|codemagic\.ya?ml|"
                       r"bitrise\.ya?ml|\.circleci/config\.ya?ml|azure-pipelines\.ya?ml|\.buildkite/[^/]+\.ya?ml)$")
_SET = re.compile(r"(?:^|[\s\"'{,-])([A-Z][A-Z0-9_]{2,})\s*(?::\s+|=)['\"]?([^'\"\s#,}]*)", re.M)
_PLAIN = {
    "always": "The test is skipped every time the suite runs",
    "needs": "The test is skipped while %s is unset, and no CI file sets it",
    "avoids": "The test is skipped with the value CI gives %s",
}


def run(ctx, spec):
    ci = _ci_settings(ctx)
    findings = []
    for rel in ctx.files:
        if not events.is_test(rel) or events.is_tooling(rel):
            continue
        if rel.endswith(".py"):
            tree = ctx.py_ast(rel)
            found = _py_skips(rel, tree) if tree is not None else []
        elif rel.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")):
            found = _js_skips(ctx.tokens(rel), rel)
        else:
            continue
        kept = []
        for line, name, how, variable in found:
            if how == "always":
                kept.append((line, name, _PLAIN["always"]))
            elif ci is not None:
                values = ci.get(variable) or [None]
                if all(how(value) for value in values):
                    kept.append((line, name, (_PLAIN["needs"] if values == [None] else _PLAIN["avoids"]) % variable))
        if kept:
            findings.append(_finding(ctx, spec, rel, kept))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, rel, kept):
    places = [ctx.location(rel, line) for line, _name, _why in kept[:10]]
    steps = [trace.step("flaw", "%s: %s" % (why, name), ctx.location(rel, line)) for line, name, why in kept[:10]]
    steps.append(trace.step("impact", "The suite passes, and what the test protects is not checked"))
    count = len(kept)
    return finding.make_finding(
        spec, places, "code", key="skipped", trace_steps=steps,
        actually="%s holds %s that never %s in CI: %s." % (
            rel, "a security test" if count == 1 else "%d security tests" % count, "runs" if count == 1 else "run",
            kept[0][2][0].lower() + kept[0][2][1:]))


def about_security(*texts):
    for text in texts:
        found = events.words(text or "")
        if set(found) & _SECURITY or any(all(word in found for word in pair) for pair in _PAIRS):
            return True
    return False


def _ci_settings(ctx):
    """{variable: [values]} the project's CI files set, or None when it has none."""
    files = [rel for rel in ctx.files if _CI_FILES.match(rel)]
    if not files:
        return None
    found = {}
    for rel in files:
        for name, value in _SET.findall(ctx.read(rel)):
            found.setdefault(name, []).append(value.strip())
    return found


# JavaScript and TypeScript

def _js_skips(tokens, rel):
    """(line, test name, always|needs|avoids, variable) for each skip in a test file about security."""
    match = events.pairs(tokens)
    constants = _js_constants(tokens, match)
    found = []
    for k in range(len(tokens) - 2):
        token = tokens[k]
        if token.kind != "name" or k and jslex.is_punct(tokens[k - 1], ".", "?."):
            continue
        if token.value in _ALWAYS and jslex.is_punct(tokens[k + 1], "(") and k + 1 in match:
            name = _first_text(tokens, k + 2, match[k + 1])
            if about_security(name, rel):
                found.append((token.line, name or rel, "always", None))
            continue
        if token.value not in _JS_TESTS or not jslex.is_punct(tokens[k + 1], ".") or k + 3 >= len(tokens):
            continue
        method, opener = tokens[k + 2].value, k + 3
        if method not in ("skip", "skipIf", "runIf") or not jslex.is_punct(tokens[opener], "(") or opener not in match:
            continue
        close = match[opener]
        args = jslex.split_args(tokens, opener)
        if method == "skip":
            first = args[0] if args else None
            if first is None or first[1] - first[0] == 1 and tokens[first[0]].value == "true":
                name = _enclosing_test(tokens, match, k) or rel
                if about_security(name, rel):
                    found.append((token.line, name, "always", None))
            elif tokens[first[0]].kind == "str" and len(args) > 1:
                name = _first_text(tokens, first[0], first[1])
                if about_security(name, rel):
                    found.append((token.line, name, "always", None))
            else:                                   # Playwright: test.skip(condition, reason)
                name = _enclosing_test(tokens, match, k) or _file_tests(tokens, match) \
                    or _first_text(tokens, first[1], close) or rel
                how = _js_condition(tokens, match, first[0], first[1], constants)
                if how and about_security(name, rel):
                    found.append((token.line, name, how[0], how[1]))
            continue
        name = _first_text(tokens, close + 1, min(close + 12, len(tokens))) or rel
        how = _js_condition(tokens, match, opener + 1, close, constants)
        if how and about_security(name, rel):
            held = how[0] if method == "skipIf" else (lambda value, held=how[0]: not held(value))
            found.append((token.line, name, held, how[1]))
    for line, name, how in _js_early_returns(tokens, match, constants):
        if about_security(name, rel):
            found.append((line, name, how[0], how[1]))
    return found


def _file_tests(tokens, match):
    """The names of a file's tests, for a skip at its top level, which skips them all."""
    names = [_first_text(tokens, k + 2, match[k + 1]) for k in range(len(tokens) - 2)
             if tokens[k].value in _JS_TESTS and jslex.is_punct(tokens[k + 1], "(") and k + 1 in match
             and not (k and jslex.is_punct(tokens[k - 1], ".", "?."))]
    return "; ".join(name for name in names if name) or None


def _first_text(tokens, a, b):
    for k in range(a, b):
        if tokens[k].kind == "str" and tokens[k].value.strip():
            return tokens[k].value.strip()
    return None


def _enclosing_test(tokens, match, at):
    """The name of the test or describe block around tokens[at]."""
    k = at
    while True:
        k = events.enclosing(tokens, match, k)
        if k is None:
            return None
        if jslex.is_punct(tokens[k], "(") and k and tokens[k - 1].value in _JS_TESTS:
            return _first_text(tokens, k + 1, match.get(k, k + 1))


def _js_constants(tokens, match):
    """{name: (skipped, variable)} for constants of the file given an environment variable."""
    found = {}
    for k in range(1, len(tokens) - 3):
        if tokens[k - 1].value in ("const", "let", "var") and tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], "="):
            end = events.statement_end(tokens, match, k + 2)
            how = _js_condition(tokens, match, k + 2, end, {})
            if how:
                found[tokens[k].value] = how
    return found


def _js_condition(tokens, match, a, b, constants):
    """(skipped, variable): skipped(value) says whether the condition holds for a value of the variable (None: unset)."""
    for k in range(a, b):
        token = tokens[k]
        variable = None
        if token.value == "env" and k >= 2 and jslex.is_punct(tokens[k - 1], ".") and tokens[k - 2].value in ("process", "meta") \
                and k + 2 < len(tokens) and jslex.is_punct(tokens[k + 1], ".", "?."):
            variable = tokens[k + 2].value
            start, end = k - 2 if tokens[k - 2].value == "process" else k - 4, k + 3
        elif token.value == "env" and k >= 2 and tokens[k - 2].value == "process" and jslex.is_punct(tokens[k + 1], "[") \
                and tokens[k + 2].kind == "str":
            variable, start, end = tokens[k + 2].value, k - 2, k + 4
        elif token.kind == "name" and token.value in constants and not jslex.is_punct(tokens[k - 1], ".", "?."):
            held, variable = constants[token.value]
            if jslex.is_punct(tokens[k - 1], "!"):
                return (lambda value, held=held: not held(value)), variable
            return held, variable
        if variable is None:
            continue
        negated = start > 0 and jslex.is_punct(tokens[start - 1], "!")
        operator = tokens[end] if end < b else None
        literal = tokens[end + 1] if end + 1 < b else None
        if operator is not None and jslex.is_punct(operator, "===", "==", "!==", "!=") and literal is not None:
            if literal.kind == "str":
                wanted = literal.value
            elif literal.value in ("undefined", "null"):
                wanted = None
            else:
                return None
            differs = jslex.is_punct(operator, "!==", "!=")
            return (lambda value, wanted=wanted, differs=differs, negated=negated:
                    ((value != wanted) if differs else (value == wanted)) != negated), variable
        return (lambda value, negated=negated: bool(value) != negated), variable
    return None


def _js_early_returns(tokens, match, constants):
    """(line, test name, (skipped, variable)) for a test whose body starts with `if (condition) return`."""
    found = []
    for k in range(len(tokens) - 3):
        if tokens[k].value not in _JS_TESTS or not jslex.is_punct(tokens[k + 1], "(") or k + 1 not in match \
                or k and jslex.is_punct(tokens[k - 1], ".", "?."):
            continue
        close = match[k + 1]
        arrow = next((j for j in range(k + 2, close)
                      if jslex.is_punct(tokens[j], "=>") and jslex.is_punct(tokens[j + 1], "{")), None)
        if arrow is None or tokens[arrow + 2].value != "if" or not jslex.is_punct(tokens[arrow + 3], "("):
            continue
        test_end = match.get(arrow + 3)
        if test_end is None or tokens[test_end + 1].value != "return":
            continue
        how = _js_condition(tokens, match, arrow + 4, test_end, constants)
        if how:
            found.append((tokens[arrow + 2].line, _first_text(tokens, k + 2, arrow) or "", how))
    return found


# Python

_PY_SKIPS = frozenset(("skip", "skipif", "skipIf", "skipUnless"))


def _py_skips(rel, tree):
    found = []
    constants = _py_constants(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) \
                and any(isinstance(target, ast.Name) and target.id == "pytestmark" for target in node.targets):
            for mark in node.value.elts if isinstance(node.value, (ast.List, ast.Tuple)) else [node.value]:
                found += _py_mark(rel, mark, rel, node.lineno, constants)
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for decorator in node.decorator_list:
            found += _py_mark(rel, decorator, node.name, decorator.lineno, constants)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test") and node.body:
            first = node.body[0] if not isinstance(node.body[0], ast.Expr) or not isinstance(node.body[0].value, ast.Constant) \
                else (node.body[1] if len(node.body) > 1 else None)
            if first is not None and _py_skip_call(first) and about_security(node.name, rel):
                found.append((first.lineno, node.name, "always", None))
            elif isinstance(first, ast.If) and first.body \
                    and (_py_skip_call(first.body[0]) or isinstance(first.body[0], ast.Return)):
                how = _py_condition(first.test, constants)
                if how and about_security(node.name, rel):
                    found.append((first.lineno, node.name, how[0], how[1]))
    return found


def _py_skip_call(node):
    if isinstance(node, ast.Raise):
        return _py_name(node.exc.func if isinstance(node.exc, ast.Call) else node.exc) == "SkipTest"
    call = node.value if isinstance(node, (ast.Expr, ast.Return)) else None
    return isinstance(call, ast.Call) and _py_name(call.func) == "skip" and _py_owner(call.func) in ("pytest", "self")


def _py_mark(rel, mark, name, line, constants):
    call = mark if isinstance(mark, ast.Call) else None
    func = call.func if call else mark
    kind, owner = _py_name(func), _py_owner(func)
    if kind not in _PY_SKIPS or owner not in ("mark", "unittest", "pytest") or not about_security(name, rel):
        return []
    if kind == "skip":
        return [(line, name, "always", None)]
    if call is None or not call.args:
        return []
    how = _py_condition(call.args[0], constants)
    if not how:
        return []
    held = how[0] if kind in ("skipif", "skipIf") else (lambda value, held=how[0]: not held(value))
    return [(line, name, held, how[1])]


def _py_name(node):
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", None)


def _py_owner(node):
    if not isinstance(node, ast.Attribute):
        return None
    return _py_name(node.value)


def _py_constants(tree):
    found = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            how = _py_condition(node.value, {})
            if how:
                found[node.targets[0].id] = how
    return found


def _py_condition(node, constants, negated=False):
    """(skipped, variable): skipped(value) says whether the condition holds for a value of the variable (None: unset)."""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _py_condition(node.operand, constants, not negated)
    if isinstance(node, ast.Name) and node.id in constants:
        held, variable = constants[node.id]
        return (lambda value: held(value) != negated), variable
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        left, op, right = node.left, node.ops[0], node.comparators[0]
        if isinstance(op, (ast.In, ast.NotIn)) and isinstance(left, ast.Constant) and _py_environ(right):
            absent = isinstance(op, ast.NotIn)
            return (lambda value: ((value is None) == absent) != negated), left.value
        variable = _py_variable(left)
        if variable and isinstance(right, ast.Constant) and (right.value is None or isinstance(right.value, str)):
            wanted = right.value
            differs = isinstance(op, (ast.IsNot, ast.NotEq))
            if not isinstance(op, (ast.Is, ast.IsNot, ast.Eq, ast.NotEq)):
                return None
            return (lambda value: ((value != wanted) if differs else (value == wanted)) != negated), variable
        return None
    variable = _py_variable(node)
    if variable:
        return (lambda value: bool(value) != negated), variable
    return None


def _py_environ(node):
    return isinstance(node, ast.Attribute) and node.attr == "environ"


def _py_variable(node):
    """The name of the environment variable an expression reads: os.environ.get("X"), os.getenv("X"), os.environ["X"]."""
    if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
        func = node.func
        if isinstance(func, ast.Attribute) and (func.attr == "getenv" or func.attr == "get" and _py_environ(func.value)):
            return node.args[0].value
    if isinstance(node, ast.Subscript) and _py_environ(node.value) and isinstance(node.slice, ast.Constant):
        return node.slice.value
    return None
