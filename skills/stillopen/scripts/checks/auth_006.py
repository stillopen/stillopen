"""AUTH-006: admin or role decided by something the user can change, or by a default that lets everyone in.

- metadata: a role, admin flag, permission, plan or tier read from metadata the user can
  write: Supabase user_metadata (raw_user_meta_data in SQL) and Clerk unsafeMetadata,
  directly, destructured or through a name bound to it; a one-time copy at the top level
  of a migration (an UPDATE or INSERT outside a function body) is not a decision;
- email: an email address deciding admin: an equality with an address or with a setting
  naming the admins' addresses (process.env.ADMIN_EMAIL), an @domain suffix, or membership
  in an admin email list;
- default: an env flag that skips or disables auth or admin checks and defaults to on, an
  admin list that defaults to "*", or an admin list that lets everyone in when it is empty
  (not when the other half of the test is a negation: `!LIST.includes(x)`, `=== -1`).
"""
import ast
import re

from lib import events, finding, jslex, trace

CHECK_ID = "AUTH-006"
METADATA = frozenset(("user_metadata", "raw_user_meta_data", "unsafeMetadata", "unsafe_metadata"))
ROLE_WORDS = frozenset(("role", "roles", "admin", "permission", "permissions", "staff", "superuser", "owner",
                        "moderator", "plan", "tier", "scope", "scopes", "access", "level", "group", "groups"))
ADMIN_WORDS = frozenset(("admin", "admins", "staff", "superuser", "superadmin", "owner", "owners", "moderator",
                         "moderators", "internal"))
_AUTHISH = frozenset(("auth", "admin", "admins", "login", "security", "permission", "permissions", "acl",
                      "verification", "verify", "authorization"))
_BYPASS = frozenset(("skip", "bypass", "disable", "disabled", "no", "insecure"))
_ON_VALUES = frozenset(("true", "1", "yes", "on", "*"))
_SQL_ROLE = re.compile(r"(?:raw_)?user_meta_?data'?\s*(?:->>?|#>>?)\s*'?\{?(role|roles|admin|is_admin|permissions|plan|tier"
                       r"|staff)\b", re.I)
_SHAPES = {
    "metadata": dict(
        text="The decision reads account details the user can edit themselves",
        headline="Users can make themselves admins",
        risk="Your app decides roles from account details the user can edit, so anyone can give themselves more "
             "rights.",
        actually="%s decides a role or plan from metadata the user can change themselves."),
    "email": dict(
        text="Admin rights follow an email address",
        headline="Admin rights depend on an email address",
        risk="Your app decides who is an admin by email address, which is a contact detail, not a permission.",
        actually="%s decides admin rights by email address."),
    "default": dict(
        text="An empty or missing setting lets everyone in",
        headline="Admin checks let everyone in when a setting is missing",
        risk="Your admin check lets everyone through if one setting is empty or missing, so one missed setting "
             "makes every user an admin.",
        actually="%s lets everyone through when its admin setting is empty or missing."),
}
_LOOK_FOR = r"(?i)admin|metadata|role"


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
    for rel in ctx.files:
        if rel.endswith(".sql") and not events.is_test(rel):
            raw = ctx.read(rel)
            code = sql_without_comments(raw)
            for match in _SQL_ROLE.finditer(code):
                if not _one_time_copy(code, match.start()):
                    findings.append(_finding(ctx, spec, rel, raw.count("\n", 0, match.start()) + 1, "metadata"))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, _unique(findings), spec["passed_note"])


def _unique(findings):
    seen, kept = set(), []
    for item in findings:
        if item["id"] not in seen:
            seen.add(item["id"])
            kept.append(item)
    return kept


def sql_without_comments(raw):
    """The SQL with comments blanked (offsets and lines kept) and string literals left as they are."""
    out, i, n = list(raw), 0, len(raw)
    while i < n:
        if raw.startswith("--", i):
            end = raw.find("\n", i)
            end = n if end < 0 else end
            out[i:end] = " " * (end - i)
            i = end
        elif raw.startswith("/*", i):
            end = raw.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out[i:end] = [ch if ch == "\n" else " " for ch in raw[i:end]]
            i = end
        elif raw[i] == "'":
            j = i + 1
            while j < n and not (raw[j] == "'" and not raw.startswith("''", j)):
                j += 2 if raw.startswith("''", j) else 1
            i = j + 1
        else:
            i += 1
    return "".join(out)


_DOLLAR_QUOTE = re.compile(r"\$[A-Za-z_]*\$")


def _one_time_copy(code, pos):
    """True when the read at pos is in an UPDATE or INSERT at the top level of a migration (`update auth.users set
    raw_app_meta_data = ... raw_user_meta_data->>'role'`): it runs once, to move the value somewhere the user cannot
    write, and decides nothing later. The same read in a function or trigger body ($$ ... $$), which runs for every
    new user, or in a policy or view, still counts."""
    if len(_DOLLAR_QUOTE.findall(code, 0, pos)) % 2:
        return False
    start = code.rfind(";", 0, pos) + 1
    return bool(re.match(r"\s*(?:update|insert\s+into)\b", code[start:pos], re.I))


def _finding(ctx, spec, rel, line, shape):
    here = ctx.location(rel, line)
    copy = _SHAPES[shape]
    return finding.make_finding(
        spec, [here], "code", key="%s:%d" % (shape, line),
        actually=copy["actually"] % rel,
        trace_steps=[trace.step("flaw", copy["text"], here),
                     trace.step("impact", "Someone who should not be an admin gets admin rights")],
        headline=copy["headline"], risk=copy["risk"])


def _role_key(value):
    return bool(ROLE_WORDS & set(events.words(value)))


def _emailish(value):
    return "email" in events.words(value) or "emails" in events.words(value)


def _adminish(value):
    return bool(ADMIN_WORDS & set(events.words(value)))


# JavaScript and TypeScript

def _js_contexts(tokens):
    """Token ranges of functions named for admin decisions."""
    return [body for name, bodies in events.js_functions(tokens).items() if _adminish(name) for body in bodies]


def _assigned_name(tokens, i):
    for k in range(i - 1, max(i - 16, -1), -1):
        if tokens[k].kind == "punct" and tokens[k].value in (";", "{", "}"):
            return None
        if jslex.is_punct(tokens[k], "=", ":") and k > 0 and tokens[k - 1].kind == "name":
            return tokens[k - 1].value
    return None


def _operand_words(tokens, i, step):
    """Words of the names in the operand next to tokens[i] (step 1 after it, -1 before it), stepping over calls:
    `user.email.toLowerCase()`, `process.env.ADMIN_EMAILS?.split(",")`."""
    words, k = set(), i + step
    while 0 <= k < len(tokens):
        token = tokens[k]
        if token.kind == "name":
            words |= set(events.words(token.value))
        elif step < 0 and jslex.is_punct(token, ")", "]"):
            opener = _opener(tokens, k)
            if opener is None:
                break
            k = opener
        elif step > 0 and jslex.is_punct(token, "(", "["):
            k = jslex.matching(tokens, k)
        elif not (token.kind == "str" or jslex.is_punct(token, ".", "?.", "!")):
            break
        k += step
    return words


def _opener(tokens, close):
    depth = 0
    for k in range(close, -1, -1):
        if tokens[k].kind == "punct" and tokens[k].value in jslex.CLOSE:
            depth += 1
        elif tokens[k].kind == "punct" and tokens[k].value in jslex.OPEN:
            depth -= 1
            if depth == 0:
                return k
    return None


def _admin_emails(words):
    """True for an operand that names the admins' addresses: process.env.ADMIN_EMAIL, ADMIN_EMAILS, settings.STAFF_EMAILS."""
    return bool(words & {"admin", "admins", "staff", "superuser", "superadmin", "moderator", "moderators"}) \
        and bool(words & {"email", "emails"})


def _js_metadata_names(tokens):
    """(aliases, lines): names bound to user metadata (`const meta = user.user_metadata`), and the lines that
    destructure a role from it (`const { role } = user.user_metadata`)."""
    aliases, lines = set(), []
    for i in range(1, len(tokens) - 1):
        if tokens[i - 1].value not in ("const", "let", "var") or not jslex.is_punct(tokens[i + 1], "="):
            continue
        k = i + 2
        while k < len(tokens) and (tokens[k].kind == "name" or jslex.is_punct(tokens[k], ".", "?.")):
            k += 1
        if k == i + 2 or tokens[k - 1].value not in METADATA or (
                k < len(tokens) and not jslex.is_punct(tokens[k], ";", "??", "||") and tokens[k].line == tokens[k - 1].line):
            continue
        if tokens[i].kind == "name":
            aliases.add(tokens[i].value)
    for i in range(1, len(tokens) - 1):
        if not (jslex.is_punct(tokens[i], "{") and tokens[i - 1].value in ("const", "let", "var")):
            continue
        close = jslex.matching(tokens, i)
        k = close + 2
        if close + 1 >= len(tokens) or not jslex.is_punct(tokens[close + 1], "="):
            continue
        while k < len(tokens) and (tokens[k].kind == "name" or jslex.is_punct(tokens[k], ".", "?.")):
            k += 1
        if k > close + 2 and (tokens[k - 1].value in METADATA or tokens[k - 1].value in aliases) \
                and any(key != "..." and _role_key(key) for key, _local in jslex.destructured(tokens, i)):
            lines.append(tokens[i].line)
    return aliases, lines


def _js_shapes(tokens):
    found = []
    contexts = _js_contexts(tokens)
    aliases, destructured = _js_metadata_names(tokens)
    found += [(line, "metadata") for line in destructured]

    def deciding(i):
        name = _assigned_name(tokens, i)
        return any(start <= i < end for start, end in contexts) or (name is not None and _adminish(name))
    for i, token in enumerate(tokens):
        if token.kind == "name" and (token.value in METADATA or (
                token.value in aliases and not (i and jslex.is_punct(tokens[i - 1], ".", "?.")))) and i + 2 < len(tokens):
            nxt = tokens[i + 1]
            if jslex.is_punct(nxt, ".", "?.") and tokens[i + 2].kind == "name" and _role_key(tokens[i + 2].value):
                found.append((token.line, "metadata"))
            elif jslex.is_punct(nxt, "[") and tokens[i + 2].kind == "str" and _role_key(tokens[i + 2].value):
                found.append((token.line, "metadata"))
            elif jslex.is_punct(nxt, "?.") and jslex.is_punct(tokens[i + 2], "[") and i + 3 < len(tokens) \
                    and tokens[i + 3].kind == "str" and _role_key(tokens[i + 3].value):
                found.append((token.line, "metadata"))
        if token.kind == "punct" and token.value in ("===", "==") and 0 < i < len(tokens) - 1:
            for literal, side in ((tokens[i + 1], -1), (tokens[i - 1], 1)):
                if literal.kind == "str" and "@" in literal.value and "email" in _operand_words(tokens, i, side) \
                        and deciding(i):
                    found.append((token.line, "email"))
            left, right = _operand_words(tokens, i, -1), _operand_words(tokens, i, 1)
            if ("email" in left and _admin_emails(right)) or ("email" in right and _admin_emails(left)):
                found.append((token.line, "email"))
        if token.kind == "name" and token.value == "endsWith" and i > 1 and jslex.is_punct(tokens[i - 1], ".") \
                and i + 2 < len(tokens) and tokens[i + 2].kind == "str" and tokens[i + 2].value.startswith("@") \
                and "email" in _operand_words(tokens, i - 1, -1) and deciding(i):
            found.append((token.line, "email"))
        if token.kind == "name" and token.value in ("includes", "has") and i > 1 and jslex.is_punct(tokens[i - 1], ".", "?.") \
                and ((tokens[i - 2].kind == "name" and _adminish(tokens[i - 2].value))
                     or _admin_emails(_operand_words(tokens, i - 1, -1))) and i + 2 < len(tokens) \
                and jslex.is_punct(tokens[i + 1], "("):
            close = jslex.matching(tokens, i + 1)
            if any(t.kind == "name" and _emailish(t.value) for t in tokens[i + 2:close]):
                found.append((token.line, "email"))
        if jslex.is_punct(token, "??", "||") and i > 0 and i + 1 < len(tokens) and tokens[i + 1].kind == "str":
            name = _env_name(tokens, i - 1)
            if name and _fails_open(name, tokens[i + 1].value):
                found.append((token.line, "default"))
        or_at = None
        if jslex.is_punct(token, "!") and i + 4 < len(tokens) and tokens[i + 1].kind == "name" \
                and is_list(tokens[i + 1].value) and jslex.is_punct(tokens[i + 2], ".") \
                and tokens[i + 3].value in ("length", "size") and jslex.is_punct(tokens[i + 4], "||"):
            or_at = i + 4
        if token.kind == "name" and is_list(token.value) and i + 5 < len(tokens) \
                and jslex.is_punct(tokens[i + 1], ".") and tokens[i + 2].value in ("length", "size") \
                and jslex.is_punct(tokens[i + 3], "===", "==") and tokens[i + 4].value == "0" \
                and jslex.is_punct(tokens[i + 5], "||"):
            or_at = i + 5
        if or_at is not None and not _js_negated(tokens, or_at + 1) and not _js_denies(tokens, i):
            found.append((token.line, "default"))
    return sorted(set(found))


def _js_negated(tokens, start):
    """True when the part of a condition starting at start tests that the user is not in the list: `!LIST.includes(x)`,
    `LIST.indexOf(x) === -1` or `< 0`, `LIST.includes(x) === false`, `!== true`."""
    if start >= len(tokens):
        return False
    if jslex.is_punct(tokens[start], "!"):
        return True
    k, depth = start, 0
    while k < len(tokens):
        token = tokens[k]
        if token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (jslex.is_punct(token, "||", "&&", ";", ",") or token.line > tokens[start].line + 2):
            break
        elif depth == 0 and k + 1 < len(tokens):
            after = tokens[k + 1]
            if jslex.is_punct(token, "===", "==") and (after.value == "false" or (
                    jslex.is_punct(after, "-") and k + 2 < len(tokens) and tokens[k + 2].value == "1")):
                return True
            if jslex.is_punct(token, "!==", "!=") and after.value == "true":
                return True
            if jslex.is_punct(token, "<") and after.value == "0":
                return True
        k += 1
    return False


def is_list(name):
    """True for list names such as ADMINS, ADMIN_EMAILS, allowedUsers or ALLOWLIST; not admin or allowed."""
    found = set(events.words(name))
    if found & {"admins", "owners", "moderators", "superusers", "superadmins", "allowlist", "whitelist"}:
        return True
    return bool(found & {"admin", "staff", "owner", "moderator", "allowed", "superuser"}) and bool(
        found & {"list", "ids", "emails", "users", "set", "members"})


def _js_denies(tokens, index):
    """True when the if statement holding tokens[index] refuses access: throw, return false or null, 401 or 403."""
    match = events.pairs(tokens)
    open_index = events.enclosing(tokens, match, index)
    while open_index is not None and tokens[open_index].value == "(":
        head = tokens[open_index - 1] if open_index else None
        if head is not None and head.kind == "name" and head.value == "if" and open_index in match:
            start = match[open_index] + 1
            end = events.statement_end(tokens, match, start)
            body = tokens[start:end]
            return any((t.kind == "name" and t.value == "throw") or (t.kind == "num" and t.value in ("401", "403"))
                       or (t.kind == "name" and t.value == "return" and k + 1 < len(body)
                           and body[k + 1].value in ("false", "null", "undefined"))
                       for k, t in enumerate(body))
        open_index = events.enclosing(tokens, match, open_index)
    return False


def _env_name(tokens, i):
    """NAME when tokens[i] ends process.env.NAME, env.NAME or env["NAME"]."""
    token = tokens[i]
    if token.kind == "name" and i >= 2 and jslex.is_punct(tokens[i - 1], ".") and tokens[i - 2].value == "env":
        return token.value
    if jslex.is_punct(token, "]") and i >= 3 and tokens[i - 1].kind == "str" and jslex.is_punct(tokens[i - 2], "[") \
            and tokens[i - 3].value == "env":
        return tokens[i - 1].value
    return None


def _fails_open(name, default):
    name = re.sub(r"^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_)", "", name)
    found = set(events.words(name))
    if default.lower() not in _ON_VALUES or not found & _AUTHISH:
        return False
    return default == "*" or bool(found & _BYPASS)


# Python

def _py_chain(node):
    """Names along an attribute, subscript or .get() chain, innermost first."""
    parts = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Subscript):
            if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                parts.append(node.slice.value)
            node = node.value
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" \
                and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            parts.append(node.args[0].value)
            node = node.func.value
        elif isinstance(node, ast.Name):
            parts.append(node.id)
            return list(reversed(parts))
        else:
            return list(reversed(parts))


def _py_deciding(parents, node):
    current = node
    while id(current) in parents:
        parent = parents[id(current)]
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return _adminish(parent.name)
        if isinstance(parent, ast.Assign) and any(isinstance(t, ast.Name) and _adminish(t.id) for t in parent.targets):
            return True
        current = parent
    return False


def _py_text(node):
    return {word for child in ast.walk(node) for word in events.words(
        child.id if isinstance(child, ast.Name) else child.attr if isinstance(child, ast.Attribute) else "")}


def _py_all_words(node):
    """Words of the names and the string keys in an expression: os.environ["ADMIN_EMAIL"] gives os, environ, admin,
    email."""
    return _py_text(node) | {word for child in ast.walk(node) if isinstance(child, ast.Constant)
                             and isinstance(child.value, str) for word in events.words(child.value)}


def _py_denies(parents, node):
    """True when the if statement testing node refuses access: raise, return False or None, 401 or 403."""
    parent = parents.get(id(node))
    if not (isinstance(parent, ast.If) and parent.test is node):
        return False
    for stmt in parent.body:
        for child in ast.walk(stmt):
            if isinstance(child, ast.Raise):
                return True
            if isinstance(child, ast.Return) and (child.value is None or (
                    isinstance(child.value, ast.Constant) and child.value.value in (False, None))):
                return True
            if isinstance(child, ast.Constant) and child.value in (401, 403):
                return True
    return False


def _py_metadata_aliases(tree):
    """Names bound to user metadata: `meta = user.user_metadata` or `meta = user["user_metadata"]`."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            value = node.value
            if isinstance(value, ast.BoolOp) and isinstance(value.op, ast.Or) and value.values:
                value = value.values[0]
            chain = _py_chain(value) if isinstance(value, (ast.Attribute, ast.Subscript, ast.Call)) else []
            if chain and chain[-1] in METADATA:
                found.add(node.targets[0].id)
    return found


def _py_shapes(tree):
    parents = events.py_parents(tree)
    found = []
    aliases = _py_metadata_aliases(tree)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
            chain = _py_chain(node)
            for k, part in enumerate(chain[:-1]):
                if (part in METADATA or (k == 0 and part in aliases)) and _role_key(chain[k + 1]) \
                        and not isinstance(parents.get(id(node)), (ast.Attribute, ast.Subscript)):
                    found.append((node.lineno, "metadata"))
                    break
        if isinstance(node, ast.Compare):
            sides = [node.left] + list(node.comparators)
            for op, left, right in zip(node.ops, sides, sides[1:]):
                if isinstance(op, (ast.Eq, ast.NotEq)):
                    for literal, other in ((right, left), (left, right)):
                        if isinstance(literal, ast.Constant) and isinstance(literal.value, str) and "@" in literal.value \
                                and "email" in _py_text(other) and _py_deciding(parents, node):
                            found.append((node.lineno, "email"))
                    if ("email" in _py_text(left) and _admin_emails(_py_all_words(right))) or (
                            "email" in _py_text(right) and _admin_emails(_py_all_words(left))):
                        found.append((node.lineno, "email"))
                elif isinstance(op, (ast.In, ast.NotIn)) and "email" in _py_text(left) and (
                        (isinstance(right, ast.Name) and _adminish(right.id)) or _admin_emails(_py_all_words(right))):
                    found.append((node.lineno, "email"))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "endswith" \
                and node.args and isinstance(node.args[0], ast.Constant) and str(node.args[0].value).startswith("@") \
                and "email" in _py_text(node.func.value) and _py_deciding(parents, node):
            found.append((node.lineno, "email"))
        if isinstance(node, ast.Call) and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant) \
                and isinstance(node.args[0].value, str) and isinstance(node.args[1], ast.Constant) \
                and isinstance(node.args[1].value, str):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if name in ("get", "getenv") and _fails_open(node.args[0].value, node.args[1].value):
                found.append((node.lineno, "default"))
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) and node.values:
            first, rest = node.values[0], node.values[1:]
            negated = any((isinstance(v, ast.UnaryOp) and isinstance(v.op, ast.Not))
                          or (isinstance(v, ast.Compare) and any(isinstance(op, ast.NotIn) for op in v.ops))
                          for v in rest)
            if isinstance(first, ast.UnaryOp) and isinstance(first.op, ast.Not) and isinstance(first.operand, ast.Name) \
                    and is_list(first.operand.id) and not negated and not _py_denies(parents, node):
                found.append((node.lineno, "default"))
        if isinstance(node, ast.If) and isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not) \
                and isinstance(node.test.operand, ast.Name) and is_list(node.test.operand.id) \
                and any(isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Constant) and stmt.value.value is True
                        for stmt in node.body):
            found.append((node.lineno, "default"))
    return sorted(set(found))
