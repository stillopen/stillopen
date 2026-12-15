"""AUTH-006: admin or role decided by something the user can change, or by a default that lets everyone in.

- metadata: a role, admin flag, permission, plan or tier read from metadata the user can
  write: Supabase user_metadata (raw_user_meta_data in SQL) and Clerk unsafeMetadata,
  directly, destructured or through a name bound to it; a one-time copy at the top level
  of a migration (an UPDATE or INSERT outside a function body) is not a decision;
- email: an email address deciding admin: an equality with an address or with a setting
  naming the admins' addresses (process.env.ADMIN_EMAIL), an @domain suffix, or membership
  in an admin email list, unless the address is shown verified on every path to it (a test
  that leaves when it is not, here or before each call in the file, or Wasp's email
  sign-in, which requires a verified address before log in);
- default: an env flag that skips or disables auth or admin checks and defaults to on, an
  admin list that defaults to "*", or an admin list that lets everyone in when it is empty
  (not when the other half of the test is a negation: `!LIST.includes(x)`, `=== -1`).
Seed and fixture code (prisma/seed.ts, fixtures/) is left out.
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
_SEED_WORDS = frozenset(("seed", "seeds", "seeder", "seeders", "seeding", "fixture", "fixtures"))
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
    wasp = None
    for rel in events.js_files(ctx):
        if _exempt(rel):
            continue
        tokens = ctx.tokens(rel)
        for line, shape, index in _js_shapes(tokens, with_index=True):
            if shape == "email":
                wasp = _wasp_email_fields(ctx) if wasp is None else wasp
                if _js_verified(tokens, index, wasp):
                    continue
            findings.append(_finding(ctx, spec, rel, line, shape))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None and not _exempt(rel):
            for line, shape, node in _py_shapes(tree, with_node=True):
                if shape == "email" and _py_verified(tree, node):
                    continue
                findings.append(_finding(ctx, spec, rel, line, shape))
    for rel in ctx.files:
        if rel.endswith(".sql") and not events.is_test(rel) and not _exempt(rel):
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


def _exempt(rel):
    """True for seed and fixture code (prisma/seed.ts, db/seeds/users.py, fixtures/), which makes sample data once
    by hand and decides nothing a request reaches."""
    return bool(_SEED_WORDS & set(events.words(rel)))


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


def _js_shapes(tokens, with_index=False):
    """(line, shape) for each finding in a file; with_index, (line, shape, token index)."""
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
                    found.append((token.line, "email", i))
            left, right = _operand_words(tokens, i, -1), _operand_words(tokens, i, 1)
            if ("email" in left and _admin_emails(right)) or ("email" in right and _admin_emails(left)):
                found.append((token.line, "email", i))
        if token.kind == "name" and token.value == "endsWith" and i > 1 and jslex.is_punct(tokens[i - 1], ".") \
                and i + 2 < len(tokens) and tokens[i + 2].kind == "str" and tokens[i + 2].value.startswith("@") \
                and "email" in _operand_words(tokens, i - 1, -1) and deciding(i):
            found.append((token.line, "email", i))
        if token.kind == "name" and token.value in ("includes", "has") and i > 1 and jslex.is_punct(tokens[i - 1], ".", "?.") \
                and ((tokens[i - 2].kind == "name" and _adminish(tokens[i - 2].value))
                     or _admin_emails(_operand_words(tokens, i - 1, -1))) and i + 2 < len(tokens) \
                and jslex.is_punct(tokens[i + 1], "("):
            close = jslex.matching(tokens, i + 1)
            if any(t.kind == "name" and _emailish(t.value) for t in tokens[i + 2:close]):
                found.append((token.line, "email", i))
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
    found = [item if len(item) == 3 else item + (None,) for item in found]
    if with_index:
        return sorted(set(found), key=lambda item: (item[0], item[1], item[2] or 0))
    return sorted({(line, shape) for line, shape, _index in found})


# Shown verified: an email address deciding admin rights is the user's own once its owner proved it, by a test that
# stops when it is not verified, or by Wasp's email sign-in, which "requires the e-mail to be verified before allowing
# the user to log in" (Wasp's docs, Email auth).

def _js_verified(tokens, index, wasp_fields):
    """True when the email at tokens[index] is shown verified on every path to it: a test before it in its function
    that leaves when the address is not verified (`if (!profile.email_verified) return false`), or, for a function
    of the file, the same at each place the file calls it, or a call inside the sign-up fields Wasp's email sign-in
    uses (a `const X = defineUserSignupFields({...})` whose X the project's Wasp config gives the email method)."""
    match = events.pairs(tokens)
    spans = _js_spans(tokens, match)
    inside = sorted((span for span in spans if span[0] <= index < span[1]), key=lambda span: span[1] - span[0])
    if inside and _js_checked_before(tokens, match, inside[0][0], index):
        return True
    named = [name for name, bodies in events.js_functions(tokens).items() for body in bodies
             if inside and body == inside[0]]
    if not named:
        return False
    calls = [k for k in range(1, len(tokens) - 1) if tokens[k].value == named[0] and tokens[k].kind == "name"
             and jslex.is_punct(tokens[k + 1], "(") and not jslex.is_punct(tokens[k - 1], ".", "?.")
             and not (tokens[k - 1].value == "function")]
    if not calls:
        return False
    for k in calls:
        around = sorted((span for span in spans if span[0] <= k < span[1]), key=lambda span: span[1] - span[0])
        if around and _js_checked_before(tokens, match, around[0][0], k):
            continue
        if _js_in_fields(tokens, match, k, wasp_fields):
            continue
        return False
    return True


def _js_spans(tokens, match):
    """The body token ranges of every function in a file: named ones and those written in place (callbacks)."""
    spans = {tuple(body) for bodies in events.js_functions(tokens).values() for body in bodies}
    for k in range(len(tokens) - 1):
        if jslex.is_punct(tokens[k], "=>") and jslex.is_punct(tokens[k + 1], "{") and (k + 1) in match:
            spans.add((k + 2, match[k + 1]))
    return sorted(spans)


def _js_checked_before(tokens, match, start, at):
    """True when tokens[start:at] hold `if (... !x.verified ...)` (a name saying verified, negated) whose branch
    returns or throws."""
    for k in range(start, at - 1):
        if not (tokens[k].value == "if" and jslex.is_punct(tokens[k + 1], "(") and (k + 1) in match):
            continue
        close = match[k + 1]
        if close >= at:
            continue
        negated = any(jslex.is_punct(tokens[j], "!") and _verified_chain(tokens, j + 1, close)
                      for j in range(k + 2, close))
        if not negated:
            continue
        end = events.statement_end(tokens, match, close + 1)
        if any(tokens[j].value in ("return", "throw") and tokens[j].kind == "name" for j in range(close + 1, end)):
            return True
    return False


def _verified_chain(tokens, start, stop):
    """True when tokens[start:] begin a member chain (a.b?.c) whose last name says verified."""
    k, last = start, None
    while k < stop and tokens[k].kind == "name":
        last = tokens[k].value
        if k + 1 < stop and jslex.is_punct(tokens[k + 1], ".", "?."):
            k += 2
            continue
        break
    return last is not None and "verified" in events.words(last)


def _js_in_fields(tokens, match, k, wasp_fields):
    """True when tokens[k] is inside `const X = defineUserSignupFields({...})` with X among wasp_fields."""
    for i in range(2, k):
        if tokens[i].value == "defineUserSignupFields" and jslex.is_punct(tokens[i + 1], "(") and (i + 1) in match \
                and i + 1 < k < match[i + 1] and jslex.is_punct(tokens[i - 1], "=") and tokens[i - 2].kind == "name":
            return tokens[i - 2].value in wasp_fields
    return False


_WASP_FIELDS = re.compile(r"userSignupFields\s*:\s*(?:import\s*\{\s*(\w+)\s*\}|(\w+))")


def _wasp_email_fields(ctx):
    """The names of the sign-up fields the project's Wasp config gives its email sign-in method: in main.wasp, the
    `email: {...}` block's `userSignupFields: import { X } from "..."`; in a TypeScript config, the userSignupFields
    of an object that also sets emailVerification (EmailAuthConfig)."""
    found = set()
    for rel in ctx.files:
        if rel.endswith(".wasp") and not events.is_test(rel):
            text = ctx.read(rel)
            for opened in re.finditer(r"\bemail\s*:\s*\{", text):
                depth, end = 0, None
                for j in range(opened.end() - 1, len(text)):
                    if text[j] == "{":
                        depth += 1
                    elif text[j] == "}":
                        depth -= 1
                        if not depth:
                            end = j
                            break
                block = text[opened.end():end] if end is not None else ""
                for match in _WASP_FIELDS.finditer(block):
                    found.add(match.group(1) or match.group(2))
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        if not any(t.value == "emailVerification" for t in tokens):
            continue
        match = events.pairs(tokens)
        for k in range(len(tokens) - 2):
            if tokens[k].value == "userSignupFields" and jslex.is_punct(tokens[k + 1], ":") \
                    and tokens[k + 2].kind == "name":
                opener = events.enclosing(tokens, match, k)
                if opener is not None and jslex.is_punct(tokens[opener], "{") and any(
                        tokens[j].value == "emailVerification" and jslex.is_punct(tokens[j + 1], ":")
                        and events.enclosing(tokens, match, j) == opener for j in range(opener, match[opener])):
                    found.add(tokens[k + 2].value)
    return found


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


def _py_verified(tree, node):
    """_js_verified for Python: an `if not x.email_verified: return ...` (or raise) before the comparison in its
    function, or before each call of that function in the module."""
    parents = events.py_parents(tree)
    function = _py_function_of(parents, node)
    if function is None:
        return False
    if _py_checked_before(function, node):
        return True
    calls = [call for call in ast.walk(tree) if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
             and call.func.id == function.name]
    if not calls:
        return False
    for call in calls:
        caller = _py_function_of(parents, call)
        if caller is None or not _py_checked_before(caller, call):
            return False
    return True


def _py_function_of(parents, node):
    current = node
    while id(current) in parents:
        current = parents[id(current)]
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return current
    return None


def _py_checked_before(function, node):
    for statement in ast.walk(function):
        if not isinstance(statement, ast.If) or (statement.lineno, statement.col_offset) >= (
                node.lineno, node.col_offset) or any(child is node for child in ast.walk(statement.test)):
            continue
        negated = any(isinstance(child, ast.UnaryOp) and isinstance(child.op, ast.Not)
                      and "verified" in events.words(_py_last(child.operand)) for child in ast.walk(statement.test))
        leaves = any(isinstance(child, (ast.Return, ast.Raise)) for item in statement.body for child in ast.walk(item))
        if negated and leaves and not any(child is node for item in statement.body for child in ast.walk(item)):
            return True
    return False


def _py_last(node):
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        return node.slice.value
    return ""


def _py_shapes(tree, with_node=False):
    """(line, shape) for each finding in a module; with_node, (line, shape, node), the node an email shape is about."""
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
                            found.append((node.lineno, "email", node))
                    if ("email" in _py_text(left) and _admin_emails(_py_all_words(right))) or (
                            "email" in _py_text(right) and _admin_emails(_py_all_words(left))):
                        found.append((node.lineno, "email", node))
                elif isinstance(op, (ast.In, ast.NotIn)) and "email" in _py_text(left) and (
                        (isinstance(right, ast.Name) and _adminish(right.id)) or _admin_emails(_py_all_words(right))):
                    found.append((node.lineno, "email", node))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "endswith" \
                and node.args and isinstance(node.args[0], ast.Constant) and str(node.args[0].value).startswith("@") \
                and "email" in _py_text(node.func.value) and _py_deciding(parents, node):
            found.append((node.lineno, "email", node))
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
    found = [item if len(item) == 3 else item + (None,) for item in found]
    if with_node:
        unique = {}
        for line, shape, node in found:
            unique.setdefault((line, shape, id(node)), (line, shape, node))
        return sorted(unique.values(), key=lambda item: (item[0], item[1]))
    return sorted({(line, shape) for line, shape, _node in found})
