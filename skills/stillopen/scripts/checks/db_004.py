"""DB-004: Firebase rules open to everyone, or to any signed-in user.

Reads Cloud Firestore and Cloud Storage rules (firestore.rules, storage.rules and the
files firebase.json names) and Realtime Database rules (database.rules.json and the file
firebase.json names). Reported:

- open: a rule that allows writes to everyone (`if true`, no condition, or a time-limited
  rule while its date is still ahead: `request.time < timestamp.date(...)`, or the Realtime
  Database's `now < <milliseconds>`), anywhere; and one that allows reads to everyone on the
  whole database (a path of wildcards alone at the root, recursive or one per level, or the
  Realtime Database root or $wildcards alone under it);
- signed-in: a rule whose only condition is that the caller is signed in
  (`request.auth != null`, `"auth != null"`, or such tests joined by &&) for updates,
  deletes or writes anywhere, or for any access to the whole database. Any account, including one an attacker makes, passes
  it. Letting any signed-in user create a document in one collection is left alone.

Reads of one collection or path that are open on purpose (public posts) are left alone.
Helper functions in the rules file whose body is a single return are followed one hop.
"""
import datetime
import json
import posixpath
import re

from lib import finding, trace

CHECK_ID = "DB-004"
_RULES_FILE = re.compile(r"(?:^|/)(?:firestore|storage)[\w.-]*\.rules$")
_DATABASE_FILE = re.compile(r"(?:^|/)database[\w.-]*\.rules\.json$")
_WRITES = frozenset(("write", "create", "update", "delete"))
_READS = frozenset(("read", "get", "list"))
_TEST_MODE = re.compile(r"^request\.time<timestamp\.date\((\d{4}),(\d{1,2}),(\d{1,2})\)$")
_SIGNED_IN = frozenset(("request.auth!=null", "null!=request.auth", "request.auth.uid!=null",
                        "null!=request.auth.uid", "auth!=null", "null!=auth", "auth.uid!=null"))
_PLAIN = {
    "open": dict(
        headline="Anyone on the internet can change your Firebase data",
        risk="Your Firebase rules let anyone, without signing in, write to your database or files."),
    "open_read": dict(
        headline="Anyone on the internet can read your whole Firebase database",
        risk="Your Firebase rules let anyone, without signing in, read every document or file."),
    "signed_in": dict(
        headline="Any signed-in user can change everyone's Firebase data",
        risk="Your Firebase rules only check that someone is signed in, so any account, including one an attacker "
             "makes, can change other people's data."),
    "signed_in_read": dict(
        headline="Any signed-in user can read your whole Firebase database",
        risk="Your Firebase rules only check that someone is signed in, so any account can read every document or "
             "file."),
}


def run(ctx, spec, today=None):
    today = today or datetime.date.today()
    files = _rules_files(ctx)
    if not files:
        return finding.result(CHECK_ID, "not_applicable", "No Firebase rules files were found.")
    findings = []
    unread = []
    for rel, kind in files:
        try:
            found = _database(ctx.read(rel), today) if kind == "database" else _security_rules(ctx.read(rel), today)
        except ValueError as exc:
            unread.append("%s (%s)" % (rel, exc))
            continue
        for line, shape, text in found:
            here = ctx.location(rel, line)
            findings.append(finding.make_finding(
                spec, [here], "code", key="%s:%s:%d" % (shape, rel, line),
                actually="%s: %s." % (rel, text),
                trace_steps=[trace.step("flaw", text, here),
                             trace.step("impact", _IMPACT[shape])],
                **_PLAIN[shape]))
    if not findings and unread:
        return finding.result(CHECK_ID, "could_not_check", "Could not read %s." % ", ".join(unread))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


_IMPACT = {
    "open": "Anyone can overwrite or delete data, or fill the project with junk at your expense",
    "open_read": "Anyone can download every document or file",
    "signed_in": "Anyone who creates an account can overwrite or delete other users' data",
    "signed_in_read": "Anyone who creates an account can download every document or file",
}


def _rules_files(ctx):
    """[(path, "rules" or "database")] from the default names and the paths firebase.json gives."""
    found = {}
    for rel in ctx.files:
        if _RULES_FILE.search(rel):
            found[rel] = "rules"
        elif _DATABASE_FILE.search(rel):
            found[rel] = "database"
    for rel in ctx.files:
        if rel.rsplit("/", 1)[-1] != "firebase.json":
            continue
        try:
            config = json.loads(ctx.read(rel))
        except ValueError:
            continue
        base = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
        for section, kind in (("firestore", "rules"), ("storage", "rules"), ("database", "database")):
            entries = config.get(section) if isinstance(config, dict) else None
            for entry in entries if isinstance(entries, list) else [entries]:
                path = entry.get("rules") if isinstance(entry, dict) else None
                if isinstance(path, str):
                    target = posixpath.normpath(base + path.replace("\\", "/"))
                    if target in ctx.files:
                        found[target] = kind
    return sorted(found.items())


# Firestore and Cloud Storage rules

def _blank(text):
    """Comments and string contents blanked, keeping offsets and lines."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
        elif text[i] in "'\"":
            end = i + 1
            while end < n and text[end] != text[i]:
                end += 2 if text[end] == "\\" else 1
            for k in range(i + 1, min(end, n)):
                if out[k] != "\n":
                    out[k] = " "
            i = end + 1
            continue
        else:
            i += 1
            continue
        for k in range(i, end):
            if out[k] != "\n":
                out[k] = " "
        i = end
    return "".join(out)


_FUNCTION = re.compile(r"\bfunction\s+(\w+)\s*\(\s*\)\s*\{\s*return\s+([^;{}]+?)\s*;?\s*\}")


def _condition(raw, functions):
    """A condition with whitespace and outer parentheses removed, === and !== read as == and !=, and a call to a
    one-line helper replaced by its body."""
    text = re.sub(r"\s+", "", raw or "").replace("!==", "!=").replace("===", "==")
    while text.startswith("(") and text.endswith(")") and _balanced(text[1:-1]):
        text = text[1:-1]
    call = re.match(r"^(\w+)\(\)$", text)
    if call and call.group(1) in functions:
        return _condition(functions[call.group(1)], {})
    return text


def _split_and(condition):
    """A normalized condition's parts joined by && at its top level."""
    parts, depth, start = [], 0, 0
    for k, ch in enumerate(condition):
        depth += (ch == "(") - (ch == ")")
        if depth == 0 and condition.startswith("&&", k) and k >= start:
            parts.append(condition[start:k])
            start = k + 2
    parts.append(condition[start:])
    return parts


def signed_in(condition, functions=None, depth=0):
    """True when a normalized condition only checks that the caller is signed in: one such test, or several joined by
    && (`request.auth != null && request.auth.uid != null`), a one-line helper followed."""
    parts = _split_and(condition)
    if len(parts) == 1 or depth > 3:
        return condition in _SIGNED_IN
    return all(signed_in(_condition(part, functions or {}), functions, depth + 1) for part in parts)


def _balanced(text):
    depth = 0
    for ch in text:
        depth += ch == "("
        depth -= ch == ")"
        if depth < 0:
            return False
    return depth == 0


_MATCH = re.compile(r"match\s+((?:[^\s{}]|\{[^\s{}]*\})+)\s*\{")
_ALLOW = re.compile(r"allow\b")
_NEXT = re.compile(r"\s*(?:allow\b|match\b|function\b|\})")
_STATEMENT = re.compile(r"^\s*([\w\s,]+?)\s*(?::\s*if\b(.*))?$", re.S)


def _allow_end(code, start):
    """(end of the statement, where to carry on) for an allow at start: a `;`, a closing brace, or a line break
    before the next allow, match, function or brace. Firebase's own examples often leave the `;` off."""
    depth = 0
    k = start
    while k < len(code):
        ch = code[k]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif depth <= 0 and ch == ";":
            return k, k + 1
        elif depth <= 0 and ch == "}":
            return k, k
        elif depth <= 0 and ch == "\n" and _NEXT.match(code, k + 1):
            return k, k + 1
        k += 1
    return len(code), len(code)


def _security_rules(text, today):
    code = _blank(text)
    functions = {m.group(1): m.group(2) for m in _FUNCTION.finditer(code)}
    found = []
    stack = []
    i = 0
    while i < len(code):
        word_start = i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_")
        match = _MATCH.match(code, i) if word_start else None
        if match:
            stack.append(match.group(1))
            i = match.end()
            continue
        if word_start and _ALLOW.match(code, i):
            end, carry_on = _allow_end(code, i + 5)
            statement = _STATEMENT.match(code[i + 5:end])
            if statement:
                methods = {m.strip() for m in statement.group(1).split(",") if m.strip()}
                condition = _condition(statement.group(2), functions) if statement.group(2) is not None else "true"
                path = "".join(part for part in stack if part)
                line = code.count("\n", 0, i) + 1
                found.extend(_judge(line, methods, condition, path, _whole(path), today,
                                    signed_in(condition, functions)))
            i = carry_on
            continue
        if code[i] == "{":
            stack.append(None)
        elif code[i] == "}":
            if not stack:
                raise ValueError("unbalanced braces near line %d" % (code.count("\n", 0, i) + 1))
            stack.pop()
        i += 1
    if stack:
        raise ValueError("a match block is never closed")
    return found


_ROOT = re.compile(r"^(?:/databases/\{\w+\}/documents|/b/(?:\{\w+\}|[^/{}]+)/o)?")
_WILDCARD = re.compile(r"^\{\w+(?:=\*\*)?\}$")


def _whole(path):
    """True when a match path holds only wildcards under the database or bucket root: a recursive one (/{doc=**}), or
    one for each level (/{collection}/{doc}, every top-level document)."""
    segments = [part for part in path[_ROOT.match(path).end():].split("/") if part]
    return bool(segments) and all(_WILDCARD.match(part) for part in segments)


def _judge(line, methods, condition, path, whole, today, signed=False):
    writes = sorted(methods & _WRITES)
    reads = sorted(methods & _READS)
    shown = path or "/"
    found = []
    test = _TEST_MODE.match(condition)
    open_rule = condition == "true" or bool(test and _date(test) > today)
    if test and not open_rule:
        return found
    if open_rule:
        until = " until %s" % _date(test).isoformat() if test else ""
        if writes:
            found.append((line, "open", "allow %s on %s is open to everyone%s" % (", ".join(writes), shown, until)))
        elif reads and whole:
            found.append((line, "open_read", "allow %s on %s, the whole database, is open to everyone%s"
                          % (", ".join(reads), shown, until)))
    elif signed or condition in _SIGNED_IN:
        changes = writes if whole else [method for method in writes if method != "create"]
        if changes:
            found.append((line, "signed_in", "allow %s on %s only checks that the caller is signed in"
                          % (", ".join(changes), shown)))
        elif reads and whole:
            found.append((line, "signed_in_read", "allow %s on %s, the whole database, only checks that the caller "
                                                  "is signed in" % (", ".join(reads), shown)))
    return found


def _date(match):
    try:
        return datetime.date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    except ValueError:
        return datetime.date.min


# Realtime Database rules

class _Object(list):
    """A JSON object kept as its (key, value) pairs, so arrays and objects can be told apart."""


def _strip_json_comments(text):
    """// and /* */ comments outside strings removed, line breaks kept: Firebase's examples use them."""
    out = []
    i, n = 0, len(text)
    while i < n:
        if text[i] == '"':
            end = i + 1
            while end < n and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append(text[i:end + 1])
            i = end + 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append("\n" * text.count("\n", i, end))
            i = end
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


_NOW = re.compile(r"^(?:now<(\d+)|(\d+)>now)$")


def _now_limit(condition):
    """The date a time-limited Realtime Database rule (`now < 1798761600000`; now is milliseconds since the epoch)
    stops letting everyone through, or None for any other condition."""
    match = _NOW.match(condition)
    if not match:
        return None
    try:
        return datetime.datetime.fromtimestamp(int(match.group(1) or match.group(2)) / 1000.0,
                                               datetime.timezone.utc).date()
    except (OverflowError, ValueError, OSError):
        return datetime.date.max


def _database(text, today=None):
    today = today or datetime.date.today()
    try:
        data = json.loads(_strip_json_comments(text), object_pairs_hook=_Object)
    except ValueError as exc:
        raise ValueError("not valid JSON") from exc
    rules = dict(data).get("rules") if isinstance(data, _Object) else None
    if not isinstance(rules, _Object):
        return []
    lines = text.split("\n")
    found = []

    def line_of(key, path):
        leaf = path.rstrip("/").rsplit("/", 1)[-1]
        for number, raw in enumerate(lines, start=1):
            if '"%s"' % key in raw and (not leaf or leaf in "".join(lines[max(0, number - 6):number])):
                return number
        return 1

    def walk(node, path):
        for key, value in node:
            if key in (".read", ".write"):
                condition = "true" if value is True else (_condition(value, {}) if isinstance(value, str) else "")
                # the root, or only $wildcards under it, reaches every path
                whole = all(part.startswith("$") for part in path.split("/") if part)
                verb = "write" if key == ".write" else "read"
                until = _now_limit(condition)
                if until is not None and until > today and (verb == "write" or whole):
                    found.append((line_of(key, path), "open" if verb == "write" else "open_read",
                                  "%s at %s lets everyone %s it%s until %s" % (
                                      key, path, verb, " and everything under it" if whole else "",
                                      until.isoformat())))
                elif condition == "true" and (verb == "write" or whole):
                    found.append((line_of(key, path), "open" if verb == "write" else "open_read",
                                  "%s is true at %s, so everyone can %s it%s" % (
                                      key, path, verb, " and everything under it" if whole else "")))
                elif signed_in(condition) and (verb == "write" or whole):
                    found.append((line_of(key, path), "signed_in" if verb == "write" else "signed_in_read",
                                  "%s at %s only checks that the caller is signed in" % (key, path)))
            elif isinstance(key, str) and not key.startswith(".") and isinstance(value, _Object):
                walk(value, path.rstrip("/") + "/" + key)

    walk(rules, "/")
    return found
