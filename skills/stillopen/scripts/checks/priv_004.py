"""PRIV-004: people's personal data written to the logs.

A log call (lib.logcalls: console, a logger, logging, print) given a person's email address, phone number or full name:
a variable or member named for one (user.email, phoneNumber, first_name), in the message, as an argument, in an object
or a keyword. One finding for the project, naming the files: the fix is one, in the logger or a helper. An IP address
counts only in a project that hides them in other log lines, since security logs need them.

Medium when the project hides such a value in another log line (a helper named mask, hash, redact and the like, given
an address inside a log call), so these lines are the exception; else low.

Not reported:

- the value passed through a helper that hides it, or only tested, counted or compared (Boolean(email), !email,
  email ? "set" : "none", email.length);
- a field that the project's own logger hides: its name is listed in the logger's file, or in one it imports, next to
  code named for redacting (pino's redact, a list of sensitive fields). Text put in the message itself is not a field;
- browser code (its console is the reader's own), scripts, seeds and command-line tools, tests, a logger's debug and
  trace lines, which production leaves out, and lines only a development build runs;
- an address of the app's own: SUPPORT_EMAIL, fromEmail, config.email.
"""
import ast
import re
import weakref

from checks import cfg_004
from lib import events, finding, jslex, logcalls, trace

CHECK_ID = "PRIV-004"
_CALLS = logcalls.METHODS - {"debug", "trace"} | logcalls.CARRIES
_HIDES = frozenset(("hash", "hashed", "mask", "masked", "redact", "redacted", "anonymize", "anonymise", "obfuscate", "scrub",
                    "pseudonymize", "pseudonymise", "sanitize", "censor", "fingerprint"))
_LISTS = _HIDES | frozenset(("sensitive", "pii", "redaction", "redactor"))
# Methods and functions that give back the value they are given, or a line made of it.
_KEEPS = frozenset(("stringify", "String", "inspect", "format", "toString", "toLowerCase", "toUpperCase", "trim", "padEnd",
                    "padStart", "map", "join", "concat", "str", "repr", "lower", "upper", "strip", "dumps", "dict", "list", "get"))
# First words of a name that is about an address, not one: hasEmail, sendEmail, isEmailValid.
_ABOUT = frozenset(("has", "is", "send", "should", "can", "missing", "no", "use", "show", "valid", "invalid", "allow", "get",
                    "set", "verify", "check", "validate", "require", "requires", "skip", "enable", "disable", "resend", "on"))
# Words that make the address the app's own.
_OWN = frozenset(("from", "support", "sender", "noreply", "system", "default", "service", "bot", "company", "business", "test",
                  "demo", "template", "transactional", "resend", "contact") + tuple(_HIDES))
# Words that make it a message or a count of them, not an address: coldEmail, skippedBlockedEmail.
_MESSAGE = frozenset(("cold", "skipped", "welcome", "reminder", "digest", "draft", "html", "raw", "parsed", "inbound",
                      "outbound", "next", "last", "total", "count", "failed", "unread"))
# Words for a person: what makes a full name one (not a repository's), and a list of emails addresses.
PEOPLE = frozenset(("user", "users", "customer", "contact", "patient", "profile", "member", "recipient", "author", "person",
                     "employee", "guest", "client", "student", "lead", "attendee", "candidate", "account", "invited", "existing",
                     "admin", "subscriber"))
_NOTPEOPLE = frozenset(("env", "config", "settings", "errors", "schema", "constants", "templates", "messages", "error", "t",
                         "fields", "labels", "FieldValue", "options", "siteConfig", "z", "types", "enums"))
_TOOLS = re.compile(r"(?:^|/)(?:scripts?|seeds?|seeders?|bin|tools?|cli|migrations|examples?|docs?|fixtures|benchmarks?|commands|"
                    r"templates)/|(?:^|/)seed[^/]*$|(?:^|(?:apps|packages)/[^/]+/)prisma/[^/]+$", re.I)
_SERVER_VIEWS = re.compile(r"(?:^|/)(?:page|layout|route|template)\.[jt]sx$")
_HOOK = re.compile(r"(?:^|/)use(?:[A-Z]|-)[^/]*$")
_BROWSER = frozenset(("window", "document", "localStorage", "sessionStorage", "navigator"))
_FIELD = re.compile(r"^[\w*.\[\]-]{2,60}$")
_NAMES = {"email": "email addresses", "phone": "phone numbers", "name": "names", "ip": "IP addresses"}
_LOOK_FOR = r"(?i)email|phone|full_?name"
_REDACTED = weakref.WeakKeyDictionary()
_SHOWN = 10


def kind_of(name, owner=()):
    """email, phone, name or ip when a variable or member is named for a person's, else None. owner: the names before it."""
    found = events.words(name)
    if not found or name.isupper() or found[0] in _ABOUT or set(found) & _OWN:
        return None
    people = PEOPLE & (set(found) | {word for part in owner for word in events.words(part)})
    if found[-1] == "email" or found[-2:] == ["email", "address"] or people and (found[-1] == "emails"
                                                                                 or found[-2:] == ["email", "addresses"]):
        return None if set(found) & _MESSAGE else "email"
    if found[-1] in ("phone", "msisdn") or found[-2:] in (["phone", "number"], ["mobile", "number"]):
        return "phone"
    if found[-2:] in (["first", "name"], ["last", "name"]) or people and found[-2:] == ["full", "name"]:
        return "name"
    if found[-1] == "ip" or found[-2:] in (["ip", "address"], ["ip", "addr"]):
        return "ip"
    return None


def _personal(chain):
    kind = kind_of(chain[-1], chain[:-1])
    return None if kind is None or set(chain[:-1]) & _NOTPEOPLE or any(set(events.words(part)) & {"errors", "config"}
                                                                          for part in chain[:-1]) else kind


def run(ctx, spec):
    found, hiders = [], {}
    redacted = _redacted(ctx)
    for rel in events.js_files(ctx):
        if not _TOOLS.search(rel):
            lines = _js_lines(ctx, rel, redacted, hiders)
            if lines:
                found.append((rel, lines))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None and not _TOOLS.search(rel):
            lines = _py_lines(rel, tree, redacted, hiders)
            if lines:
                found.append((rel, lines))
    hidden_ips = any("ip" in events.words(name) for name in hiders)
    found = [(rel, sorted({item for item in lines if item[1] != "ip" or hidden_ips})) for rel, lines in sorted(found)]
    findings = [_finding(ctx, spec, [item for item in found if item[1]], hiders)] if any(lines for _rel, lines in found) else []
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, found, hiders):
    kinds = [_NAMES[kind] for kind in _NAMES if any(item[1] == kind for _rel, lines in found for item in lines)]
    what = " and ".join([", ".join(kinds[:-1]), kinds[-1]] if len(kinds) > 1 else kinds)
    first, lines = found[0]
    steps = [trace.step("flaw", "%s is written to the logs" % here[0][2], ctx.location(rel, here[0][0]))
             for rel, here in found[:_SHOWN]]
    extra = {}
    if hiders:
        helper = min(hiders)
        path, line = hiders[helper]
        steps.append(trace.step("note", "Another log line hides such a value first, with %s" % helper, ctx.location(path, line)))
        extra["severity"] = "medium"
    steps.append(trace.step("impact", "Everyone who can read the logs, and every service they are sent to, gets them"))
    return finding.make_finding(
        spec, [ctx.location(rel, here[0][0]) for rel, here in found[:_SHOWN]], "code", key="personal", trace_steps=steps,
        actually="%s to the logs%s%s." % (
            "%s writes %s" % (first, what) if len(found) == 1 else "%d files write %s" % (len(found), what),
            ", such as %s in %s" % (lines[0][2], first) if len(found) > 1 else " (%s)" % lines[0][2],
            ", though other lines hide them with %s" % min(hiders) if hiders else ""), **extra)


# Fields the project's own logger hides

def _redacted(ctx):
    """The names of the fields the project's logger hides itself, in lower case with no separators."""
    if ctx not in _REDACTED:
        found = set()
        for rel in events.js_files(ctx):
            if _about_logs(rel):
                tokens = ctx.tokens(rel)
                if any(token.kind == "name" and set(events.words(token.value)) & _LISTS for token in tokens):
                    found |= _fields(token.value for token in tokens if token.kind == "str")
                    for k, token in enumerate(tokens):
                        if token.kind == "str" and set(events.words(token.value)) & _LISTS and k \
                                and tokens[k - 1].value in ("from", "("):
                            other = events.js_module_file(ctx, rel, token.value)
                            if other:
                                found |= _fields(item.value for item in ctx.tokens(other) if item.kind == "str")
        for rel in events.py_files(ctx):
            tree = ctx.py_ast(rel) if _about_logs(rel) else None
            if tree is not None:
                names = {getattr(node, "id", None) or getattr(node, "attr", None) or getattr(node, "name", None)
                         for node in ast.walk(tree)}
                if any(isinstance(name, str) and set(events.words(name)) & _LISTS for name in names):
                    found |= _fields(node.value for node in ast.walk(tree)
                                     if isinstance(node, ast.Constant) and isinstance(node.value, str))
        _REDACTED[ctx] = found
    return _REDACTED[ctx]


def _about_logs(rel):
    return any(set(events.words(part)) & {"log", "logs", "logger", "logging"} for part in rel.rsplit(".", 1)[0].split("/")[-3:])


def _fields(texts):
    return {_plain(text.rsplit(".", 1)[-1]) for text in texts if _FIELD.match(text)}


def _plain(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


# JavaScript and TypeScript

def _js_lines(ctx, rel, redacted, hiders):
    tokens = ctx.tokens(rel)
    calls = [i for i in range(len(tokens)) if logcalls.js_log(tokens, i, _CALLS)]
    if not calls or _in_browser(rel, tokens):
        return []
    match, found = events.pairs(tokens), []
    for i in calls:
        if i + 1 not in match or cfg_004.js_branch_gated(tokens, match, i):
            continue
        fields = redacted if tokens[i - 2].value != "console" else frozenset()
        for line, kind, text, key in _js_values(ctx, rel, tokens, match, i + 1, hiders):
            if key is None or _plain(key) not in fields:
                found.append((line, kind, text))
    return found


def _in_browser(rel, tokens):
    """True for code that runs in the reader's browser, or in a terminal."""
    if jslex.has_directive(tokens, "use client") or cfg_004._client_path(rel) or _HOOK.search(rel.rsplit(".", 1)[0]):
        return True
    if rel.endswith((".tsx", ".jsx")) and not _SERVER_VIEWS.search(rel) and not jslex.has_directive(tokens, "use server"):
        return True
    for k in range(len(tokens) - 2):
        if tokens[k].kind == "name" and jslex.is_punct(tokens[k + 1], ".") and not jslex.is_punct(tokens[k - 1], "."):
            if tokens[k].value in _BROWSER or tokens[k].value == "process" and tokens[k + 2].value == "argv":
                return True
    return False


def _js_values(ctx, rel, tokens, match, opener, hiders):
    """(line, kind, text, the field it is put in or None) for each personal value the call's arguments write."""
    found, k, close = [], opener + 1, match[opener]
    while k < close:
        if tokens[k].kind != "name" or jslex.is_punct(tokens[k - 1], ".", "?."):
            k += 1
            continue
        start, chain = k, [tokens[k].value]
        k += 1
        while k + 1 < close and (jslex.is_punct(tokens[k], ".", "?.") or jslex.is_punct(tokens[k], "!")
                                 and jslex.is_punct(tokens[k + 1], ".")):
            k += 1
            if tokens[k].kind == "name":
                chain.append(tokens[k].value)
                k += 1
        if jslex.is_punct(tokens[k], "[") and tokens[k + 1].kind == "str" and jslex.is_punct(tokens[k + 2], "]"):
            chain.append(tokens[k + 1].value)
            k += 3
        if jslex.is_punct(tokens[k], "("):
            if set(events.words(chain[-1])) & _HIDES:
                if _js_values(ctx, rel, tokens, match, k, {}):
                    hiders.setdefault(chain[-1], (rel, tokens[k].line))
                k = match.get(k, k) + 1
                continue
            if chain[-1] not in _KEEPS or len(chain) < 2:
                k = k + 1 if chain[-1] in _KEEPS else match.get(k, k) + 1
                continue
            chain.pop()         # user.email.toLowerCase()
        elif tokens[k].kind == "punct" and tokens[k].value not in (",", ")", "}", "]", "+", "??", "||"):
            continue            # a key, a test, a comparison
        before = tokens[start - 1]
        if jslex.is_punct(before, "!", "===", "!==", "==", "!=", "=>") and not (jslex.is_punct(before, "=>") and len(chain) > 1) \
                or before.value == "typeof" or not chain:
            continue
        kind = _personal(chain)
        if kind:
            found.append((tokens[start].line, kind, ".".join(chain), _js_key(tokens, match, start, opener)))
    return found


def _js_key(tokens, match, start, opener):
    """The field an object gives the value: `{ email }` and `{ to: user.email }`; None for text in the message."""
    if jslex.is_punct(tokens[start - 1], ":") and tokens[start - 2].kind in ("name", "str"):
        return tokens[start - 2].value
    if jslex.is_punct(tokens[start - 1], "{", ","):
        k = start - 1
        while k > opener:
            if jslex.is_punct(tokens[k], ")", "]", "}") and k in match:
                k = match[k]
            elif jslex.is_punct(tokens[k], "{"):
                return tokens[start].value
            elif jslex.is_punct(tokens[k], "(", "["):
                return None
            k -= 1
    return None


# Python

def _py_lines(rel, tree, redacted, hiders):
    script = any(isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id == "__name__"
                 for node in ast.walk(tree))
    parents, found = None, []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not logcalls.py_log(node, _CALLS):
            continue
        prints = isinstance(node.func, ast.Name)
        if prints and script:
            continue
        parents = parents or events.py_parents(tree)
        if cfg_004.py_gated(parents, node, None):
            continue
        fields = frozenset() if prints else redacted
        for value, key in [(arg, None) for arg in node.args] + [(item.value, item.arg) for item in node.keywords]:
            for kind, text, field in _py_values(rel, value, key, hiders):
                if field is None or _plain(field) not in fields:
                    found.append((node.lineno, kind, text))
    return found


def _py_values(rel, node, key, hiders):
    """(kind, text, field or None) for each personal value an argument of a log call writes."""
    if isinstance(node, ast.JoinedStr):
        return [item for part in node.values if isinstance(part, ast.FormattedValue)
                for item in _py_values(rel, part.value, None, hiders)]
    if isinstance(node, ast.Dict):
        return [item for name, value in zip(node.keys, node.values)
                for item in _py_values(rel, value, name.value if isinstance(name, ast.Constant) and isinstance(name.value, str)
                                       else None, hiders)]
    if isinstance(node, (ast.Tuple, ast.List)):
        return [item for value in node.elts for item in _py_values(rel, value, key, hiders)]
    if isinstance(node, ast.BinOp):
        return _py_values(rel, node.left, key, hiders) + _py_values(rel, node.right, key, hiders)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return [item for value in node.values for item in _py_values(rel, value, key, hiders)]
    if isinstance(node, ast.Call):
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if set(events.words(name)) & _HIDES:
            if any(_py_values(rel, value, None, {}) for value in node.args):
                hiders.setdefault(name, (rel, node.lineno))
            return []
        if name == "get" and isinstance(node.func, ast.Attribute) and node.args and isinstance(node.args[0], ast.Constant) \
                and isinstance(node.args[0].value, str):
            return _py_named(_py_chain(node.func.value) + [node.args[0].value], key)
        if name not in _KEEPS:
            return []
        inner = list(node.args) + ([node.func.value] if isinstance(node.func, ast.Attribute) else [])
        return [item for value in inner for item in _py_values(rel, value, key, hiders)]
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        return _py_named(_py_chain(node.value) + [node.slice.value], key)
    if isinstance(node, (ast.Name, ast.Attribute)):
        return _py_named(_py_chain(node), key)
    return []


def _py_named(chain, key):
    kind = _personal(chain) if chain else None
    return [(kind, ".".join(chain), key)] if kind else []


def _py_chain(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ([node.id] if isinstance(node, ast.Name) else []) + parts[::-1]
