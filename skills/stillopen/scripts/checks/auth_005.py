"""AUTH-005: token checks cached past the token's life, and account data left in the browser after sign-out.

Cache: a token check whose result is kept with no expiry, or for longer than an hour (the
default access-token life in Supabase and Firebase), keeps accepting a token after it
expired or was revoked. Python `@lru_cache` or `@cache` on a function that takes a token
and verifies it, `@cached(TTLCache(ttl=...))` or a module-level TTLCache or dict written
with the token as key; JavaScript a module-level Map, object, LRU cache or NodeCache
written with the token as key, in a file that verifies tokens.

Browser storage: account data (user, profile, email, account, entitlement,
subscription, customer, billing) written to localStorage when no code ever removes that
key or clears storage, so the next person on the device sees it. Session tokens are
allowed there (ASVS 14.3.3) and are not reported.
"""
import ast

from lib import events, finding, jslex, trace

CHECK_ID = "AUTH-005"
TOKEN_LIFE = 3600
_TOKEN_WORDS = frozenset(("token", "jwt", "authorization", "bearer", "credential", "credentials", "idtoken"))
_VERIFY_WORDS = frozenset(("verify", "decode", "validate", "introspect", "authenticate", "getuser", "claims"))
_ACCOUNT_WORDS = frozenset(("user", "profile", "account", "email", "entitlement", "entitlements",
                            "subscription", "customer", "billing", "me", "viewer"))
_SESSION_WORDS = frozenset(("token", "session", "jwt", "auth"))
_EXPIRY_WORDS = frozenset(("exp", "expires", "expiry", "expired", "expiration", "expiresat", "ttl"))
_PLAIN = {
    "cache": dict(
        headline="Signed-out or expired sessions keep working for a while",
        risk="Your app remembers that a sign-in was valid for longer than the sign-in lasts, so a session that "
             "ended or was revoked keeps working."),
    "storage": dict(
        headline="Account details stay on the device after sign-out",
        risk="Your app keeps account details in the browser and never clears them, so the next person on a shared "
             "computer can read them."),
}
_LOOK_FOR = r"(?i)lru_cache|TTLCache|token"


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        for line, why in _js_caches(tokens):
            findings.append(_cache_finding(ctx, spec, rel, line, why))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            for line, why in _py_caches(tree):
                findings.append(_cache_finding(ctx, spec, rel, line, why))
    for rel, line, key in _kept_in_storage(ctx):
        findings.append(_storage_finding(ctx, spec, rel, line, key))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _cache_finding(ctx, spec, rel, line, why):
    here = ctx.location(rel, line)
    return finding.make_finding(
        spec, [here], "code", key="cache:%d" % line,
        actually="%s caches token checks %s, longer than an access token lives." % (rel, why),
        trace_steps=[trace.step("flaw", "The result of a token check is cached %s" % why, here),
                     trace.step("impact", "A token that expired, or whose session was signed out, is still accepted "
                                          "until the cache lets go of it")],
        **_PLAIN["cache"])


def _storage_finding(ctx, spec, rel, line, key):
    here = ctx.location(rel, line)
    return finding.make_finding(
        spec, [here], "code", key="storage:%d" % line,
        actually="%s keeps %s in localStorage and no code ever removes it." % (rel, key),
        trace_steps=[trace.step("flaw", "Account details are written to the browser's storage", here),
                     trace.step("missing", "Nothing removes them, on sign-out or anywhere else", None,
                                searched=["localStorage.removeItem(...)", "localStorage.clear()"], mentions=[]),
                     trace.step("impact", "The next person on a shared computer can read them")],
        **_PLAIN["storage"])


def _tokenish(name):
    found = set(events.words(name))
    return bool(found & _TOKEN_WORDS) or name.lower() in ("idtoken", "accesstoken")


def _verifies(names):
    for name in names:
        found = events.words(name)
        joined = "".join(found)
        if set(found) & _VERIFY_WORDS or joined in ("getuser", "jwtverify", "verifyidtoken", "getclaims"):
            return True
    return False


# Python

def _seconds(node):
    """A number of seconds from a constant or a product of constants, else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        left, right = _seconds(node.left), _seconds(node.right)
        return left * right if left is not None and right is not None else None
    return None


def _ttl_of(call):
    """The ttl of a TTLCache(...) call: a number, or None when it cannot be read."""
    for keyword in call.keywords:
        if keyword.arg == "ttl":
            return _seconds(keyword.value)
    return _seconds(call.args[1]) if len(call.args) > 1 else None


def _callee(node):
    func = node.func if isinstance(node, ast.Call) else node
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")


def _py_caches(tree):
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        params = [arg.arg for arg in node.args.args + node.args.kwonlyargs]
        if not any(_tokenish(param) for param in params):
            continue
        if not _verifies(events.py_calls(node.body)):
            continue
        for decorator in node.decorator_list:
            name = _callee(decorator)
            if name in ("lru_cache", "cache"):
                found.append((decorator.lineno, "with no expiry"))
            elif name == "cached" and isinstance(decorator, ast.Call):
                ttl = next((_ttl_of(arg) for arg in list(decorator.args) + [kw.value for kw in decorator.keywords]
                            if isinstance(arg, ast.Call) and _callee(arg) == "TTLCache"), None)
                if ttl is not None and ttl > TOKEN_LIFE:
                    found.append((decorator.lineno, "for %s" % _duration(ttl)))
    stores = _py_token_stores(tree)
    for node in getattr(tree, "body", []):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
            continue
        name = node.targets[0].id
        if name not in stores:
            continue
        if isinstance(node.value, ast.Dict) and not node.value.keys and not _py_evicts(tree, name):
            found.append((node.lineno, "with no expiry"))
        elif isinstance(node.value, ast.Call) and _callee(node.value) == "TTLCache":
            ttl = _ttl_of(node.value)
            if ttl is not None and ttl > TOKEN_LIFE:
                found.append((node.lineno, "for %s" % _duration(ttl)))
    return sorted(set(found))


def _py_token_stores(tree):
    """Names written as NAME[token] = <a token check> in a file that verifies tokens."""
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Subscript):
            target = node.targets[0]
            if isinstance(target.value, ast.Name) and any(
                    isinstance(child, ast.Name) and _tokenish(child.id) for child in ast.walk(target.slice)) \
                    and _verifies(events.py_calls([node.value])):
                names.add(target.value.id)
    return names


def _py_evicts(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, ast.Delete) and any(isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)
                                                and t.value.id == name for t in node.targets):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("pop", "clear") \
                and isinstance(node.func.value, ast.Name) and node.func.value.id == name:
            return True
        if isinstance(node, (ast.Name, ast.Attribute)):
            text = node.id if isinstance(node, ast.Name) else node.attr
            if _EXPIRY_WORDS & set(events.words(text)):
                return True
    return False


def _duration(seconds):
    if seconds % 86400 == 0:
        return "%d day%s" % (seconds // 86400, "" if seconds == 86400 else "s")
    if seconds % 3600 == 0:
        return "%d hours" % (seconds // 3600)
    return "%d minutes" % (seconds // 60) if seconds % 60 == 0 else "%d seconds" % seconds


# JavaScript and TypeScript

def _js_number(tokens, start, end):
    """A product of numbers in tokens[start:end] (5 * 60 * 1000), or None."""
    value = None
    expect_number = True
    for token in tokens[start:end]:
        if expect_number and token.kind == "num":
            try:
                number = float(token.value.replace("_", ""))
            except ValueError:
                return None
            value = number if value is None else value * number
            expect_number = False
        elif not expect_number and jslex.is_punct(token, "*"):
            expect_number = True
        else:
            return None
    return value if not expect_number else None


def _depths(tokens):
    """Brace depth before each token, so module-level declarations can be told apart."""
    depths, depth = [], 0
    for token in tokens:
        depths.append(depth)
        if jslex.is_punct(token, "{"):
            depth += 1
        elif jslex.is_punct(token, "}"):
            depth = max(depth - 1, 0)
    return depths


def _entry_ttl(tokens, args, kind):
    """Seconds from a per-entry ttl on set(): NodeCache's third argument, LRUCache's { ttl } option.
    "none" when there is none, None when it cannot be read."""
    if len(args) < 3:
        return "none"
    start, end = args[2]
    value = _js_number(tokens, start, end)
    if value is not None:
        return value / 1000 if kind in ("LRUCache", "LRU") else value
    for k in range(start, end - 2):
        if tokens[k].kind == "name" and tokens[k].value in ("ttl", "maxAge") and jslex.is_punct(tokens[k + 1], ":"):
            number = _js_number(tokens, k + 2, jslex.scan_to_comma(tokens, k + 2, end - 1))
            return None if number is None else number / 1000
    return None


def _js_caches(tokens):
    declared = {}
    depths = _depths(tokens)
    for i in range(1, len(tokens) - 3):
        if tokens[i - 1].kind == "name" and tokens[i - 1].value in ("const", "let", "var") and depths[i] == 0 \
                and tokens[i].kind == "name" and jslex.is_punct(tokens[i + 1], "="):
            value = tokens[i + 2]
            if value.kind == "name" and value.value == "new" and tokens[i + 3].kind == "name":
                declared[tokens[i].value] = (tokens[i].line, tokens[i + 3].value, i + 4)
            elif jslex.is_punct(value, "{") and jslex.is_punct(tokens[i + 3], "}"):
                declared[tokens[i].value] = (tokens[i].line, "Object", None)
    if not declared:
        return []
    names = [t.value for t in tokens if t.kind == "name"]
    if not _verifies(names):
        return []
    expiry = any(_EXPIRY_WORDS & set(events.words(name)) for name in names)
    written = {}
    for i in range(len(tokens) - 3):
        token = tokens[i]
        if token.kind != "name" or token.value not in declared:
            continue
        if jslex.is_punct(tokens[i + 1], ".") and tokens[i + 2].value == "set" and jslex.is_punct(tokens[i + 3], "("):
            args = jslex.split_args(tokens, i + 3)
            if args and any(t.kind == "name" and _tokenish(t.value) for t in tokens[args[0][0]:args[0][1]]):
                written.setdefault(token.value, []).append(_entry_ttl(tokens, args, declared[token.value][1]))
        elif jslex.is_punct(tokens[i + 1], "["):
            close = jslex.matching(tokens, i + 1)
            if close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], "=") and any(
                    t.kind == "name" and _tokenish(t.value) for t in tokens[i + 2:close]):
                written.setdefault(token.value, []).append("none")
    found = []
    for name in sorted(written):
        line, kind, args_at = declared[name]
        entries = written[name]
        if any(ttl is None for ttl in entries):
            continue
        longest = max((ttl for ttl in entries if ttl != "none"), default=None)
        if all(ttl != "none" for ttl in entries):
            if longest > TOKEN_LIFE:
                found.append((line, "for %s" % _duration(int(longest))))
            continue
        if kind in ("Map", "Object"):
            if not expiry and not _js_evicts(tokens, name):
                found.append((line, "with no expiry"))
        elif kind in ("LRUCache", "LRU", "NodeCache") and args_at is not None:
            keys = ("stdTTL",) if kind == "NodeCache" else ("ttl", "maxAge")
            ttl = _js_ttl(tokens, args_at, keys, kind != "NodeCache")
            if ttl == "none":
                found.append((line, "with no expiry"))
            elif ttl is not None and ttl > TOKEN_LIFE:
                found.append((line, "for %s" % _duration(int(ttl))))
    return found


def _js_ttl(tokens, open_index, keys, milliseconds):
    """Seconds from a { ttl: ... } (or maxAge, stdTTL) option, "none" when absent, None when it cannot be read."""
    if open_index >= len(tokens) or not jslex.is_punct(tokens[open_index], "("):
        return None
    close = jslex.matching(tokens, open_index)
    for k in range(open_index + 1, close):
        if tokens[k].kind == "name" and tokens[k].value in keys and jslex.is_punct(tokens[k + 1], ":"):
            end = jslex.scan_to_comma(tokens, k + 2, close)
            value = _js_number(tokens, k + 2, end)
            if value is None:
                return None
            return value / 1000 if milliseconds else value
    return "none"


def _js_evicts(tokens, name):
    for i in range(len(tokens) - 2):
        if tokens[i].kind == "name" and tokens[i].value == name and jslex.is_punct(tokens[i + 1], ".") \
                and tokens[i + 2].value in ("delete", "clear"):
            return True
        if tokens[i].kind == "name" and tokens[i].value == "delete" and tokens[i + 1].value == name:
            return True
    return False


# Browser storage

def _storage_calls(tokens, method):
    """(index of the call's '(', line) for localStorage.<method>(...)."""
    found = []
    for i in range(len(tokens) - 3):
        if tokens[i].kind == "name" and tokens[i].value == "localStorage" and jslex.is_punct(tokens[i + 1], ".", "?.") \
                and tokens[i + 2].value == method and jslex.is_punct(tokens[i + 3], "("):
            found.append((i + 3, tokens[i].line))
    return found


def _constants(tokens):
    """{NAME: "value"} for `const NAME = "value"`."""
    found = {}
    for i in range(1, len(tokens) - 2):
        if tokens[i - 1].value in ("const", "let", "var") and tokens[i].kind == "name" \
                and jslex.is_punct(tokens[i + 1], "=") and tokens[i + 2].kind == "str":
            found[tokens[i].value] = tokens[i + 2].value
    return found


def _key(tokens, args, constants):
    """(display text, comparable key) of a storage call's first argument, or None when it is built."""
    if not args:
        return None
    start, end = args[0]
    if end - start != 1:
        return None
    token = tokens[start]
    if token.kind == "str":
        return '"%s"' % token.value, token.value
    if token.kind == "name":
        value = constants.get(token.value)
        return ("%s (%s)" % (token.value, value) if value else token.value), (value or token.value)
    return None


def _kept_in_storage(ctx):
    sets, removed, cleared = [], set(), False
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        constants = _constants(tokens)
        if _storage_calls(tokens, "clear"):
            cleared = True
        for paren, _line in _storage_calls(tokens, "removeItem"):
            args = jslex.split_args(tokens, paren)
            key = _key(tokens, args, constants)
            first = tokens[paren + 1]
            if key is None or (first.kind == "name" and first.value not in constants and not first.value.isupper()):
                cleared = True
            else:
                removed.add(key[1])
                removed.add(first.value)
        for paren, line in _storage_calls(tokens, "setItem"):
            args = jslex.split_args(tokens, paren)
            key = _key(tokens, args, constants)
            if key is None:
                continue
            key_words = set(events.words(key[1])) | set(events.words(tokens[args[0][0]].value))
            value_words = set()
            if len(args) > 1:
                start, end = args[1]
                for k in range(start, end):
                    token = tokens[k]
                    whole = k + 1 >= end or not jslex.is_punct(tokens[k + 1], ".", "?.")
                    if token.kind == "name" and whole and not (k > start and jslex.is_punct(tokens[k - 1], ".", "?.")):
                        value_words |= set(events.words(token.value))
            if key_words & _SESSION_WORDS:
                continue
            if (key_words | value_words) & _ACCOUNT_WORDS:
                sets.append((rel, line, key[0], key[1], tokens[args[0][0]].value))
    if cleared:
        return []
    return [(rel, line, shown) for rel, line, shown, value, name in sets if value not in removed and name not in removed]
