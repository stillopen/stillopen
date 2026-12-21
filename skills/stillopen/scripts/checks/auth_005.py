"""AUTH-005: token checks cached past the token's life, and account data left in the browser after sign-out.

Cache: a token check whose result is kept with no expiry, or for longer than an hour (the
default access-token life in Supabase and Firebase), keeps accepting a token after it
expired or was revoked. Python `@lru_cache` or `@cache` on a function that takes a token
and verifies it, `@cached(TTLCache(ttl=...))` or a module-level TTLCache or dict written
with the token as key; JavaScript a module-level Map, object, LRU cache or NodeCache
written with the token as key, in a file that verifies tokens. Options are read from a
literal, a const bound to one or a spread of one; a ttl that cannot be read is reported at
low confidence unless the code reads the token's expiry.

Browser storage: account data (user, profile, email, account, entitlement,
subscription, customer, billing, a whole key or value named me or viewer, or a map kept by
user id) written to localStorage or sessionStorage when no code ever removes that key or
clears storage, so the next person on the device sees it. A list of keys to clear is
compared with the keys written (lib.webstorage), so a key added later and left off it is
found; the other keys a sign-out list leaves out are one finding for the list, at low
severity, settings of the device (theme, language, tours) aside. Personal data read back
with a time limit, and left in place once too old, is reported too. Session tokens are
allowed there (ASVS 14.3.3) and are not reported.
"""
import ast
import re

from checks import cfg_004
from lib import events, finding, jslex, trace, webstorage

CHECK_ID = "AUTH-005"
TOKEN_LIFE = 3600
_TOKEN_WORDS = frozenset(("token", "jwt", "authorization", "bearer", "credential", "credentials", "idtoken"))
_VERIFY_WORDS = frozenset(("verify", "decode", "validate", "introspect", "authenticate", "getuser", "claims"))
_ACCOUNT_WORDS = frozenset(("user", "profile", "account", "email", "entitlement", "entitlements",
                            "subscription", "customer", "billing"))
_SELF_NAMES = frozenset(("me", "viewer"))   # the signed-in user's own object, only as a whole key or value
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
    "list": dict(
        headline="Signing out leaves some of what your app stored",
        risk="Your app clears a fixed list of stored items when someone signs out, and items added later are not on it, "
             "so they are still there for the next person.",
        fix_prompt="Fix {check_id}: in {path} line {line}, add the missing keys to what sign-out clears, or clear by a "
                   "shared prefix. Add a test that fails when a key the app writes is on neither the list nor an "
                   "allow list of device settings."),
    "expired": dict(
        headline="Personal details with a time limit are never deleted",
        risk="Your app stores personal details for a short time, but once the time is up it only stops reading them. "
             "They stay in the browser.",
        fix_prompt="Fix {check_id}: in {path} line {line}, remove the stored value when it is too old or cannot be "
                   "read, before returning. Keep it when the stored time is ahead of the clock."),
}
_LOOK_FOR = r"(?i)lru_cache|TTLCache|token"
_UNREAD = "with an expiry that could not be read"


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
    findings += _storage_findings(ctx, spec)
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _cache_finding(ctx, spec, rel, line, why):
    here = ctx.location(rel, line)
    unread = why == _UNREAD
    return finding.make_finding(
        spec, [here], "code", key="cache:%d" % line,
        actually=("%s caches token checks %s, so they may be kept longer than an access token lives." if unread else
                  "%s caches token checks %s, longer than an access token lives.") % (rel, why),
        trace_steps=[trace.step("flaw", "The result of a token check is cached %s" % why, here),
                     trace.step("impact", "A token that expired, or whose session was signed out, is still accepted "
                                          "until the cache lets go of it")],
        confidence="low" if unread else spec["confidence"],
        **_PLAIN["cache"])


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

def _seconds(node, constants=None, depth=0):
    """A number of seconds from a constant, a product of constants, or a module-level name bound to one, else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        left, right = _seconds(node.left, constants, depth), _seconds(node.right, constants, depth)
        return left * right if left is not None and right is not None else None
    if isinstance(node, ast.Name) and constants and node.id in constants and depth < 3:
        return _seconds(constants[node.id], constants, depth + 1)
    return None


def _ttl_of(call, constants=None):
    """The ttl of a TTLCache(...) call: a number, or None when it cannot be read."""
    for keyword in call.keywords:
        if keyword.arg == "ttl":
            return _seconds(keyword.value, constants)
    return _seconds(call.args[1], constants) if len(call.args) > 1 else None


def _module_constants(tree):
    """{NAME: value} for names bound once at module level."""
    found, seen = {}, set()
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in seen:
                found.pop(name, None)
            else:
                found[name] = node.value
            seen.add(name)
    return found


def _callee(node):
    func = node.func if isinstance(node, ast.Call) else node
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")


def _py_caches(tree):
    found = []
    constants = _module_constants(tree)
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
                caches = [arg for arg in list(decorator.args) + [kw.value for kw in decorator.keywords]
                          if isinstance(arg, ast.Call) and _callee(arg) == "TTLCache"]
                ttl = _ttl_of(caches[0], constants) if caches else None
                if ttl is not None and ttl > TOKEN_LIFE:
                    found.append((decorator.lineno, "for %s" % _duration(ttl)))
                elif caches and ttl is None and not _py_reads_expiry(node):
                    found.append((decorator.lineno, _UNREAD))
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
            ttl = _ttl_of(node.value, constants)
            if ttl is not None and ttl > TOKEN_LIFE:
                found.append((node.lineno, "for %s" % _duration(ttl)))
            elif ttl is None and not _py_reads_expiry(tree):
                found.append((node.lineno, _UNREAD))
    return sorted(set(found))


def _py_reads_expiry(node):
    """True when a function reads the token's expiry (exp, expires_at), so it can bound what it caches."""
    return any(isinstance(child, (ast.Name, ast.Attribute, ast.Constant)) and (_EXPIRY_WORDS - {"ttl"}) & set(events.words(
        child.id if isinstance(child, ast.Name) else child.attr if isinstance(child, ast.Attribute)
        else str(child.value))) for child in ast.walk(node))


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
                args_at = jslex.type_arguments_end(tokens, i + 4) or i + 4    # new LRUCache<string, Claims>(...)
                declared[tokens[i].value] = (tokens[i].line, tokens[i + 3].value, args_at)
            elif jslex.is_punct(value, "{") and jslex.is_punct(tokens[i + 3], "}"):
                declared[tokens[i].value] = (tokens[i].line, "Object", None)
    if not declared:
        return []
    names = [t.value for t in tokens if t.kind == "name"]
    if not _verifies(names):
        return []
    expiry = any(_EXPIRY_WORDS & set(events.words(name)) for name in names)
    reads_exp = any((_EXPIRY_WORDS - {"ttl"}) & set(events.words(name)) for name in names)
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
        if "none" in entries:   # some entries are set with no ttl of their own: the cache's default decides
            if kind in ("Map", "Object"):
                default = "none" if not expiry and not _js_evicts(tokens, name) else 0
            elif kind in ("LRUCache", "LRU", "NodeCache") and args_at is not None:
                keys = ("stdTTL",) if kind == "NodeCache" else ("ttl", "maxAge")
                default = _js_ttl(tokens, args_at, keys, kind != "NodeCache")
            else:
                default = 0
            entries = [default if ttl == "none" else ttl for ttl in entries]
        longest = max((ttl for ttl in entries if ttl not in ("none", None)), default=0)
        if "none" in entries:
            found.append((line, "with no expiry"))
        elif longest > TOKEN_LIFE:
            found.append((line, "for %s" % _duration(int(longest))))
        elif None in entries and not reads_exp:
            found.append((line, _UNREAD))
    return found


def _js_ttl(tokens, open_index, keys, milliseconds):
    """Seconds from a { ttl: ... } (or maxAge, stdTTL) option, "none" when absent, None when it cannot be read.

    The options may be an object literal or a const in the same file bound to one (`new LRUCache(options)`), and a
    spread of such a const is read too (`{ max: 500, ...DEFAULTS }`); a value from elsewhere or a ttl that is not a
    plain number cannot be read."""
    if open_index >= len(tokens) or not jslex.is_punct(tokens[open_index], "("):
        return None
    args = jslex.split_args(tokens, open_index)
    if not args:
        return "none"
    value = _object_ttl(tokens, args[0][0], args[0][1], keys, 0)
    if value in (None, "none"):
        return value
    return value / 1000 if milliseconds else value


def _object_ttl(tokens, start, end, keys, depth):
    """The ttl number an object (or a const naming one) sets, "none" when it sets none, None when it cannot be read."""
    if end - start == 1 and tokens[start].kind == "name":
        span = _const_object(tokens, tokens[start].value) if depth < 3 else None
        if span is None:
            return None
        start, end = span
    entries = jslex.object_entries(tokens, start, end)
    if entries is None:
        return None
    close = jslex.matching(tokens, start)
    spreads = []
    k = start + 1
    while k < close:
        if jslex.is_punct(tokens[k], "..."):
            spreads.append(k)
        elif tokens[k].kind == "punct" and tokens[k].value in jslex.OPEN:
            k = jslex.matching(tokens, k)
        k += 1
    key = next((key for key in keys if key in entries), None)
    later = [k for k in spreads if key is None or k > entries[key][0]]
    for k in reversed(later):   # the last spread that sets the key wins over what comes before it
        found = _object_ttl(tokens, k + 1, jslex.scan_to_comma(tokens, k + 1, close), keys, depth + 1)
        if found != "none":
            return found
    if key is None:
        return "none"
    return _js_number(tokens, *entries[key])


def _const_object(tokens, name):
    """The token range of the object literal a const in the file is bound to, when it is the only declaration."""
    found = []
    for i in range(1, len(tokens) - 2):
        if tokens[i - 1].value in ("const", "let", "var") and tokens[i].value == name and jslex.is_punct(tokens[i + 1], "="):
            found.append(i)
    if len(found) != 1 or tokens[found[0] - 1].value != "const" or not jslex.is_punct(tokens[found[0] + 2], "{"):
        return None
    start = found[0] + 2
    return start, jslex.matching(tokens, start) + 1


def _js_evicts(tokens, name):
    for i in range(len(tokens) - 2):
        if tokens[i].kind == "name" and tokens[i].value == name and jslex.is_punct(tokens[i + 1], ".") \
                and tokens[i + 2].value in ("delete", "clear"):
            return True
        if tokens[i].kind == "name" and tokens[i].value == "delete" and tokens[i + 1].value == name:
            return True
    return False


# Browser storage (lib.webstorage reads the writes and the removals)

# Keys about how the app looks or behaves on this device, or how a visitor came to it: they belong to the device, and
# a sign-out clean-up may leave them on purpose.
_DEVICE_WORDS = frozenset((
    "theme", "dark", "light", "appearance", "preference", "preferences", "prefs", "settings", "color", "font", "zoom", "volume", "muted", "locale", "language", "lang",
    "i18n", "currency", "timezone", "layout", "sidebar", "panel", "collapsed", "expanded", "width", "height", "position",
    "tour", "onboarding", "intro", "tutorial", "hint", "tooltip", "banner", "dismissed", "dismiss", "hidden", "seen",
    "shown", "answered", "notice", "consent", "cookie", "cookies", "gdpr", "install", "pwa", "version", "build", "debug",
    "device", "redirect", "return", "referral", "referrer", "utm", "attribution", "campaign", "reload", "retry"))
# What a value holds about a person, for one kept past its time.
_PERSONAL_WORDS = frozenset(("email", "name", "fullname", "firstname", "lastname", "phone", "address", "token", "message",
                             "profile", "user", "birthday", "dob"))
_LISTED = 8


def _storage_findings(ctx, spec):
    storage = webstorage.scan(ctx)
    findings, others = [], {}
    lists = {area: [item for item in storage.cleanups if item.area == area and item.sign_out]
             for area in webstorage.AREAS}
    for write in storage.writes:
        if storage.removed[write.area].covers(write.key):
            continue
        kind = _kind_of(ctx, write)
        if kind == "account":
            findings.append(_storage_finding(ctx, spec, write, lists[write.area]))
        elif kind == "other" and lists[write.area]:
            others.setdefault(write.area, {}).setdefault(write.key, write)
    for area, missed in sorted(others.items()):
        findings.append(_list_finding(ctx, spec, area, lists[area][0], sorted(missed.values())))
    for item in storage.expired:
        found = _words_of(ctx, item.rel, item.shown.strip('"'), None)[0]
        for write in item.value:
            found |= _words_of(ctx, write.rel, write.key, write.value)[0] | _keys_of(ctx, write)
        if found & _PERSONAL_WORDS and not found & _DEVICE_WORDS:
            findings.append(_expired_finding(ctx, spec, item))
    return findings


def _words_of(ctx, rel, key, value):
    """(the words of a key and of the whole names in its value, those names and the key's last part)."""
    found, names = set(events.words(key)), {re.split(r"[:/.]", key)[-1].lower()}     # acme:me is the user's own object
    if value is not None:
        tokens = ctx.tokens(rel)
        for k in range(*value):
            token = tokens[k]
            whole = k + 1 >= value[1] or not jslex.is_punct(tokens[k + 1], ".", "?.")
            if token.kind == "name" and whole and not (k > value[0] and jslex.is_punct(tokens[k - 1], ".", "?.")):
                found |= set(events.words(token.value))
                names.add(token.value)
    return found, names


def _keys_of(ctx, write):
    """The words of the members of an object the value names (const pending = { email, ts }; setItem(KEY, ...pending))."""
    tokens = ctx.tokens(write.rel)
    found = set()
    for k in range(*(write.value or (0, 0))):
        if tokens[k].kind == "name" and not jslex.is_punct(tokens[k - 1], ".", "?."):
            held = cfg_004.js_const_value(tokens, events.pairs(tokens), tokens[k].value, k)
            for key in (jslex.object_entries(tokens, *held[1:]) or {}) if held else ():
                found |= set(events.words(key))
    return found


def _kind_of(ctx, write):
    """"account" for data about the signed-in user, "" for a session token (ASVS 14.3.3 allows it) or a setting of the
    device, else "other". A flag (the value is a constant: "true", "1") and a bare id (subscriptionId) tell nobody
    anything about the user, though a sign-out list may still miss them."""
    words, names = _words_of(ctx, write.rel, write.key, write.value)
    key_words = set(events.words(write.key)) | set(events.words(write.shown))
    if key_words & _SESSION_WORDS:
        return ""
    if _by_user(ctx, write):
        return "account"
    if key_words & _DEVICE_WORDS:
        return ""
    tokens = ctx.tokens(write.rel)
    a, b = write.value or (0, 0)
    if b - a == 1 and tokens[a].kind in ("str", "num") or events.words(write.key)[-1:] in (["id"], ["uuid"]):
        return "other"
    return "account" if (words | key_words) & _ACCOUNT_WORDS or names & _SELF_NAMES else "other"


def _by_user(ctx, write):
    """True for a map kept by user id: JSON.stringify({ ...names, [user.id]: name }), or a name whose member of that kind
    is set in the file (names[userId] = name). It looks tidy, and holds every past user of the device."""
    tokens = ctx.tokens(write.rel)
    match = events.pairs(tokens)

    def user_id(k):
        close = match.get(k)
        if close is None or not 1 <= close - k - 1 <= 5:
            return False
        inside = [word for token in tokens[k + 1:close] if token.kind == "name" for word in events.words(token.value)]
        return inside[-1:] in (["id"], ["uid"]) and (bool({"user", "account", "profile", "me"} & set(inside))
                                                     or inside == ["uid"])
    for k in range(*(write.value or (0, 0))):
        if jslex.is_punct(tokens[k], "[") and jslex.is_punct(tokens[k - 1], "{", ",") and user_id(k) \
                and jslex.is_punct(tokens[match[k] + 1], ":"):
            return True
        if tokens[k].kind == "name" and not jslex.is_punct(tokens[k - 1], ".", "?."):
            for j in range(len(tokens) - 1):
                if tokens[j].kind == "name" and tokens[j].value == tokens[k].value and jslex.is_punct(tokens[j + 1], "[") \
                        and user_id(j + 1) and jslex.is_punct(tokens[match[j + 1] + 1], "="):
                    return True
    return False


def _called(cleanup):
    return cleanup.name or "the clean-up at sign-out"


def _storage_finding(ctx, spec, write, cleanups):
    here = ctx.location(write.rel, write.line)
    steps = [trace.step("flaw", "Account details are written to the browser's storage", here)]
    if cleanups:
        steps.append(trace.step("missing", "%s, which clears stored data at sign-out, does not take this key out" % (
            _called(cleanups[0])[0].upper() + _called(cleanups[0])[1:]), ctx.location(cleanups[0].rel, cleanups[0].line)))
    else:
        steps.append(trace.step("missing", "Nothing removes them, on sign-out or anywhere else", None,
                                searched=["%s.removeItem(...)" % write.area, "%s.clear()" % write.area], mentions=[]))
    tab = write.area == "sessionStorage"
    steps.append(trace.step("impact", "Whoever signs in next in the same tab can read them, until it is closed" if tab
                            else "The next person on a shared computer can read them"))
    return finding.make_finding(
        spec, [here], "code", key="storage:%d" % write.line, severity="low" if tab else spec["severity"],
        actually="%s keeps %s in %s and no code ever removes it%s." % (
            write.rel, write.shown, write.area, ", though %s clears other keys" % _called(cleanups[0]) if cleanups else ""),
        trace_steps=steps, **_PLAIN["storage"])


def _list_finding(ctx, spec, area, cleanup, missed):
    here = ctx.location(cleanup.rel, cleanup.line)
    shown = [write.shown for write in missed[:_LISTED]]
    more = len(missed) - len(shown)
    names = ", ".join(shown) + (" and %d more" % more if more else "")
    steps = [trace.step("flaw", "%s names the keys to take out at sign-out" % (
        _called(cleanup)[0].upper() + _called(cleanup)[1:]), here)]
    steps += [trace.step("missing", "%s is written here and never removed" % write.shown, ctx.location(write.rel, write.line))
              for write in missed[:_LISTED]]
    steps.append(trace.step("impact", "What one person left is there for the next, and a flag such as \"already loaded\" "
                                      "makes the next sign-in skip its own load"))
    return finding.make_finding(
        spec, [here], "code", key="list:%s" % area, severity="low",
        actually="%s clears %s at sign-out but leaves out %s, which no code removes." % (cleanup.rel, area, names),
        trace_steps=steps, **_PLAIN["list"])


def _expired_finding(ctx, spec, item):
    here = ctx.location(item.rel, item.line)
    return finding.make_finding(
        spec, [here], "code", key="expired:%d" % item.line, severity="low",
        actually="%s stops using %s once it is too old, but leaves it in %s." % (item.rel, item.shown, item.area),
        trace_steps=[trace.step("flaw", "A value found too old is ignored, not removed", here),
                     trace.step("impact", "Personal details meant to last a short time stay on the device")],
        **_PLAIN["expired"])
