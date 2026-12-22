"""NAT-001: a session kept in a phone's plain storage.

A mobile app keeps the person's session where any backup, a rooted or jailbroken phone, or a tool with access to the
device can read it as text:

- an auth client told to store its session there: `createClient(url, key, { auth: { storage: AsyncStorage } })`, an
  adapter object whose methods call such a storage (Capacitor's Preferences), or Firebase's
  `getReactNativePersistence(AsyncStorage)`;
- a write of a value named for a session, token, password or secret to it: AsyncStorage.setItem, Capacitor's
  Preferences.set, an MMKV store made with no encryptionKey, Flutter's SharedPreferences (setString), iOS's
  UserDefaults and Android's SharedPreferences (putString) when the file never uses EncryptedSharedPreferences.

Plain storage is AsyncStorage, Capacitor's Preferences (and its old Storage), MMKV without a key, SharedPreferences and
UserDefaults. Keychain and Keystore are not: expo-secure-store, react-native-keychain, a Capacitor secure-storage
plugin, flutter_secure_storage and EncryptedSharedPreferences pass. Settings, flags and ids are left alone.
"""
import re

from lib import events, finding, jslex, trace

CHECK_ID = "NAT-001"
_MODULES = {"@react-native-async-storage/async-storage": "AsyncStorage", "@capacitor/preferences": "Preferences",
            "@capacitor/storage": "Storage", "react-native-mmkv": "MMKV"}
_WRITES = {"AsyncStorage": ("setItem", "multiSet", "mergeItem"), "Preferences": ("set",), "Storage": ("set",),
           "MMKV": ("set",)}
_CLIENTS = frozenset(("createClient", "createBrowserClient", "initializeAuth", "getReactNativePersistence"))
_SECRET = frozenset(("token", "tokens", "session", "sessions", "jwt", "refresh", "credential", "credentials", "password",
                     "secret", "apikey", "auth"))
_NOT_SECRET = frozenset(("expires", "expiry", "id", "user", "theme", "count", "type", "provider", "at", "time", "seen", "flag"))
_DART = re.compile(r"\.setString\(\s*['\"]([^'\"]+)['\"]")
_SWIFT = re.compile(r"UserDefaults(?:\.standard)?\s*\.set\([^)]*forKey:\s*\"([^\"]+)\"")
_KOTLIN = re.compile(r"\.putString\(\s*\"([^\"]+)\"")
_LOOK_FOR = r"async-storage|@capacitor/preferences|@capacitor/storage|react-native-mmkv"


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        if re.search(_LOOK_FOR, ctx.read(rel)):
            for line, what, why in _js_places(ctx.tokens(rel)):
                findings.append(_finding(ctx, spec, rel, line, what, why))
    for rel in ctx.files:
        if events.is_test(rel) or "/node_modules/" in "/" + rel or "/Pods/" in "/" + rel:
            continue
        for line, what, why in _native_places(ctx, rel):
            findings.append(_finding(ctx, spec, rel, line, what, why))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def secret_name(text):
    found = events.words(text or "")
    return bool(set(found) & _SECRET) and not (found and found[-1] in _NOT_SECRET)


def _finding(ctx, spec, rel, line, what, why):
    here = ctx.location(rel, line)
    steps = [trace.step("flaw", why, here),
             trace.step("impact", "A device backup, a rooted or jailbroken phone, or a tool that reads the app's files "
                                  "gets the session as text, and can use it until it expires")]
    return finding.make_finding(spec, [here], "code", key="plain:%s" % what, trace_steps=steps,
                                actually="%s keeps %s in %s, which is not encrypted." % (rel, *what.split("|", 1)))


# JavaScript and TypeScript

def _plain_names(tokens):
    """{local name: storage kind} for the plain storages the file imports or makes."""
    found = {}
    for k in range(len(tokens) - 1):
        if tokens[k].kind == "str" and tokens[k].value in _MODULES and k >= 2 and tokens[k - 1].value == "from":
            kind = _MODULES[tokens[k].value]
            j = k - 2
            while j > 0 and tokens[j].value != "import":
                if tokens[j].kind == "name" and tokens[j].value not in ("type", "as") \
                        and not jslex.is_punct(tokens[j + 1], "as") and (kind != "MMKV" or tokens[j].value == "MMKV"):
                    found[tokens[j].value] = kind
                j -= 1
    match = events.pairs(tokens)
    for k in range(2, len(tokens) - 2):          # const storage = new MMKV()
        if tokens[k].value == "MMKV" and found.get("MMKV") and tokens[k - 1].value == "new" and jslex.is_punct(tokens[k + 1], "(") \
                and jslex.is_punct(tokens[k - 2], "=") and tokens[k - 3].kind == "name":
            close = match.get(k + 1, k + 1)
            if not any(tokens[j].value == "encryptionKey" for j in range(k + 1, close)):
                found[tokens[k - 3].value] = "MMKV store"
    found.pop("MMKV", None)
    return found


def _js_places(tokens):
    plain = _plain_names(tokens)
    if not plain:
        return []
    match = events.pairs(tokens)
    places = []
    adapters = _adapters(tokens, match, plain)
    for k in range(1, len(tokens) - 2):
        token = tokens[k]
        if token.value == "storage" and jslex.is_punct(tokens[k + 1], ":") and _for_auth(tokens, match, k):
            value = tokens[k + 2]
            kind = plain.get(value.value) or adapters.get(value.value)
            if value.kind == "name" and kind and not jslex.is_punct(tokens[k + 3], "."):
                places.append((token.line, "the session|%s" % kind, "The auth client keeps the session in %s" % kind))
        elif token.value == "getReactNativePersistence" and jslex.is_punct(tokens[k + 1], "(") and tokens[k + 2].value in plain:
            kind = plain[tokens[k + 2].value]
            places.append((token.line, "the session|%s" % kind, "Firebase Auth keeps the session in %s" % kind))
        elif token.kind == "name" and token.value in plain and jslex.is_punct(tokens[k + 1], ".") \
                and tokens[k + 2].value in _WRITES.get(plain[token.value].split()[0], ()) and jslex.is_punct(tokens[k + 3], "(") \
                and not _inside_adapter(tokens, match, k, adapters):
            named = _written(tokens, match, k + 3)
            if named:
                places.append((token.line, "%s|%s" % (named, plain[token.value]),
                               "%s is written to %s" % (named, plain[token.value])))
    return places


def _for_auth(tokens, match, k):
    """True when a storage: key is an option of an auth client: inside auth: {...} or a call of createClient."""
    opener = events.enclosing(tokens, match, k)
    while opener is not None:
        if jslex.is_punct(tokens[opener], "{") and opener >= 2 and jslex.is_punct(tokens[opener - 1], ":") \
                and tokens[opener - 2].value == "auth":
            return True
        if jslex.is_punct(tokens[opener], "(") and opener and tokens[opener - 1].value in _CLIENTS:
            return True
        opener = events.enclosing(tokens, match, opener)
    return False


def _adapters(tokens, match, plain):
    """{name: storage kind} for objects of the file whose methods read or write a plain storage."""
    found = {}
    for k in range(1, len(tokens) - 3):
        if tokens[k - 1].value in ("const", "let", "var") and tokens[k].kind == "name":
            j = k + 1
            if jslex.is_punct(tokens[j], ":"):
                while j < len(tokens) and not jslex.is_punct(tokens[j], "="):
                    j += 1
            if j + 1 < len(tokens) and jslex.is_punct(tokens[j], "=") and jslex.is_punct(tokens[j + 1], "{") and j + 1 in match:
                inside = {tokens[i].value for i in range(j + 2, match[j + 1]) if tokens[i].kind == "name"}
                kinds = [plain[name] for name in inside if name in plain]
                if kinds and inside & {"getItem", "setItem"}:
                    found[tokens[k].value] = kinds[0]
    return found


def _inside_adapter(tokens, match, k, adapters):
    opener = events.enclosing(tokens, match, k)
    while opener is not None:
        if jslex.is_punct(tokens[opener], "{") and opener >= 2 and jslex.is_punct(tokens[opener - 1], "=") \
                and tokens[opener - 2].value in adapters:
            return True
        opener = events.enclosing(tokens, match, opener)
    return False


def _written(tokens, match, opener):
    """The name of the secret a write stores, by its key or its value, or None."""
    close = match.get(opener)
    if close is None:
        return None
    for k in range(opener + 1, close):
        token = tokens[k]
        if token.kind == "str" and secret_name(token.value):
            return token.value
        if token.kind == "name" and not jslex.is_punct(tokens[k + 1], ":", "(") and secret_name(token.value) \
                and token.value not in ("key", "value"):
            return token.value
    return None


# Swift, Kotlin and Dart

def _native_places(ctx, rel):
    if rel.endswith(".dart"):
        pattern, kind = _DART, "SharedPreferences"
        text = ctx.read(rel)
        if "shared_preferences" not in text:
            return []
    elif rel.endswith(".swift"):
        pattern, kind, text = _SWIFT, "UserDefaults", ctx.read(rel)
    elif rel.endswith((".kt", ".java")):
        pattern, kind, text = _KOTLIN, "SharedPreferences", ctx.read(rel)
        if "EncryptedSharedPreferences" in text or "getSharedPreferences" not in text and "PreferenceManager" not in text:
            return []
    else:
        return []
    places = []
    for match in pattern.finditer(_no_comments(text)):
        if secret_name(match.group(1)):
            line = text.count("\n", 0, match.start()) + 1
            places.append((line, "%s|%s" % (match.group(1), kind), "%s is written to %s" % (match.group(1), kind)))
    return places


def _no_comments(text):
    """The text with // and /* */ comments blanked, offsets kept."""
    return re.sub(r"//[^\n]*|/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
