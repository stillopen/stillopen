"""PRIV-001: agreement to terms or a privacy policy recorded without the person agreeing.

- auto: consent is recorded by code that runs on its own: an auth listener (onAuthStateChange, onAuthStateChanged,
  onIdTokenChanged), an effect that runs when a page or the app starts (useEffect, onMounted), NextAuth's signIn, jwt
  and session hooks, a function that refreshes a session, or a route that ends a sign-in or refreshes one. Starting a
  session is not agreeing. What is recorded must be the app's own words, not the person's: a current version constant
  (TERMS_VERSION), a literal true, the time now, or nothing at all. The call is followed through the project's own
  functions, HOPS deep;
- overwritten: a row of a consent table given a new version in place, by an update, or an upsert whose conflict key
  leaves out a version it writes, so the record of what was agreed before is gone;
- unsaved: a write to a consent table that failed, and the code answers recorded: true all the same;
- status: a read of a consent table that failed, and the code answers accepted: true or false.

Not auto: a call from a form or a button; one behind a test that the person agreed, or that this is a new account (an
app that shows its terms on the sign-up form); and one that passes on what was kept from sign-up (a pending choice, the
user's metadata) with the versions shown then. Cookie banners, analytics consent and OAuth's consent screen are other
things and never count.
"""
import ast
import re

from lib import events, finding, handlers, jslex, routedata, trace

CHECK_ID = "PRIV-001"
HOPS = 2
_CONSENT = frozenset(("consent", "consents"))
_LEGAL = frozenset(("terms", "tos", "eula", "privacy", "policy", "policies", "legal"))
_AGREE = frozenset(("accept", "accepts", "accepted", "acceptance", "acceptances", "agree", "agrees", "agreed", "agreement",
                    "agreements", "acknowledge", "acknowledged", "consent", "consented"))
_RECORD = frozenset(("record", "records", "save", "store", "log", "submit", "give", "sync", "ensure", "update", "create",
                     "insert", "upsert", "post", "send", "register", "accept", "agree", "confirm", "mutate", "persist"))
_OTHER = frozenset(("cookie", "cookies", "analytics", "tracking", "gtag", "gtm", "posthog", "marketing", "newsletter",
                    "banner", "oauth", "scope", "scopes", "client", "mcp", "ads", "webhook"))
_READS = frozenset(("get", "fetch", "load", "read", "check", "has", "is", "need", "needs", "require", "requires", "should",
                    "show", "find", "list", "status", "open", "close", "toggle", "use", "render", "set", "clear", "revoke",
                    "withdraw", "delete", "remove"))
_WRITE_CALLS = frozenset(("insert", "upsert", "update", "create", "createMany", "updateUser", "updateMany", "post", "put",
                          "patch", "mutate", "mutateAsync", "execute"))
_HTTP = frozenset(("fetch", "post", "put", "patch", "request", "$fetch", "apiFetch"))
_PARTS = frozenset(("filter", "modal", "dialog", "page", "view", "text", "label", "state", "ref", "url", "link", "button",
                    "form", "field", "question", "element", "option", "options", "error", "type"))
# In a condition, words that say the person acted, or that the account is new.
_ACTED = frozenset(("accepted", "agreed", "agree", "ticked", "checked", "pending", "consented", "consent", "submitted",
                    "clicked", "confirmed", "new", "signup", "register", "registered", "registration", "created", "first"))
# In what is passed on, words for a choice kept from when it was made.
_KEPT = frozenset(("pending", "stored", "saved", "metadata", "choice", "accepted", "agreed", "form", "values", "body",
                   "input", "payload", "params", "record"))
_LISTENERS = frozenset(("onAuthStateChange", "onAuthStateChanged", "onIdTokenChanged"))
_EFFECTS = frozenset(("useEffect", "useLayoutEffect", "onMounted", "onMount"))
_HOOKS = frozenset(("signIn", "jwt", "session"))
_RUNS_NOW = frozenset(("then", "finally", "setTimeout", "queueMicrotask", "requestIdleCallback", "startTransition", "forEach",
                       "map", "all", "allSettled", "void", "after", "waitUntil"))
_SESSION_PATH = re.compile(r"(?:^|/)(?:callback|refresh|session|login|signin|sign-in|token)(?:/|$)", re.I)
_CLAIMS = frozenset(("recorded", "accepted", "consented", "saved", "agreed", "ok", "success"))
_LOOK_FOR = r"(?i)consent|terms|privacy"
_PLAIN = {
    "auto": dict(
        severity="high",
        headline="People are recorded as agreeing to terms they were never shown",
        risk="Your app marks people as having accepted your latest terms when a session starts, not when they agree. "
             "Nobody is asked about changes, and the record proves nothing if it is ever questioned."),
    "overwritten": dict(
        severity="medium",
        headline="Accepting new terms erases the record of the old ones",
        risk="Your app keeps one agreement per person and writes over it, so you can no longer show what they agreed to "
             "before, or when.",
        fix_prompt="Fix {check_id}: in {path} line {line}, add a new consent record for each version a person accepts "
                   "instead of changing the one they have, and make the unique key cover every version it holds."),
    "unsaved": dict(
        severity="medium",
        headline="A failed agreement is reported as recorded",
        risk="When saving someone's agreement fails, your app still answers that it was recorded, so they are never asked "
             "again and you hold no proof.",
        fix_prompt="Fix {check_id}: in {path} line {line}, answer with an error when the consent record could not be "
                   "saved, so the screen that asks can try again."),
    "status": dict(
        severity="low",
        headline="A failed lookup is reported as an answer about someone's agreement",
        risk="When your app cannot read whether someone agreed, it says yes or no anyway, so people are asked again or let "
             "through by mistake.",
        fix_prompt="Fix {check_id}: in {path} line {line}, answer with an error when the consent record cannot be read, "
                   "instead of accepted or not accepted."),
}


def run(ctx, spec):
    found = {}
    for rel in events.js_files(ctx):
        text = ctx.read(rel)
        if re.search(_LOOK_FOR, text) or any(name in text for name in _LISTENERS | _EFFECTS):
            for trigger, start, end in _js_triggers(ctx, rel):
                _keep(found, _js_auto(ctx, rel, start, end, trigger, 0, set()))
        if re.search(_LOOK_FOR, text):
            _keep(found, _js_records(ctx, rel))
    for handler in handlers.handlers(ctx):
        if _SESSION_PATH.search(handler.path or ""):
            why = ("%s %s" % (handler.method, handler.path), handler.file, handler.line)
            _keep(found, _py_auto(ctx, handler.file, handler.body, why, 0, set()) if handler.language == "py"
                  else _js_auto(ctx, handler.source, *handler.body, why, 0, set()))
    for rel in events.py_files(ctx):
        if re.search(_LOOK_FOR, ctx.read(rel)):
            tree = ctx.py_ast(rel)
            if tree is not None:
                _keep(found, _py_records(ctx, rel, tree))
    findings = [_finding(ctx, spec, *place, *found[place]) for place in sorted(found)]
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _keep(found, items):
    for rel, line, shape, what, trigger in items:
        found.setdefault((rel, line, shape), (what, trigger))


def _finding(ctx, spec, rel, line, shape, what, trigger):
    here = ctx.location(rel, line)
    steps = []
    if shape == "auto":
        name, path, at = trigger
        steps = [trace.step("entry", "%s runs on its own, when a session starts or a page opens" % name,
                            ctx.location(path, at)),
                 trace.step("flaw", "It records agreement: %s" % what, here),
                 trace.step("missing", "Nothing on the way shows that the person agreed", None,
                            searched=["a form or a button", "a test that they accepted", "the choice kept from sign-up"])]
        actually = "%s records agreement (%s) from %s, with nothing to show that the person agreed." % (
            rel, what, name[0].lower() + name[1:] if name.startswith(("The ", "An ")) else name)
        impact = "Everyone who comes back is filed as accepting the newest terms, so they are never asked"
    elif shape == "overwritten":
        steps = [trace.step("flaw", what, here)]
        actually = "%s: %s." % (rel, what[0].lower() + what[1:])
        impact = "What the person agreed to before, and when, can no longer be shown"
    else:
        steps = [trace.step("flaw", what, here)]
        actually = "%s: %s." % (rel, what[0].lower() + what[1:])
        impact = "The person is not asked again, and there is no record" if shape == "unsaved" \
            else "People are asked again, or let through, because a lookup failed"
    return finding.make_finding(spec, [here], "code", key="%s:%d" % (shape, line), actually=actually,
                                trace_steps=steps + [trace.step("impact", impact)], **_PLAIN[shape])


# Names

def _names_consent(*names):
    """True for the name of something that records an agreement: recordConsent, acceptTerms, user.acceptTerms.mutate,
    /api/consent, user_consents. Not one that reads it, nor a cookie banner's or OAuth's."""
    words = [word for name in names if name for word in events.words(name)]
    found = set(words)
    if found & _OTHER or (words and words[0] in _READS):
        return False
    return bool(found & _CONSENT or found & _LEGAL and found & _AGREE)


def _records(*names):
    """True when a name says that something is recorded (recordConsent, acceptTerms), which a name must when the call
    gives no version: processConsentFilter and consentDialog record nothing."""
    found = {word for name in names for word in events.words(name)}
    return bool(found & _RECORD) and not found & _PARTS


def _reads(name):
    words = events.words(name)
    return bool(words) and (words[0] in _READS or bool(set(words) & _OTHER))


def _consent_table(name):
    """True for a table of agreements: user_consents, terms_acceptances, UserConsent. Not users or profiles."""
    found = set(events.words(name))
    return not found & _OTHER and bool(found & _CONSENT or found & _LEGAL and found & _AGREE)


def _about_agreement(key):
    found = set(events.words(key))
    return not found & _OTHER and bool(found & (_CONSENT | _LEGAL) or found & _AGREE or {"age"} & found and found & (
        _AGREE | {"confirmed", "verified", "confirm", "ok"}))


def _joined(parts):
    return " and ".join([", ".join(parts[:-1]), parts[-1]] if len(parts) > 1 else parts)


def _is_version(name):
    return name.upper() == name and "VERSION" in name.upper().split("_")


# JavaScript and TypeScript

def _js_triggers(ctx, rel):
    """[((name, file, line), start, end)]: code of a file that runs on its own."""
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    found = []
    for i in range(len(tokens) - 1):
        token = tokens[i]
        if token.kind != "name":
            continue
        if token.value in _LISTENERS | _EFFECTS and jslex.is_punct(tokens[i + 1], "(") and i + 1 in match \
                and tokens[i - 1].value != "function":
            why = "The auth listener (%s)" % token.value if token.value in _LISTENERS else \
                "An effect that runs when the page opens (%s)" % token.value
            found.append(((why, rel, token.line), i + 2, match[i + 1]))
        elif token.value in ("events", "callbacks") and jslex.is_punct(tokens[i + 1], ":") \
                and jslex.is_punct(tokens[i + 2] if i + 2 < len(tokens) else None, "{") and i + 2 in match:
            for k in range(i + 3, match[i + 2]):
                if tokens[k].value in _HOOKS and events.enclosing(tokens, match, k) == i + 2:
                    stop = jslex.scan_to_comma(tokens, k, match[i + 2])
                    found.append((("NextAuth's %s %s" % (tokens[k].value, token.value[:-1]), rel, tokens[k].line), k + 1,
                                  stop))
    for name, bodies in routedata._js_file_functions(ctx, rel).items():
        words = set(events.words(name or ""))
        if words & {"refresh", "restore"} and words & {"session", "token", "auth"}:
            found += [(("%s, which refreshes a session," % name, rel, tokens[body[0]].line), body[0], body[1])
                      for body in bodies]
    return found


def _js_auto(ctx, rel, start, end, trigger, depth, seen):
    """The places in tokens[start:end], or in the project functions it calls, that record an agreement no one gave."""
    if (rel, start) in seen:
        return []
    seen.add((rel, start))
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    found = []
    for name, chain, k in events.js_call_sites(tokens, start, end):
        paren = k + 1
        close = match.get(paren)
        if close is None or not _js_runs(tokens, match, start, end, k) or _js_acted(tokens, match, start, k):
            continue
        what = _js_agreed(tokens, match, paren + 1, close)
        parts = [part for part in chain if part] + [name]
        named = _names_consent(*parts[-3:]) and name not in _READS
        path = tokens[paren + 1] if name in _HTTP and paren + 1 < close and tokens[paren + 1].kind == "str" else None
        posts = path is not None and _names_consent(path.value.split("?")[0]) and (name != "fetch" or any(
            tokens[j].kind == "str" and tokens[j].value.upper() in ("POST", "PUT", "PATCH") for j in range(paren, close)))
        if what and (named or posts or name in _WRITE_CALLS or _records(name) and not _reads(name)):
            found.append((rel, tokens[k].line, "auto", what, trigger))
            continue
        inside = []
        if depth < HOPS:
            for other, language, body in events.resolve(ctx, rel, name, chain, k, guess=False):
                if language == "js":
                    inside.append((other, body))
        deeper = [item for other, body in inside for item in _js_auto(ctx, other, *body, trigger, depth + 1, seen)]
        found += deeper
        if named and _records(name, *parts[-2:]) and not inside and not _js_passes_on(tokens, paren + 1, close) \
                or posts and not _js_passes_on(tokens, paren + 2, close):
            found.append((rel, tokens[k].line, "auto", "no version named", trigger))
    return found


def _js_runs(tokens, match, start, end, k):
    """True when tokens[k] runs as part of the code in tokens[start:end]: not inside a function written there for later
    (a click handler), unless something runs it at once (an async function called in place, .then, setTimeout) or the
    code calls it by its name."""
    outer = True
    opener = events.enclosing(tokens, match, k)
    chain = []
    while opener is not None and opener >= start - 1:
        chain.append(opener)
        opener = events.enclosing(tokens, match, opener)
    first = None        # the outermost function: the callback itself
    for opener in reversed(chain):
        head = _js_function_at(tokens, match, opener, k)
        if head is None:
            continue
        if first is None:
            first = opener
            continue
        name, called = head
        if name:
            outer = any(tokens[j].value == name and jslex.is_punct(tokens[j + 1], "(") and tokens[j - 1].value not in (
                "function", "const", "let") for j in range(start, min(end, len(tokens) - 1)))
        else:
            outer = called in _RUNS_NOW or called == ""
        if not outer:
            return False
    return True


def _js_function_at(tokens, match, opener, k):
    """(name or "", what it is passed to or "" when called in place) when the bracket at opener opens a function that
    holds tokens[k], else None."""
    if jslex.is_punct(tokens[opener], "{"):
        before = opener - 1
        if jslex.is_punct(tokens[before], "=>"):
            head = before - 1
        elif jslex.is_punct(tokens[before], ")") and before in match and (
                tokens[match[before] - 1].value == "function" or tokens[match[before] - 2].value == "function"):
            head = before
        else:
            return None
    elif jslex.is_punct(tokens[opener], "("):
        arrow = next((j for j in range(opener + 1, k) if jslex.is_punct(tokens[j], "=>")
                      and events.enclosing(tokens, match, j) == opener), None)
        if arrow is None or jslex.is_punct(tokens[arrow + 1], "{"):
            return None         # its { is met on its own
        head = arrow - 1
    else:
        return None
    first = match.get(head, head) if jslex.is_punct(tokens[head], ")") else head
    while first > 0 and tokens[first - 1].value in ("async", "function") or (
            first > 1 and tokens[first - 1].kind == "name" and tokens[first - 2].value == "function"):
        first -= 1
    if tokens[first].value == "function" and tokens[first + 1].kind == "name":
        return tokens[first + 1].value, ""
    if jslex.is_punct(tokens[first - 1], "=") and tokens[first - 2].kind == "name":
        return tokens[first - 2].value, ""
    if jslex.is_punct(tokens[first - 1], "(", ","):
        call = events.enclosing(tokens, match, first)
        if call is not None and jslex.is_punct(tokens[call], "("):
            close = match.get(call, call)
            if jslex.is_punct(tokens[close + 1] if close + 1 < len(tokens) else None, "("):
                return "", ""           # (async () => { ... })()
            return "", tokens[call - 1].value if call else ""
    return "", "?"


def _js_acted(tokens, match, start, k):
    """True when a condition before tokens[k], in the code from start, says that the person agreed or that the account
    is new: an if around it, one that leaves otherwise, or an &&."""
    j = k
    while j is not None and j >= start:
        opener = events.enclosing(tokens, match, j)
        floor = max(start, (opener if opener is not None else -1) + 1)
        for i in range(floor, j):
            if tokens[i].value != "if" or not jslex.is_punct(tokens[i + 1], "(") or i + 1 not in match \
                    or events.enclosing(tokens, match, i) != opener:
                continue
            close = match[i + 1]
            body = match.get(close + 1) if jslex.is_punct(tokens[close + 1], "{") else None
            stop = body if body is not None else events.statement_end(tokens, match, close + 1) - 1
            if close < j <= stop:
                if _js_says(tokens, i + 2, close, True):
                    return True
            elif stop < j and any(tokens[m].value in ("return", "throw") for m in range(close + 1, stop + 1)) \
                    and _js_says(tokens, i + 2, close, False):
                return True
        i = j - 1
        while i > floor and not jslex.is_punct(tokens[i], ";", "{", "}", ","):
            if jslex.is_punct(tokens[i], "&&") and _js_says(tokens, max(floor, i - 12), i, True):
                return True
            i -= 1
        if opener is not None and opener > start and jslex.is_punct(tokens[opener], "{") \
                and jslex.is_punct(tokens[opener - 1], ")") and opener - 1 in match and tokens[match[opener - 1] - 1].value == "if" \
                and _js_says(tokens, match[opener - 1] + 1, opener - 1, True):
            return True
        j = opener
    return False


def _js_says(tokens, a, b, holds):
    """True when the condition in tokens[a:b] says the person acted when it is true (holds), or when it is false."""
    k = a
    while k < b:
        if tokens[k].kind != "name":
            k += 1
            continue
        end, words = k + 1, list(events.words(tokens[k].value))
        while end + 1 < b and jslex.is_punct(tokens[end], ".", "?.") and tokens[end + 1].kind == "name":
            words += events.words(tokens[end + 1].value)
            end += 2
        if set(words) & _ACTED and not set(words) & {"needs", "needed", "missing", "outdated", "required", "must", "should"}:
            negated = jslex.is_punct(tokens[k - 1], "!") and not jslex.is_punct(tokens[k - 2], "!")
            compared = end < b and jslex.is_punct(tokens[end], "!==", "!=", "<", "<=", ">", ">=")
            if end < b and jslex.is_punct(tokens[end], "===", "=="):
                negated = negated or tokens[end + 1].value in ("false", "null", "undefined")
            if not compared and negated is not holds:
                return True
        k = end
    return False


def _js_agreed(tokens, match, a, b):
    """The terms a call says were agreed to in its arguments, as text, when they are the app's own words: a version
    constant, true, or the time now, given to a member about an agreement. "" when there are none, or when one comes
    from what the person was shown."""
    said, kept = [], False
    for k in range(a, b - 1):
        if tokens[k].kind not in ("name", "str") or not jslex.is_punct(tokens[k - 1], "{", ","):
            continue
        key = tokens[k].value
        value = k + 2 if jslex.is_punct(tokens[k + 1], ":") else k if jslex.is_punct(tokens[k + 1], ",", "}") else None
        if value is None or not _about_agreement(key):
            continue
        token = tokens[value]
        ends = jslex.is_punct(tokens[value + 1], ",", "}")
        if token.kind == "name" and _is_version(token.value) and ends:
            said.append(token.value)
        elif token.value == "true" and ends:
            said.append("%s: true" % key)
        elif token.value == "new" and tokens[value + 1].value == "Date" or token.value in ("Date", "now"):
            if set(events.words(key)) & _AGREE:
                said.append("%s: now" % key)
        elif token.kind == "name" and set(events.words(key)) & (_CONSENT | _LEGAL | _AGREE):
            kept = True
    return "" if kept else _joined(said[:3])


def _js_passes_on(tokens, a, b):
    """True when the arguments carry a choice kept from when the person made it, or cannot be told from one."""
    for k in range(a, b):
        if tokens[k].kind == "name" and set(events.words(tokens[k].value)) & (_KEPT | _CONSENT | _LEGAL):
            return True
    return False


def _js_records(ctx, rel):
    """The overwritten, unsaved and status shapes of a file."""
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    found = []
    for k in range(3, len(tokens) - 1):
        if tokens[k].kind != "name" or not jslex.is_punct(tokens[k + 1], "(") or k + 1 not in match:
            continue
        table = _js_table(tokens, match, k)
        if table is None:
            continue
        method, close = tokens[k].value, match[k + 1]
        args = jslex.split_args(tokens, k + 1)
        if method in ("update", "upsert") and args:
            what = _js_overwrites(tokens, match, args, method, table)
            if what:
                found.append((rel, tokens[k].line, "overwritten", what, None))
        around = routedata._js_enclosing(ctx, rel, k)
        if not around:
            continue
        start, end = around[0][1]
        if method in ("insert", "upsert", "update", "create"):
            line = _js_claims(tokens, match, start, min(end, len(tokens)), k, close)
            if line:
                found.append((rel, line, "unsaved", "A record in %s that could not be saved is answered as saved" % table,
                              None))
        elif method in ("select", "findFirst", "findUnique", "findMany"):
            line = _js_guesses(tokens, match, start, k)
            if line:
                found.append((rel, line, "status", "A lookup in %s that failed is answered as a yes or a no" % table, None))
    return found


def _js_table(tokens, match, k):
    """The consent table a call at tokens[k] works on: supabase.from("user_consents").insert( or
    prisma.userConsent.create(."""
    if not jslex.is_punct(tokens[k - 1], ".", "?."):
        return None
    if jslex.is_punct(tokens[k - 2], ")") and k - 2 in match:
        opener = match[k - 2]
        if tokens[opener - 1].value == "from" and tokens[opener + 1].kind == "str" and _consent_table(tokens[opener + 1].value):
            return tokens[opener + 1].value
        return None
    if tokens[k - 2].kind == "name" and jslex.is_punct(tokens[k - 3], ".") and tokens[k].value in (
            "create", "update", "upsert", "findFirst", "findUnique", "findMany") and _consent_table(tokens[k - 2].value):
        return tokens[k - 2].value
    return None


def _versions(keys):
    return [key for key in keys if "version" in events.words(key)]


def _js_overwrites(tokens, match, args, method, table):
    first = routedata._js_strip(tokens, match, *args[0])
    entries = jslex.object_entries(tokens, *first)
    if entries is None:
        return ""
    if "where" in entries:              # Prisma: { where, data } or { where, create, update }
        changed = entries.get("update") if method == "upsert" else entries.get("data")
        written = _versions(jslex.object_entries(tokens, *changed) or {}) if changed else []
        where = [tokens[k].value for k in range(*entries["where"]) if tokens[k].kind == "name"]
        if written and not _versions(where):
            return "%s changes %s in place in %s" % (method, " and ".join(written), table)
        return ""
    written = _versions(entries)
    if method == "update":
        return "update changes %s in place in %s" % (" and ".join(written), table) if written else ""
    options = jslex.object_entries(tokens, *args[1]) or {} if len(args) > 1 else {}
    key = options.get("onConflict")
    if key is None or tokens[key[0]].kind != "str":
        return ""
    return _left_out(written, tokens[key[0]].value, table)


def _left_out(written, conflict, table):
    kept = {part.strip() for part in conflict.split(",")}
    lost = [name for name in written if name not in kept]
    return "An upsert in %s writes over the row for the same %s, and with it the old %s" % (
        table, " and ".join(sorted(kept)), " and ".join(lost)) if lost else ""


def _js_claims(tokens, match, start, end, k, close):
    """The line that answers recorded: true after the write at tokens[k] failed: past a catch that only logs, or an
    `if (error)` that does not leave."""
    after = None
    opener = events.enclosing(tokens, match, k)
    while opener is not None and opener > start:
        if jslex.is_punct(tokens[opener], "{") and tokens[opener - 1].value == "try":
            handler = match[opener] + 1
            if handler < end and tokens[handler].value == "catch":
                brace = next((j for j in range(handler, min(handler + 12, end)) if jslex.is_punct(tokens[j], "{")), None)
                if brace is not None and brace in match:
                    if any(tokens[j].value in ("return", "throw") for j in range(brace, match[brace])):
                        return None
                    after = match[brace]
            break
        opener = events.enclosing(tokens, match, opener)
    if after is None:
        first = k
        while first > start and not jslex.is_punct(tokens[first], ";") and tokens[first].value not in ("const", "let"):
            if jslex.is_punct(tokens[first], "}") and not jslex.is_punct(tokens[first + 1], "="):
                break               # the block before, not the pattern of const { error } =
            first -= 1
        if not any(tokens[j].value == "error" for j in range(first, k)):
            return None
        for j in range(close, end - 3):
            if tokens[j].value == "if" and jslex.is_punct(tokens[j + 1], "(") and j + 1 in match \
                    and any(tokens[m].value in ("error", "insertError", "consentError") for m in range(j + 2, match[j + 1])):
                stop = match.get(match[j + 1] + 1) if jslex.is_punct(tokens[match[j + 1] + 1], "{") \
                    else events.statement_end(tokens, match, match[j + 1] + 1) - 1
                if stop is None or any(tokens[m].value in ("return", "throw") for m in range(match[j + 1], stop + 1)):
                    return None
                after = stop
                break
    return _js_claim_after(tokens, after, end) if after is not None else None


def _js_claim_after(tokens, a, b):
    for j in range(a, b - 2):
        if tokens[j].value == "return":
            for m in range(j, min(j + 40, b - 2)):
                if tokens[m].kind in ("name", "str") and tokens[m].value in _CLAIMS and jslex.is_punct(tokens[m + 1], ":") \
                        and tokens[m + 2].value == "true":
                    return tokens[j].line
            return None
    return None


def _js_guesses(tokens, match, start, k):
    """The line in the catch of the try that holds the lookup at tokens[k] that returns accepted: true or false."""
    opener = events.enclosing(tokens, match, k)
    while opener is not None and opener >= start:
        if jslex.is_punct(tokens[opener], "{") and tokens[opener - 1].value == "try":
            handler = match[opener] + 1
            brace = next((j for j in range(handler, min(handler + 12, len(tokens))) if jslex.is_punct(tokens[j], "{")), None)
            if tokens[handler].value != "catch" or brace is None or brace not in match:
                return None
            for j in range(brace, match[brace] - 2):
                if tokens[j].kind in ("name", "str") and jslex.is_punct(tokens[j + 1], ":") \
                        and set(events.words(tokens[j].value)) & {"accepted", "agreed", "consented"} \
                        and tokens[j + 2].value in ("true", "false"):
                    return tokens[j].line
            return None
        opener = events.enclosing(tokens, match, opener)
    return None


# Python

def _py_auto(ctx, rel, function, trigger, depth, seen):
    if id(function) in seen:
        return []
    seen.add(id(function))
    parents = events.py_parents(function)
    found = []
    for name, chain, call in events.py_call_sites([function]):
        if _py_acted(parents, function, call):
            continue
        what = _py_agreed(call)
        parts = [part for part in chain if part] + [name]
        if what and (_names_consent(*parts[-2:]) or name in _WRITE_CALLS or _records(name) and not _reads(name)):
            found.append((rel, call.lineno, "auto", what, trigger))
        elif depth < HOPS:
            for other, language, body in events.resolve(ctx, rel, name, chain, guess=False):
                if language == "py":
                    found += _py_auto(ctx, other, body, trigger, depth + 1, seen)
    return found


def _py_acted(parents, function, node):
    current = node
    while id(current) in parents and current is not function:
        parent = parents[id(current)]
        if isinstance(parent, ast.If) and current is not parent.test:
            if _py_says(parent.test, any(current is item for item in parent.body)):
                return True
        body = next((block for block in (getattr(parent, "body", None), getattr(parent, "orelse", None))
                     if isinstance(block, list) and any(current is item for item in block)), None)
        for before in body or ():
            if before is current:
                break
            if isinstance(before, ast.If) and isinstance(before.body[-1], (ast.Return, ast.Raise)) \
                    and _py_says(before.test, False):
                return True
        current = parent
    return False


def _py_says(test, holds):
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _py_says(test.operand, not holds)
    if isinstance(test, ast.BoolOp):
        return any(_py_says(value, holds) for value in test.values)
    if isinstance(test, ast.Compare):
        if not isinstance(test.ops[0], (ast.Is, ast.Eq)) or not isinstance(test.comparators[0], ast.Constant):
            return False
        return _py_says(test.left, holds if test.comparators[0].value else not holds)
    words = {word for child in ast.walk(test) if isinstance(child, (ast.Name, ast.Attribute, ast.Constant))
             for word in events.words(str(getattr(child, "id", None) or getattr(child, "attr", None)
                                          or getattr(child, "value", "")))}
    return holds and bool(words & _ACTED)


def _py_items(call):
    """(key, value) of a call's keywords and of the dicts written in its arguments."""
    pairs = [(keyword.arg, keyword.value) for keyword in call.keywords if keyword.arg]
    for argument in list(call.args) + [keyword.value for keyword in call.keywords]:
        if isinstance(argument, ast.Dict):
            pairs += [(key.value, value) for key, value in zip(argument.keys, argument.values)
                      if isinstance(key, ast.Constant) and isinstance(key.value, str)]
    return pairs


def _py_agreed(call):
    said = []
    for key, value in _py_items(call):
        if not _about_agreement(key):
            continue
        name = value.id if isinstance(value, ast.Name) else value.attr if isinstance(value, ast.Attribute) else ""
        if name and _is_version(name):
            said.append(name)
        elif isinstance(value, ast.Constant) and value.value is True:
            said.append("%s: True" % key)
        elif isinstance(value, ast.Call) and {"now", "utcnow"} & set(events.py_calls([value])):
            if set(events.words(key)) & _AGREE:
                said.append("%s: now" % key)
        elif set(events.words(key)) & (_CONSENT | _LEGAL | _AGREE) and not isinstance(value, ast.Constant):
            return ""           # what the person was shown, passed on
    return _joined(said[:3])


def _py_table(call):
    """The consent table of client.table("user_consents").insert(...), or None."""
    func = call.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Call) and isinstance(func.value.func, ast.Attribute) \
            and func.value.func.attr in ("table", "from_") and func.value.args and isinstance(func.value.args[0], ast.Constant) \
            and isinstance(func.value.args[0].value, str) and _consent_table(func.value.args[0].value):
        return func.value.args[0].value
    return None


def _py_records(ctx, rel, tree):
    found = []
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        parents = events.py_parents(function)
        for _name, _chain, call in events.py_call_sites([function]):
            table = _py_table(call)
            if table is None:
                continue
            method = call.func.attr
            written = _versions([key for key, _value in _py_items(call)])
            conflict = next((keyword.value.value for keyword in call.keywords if keyword.arg == "on_conflict"
                             and isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, str)), None)
            what = "update changes %s in place in %s" % (" and ".join(written), table) if method == "update" and written \
                else _left_out(written, conflict, table) if method == "upsert" and conflict else ""
            if what:
                found.append((rel, call.lineno, "overwritten", what, None))
            block = _py_try(parents, function, call)
            if block is None:
                continue
            if method in ("insert", "upsert", "update"):
                if not any(isinstance(node, (ast.Return, ast.Raise)) for item in block.handlers for node in ast.walk(item)):
                    line = _py_claim(function, block)
                    if line:
                        found.append((rel, line, "unsaved", "A record in %s that could not be saved is answered as saved"
                                      % table, None))
            elif method == "select":
                line = next((node.lineno for item in block.handlers for node in ast.walk(item) if isinstance(node, ast.Return)
                             and _py_answers(node.value, {"accepted", "agreed", "consented"}, (True, False))), None)
                if line:
                    found.append((rel, line, "status", "A lookup in %s that failed is answered as a yes or a no" % table, None))
    return found


def _py_try(parents, function, node):
    """The try whose body holds the node, inside the function."""
    current = node
    while id(current) in parents and current is not function:
        parent = parents[id(current)]
        if isinstance(parent, ast.Try) and any(current is item for item in parent.body):
            return parent
        current = parent
    return None


def _py_answers(value, words, values):
    return isinstance(value, ast.Dict) and any(
        isinstance(key, ast.Constant) and isinstance(key.value, str) and set(events.words(key.value)) & words
        and isinstance(answer, ast.Constant) and any(answer.value is one for one in values)
        for key, answer in zip(value.keys, value.values))


def _py_claim(function, block):
    for node in ast.walk(function):
        if isinstance(node, ast.Return) and node.lineno > block.lineno and _py_answers(node.value, _CLAIMS, (True,)):
            return node.lineno
    return None
