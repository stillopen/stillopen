"""AUTH-013: a failed session ends the person's sessions on every device.

supabase-js signs out with the global scope unless told otherwise: auth.signOut() revokes every session of the account,
on every device and browser (as do the Swift, Python and C# clients). Reported, low: a call with no scope, or with
scope "global", that the code makes on its own when a session goes wrong, so one stale tab or a refresh token used twice
signs the person out everywhere:

- in an auth listener (onAuthStateChange);
- in a catch, a .catch() or an `if (error)` after the code asked for the session (getSession, getUser, refreshSession,
  setSession), or under a test that names an expired or invalid session or refresh token, its error codes
  (refresh_token_not_found, refresh_token_already_used, session_not_found), or a 401 answer.

A sign-out the person asks for (a button, a sign-out route or action) is not a finding: the check passes and its note
names those places, since ending every session there is a choice to make on purpose. Sign-outs after a password change,
an account deletion or a ban, or named for every device, are left out: global is right there.
"""
import re

from lib import events, finding, jslex, trace

CHECK_ID = "AUTH-013"
_ASKS = frozenset(("getSession", "getUser", "refreshSession", "setSession", "exchangeCodeForSession", "getClaims"))
_GONE = re.compile(r"refresh_token|refresh\s*token|refreshtoken|session_not_found|session_expired|AuthSessionMissing|"
                   r"isAuthApiError|isAuthSessionMissingError|isAuthRetryableFetchError|\b401\b|expired|invalid", re.I)
_MEANT = frozenset(("password", "delete", "deletion", "deleted", "remove", "ban", "banned", "everywhere", "all", "devices",
                    "others", "reset", "revoke", "security", "compromised", "disable", "deactivate", "close"))
_SHOWN = 6


def run(ctx, spec):
    findings, chosen = [], []
    for rel in events.js_files(ctx):
        if ".signOut" not in ctx.read(rel):
            continue
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
        for k in range(2, len(tokens) - 2):
            if tokens[k].value != "signOut" or not jslex.is_punct(tokens[k - 1], ".", "?.") or tokens[k - 2].value != "auth" \
                    or not jslex.is_punct(tokens[k + 1], "(") or k + 1 not in match:
                continue
            scope = _scope(tokens, k + 1, match[k + 1])
            if scope not in (None, "global"):
                continue
            names = _names(tokens, [span for _name, span, _kind in _around(ctx, rel, k)]) \
                + [name for name, _span, _kind in _around(ctx, rel, k) if name]
            if any(set(events.words(name)) & _MEANT for name in names):
                continue
            why = _automatic(tokens, match, k)
            if why:
                findings.append(_finding(ctx, spec, rel, tokens[k].line, why, scope))
            elif scope is None:
                chosen.append(ctx.location(rel, tokens[k].line))
    if findings:
        return finding.from_findings(CHECK_ID, findings, spec["passed_note"])
    if chosen:
        shown = ", ".join("%s:%d" % (place["path"], place["line"]) for place in chosen[:_SHOWN])
        more = " and %d more" % (len(chosen) - _SHOWN) if len(chosen) > _SHOWN else ""
        return finding.result(CHECK_ID, "passed", "Signing out ends the person's sessions on every device in %s%s. If that "
                                                  "is not meant, pass { scope: 'local' } there." % (shown, more))
    return finding.result(CHECK_ID, "passed", spec["passed_note"])


def _around(ctx, rel, k):
    from lib import routedata
    return routedata._js_enclosing(ctx, rel, k)


def _names(tokens, spans):
    """The names functions written in place are given: the key of `deleteAccount: async () => {...}`, the name of
    `const remove = async () => {...}`, or the hook's callback `const signOutEverywhere = useCallback(...)`."""
    found = []
    for start, _end in spans:
        for j in range(start - 1, max(0, start - 30), -1):
            if tokens[j].kind == "name" and jslex.is_punct(tokens[j + 1], ":", "="):
                found.append(tokens[j].value)
                break
            if jslex.is_punct(tokens[j], ";", "}") and j < start - 1:
                break
    return found


def _scope(tokens, a, b):
    """The scope a call passes: "global", "local", "others", None when none, or "?" when it is worked out."""
    for k in range(a + 1, b):
        if tokens[k].value == "scope" and jslex.is_punct(tokens[k + 1], ":"):
            return tokens[k + 2].value if tokens[k + 2].kind == "str" else "?"
        if tokens[k].value == "scope" and jslex.is_punct(tokens[k + 1], ",", "}"):
            return "?"
    return None if b == a + 1 or all(tokens[j].kind == "punct" for j in range(a + 1, b)) else "?"


def _automatic(tokens, match, k):
    """Why a sign-out runs on its own when a session goes wrong, or None."""
    start = k - 2
    while start >= 2 and jslex.is_punct(tokens[start - 1], ".", "?."):
        start -= 2
    before = start - 1 - (tokens[start - 1].value == "await")
    if before > 0 and jslex.is_punct(tokens[before], ")") and match.get(before) is not None \
            and tokens[match[before] - 1].value == "if":
        test = " ".join(item.value for item in tokens[match[before] + 1:before])
        if _GONE.search(test):
            return "It runs when the session is expired or invalid"
    j = k
    while True:
        j = events.enclosing(tokens, match, j)
        if j is None:
            return None
        head = tokens[j - 1] if j else None
        if jslex.is_punct(tokens[j], "(") and head is not None and head.value == "onAuthStateChange":
            return "It runs in the auth listener, on an event of this tab's session"
        if jslex.is_punct(tokens[j], "(") and head is not None and head.value == "catch":
            if _asked_before(tokens, match, j):
                return "It runs when asking for the session failed"
        if jslex.is_punct(tokens[j], "{") and j >= 1:
            before = tokens[j - 1]
            if before.value == "catch" or jslex.is_punct(before, ")") and match.get(j - 1) is not None \
                    and tokens[match[j - 1] - 1].value == "catch":
                if _asked_before(tokens, match, j):
                    return "It runs when asking for the session failed"
            if jslex.is_punct(before, ")") and match.get(j - 1) is not None and tokens[match[j - 1] - 1].value == "if":
                test = " ".join(item.value for item in tokens[match[j - 1] + 1:j - 1])
                if _GONE.search(test):
                    return "It runs when the session is expired or invalid"
                if re.search(r"\berror\b", test) and _asked_before(tokens, match, j):
                    return "It runs when asking for the session failed"
        if jslex.is_punct(tokens[j], "(") and head is not None and head.value == "if":
            continue


def _asked_before(tokens, match, at):
    """True when the function around tokens[at] asks for the session before it."""
    start = max(0, at - 400)
    return any(tokens[i].value in _ASKS and jslex.is_punct(tokens[i + 1], "(") for i in range(start, at))


def _finding(ctx, spec, rel, line, why, scope):
    here = ctx.location(rel, line)
    steps = [trace.step("entry", why, here),
             trace.step("flaw", "auth.signOut() %s, which revokes every session of the account" % (
                 "is told global" if scope == "global" else "has no scope, so it is global"), here),
             trace.step("impact", "One tab with a stale session signs the person out on every device")]
    return finding.make_finding(spec, [here], "code", key="global", trace_steps=steps,
                                actually="%s signs the person out on every device %s." % (rel, why[len("It runs "):]))
