"""AB-001: sign-in, sign-up, password reset and one-time code routes with no rate limit.

A route the app serves itself (Next.js, FastAPI or Express) is an auth route when it
calls a sign-in, sign-up, password reset or one-time code function (Supabase, Firebase,
password hash checks such as bcrypt's compare and argon2's verify, a function named for
sending a sign-in or reset email such as sendVerificationEmail) directly or one step into
the functions it calls, each call followed to the function it is bound to
(lib.events.resolve: the file's own, else the one it imports, never another file's of the
same name). A POST or PUT route (or a pages-router route, which takes any method) also
counts when its last path segment says so (login, signup, forgot-password,
password-recovery, verify-otp) and it reads an email, username, password or code; a
sign-up path is a sign-up route, and the second step of a reset (a token and a new
password, nothing made or sent) is none. It is reported when no rate limit covers it
(lib.handlers.limited); a limiter that counts only failed requests
(skipSuccessfulRequests) does not cover a route that sends an email or makes an account.

Left alone: callback, webhook, cron and OAuth paths; Supabase's email confirmation route,
whose verifyOtp takes an unguessable token_hash; sign-in the browser sends straight to
Supabase or Firebase, which has no app route; and Next.js server actions, which are not
read here.
"""
import ast
import re
import weakref

from lib import events, finding, handlers, jslex, trace

CHECK_ID = "AB-001"
_CACHE = weakref.WeakKeyDictionary()
PASSWORD_CALLS = frozenset(("signInWithPassword", "sign_in_with_password", "signInWithEmailAndPassword",
                            "checkpw", "compareSync", "verify_password", "check_password", "checkPassword",
                            "verifyPassword", "comparePassword", "compare_password"))
EMAIL_CALLS = frozenset(("signUp", "sign_up", "resetPasswordForEmail", "reset_password_for_email",
                         "reset_password_email", "signInWithOtp", "sign_in_with_otp", "createUserWithEmailAndPassword",
                         "sendPasswordResetEmail", "sendSignInLinkToEmail", "generateLink", "generate_link",
                         "resend", "send_magic_link", "sendMagicLink"))
CODE_CALLS = frozenset(("verifyOtp", "verify_otp", "verifyTotp", "verify_totp", "verifyCode", "verify_code",
                        "challengeAndVerify", "challenge_and_verify"))
_HASH_MODULES = {"bcrypt": "compare", "bcryptjs": "compare", "argon2": "verify", "@node-rs/argon2": "verify",
                 "@node-rs/bcrypt": "compare"}
_PATH_WORDS = {
    "password": ("login", "log-in", "signin", "sign-in", "sign_in", "authenticate"),
    "email": ("signup", "sign-up", "sign_up", "register", "forgot", "forgot-password", "reset-password",
              "password-reset", "magic-link", "magiclink", "send-otp", "send-code", "recover", "recovery",
              "password-recovery", "recover-password", "forgot_password", "reset_password", "password_recovery"),
    "code": ("otp", "verify-otp", "verify-code", "totp", "verify-2fa", "verify-mfa"),
}
_BODY_WORDS = {
    "password": frozenset(("password", "passcode", "passwd", "pwd", "credentials")),
    "email": frozenset(("email", "phone", "username")),
    "code": frozenset(("code", "otp", "totp", "token", "pin")),
}
_SKIP = re.compile(r"(?i)webhook|callback|cron|oauth")
# Words that, with send and email, name a function that sends a sign-in, sign-up or reset email.
_AUTH_EMAILS = frozenset(("verification", "verify", "reset", "password", "magic", "login", "signin", "lockout",
                          "unlock", "confirm", "confirmation", "otp", "code"))
_SIGN_UP = frozenset(("signup", "sign-up", "sign_up", "register"))
# Kinds whose abuse is a request that works (an email sent, an account made): a limiter that counts only failed
# requests does not limit them.
SUCCEEDS = frozenset(("email", "signup"))
# Path words for either step of a password reset: the first sends the email, the second takes its token.
_RESET_STEP = frozenset(("reset-password", "password-reset", "reset_password"))
_RESET_TOKENS = frozenset(("token", "tokens"))
_SENDS = frozenset(("generate", "random", "send", "sends", "mail", "mailer", "otp"))
_PLAIN = {
    "password": dict(
        headline="Anyone can guess passwords on your sign-in route as fast as they like",
        risk="Your sign-in route has no limit on attempts, so a script can try thousands of passwords against "
             "your users' accounts."),
    "email": dict(
        headline="Anyone can make your app send sign-up, sign-in or reset emails nonstop",
        risk="Your sign-up, password reset or sign-in link route has no limit, so a script can use up your email "
             "quota and your sign-in provider's limits, and real users stop getting their emails."),
    "code": dict(
        headline="Anyone can guess one-time codes on your app as fast as they like",
        risk="Your code check has no limit on attempts, so a script can try every code until one works."),
    "signup": dict(
        headline="Anyone can create accounts on your app as fast as they like",
        risk="Your sign-up route has no limit, so a script can create fake accounts nonstop, and an answer that says "
             "an address is taken tells it which emails already have one."),
}
_IMPACT = {
    "password": "A script tries leaked passwords against your users' accounts as fast as your server answers",
    "email": "A script calls it nonstop, using up your email quota and the sign-in provider's limits, which count "
             "your server's address for every user, so real users stop getting their emails",
    "code": "A script tries every six-digit code, which takes minutes without a limit",
    "signup": "A script creates fake accounts in a loop, and learns which addresses already have one",
}


def run(ctx, spec):
    findings = []
    limits = handlers.global_limits(ctx)
    for handler in handlers.handlers(ctx):
        if _SKIP.search(handler.path):
            continue
        kind, evidence, helper = _auth_kind(ctx, None, handler)
        if kind is None or handlers.limited(ctx, handler, limits, successes=kind in SUCCEEDS):
            continue
        here = ctx.location(handler.file, handler.line)
        steps = [trace.step("entry", "%s %s %s" % (handler.method, handler.path, evidence), here)]
        if helper is not None:
            steps.append(trace.step("flaw", "%s is called here" % helper[0], ctx.location(helper[1], helper[2])))
        steps += [trace.step("missing", "No rate limit covers this route",
                             searched=["a limiter decorator or dependency", "rate-limit middleware",
                                       "a limiter call in the handler or one step into it"]),
                  trace.step("impact", _IMPACT[kind])]
        findings.append(finding.make_finding(
            spec, [here], "code", key="%s:%s" % (handler.method, handler.path),
            actually="%s %s (%s) %s and no rate limit covers it." % (handler.method, handler.path, handler.file,
                                                                     evidence),
            trace_steps=steps, **_PLAIN[kind]))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


# Calls

def _js_hash_names(tokens):
    """{local name: hash check method} for bcrypt and argon2 imports; "=name" for an imported function."""
    found = {}
    for module, method in _HASH_MODULES.items():
        for local, imported in jslex.imports_from(tokens, module).items():
            found[local] = method if imported in ("default", "*") else ("=" + imported)
    return found


def _js_calls(ctx, rel, start, end):
    """(name, kind or None, line, receiver chain, index) for calls in tokens[start:end] of rel."""
    tokens = ctx.tokens(rel)
    store = _CACHE.setdefault(ctx, {})
    if rel not in store:
        store[rel] = _js_hash_names(tokens)
    hashes = store[rel]
    found = []
    for name, chain, k in events.js_call_sites(tokens, start, end):
        owner = chain[-1] if chain else None
        found.append((name, _call_kind(name, owner, hashes), tokens[k].line, chain, k))
    return found


def _py_calls(node):
    """(name, kind or None, line, receiver chain, None) for calls in a Python function."""
    found = []
    for name, chain, call in events.py_call_sites([node]):
        owner = chain[-1] if chain else None
        found.append((name, _call_kind(name, owner, {}), call.lineno, chain, None))
    return found


def _calls(ctx, rel, language, body):
    return _py_calls(body) if language == "py" else _js_calls(ctx, rel, *body)


def _callees(ctx, rel, direct):
    """[(name, [(file, language, body)])] for the calls a route makes, each resolved where it is made
    (events.resolve), never by its name alone across the project."""
    return [(name, events.resolve(ctx, rel, name, chain, at)) for name, _kind, _line, chain, at in direct]


def _call_kind(name, owner, hashes):
    if name in PASSWORD_CALLS:
        return "password"
    if name in CODE_CALLS or (name == "verify" and owner == "mfa"):
        return "code"
    if name in EMAIL_CALLS or _sends_auth_email(name):
        return "email"
    if owner is not None and hashes.get(owner) in ("compare", "verify") and name in (hashes[owner],
                                                                                     hashes[owner] + "Sync"):
        return "password"
    if owner is None and hashes.get(name) in ("=compare", "=verify"):
        return "password"
    return None


def _sends_auth_email(name):
    """True for a function named for sending a sign-in, sign-up or reset email: sendVerificationEmail,
    send_reset_password_email, sendLockoutEmail, resendConfirmationEmail."""
    found = set(events.words(name))
    return bool(found & {"send", "resend"}) and bool(found & {"email", "mail"}) and bool(found & _AUTH_EMAILS)


def _token_hash(ctx, rel, body, language):
    """True when the code mentions token_hash: Supabase's email confirmation, not a guessable code."""
    if language == "py":
        return any(isinstance(n, ast.keyword) and n.arg == "token_hash" or isinstance(n, ast.Constant)
                   and n.value == "token_hash" or isinstance(n, ast.Name) and n.id == "token_hash"
                   for n in ast.walk(body))
    return any(t.value in ("token_hash", "tokenHash") for t in ctx.tokens(rel)[body[0]:body[1]])


def _auth_kind(ctx, defs, handler):
    """(kind, evidence text, helper or None) for an auth route, else (None, None, None).

    helper is (name, file, line) when the auth call is one step into a function the route calls. defs is unused: a
    call is resolved where it is made (events.resolve), so two files' functions of one name stay apart.
    """
    direct = _calls(ctx, handler.source, handler.language, handler.body)
    callees = _callees(ctx, handler.source, direct)
    found = [(name, kind, None) for name, kind, _line, _chain, _at in direct if kind]
    for name, bodies in callees:
        for other, language, body in bodies:
            for inner_name, kind, inner_line, _chain, _at in _calls(ctx, other, language, body):
                if kind and not (kind == "code" and _token_hash(ctx, other, body, language)):
                    found.append((inner_name, kind, (name, other, inner_line)))
    found = [hit for hit in found if not (hit[1] == "code" and hit[2] is None
                                          and _token_hash(ctx, handler.source, handler.body, handler.language))]
    for wanted in ("password", "code", "email"):
        for name, kind, helper in found:
            if kind == wanted:
                if helper is None:
                    return kind, "calls %s" % name, None
                return kind, "calls %s(), which calls %s" % (helper[0], name), (helper[0] + "()", helper[1], helper[2])
    return _path_kind(ctx, handler, callees)


def _path_kind(ctx, handler, callees):
    if handler.method not in ("POST", "PUT", "ANY", "ALL"):
        return None, None, None
    parts = [part for part in handler.path.lower().split("/") if part and not part.startswith(("[", "{", ":"))]
    last = parts[-1] if parts else ""
    words = _body_words(ctx, handler, callees)
    for kind in ("password", "code", "email"):
        if last in _PATH_WORDS[kind] and words & _BODY_WORDS[kind]:
            if kind == "email" and last in _RESET_STEP and _sets_new_password(words):
                continue
            if kind == "email" and last in _SIGN_UP:
                return "signup", "is a sign-up route", None
            label = {"password": "sign-in", "code": "one-time code", "email": "reset or code-sending"}[kind]
            return kind, "is a %s route" % label, None
    return None, None, None


def _sets_new_password(words):
    """True for the second step of a password reset: the route takes the token the reset email carried and a new
    password, and neither makes a token nor sends anything (no word such as generate, random, send or mail)."""
    return "password" in words and bool(words & _RESET_TOKENS) and not words & _SENDS


def _body_words(ctx, handler, callees):
    """The words of the names and strings in the route and one step into the functions it calls."""
    bodies = [(handler.source, handler.language, handler.body)]
    for _name, found in callees:
        bodies.extend(found)
    words = set()
    for rel, language, body in bodies:
        if language == "py":
            for node in ast.walk(body):
                text = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else \
                    node.arg if isinstance(node, (ast.arg, ast.keyword)) and node.arg else \
                    node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""
                words.update(events.words(text))
        else:
            for token in ctx.tokens(rel)[body[0]:body[1]]:
                if token.kind in ("name", "str"):
                    words.update(events.words(token.value))
    if handler.language == "py":
        for arg in handler.body.args.args + handler.body.args.kwonlyargs:
            words.update(events.words(arg.arg))
            for node in ast.walk(arg.annotation) if arg.annotation is not None else ():
                if isinstance(node, ast.Name):
                    words.update(events.words(node.id))
    return words
