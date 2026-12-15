"""AUTH-004: passwords changed without the current password or a recent sign-in.

Config: Supabase lets a signed-in session change the password when neither
security_update_password_require_reauthentication nor
security_update_password_require_current_password is on, and email sign-in is on.
Supabase ends the user's other sessions on a password change by itself, so that part is
not checked.

Code: server code that sets a password with admin rights (Supabase
auth.admin.updateUserById(id, { password }), Firebase Admin updateUser(uid, { password }),
and the Python equivalents including Django's set_password), when nothing on the handler's
own path checks the current password first (lib.routedata.guarded): in the function that sets
it, before the set, or in a function of the project it calls before the set, or, when that
function is a helper, in each of its callers before the call. It must run on every path to the
set, and a failed check must stop it on every path: a condition on its result whose branch for a
failure returns, or throws where no catch swallows it, whatever else holds, or that holds the set
where only a pass reaches it; or the check throwing by itself. Which way a failure goes is read
from the condition (lib.routedata._js_value). A check in an unrelated function changes nothing; a
check whose failure is ignored (a catch that only logs, a result never read or only logged), that
stops the route on some paths only, or the wrong way round does not count; one whose condition
cannot be read, or in middleware or a dependency the analysis does not follow, leaves the finding
with lower confidence, saying so. Reset, recovery, invite and seed code is left out: a file whose
path says so, or a function named for a reset that checks the reset token before the set. A
member call on a module or object of the project (userService.updateUserById) is the project's
own function, not an admin API.
"""
import ast

from lib import events, finding, jslex, routedata, trace

CHECK_ID = "AUTH-004"
REAUTH = "security_update_password_require_reauthentication"
CURRENT = "security_update_password_require_current_password"
_EXEMPT = frozenset(("reset", "recover", "recovery", "forgot", "forgotten", "invite", "invitation", "seed", "seeds",
                     "onboard", "onboarding", "migrate", "migration", "import", "fixture", "fixtures"))
_RESET = frozenset(("reset", "recover", "recovery", "forgot", "forgotten"))
_VERIFY_VERBS = frozenset(("verify", "check", "compare", "validate", "confirm", "sign", "signin", "authenticate",
                           "reauthenticate", "matches"))
_HASHERS = frozenset(("bcrypt", "bcryptjs", "argon2", "scrypt", "pbkdf2", "passlib"))
_CHANGE_WORDS = frozenset(("change", "update", "edit", "new", "rotate"))
_PLAIN = {
    "config": dict(
        headline="Anyone using a signed-in device can change the password",
        risk="Your sign-in settings let the password be changed without the old one or a recent sign-in, so someone "
             "with a few minutes on an unlocked device can lock the owner out."),
    "code": dict(
        headline="Your app changes passwords without asking for the current one",
        risk="Your app sets a new password with full rights and never checks the old one, so whoever holds a "
             "signed-in session can take the account over."),
}
_LOOK_FOR = r"(?i)password"


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        if _exempt(rel):
            continue
        for index, line in _js_admin_sets(ctx, rel, ctx.tokens(rel)):
            if _js_reset_step(ctx, rel, index):
                continue
            guard = routedata.guarded(ctx, rel, index, _js_guard, _py_guard, _js_throws)
            if guard.verdict != routedata.ON_PATH:
                findings.append(_code_finding(ctx, spec, rel, line, guard))
                break
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None or _exempt(rel):
            continue
        for node in _py_admin_sets(tree):
            if _drf_validated(ctx, rel, tree, node) or _py_reset_step(ctx, rel, node):
                continue
            guard = routedata.guarded(ctx, rel, node, _js_guard, _py_guard, _js_throws)
            if guard.verdict != routedata.ON_PATH:
                findings.append(_code_finding(ctx, spec, rel, node.lineno, guard))
                break
    config, reason = _config(ctx, spec)
    if config is not None:
        findings.append(config)
    if findings:
        return finding.result(CHECK_ID, "failed", "", findings)
    missed = events.unparsed(ctx, _LOOK_FOR)
    if missed:
        return events.not_parsed(CHECK_ID, missed)
    if reason:
        return finding.result(CHECK_ID, "could_not_check", reason)
    return finding.result(CHECK_ID, "passed", spec["passed_note"])


def _exempt(rel):
    """True for a file whose path says reset, recovery, invite, seed, migration or fixture code."""
    return bool(_EXEMPT & set(events.words(rel)))


def _reset_named(name):
    return bool(name) and bool(_RESET & set(events.words(name)))


def _js_reset_step(ctx, rel, index):
    """True when the set sits in a function named for a password reset (resetPassword, recoverAccount) that checks
    the reset token the email carried before it: a call such as verifyToken(token, "resetPassword") or
    jwt.verify(token, secret). The token, not the old password, proves the caller owns the account."""
    tokens = ctx.tokens(rel)
    for name, span, _kind in routedata._js_enclosing(ctx, rel, index):
        if not _reset_named(name):
            continue
        for k in range(span[0], index):
            if tokens[k].kind == "name" and k + 1 < len(tokens) and jslex.is_punct(tokens[k + 1], "(") \
                    and _checks_token(tokens[k].value, tokens[k - 2].value if k > 1 and jslex.is_punct(
                        tokens[k - 1], ".", "?.") else None):
                return True
    return False


def _py_reset_step(ctx, rel, node):
    """_js_reset_step for Python: in a function named for a reset, a token check called before the set."""
    tree = ctx.py_ast(rel)
    parents = events.py_parents(tree)
    current = node
    while id(current) in parents:
        current = parents[id(current)]
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)) and _reset_named(current.name):
            for call in ast.walk(current):
                if isinstance(call, ast.Call) and (call.lineno, call.col_offset) < (node.lineno, node.col_offset):
                    func = call.func
                    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                    owner = func.value.id if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) \
                        else None
                    if _checks_token(name, owner):
                        return True
    return False


def _checks_token(name, owner):
    """True for a call that checks a reset token: a verify, validate, check or decode word with a token, code or
    reset word (verifyToken, verify_password_reset_token, validateResetCode), Supabase's verifyOtp, or a token
    library's verify or decode (jwt.verify, jwt.decode)."""
    found = set(events.words(name))
    if name in ("verifyOtp", "verify_otp") or (owner in ("jwt", "jose", "jsonwebtoken") and name in ("verify", "decode")):
        return True
    return bool(found & {"verify", "validate", "check", "decode", "consume"}) \
        and bool(found & {"token", "code", "otp", "reset"})


_DRF_SAVES = ("save", "create", "update")


def _last_name(node):
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _drf_required(owner):
    """The fields a serializer class declares as required: `name = serializers.CharField(...)` without
    required=False, a default or read_only=True. DRF skips the validate_<name> of a field left out of the input
    when it is not required."""
    names = set()
    for statement in owner.body:
        if not (isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call)
                and _last_name(statement.value.func).endswith("Field")):
            continue
        optional = any(keyword.arg == "default" or (
            keyword.arg in ("required", "read_only") and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is (keyword.arg == "read_only")) for keyword in statement.value.keywords)
        if not optional:
            names.update(target.id for target in statement.targets if isinstance(target, ast.Name))
    return names


def _drf_validated(ctx, rel, tree, node):
    """True when the password set sits in a Django REST Framework serializer (a class whose base is named
    ...Serializer) that checks the current password in a validator raising when the check fails: the object-level
    validate(), or validate_<field> for a field the serializer requires. The set must come after validation: in
    save(), create() or update(), or reading validated_data. DRF runs the validators in is_valid(), which must
    succeed before save() or validated_data can be used (its documentation, Serializers: Validation)."""
    parents = events.py_parents(tree)
    function = parents.get(id(node))
    while function is not None and not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
        function = parents.get(id(function))
    owner = parents.get(id(function)) if function is not None else None
    if not isinstance(owner, ast.ClassDef) or not any(_last_name(base).endswith("Serializer") for base in owner.bases):
        return False
    if function.name not in _DRF_SAVES and not any(
            _last_name(item) == "validated_data" for item in ast.walk(function)
            if isinstance(item, (ast.Name, ast.Attribute))):
        return False
    required = _drf_required(owner)
    for method in owner.body:
        if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if method.name != "validate" and not (method.name.startswith("validate_")
                                              and method.name[len("validate_"):] in required):
            continue
        found = routedata._py_guard_in(ctx, rel, method, None, _py_guard, lambda _call: False, 0, set(), False)
        if found.verdict == routedata.ON_PATH:      # in a function called first, only a raise stops what follows
            return True
    return False


def _uses_supabase(ctx):
    if any(rel.startswith("supabase/") for rel in ctx.files):
        return True
    return any(token.kind == "str" and token.value.startswith("@supabase/")
               for rel in events.js_files(ctx) for token in ctx.tokens(rel))


def _config(ctx, spec):
    """(finding or None, could-not-check reason or "")."""
    snapshot = ctx.snapshot("supabase")
    if snapshot is None:
        return None, ("No Supabase snapshot was collected, so the password-change settings were not read."
                      if _uses_supabase(ctx) else "")
    auth = (snapshot.get("items") or {}).get("auth") or {}
    if REAUTH not in auth and CURRENT not in auth:
        return None, "The Supabase snapshot does not record the password-change settings."
    if auth.get("external_email_enabled") is False or auth.get(REAUTH) is True or auth.get(CURRENT) is True:
        return None, ""
    snippet = "%s: %s\n%s: %s\nexternal_email_enabled: %s" % (
        REAUTH, _text(auth.get(REAUTH)), CURRENT, _text(auth.get(CURRENT)), _text(auth.get("external_email_enabled")))
    location = finding.location("config", "supabase: auth." + REAUTH, 1, snippet, 1)
    return finding.make_finding(
        spec, [location], "config", key="config",
        actually="Supabase lets a signed-in session change the password without the current password or a recent "
                 "sign-in: both %s and %s are off." % (REAUTH, CURRENT),
        trace_steps=[trace.step("setting", "Neither a recent sign-in nor the current password is required", location),
                     trace.step("impact", "Someone with brief access to a signed-in device sets a new password and "
                                          "locks the owner out")],
        **_PLAIN["config"]), ""


def _text(value):
    return "not recorded" if value is None else ("true" if value is True else "false" if value is False else str(value))


def guard_note(ctx, guard, what):
    """(a sentence on the guard the route lacks, the guard's location or None, whether the finding's confidence drops):
    a check whose failure is ignored, stops the route on some paths only, or stops it the wrong way round; one whose
    outcomes could not be told apart; one in code the route never reaches; or one in middleware the analysis does not
    follow. Only the last two kinds lower the confidence; the check never passes because of them."""
    if guard.verdict == routedata.IGNORED:
        rel, line = guard.place
        if guard.why == routedata.SOME_PATHS:
            return ("A %s at %s line %d runs on some paths only: it sits under a condition the rest of the route "
                    "does not need (a secret or header that may be missing), and the other paths go on without it, "
                    "so it does not count." % (what, rel, line), ctx.location(rel, line), False)
        if guard.why == routedata.PARTIAL:
            return ("A %s at %s line %d is on its path, but a failed check stops the route on some paths only (a "
                    "return or throw under a further condition), so it does not count." % (what, rel, line),
                    ctx.location(rel, line), False)
        if guard.why == routedata.INVERTED:
            return ("A %s at %s line %d is on its path, but the route stops when the check passes and goes on when "
                    "it fails, so it does not count." % (what, rel, line), ctx.location(rel, line), False)
        if guard.why == routedata.UNCLEAR:
            return ("A %s at %s line %d is on its path, but whether a failed check stops the route could not be "
                    "told from the condition on its result: read it to confirm." % (what, rel, line),
                    ctx.location(rel, line), True)
        return ("A %s at %s line %d is on its path, but its failure is ignored (an empty catch, or a result never "
                "read), so it does not count." % (what, rel, line), ctx.location(rel, line), False)
    if guard.elsewhere:
        rel, line, how = guard.elsewhere
        if how == "middleware":
            return ("A %s at %s line %d sits in middleware or a dependency the analysis does not follow, so whether "
                    "it runs first could not be shown: read it to confirm." % (what, rel, line),
                    ctx.location(rel, line), True)
        return ("The %s at %s line %d is in code this route never reaches, which changes nothing." % (what, rel, line),
                ctx.location(rel, line), False)
    return "", None, False


def lower(confidence):
    return {"high": "medium", "medium": "low"}.get(confidence, "low")


def _code_finding(ctx, spec, rel, line, guard):
    here = ctx.location(rel, line)
    note, where, unsure = guard_note(ctx, guard, "check of the current password")
    return finding.make_finding(
        spec, [here], "code", key="admin:%d" % line,
        actually=("%s sets a new password with admin rights without checking the current password first. %s"
                  % (rel, note)).strip(),
        confidence=lower(spec["confidence"]) if unsure else spec["confidence"],
        trace_steps=[trace.step("flaw", "The password is set with admin rights, which skips every check", here),
                     trace.step("missing", "Nothing on this route's path checks the current password first", where,
                                searched=["signInWithPassword", "check_password", "verifyPassword", "bcrypt.compare"],
                                mentions=[]),
                     trace.step("impact", "Whoever holds a signed-in session can take the account over")],
        **_PLAIN["code"])


def _js_admin_sets(ctx, rel, tokens):
    """(token index, line) of updateUserById(id, { password }) or updateUser(uid, { password }) member calls made on
    an SDK (Supabase's auth.admin, Firebase Admin's auth()), not on a module or object of the project, whose
    function of that name is the project's own code (a Mongoose service's updateUserById) and is read where it sets a
    password, if it does."""
    lines = []
    for i in range(1, len(tokens) - 1):
        token = tokens[i]
        if token.kind != "name" or token.value not in ("updateUserById", "updateUser") \
                or not jslex.is_punct(tokens[i - 1], ".", "?.") or not jslex.is_punct(tokens[i + 1], "("):
            continue
        args = jslex.split_args(tokens, i + 1)
        if len(args) < 2:
            continue
        start, end = args[1]
        if any(t.kind in ("name", "str") and t.value == "password" and k + 1 < len(tokens)
               and (jslex.is_punct(tokens[k + 1], ":", ",", "}"))
               for k, t in enumerate(tokens[start:end], start=start)):
            chain = next((chain for name, chain, k in events.js_call_sites(tokens, i, i + 2) if k == i), ())
            if events.resolve(ctx, rel, token.value, chain, i, guess=False):
                continue        # the project's own function: userService.updateUserById(id, { password })
            lines.append((i, token.line))
    return lines


def _js_throws(tokens, i):
    """True for a check that throws by itself when it fails: Firebase's reauthenticate and
    reauthenticateWithCredential. The others answer with a result the code must test."""
    return tokens[i].value in ("reauthenticate", "reauthenticateWithCredential")


def _js_guard(tokens, i):
    """True for a call (its name at tokens[i]) that checks the current password: signInWithPassword, verifyPassword,
    reauthenticate, or a hash compare (bcrypt.compare, argon2.verify)."""
    token = tokens[i]
    found = set(events.words(token.value))
    if "password" in found and found & _VERIFY_VERBS:
        return True
    if token.value in ("reauthenticate", "reauthenticateWithCredential"):
        return True
    return bool(found & {"compare", "verify"} and i > 1 and jslex.is_punct(tokens[i - 1], ".")
                and tokens[i - 2].value.lower() in _HASHERS)


def _password_change(parents, node):
    """True when node sits in a function or class named for changing a password (change_password, ChangePasswordView)."""
    current = node
    while id(current) in parents:
        current = parents[id(current)]
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            found = set(events.words(current.name))
            if "password" in found and found & _CHANGE_WORDS:
                return True
    return False


def _password_dict(node):
    return isinstance(node, ast.Dict) and any(
        isinstance(key, ast.Constant) and key.value == "password" for key in node.keys)


def _py_admin_sets(tree):
    """The calls that set a password with admin rights, in line order. A sign-up's set_password and the user's own
    `update_user({"password": ...})` session call are not admin password changes."""
    parents = events.py_parents(tree)
    lines = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        name = node.func.attr
        if name == "set_password":
            if _password_change(parents, node):
                lines.append(node)
        elif name == "update_user_by_id":
            if any(kw.arg == "password" for kw in node.keywords) or any(_password_dict(arg) for arg in node.args):
                lines.append(node)
        elif name == "update_user" and node.args and not isinstance(node.args[0], ast.Dict):
            if any(kw.arg == "password" for kw in node.keywords) or any(_password_dict(arg) for arg in node.args[1:]):
                lines.append(node)
    return sorted(lines, key=lambda node: (node.lineno, node.col_offset))


def _py_guard(node):
    """True for a call that checks the current password: check_password, authenticate, sign_in_with_password,
    verify_password, or a hash compare (bcrypt.checkpw, argon2's verify)."""
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    found = set(events.words(name))
    if name in ("check_password", "authenticate", "sign_in_with_password", "checkpw", "verify_password"):
        return True
    if "password" in found and found & _VERIFY_VERBS:
        return True
    return bool(isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                and func.value.id.lower() in _HASHERS and found & {"verify", "checkpw", "compare"})

