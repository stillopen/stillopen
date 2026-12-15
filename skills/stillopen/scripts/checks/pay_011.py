"""PAY-011: account deletion that leaves the user's Stripe subscription billing.

A file deletes an account when it calls deleteUser or delete_user (Supabase, Firebase and
the like) or a database function so named (`supabase.rpc("delete_user")`), or deletes a
user or account record: `prisma.user.delete`, Drizzle's `db.delete(users)`, Django's
`request.user.delete()`, `current_user.delete()`, SQLAlchemy's `db.delete(current_user)`.
An Auth.js or Better Auth account is a sign-in method linked to the user, not the user, so
deleting one (unlinking a provider) does not count: an Account model of prisma/schema.prisma
with a provider field, or a delete keyed by provider. It passes when the file, or a file
defining a function it calls, cancels the Stripe subscription or deletes the Stripe customer.
"""
import ast
import re

from lib import events, finding, jslex, trace

CHECK_ID = "PAY-011"
_DELETE = ("deleteUser", "delete_user")
_RECORDS = ("user", "users", "account", "accounts")
_JS_CANCEL = (("subscriptions", "cancel"), ("subscriptions", "del"), ("subscriptions", "update"),
              ("customers", "del"))
_PY_CANCEL = {("Subscription", "delete"), ("Subscription", "cancel"), ("Subscription", "modify"),
              ("Customer", "delete"), ("subscriptions", "cancel"), ("subscriptions", "update"),
              ("subscriptions", "delete"), ("customers", "delete")}
_SEARCHED = ["stripe.subscriptions.cancel", "stripe.subscriptions.update", "stripe.customers.del",
             "stripe.Subscription.delete"]
_LOOK_FOR = r"delete_user|deleteUser|\.delete\("
_ACCOUNTS = ("account", "accounts")
_PRISMA_MODEL = re.compile(r"^\s*model\s+(\w+)\s*\{(.*?)^\s*\}", re.S | re.M)
_PROVIDER_WORDS = frozenset(("provider", "oauth", "social", "linked"))


def _names_user(name):
    """True for a name that holds the user's own record: current_user, dbUser, account (not user_session, oauth_account,
    or a collection such as activeUsers)."""
    found = events.words(name)
    return bool(found) and found[-1] in ("user", "account") and not _PROVIDER_WORDS & set(found)


def _deletes_user_rpc(value):
    """True for a database function's name that says it deletes the user: delete_user, delete_my_account."""
    found = set(events.words(value))
    return bool(found & {"delete", "remove"}) and bool(found & {"user", "account", "me"})


def _sign_in_accounts(ctx):
    """True when prisma/schema.prisma's Account model is the sign-in method table of Auth.js or Better Auth: it has a
    provider field (provider, providerAccountId, providerId)."""
    for rel in ctx.files:
        if rel.endswith("schema.prisma") and not events.is_test(rel):
            for model in _PRISMA_MODEL.finditer(ctx.read(rel)):
                if model.group(1).lower() in _ACCOUNTS and any(
                        "provider" in events.words(line.split()[0]) for line in model.group(2).splitlines()
                        if line.split() and not line.strip().startswith(("//", "@@"))):
                    return True
    return False


def run(ctx, spec):
    defs = events.definitions(ctx)
    cancels = {}
    findings = []
    sign_in = _sign_in_accounts(ctx)
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        deletes = _js_deletes(tokens, sign_in)
        if deletes and not _reaches_cancel(ctx, defs, cancels, rel, events.js_calls(tokens)):
            findings.append(_finding(ctx, spec, rel, deletes[0], trace.js_code_text))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        deletes = _py_deletes(tree)
        if deletes and not _reaches_cancel(ctx, defs, cancels, rel, events.py_calls([tree])):
            findings.append(_finding(ctx, spec, rel, deletes[0], trace.python_code_text))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _js_deletes(tokens, sign_in=False):
    """Lines that delete an account: calls only, never declarations such as `deleteUser(id: string): Promise<void>`.
    A record's delete counts on user or account (prisma.user.delete, db.delete(users), currentUser.delete()), but not
    on an account that is a sign-in method (sign_in, or a delete keyed by provider: unlinking Google)."""
    match = events.pairs(tokens)
    lines = []
    for i in range(len(tokens) - 1):
        token = tokens[i]
        if token.kind != "name" or not jslex.is_punct(tokens[i + 1], "("):
            continue
        before = tokens[i - 1] if i else None
        member = jslex.is_punct(before, ".", "?.")
        close = match.get(i + 1)
        if token.value in _DELETE:
            if before is not None and before.kind == "name" and before.value == "function":
                continue
            after = tokens[close + 1] if close is not None and close + 1 < len(tokens) else None
            if not member and jslex.is_punct(after, "{", ":"):
                continue
            lines.append(token.line)
        elif token.value == "rpc" and member and i + 2 < len(tokens) and tokens[i + 2].kind == "str" \
                and _deletes_user_rpc(tokens[i + 2].value):
            lines.append(token.line)
        elif token.value == "delete" and member and i > 1 and close is not None:
            owner = tokens[i - 2]
            args = jslex.split_args(tokens, i + 1)
            table = tokens[args[0][0]] if len(args) == 1 and args[0][1] - args[0][0] == 1 else None
            drizzle = owner.value in ("db", "tx", "trx", "database") or close + 3 < len(tokens) \
                and jslex.is_punct(tokens[close + 1], ".") and tokens[close + 2].value == "where"
            record = owner.value if owner.kind == "name" and (owner.value in _RECORDS or _names_user(owner.value)) \
                else table.value if drizzle and table is not None and table.kind == "name" \
                and table.value in _RECORDS else None
            if record is None:
                continue
            if record.lower() in _ACCOUNTS and (sign_in or _keyed_by_provider(tokens, match, i + 1)):
                continue
            lines.append(token.line)
    return lines


def _keyed_by_provider(tokens, match, paren):
    """True when the delete call at tokens[paren], with what is chained after it (Drizzle's .where), names a provider:
    provider_providerAccountId, providerAccountId, accounts.provider."""
    end = match.get(paren, paren)
    while end + 2 < len(tokens) and jslex.is_punct(tokens[end + 1], ".", "?.") and jslex.is_punct(tokens[end + 3], "(") \
            and (end + 3) in match:
        end = match[end + 3]
    return any(token.kind == "name" and "provider" in events.words(token.value) for token in tokens[paren:end + 1])


def _py_deletes(tree):
    lines = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in _DELETE:
            lines.append(node.lineno)
        elif isinstance(func, ast.Attribute):
            owner = func.value
            owner_name = owner.attr if isinstance(owner, ast.Attribute) else getattr(owner, "id", "")
            if func.attr in _DELETE or (func.attr == "delete" and (owner_name in _RECORDS or _names_user(owner_name))):
                lines.append(node.lineno)
            elif func.attr == "delete" and len(node.args) == 1 and _names_user(_py_name(node.args[0])):
                lines.append(node.lineno)       # SQLAlchemy: await db.delete(current_user)
            elif func.attr == "rpc" and node.args and isinstance(node.args[0], ast.Constant) \
                    and isinstance(node.args[0].value, str) and _deletes_user_rpc(node.args[0].value):
                lines.append(node.lineno)
    return sorted(lines)


def _py_name(node):
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _reaches_cancel(ctx, defs, cancels, rel, calls):
    files = {rel}
    for name in calls:
        files.update(other for other, _language, _body in defs.get(name, ()))
    return any(_cancels(ctx, cancels, path) for path in files)


def _cancels(ctx, cancels, rel):
    if rel not in cancels:
        if rel.endswith(".py"):
            tree = ctx.py_ast(rel)
            cancels[rel] = tree is not None and _py_cancels(tree)
        else:
            tokens = ctx.tokens(rel)
            cancels[rel] = any(jslex.find_member_calls(tokens, chain) for chain in _JS_CANCEL)
    return cancels[rel]


def _py_cancels(tree):
    names_subscription = False
    instance_calls = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "Subscription":
            names_subscription = True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            owner = node.func.value
            owner_name = owner.attr if isinstance(owner, ast.Attribute) else getattr(owner, "id", "")
            if (owner_name, node.func.attr) in _PY_CANCEL:
                return True
            if node.func.attr in ("delete", "cancel") and isinstance(owner, ast.Name) and owner.id not in _RECORDS \
                    and not _names_user(owner.id) and not any(_names_user(_py_name(arg)) for arg in node.args):
                instance_calls = True
    return names_subscription and instance_calls


def _finding(ctx, spec, rel, line, code_text):
    raw = ctx.read(rel)
    mentions = trace.find_mentions(raw, code_text(raw), ["subscriptions.cancel", "Subscription.delete", "cancel"])
    here = ctx.location(rel, line)
    steps = [
        trace.step("flaw", "The account is deleted here", here),
        trace.step("missing", "Nothing cancels the user's Stripe subscription first",
                   ctx.location(rel, mentions[0]) if mentions else None, searched=_SEARCHED, mentions=mentions),
        trace.step("impact", "Stripe keeps charging someone who no longer has an account to cancel from"),
    ]
    return finding.make_finding(
        spec, [here], "code", key="delete", trace_steps=steps,
        actually="%s deletes the user without cancelling their Stripe subscription." % rel,
    )
