"""PAY-011: account deletion that leaves the user's Stripe subscription billing.

A file deletes an account when it calls deleteUser or delete_user (Supabase, Firebase and
the like), or deletes a user or account record (`prisma.user.delete`, Django's
`request.user.delete()`). It passes when it, or a file defining a function it calls,
cancels the Stripe subscription or deletes the Stripe customer.
"""
import ast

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


def run(ctx, spec):
    defs = events.definitions(ctx)
    cancels = {}
    findings = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        deletes = _js_deletes(tokens)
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


def _js_deletes(tokens):
    """Lines that delete an account: calls only, never declarations such as `deleteUser(id: string): Promise<void>`."""
    match = events.pairs(tokens)
    lines = []
    for i in range(len(tokens) - 1):
        token = tokens[i]
        if token.kind != "name" or not jslex.is_punct(tokens[i + 1], "("):
            continue
        before = tokens[i - 1] if i else None
        member = jslex.is_punct(before, ".", "?.")
        if token.value in _DELETE:
            if before is not None and before.kind == "name" and before.value == "function":
                continue
            close = match.get(i + 1)
            after = tokens[close + 1] if close is not None and close + 1 < len(tokens) else None
            if not member and jslex.is_punct(after, "{", ":"):
                continue
            lines.append(token.line)
        elif token.value == "delete" and member and i > 1 and tokens[i - 2].kind == "name" \
                and tokens[i - 2].value in _RECORDS:
            lines.append(token.line)
    return lines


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
            if func.attr in _DELETE or (func.attr == "delete" and owner_name in _RECORDS):
                lines.append(node.lineno)
    return sorted(lines)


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
            if node.func.attr in ("delete", "cancel") and isinstance(owner, ast.Name) and owner.id not in _RECORDS:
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
