"""PAY-002: access granted on checkout.session.completed without checking that the payment went through.

A branch on the event (an equality test, a case label or a membership test) is followed
into its body and one step into the functions it calls. It is reported when that code
grants something (a plan, tier, credits, access, an upgrade or a fulfilment) and neither
its file nor the files of the functions it calls compare payment_status with "paid".
"""
import ast

from lib import events, finding, jslex, trace

CHECK_ID = "PAY-002"
COMPLETED = "checkout.session.completed"
GRANT_WORDS = frozenset((
    "grant", "granted", "grants", "entitle", "entitled", "entitlement", "entitlements", "unlock", "unlocked",
    "upgrade", "upgraded", "premium", "plan", "tier", "pro", "paid", "access", "credit", "credits", "activate",
    "activated", "fulfill", "fulfil", "fulfilled", "fulfillment", "fulfilment", "provision", "provisioned",
    "license", "licence", "seat", "seats", "membership", "subscribe", "subscribed", "role", "vip",
))
_PAID_VALUES = ("paid", "unpaid", "no_payment_required")
_SEARCHED = ['payment_status compared with "paid"']
_LOOK_FOR = r"checkout\.session\.completed"


def run(ctx, spec):
    defs = events.definitions(ctx)
    gates = {}
    findings = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        for token, index in events.js_compared(tokens):
            if token.value == COMPLETED and _flagged(ctx, defs, gates, rel, *_js_branch(tokens, index)):
                findings.append(_finding(ctx, spec, rel, token.line, trace.js_code_text))
                break
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        parents = events.py_parents(tree)
        for node in events.py_compared(tree):
            if node.value == COMPLETED and _flagged(ctx, defs, gates, rel, *_py_branch(parents, node)):
                findings.append(_finding(ctx, spec, rel, node.lineno, trace.python_code_text))
                break
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _flagged(ctx, defs, gates, rel, found_words, calls):
    """True when the branch grants something and nothing it can reach checks the payment."""
    files = {rel}
    for name in calls:
        for other, language, body in defs.get(name, ()):
            files.add(other)
            found_words |= _js_words(ctx.tokens(other), *body) if language == "js" else _py_words([body])
    if not found_words & GRANT_WORDS:
        return False
    return not any(_gates(ctx, gates, path) for path in files)


def _gates(ctx, gates, rel):
    """True when the file compares payment_status with "paid" (or "unpaid", "no_payment_required")."""
    if rel not in gates:
        if rel.endswith(".py"):
            tree = ctx.py_ast(rel)
            gates[rel] = tree is not None and "payment_status" in events.py_code_words(tree) and any(
                node.value in _PAID_VALUES for node in events.py_compared(tree))
        else:
            tokens = ctx.tokens(rel)
            gates[rel] = "payment_status" in events.js_code_words(tokens) and any(
                token.value in _PAID_VALUES for token, _i in events.js_compared(tokens))
    return gates[rel]


def _js_words(tokens, start, end):
    found = set()
    for token in tokens[start:end]:
        if token.kind in ("name", "str"):
            found.update(events.words(token.value))
    return found


def _py_words(nodes):
    found = set()
    for root in nodes:
        for node in ast.walk(root):
            if isinstance(node, ast.Name):
                found.update(events.words(node.id))
            elif isinstance(node, ast.Attribute):
                found.update(events.words(node.attr))
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                found.update(events.words(node.value))
            elif isinstance(node, ast.keyword) and node.arg:
                found.update(events.words(node.arg))
    return found


def _js_branch(tokens, index):
    """(words, called names) of the code that runs when the comparison at index holds."""
    match = events.pairs(tokens)
    start, end = events.js_branch_range(tokens, match, index)
    return _js_words(tokens, start, end), events.js_calls(tokens, start, end)


def _py_branch(parents, node):
    """(words, called names) of the statements that run when the comparison holding node is true."""
    body = _py_body(parents, node)
    return _py_words(body), events.py_calls(body)


def _py_body(parents, node):
    current, negative = node, False
    while id(current) in parents:
        parent = parents[id(current)]
        if isinstance(parent, ast.Compare):
            negative = any(isinstance(op, (ast.NotEq, ast.NotIn, ast.IsNot)) for op in parent.ops)
        if isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not):
            negative = not negative
        if type(parent).__name__ == "match_case":
            return parent.body
        if isinstance(parent, (ast.If, ast.While)) and current is parent.test:
            if not negative:
                return parent.body
            container = parents.get(id(parent))
            for _field, value in ast.iter_fields(container) if container is not None else ():
                if isinstance(value, list) and any(item is parent for item in value):
                    position = next(k for k, item in enumerate(value) if item is parent)
                    return parent.orelse + value[position + 1:]
            return parent.orelse
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
            return [current]
        current = parent
    return [current]


def payment_method_lists(ctx):
    """Every payment_method_types list the code gives a Checkout Session, as lowercase tuples."""
    found = []
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        for node in ast.walk(tree) if tree is not None else ():
            value = None
            if isinstance(node, ast.keyword) and node.arg == "payment_method_types":
                value = node.value
            elif isinstance(node, ast.Dict):
                value = next((v for k, v in zip(node.keys, node.values)
                              if isinstance(k, ast.Constant) and k.value == "payment_method_types"), None)
            if isinstance(value, (ast.List, ast.Tuple)):
                found.append(tuple(str(getattr(item, "value", "?")).lower() for item in value.elts))
            elif value is not None:
                found.append(("?",))
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
        for k, token in enumerate(tokens[:-2]):
            if token.value == "payment_method_types" and token.kind in ("name", "str") \
                    and jslex.is_punct(tokens[k + 1], ":"):
                start = k + 2
                if jslex.is_punct(tokens[start], "[") and start in match:
                    found.append(tuple(t.value.lower() if t.kind == "str" else "?"
                                       for t in tokens[start + 1:match[start]] if not jslex.is_punct(t, ",")))
                else:
                    found.append(("?",))
    return found


def cards_only(ctx):
    """True when every Checkout Session the code configures accepts cards and nothing else."""
    lists = payment_method_lists(ctx)
    return bool(lists) and all(entry == ("card",) for entry in lists)


def _finding(ctx, spec, rel, line, code_text):
    raw = ctx.read(rel)
    mentions = trace.find_mentions(raw, code_text(raw), ["payment_status"])
    here = ctx.location(rel, line)
    cards = cards_only(ctx)
    steps = [
        trace.step("flaw", "Paid features are switched on as soon as checkout completes", here),
        trace.step("missing", "Nothing checks that the payment actually went through",
                   ctx.location(rel, mentions[0]) if mentions else None, searched=_SEARCHED, mentions=mentions),
        trace.step("impact", "A bank debit or other delayed payment that later fails still leaves the buyer on the "
                             "paid plan"),
    ]
    if cards:
        steps.insert(2, trace.step("note", "Checkout here only takes cards, which report success or failure at "
                                           "once, so this matters when a delayed method such as a bank debit is "
                                           "added"))
        return finding.make_finding(
            spec, [here], "code", key="checkout", trace_steps=steps, severity="low",
            actually="%s grants access on checkout.session.completed without checking that payment_status is "
                     "\"paid\". Checkout only takes cards for now, which report success at once." % rel,
            risk="Your app turns on paid features when checkout finishes without checking the payment. Cards "
                 "settle at once, so this only bites if you add bank debits or other delayed methods.")
    return finding.make_finding(
        spec, [here], "code", key="checkout", trace_steps=steps,
        actually="%s grants access on checkout.session.completed without checking that payment_status is "
                 "\"paid\"." % rel,
    )
