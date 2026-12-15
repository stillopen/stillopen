"""PAY-004: store purchase handlers that never tell sandbox purchases from real ones.

A file is a store purchase handler when it compares a value with a RevenueCat event type
or an App Store notification type and either reads a request or uses a RevenueCat or App
Store field. SUBSCRIBED, RENEWAL and PRODUCT_CHANGE are also plain statuses elsewhere (a
newsletter's subscriber.status === "SUBSCRIBED", a domain renewal), so a file that compares
only those needs a field only the stores use (app_user_id, notificationType, signedPayload,
original_transaction_id, appAccountToken, entitlement_ids) or names RevenueCat or the App
Store; reading a request is not enough. It passes when its code reads the environment (a name with the word sandbox,
environment or production, such as is_sandbox or isProductionEvent, or the values
SANDBOX and PRODUCTION) or the app identity (app_id, bundleId).
"""
import ast

from lib import events, finding, trace

CHECK_ID = "PAY-004"
PURCHASE_TYPES = frozenset((
    "INITIAL_PURCHASE", "RENEWAL", "PRODUCT_CHANGE", "NON_RENEWING_PURCHASE", "UNCANCELLATION",
    "SUBSCRIPTION_EXTENDED", "TEMPORARY_ENTITLEMENT_GRANT",
    "SUBSCRIBED", "DID_RENEW", "OFFER_REDEEMED", "DID_CHANGE_RENEWAL_PREF",
))
STORE_FIELDS = frozenset((
    "app_user_id", "appUserId", "original_app_user_id", "notificationType", "notification_type", "signedPayload",
    "signed_payload", "product_id", "productId", "transaction_id", "transactionId", "original_transaction_id",
    "originalTransactionId", "entitlement_ids", "entitlementIds", "appAccountToken", "subtype",
))
# Purchase types that are plain words in other code, and the fields and names only the stores use.
GENERIC_TYPES = frozenset(("SUBSCRIBED", "RENEWAL", "PRODUCT_CHANGE"))
_STORE_ONLY = frozenset((
    "app_user_id", "appUserId", "original_app_user_id", "originalAppUserId", "notificationType", "notification_type",
    "signedPayload", "signed_payload", "original_transaction_id", "originalTransactionId", "entitlement_ids",
    "entitlementIds", "appAccountToken", "app_account_token",
))
_STORE_NAMES = ("revenuecat", "app-store-server", "appstoreserver", "app_store_server", "storekit")
_GUARD_WORDS = frozenset(("sandbox", "environment", "production"))
_GUARD_VALUES = frozenset(("SANDBOX", "Sandbox", "PRODUCTION", "Production"))
_APP_NAMES = frozenset(("app_id", "appId", "bundleId", "bundle_id", "bundleIdentifier", "bundle_identifier"))
_SEARCHED = ["environment (SANDBOX or PRODUCTION)", "app_id", "bundleId"]
_LOOK_FOR = "|".join(sorted(PURCHASE_TYPES))


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        compared = [token for token, _i in events.js_compared(tokens) if token.value in PURCHASE_TYPES]
        if not compared:
            continue
        names = {token.value for token in tokens if token.kind == "name"}
        strings = {token.value for token in tokens if token.kind == "str"}
        if {token.value for token in compared} <= GENERIC_TYPES:
            handler = _store_only(names, strings)
        else:
            handler = events.js_reads_request(tokens) or (names | strings) & STORE_FIELDS
        if handler and not _guarded(names, strings):
            findings.append(_finding(ctx, spec, rel, compared[0].line, compared[0].value, trace.js_code_text))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        compared = [node for node in events.py_compared(tree) if node.value in PURCHASE_TYPES]
        if not compared:
            continue
        names, strings = _py_names_and_strings(tree)
        if {node.value for node in compared} <= GENERIC_TYPES:
            handler = _store_only(names, strings)
        else:
            handler = events.py_reads_request(tree) or (names | strings) & STORE_FIELDS
        if handler and not _guarded(names, strings):
            findings.append(_finding(ctx, spec, rel, compared[0].lineno, compared[0].value, trace.python_code_text))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _store_only(names, strings):
    """True when the code uses a field only RevenueCat or the App Store sends, or names either (an import, a URL)."""
    if (names | strings) & _STORE_ONLY:
        return True
    return any(store in value.lower().replace(" ", "") for value in names | strings for store in _STORE_NAMES)


def _guarded(names, strings):
    if names & _APP_NAMES or strings & (_GUARD_VALUES | _APP_NAMES):
        return True
    if any(_GUARD_WORDS & set(events.words(name)) for name in names):
        return True
    return any({"sandbox", "environment"} & set(events.words(value)) for value in strings)


def _py_names_and_strings(tree):
    docs = events.docstring_ids(tree)
    names, strings = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.keyword) and node.arg:
            names.add(node.arg)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            strings.add(node.value)
    return names, strings


def _finding(ctx, spec, rel, line, kind, code_text):
    raw = ctx.read(rel)
    mentions = trace.find_mentions(raw, code_text(raw), ["environment", "SANDBOX", "Sandbox"])
    here = ctx.location(rel, line)
    steps = [
        trace.step("flaw", 'Access is granted on "%s" purchase events' % kind, here),
        trace.step("missing", "Nothing checks whether the purchase was a free sandbox one, or from this app",
                   ctx.location(rel, mentions[0]) if mentions else None, searched=_SEARCHED, mentions=mentions),
        trace.step("impact", "A test build or sandbox account can unlock the paid plan without paying"),
    ]
    return finding.make_finding(
        spec, [here], "code", key="purchase", trace_steps=steps,
        actually="%s grants access on store purchase events without checking their environment or app." % rel,
    )
