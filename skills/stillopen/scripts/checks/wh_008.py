"""WH-008: Stripe webhook endpoints subscribed to events nothing handles, or in test mode on a production host.

An event counts as handled when its name appears as a string anywhere in the code (an
equality test, a case label, an array of handled events, a handler map's key), or when it
starts with a prefix the code tests for (`event.type.startsWith("customer.subscription.")`,
a regular expression that is only such a prefix, `/^customer\\.subscription\\./`, or Python's
`.startswith(...)` with a string or a tuple of them), tests left out. A prefix
counts only when it is the start of a Stripe event type (a Stripe object such as invoice or
customer.subscription), so `url.startsWith("http")` handles nothing. A host is a test host
when a word of it is test, staging, dev, preview, qa, uat, sandbox or local, when it is
localhost, a private or loopback address, or a .local, .test or .localhost name, or when it
belongs to a tunnel such as ngrok or Cloudflare's.
"""
import ast
import ipaddress
import re
from urllib.parse import urlsplit

from lib import events, finding, jslex, trace

CHECK_ID = "WH-008"
TEST_WORDS = frozenset(("test", "testing", "staging", "stage", "stg", "dev", "development", "preview", "qa", "uat",
                        "sandbox", "local", "localhost"))
TUNNELS = ("ngrok-free.app", "ngrok-free.dev", "ngrok.io", "ngrok.app", "ngrok.dev", "trycloudflare.com", "loca.lt",
           "localtunnel.me", "localhost.run", "serveo.net", "lhr.life", "tunnelmole.net", "devtunnels.ms")
_LOCAL_SUFFIXES = (".local", ".test", ".localhost", ".internal")
_PLAIN = {
    "events": dict(
        headline="Stripe sends your app messages nothing is set up to handle",
        risk="Your Stripe settings send kinds of payment messages your code never handles, which hides real "
             "failures among ignored ones."),
    "testmode": dict(
        headline="Stripe's test payments are sent to your live site",
        risk="A Stripe test-mode setting points at your live address, so test payments, which cost nothing, are "
             "sent to your real app."),
}


def handled_events(ctx):
    """Every string in the code (tests left out): an event named anywhere in it counts as handled."""
    found = set()
    for rel in events.js_files(ctx):
        found |= {token.value for token in ctx.tokens(rel) if token.kind == "str"}
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            found |= events.py_code_words(tree)
    return found


def handled_prefixes(ctx):
    """The event type prefixes the code tests for (tests left out): js_prefixes and py_prefixes of every file."""
    found = set()
    for rel in events.js_files(ctx):
        found |= js_prefixes(ctx.tokens(rel))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            found |= py_prefixes(tree)
    return found


_REGEX_PREFIX = re.compile(r"^\^((?:[a-z_]|\\\.)+)(?:\.\*|\.\+)?$")


def js_prefixes(tokens):
    """Stripe event type prefixes a JavaScript file tests for: `x.startsWith("customer.subscription.")`, or a
    regular expression that is only such a prefix (`/^customer\\.subscription\\./`)."""
    found = set()
    for k, token in enumerate(tokens):
        if token.kind == "regex":
            match = _REGEX_PREFIX.match(token.value)
            if match:
                found.add(match.group(1).replace("\\.", "."))
        elif token.kind == "name" and token.value == "startsWith" and 1 <= k < len(tokens) - 3 \
                and jslex.is_punct(tokens[k - 1], ".", "?.") and jslex.is_punct(tokens[k + 1], "(") \
                and tokens[k + 2].kind == "str" and jslex.is_punct(tokens[k + 3], ")", ","):
            found.add(tokens[k + 2].value)
    return {prefix for prefix in found if event_prefix(prefix)}


def py_prefixes(tree):
    """Stripe event type prefixes a Python module tests for: `x.startswith("invoice.")`, or a tuple of them."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "startswith" \
                and node.args:
            first = node.args[0]
            parts = first.elts if isinstance(first, ast.Tuple) else [first]
            found |= {part.value for part in parts if isinstance(part, ast.Constant) and isinstance(part.value, str)}
    return {prefix for prefix in found if event_prefix(prefix)}


def event_prefix(prefix):
    """True for the start of a Stripe event type: invoice., customer.subscription. or invoice."""
    stem = prefix[:-1] if prefix.endswith(".") else prefix
    return bool(re.match(r"^[a-z_]+(?:\.[a-z_]+)*$", stem)) and bool(events.STRIPE_EVENT.match(stem + ".x"))


def test_host(url):
    """True when the URL's host looks like a test, local or tunnel address."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    if not host:
        return False
    try:
        address = ipaddress.ip_address(host)
        return address.is_private or address.is_loopback or address.is_link_local
    except ValueError:
        pass
    if host == "localhost" or host.endswith(_LOCAL_SUFFIXES):
        return True
    if any(host == tunnel or host.endswith("." + tunnel) for tunnel in TUNNELS):
        return True
    return bool(TEST_WORDS & set(re.split(r"[.\-]", host)))


def run(ctx, spec):
    snapshot = ctx.snapshot("stripe")
    if snapshot is None:
        return finding.result(CHECK_ID, "could_not_check",
                              "No Stripe snapshot was collected, so webhook endpoints were not read.")
    endpoints = (snapshot.get("items") or {}).get("webhook_endpoints")
    if not isinstance(endpoints, list):
        return finding.result(CHECK_ID, "could_not_check", "The Stripe snapshot has no webhook_endpoints.")
    unread = events.unparsed(ctx, events.STRIPE_EVENT_TEXT)
    handled = handled_events(ctx)
    prefixes = handled_prefixes(ctx)
    rows = [endpoint if isinstance(endpoint, dict) else {} for endpoint in endpoints]
    snippet = "\n".join("%s  %s%s" % (_url(e), ", ".join(_enabled(e)),
                                       "" if e.get("livemode", True) else "  (test mode)") for e in rows)
    findings = []
    for index, endpoint in enumerate(rows):
        if endpoint.get("status", "enabled") != "enabled":
            continue
        url = _url(endpoint)
        enabled = _enabled(endpoint)
        location = finding.location("config", "stripe: webhook_endpoints", index + 1, snippet, 1)
        unhandled = sorted(event for event in enabled if event != "*" and event not in handled
                           and not any(event.startswith(prefix) for prefix in prefixes))
        if "*" in enabled:
            what = "every Stripe event type"
            actually = "The endpoint %s is subscribed to every Stripe event type (\"*\"), far more than the code " \
                       "handles." % url
        else:
            what = ", ".join(unhandled)
            actually = "The endpoint %s receives %s, which no code handles." % (url, what)
        if ("*" in enabled or unhandled) and not unread:
            findings.append(finding.make_finding(
                spec, [location], "config", key=url + ":events", actually=actually,
                trace_steps=[trace.step("setting", "Stripe sends %s to %s" % (what, url), location),
                             trace.step("impact", "Messages nothing handles pile up and hide real failures")],
                **_PLAIN["events"]))
        if endpoint.get("livemode") is False and url and not test_host(url):
            findings.append(finding.make_finding(
                spec, [location], "config", key=url + ":testmode",
                actually="The test-mode endpoint %s points at what looks like a production address." % url,
                trace_steps=[trace.step("setting", "A test-mode endpoint sends test payments to %s" % url, location),
                             trace.step("impact", "Test payments, which cost nothing, are sent to your live app; if it "
                                                  "ever runs with test keys or the test signing secret, they unlock "
                                                  "real accounts")],
                **_PLAIN["testmode"]))
    if unread and not findings:
        return events.not_parsed(CHECK_ID, unread)
    missing = _missing_mode(snapshot)
    if missing and not findings:
        return finding.result(CHECK_ID, "could_not_check",
                              "The Stripe snapshot holds only the %s-mode endpoints; the %s-mode ones were not read."
                              % (missing[1], missing[0]))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _missing_mode(snapshot):
    """(the mode not read, the mode read) when snapshot.py read only one of the two, else None.

    snapshot.py records each mode as its own operation. A snapshot written another way (a recorded fixture) names
    neither, and is read as complete."""
    operations = snapshot.get("operations") if isinstance(snapshot.get("operations"), list) else []
    read = {mode for mode in ("live", "test") if "webhook_endpoints_" + mode in operations}
    if len(read) == 1:
        (mode,) = read
        return ("test" if mode == "live" else "live", mode)
    return None


def _url(endpoint):
    url = endpoint.get("url")
    return url if isinstance(url, str) else ""


def _enabled(endpoint):
    value = endpoint.get("enabled_events")
    return [event for event in value if isinstance(event, str)] if isinstance(value, list) else []
