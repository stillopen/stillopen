"""PRIV-005: private text in a push notification.

A push that carries what a person wrote or was told in private: a message, a reply, a support ticket, a note, a
diagnosis. The text shows on a locked screen, and for a push sent through Apple, Google, Expo or OneSignal those services
read it on the way. Followed from the send, through local names and the project's own functions, HOPS calls back
(lib.payloads), since the same function often fills an inbox in the app, where the full text belongs.

Sends read: firebase-admin's messaging (JavaScript and Python), a request to FCM, APNs, Expo or OneSignal, Expo's SDKs,
and the web-push and pywebpush libraries. Web Push encrypts what it carries, so only the screen is left: low severity
there, medium for the rest.

Private text is told by its names: a member or variable for text (content, text, body) of something private (message,
reply, ticket, note). A comment, a post or a status is public in most apps and never counts, nor does the notification's
own body.

Not reported: a fixed sentence; text that is encrypted or hidden first; and text sent only when the person chose to see
previews (a test of a setting named for it).
"""
import re

from lib import events, finding, jslex, payloads, trace

CHECK_ID = "PRIV-005"
HOPS = 3
_TEXT = frozenset(("text", "content", "contents", "body", "message", "note", "notes", "transcript", "answer", "snippet", "excerpt",
                   "preview", "description", "subject", "details"))
_PRIVATE = frozenset(("message", "messages", "msg", "reply", "replies", "ticket", "chat", "conversation", "dm", "note", "journal",
                      "entry", "diary", "support", "thread", "email", "mail", "appointment", "diagnosis", "symptom", "patient",
                      "medical", "prescription", "feedback", "letter", "voicemail", "sms", "inbound", "enquiry", "inquiry"))
# Names a push may have itself: a `message.body` that is a parameter of the function that sends it is that push's own.
_PUSH_OWN = frozenset(("message", "messages", "msg"))
_PUSH_FIELDS = frozenset(("body", "message", "title"))
# Words of a call that hides the text, or makes something else of it: extractCode(message.text).
_HIDDEN = frozenset(("encrypt", "encrypted", "seal", "hash", "redact", "mask", "hide", "cipher", "extract", "detect", "classify",
                     "parse", "match", "test", "is", "has"))
_CHOICE = frozenset(("show", "hide", "allow", "include", "enable", "enabled", "hidden", "with"))
_PREVIEW = frozenset(("preview", "previews", "content", "contents", "text", "body", "details"))
_HTTP = frozenset(("fetch", "post", "request", "axios", "$fetch", "ofetch", "ky", "got", "urlopen", "Request"))
_SERVICES = (("fcm.googleapis.com", "Google"), ("api.push.apple.com", "Apple"), ("exp.host/", "Expo"),
             ("onesignal.com/api", "OneSignal"), ("api.onesignal.com", "OneSignal"))
_FCM = frozenset(("sendEachForMulticast", "sendMulticast", "sendToDevice", "sendToTopic", "send_each_for_multicast",
                  "send_multicast"))
_FCM_SEND = frozenset(("send", "sendEach", "sendAll", "send_each", "send_all"))
_EXPO = frozenset(("sendPushNotificationsAsync", "publish_multiple", "PushMessage"))
_LOOK_FOR = (r"fcm\.googleapis|push\.apple|exp\.host|onesignal\.com|web-push|firebase-admin|expo-server-sdk|pywebpush|"
             r"firebase_admin|exponent_server_sdk")
_WEB = dict(
    severity="low",
    risk="Your app puts private text in browser notifications, where anyone near the person's screen can read it, even "
         "when the device is locked.")


def run(ctx, spec):
    sites = []
    for rel in events.js_files(ctx) + events.py_files(ctx):
        if re.search(_LOOK_FOR, ctx.read(rel)):
            sites += _py_sites(ctx, rel) if rel.endswith(".py") else _js_sites(ctx, rel)
    findings, seen = [], set()
    flows = payloads.flows(ctx, sites, HOPS)
    for site, path, values in sorted(flows, key=lambda item: (item[0].what == "a browser", len(item[1]))):
        for value in values:
            if _private(value, path) and (value.rel, value.line) not in seen and not _chosen(ctx, value):
                seen.add((value.rel, value.line))
                findings.append(_finding(ctx, spec, site, path, value))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _private(value, path):
    if value.inside & _HIDDEN or not value.chain:
        return False
    last = events.words(value.chain[-1])
    before = [word for part in value.chain[:-1] for word in events.words(part)] + last[:-1]
    if not last or last[-1] not in _TEXT or not set(before) & _PRIVATE or "error" in before or "err" in before:
        return False
    if value.param is not None and set(before) & _PRIVATE <= _PUSH_OWN and last[-1] in _PUSH_FIELDS:
        return False        # sendPush(message) with message.body: the push's own text, judged where it is written
    return True


def _chosen(ctx, value):
    """True when a setting about previews is tested on the line, or in the two above it."""
    lines = ctx.read(value.rel).splitlines()[max(0, value.line - 3):value.line]
    for line in lines:
        if re.search(r"\bif\b|\?|\belse\b", line):
            for name in re.findall(r"[A-Za-z_]\w*", line):
                words = set(events.words(name))
                if words & _CHOICE and words & _PREVIEW:
                    return True
    return False


def _finding(ctx, spec, site, path, value):
    here = ctx.location(value.rel, value.line)
    steps = [trace.step("entry", "%s is private text" % value.text, here)]
    steps += [trace.step("note", "It is handed to the code that sends the push", ctx.location(rel, line)) for rel, line in path]
    to = "the browser" if site.what == "a browser" else "%s and the device" % site.what
    steps.append(trace.step("flaw", "The push carries it to %s" % to, ctx.location(site.rel, site.line)))
    steps.append(trace.step("impact", "It shows on a locked screen" + (
        "" if site.what == "a browser" else ", and the service that delivers it can read it")))
    return finding.make_finding(
        spec, [here] + ([ctx.location(site.rel, site.line)] if (site.rel, site.line) != (value.rel, value.line) else []), "code",
        key="push:%s" % value.text, trace_steps=steps,
        actually="%s puts %s in a %s." % (value.rel, value.text, "browser notification" if site.what == "a browser"
                                          else "push notification sent through %s" % site.what),
        **(_WEB if site.what == "a browser" else {}))


def _js_sites(ctx, rel):
    tokens, sites = ctx.tokens(rel), []
    named = {token.value for token in tokens if token.kind == "str"}
    web = "web-push" in named
    firebase = any(name.startswith("firebase-admin") for name in named)
    for name, chain, k in events.js_call_sites(tokens):
        args = jslex.split_args(tokens, k + 1)
        if not args:
            continue
        what = None
        if name == "sendNotification" and web and len(args) > 1:
            what, args = "a browser", args[1:2]
        elif name in _EXPO:
            what = "Expo"
        elif firebase and (name in _FCM or name in _FCM_SEND and _messaging(tokens, k, chain)):
            what = "Google"
        site = payloads.Site(rel, tokens[k].line, k, args, what)
        if what is None and name in _HTTP:
            site.what = _service(payloads.strings(ctx, site))
        if site.what:
            sites.append(site)
    return sites


def _messaging(tokens, k, chain):
    """True when send is called on Firebase's messaging: messaging.send, getMessaging().send, admin.messaging().send."""
    if any(part and "messaging" in part.lower() for part in chain):
        return True
    return any("messaging" in tokens[j].value.lower() for j in range(max(0, k - 8), k) if tokens[j].kind == "name")


def _service(strings):
    for text in strings:
        for host, name in _SERVICES:
            if host in text:
                return name
    return None


def _py_sites(ctx, rel):
    tree, sites = ctx.py_ast(rel), []
    if tree is None:
        return sites
    text = ctx.read(rel)
    for name, chain, node in events.py_call_sites([tree]):
        nodes = list(node.args) + [keyword.value for keyword in node.keywords
                                   if keyword.arg not in ("subscription_info", "headers")]
        what = None
        if name == "webpush" and "pywebpush" in text:
            what = "a browser"
        elif name in _EXPO and "exponent_server_sdk" in text:
            what = "Expo"
        elif "firebase_admin" in text and (name in _FCM or name in _FCM_SEND
                                           and any(part and "messaging" in part for part in chain)):
            what = "Google"
        site = payloads.Site(rel, node.lineno, node, nodes, what)
        if nodes and what is None and name in _HTTP:
            site.what = _service(payloads.strings(ctx, site))
        if nodes and site.what:
            sites.append(site)
    return sites
