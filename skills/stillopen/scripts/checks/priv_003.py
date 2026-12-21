"""PRIV-003: a person's id or address sent to an ad or analytics service beside its own hash.

    user_data = {"external_id": sha256(user.id)}
    event = {"event_id": f"signup-{user.id}", "user_data": user_data}

The hash is there so that the service cannot tell who it is about; the same value raw in the same request undoes it.
Read: what a request to Meta's Conversions API, Google Analytics' Measurement Protocol, Google Ads' conversion uploads,
TikTok's Events API or LinkedIn's Conversions API carries (lib.payloads: through local names and the project's own
functions, HOPS calls back), in JavaScript, TypeScript and Python. A finding is one value that names a person (an id of
theirs, an email address, a phone number, a name) both inside a call named for hashing and outside one.

Not reported: a value only sent raw (an analytics user_id is meant to be the app's own id) or only hashed; an order's
or an event's id; and what a lookup is given, which is not sent.
"""
import re

from checks import priv_004
from lib import events, finding, jslex, payloads, trace

CHECK_ID = "PRIV-003"
HOPS = 2
_HASHES = frozenset(("hash", "hashed", "sha256", "sha", "sha1", "sha512", "md5", "digest", "hashlib"))
_IDS = frozenset(("id", "uid", "uuid", "sub"))
_HTTP = frozenset(("fetch", "post", "request", "axios", "$fetch", "ofetch", "ky", "got", "urlopen", "Request"))
_SERVICES = ((r"graph\.facebook\.com", r"/events\b", "Meta"),
             (r"google-analytics\.com/(?:debug/)?mp/collect", "", "Google Analytics"),
             (r"googleads\.googleapis\.com", r"(?i)conversion|offlineUserData", "Google Ads"),
             (r"business-api\.tiktok\.com", r"(?i)event|pixel", "TikTok"),
             (r"api\.linkedin\.com", r"conversionEvents", "LinkedIn"))
_LOOK_FOR = r"graph\.facebook\.com|google-analytics\.com|googleads\.googleapis\.com|business-api\.tiktok\.com|api\.linkedin\.com"


def run(ctx, spec):
    sites = []
    for rel in events.js_files(ctx) + events.py_files(ctx):
        if re.search(_LOOK_FOR, ctx.read(rel)):
            sites += _sites(ctx, rel)
    findings, seen = [], set()
    for site, path, values in payloads.flows(ctx, sites, HOPS):
        people = [value for value in values if _names_a_person(value.chain)]
        hashed = {value.text: value for value in reversed(people) if value.inside & _HASHES}
        for value in people:
            if value.inside & _HASHES or value.text not in hashed or (value.rel, value.text, site.what) in seen:
                continue
            seen.add((value.rel, value.text, site.what))
            findings.append(_finding(ctx, spec, site, path, value, hashed[value.text]))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _names_a_person(chain):
    if priv_004.kind_of(chain[-1], chain[:-1]) in ("email", "phone", "name"):
        return True
    last = events.words(chain[-1])
    before = [word for part in chain[:-1] for word in events.words(part)] + last[:-1]
    return bool(last) and last[-1] in _IDS and bool(set(before) & (priv_004.PEOPLE | {"auth", "session"})) \
        and not set(last) & {"order", "event", "invoice", "team", "org", "organization"}


def _finding(ctx, spec, site, path, value, hashed):
    here = ctx.location(value.rel, value.line)
    steps = [trace.step("entry", "%s is hashed for %s" % (value.text, site.what), ctx.location(hashed.rel, hashed.line)),
             trace.step("flaw", "The same request carries %s as it is" % value.text, here)]
    steps += [trace.step("note", "It is handed to the code that sends the request", ctx.location(rel, line)) for rel, line in path]
    steps += [trace.step("request", "The request goes to %s" % site.what, ctx.location(site.rel, site.line)),
              trace.step("impact", "%s can tell which person each hash stands for" % site.what)]
    return finding.make_finding(
        spec, [here], "code", key="raw:%s:%s" % (site.what, value.text), trace_steps=steps,
        actually="%s sends %s to %s both hashed and as it is." % (value.rel, value.text, site.what))


def _sites(ctx, rel):
    found = []
    if rel.endswith(".py"):
        tree = ctx.py_ast(rel)
        calls = [] if tree is None else [
            (payloads.Site(rel, node.lineno, node, [arg for arg in node.args] + [item.value for item in node.keywords]))
            for name, _chain, node in events.py_call_sites([tree]) if name in _HTTP]
    else:
        tokens = ctx.tokens(rel)
        calls = [payloads.Site(rel, tokens[k].line, k, jslex.split_args(tokens, k + 1))
                 for name, _chain, k in events.js_call_sites(tokens) if name in _HTTP]
    for site in calls:
        texts = payloads.strings(ctx, site) if site.parts else []
        site.what = next((name for host, path, name in _SERVICES if any(re.search(host, text) for text in texts)
                          and any(re.search(path, text) for text in texts)), None)
        if site.what:
            found.append(site)
    return found
