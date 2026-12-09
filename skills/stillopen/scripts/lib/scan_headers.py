"""P-06, origins and headers: who the API shares its answers with, and what the pages ask
browsers to enforce.

- Cross-origin access (CFG-001): up to ROUTES_PER_HOST routes on each host (Python routes
  first, since an API sets CORS for all of them; then routes that serve a signed-in
  user) are asked with an Origin no one trusts, as a preflight (OPTIONS, which browsers
  send without credentials) and as a GET (as a test account when there is one). An answer
  that sends that origin back with Access-Control-Allow-Credentials: true lets any site
  read the API with a visitor's login. When none does, two look-alikes of the host and
  the "null" origin (sandboxed frames, local files) are tried, for allowlists matched by
  substring.
- Security headers (CFG-002): the entry page's Content-Security-Policy, framing control
  (frame-ancestors, or the obsolete X-Frame-Options alone, which is a low finding), HSTS on
  HTTPS with a max-age of a year or more, X-Content-Type-Options: nosniff and a
  Referrer-Policy that does not send full addresses to other sites.
"""
import re

from lib import finding, probing, trace

ROUTES_PER_HOST = 4
ANY_ORIGIN = "https://attacker.example"
YEAR = 31536000
_UNSAFE_REFERRER = ("unsafe-url", "no-referrer-when-downgrade")
HEADERS = ("Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security", "X-Content-Type-Options",
           "Referrer-Policy")


def look_alikes(host):
    return ["https://%s.attacker.example" % host, "https://attacker-%s" % host, "null"]


def allows(answer, origin):
    """True when the answer lets `origin` read it with the visitor's credentials."""
    return (answer.headers.get("access-control-allow-origin", "").strip() == origin
            and answer.headers.get("access-control-allow-credentials", "").strip().lower() == "true")


def targets(scan):
    """{client: [(route, path)]}: the routes P-06 asks on each host."""
    out = {}
    for route in scan.routes:
        path = route.fill(scan.params)
        if path is not None:
            out.setdefault(scan.client_for(route), []).append((route, path))
    for client, items in out.items():
        items.sort(key=lambda item: (item[0].language != "py", not item[0].serves_user, item[0].path))
        out[client] = items[:ROUTES_PER_HOST]
    return out


def header_problems(answer, https):
    """[(severity, what is wrong)] for the entry page's security headers."""
    get = answer.headers.get
    problems = []
    policy = get("content-security-policy", "")
    if not policy.strip():
        problems.append(("medium", "no Content-Security-Policy"))
    if "frame-ancestors" not in policy.lower():
        framing = get("x-frame-options", "").strip().upper()
        if framing in ("DENY", "SAMEORIGIN"):
            problems.append(("low", "framing controlled only by X-Frame-Options, which ASVS 5.0 calls obsolete "
                                    "(add frame-ancestors to the policy)"))
        else:
            problems.append(("medium", "nothing that stops other sites from framing the page"))
    if https:
        hsts = get("strict-transport-security", "")
        age = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        if not age:
            problems.append(("medium", "no Strict-Transport-Security"))
        elif int(age.group(1)) < YEAR:
            problems.append(("low", "a Strict-Transport-Security max-age under a year"))
    if get("x-content-type-options", "").strip().lower() != "nosniff":
        problems.append(("low", "no X-Content-Type-Options: nosniff"))
    referrer = get("referrer-policy", "").strip().lower()
    if not referrer:
        problems.append(("low", "no Referrer-Policy"))
    elif referrer.split(",")[-1].strip() in _UNSAFE_REFERRER:
        problems.append(("low", "a Referrer-Policy of %s, which sends full addresses to other sites" % referrer))
    return problems


def plan(scan):
    hosts = targets(scan)
    count = 1 + sum(5 * len(items) for items in hosts.values())
    return count, ["origins on %s; headers of the entry page" % ", ".join(
        "%d route%s at %s" % (len(items), "" if len(items) == 1 else "s", client.host)
        for client, items in sorted(hosts.items(), key=lambda pair: pair[0].base))]


def run(scan):
    """P-06: credentialed cross-origin access, then the entry page's security headers."""
    return [_cors(scan), _headers(scan)]


def _cors(scan):
    member = scan.account("free", "second", "paid")
    found, asked, stopped = [], 0, None
    try:
        for client, items in sorted(targets(scan).items(), key=lambda pair: pair[0].base):
            made, count = _cors_host(scan, client, items, member)
            asked += count
            if made is not None:
                found.append(made)
    except probing.ProbeStop as stop:
        stopped = stop
    if found:
        return finding.result("CFG-001", "failed", "P-06 stopped early: %s." % stopped if stopped else "", found)
    if stopped is not None:
        return finding.result("CFG-001", "could_not_check", "P-06 stopped: %s." % stopped)
    if not asked:
        return finding.result("CFG-001", "could_not_check", "P-06 had no route it could ask.")
    return finding.result("CFG-001", "passed", "P-06: %d route%s refused to share answers with credentials with "
                                               "another origin, a look-alike of the site or the null origin."
                          % (asked, "" if asked == 1 else "s"))


def _cors_host(scan, client, items, member):
    """(a finding or None, how many routes were asked) on one host; a route the client refuses is skipped."""
    asked = []
    for route, path in items:
        try:
            preflight = client.fetch("OPTIONS", path, headers={"Origin": ANY_ORIGIN,
                                                               "Access-Control-Request-Method": "GET"},
                                     check_id="CFG-001")
            answer = client.fetch("GET", path, account=member or probing.NOBODY, headers={"Origin": ANY_ORIGIN},
                                  check_id="CFG-001")
        except probing.Refused as refused:
            scan.skip("p06", refused, route)
            continue
        asked.append((route, path))
        for got in (answer, preflight):
            if allows(got, ANY_ORIGIN):
                return _cors_finding(scan, client, path, got, ANY_ORIGIN, "any"), len(asked)
    for route, path in asked:
        for origin in look_alikes(client.host):
            got = client.fetch("GET", path, account=member or probing.NOBODY, headers={"Origin": origin},
                               check_id="CFG-001")
            if allows(got, origin):
                return (_cors_finding(scan, client, path, got, origin, "null" if origin == "null" else "look-alike"),
                        len(asked))
    return None, len(asked)


def _cors_finding(scan, client, path, answer, origin, kind):
    spec = scan.spec("CFG-001")
    who = probing.describe(answer.account) if answer.account is not None else "a preflight"
    live = finding.location("http", "%s %s with Origin %s, %s" % (answer.method, path, origin, who), 2,
                            "HTTP %d\nAccess-Control-Allow-Origin: %s\nAccess-Control-Allow-Credentials: true"
                            % (answer.status, origin), 1)
    sites = {"any": "any website", "look-alike": "a look-alike of the site's own address",
             "null": "the null origin, which any sandboxed frame or local file sends"}[kind]
    steps = [trace.step("request", "Asked from %s, the API sent that origin back with permission to send "
                                   "credentials" % origin, live, verdict="unsafe", event=answer.event),
             trace.step("impact", "A page on %s reads the API's answers with a visitor's login" % sites)]
    return finding.make_finding(
        spec, [live], "probe", key="P-06 %s %s" % (client.host, kind), trace_steps=steps, confidence="high",
        confirmed_live=True,
        title="The API at %s lets %s read it with a visitor's login (confirmed live)" % (client.host, sites),
        actually="%s %s answered Origin %s with that origin and Access-Control-Allow-Credentials: true." % (
            answer.method, path, origin))


def _headers(scan):
    site = scan.site
    try:
        entry = site.fetch("GET", "/", account=probing.NOBODY, check_id="CFG-002")
    except probing.ProbeStop as stop:
        return finding.result("CFG-002", "could_not_check", "P-06 stopped: %s." % stop)
    except probing.Refused as refused:      # the entry page is the one path it needs
        return finding.result("CFG-002", "could_not_check", "P-06 could not read the entry page: %s." % refused)
    if not 200 <= entry.status < 300:
        return finding.result("CFG-002", "could_not_check", "P-06: the entry page answered %d." % entry.status)
    problems = header_problems(entry, site.scheme == "https")
    if not problems:
        return finding.result("CFG-002", "passed", "")
    spec = scan.spec("CFG-002")
    shown = "\n".join("%s: %s" % (name, entry.headers.get(name.lower(), "(not sent)")[:160]) for name in HEADERS
                      if name != "Strict-Transport-Security" or site.scheme == "https")
    live = finding.location("http", "GET / %s" % probing.describe(probing.NOBODY), 2,
                            "HTTP %d\n%s" % (entry.status, shown), 1)
    severity = "medium" if any(level == "medium" for level, _text in problems) else "low"
    missing = [text for _level, text in problems]
    steps = [trace.step("request", "The entry page was sent with %s" % _and(missing), live, verdict="unsafe",
                        event=entry.event),
             trace.step("impact", _impact(missing))]
    return finding.result("CFG-002", "failed", "", [finding.make_finding(
        spec, [live], "probe", key="P-06 headers", trace_steps=steps, confidence="high", confirmed_live=True,
        severity=severity, title="The site's pages are sent without some security headers (confirmed live)",
        actually="The live site's entry page was sent with %s." % _and(missing))])


def _impact(missing):
    said = " ".join(missing)
    parts = [text for needle, text in (
        ("framing the page", "another site can frame the page and steer a signed-in user's clicks"),
        ("no Content-Security-Policy", "a script injected into the page runs with nothing to stop it"),
        ("no Strict-Transport-Security", "a first visit over plain HTTP can be intercepted")) if needle in said]
    text = "; ".join(parts) if parts else "browsers protect the page less than they could"
    return text[0].upper() + text[1:]


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]
