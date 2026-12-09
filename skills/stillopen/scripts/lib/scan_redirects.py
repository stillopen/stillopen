"""P-09, open redirects: does a route send a visitor to any site its redirect parameter names?

The routes asked are those whose code reads a redirect parameter (the names AUTH-003 knows:
next, redirect_to, returnTo, callbackUrl and the rest), read from the route's own lines, up to
MAX_ROUTES. Each is asked with that parameter set to targets on TARGET_HOST, which ends in
.invalid and so cannot resolve: nothing reaches a real site even if a client followed the
redirect, and redirects are never followed. The targets go from the plainest to the ones
that fool weaker checks, stopping at the first that works: //host (passes a startsWith("/")
check), /\\host (browsers read a backslash as a slash), https://host, and a look-alike whose
name starts with the site's own host (passes a prefix or substring test).

A 3xx whose Location, read against the request as browsers read it, lands on TARGET_HOST (or a
name under it) is a finding of AUTH-003, confirmed live, carrying the route's code so it folds
into the code finding there. A redirect to any other host (a sign-in provider, the site's
canonical host) is not the parameter at work and does not count. A run that stops could not
check. A refusal
does not clear a route that redirects only after a step the probe cannot take, such as
exchanging a sign-in code; the note says so.
"""
import re
from urllib.parse import quote, urljoin, urlsplit

from checks import auth_003
from lib import finding, probing, scan_bundle, trace

MAX_ROUTES = 10
TARGET_HOST = "stillopen.invalid"
_READ = re.compile(r"""(?:\bget\(\s*["'](\w+)["']|\[\s*["'](\w+)["']\s*\]|\b(?:query|searchParams|args|params)\.(\w+)\b(?!\s*\())""")


def targets(site_host):
    return ["//%s/" % TARGET_HOST, "/\\%s/" % TARGET_HOST, "https://%s/" % TARGET_HOST,
            "https://%s.%s/" % (site_host, TARGET_HOST)]


def redirect_params(ctx, route):
    """The redirect parameters the route's own lines read, in the order they appear."""
    lines = ctx.read(route.file).splitlines()[route.line - 1:route.end]
    found = []
    for groups in _READ.findall("\n".join(lines)):
        name = next(group for group in groups if group)
        if name.lower() in auth_003.REDIRECT_PARAMS and name not in found:
            found.append(name)
    return found


def candidates(scan):
    """[(route, path, [parameter names])] for the GET routes that read a redirect parameter and can be filled."""
    out = []
    for route in scan.routes:
        names = redirect_params(scan.ctx, route)
        path = route.fill(scan.params) if names else None
        if path is not None:
            out.append((route, path, names))
    return out[:MAX_ROUTES]


def elsewhere(client, request_path, answer):
    """The host a 3xx answer sends the visitor to when it is the probe's own target (TARGET_HOST or a name under
    it), else None. A redirect to any other host (a sign-in provider, the site's canonical host) is not the
    parameter at work. The Location is read as browsers read it: tabs and line breaks dropped, a backslash taken
    as a slash, and a run of slashes after the scheme or at the start taken as two."""
    if not 300 <= answer.status < 400:
        return None
    location = re.sub(r"[\t\r\n]", "", answer.headers.get("location", "")).strip().replace("\\", "/")
    if not location:
        return None
    location = re.sub(r"^(?:([a-z][a-z0-9+.-]*:))?/{2,}", lambda match: (match.group(1) or "") + "//", location,
                      flags=re.I)
    base = "%s://%s%s" % (client.scheme, scan_bundle.netloc(client), client.prefix)
    host = (urlsplit(urljoin(base + request_path, location)).hostname or "").lower()
    return host if host == TARGET_HOST or host.endswith("." + TARGET_HOST) else None


def plan(scan):
    found = candidates(scan)
    tries = sum(min(len(names), 2) for _route, _path, names in found) * len(targets(""))
    return tries, ["%d route%s that read a redirect parameter, to %s (cannot resolve)" % (
        len(found), "" if len(found) == 1 else "s", TARGET_HOST)]


def run(scan):
    """P-09: each route that reads a redirect parameter, asked to send the visitor to another site."""
    found = candidates(scan)
    if not found:
        return [finding.result("AUTH-003", "could_not_check", "P-09 found no route whose code reads a redirect "
                                                              "parameter it could fill.")]
    findings, asked, routes, stopped = [], 0, set(), None
    try:
        for route, path, names in found:
            client = scan.client_for(route)
            made = None
            try:
                for name in names[:2]:
                    for target in targets(client.host):
                        request = "%s%s%s=%s" % (path, "&" if "?" in path else "?", quote(name),
                                                 quote(target, safe=""))
                        asked += 1
                        routes.add(route.path)
                        answer = client.fetch("GET", request, account=probing.NOBODY, check_id="AUTH-003")
                        host = elsewhere(client, request, answer)
                        if host:
                            made = _finding(scan, route, request, name, target, answer, host)
                            break
                    if made:
                        break
            except probing.Refused as refused:     # its path is refused, so none of its requests was sent
                asked -= 1
                routes.discard(route.path)
                scan.skip("p09", refused, route)
                continue
            if made:
                findings.append(made)
    except probing.ProbeStop as stop:
        stopped = stop
    tail = " It stopped early: %s." % stopped if stopped is not None else ""
    if findings:
        return [finding.result("AUTH-003", "failed", tail.strip(), findings)]
    if stopped is not None:
        return [finding.result("AUTH-003", "could_not_check", "P-09 stopped after %d request%s to %d route%s: %s."
                               % (asked, "" if asked == 1 else "s", len(routes), "" if len(routes) == 1 else "s",
                                  stopped))]
    return [finding.result("AUTH-003", "passed", "P-09 asked %d route%s %d time%s; none sent a visitor to another "
                                                 "site. A route that redirects only after a step the probe cannot "
                                                 "take, such as exchanging a sign-in code, is not cleared by this.%s"
                           % (len(routes), "" if len(routes) == 1 else "s", asked, "" if asked == 1 else "s", tail))]


def _finding(scan, route, request, name, target, answer, host):
    code = scan.ctx.location(route.file, route.line)
    live = finding.location("http", "GET %s signed out" % request, 2, "HTTP %d\nLocation: %s" % (
        answer.status, answer.headers.get("location", "")), 1)
    steps = [trace.step("entry", "%s reads the redirect parameter %s" % (route.label, name), code),
             trace.step("request", "Asked with %s=%s, it answered %d and sent the visitor to %s" % (
                 name, target, answer.status, host), live, verdict="unsafe", event=answer.event),
             trace.step("impact", "A link on the app's own address sends people to any site, which phishing pages "
                                  "and stolen sign-in links use")]
    return finding.make_finding(
        scan.spec("AUTH-003"), [code, live], "probe", key="P-09 %s %s" % (route.path, name), trace_steps=steps,
        confidence="high", confirmed_live=True,
        title="%s redirects to any site its %s parameter names (confirmed live)" % (route.label, name),
        actually="%s answered %s=%s with a redirect to %s." % (route.label, name, target, host))
