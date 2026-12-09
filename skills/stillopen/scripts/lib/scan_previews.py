"""P-10, preview deployments: does a preview answer a visitor who is not signed in?

The previews are the addresses the user gives (probe.py scan --preview-url, repeatable), each a
target whose host --confirm must repeat. They are not guessed: platforms truncate and hash
preview names, and a guess would send requests to hosts nobody confirmed. Each is asked once,
signed out, and redirects are never followed:

- protected: the platform's own protection, a redirect to its sign-in (Vercel's login or SSO,
  Cloudflare Access at *.cloudflareaccess.com, Netlify's app) or HTTP Basic authentication;
- open: any other 2xx page, a finding of CFG-005, confirmed live, that folds into CFG-005's
  settings finding when there is one;
- anything else (a 401 with no challenge or a page with a password box, which may be the
  app's own sign-in; a 404 for a preview that is gone; a redirect elsewhere; a 5xx, which
  stops that preview only) is listed and not judged.
"""
import re
from urllib.parse import urlsplit

from lib import finding, probing, trace

SIGN_IN = (("vercel.com", ("/login", "/sso-api")), ("cloudflareaccess.com", ("/",)), ("app.netlify.com", ("/",)))
_PASSWORD = re.compile(r"""<input\b[^>]*\btype\s*=\s*["']?password\b""", re.I)
_TITLE = re.compile(r"<title[^>]*>([^<]{0,120})</title>", re.I)


def signs_in(location):
    """True when a redirect's Location is a hosting platform's sign-in: Vercel's login or SSO, Cloudflare Access, or
    Netlify's app (a look-alike such as vercel.com.evil.example does not count)."""
    parts = urlsplit(location)
    host = (parts.hostname or "").lower()
    for name, paths in SIGN_IN:
        if (host == name or host.endswith("." + name)) and (parts.path or "/").startswith(paths):
            return True
    return False


def verdict(answer):
    """("protected", why), ("open", why) or ("other", why) for a preview's answer. Only the platform's own protection
    counts: a redirect to its sign-in, or HTTP Basic authentication. A 401 with no challenge, or a page with a password
    box, may be the app's own sign-in in front of an open deployment, so it is not judged."""
    if answer.status == 401:
        if answer.headers.get("www-authenticate", "").lower().startswith("basic"):
            return "protected", "asks for a password (HTTP Basic)"
        return "other", "answered 401 without a sign-in challenge (it may be the app's own)"
    if 300 <= answer.status < 400:
        location = answer.headers.get("location", "")
        if signs_in(location):
            return "protected", "sends visitors to %s to sign in" % urlsplit(location).hostname.lower()
        host = (urlsplit(location).hostname or "").lower()
        return "other", "redirects to %s" % (host or "a page on the same host")
    if 200 <= answer.status < 300:
        if _PASSWORD.search(answer.text()):
            return "other", "shows a page that asks for a password (the platform's or the app's own)"
        return "open", "answered %d with the site" % answer.status
    return "other", "answered %d" % answer.status


def labels(previews):
    """{client: name}: scheme, host and path, with the port only where two previews would otherwise share a name, so
    each keeps its own finding and the same scan gives the same names."""
    plain = {client: "%s://%s%s" % (client.scheme, client.host, client.prefix) for client in previews}
    counted = {}
    for name in plain.values():
        counted[name] = counted.get(name, 0) + 1
    return {client: client.base if counted[name] > 1 else name for client, name in plain.items()}


def plan(scan):
    count = len(scan.previews)
    if not count:
        return 0, ["not run: no --preview-url"]
    return count, ["%d preview address%s, once each, signed out" % (count, "" if count == 1 else "es")]


def run(scan):
    """P-10: each preview address the user gave, asked once with nobody signed in."""
    if not scan.previews:
        return [finding.result("CFG-005", "could_not_check", "P-10 was not run: give a preview deployment's address "
                                                             "with --preview-url.")]
    findings, protected, others, stopped = [], [], [], None
    names = labels(scan.previews)
    for client in scan.previews:
        name = names[client]
        try:
            answer = client.fetch("GET", "/", account=probing.NOBODY, check_id="CFG-005")
        except probing.Refused as refused:     # a route of the app's the scan may not ask: this preview is not judged
            others.append("%s %s" % (name, refused))
            continue
        except probing.ProbeStop as stop:
            if scan.budget.used >= scan.budget.limit:     # the budget is the run's: nothing more can be asked
                stopped = stop
                break
            others.append("%s stopped: %s" % (name, stop))      # one preview's error: the others are asked
            continue
        kind, why = verdict(answer)
        if kind == "open":
            findings.append(_finding(scan, client, name, answer))
        elif kind == "protected":
            protected.append("%s %s" % (name, why))
        else:
            others.append("%s %s" % (name, why))
    parts = (["protected: %s" % "; ".join(protected)] if protected else []) + \
            (["not judged: %s" % "; ".join(others)] if others else [])
    note = ("P-10: " + "; ".join(parts) + ".") if parts else ""
    if stopped is not None:
        note = (note + " " if note else "") + "P-10 stopped: %s." % stopped
    if findings:
        return [finding.result("CFG-005", "failed", note, findings)]
    if stopped is not None or not protected or others:
        return [finding.result("CFG-005", "could_not_check", note or "P-10 judged no preview.")]
    return [finding.result("CFG-005", "passed", note)]


def _finding(scan, client, name, answer):
    title = _TITLE.search(answer.text())
    shown = ["HTTP %d" % answer.status]
    robots = answer.headers.get("x-robots-tag")
    if robots:
        shown.append("X-Robots-Tag: %s" % robots[:80])
    if title:
        shown.append("<title>%s</title>" % title.group(1).strip())
    where = name + "/"
    live = finding.location("http", "GET %s signed out" % where, 2, "\n".join(shown), 1)
    steps = [trace.step("request", "Asked with nobody signed in, the preview at %s answered %d with the site" % (
                 client.host, answer.status), live, verdict="unsafe", event=answer.event),
             trace.step("impact", "Anyone with the address uses the unreleased build, and whatever data and "
                                  "settings it reaches")]
    return finding.make_finding(
        scan.spec("CFG-005"), [live], "probe", key="P-10 " + name, trace_steps=steps,
        confidence="high", confirmed_live=True,
        title="The preview deployment at %s opens to anyone (confirmed live)" % client.host,
        actually="The preview at %s answered a visitor who was not signed in with the site." % where)
