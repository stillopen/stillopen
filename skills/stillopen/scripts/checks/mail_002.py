"""MAIL-002: a hostname whose CNAME points at something that no longer exists, which someone else can claim.

Reads the DNS snapshot: the hosts are the names whose CNAME was asked, and each is judged from its A answer, where
the resolver follows the chain and gives the last name's status (lib.doh.Table.chain).
- A finding: the chain ends in NXDOMAIN on a name of a platform that hands out names (Azure, Elastic Beanstalk,
  Discourse), whose name anyone can then create (the platform of the name the chain ends at: one on a middle hop
  proves nothing about the end); or the registrable domain the chain ends in has no SOA (NXDOMAIN) under a
  top-level domain that exists: the domain is not registered, and whoever registers it controls the host.
- Not told from DNS: a chain that ends on a platform that answers every name (S3, GitHub Pages, Heroku, Netlify,
  Vercel), where only the host's own page shows whether the name is still claimed (the live scan's P-08 reads it,
  lib.scan_dns); NXDOMAIN on a platform this check does not know; and NOERROR with no address, which zones signed
  online also give for names that do not exist (RFC 9824), so it never proves a name is free.
- Fine: no CNAME, a chain that stays in the host's own domain (when that domain may itself be a public suffix the
  list does not hold, lib.doh.maybe_suffix, the chain is judged as one that leaves it), one that resolves to an
  address elsewhere, and one that ends under a top-level domain no one can register in: a local or reserved one
  (lib.doh.LOCAL_TLDS: .internal, .corp, .home.arpa), never asked about, or one that does not exist.
A host whose answers are missing, or that the resolver could not answer, could not be checked.
"""
import collections
import re

from lib import dnsnames, doh, finding, trace

CHECK_ID = "MAIL-002"
Platform = collections.namedtuple("Platform", "name pattern kind text source")
_TAKEOVER_LIST = "can-i-take-over-xyz, as of February 2025"


def _suffixes(*names):
    return re.compile(r"(?:^|\.)(?:%s)$" % "|".join(re.escape(name) for name in names))


# The platforms this check knows: "names" platforms hand out names that answer NXDOMAIN once released, "page"
# platforms answer every name and show a page of their own for one nobody claims. The list is a starting point;
# each entry names its source.
PLATFORMS = (
    Platform("Azure", _suffixes("azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "blob.core.windows.net",
                                "azure-api.net", "azureedge.net", "azurecontainer.io", "trafficmanager.net"),
             "names", None, "Microsoft, Prevent dangling DNS entries; " + _TAKEOVER_LIST),
    Platform("AWS Elastic Beanstalk", _suffixes("elasticbeanstalk.com"), "names", None, _TAKEOVER_LIST),
    Platform("Discourse", _suffixes("trydiscourse.com"), "names", None, _TAKEOVER_LIST),
    Platform("Amazon S3", re.compile(r"(?:^|\.)s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com$"), "page", "NoSuchBucket",
             _TAKEOVER_LIST),
    Platform("GitHub Pages", _suffixes("github.io"), "page", "There isn't a GitHub Pages site here.", _TAKEOVER_LIST),
    Platform("Heroku", _suffixes("herokuapp.com", "herokudns.com"), "page", "No such app", _TAKEOVER_LIST),
    Platform("Netlify", _suffixes("netlify.app", "netlify.com"), "page", "Not Found - Request ID:", _TAKEOVER_LIST),
    Platform("Vercel", _suffixes("vercel.app", "vercel-dns.com", "now.sh"), "page", "DEPLOYMENT_NOT_FOUND",
             _TAKEOVER_LIST),
)
Verdict = collections.namedtuple("Verdict", "kind why lines platform")


def platform_of(names):
    """The first platform any of these names sits on, or None."""
    for name in names:
        for platform in PLATFORMS:
            if platform.pattern.search(doh.normal_name(name)):
                return platform
    return None


def hosts(table):
    """The hostnames a reading asked about: the names whose CNAME it asked for."""
    return table.names("CNAME")


def judge(table, host):
    """Verdict(kind, why, record lines, platform): kind "finding", "page" (a platform that answers every name: only
    its page tells), "unknown" or "fine"."""
    chain = table.chain(host)
    if chain is None:
        return Verdict("unknown", "%s's A record was not asked" % host, [], None)
    if not chain.hops:
        if chain.status in (0, 3):
            return Verdict("fine", "", [], None)
        return Verdict("unknown", "the resolver could not answer for %s" % host, [], None)
    lines = ["%s CNAME %s" % hop for hop in chain.hops]
    targets = [target for _name, target in chain.hops]
    own = doh.registrable(host)
    if not doh.maybe_suffix(own) and all(doh.under(target, own) for target in targets):
        return Verdict("fine", "", lines, None)
    end = chain.end
    page = next((found for found in map(platform_of, ([target] for target in targets))
                 if found is not None and found.kind == "page"), None)
    hands_out = platform_of([end])
    hands_out = hands_out if hands_out is not None and hands_out.kind == "names" else None
    platform = page or hands_out
    if not doh.public_tld(end):
        lines.append("%s: under .%s, a top-level domain public DNS never holds" % (end, doh.tld(end)))
        return Verdict("fine", "", lines, None)
    if chain.status == 3:
        lines.append("%s: NXDOMAIN, the name does not exist" % end)
    elif chain.status != 0:
        return Verdict("unknown", "the resolver could not follow %s's CNAME (%s)" % (
            host, doh.RCODES.get(chain.status, "status %d" % chain.status)), lines, platform)
    elif chain.addresses:
        lines.append("%s A %s" % (end, ", ".join(chain.addresses)))
    else:
        lines.append("%s: no address" % end)
    base = doh.registrable(end)
    soa = table.get(base, "SOA")
    if soa is not None and soa["status"] == 3 and (doh.maybe_suffix(own) or not doh.under(end, own)):
        lines.append("%s SOA: NXDOMAIN, the domain is not registered" % base)
        top = table.get(doh.tld(base), "SOA")
        if top is not None and top["status"] == 3:
            lines.append(".%s SOA: NXDOMAIN, the top-level domain does not exist, so no one can register %s"
                         % (doh.tld(base), base))
            return Verdict("fine", "", lines, None)
        if top is None or top["status"] != 0:
            return Verdict("unknown", "%s points at %s, whose domain %s is not registered, but whether the top-level "
                                      "domain .%s exists was not read" % (host, end, base, doh.tld(base)),
                           lines, platform)
        return Verdict("finding", "%s points at %s, whose domain %s is not registered: whoever registers it serves "
                                  "%s" % (host, end, base, host), lines, platform)
    if page is not None:
        return Verdict("page", "%s points at %s, which answers every name: only the page at %s tells whether the name "
                               "is still claimed (the live scan's P-08 reads it)" % (host, page.name, host),
                       lines, page)
    if chain.status == 3:
        if hands_out is not None:
            return Verdict("finding", "%s points at %s, a name on %s that no longer exists: whoever creates it "
                                      "serves %s" % (host, end, hands_out.name, host), lines, hands_out)
        return Verdict("unknown", "%s points at %s, which does not exist, on a platform this check does not know"
                       % (host, end), lines, None)
    if not chain.addresses:
        return Verdict("unknown", "%s points at %s, which answers with no address; that does not prove the name is "
                                  "free" % (host, end), lines, platform)
    return Verdict("fine", "", lines, platform)


def run(ctx, spec):
    table = doh.snapshot_table(ctx.snapshot("dns"))
    if table is None:
        return finding.result(CHECK_ID, "could_not_check", "No DNS snapshot was collected (dnslookup.py), so the "
                                                           "hostnames' CNAME records were not read (the live scan's "
                                                           "P-08 reads them with --resolver).")
    missing = [host for host in dnsnames.collect(ctx).hosts if table.get(host, "A") is None]
    return results(spec, table, missing=missing)


def results(spec, table, live_steps=None, pages=None, missing=(), where=None):
    """The check's result from a reading. live_steps (a function of the host) marks P-08's findings confirmed live;
    pages ({host: (finding or None, why it was not judged or None)}) holds P-08's verdicts on platforms' pages;
    missing names the hosts the project names that the reading does not hold, which are not judged."""
    names = hosts(table)
    if not names:
        return finding.result(CHECK_ID, "could_not_check", "%s holds no hostname's CNAME: give dnslookup.py --name "
                                                           "with the app's hostnames." % (where or "The DNS snapshot"))
    pages = pages or {}
    findings, unknown = [], []
    for host in names:
        verdict = judge(table, host)
        if verdict.kind == "finding":
            here = finding.location("config", "dns: " + host, 1, "\n".join(verdict.lines), 1)
            findings.append(make(spec, host, verdict, here, live_steps(host) if live_steps else None))
        elif verdict.kind == "page" and host in pages:
            made, why = pages[host]
            if made is not None:
                findings.append(made)
            elif why:
                unknown.append(why)
        elif verdict.kind in ("page", "unknown"):
            unknown.append(verdict.why)
    if missing:
        unknown.append("%s %s not in %s (run dnslookup.py again)" % (", ".join(missing[:5]), "is" if len(missing) == 1
                                                                       else "are", where or "the DNS snapshot"))
    note = ("Not told from DNS: %s." % "; ".join(unknown)) if unknown else ""
    if findings:
        return finding.result(CHECK_ID, "failed", note, findings)
    if unknown:
        return finding.result(CHECK_ID, "could_not_check", note)
    return finding.result(CHECK_ID, "passed", spec["passed_note"])


def make(spec, host, verdict, here, live=None, page=None):
    """The finding for one host. live: P-08's request steps for the DNS answers. page: (step, location) of the
    platform's own page saying nobody claims the name, which P-08 read; either marks the finding confirmed live."""
    confirmed = bool(live) or page is not None
    if page is None:
        steps = [trace.step("setting", verdict.why, here)]
        title, actually = "%s points at a name that no longer exists" % host, verdict.why + "."
    else:
        steps = [trace.step("setting", "%s points at %s, which answers every name" % (host, verdict.platform.name),
                            here)]
        title = "%s points at a %s name nobody claims" % (host, verdict.platform.name)
        actually = "%s points at %s, whose page for it says nobody claims the name (%s): whoever claims it serves " \
                   "%s." % (host, verdict.platform.name, verdict.platform.text, host)
    steps += list(live or [])
    locations = [here]
    if page is not None:
        steps.append(page[0])
        locations.append(page[1])
    steps.append(trace.step("impact", "Whoever claims the name serves their own pages, scripts and sign-in forms at "
                                      "%s, with the app's cookies for the domain" % host))
    return finding.make_finding(
        spec, locations, "probe" if confirmed else "config", key=("P-08 " if confirmed else "") + host,
        trace_steps=steps, confirmed_live=confirmed, title=title + (" (confirmed live)" if confirmed else ""),
        actually=actually)
