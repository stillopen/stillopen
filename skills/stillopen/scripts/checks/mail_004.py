"""MAIL-004: no CAA record names the certificate authorities that may issue for the domain.

Reads the DNS snapshot. For each domain (the registrable domain of the hosts whose CAA records were asked), a
certificate authority reads CAA at a host, then at each parent up to the domain (RFC 8659, a CNAME followed at the
host itself), and is bound by the first CAA record set it finds. A host is covered when that set holds an issue
record (lib.doh.caa reads each), even `0 issue ";"`, which forbids issuance. It is open when the set holds none
(only iodef or contactemail records, or issuewild, which binds only wildcard names: RFC 8659, 4.2 and 4.3), or when
every name on its climb answered with no record. Otherwise (an answer missing, or one the resolver could not give)
it could not be told.
One finding a domain, at low severity, lists the open hosts. When the live scan's P-08 read the site's certificate,
its finding names the authority the certificate came from in the fix (CAA_DOMAINS).
"""
import collections

from lib import doh, finding, trace

CHECK_ID = "MAIL-004"
# The CAA domain each certificate authority's own documentation gives, by the organization name (O=) in the issuer
# of the certificates it issues (read from its published intermediates on 7 December 2026). Sources are in
# checks/MAIL-004.md.
CAA_DOMAINS = {
    "let's encrypt": "letsencrypt.org",
    "google trust services": "pki.goog",
    "google trust services llc": "pki.goog",
    "digicert inc": "digicert.com",
    "digicert, inc.": "digicert.com",
    "sectigo limited": "sectigo.com",
    "amazon": "amazon.com",
    "globalsign nv-sa": "globalsign.com",
}
Verdict = collections.namedtuple("Verdict", "open covered unknown lines idle")


def domains(table):
    """The registrable domains of the names a reading asked CAA about."""
    return sorted({doh.registrable(name) for name in table.names("CAA")})


def _line(table, name):
    found = table.found(name, "CAA")
    if found is None:
        return "%s CAA: no answer" % name
    if not found:
        return "%s CAA: none" % name
    return "\n".join("%s CAA %s" % (name, record) for record in found)


def _tags(found):
    return sorted({parsed[1] for parsed in map(doh.caa, found) if parsed is not None})


def binds(found, name):
    """True when a CAA record set restricts who may issue for `name`: it holds an issue record, or, for a wildcard
    name, an issuewild record."""
    tags = _tags(found)
    return "issue" in tags or (name.startswith("*.") and "issuewild" in tags)


def judge(table, apex):
    """Verdict(open hosts, covered hosts, hosts it could not tell, record lines, the record sets met on a climb that
    restrict nothing [(name, their tags)]) for one domain."""
    names = [name for name in table.names("CAA") if doh.under(name, apex)]
    if apex not in names:
        names.insert(0, apex)
    open_, covered, unknown, idle = [], [], [], []
    for name in names:
        for step in doh.climb(name, apex):
            found = table.found(step, "CAA")
            if found is None:
                unknown.append(name)
                break
            if found:
                (covered if binds(found, name) else open_).append(name)
                if not binds(found, name) and (step, _tags(found)) not in idle:
                    idle.append((step, _tags(found)))
                break
        else:
            open_.append(name)
    asked = [name for name in names if table.get(name, "CAA") is not None]
    return Verdict(open_, covered, unknown, [_line(table, name) for name in asked], idle)


def caa_domain(issuer):
    """The CAA domain of a certificate authority, from its organization name, or None."""
    return CAA_DOMAINS.get((issuer or "").strip().lower())


def run(ctx, spec):
    table = doh.snapshot_table(ctx.snapshot("dns"))
    if table is None:
        return finding.result(CHECK_ID, "could_not_check", "No DNS snapshot was collected (dnslookup.py), so CAA "
                                                           "was not read (the live scan's P-08 reads it with "
                                                           "--resolver).")
    return results(spec, table)


def results(spec, table, live_steps=None, issuers=None, where=None):
    """The check's result from a reading; live_steps (a function of the domain) and issuers ({domain: the issuing
    organization of a certificate P-08 read there}) come from P-08."""
    found_domains = domains(table)
    if not found_domains:
        return finding.result(CHECK_ID, "could_not_check", "%s holds no CAA answer: run dnslookup.py again with "
                                                           "the site's hostname (--name)." %
                              (where or "The DNS snapshot"))
    findings, unknown, fine = [], [], []
    for apex in found_domains:
        verdict = judge(table, apex)
        if verdict.open:
            here = finding.location("config", "dns: " + apex, 1, "\n".join(verdict.lines), 1)
            findings.append(make(spec, apex, verdict, here, live_steps(apex) if live_steps else None,
                                 (issuers or {}).get(apex)))
        elif verdict.unknown:
            unknown.append("%s (%s)" % (apex, ", ".join(verdict.unknown)))
        else:
            fine.append(apex)
    note = ("Could not tell for %s: a CAA answer is missing." % "; ".join(unknown)) if unknown else ""
    if findings:
        return finding.result(CHECK_ID, "failed", note, findings)
    if unknown:
        return finding.result(CHECK_ID, "could_not_check", note)
    return finding.result(CHECK_ID, "passed", "%s: %s" % (", ".join(fine), spec["passed_note"]) if where else
                          spec["passed_note"])


def make(spec, apex, verdict, here, live=None, issuer=None):
    """The finding for one domain. live: P-08's request steps (confirmed live). issuer: the organization the site's
    certificate names as its issuer, which the fix then names."""
    others = [name for name in verdict.open if name != apex]
    them = "them" if len(verdict.open) > 1 else "it"
    if apex in verdict.open and not verdict.idle:
        where = apex + (", nor on " + _either(others) if others else "")
        hosts = apex if not others else "%s and its hosts" % apex
        setting = "No CAA record on " + where
        actually = "No CAA record on %s, so any certificate authority may issue for %s." % (where, them)
    else:
        hosts = _all(verdict.open)
        said = "; ".join("the CAA records at %s hold only %s" % (name, " and ".join(tags) or "records it cannot read")
                         for name, tags in verdict.idle)
        setting = "No CAA record names a certificate authority for %s: %s, which restricts nothing" % (hosts, said)
        actually = "No CAA record names a certificate authority for %s (%s, which restricts nothing), so any " \
                   "certificate authority may issue for %s." % (hosts, said, them)
    steps = [trace.step("setting", setting, here)]
    steps += list(live or [])
    steps.append(trace.step("impact", "Any certificate authority may issue a certificate for %s, so a mistake at "
                                      "any of them gives someone else a valid certificate for the site" % hosts))
    overrides = {}
    known = caa_domain(issuer)
    if issuer:
        record = '0 issue "%s"' % known if known else '0 issue "<the CAA domain %s documents>"' % issuer
        overrides["fix_prompt"] = (
            "Fix {check_id} ({path}): add a CAA record at %s naming the authority the site's certificate comes from, "
            "%s: %s, then one for each other authority you use, and 0 iodef \"mailto:security@%s\" for reports."
            % (apex, issuer, record, apex))
        overrides["fix_explanation"] = (
            "The site's certificate comes from %s. Publish a CAA record at %s that names it (%s), and one for every "
            "other authority that issues for your hosts, such as the hosting platform's. A record at the domain "
            "covers every host under it." % (issuer, apex, record))
    return finding.make_finding(
        spec, [here], "probe" if live else "config", key=("P-08 " if live else "") + apex, trace_steps=steps,
        confirmed_live=bool(live),
        title="No CAA record names a certificate authority for %s%s" % (apex, " (confirmed live)" if live else ""),
        actually=actually, **overrides)


def _either(names):
    return names[0] if len(names) == 1 else "%s or %s" % (", ".join(names[:-1]), names[-1])


def _all(names):
    return names[0] if len(names) == 1 else "%s and %s" % (", ".join(names[:-1]), names[-1])
