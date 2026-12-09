"""MAIL-001: mail that can pass as the app's domain, from its SPF and DMARC records.

Reads the DNS snapshot (dnslookup.py piped into snapshot.py dns answers). The mail domains are the names whose own
TXT records and _dmarc record were asked: the apex of the site and each sender address's domain. For each,
one finding names every problem:
- DMARC: no record; two records (both are discarded, so there is no policy, RFC 9989); p=none, or no valid p, or a
  policy its testing mode (t=y) or pct=0 (receivers that follow RFC 7489 apply it to no mail) lowers to none; under
  an enforced p, sp=none (subdomains) and np=none (names that do not exist), each named. A subdomain with no record
  of its own reads its registrable domain's (sp, else p);
- SPF (RFC 7208): no record; two records (permerror); +all or ?all, or no all at all (which acts like ?all), read
  through a redirect, and a term reached before it that passes every sender (an include whose own record ends in
  +all, ip4:0.0.0.0/0, ip6:::/0); more than ten DNS lookups, an include reached twice counted twice (permerror); an
  include or redirect target that is not a domain name, does not hold exactly one SPF record, or leads back into
  the record (permerror); ptr, which should not be published.
DKIM is not judged: its selectors cannot be discovered. A domain whose answers are missing, or that the resolver
could not answer, could not be checked, and neither could one that does not exist (NXDOMAIN). The live scan's
P-08 reads the same records live (lib.scan_dns) and builds its finding with make().
"""
import collections

from lib import dnsnames, doh, finding, trace

CHECK_ID = "MAIL-001"
LEVELS = ("none", "quarantine", "reject")
Verdict = collections.namedtuple("Verdict", "problems lines lit unknown labels")


def mail_domains(table):
    """The mail domains a reading asked about: the names whose own TXT records and _dmarc record it asked for (a
    subdomain's registrable domain asked only for its DMARC record is not one)."""
    prefix = "_dmarc."
    asked = set(table.names("TXT"))
    return sorted({name[len(prefix):] for name in asked if name.startswith(prefix) and name[len(prefix):] in asked},
                  key=lambda name: (doh.registrable(name), name.count("."), name))


def _level(value):
    value = (value or "").strip().lower()
    return value if value in LEVELS else None


def _dmarc(table, domain):
    """(problems, short labels, record lines, why it could not tell or None)."""
    own = table.found("_dmarc." + domain, "TXT")
    if own is None:
        return [], [], [], "the resolver gave no answer for _dmarc.%s" % domain
    found, at = doh.dmarc_records(own), domain
    org = doh.registrable(domain)
    if not found and org != domain:
        inherited = table.found("_dmarc." + org, "TXT")
        if inherited is None:
            return [], [], [], "the resolver gave no answer for _dmarc.%s" % org
        found, at = doh.dmarc_records(inherited), org
    lines = ['_dmarc.%s TXT "%s"' % (at, record) for record in found] or ["_dmarc.%s TXT: no DMARC record" % domain]
    if not found:
        return ["no DMARC record, so receivers have no policy for mail that fails SPF and DKIM"], \
               ["no DMARC record"], lines, None
    if len(found) > 1:
        return ["%d DMARC records, which receivers discard, so there is no policy" % len(found)], \
               ["two DMARC records"], lines, None
    tags = doh.dmarc_tags(found[0])
    testing = tags.get("t", "").strip().lower() == "y"
    pct = tags.get("pct", "").strip()
    sampled = pct.isascii() and pct.isdigit() and int(pct) == 0

    def effective(level):
        return LEVELS[max(0, LEVELS.index(level) - 1)] if (testing or sampled) and level else level

    def shown(tag, level):
        """How a policy reads: "sp=none", or "sp=quarantine with t=y" when the testing mode or pct=0 lowers it."""
        if level is None:
            return "%s=%s" % (tag, tags.get(tag) or "missing")
        if effective(level) == level:
            return "%s=%s" % (tag, level)
        return "%s=%s with %s" % (tag, level, "t=y" if testing else "pct=0")

    p = _level(tags.get("p"))
    if at != domain:
        tag = "sp" if _level(tags.get("sp")) else "p"
        level = _level(tags.get(tag))
        if effective(level) in ("none", None):
            return ["%s has no DMARC record of its own, and %s's record lets its mail through (%s)"
                    % (domain, org, shown(tag, level))], ["DMARC of %s" % org], lines, None
        return [], [], lines, None
    if p is None:
        return ["the DMARC record has no valid policy (p), which receivers treat as none"], ["DMARC without p"], \
               lines, None
    if effective(p) == "none":
        if p == "none":
            return ["DMARC is p=none, which only reports: mail that fails SPF and DKIM is still delivered"], \
                   ["DMARC p=none"], lines, None
        if testing:
            return ["DMARC's testing mode (t=y) applies p=quarantine as none, so failing mail is still delivered"], \
                   ["DMARC t=y"], lines, None
        return ["DMARC's pct=0 applies p=quarantine to no mail, which receivers that follow RFC 7489 treat as none, "
                "so failing mail is still delivered"], ["DMARC pct=0"], lines, None
    problems, labels = [], []
    sp, np = _level(tags.get("sp")), _level(tags.get("np"))
    if sp and effective(sp) == "none":
        problems.append("DMARC leaves subdomains at %s, so mail from any subdomain is delivered" % shown("sp", sp))
        labels.append("DMARC " + shown("sp", sp))
    if np and effective(np) == "none":
        problems.append("DMARC leaves names that do not exist at %s, so mail from made-up subdomains is delivered"
                        % shown("np", np))
        labels.append("DMARC " + shown("np", np))
    return problems, labels, lines, None


def _spf(table, domain):
    """(problems, short labels, record lines, why it could not tell or None)."""
    texts = table.found(domain, "TXT")
    if texts is None:
        return [], [], [], "the resolver gave no answer for %s's TXT records" % domain
    found = doh.spf_records(texts)
    lines = ['%s TXT "%s"' % (domain, record) for record in found] or ["%s TXT: no SPF record" % domain]
    if not found:
        return ["no SPF record, so receivers cannot tell the servers that send its mail from any other"], \
               ["no SPF record"], lines, None
    if len(found) > 1:
        return ["%d SPF records, so every SPF check ends in an error (permerror)" % len(found)], \
               ["two SPF records"], lines, None
    walk = doh.spf_walk(domain, lambda name: table.get(name, "TXT"))
    problems, labels, unknown = [], [], []
    terms = doh.spf_terms(found[0])
    written = any(kind == "mechanism" and name == "all" for kind, _q, name, _v in terms)
    redirected = any(kind == "modifier" and name == "redirect" for kind, _q, name, _v in terms)
    decided = walk.decided_by
    over = walk.lookups > doh.MAX_LOOKUPS
    if walk.all_qualifier == "+" and decided == "all":
        problems.append("SPF ends in +all, which lets every server on the internet send as it")
        labels.append("SPF +all")
    elif walk.all_qualifier == "+":
        include = "include:" in decided
        problems.append("SPF's %s %s, so every server on the internet can send as it" % (
            decided, "passes every server" if include else "covers every address"))
        labels.append("SPF include that passes everyone" if include else "SPF " + decided)
    elif walk.all_qualifier == "?" and decided not in (None, "all"):
        problems.append("SPF's %s matches every server with a neutral result, which says nothing about other servers"
                        % decided)
        labels.append("SPF ?all")
    elif walk.all_qualifier == "?":
        if written or redirected:
            problems.append("SPF ends in ?all, which says nothing about other servers")
            labels.append("SPF ?all")
        else:
            problems.append("SPF has no all, so other servers get a neutral result, as with ?all")
            labels.append("SPF without all")
    elif walk.all_qualifier is None and not (walk.invalid or walk.broken or walk.loops or over or walk.macros):
        unknown.append("the end of %s's SPF record (its redirect target was not read)" % domain)
    broken = []
    if walk.invalid:
        broken.append("SPF's %s %s not a domain name, a syntax error" % (
            _and(walk.invalid), "is" if len(walk.invalid) == 1 else "are"))
        labels.append("SPF target that is not a domain")
    if walk.broken:
        broken.append("SPF's %s" % _and(["%s %s" % pair for pair in walk.broken]))
        labels.append("SPF target without one SPF record")
    if walk.loops:
        broken.append("SPF's %s %s back into a record it is part of, whose lookups never end" % (
            _and(walk.loops), "leads" if len(walk.loops) == 1 else "lead"))
        labels.append("SPF loop")
    problems += ["%s, so checks end in an error (permerror)" % text for text in broken]
    if over:
        problems.append("SPF needs %s%d DNS lookups, more than the %d allowed, so checks end in an error (permerror)"
                        % ("at least " if walk.missing else "", walk.lookups, doh.MAX_LOOKUPS))
        labels.append("SPF over %d lookups" % doh.MAX_LOOKUPS)
    elif walk.missing:
        unknown.append("%s's SPF lookups (%s not read)" % (domain, ", ".join(walk.missing[:3])))
    if walk.ptr:
        problems.append("SPF uses ptr, which RFC 7208 says not to publish: it is slow and unreliable")
        labels.append("SPF ptr")
    if walk.macros and not problems:
        unknown.append("%s's SPF lookups (targets written with macros: %s)" % (domain, ", ".join(walk.macros[:2])))
    return problems, labels, lines, "; ".join(unknown) or None


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else "%s and %s" % (", ".join(items[:-1]), items[-1])


def judge(table, domain):
    """Verdict(problems, record lines, the line to light, why some of it could not be told, short labels)."""
    row = table.get(domain, "TXT")
    if row is not None and row["status"] == 3:
        return Verdict([], [], 1, "%s does not exist in DNS" % domain, [])
    dmarc = _dmarc(table, domain)
    spf = _spf(table, domain)
    lines = dmarc[2] + spf[2]
    lit = 1 if dmarc[0] else len(dmarc[2]) + 1
    unknown = "; ".join(part for part in (dmarc[3], spf[3]) if part) or None
    return Verdict(dmarc[0] + spf[0], lines, lit, unknown, dmarc[1] + spf[1])


def run(ctx, spec):
    table = doh.snapshot_table(ctx.snapshot("dns"))
    if table is None:
        return finding.result(CHECK_ID, "could_not_check", "No DNS snapshot was collected (dnslookup.py), so SPF and "
                                                           "DMARC were not read (the live scan's P-08 reads them "
                                                           "with --resolver).")
    held = set(mail_domains(table))
    return results(spec, table, None, missing=[name for name in dnsnames.collect(ctx).mail if name not in held])


def results(spec, table, live_steps=None, missing=(), where=None):
    """The check's result from a reading. live_steps: P-08's request steps for a domain (a function of the
    domain), or None for the snapshot; missing: the mail domains the project names that the reading does not hold,
    which are not judged; where names the reading in a reason."""
    domains = mail_domains(table)
    if not domains:
        return finding.result(CHECK_ID, "could_not_check", "%s holds no mail domain (no _dmarc record was asked "
                                                           "about): give dnslookup.py --name with the domain your "
                                                           "mail comes from." % (where or "The DNS snapshot"))
    findings, unknown, fine = [], [], []
    for domain in domains:
        verdict = judge(table, domain)
        if verdict.unknown:
            unknown.append(verdict.unknown)
        if verdict.problems:
            here = finding.location("config", "dns: " + domain, verdict.lit, "\n".join(verdict.lines), 1)
            findings.append(make(spec, domain, verdict, here, live_steps(domain) if live_steps else None))
        elif not verdict.unknown:
            fine.append(domain)
    if missing:
        unknown.append("%s %s not in %s (run dnslookup.py again)" % (", ".join(missing[:5]), "is" if len(missing) == 1
                                                                       else "are", where or "the DNS snapshot"))
    note = ("Could not tell: %s." % "; ".join(unknown)) if unknown else ""
    if findings:
        return finding.result(CHECK_ID, "failed", note, findings)
    if unknown:
        return finding.result(CHECK_ID, "could_not_check", note)
    return finding.result(CHECK_ID, "passed", "%s: %s" % (", ".join(fine), spec["passed_note"]) if where else
                          spec["passed_note"])


def make(spec, domain, verdict, here, live=None):
    """The finding for one domain; live, P-08's request steps, marks it confirmed live."""
    steps = [trace.step("setting", "The DNS of %s: %s" % (domain, "; ".join(verdict.problems)), here)]
    steps += list(live or [])
    steps.append(trace.step("impact", "Anyone sends mail as %s, and receivers deliver it as genuine" % domain))
    return finding.make_finding(
        spec, [here], "probe" if live else "config", key=("P-08 " if live else "") + domain, trace_steps=steps,
        confirmed_live=bool(live),
        title="SPF and DMARC of %s: %s%s" % (domain, ", ".join(verdict.labels), " (confirmed live)" if live else ""),
        actually="%s: %s." % (domain, "; ".join(verdict.problems)))
