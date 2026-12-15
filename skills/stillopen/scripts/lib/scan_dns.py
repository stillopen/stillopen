"""P-08, DNS and TLS: the email and domain checks asked live, and the certificates of the hosts the user confirmed.

- DNS. With --resolver (cloudflare or google), the scan asks that DNS-over-HTTPS resolver the questions dnslookup.py
  asks (lib.doh.gather: GET, one at a time, at most 120, within the scan's budget and pace) about the names the
  project names (lib.dnsnames) and the scan's own hostnames. The resolver's host is a target like any other, so
  --confirm must repeat it. The answers are judged as MAIL-001, MAIL-002 and MAIL-004 judge the DNS snapshot; a
  finding is confirmed live and takes the place of the settings finding about the same name, and the names the
  live answers find nothing wrong with go to the fragment's meta (dns_passed), so merge.py drops a settings finding
  about them as out of date. A reading cut short (the limit, the budget, or three questions with no answer) never
  passes. The plan names every name it will ask about.
- Pages. A confirmed host (a target, or a --host) whose CNAME chain ends on a platform that answers every name (S3,
  GitHub Pages, Heroku, Netlify, Vercel) is asked for its page once, signed out. The platform's "nothing here" text
  on a 404 answer is a MAIL-002 finding, confirmed live (a page that only quotes the text, such as the platform's
  own error reference, is not); a 2xx page means the name is claimed; anything else is not judged.
  The chain comes from the live answers or, without --resolver, from the DNS snapshot. A DNS answer never leads to
  a request to a host the user did not confirm.
- TLS. Each confirmed HTTPS host (the site, the API, each preview and each --host; not the Supabase project, whose
  certificate is Supabase's) gets a handshake with verification on and, when that fails, one with it off, to read
  the certificate (lib.certinfo). Each handshake counts against the budget and keeps the scan's pace (--rate), as a
  request does. A certificate that cannot be read or judged is reported as not read; the other hosts and the DNS
  checks keep their results. Expired, not yet valid, or not for this host is a MAIL-003 finding. Otherwise, with L
  the certificate's lifetime and R the time left, R under a third of L and under 30 days (half of L when L is under
  10 days) is one too: renewal should already have happened. One finding a certificate, naming the hosts that
  served it. The issuer's organization names the authority in MAIL-004's fix. The reader is Scan.tls_reader, which
  the tests and the demo replace.
"""
import calendar
import datetime
import socket
import ssl
import threading
import time
from urllib.parse import quote, urlsplit

from checks import mail_001, mail_002, mail_004
from lib import certinfo, dnsnames, doh, finding, probing, trace

DAY = 86400.0
TLS_TIMEOUT = 10.0
TLS_DEADLINE = 30.0     # seconds for one handshake, connecting included
MAX_FAILURES = 3
# OpenSSL's verify codes (X509_V_ERR_*), as ssl.SSLCertVerificationError.verify_code gives them.
NOT_YET_VALID, EXPIRED, MISMATCH = 9, 10, 62
_CHECK_OF = {"TXT": "MAIL-001", "CAA": "MAIL-004"}
# RFC 5280, 4.1.2.5: a certificate with no expiry date says notAfter 99991231235959Z.
NO_EXPIRY = calendar.timegm((9999, 12, 31, 23, 59, 59, 0, 0, 0))
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
           "November", "December")


def read_certificate(host, port, timeout, take):
    """The certificate a host serves: {"der": DER bytes or None, "error": (verify code, message) or None, "failure":
    the kind of error that stopped the handshake, or None}. take() is called before each handshake: one with
    verification on and, when that fails, one with it off to read the certificate anyway."""
    take()
    try:
        return {"der": _handshake(host, port, timeout, True), "error": None, "failure": None}
    except ssl.SSLCertVerificationError as exc:
        error = (exc.verify_code, exc.verify_message)
    except (OSError, ValueError) as exc:
        return {"der": None, "error": None, "failure": probing.error_kind(exc)}
    take()
    try:
        return {"der": _handshake(host, port, timeout, False), "error": error, "failure": None}
    except (OSError, ValueError) as exc:
        return {"der": None, "error": error, "failure": probing.error_kind(exc)}


def _handshake(host, port, timeout, verify):
    """The DER certificate of one handshake, connecting and handshaking within TLS_DEADLINE whatever the host does: a
    host that answers a byte at a time, or has many addresses that never answer, cannot hold the scan."""
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    end = time.monotonic() + TLS_DEADLINE
    addresses = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    with probing.connect_within(addresses, timeout, end) as sock:
        timer = threading.Timer(max(0.0, end - time.monotonic()), probing.shut, args=(sock,))
        timer.daemon = True
        timer.start()
        try:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return tls.getpeercert(binary_form=True)
        finally:
            timer.cancel()


def _targets(scan):
    """The scan's own clients, the Supabase project's left out."""
    return [client for client in [scan.site, scan.api] + list(scan.previews) if client is not None]


def confirmed_names(scan):
    """The hostnames the user confirmed that may be the app's own: the targets' and each --host, in order."""
    found = []
    for name in [client.host for client in _targets(scan)] + list(scan.extra_hosts):
        name = doh.normal_name(name)
        if dnsnames.usable(name) and name not in found:
            found.append(name)
    return found


def tls_hosts(scan):
    """(host, port) for each confirmed HTTPS host: the HTTPS targets and each --host on 443."""
    found = []
    for client in _targets(scan):
        if client.scheme == "https" and (client.host, client.port or 443) not in found:
            found.append((client.host, client.port or 443))
    for host in scan.extra_hosts:
        if (host, 443) not in found:
            found.append((host, 443))
    return found


def names(scan):
    return dnsnames.collect(scan.ctx, extra=confirmed_names(scan))


def plan(scan):
    notes, count = [], 0
    if scan.resolver is not None:
        found = names(scan)
        count += doh.MAX_QUERIES
        listed = sorted(set(found.hosts) | set(found.mail), key=lambda name: (doh.registrable(name), name))
        notes.append("asks %s about %d hostname%s and %d mail domain%s (%s), at most %d questions" % (
            scan.resolver.host, len(found.hosts), "" if len(found.hosts) == 1 else "s", len(found.mail),
            "" if len(found.mail) == 1 else "s", ", ".join(listed) or "none", doh.MAX_QUERIES))
    else:
        notes.append("DNS not asked: give --resolver cloudflare or google, and --confirm its host")
    pages = confirmed_names(scan)
    if pages:
        count += len(pages)
        notes.append("asks %s for its page when its DNS points at a platform that answers every name"
                     % _either(pages))
    hosts = tls_hosts(scan)
    if hosts:
        count += 2 * len(hosts)
        notes.append("a TLS handshake with %s, at the scan's pace" % ", ".join("%s:%d" % host for host in hosts))
    else:
        notes.append("no HTTPS host to read a certificate from")
    return count, notes


def run(scan):
    """P-08: DNS through the resolver, the platforms' pages and the certificates."""
    found = names(scan)
    live, events, stopped = (None, {}, None)
    if scan.resolver is not None:
        live, events, stopped = _ask(scan, found)
    table = live if live is not None else doh.snapshot_table(scan.ctx.snapshot("dns"))
    pages, page_stop = _pages(scan, table, events)
    reads, tls_stop = _read_certificates(scan)
    issuers = {}
    for item in reads:
        if item.get("cert") is not None and item["cert"].issuer_o:
            issuers.setdefault(doh.registrable(item["host"]), item["cert"].issuer_o)
    results = _dns_results(scan, live, events, stopped, pages, page_stop, issuers)
    if live is not None:
        scan.dns_passed.update(passed(live, pages))
    results.append(_mail_003(scan, reads, tls_stop))
    return results


def passed(table, pages):
    """{check id: [the names the live answers find nothing wrong with]}: merge.py drops a settings finding about one
    of them, which the snapshot read before it was fixed."""
    def host_fine(host):
        verdict = mail_002.judge(table, host)
        return verdict.kind == "fine" or (verdict.kind == "page" and pages.get(host) == (None, None))

    def mail_fine(domain):
        verdict = mail_001.judge(table, domain)
        return not (verdict.problems or verdict.unknown)

    def caa_fine(apex):
        verdict = mail_004.judge(table, apex)
        return not (verdict.open or verdict.unknown)

    found = {"MAIL-001": [domain for domain in mail_001.mail_domains(table) if mail_fine(domain)],
             "MAIL-002": [host for host in mail_002.hosts(table) if host_fine(host)],
             "MAIL-004": [apex for apex in mail_004.domains(table) if caa_fine(apex)]}
    return {check_id: names for check_id, names in found.items() if names}


def _ask(scan, found):
    """(the Table of the live answers, {(name, type): activity event}, why it stopped early or None)."""
    client, events, failed = scan.resolver, {}, []

    def ask(name, kind):
        query = "?name=%s&type=%s" % (quote(name, safe="._-"), kind)
        try:
            answer = client.fetch("GET", query, headers={"Accept": "application/dns-json"},
                                  check_id=_CHECK_OF.get(kind, "MAIL-002"), label=client.prefix + query)
        except probing.ProbeStop as stop:
            raise doh.Stop(str(stop))
        try:
            _data, row = doh.checked(client.host, answer.status, answer.body, name, kind)
        except doh.Failed as exc:
            failed.append(str(exc))
            if len(failed) >= MAX_FAILURES:
                raise doh.Stop("%d questions got no usable answer (%s)" % (len(failed), failed[-1]))
            return None
        events[(row["name"], kind)] = answer.event
        return row

    rows, stopped = doh.gather(found.hosts, found.mail, ask)     # the budget's own stop ends it (ask above)
    if failed and not stopped:
        stopped = "%d question%s got no usable answer (%s)" % (len(failed), "" if len(failed) == 1 else "s", failed[-1])
    return doh.Table(rows), events, stopped


def _steps(scan, events, questions):
    """Request steps for the questions P-08 asked, in order: [(name, type)]."""
    steps = []
    for name, kind in questions:
        event = events.get((name, kind))
        if event is not None:
            steps.append(trace.step("request", "Asked %s for the %s records of %s" % (scan.resolver.host, kind, name),
                                    verdict="unsafe", event=event))
    return steps


def _dns_results(scan, live, events, stopped, pages, page_stop, issuers):
    where = "P-08's DNS answers"
    if live is None:
        why = "P-08 did not ask DNS: give --resolver (cloudflare or google) and --confirm its host."
        results = [finding.result("MAIL-001", "could_not_check", why), finding.result("MAIL-004", "could_not_check", why)]
        made = [item for item, _why in pages.values() if item is not None]
        claimed = sorted(host for host, (item, said) in pages.items() if item is None and not said)
        notes = ["P-08 read the page of %s: the name is claimed." % _either(claimed)] if claimed else []
        notes += ["P-08: %s." % said for _item, said in pages.values() if said]
        if page_stop:
            notes.append("P-08 stopped: %s." % page_stop)
        if made:
            results.append(finding.result("MAIL-002", "failed", " ".join(notes), made))
        else:
            results.append(finding.result("MAIL-002", "could_not_check", " ".join([why] + notes)))
        return results

    def dmarc(domain):
        return _steps(scan, events, [(domain, "TXT"), ("_dmarc." + domain, "TXT")])

    def host(name):
        chain = live.chain(name)
        asked = [(name, "A")] + ([(doh.registrable(chain.end), "SOA")] if chain and chain.hops else [])
        return _steps(scan, events, asked)

    def caa(apex):
        return _steps(scan, events, [(apex, "CAA")])

    results = [mail_001.results(scan.spec("MAIL-001"), live, dmarc, where=where),
               mail_002.results(scan.spec("MAIL-002"), live, host, pages, where=where),
               mail_004.results(scan.spec("MAIL-004"), live, caa, issuers, where=where)]
    if stopped or page_stop:
        why = "P-08 stopped early: %s." % (stopped or page_stop)
        results = [finding.result(result["id"], "could_not_check", _join(result["reason"], why))
                   if result["outcome"] == "passed" else
                   dict(result, reason=_join(result["reason"], why)) for result in results]
    return results


def _pages(scan, table, events):
    """({host: (finding or None, why it was not judged or None)}, why it stopped or None) for each confirmed host
    whose CNAME chain ends on a platform that answers every name."""
    pages, stopped = {}, None
    if table is None:
        return pages, None
    clients = {client.host: client for client in _targets(scan)}
    for host in confirmed_names(scan):
        verdict = mail_002.judge(table, host)
        if verdict.kind != "page":
            continue
        client = clients.get(host) or scan.client_for_host(host)
        shown = "%s://%s%s/" % (client.scheme, host, client.prefix) if host in clients else "https://%s/" % host
        try:
            answer = client.fetch("GET", "/", account=probing.NOBODY, check_id="MAIL-002")
        except probing.Refused as refused:
            pages[host] = (None, "the page of %s was not read (%s)" % (host, refused))
            continue
        except probing.ProbeStop as stop:
            pages[host] = (None, "the page of %s was not read (%s)" % (host, stop))
            if scan.budget.used >= scan.budget.limit:
                stopped = str(stop)
                break
            continue
        text = answer.text()
        if answer.status == 404 and verdict.platform.text in text:
            pages[host] = (_page_finding(scan, events, host, verdict, answer, shown), None)
        elif 200 <= answer.status < 300:
            pages[host] = (None, None)
        else:
            pages[host] = (None, "%s answered %d without %s's text for a name nobody claims" % (
                host, answer.status, verdict.platform.name))
    return pages, stopped


def _page_finding(scan, events, host, verdict, answer, shown_url):
    here = finding.location("config", "dns: " + host, 1, "\n".join(verdict.lines), 1)
    line = next((part.strip() for part in answer.text().splitlines() if verdict.platform.text in part),
                verdict.platform.text)
    shown = "HTTP %d\n%s" % (answer.status, _clean(line)[:160])
    page = finding.location("http", "GET %s signed out" % shown_url, 2, shown, 1)
    step = trace.step("request", "Asked signed out, %s answered %d with %s's page for a name nobody claims (%s)" % (
        host, answer.status, verdict.platform.name, verdict.platform.text), page, verdict="unsafe",
        event=answer.event)
    live = None
    if scan.resolver is not None:
        live = _steps(scan, events, [(host, "A")])
    return mail_002.make(scan.spec("MAIL-002"), host, verdict, here, live=live, page=(step, page))


def _clean(text):
    return "".join(char if char.isprintable() else "?" for char in text)


def _paced(scan):
    """take() for the handshakes: the budget, then the scan's pace between one handshake and the next, as
    probing.Client keeps it for requests (none for a host on this machine, as the tests' addresses are)."""
    interval = 1.0 / min(probing.MAX_RATE, max(0.1, float(scan.rate)))
    state = {"last": None}

    def pace(host):
        local = urlsplit(scan.addresses.get(host) or "https://%s" % host).hostname in probing.LOCAL_HOSTS

        def take():
            scan.budget.take()
            if not local and state["last"] is not None:
                wait = interval - (time.monotonic() - state["last"])
                if wait > 0:
                    time.sleep(wait)
            state["last"] = time.monotonic()
        return take
    return pace


def _read_certificates(scan):
    """([{"host", "port", "cert", "error", "failure", "event"}], why it stopped or None)."""
    reads, stopped = [], None
    pace = _paced(scan)
    for host, port in tls_hosts(scan):
        started = time.monotonic()
        try:
            got = scan.tls_reader(host, port, TLS_TIMEOUT, pace(host))
        except probing.ProbeStop as stop:
            stopped = str(stop)
            break
        cert, failure = None, got.get("failure")
        if got.get("der") is not None:
            try:
                cert = certinfo.parse(got["der"])
                valid_to = _date(cert.not_after)
            except (ValueError, OverflowError, OSError) as exc:
                cert, failure = None, "the certificate could not be read (%s)" % exc
        if cert is not None:
            said = "certificate %s, valid to %s" % ("verified" if not got.get("error") else "did not verify", valid_to)
        else:
            said = "failed (%s)" % (failure or "no certificate")
        event = scan.recorder.add("probe", "probe.request", "TLS handshake with %s:%d: %s" % (host, port, said),
                                  check_id="MAIL-003", duration_ms=round((time.monotonic() - started) * 1000),
                                  url="https://%s:%d/" % (host, port))
        reads.append({"host": host, "port": port, "cert": cert, "error": got.get("error"), "failure": failure,
                      "event": event})
    return reads, stopped


def judge_certificate(cert, error, now):
    """([(what is wrong, in a few words)], how long it has) for a certificate one host served. The lifetime counts
    notAfter itself, which RFC 5280 includes, so a 90-day certificate is 90 days, not one second less."""
    problems = []
    code = error[0] if error else None
    if code == MISMATCH:
        problems.append(("is not valid for this host", "is not for this host"))
    if now > cert.not_after:
        problems.append(("expired on %s" % _date(cert.not_after), "has expired"))
    elif now < cert.not_before:
        problems.append(("is not valid until %s" % _date(cert.not_before), "is not valid yet"))
    elif code == EXPIRED:
        problems.append(("has an expired certificate in its chain", "has an expired chain"))
    elif code == NOT_YET_VALID:
        problems.append(("has a certificate in its chain that is not valid yet", "has a chain not valid yet"))
    lifetime, left = cert.not_after + 1 - cert.not_before, cert.not_after + 1 - now
    if cert.not_after >= NO_EXPIRY:
        span = "no expiry date (notAfter 99991231235959Z, RFC 5280), issued on %s" % _date(cert.not_before)
    elif left > 0:
        span = "%s left of %s, issued on %s" % (_days(left), _days(lifetime), _date(cert.not_before))
    else:
        span = "a %s certificate issued on %s" % (_days(lifetime, "-day"), _date(cert.not_before))
    due = lifetime / 2 if lifetime < 10 * DAY else lifetime / 3
    if not problems and left < due and left < 30 * DAY:
        problems.append(("runs out in %s and should already have been renewed, with %s of its lifetime left" % (
            _days(left), "half" if lifetime < 10 * DAY else "a third"), "runs out in %s" % _days(left)))
    return problems, span


def _mail_003(scan, reads, stopped):
    spec, now = scan.spec("MAIL-003"), scan.clock()
    by_cert, unread, fine = {}, [], []
    for item in reads:
        cert, error = item["cert"], item["error"]
        if cert is None:
            unread.append("%s:%d (%s)" % (item["host"], item["port"], item["failure"] or "no certificate"))
            continue
        try:
            problems, span = judge_certificate(cert, error, now)
        except (ValueError, OverflowError, OSError, TypeError) as exc:
            unread.append("%s:%d (the certificate could not be judged: %s)" % (item["host"], item["port"],
                                                                              probing.error_kind(exc)))
            continue
        code = error[0] if error else None
        if not problems and code is not None:
            unread.append("%s:%d (the certificate did not verify: %s)" % (item["host"], item["port"],
                                                                         _clean(str(error[1]))[:120]))
        elif problems:
            group = by_cert.setdefault((cert.sha256, tuple(problems)),
                                       {"cert": cert, "problems": problems, "span": span, "reads": []})
            group["reads"].append(item)
        else:
            fine.append("%s (%s)" % (item["host"], span))
    findings = [_tls_finding(scan, spec, group) for group in by_cert.values()]
    notes = []
    if unread:
        notes.append("not read: %s" % "; ".join(unread))
    if stopped:
        notes.append("stopped: %s" % stopped)
    note = ("P-08: " + "; ".join(notes) + ".") if notes else ""
    if findings:
        return finding.result("MAIL-003", "failed", note, findings)
    if not reads and not stopped:
        return finding.result("MAIL-003", "could_not_check", "P-08 had no HTTPS host to read a certificate from: the "
                                                             "targets are not HTTPS, and no --host was given.")
    if notes or not fine:
        return finding.result("MAIL-003", "could_not_check", note or "P-08 read no certificate.")
    return finding.result("MAIL-003", "passed", "P-08: the certificates of %s are valid for their hosts." %
                          "; ".join(fine))


def _tls_finding(scan, spec, group):
    cert, problems, reads = group["cert"], group["problems"], group["reads"]
    hosts = [item["host"] for item in reads]
    names = _either(hosts) if len(hosts) == 1 else "%s and %s" % (", ".join(hosts[:-1]), hosts[-1])
    shown = ["subject: %s" % (cert.subject_cn or "(none)"),
             "issuer: %s%s" % (cert.issuer_o or "(no organization)", " (%s)" % cert.issuer_cn if cert.issuer_cn else ""),
             "not before: %s" % _stamp(cert.not_before), "not after: %s" % _stamp(cert.not_after)]
    error = next((item["error"] for item in reads if item["error"]), None)
    if error:
        shown.append("verification: %s" % _clean(str(error[1]))[:120])
    first = reads[0]
    live = finding.location("http", "TLS %s:%d" % (first["host"], first["port"]), 2,
                            "TLS handshake\n" + "\n".join(shown), 1)
    wrong = " and ".join(long for long, _short in problems)
    steps = [trace.step("request", "The TLS handshake with %s:%d gave a certificate that %s" % (
        item["host"], item["port"], wrong), live if index == 0 else None, verdict="unsafe",
        event=item["event"]) for index, item in enumerate(reads)]
    steps.append(trace.step("impact", "Browsers refuse the site with a warning, or will once the certificate runs out, "
                                      "and visitors learn to click through warnings"))
    return finding.make_finding(
        spec, [live], "probe", key="P-08 tls " + cert.sha256[:16], trace_steps=steps, confidence="high",
        confirmed_live=True, title="The certificate of %s %s (confirmed live)" % (names, problems[0][1]),
        actually="The certificate %s %s (%s) %s." % (names, "serves" if len(hosts) == 1 else "serve", group["span"],
                                                      wrong))


def _either(names):
    names = list(names)
    return names[0] if len(names) == 1 else "%s or %s" % (", ".join(names[:-1]), names[-1])


def _join(first, second):
    return ("%s %s" % (first, second)).strip()


def _moment(epoch):
    """The UTC time of seconds since the epoch, for any time a certificate can hold (years 1 to 9999):
    fromtimestamp() refuses times before 1970 and after 3000 on Windows."""
    return _EPOCH + datetime.timedelta(seconds=epoch)


def _date(epoch):
    moment = _moment(epoch)
    return "%d %s %d" % (moment.day, _MONTHS[moment.month - 1], moment.year)


def _stamp(epoch):
    moment = _moment(epoch)
    return "%04d-%02d-%02d %02d:%02d:%02d UTC" % (moment.year, moment.month, moment.day, moment.hour, moment.minute,
                                                  moment.second)


def _days(seconds, unit=None):
    """Whole days ("4 days", or "90-day" with unit), or hours under two days."""
    days = int(seconds // DAY)
    if unit:
        return "%d%s" % (days, unit)
    if days >= 2:
        return "%d days" % days
    hours = int(seconds // 3600)
    return "%d hour%s" % (hours, "" if hours == 1 else "s")
