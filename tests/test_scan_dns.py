"""P-08, DNS and TLS: the resolver and every host only with consent and within the budget, the platforms' pages,
the certificates, and the findings joining their settings twins."""
import calendar
import contextlib
import io
import socket
import threading
import time
import unittest
from unittest import mock

import _path  # noqa: F401
import cert_fixtures
from fixtures import demo_app, demo_snapshots, specs
from lib import certinfo, context, probing, scan, scan_dns
from mock_site import PLATFORM_PAGE, MockSite
import merge
import mock_dns
import probe
import run_checks

APP, PREVIEW = "app.acme-insights.example", "preview.acme-insights.example"
DAY = 86400


def p08(mode, zone=None, shape="cloudflare", hosts=(APP, PREVIEW), reader=None, budget=probing.SCAN_BUDGET,
        snapshots=None, resolver=True, clock=cert_fixtures.DEMO_NOW):
    """P-08 against the stand-in site: (results by check id, fragment, site)."""
    with MockSite(mode, zone=zone) as site:
        run = scan.Scan(context.Context(demo_app(mode), snapshots_dir=snapshots), site.base_url, specs=specs(),
                        budget=budget, extra_hosts=list(hosts),
                        resolver_url=(site.base_url + ("/dns-query" if shape == "cloudflare" else "/resolve"))
                        if resolver else None,
                        tls_reader=reader or cert_fixtures.demo_reader(mode), clock=lambda: clock,
                        addresses={APP: site.base_url, PREVIEW: site.base_url + PLATFORM_PAGE})
        fragment = run.run(["p08"])
    return {result["id"]: result for result in fragment["checks"]}, fragment, site


def titles(result):
    return [made["title"] for made in result["findings"]]


class TwinsTest(unittest.TestCase):
    def test_vulnerable_twin(self):
        results, fragment, site = p08("vulnerable")
        self.assertEqual(fragment["meta"]["probes"], ["P-08"])
        self.assertEqual(titles(results["MAIL-001"]), [
            "SPF and DMARC of acme-insights.example: DMARC p=none, SPF +all (confirmed live)"])
        self.assertEqual(titles(results["MAIL-002"]), [
            "preview.acme-insights.example points at a Vercel name nobody claims (confirmed live)",
            "status.acme-insights.example points at a name that no longer exists (confirmed live)"])
        self.assertEqual(titles(results["MAIL-003"]), [
            "The certificate of app.acme-insights.example runs out in 5 days (confirmed live)"])
        self.assertIn("preview.acme-insights.example:443 (ConnectionRefusedError)", results["MAIL-003"]["reason"])
        self.assertEqual(titles(results["MAIL-004"]), [
            "No CAA record names a certificate authority for acme-insights.example (confirmed live)"])
        self.assertIn('Let\'s Encrypt: 0 issue "letsencrypt.org"', results["MAIL-004"]["findings"][0]["fix_prompt"])
        page = results["MAIL-002"]["findings"][0]
        self.assertEqual(page["files"][1], {"source": "http", "path": "GET https://preview.acme-insights.example/ "
                                                                      "signed out", "line": 2,
                                            "snippet": "HTTP 404\nDEPLOYMENT_NOT_FOUND", "snippet_start": 1})
        self.assertEqual(sum(1 for request in site.requests if request[1].startswith(PLATFORM_PAGE)), 1)
        for made in [f for result in results.values() for f in result["findings"]]:
            self.assertTrue(made["confirmed_live"] and made["kind"] == "probe", made["title"])

    def test_fixed_twin(self):
        results, _fragment, site = p08("fixed")
        self.assertEqual({check_id: result["outcome"] for check_id, result in results.items()},
                         {"MAIL-001": "passed", "MAIL-002": "passed", "MAIL-003": "passed", "MAIL-004": "passed"})
        self.assertIn("app.acme-insights.example (76 days left of 90 days, issued on 20 November 2026)",
                      results["MAIL-003"]["reason"])
        self.assertEqual(sum(1 for request in site.requests if request[1].startswith(PLATFORM_PAGE)), 1,
                         "Vercel answers every name, so the claimed preview's page was read")

    def test_both_resolver_shapes(self):
        cloudflare, _fragment, _site = p08("vulnerable", shape="cloudflare")
        google, _fragment, _site = p08("vulnerable", shape="google")
        self.assertEqual(cloudflare, google)

    def test_the_activity_log_names_each_question(self):
        _results, fragment, site = p08("fixed")
        texts = [event["text"] for event in fragment["meta"]["activity"]]
        self.assertIn("GET /dns-query?name=_dmarc.acme-insights.example&type=TXT answered 200", texts)
        self.assertIn("TLS handshake with app.acme-insights.example:443: certificate verified, valid to "
                      "18 February 2027", texts)
        questions = [request for request in site.requests if request[1].startswith("/dns-query")]
        self.assertLessEqual(len(questions), 120)
        self.assertFalse(any(request[2] for request in questions), "no credentials go to the resolver")


class DnsTest(unittest.TestCase):
    def zone(self, **names):
        zone = dict(mock_dns.ZONES["fixed"])
        zone.update(names)
        return zone

    def test_compact_denial_is_no_finding(self):
        zone = self.zone(**{"status.acme-insights.example": {"CNAME": "gone.azurewebsites.net"},
                            "_compact": ["azurewebsites.net"]})
        results, _fragment, _site = p08("fixed", zone=zone)
        self.assertEqual(results["MAIL-002"]["outcome"], "could_not_check")
        self.assertIn("answers with no address; that does not prove the name is free", results["MAIL-002"]["reason"])

    def test_a_chain_to_a_released_name(self):
        zone = self.zone(**{"status.acme-insights.example": {"CNAME": "edge.cdn-host.example"},
                            "edge.cdn-host.example": {"CNAME": "acme-old.azurewebsites.net"},
                            "cdn-host.example": {"SOA": [mock_dns.SOA]}})
        results, _fragment, _site = p08("fixed", zone=zone)
        made = results["MAIL-002"]["findings"][0]
        self.assertEqual(made["files"][0]["snippet"].split("\n")[:2], [
            "status.acme-insights.example CNAME edge.cdn-host.example",
            "edge.cdn-host.example CNAME acme-old.azurewebsites.net"])
        self.assertEqual([step["kind"] for step in made["trace"]], ["setting", "request", "request", "impact"])

    def test_a_target_that_is_not_a_name_ends_the_reading(self):
        """include:192.0.2.10 is never asked; P-08 ends and reports it."""
        zone = self.zone(**{"acme-insights.example": dict(mock_dns.ZONES["fixed"]["acme-insights.example"],
                                                          TXT=["v=spf1 include:192.0.2.10 -all"])})
        done = {}
        thread = threading.Thread(target=lambda: done.setdefault("got", p08("fixed", zone=zone)), daemon=True)
        thread.start()
        thread.join(30)
        self.assertFalse(thread.is_alive(), "P-08 did not end")
        results, _fragment, site = done["got"]
        self.assertEqual(results["MAIL-001"]["findings"][0]["actually"],
                         "acme-insights.example: SPF's include:192.0.2.10 is not a domain name, a syntax error, so "
                         "checks end in an error (permerror).")
        self.assertFalse([request for request in site.requests if "192.0.2.10" in request[1]])

    def test_spf_and_dmarc_failures_live(self):
        zone = self.zone(**{"acme-insights.example": {"A": ["203.0.113.10"], "CAA": ['0 issue "letsencrypt.org"'],
                                                      "TXT": ["v=spf1 ptr ?all", "v=spf1 -all"]},
                            "_dmarc.acme-insights.example": {"TXT": ["v=DMARC1; p=quarantine; t=y"]}})
        results, _fragment, _site = p08("fixed", zone=zone)
        self.assertEqual(results["MAIL-001"]["findings"][0]["actually"],
                         "acme-insights.example: DMARC's testing mode (t=y) applies p=quarantine as none, so failing "
                         "mail is still delivered; 2 SPF records, so every SPF check ends in an error (permerror).")

    def test_without_a_resolver(self):
        results, _fragment, site = p08("vulnerable", resolver=False)
        self.assertEqual(results["MAIL-001"]["outcome"], "could_not_check")
        self.assertIn("give --resolver", results["MAIL-004"]["reason"])
        self.assertEqual((results["MAIL-002"]["outcome"], results["MAIL-002"]["reason"]),
                         ("could_not_check", "P-08 did not ask DNS: give --resolver (cloudflare or google) and "
                                             "--confirm its host."))
        self.assertFalse([request for request in site.requests if request[1].startswith(("/dns-query", PLATFORM_PAGE))])
        results, _fragment, site = p08("vulnerable", resolver=False, snapshots=demo_snapshots("vulnerable"))
        self.assertEqual(titles(results["MAIL-002"]), [
            "preview.acme-insights.example points at a Vercel name nobody claims (confirmed live)"],
            "the snapshot's CNAME chooses the page; the DNS-only finding stays the settings check's")
        self.assertFalse([request for request in site.requests if request[1].startswith("/dns-query")])

    def test_a_reading_cut_short_never_passes(self):
        results, fragment, site = p08("fixed", budget=10, reader=cert_fixtures.reader({}))
        self.assertLessEqual(len(site.requests), 10)
        self.assertEqual(fragment["meta"]["requests"], 10)
        for check_id in ("MAIL-001", "MAIL-002", "MAIL-004"):
            self.assertEqual(results[check_id]["outcome"], "could_not_check", check_id)
        self.assertIn("P-08 stopped early: the request budget of 10 was reached.", results["MAIL-001"]["reason"])

    def test_a_reading_the_budget_ends_says_so(self):
        """Only the DNS questions spend the budget here (no page to read, no HTTPS host): the reading stops when it
        is spent, and still never passes."""
        results, fragment, _site = p08("fixed", budget=10, hosts=(), reader=cert_fixtures.reader({}))
        self.assertEqual(fragment["meta"]["requests"], 10)
        for check_id in ("MAIL-001", "MAIL-002", "MAIL-004"):
            with self.subTest(check_id):
                self.assertEqual(results[check_id]["outcome"], "could_not_check")
                self.assertIn("P-08 stopped early: the request budget of 10 was reached.", results[check_id]["reason"])

    def test_a_resolver_that_answers_nothing_useful(self):
        zone = {"_servfail": []}
        with MockSite("fixed", zone=zone) as site:
            run = scan.Scan(context.Context(demo_app("fixed")), site.base_url, specs=specs(),
                            resolver_url=site.base_url + "/elsewhere", extra_hosts=[APP],
                            tls_reader=cert_fixtures.reader({}), clock=lambda: cert_fixtures.DEMO_NOW)
            results = {result["id"]: result for result in run.run(["p08"])["checks"]}
        self.assertEqual(len([r for r in site.requests if r[1].startswith("/elsewhere")]), scan_dns.MAX_FAILURES)
        self.assertIn("3 questions got no usable answer", results["MAIL-001"]["reason"])

    def test_a_page_that_only_quotes_the_platform_text(self):
        """The platform's text counts only on its 404 page: a 200 page that quotes DEPLOYMENT_NOT_FOUND, such as an
        error reference, is a claimed name."""
        page = "<html><h1>Error codes</h1><p>DEPLOYMENT_NOT_FOUND: the deployment was removed.</p></html>"
        with MockSite("fixed", routes={"/docs/": lambda user, query: (200, page)}) as site:
            run = scan.Scan(context.Context(demo_app("fixed")), site.base_url, specs=specs(), extra_hosts=[APP, PREVIEW],
                            resolver_url=site.base_url + "/dns-query", tls_reader=cert_fixtures.demo_reader("fixed"),
                            clock=lambda: cert_fixtures.DEMO_NOW,
                            addresses={APP: site.base_url, PREVIEW: site.base_url + "/docs"})
            results = {result["id"]: result for result in run.run(["p08"])["checks"]}
        self.assertEqual((results["MAIL-002"]["outcome"], results["MAIL-002"]["findings"]), ("passed", []))
        self.assertEqual(len([request for request in site.requests if request[1].startswith("/docs")]), 1)

    def test_pages_only_for_confirmed_hosts(self):
        results, _fragment, site = p08("vulnerable", hosts=[APP])
        self.assertFalse([request for request in site.requests if request[1].startswith(PLATFORM_PAGE)])
        self.assertEqual(titles(results["MAIL-002"]), [
            "status.acme-insights.example points at a name that no longer exists (confirmed live)"])
        self.assertIn("only the page at preview.acme-insights.example tells", results["MAIL-002"]["reason"])


def _tlv(tag, body):
    if len(body) < 128:
        return tag + bytes([len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return tag + bytes([0x80 | len(size)]) + size + body


def _certificate(first_tag, first, second_tag, second):
    """A DER certificate with only what lib.certinfo reads: these validity times, no names."""
    seq = b"\x30"
    body = _tlv(seq, _tlv(b"\x02", b"\x01") + _tlv(seq, b"") + _tlv(seq, b"") +
                _tlv(seq, _tlv(first_tag, first) + _tlv(second_tag, second)) + _tlv(seq, b""))
    return _tlv(seq, body + _tlv(seq, b"") + _tlv(b"\x03", b"\x00"))


def certificate(lifetime_days, left_seconds, now=10 ** 9):
    """A certificate of this lifetime with this much left at `now` (notAfter counts, as RFC 5280 says)."""
    not_after = now + left_seconds - 1
    return certinfo.Certificate(not_after + 1 - int(lifetime_days * DAY), not_after, "a", "O", "CN", "0" * 64)


class CertificateRuleTest(unittest.TestCase):
    def due(self, lifetime_days, left_seconds, error=None):
        problems, _span = scan_dns.judge_certificate(certificate(lifetime_days, left_seconds), error, 10 ** 9)
        return [short for _long, short in problems]

    def test_the_lifetime_rule_at_its_edges(self):
        cases = [(90, 30 * DAY, []), (90, 30 * DAY - 1, ["runs out in 29 days"]),
                 (45, 15 * DAY, []), (45, 15 * DAY - 1, ["runs out in 14 days"]), (45, 20 * DAY, []),
                 (200, 31 * DAY, []), (200, 30 * DAY - 1, ["runs out in 29 days"]),
                 (6, 3 * DAY, []), (6, 3 * DAY - 1, ["runs out in 2 days"]),
                 (10, 10 * DAY / 3, []), (10, 10 * DAY / 3 - 1, ["runs out in 3 days"])]
        for lifetime, left, expected in cases:
            with self.subTest(lifetime=lifetime, left=left):
                self.assertEqual(self.due(lifetime, left), expected)
        self.assertEqual(self.due(6, 40 * 3600 - 1), ["runs out in 39 hours"])

    def test_expired_not_yet_valid_and_another_host(self):
        self.assertEqual(self.due(90, 0), ["has expired"])
        self.assertEqual(self.due(90, -5 * DAY), ["has expired"])
        future = certinfo.Certificate(10 ** 9 + DAY, 10 ** 9 + 91 * DAY, "a", "O", "CN", "0" * 64)
        self.assertEqual([short for _l, short in scan_dns.judge_certificate(future, None, 10 ** 9)[0]],
                         ["is not valid yet"])
        self.assertEqual(self.due(90, 60 * DAY, (62, "Hostname mismatch")), ["is not for this host"])
        self.assertEqual(self.due(90, 60 * DAY, (10, "certificate has expired")), ["has an expired chain"])
        self.assertEqual(self.due(90, 60 * DAY, (20, "unable to get local issuer certificate")), [],
                         "an untrusted issuer is not judged here")

    def test_a_mismatched_host_live(self):
        reader = cert_fixtures.reader({APP: (cert_fixtures.der("fixed"), None),
                                       PREVIEW: (cert_fixtures.der("fixed"), (62, "Hostname mismatch, certificate is "
                                                                                  "not valid for 'preview'."))})
        results, _fragment, _site = p08("fixed", reader=reader)
        result = results["MAIL-003"]
        self.assertEqual(titles(result), ["The certificate of preview.acme-insights.example is not for this host "
                                          "(confirmed live)"])
        self.assertIn("verification: Hostname mismatch", result["findings"][0]["files"][0]["snippet"])
        untrusted = cert_fixtures.reader({APP: (cert_fixtures.der("fixed"), (20, "unable to get local issuer"))})
        results, _fragment, _site = p08("fixed", hosts=[APP], reader=untrusted)
        self.assertEqual(results["MAIL-003"]["outcome"], "could_not_check")
        self.assertIn("the certificate did not verify: unable to get local issuer", results["MAIL-003"]["reason"])

    def test_one_finding_for_a_certificate_on_two_hosts(self):
        reader = cert_fixtures.reader({APP: (cert_fixtures.der("vulnerable"), None),
                                       PREVIEW: (cert_fixtures.der("vulnerable"), None)})
        results, _fragment, _site = p08("fixed", reader=reader)
        self.assertEqual(titles(results["MAIL-003"]), [
            "The certificate of app.acme-insights.example and preview.acme-insights.example runs out in 5 days "
            "(confirmed live)"])

    def test_no_https_host(self):
        results, _fragment, _site = p08("fixed", hosts=[])
        self.assertEqual(results["MAIL-003"]["reason"], "P-08 had no HTTPS host to read a certificate from: the "
                                                        "targets are not HTTPS, and no --host was given.")

    def test_a_handshake_ends_at_the_deadline_however_many_addresses(self):
        """A host whose addresses never answer cannot hold the scan: one deadline bounds connecting and the
        handshake, where each address used to get the whole timeout (CPython already bounds the handshake itself)."""
        class Hanging:
            def __init__(self, *args):
                self.timeout = None

            def settimeout(self, value):
                self.timeout = value

            def connect(self, _where):
                time.sleep(min(self.timeout or 2.0, 2.0))
                raise socket.timeout("no answer")

            def close(self):
                pass

        entries = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.%d" % n, 443)) for n in range(1, 9)]
        started = time.monotonic()
        with mock.patch.object(scan_dns, "TLS_DEADLINE", 1.0), \
                mock.patch("socket.getaddrinfo", lambda *a, **k: entries), mock.patch("socket.socket", Hanging):
            got = scan_dns.read_certificate("app.example", 443, 10, lambda: None)
        self.assertEqual((got["der"], got["failure"]), (None, "TimeoutError"))
        self.assertLess(time.monotonic() - started, 4)

    def test_the_real_reader(self):
        taken = []
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        got = scan_dns.read_certificate("127.0.0.1", port, 2, lambda: taken.append(1))
        self.assertEqual((got["der"], taken), (None, [1]))
        self.assertIn(got["failure"], ("ConnectionRefusedError", "TimeoutError"))
        with MockSite("fixed") as site:
            got = scan_dns.read_certificate("127.0.0.1", site.server.server_address[1], 2, lambda: taken.append(1))
        self.assertIsNone(got["der"])
        self.assertIn(got["failure"], ("SSLError", "SSLEOFError", "ConnectionResetError"), "plain HTTP is no TLS")

    def test_certificate_dates_outside_1970_to_3000(self):
        """fromtimestamp() refuses these on Windows; a certificate can hold any year from 1 to 9999, and
        99991231235959Z is RFC 5280's notAfter for a certificate with no expiry date."""
        old = _certificate(b"\x17", b"500101000000Z", b"\x18", b"20500101000000Z")
        forever = _certificate(b"\x18", b"20260101000000Z", b"\x18", b"99991231235959Z")
        reader = cert_fixtures.reader({APP: (old, None), PREVIEW: (forever, (19, "self-signed certificate"))})
        results, fragment, _site = p08("fixed", reader=reader)
        self.assertEqual(results["MAIL-003"]["outcome"], "could_not_check")
        self.assertIn("preview.acme-insights.example:443 (the certificate did not verify: self-signed certificate)",
                      results["MAIL-003"]["reason"])
        texts = [event["text"] for event in fragment["meta"]["activity"]]
        self.assertIn("TLS handshake with app.acme-insights.example:443: certificate verified, valid to 1 January "
                      "2050", texts)
        self.assertEqual(scan_dns.judge_certificate(certinfo.parse(old), None, cert_fixtures.DEMO_NOW),
                         ([], "8428 days left of 36525 days, issued on 1 January 1950"))
        self.assertIn("TLS handshake with preview.acme-insights.example:443: certificate did not verify, valid to 31 "
                      "December 9999", texts)
        self.assertEqual(results["MAIL-001"]["outcome"], "passed", "the DNS checks keep their results")
        self.assertEqual((scan_dns._date(-631152000), scan_dns._stamp(scan_dns.NO_EXPIRY)),
                         ("1 January 1950", "9999-12-31 23:59:59 UTC"))
        self.assertEqual(scan_dns._date(calendar.timegm((1, 1, 1, 0, 0, 0, 0, 0, 0))), "1 January 1")
        problems, span = scan_dns.judge_certificate(certinfo.parse(forever), None, cert_fixtures.DEMO_NOW)
        self.assertEqual((problems, span), ([], "no expiry date (notAfter 99991231235959Z, RFC 5280), issued on 1 "
                                                "January 2026"))

    def test_one_bad_certificate_does_not_lose_the_scan(self):
        reader = cert_fixtures.reader({APP: (cert_fixtures.der("fixed"), None),
                                       PREVIEW: (cert_fixtures.der("vulnerable"), None)})
        real = scan_dns.judge_certificate

        def judge(cert, error, now):
            if cert.not_after > cert_fixtures.DEMO_NOW + 30 * DAY:
                raise OverflowError("date value out of range")
            return real(cert, error, now)
        with mock.patch.object(scan_dns, "judge_certificate", judge):
            results, _fragment, _site = p08("fixed", reader=reader)
        self.assertEqual(titles(results["MAIL-003"]), [
            "The certificate of preview.acme-insights.example runs out in 5 days (confirmed live)"])
        self.assertIn("app.acme-insights.example:443 (the certificate could not be judged: OverflowError)",
                      results["MAIL-003"]["reason"])
        self.assertEqual(results["MAIL-004"]["outcome"], "passed")

    def test_handshakes_keep_the_scan_pace(self):
        reader = cert_fixtures.reader({APP: (cert_fixtures.der("fixed"), None),
                                       PREVIEW: (cert_fixtures.der("fixed"), None)})
        for addresses, paced in (({}, True), ({APP: "http://127.0.0.1:9", PREVIEW: "http://127.0.0.1:9"}, False)):
            with self.subTest(paced=paced), mock.patch.object(scan_dns.time, "sleep") as sleep:
                run = scan.Scan(context.Context(demo_app("fixed")), "http://127.0.0.1:9", specs=specs(), rate=2,
                                extra_hosts=[APP, PREVIEW], tls_reader=reader, addresses=addresses,
                                clock=lambda: cert_fixtures.DEMO_NOW)
                run.run(["p08"])
                waits = [call.args[0] for call in sleep.call_args_list]
                self.assertEqual(len(waits), 1 if paced else 0, waits)
                self.assertTrue(all(0 < wait <= 0.5 for wait in waits), waits)

    def test_the_budget_covers_handshakes(self):
        results, fragment, _site = p08("fixed", resolver=False, budget=1)
        self.assertEqual(fragment["meta"]["requests"], 1)
        self.assertEqual((results["MAIL-003"]["outcome"], results["MAIL-003"]["reason"]),
                         ("could_not_check", "P-08: stopped: the request budget of 1 was reached."))


class MergeTest(unittest.TestCase):
    def test_live_findings_join_their_settings_twins(self):
        code = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"), specs=specs())
        _results, live, _site = p08("vulnerable")
        report = merge.merge([code, live], specs(), "Demo", "2026-12-07")
        mail = {}
        for item in report["findings"]:
            if item["check_id"].startswith("MAIL"):
                mail.setdefault(item["check_id"], []).append(item)
        self.assertEqual({check_id: len(items) for check_id, items in mail.items()},
                         {"MAIL-001": 1, "MAIL-002": 2, "MAIL-003": 1, "MAIL-004": 1})
        status = [item for item in mail["MAIL-002"] if item["files"][0]["path"] == "dns: status.acme-insights.example"]
        self.assertEqual((status[0]["kind"], status[0]["confirmed_live"]), ("config", True))
        self.assertTrue(mail["MAIL-001"][0]["confirmed_live"])
        self.assertIn('0 issue "letsencrypt.org"', mail["MAIL-004"][0]["fix_prompt"],
                      "the live finding names the authority the certificate came from")

    def test_a_live_finding_about_another_name_stays_alone(self):
        code = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"), specs=specs())
        zone = dict(mock_dns.ZONES["vulnerable"])
        zone["acme-other.example"] = {"A": ["203.0.113.12"], "TXT": ["v=spf1 +all"]}
        zone["_dmarc.acme-other.example"] = {"TXT": ["v=DMARC1; p=reject"]}
        results, live, _site = p08("vulnerable", zone=zone, hosts=(APP, PREVIEW, "acme-other.example"))
        self.assertEqual(sorted(made["files"][0]["path"] for made in results["MAIL-001"]["findings"]),
                         ["dns: acme-insights.example", "dns: acme-other.example"], "two live findings")
        report = merge.merge([code, live], specs(), "Demo", "2026-12-07")
        rows = [item for item in report["findings"] if item["check_id"] == "MAIL-001"]
        self.assertEqual(sorted((row["files"][0]["path"], row["kind"], row["confirmed_live"]) for row in rows), [
            ("dns: acme-insights.example", "config", True), ("dns: acme-other.example", "probe", True)])

    def test_a_live_finding_replaces_its_settings_twin(self):
        """The snapshot says p=none and +all; DMARC was fixed since, and P-08 reads only +all: the finding says
        what the live answers say."""
        code = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"), specs=specs())
        zone = dict(mock_dns.ZONES["vulnerable"])
        zone["_dmarc.acme-insights.example"] = {"TXT": ["v=DMARC1; p=reject"]}
        results, live, _site = p08("vulnerable", zone=zone)
        report = merge.merge([code, live], specs(), "Demo", "2026-12-07")
        rows = [item for item in report["findings"] if item["check_id"] == "MAIL-001"]
        self.assertEqual(len(rows), 1)
        made, seen = rows[0], results["MAIL-001"]["findings"][0]
        self.assertEqual((made["kind"], made["confirmed_live"]), ("config", True))
        self.assertEqual(made["title"], "SPF and DMARC of acme-insights.example: SPF +all (confirmed live)")
        self.assertEqual((made["actually"], made["files"], made["trace"]), (seen["actually"], seen["files"],
                                                                            seen["trace"]))
        self.assertNotIn("p=none", made["actually"] + made["files"][0]["snippet"])

    def test_a_live_pass_drops_an_out_of_date_settings_finding(self):
        code = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"), specs=specs())
        zone = dict(mock_dns.ZONES["vulnerable"])
        zone["_dmarc.acme-insights.example"] = {"TXT": ["v=DMARC1; p=reject"]}
        zone["acme-insights.example"] = dict(zone["acme-insights.example"], TXT=["v=spf1 -all"])
        _results, live, _site = p08("vulnerable", zone=zone)
        self.assertEqual(live["meta"]["dns_passed"]["MAIL-001"], ["acme-insights.example"])
        report = merge.merge([code, live], specs(), "Demo", "2026-12-07")
        self.assertEqual([item for item in report["findings"] if item["check_id"] == "MAIL-001"], [])
        coverage = {row["id"]: row for row in report["coverage"]["checks"]}["MAIL-001"]
        self.assertEqual(coverage["outcome"], "passed")
        self.assertIn("The DNS snapshot was out of date: P-08 read acme-insights.example live and found nothing "
                      "wrong.", coverage["reason"])


class ConsentTest(unittest.TestCase):
    def command(self, *extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = probe.scan_main(["--root", demo_app("fixed"), "--base-url", "http://127.0.0.1:9"] + list(extra),
                                   out, env={})
        return code, out.getvalue()

    def test_the_resolver_and_every_host_need_consent(self):
        code, said = self.command("--resolver", "cloudflare", "--confirm", "127.0.0.1", "--dry-run")
        self.assertEqual(code, 2)
        self.assertIn("(cloudflare-dns.com)", said)
        code, said = self.command("--host", "status.acme.example", "--confirm", "127.0.0.1", "--dry-run")
        self.assertEqual(code, 2)
        self.assertIn("(status.acme.example)", said)
        code, said = self.command("--host", "not a host", "--confirm", "127.0.0.1", "--dry-run")
        self.assertEqual(code, 1)

    def test_the_plan_names_the_resolver(self):
        code, said = self.command("--resolver", "google", "--host", "app.acme-insights.example", "--confirm",
                                  "127.0.0.1", "--confirm", "dns.google", "--confirm", "app.acme-insights.example",
                                  "--probes", "p08", "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("  Resolver  dns.google, for P-08's DNS questions (it learns which names were asked)", said)
        self.assertIn("P-08  DNS and TLS: up to 123 requests; asks dns.google about 5 hostnames and 1 mail domain "
                      "(acme-insights.example, app.acme-insights.example, preview.acme-insights.example, "
                      "status.acme-insights.example, www.acme-insights.example), at most 120 questions", said)
        self.assertIn("a TLS handshake with app.acme-insights.example:443, at the scan's pace", said)
        self.assertEqual(scan.target_hosts("https://a.example", resolver_url="https://dns.google/resolve",
                                           extra_hosts=["B.example."]), ["a.example", "b.example", "dns.google"])


if __name__ == "__main__":
    unittest.main()
