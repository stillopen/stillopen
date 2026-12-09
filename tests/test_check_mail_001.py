import os
import unittest

import _path  # noqa: F401
from checks import mail_001
from fixtures import TempProject, demo_app, demo_snapshots, run_check, specs, where
from lib import context, dnsnames, jsonio
import mock_dns

DOMAIN = "acme.example"


def zone(spf=None, dmarc=None, **more):
    """A domain with these SPF and DMARC records (a list each, or one text), and more names."""
    records = {DOMAIN: {"A": ["203.0.113.10"], "TXT": _list(spf)}, "_dmarc." + DOMAIN: {"TXT": _list(dmarc)}}
    records.update(more)
    return records


def _list(value):
    return [] if value is None else [value] if isinstance(value, str) else list(value)


def check(records, mail=(DOMAIN,), shape="cloudflare"):
    with TempProject({"package.json": "{}"}) as root, mock_dns.Snapshots(records, mail=mail, shape=shape) as snaps:
        return run_check(mail_001, root, snaps)


def problems(records, **kwargs):
    result = check(records, **kwargs)
    return result["outcome"], [made["actually"] for made in result["findings"]]


GOOD_SPF, GOOD_DMARC = "v=spf1 include:_spf.mailer.example -all", "v=DMARC1; p=reject; rua=mailto:d@acme.example"
MAILER = {"_spf.mailer.example": {"TXT": ["v=spf1 ip4:198.51.100.0/24 -all"]}}


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(mail_001, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("dns: acme-insights.example", 1)])
        made = result["findings"][0]
        self.assertEqual(made["title"], "SPF and DMARC of acme-insights.example: DMARC p=none, SPF +all")
        self.assertEqual(made["files"][0]["snippet"].split("\n"), [
            '_dmarc.acme-insights.example TXT "v=DMARC1; p=none; rua=mailto:dmarc@acme-insights.example"',
            'acme-insights.example TXT "v=spf1 include:_spf.mailer.example +all"'])
        self.assertEqual([step["kind"] for step in made["trace"]], ["setting", "impact"])
        self.assertEqual((made["kind"], made["confirmed_live"], made["severity"]), ("config", False, "medium"))

    def test_fixed_app(self):
        result = run_check(mail_001, demo_app("fixed"), demo_snapshots("fixed"))
        self.assertEqual((result["outcome"], result["findings"]), ("passed", []))

    def test_the_demo_snapshots_are_the_demo_zones(self):
        """The recorded snapshots hold what dnslookup.py reads from the zones the live scan's stand-in serves."""
        for variant in ("vulnerable", "fixed"):
            names = dnsnames.collect(context.Context(demo_app(variant), snapshots_dir=demo_snapshots(variant)))
            self.assertEqual(jsonio.load(os.path.join(demo_snapshots(variant), "dns.json")),
                             mock_dns.demo_snapshot(variant, names.hosts, names.mail), variant)


class DmarcTest(unittest.TestCase):
    def test_policies_that_let_spoofed_mail_through(self):
        cases = {
            None: "no DMARC record, so receivers have no policy for mail that fails SPF and DKIM",
            ("v=DMARC1; p=reject", "v=DMARC1; p=none"): "2 DMARC records, which receivers discard, so there is no "
                                                       "policy",
            "v=DMARC1; p=none; rua=mailto:d@acme.example": "DMARC is p=none, which only reports: mail that fails SPF "
                                                          "and DKIM is still delivered",
            "v=DMARC1; p=quarantine; t=y": "DMARC's testing mode (t=y) applies p=quarantine as none, so failing mail "
                                           "is still delivered",
            "v=DMARC1; p=nonsense": "the DMARC record has no valid policy (p), which receivers treat as none",
            "v=DMARC1; p=reject; sp=none": "DMARC leaves subdomains at sp=none, so mail from any subdomain is "
                                           "delivered",
            "v=DMARC1; p=reject; np=none": "DMARC leaves names that do not exist at np=none, so mail from made-up "
                                           "subdomains is delivered",
            "v=DMARC1; p=quarantine; pct=0": "DMARC's pct=0 applies p=quarantine to no mail, which receivers that "
                                             "follow RFC 7489 treat as none, so failing mail is still delivered",
            "v=DMARC1; p=reject; sp=quarantine; t=y": "DMARC leaves subdomains at sp=quarantine with t=y, so mail "
                                                      "from any subdomain is delivered",
        }
        for dmarc, said in cases.items():
            with self.subTest(dmarc):
                self.assertEqual(problems(zone(GOOD_SPF, dmarc, **MAILER)), ("failed", ["%s: %s." % (DOMAIN, said)]))

    def test_policies_that_enforce(self):
        for dmarc in ("v=DMARC1; p=reject", "v=DMARC1;p=quarantine", "V=DMARC1; P=Reject; sp=quarantine",
                      "v=DMARC1; p=reject; t=y", ("v=DMARC1; p=reject", "not a dmarc record"),
                      "v=DMARC1; p=reject; pct=0", "v=DMARC1; p=quarantine; pct=50"):
            with self.subTest(dmarc):
                self.assertEqual(check(zone(GOOD_SPF, dmarc, **MAILER))["outcome"], "passed")

    def test_every_dmarc_problem_is_named(self):
        """p=reject; sp=none; np=none leaves both subdomains and made-up names open: one finding names both."""
        result = check(zone(GOOD_SPF, "v=DMARC1; p=reject; sp=none; np=none", **MAILER))
        self.assertEqual(len(result["findings"]), 1)
        made = result["findings"][0]
        self.assertEqual(made["actually"], "acme.example: DMARC leaves subdomains at sp=none, so mail from any "
                                           "subdomain is delivered; DMARC leaves names that do not exist at np=none, "
                                           "so mail from made-up subdomains is delivered.")
        self.assertEqual(made["title"], "SPF and DMARC of acme.example: DMARC sp=none, DMARC np=none")
        self.assertEqual(problems(zone(GOOD_SPF, "v=DMARC1; p=reject; sp=quarantine; np=none", **MAILER))[1], [
            "acme.example: DMARC leaves names that do not exist at np=none, so mail from made-up subdomains is "
            "delivered."])

    def test_a_subdomain_reads_its_domain_record(self):
        records = zone(GOOD_SPF, "v=DMARC1; p=reject; sp=none", **MAILER)
        records["mail." + DOMAIN] = {"TXT": [GOOD_SPF]}
        result = check(records, mail=["mail." + DOMAIN])
        self.assertEqual([made["actually"] for made in result["findings"]], [
            "mail.acme.example: mail.acme.example has no DMARC record of its own, and acme.example's record lets its "
            "mail through (sp=none)."])
        self.assertIn('_dmarc.acme.example TXT "v=DMARC1; p=reject; sp=none"', result["findings"][0]["files"][0]
                      ["snippet"])
        both = check(records, mail=[DOMAIN, "mail." + DOMAIN])
        self.assertEqual(len(both["findings"]), 2, "the domain is judged too when it is a mail domain itself")
        records["_dmarc." + DOMAIN] = {"TXT": ["v=DMARC1; p=quarantine"]}
        self.assertEqual(check(records, mail=["mail." + DOMAIN])["outcome"], "passed")


class SpfTest(unittest.TestCase):
    def test_records_that_let_any_server_send(self):
        cases = {
            None: "no SPF record, so receivers cannot tell the servers that send its mail from any other",
            ("v=spf1 -all", "v=spf1 mx -all"): "2 SPF records, so every SPF check ends in an error (permerror)",
            "v=spf1 +all": "SPF ends in +all, which lets every server on the internet send as it",
            "v=spf1 mx all": "SPF ends in +all, which lets every server on the internet send as it",
            "v=spf1 mx ?all": "SPF ends in ?all, which says nothing about other servers",
            "v=spf1 mx": "SPF has no all, so other servers get a neutral result, as with ?all",
            "v=spf1 redirect=_spf.open.example": "SPF ends in +all, which lets every server on the internet send as "
                                                 "it",
            "v=spf1 ptr -all": "SPF uses ptr, which RFC 7208 says not to publish: it is slow and unreliable",
            "v=spf1 " + "a " * 11 + "-all": "SPF needs 11 DNS lookups, more than the 10 allowed, so checks end in an "
                                           "error (permerror)",
            "v=spf1 include:g1.example include:g2.example include:g3.example -all":
                "SPF's include:g1.example does not exist, include:g2.example does not exist and include:g3.example "
                "does not exist, so checks end in an error (permerror)",
            "v=spf1 include:sloppy.example -all": "SPF's include:sloppy.example passes every server, so every server "
                                                  "on the internet can send as it",
            "v=spf1 include:_spf.open.example ~all": "SPF's include:_spf.open.example passes every server, so every "
                                                     "server on the internet can send as it",
            "v=spf1 ip4:0.0.0.0/0 -all": "SPF's ip4:0.0.0.0/0 covers every address, so every server on the internet "
                                         "can send as it",
            "v=spf1 ip4:192.0.2.0/24 ip6:::/0 -all": "SPF's ip6:::/0 covers every address, so every server on the "
                                                     "internet can send as it",
            "v=spf1 include:verify.example -all": "SPF's include:verify.example has no SPF record, so checks end in "
                                                  "an error (permerror)",
            "v=spf1 include:two.example -all": "SPF's include:two.example has 2 SPF records, so checks end in an "
                                               "error (permerror)",
            "v=spf1 redirect=verify.example": "SPF's redirect=verify.example has no SPF record, so checks end in an "
                                              "error (permerror)",
            "v=spf1 include:192.0.2.10 -all": "SPF's include:192.0.2.10 is not a domain name, a syntax error, so "
                                              "checks end in an error (permerror)",
            "v=spf1 include:spf-mailer -all": "SPF's include:spf-mailer is not a domain name, a syntax error, so "
                                              "checks end in an error (permerror)",
            "v=spf1 include:loop.example -all": "SPF's include:acme.example leads back into a record it is part of, "
                                                "whose lookups never end, so checks end in an error (permerror)",
        }
        more = {"_spf.open.example": {"TXT": ["v=spf1 +all"]}, "sloppy.example": {"TXT": ["v=spf1 all"]},
                "verify.example": {"TXT": ["site-verification=abc"]},
                "two.example": {"TXT": ["v=spf1 -all", "v=spf1 ~all"]},
                "loop.example": {"TXT": ["v=spf1 include:acme.example -all"]}}
        for spf, said in cases.items():
            with self.subTest(spf):
                records = zone(spf, GOOD_DMARC, **more)
                self.assertEqual(problems(records), ("failed", ["%s: %s." % (DOMAIN, said)]))
        fine = zone("v=spf1 -include:sloppy.example ip4:192.0.2.0/24 ip4:198.51.100.10/32 ~all", GOOD_DMARC, **more)
        self.assertEqual(problems(fine), ("passed", []), "a /24, a /32 and an include that fails everyone")

    def test_lookups_are_counted_through_includes(self):
        records = zone("v=spf1 include:_a.example include:_b.example ~all", GOOD_DMARC, **{
            "_a.example": {"TXT": ["v=spf1 a mx include:_c.example -all"]},
            "_b.example": {"TXT": ["v=spf1 a mx exists:x.example -all"]},
            "_c.example": {"TXT": ["v=spf1 a mx ptr -all"]}})
        self.assertEqual(problems(records)[1], ["acme.example: SPF needs 11 DNS lookups, more than the 10 allowed, so "
                                                "checks end in an error (permerror)."])
        records["_c.example"] = {"TXT": ["v=spf1 a mx -all"]}
        self.assertEqual(problems(records), ("passed", []), "ten lookups, ~all: fine")

    def test_an_include_reached_twice_counts_twice(self):
        """RFC 7208, 4.6.4: two includes that both include a record with five a terms need 2 + 2 * (1 + 5) = 14."""
        records = zone("v=spf1 include:_a.example include:_b.example -all", GOOD_DMARC, **{
            "_a.example": {"TXT": ["v=spf1 include:_c.example -all"]},
            "_b.example": {"TXT": ["v=spf1 include:_c.example -all"]},
            "_c.example": {"TXT": ["v=spf1 " + " ".join("a:h%d.example" % n for n in range(5)) + " -all"]}})
        self.assertEqual(problems(records), ("failed", ["acme.example: SPF needs 14 DNS lookups, more than the 10 "
                                                        "allowed, so checks end in an error (permerror)."]))

    def test_every_problem_in_one_finding(self):
        result = check(zone("v=spf1 ptr +all", "v=DMARC1; p=none", **MAILER))
        self.assertEqual(len(result["findings"]), 1)
        made = result["findings"][0]
        self.assertEqual(made["title"], "SPF and DMARC of acme.example: DMARC p=none, SPF +all, SPF ptr")
        self.assertEqual(made["files"][0]["line"], 1, "the DMARC line")
        only_spf = check(zone("v=spf1 +all", GOOD_DMARC))["findings"][0]
        self.assertEqual((only_spf["files"][0]["line"], only_spf["files"][0]["snippet"].split("\n")[1]),
                         (2, 'acme.example TXT "v=spf1 +all"'))

    def test_both_resolvers_give_the_same_verdict(self):
        records = zone(("v=spf1 include:_spf.mailer.example " + "ip4:192.0.2.1 " * 30 + "+all",), "v=DMARC1; p=none",
                       **MAILER)
        self.assertEqual(problems(records, shape="cloudflare"), problems(records, shape="google"))
        self.assertIn("SPF ends in +all", problems(records, shape="google")[1][0], "a long record is joined first")


class UnknownTest(unittest.TestCase):
    def test_no_snapshot(self):
        with TempProject({"package.json": "{}"}) as root:
            result = run_check(mail_001, root)
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("No DNS snapshot", result["reason"])

    def test_a_sender_the_snapshot_does_not_hold(self):
        files = {"lib/mail.ts": 'export const MAIL_FROM = "Acme <hello@acme.example>";\n'
                                'export const BILLING_FROM = "billing@acme-billing.example";\n'}
        with TempProject(files) as root, mock_dns.Snapshots(zone(GOOD_SPF, GOOD_DMARC, **MAILER),
                                                            mail=[DOMAIN]) as snaps:
            result = run_check(mail_001, root, snaps)
        self.assertEqual((result["outcome"], result["reason"]), (
            "could_not_check", "Could not tell: acme-billing.example is not in the DNS snapshot (run dnslookup.py "
                               "again)."))

    def test_no_mail_domain(self):
        result = check(zone(GOOD_SPF, GOOD_DMARC), mail=())
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("holds no mail domain", result["reason"])

    def test_answers_the_resolver_could_not_give(self):
        records = zone(GOOD_SPF, GOOD_DMARC, _servfail=["_dmarc." + DOMAIN], **MAILER)
        result = check(records)
        self.assertEqual((result["outcome"], result["reason"]),
                         ("could_not_check", "Could not tell: the resolver gave no answer for _dmarc.acme.example."))
        missing = zone("v=spf1 include:_spf.mailer.example -all", GOOD_DMARC, _servfail=["_spf.mailer.example"])
        result = check(missing)
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("acme.example's SPF lookups (_spf.mailer.example not read)", result["reason"])

    def test_a_domain_that_does_not_exist(self):
        result = check({}, mail=["gone.example"])
        self.assertEqual((result["outcome"], result["reason"]),
                         ("could_not_check", "Could not tell: gone.example does not exist in DNS."))

    def test_a_problem_still_shows_when_part_could_not_be_told(self):
        records = zone("v=spf1 include:_spf.mailer.example -all", "v=DMARC1; p=none", _servfail=["_spf.mailer.example"])
        result = check(records)
        self.assertEqual(result["outcome"], "failed")
        self.assertIn("not read", result["reason"])

    def test_rows_in_another_shape_are_not_read(self):
        with TempProject({"package.json": "{}"}) as root, mock_dns.Snapshots({}, rows=[
                {"name": "_dmarc.acme.example", "type": "TXT", "status": "0", "answer": []}]) as snaps:
            result = run_check(mail_001, root, snaps)
        self.assertEqual(result["outcome"], "could_not_check")

    def test_the_spec(self):
        self.assertEqual(specs()["MAIL-001"]["category"], "mail")


if __name__ == "__main__":
    unittest.main()
