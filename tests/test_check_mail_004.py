import unittest

import _path  # noqa: F401
from checks import mail_004
from fixtures import TempProject, demo_app, demo_snapshots, run_check, specs, where
from lib import doh, finding
import mock_dns

HOSTS = ["acme.example", "app.acme.example", "www.acme.example"]
LE = '0 issue "letsencrypt.org"'


def check(records, hosts=HOSTS, shape="cloudflare"):
    with TempProject({"package.json": "{}"}) as root, mock_dns.Snapshots(records, hosts=hosts, shape=shape) as snaps:
        return run_check(mail_004, root, snaps)


def zone(more=None):
    records = {"acme.example": {"A": ["203.0.113.10"]}, "app.acme.example": {"A": ["203.0.113.10"]},
               "www.acme.example": {"CNAME": "app.acme.example"}}
    records.update(more or {})
    return records


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(mail_004, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("dns: acme-insights.example", 1)])
        made = result["findings"][0]
        self.assertEqual((made["severity"], made["kind"]), ("low", "config"))
        self.assertEqual(made["title"], "No CAA record names a certificate authority for acme-insights.example")
        self.assertEqual(made["files"][0]["snippet"].split("\n")[0], "acme-insights.example CAA: none")

    def test_fixed_app(self):
        self.assertEqual(run_check(mail_004, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def test_no_record_anywhere(self):
        result = check(zone())
        self.assertEqual(result["findings"][0]["actually"], "No CAA record on acme.example, nor on "
                                                            "app.acme.example or www.acme.example, so any "
                                                            "certificate authority may issue for them.")

    def test_a_record_at_the_domain_covers_every_host(self):
        records = zone()
        records["acme.example"]["CAA"] = [LE]
        self.assertEqual(check(records, hosts=HOSTS + ["a.b.acme.example"])["outcome"], "passed")
        records["acme.example"]["CAA"] = ['0 issue ";"']
        self.assertEqual(check(records)["outcome"], "passed", "a record that forbids issuance is a CAA record too")

    def test_records_that_restrict_nothing(self):
        """Only an issue record binds an authority: iodef, contactemail, or issuewild for a name that is not a
        wildcard, alone, leave every authority free (RFC 8659, 4.2 and 4.3)."""
        for kept, shown in ((['0 iodef "mailto:security@acme.example"'], "iodef"),
                            (['0 issuewild "letsencrypt.org"'], "issuewild"),
                            (['0 contactemail "security@acme.example"'], "contactemail"),
                            (['0 iodef "mailto:security@acme.example"', '0 issuewild ";"'], "iodef and issuewild")):
            with self.subTest(kept):
                records = zone()
                records["acme.example"]["CAA"] = kept
                result = check(records)
                self.assertEqual(result["outcome"], "failed")
                self.assertEqual(result["findings"][0]["actually"], (
                    "No CAA record names a certificate authority for acme.example, app.acme.example and "
                    "www.acme.example (the CAA records at acme.example hold only %s, which restricts nothing), so any "
                    "certificate authority may issue for them." % shown))

    def test_a_host_whose_own_records_restrict_nothing(self):
        """The first record set on a host's climb is the one that counts: www's own iodef record hides the
        domain's issue record."""
        records = zone()
        records["acme.example"]["CAA"] = [LE]
        records["www.acme.example"] = {"CAA": ['0 iodef "mailto:security@acme.example"']}
        result = check(records)
        self.assertEqual(result["findings"][0]["actually"], "No CAA record names a certificate authority for "
                                                            "www.acme.example (the CAA records at www.acme.example "
                                                            "hold only iodef, which restricts nothing), so any "
                                                            "certificate authority may issue for it.")
        self.assertEqual(mail_004.binds(['0 issuewild "letsencrypt.org"'], "*.acme.example"), True)

    def test_a_host_with_its_own_record(self):
        records = zone()
        records["app.acme.example"]["CAA"] = [LE]
        result = check(records, hosts=HOSTS + ["x.app.acme.example"])
        self.assertEqual(result["findings"][0]["actually"], "No CAA record on acme.example, so any certificate "
                                                            "authority may issue for it.",
                         "app and the names under it are covered, and www, a CNAME to app, reads app's record")

    def test_a_cname_is_followed_at_the_host(self):
        records = zone({"cdn.acme.example": {"CNAME": "edge.cdn-host.example"},
                        "edge.cdn-host.example": {"CAA": ['0 issue "pki.goog"']}})
        result = check(records, hosts=HOSTS + ["cdn.acme.example"])
        self.assertNotIn("cdn.acme.example", result["findings"][0]["actually"])

    def test_both_resolvers(self):
        records = zone()
        self.assertEqual(check(records, shape="google")["findings"], check(records, shape="cloudflare")["findings"])

    def test_two_domains(self):
        records = zone({"shop.other.example": {"A": ["203.0.113.11"]}})
        result = check(records, hosts=HOSTS + ["other.example", "shop.other.example"])
        self.assertEqual(where(result), [("dns: acme.example", 1), ("dns: other.example", 1)])


class UnknownTest(unittest.TestCase):
    def test_no_snapshot(self):
        with TempProject({"package.json": "{}"}) as root:
            result = run_check(mail_004, root)
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("No DNS snapshot", result["reason"])

    def test_no_caa_answer(self):
        result = check(zone(), hosts=[])
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("holds no CAA answer", result["reason"])

    def test_an_answer_the_resolver_could_not_give(self):
        records = zone({"_servfail": ["acme.example"]})
        result = check(records)
        self.assertEqual((result["outcome"], result["reason"]),
                         ("could_not_check", "Could not tell for acme.example (acme.example, app.acme.example, "
                                             "www.acme.example): a CAA answer is missing."))
        records["app.acme.example"]["CAA"] = [LE]
        records["www.acme.example"] = {"CAA": [LE]}
        result = check(records, hosts=["acme.example", "app.acme.example", "www.acme.example"])
        self.assertEqual(result["outcome"], "could_not_check", "the domain itself is still not known")


class CertificateAuthorityTest(unittest.TestCase):
    def test_the_fix_names_the_authority_the_certificate_came_from(self):
        table = doh.Table(mock_dns.reading(zone(), HOSTS, []))
        verdict = mail_004.judge(table, "acme.example")
        here = finding.location("config", "dns: acme.example", 1, "\n".join(verdict.lines), 1)
        known = mail_004.make(specs()["MAIL-004"], "acme.example", verdict, here, issuer="Let's Encrypt")
        self.assertIn('Let\'s Encrypt: 0 issue "letsencrypt.org"', known["fix_prompt"])
        self.assertTrue(known["fix_prompt"].startswith("Fix MAIL-004 (dns: acme.example): add a CAA record at "
                                                       "acme.example"))
        other = mail_004.make(specs()["MAIL-004"], "acme.example", verdict, here, issuer="Unfamiliar Trust")
        self.assertIn('0 issue "<the CAA domain Unfamiliar Trust documents>"', other["fix_prompt"])
        plain = mail_004.make(specs()["MAIL-004"], "acme.example", verdict, here)
        self.assertEqual(plain["fix_prompt"], specs()["MAIL-004"]["fix_prompt"].replace("{check_id}", "MAIL-004")
                         .replace("{path}", "dns: acme.example"))
        for issuer, domain in (("DigiCert, Inc.", "digicert.com"), ("Google Trust Services", "pki.goog"),
                               ("Amazon", "amazon.com"), ("nobody", None)):
            self.assertEqual(mail_004.caa_domain(issuer), domain)


if __name__ == "__main__":
    unittest.main()
