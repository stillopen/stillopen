import unittest

import _path  # noqa: F401
from checks import mail_002
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
import mock_dns

HOST = "status.acme.example"


def check(records, hosts=(HOST,), shape="cloudflare"):
    with TempProject({"package.json": "{}"}) as root, \
            mock_dns.Snapshots(records, hosts=list(hosts), shape=shape) as snaps:
        return run_check(mail_002, root, snaps)


def pointing(target, **more):
    records = {"acme.example": {"A": ["203.0.113.10"]}, HOST: {"CNAME": target}}
    records.update(more.get("extra", {}))
    return records


SOA = {"SOA": [mock_dns.SOA]}


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(mail_002, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("dns: status.acme-insights.example", 1)])
        made = result["findings"][0]
        self.assertEqual(made["actually"], "status.acme-insights.example points at "
                                           "acme-insights-status.azurewebsites.net, a name on Azure that no longer "
                                           "exists: whoever creates it serves status.acme-insights.example.")
        self.assertEqual(made["files"][0]["snippet"].split("\n"), [
            "status.acme-insights.example CNAME acme-insights-status.azurewebsites.net",
            "acme-insights-status.azurewebsites.net: NXDOMAIN, the name does not exist",
        "asuid.status.acme-insights.example TXT: none, so nothing stops another subscription from taking "
        "status.acme-insights.example"])
        self.assertEqual((made["severity"], made["kind"], made["confirmed_live"]), ("high", "config", False))
        self.assertIn("preview.acme-insights.example points at Vercel, which answers every name", result["reason"])

    def test_fixed_app(self):
        result = run_check(mail_002, demo_app("fixed"), demo_snapshots("fixed"))
        self.assertEqual((result["outcome"], result["findings"]), ("could_not_check", []),
                         "the preview host points at Vercel, whose page only the live scan reads")
        self.assertEqual(result["reason"], "Not told from DNS: preview.acme-insights.example points at Vercel, which "
                                           "answers every name: only the page at preview.acme-insights.example tells "
                                           "whether the name is still claimed (the live scan's P-08 reads it).")

    def test_a_host_the_snapshot_does_not_hold(self):
        files = {"lib/site.ts": 'export const SITE_URL = "https://app.acme.example";\n'
                                'export const DOCS_URL = "https://docs.acme.example";\n'}
        records = {"acme.example": {"A": ["203.0.113.10"]}, "app.acme.example": {"A": ["203.0.113.10"]}}
        with TempProject(files) as root, mock_dns.Snapshots(records, hosts=["acme.example", "app.acme.example",
                                                                             "www.acme.example"]) as snaps:
            result = run_check(mail_002, root, snaps)
        self.assertEqual((result["outcome"], result["reason"]), (
            "could_not_check", "Not told from DNS: docs.acme.example is not in the DNS snapshot (run dnslookup.py "
                               "again)."))


class FindingTest(unittest.TestCase):
    def test_a_released_name_on_a_platform_that_hands_out_names(self):
        for target in ("acme-status.azurewebsites.net", "acme.eu-west-1.elasticbeanstalk.com",
                       "acme.trafficmanager.net", "acme-files.blob.core.windows.net"):
            with self.subTest(target):
                result = check(pointing(target, extra={".".join(target.split(".")[-2:]): SOA}))
                self.assertEqual(result["outcome"], "failed")
                self.assertIn("that no longer exists", result["findings"][0]["actually"])

    def test_a_domain_that_is_not_registered(self):
        result = check(pointing("docs.lapsed-host.example", extra={"example": SOA}))
        made = result["findings"][0]
        self.assertEqual(made["actually"], "status.acme.example points at docs.lapsed-host.example, whose domain "
                                           "lapsed-host.example is not in DNS, so it is not registered or is on hold: "
                                           "whoever registers it serves status.acme.example.")
        self.assertEqual(made["files"][0]["snippet"].split("\n")[-1],
                         "lapsed-host.example SOA: NXDOMAIN, the domain is not in DNS: not registered, or on hold")

    def test_a_chain(self):
        records = pointing("edge.cdn-host.example", extra={
            "edge.cdn-host.example": {"CNAME": "acme-old.azurewebsites.net"}, "cdn-host.example": SOA,
            "azurewebsites.net": SOA})
        made = check(records)["findings"][0]
        self.assertEqual(made["files"][0]["snippet"].split("\n"), [
            "status.acme.example CNAME edge.cdn-host.example", "edge.cdn-host.example CNAME acme-old.azurewebsites.net",
            "acme-old.azurewebsites.net: NXDOMAIN, the name does not exist",
            "asuid.status.acme.example TXT: none, so nothing stops another subscription from taking "
            "status.acme.example"])

    def test_a_public_suffix_the_list_did_not_hold(self):
        """co.at, once missing from the list, made www.acme.co.at and shop.lapsed-vendor.co.at one domain."""
        records = {"www.acme.co.at": {"CNAME": "shop.lapsed-vendor.co.at"}, "at": SOA}
        made = check(records, hosts=["www.acme.co.at"])["findings"][0]
        self.assertIn("whose domain lapsed-vendor.co.at is not in DNS", made["actually"])

    def test_both_resolvers(self):
        records = pointing("acme-status.azurewebsites.net", extra={"azurewebsites.net": SOA})
        self.assertEqual(check(records, shape="google")["findings"], check(records, shape="cloudflare")["findings"])


class NotToldTest(unittest.TestCase):
    def test_platforms_that_answer_every_name(self):
        for target, name in (("acme.s3.amazonaws.com", "Amazon S3"), ("acme.github.io", "GitHub Pages"),
                             ("acme.herokudns.com", "Heroku"), ("acme.netlify.app", "Netlify"),
                             ("cname.vercel-dns.com", "Vercel")):
            with self.subTest(target):
                result = check(pointing(target, extra={target: {"A": ["192.0.2.30"]}}))
                self.assertEqual(result["outcome"], "could_not_check")
                self.assertIn("points at %s, which answers every name" % name, result["reason"])

    def test_compact_denial_is_no_proof(self):
        records = pointing("gone.azurewebsites.net", extra={"_compact": ["azurewebsites.net"]})
        result = check(records)
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("answers with no address; that does not prove the name is free", result["reason"])

    def test_a_platform_this_check_does_not_know(self):
        result = check(pointing("acme.unknown-host.example", extra={"unknown-host.example": SOA}))
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("which does not exist, on a platform this check does not know", result["reason"])

    def test_a_registrable_domain_guessed_too_short_asks(self):
        """co.zw is not in the second-level list, so the domain read is co.zw, which exists: the check asks."""
        result = check(pointing("acme.gone.co.zw", extra={"co.zw": SOA}))
        self.assertEqual(result["outcome"], "could_not_check")

    def test_a_suffix_still_missing_never_passes(self):
        """co.zw is not in the list: a chain from www.acme.co.zw to another co.zw name may leave the host's domain,
        so it is not fine; the domain read, co.zw, exists, so the check asks."""
        records = {"www.acme.co.zw": {"CNAME": "shop.lapsed-vendor.co.zw"}, "co.zw": SOA, "zw": SOA}
        result = check(records, hosts=["www.acme.co.zw"])
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("www.acme.co.zw points at shop.lapsed-vendor.co.zw, which does not exist", result["reason"])

    def test_the_platform_of_the_end_decides(self):
        """An Azure name in the middle of the chain proves nothing about the name it ends at."""
        records = pointing("acme.azureedge.net", extra={"acme.azureedge.net": {"CNAME": "acme.ec.edgecastcdn.net"},
                                                        "edgecastcdn.net": SOA, "azureedge.net": SOA})
        result = check(records)
        self.assertEqual((result["outcome"], result["findings"]), ("could_not_check", []))
        self.assertIn("status.acme.example points at acme.ec.edgecastcdn.net, which does not exist, on a platform "
                      "this check does not know", result["reason"])

    def test_what_the_resolver_could_not_answer(self):
        result = check(pointing("x.azurewebsites.net", extra={"_servfail": ["x.azurewebsites.net"]}))
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("the resolver could not follow status.acme.example's CNAME (SERVFAIL)", result["reason"])

    def test_no_snapshot_and_no_hosts(self):
        with TempProject({"package.json": "{}"}) as root:
            self.assertEqual(run_check(mail_002, root)["outcome"], "could_not_check")
        result = check({}, hosts=())
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("holds no hostname's CNAME", result["reason"])


class FineTest(unittest.TestCase):
    def test_no_cname_a_chain_in_the_domain_and_one_that_resolves(self):
        records = {"acme.example": {"A": ["203.0.113.10"]}, "app.acme.example": {"A": ["203.0.113.10"]},
                   "www.acme.example": {"CNAME": "app.acme.example"}, "old.acme.example": {"CNAME": "gone.acme.example"},
                   HOST: {"CNAME": "acme-status.azurewebsites.net"},
                   "acme-status.azurewebsites.net": {"A": ["198.51.100.30"]}}
        result = check(records, hosts=["acme.example", "app.acme.example", "www.acme.example", "old.acme.example",
                                       HOST, "nothing.acme.example"])
        self.assertEqual((result["outcome"], result["findings"]), ("passed", []),
                         "a CNAME to a missing name in the host's own domain is broken, but only its owner can add it")

    def test_names_no_one_can_register(self):
        """A CNAME into a local or reserved top-level domain is never asked about, and one into a top-level domain
        that does not exist cannot be claimed."""
        for target in ("vpn.corp.internal", "files.acme.corp", "nas.home.arpa", "printer.office.lan",
                       "docs.lapsed-host.nosuchtld"):
            with self.subTest(target):
                records = pointing(target)
                self.assertEqual(check(records)["outcome"], "passed")
                rows = mock_dns.reading(records, [HOST], [])
                asked = [row["name"] for row in rows if row["type"] == "SOA"]
                self.assertEqual(asked, [] if target != "docs.lapsed-host.nosuchtld" else
                                 ["lapsed-host.nosuchtld", "nosuchtld"])

    def test_platforms(self):
        self.assertEqual(mail_002.platform_of(["a.s3-website-us-east-1.amazonaws.com"]).name, "Amazon S3")
        self.assertEqual(mail_002.platform_of(["b.s3.eu-west-1.amazonaws.com"]).name, "Amazon S3")
        self.assertIsNone(mail_002.platform_of(["ec2-192-0-2-1.compute-1.amazonaws.com"]))
        self.assertIsNone(mail_002.platform_of(["notazurewebsites.net"]))
        for platform in mail_002.PLATFORMS:
            self.assertTrue(platform.source, platform.name)
            self.assertEqual(platform.kind == "page", bool(platform.text), platform.name)



class UnclaimableTest(unittest.TestCase):
    """Names that no longer exist but that no one else can create (a reviewer's run of the check)."""

    AZURE = {"azurewebsites.net": SOA, "azure.com": SOA}

    @staticmethod
    def with_rows(records, rows):
        readings = mock_dns.reading(records, [HOST], [], "cloudflare") + rows
        with TempProject({"package.json": "{}"}) as root, mock_dns.Snapshots({}, rows=readings) as snaps:
            return run_check(mail_002, root, snaps)

    def test_names_tied_to_their_owner(self):
        """Microsoft: App Service unique default hostnames and scoped public IP labels carry a hash of the owner."""
        for target in ("acme-status-a6gqaeashthkhkeu.eastus-01.azurewebsites.net",
                       "acme-status-a6gqaeashthkhkeu.scm.eastus-01.azurewebsites.net",
                       "acme.fjdng2acavhkevd8.westus.cloudapp.azure.com"):
            with self.subTest(target):
                self.assertEqual(check(pointing(target, extra=self.AZURE))["outcome"], "passed")
        for target in ("acme-status.eastus-01.azurewebsites.net", "acme.westus.cloudapp.azure.com"):
            with self.subTest(target):
                self.assertEqual(check(pointing(target, extra=self.AZURE))["outcome"], "failed")

    def test_an_app_service_domain_verification_id(self):
        """Microsoft: with asuid.<host> holding a verification ID, no other subscription can validate the host."""
        def asuid(status, data=()):
            name = "asuid." + HOST
            return {"name": name, "type": "TXT", "status": status,
                    "answer": [{"name": name, "type": "TXT", "data": item} for item in data]}

        records = pointing("acme-status.azurewebsites.net", extra=self.AZURE)
        self.assertEqual(self.with_rows(records, [asuid(0, ["3A1F0C"])])["outcome"], "passed")
        made = self.with_rows(records, [asuid(3)])["findings"][0]
        self.assertEqual(made["files"][0]["snippet"].split("\n")[-1],
                         "asuid.status.acme.example TXT: none, so nothing stops another subscription from taking "
                         "status.acme.example")
        self.assertEqual(check(records)["outcome"], "failed", "not asked: the finding stands")
        other = pointing("acme.trafficmanager.net", extra={"trafficmanager.net": SOA})
        self.assertEqual(self.with_rows(other, [asuid(0, ["3A1F0C"])])["outcome"], "failed",
                         "the ID protects App Service only")

    def test_elastic_beanstalk_names_without_a_region(self):
        """AWS: environments made before early 2016 have no region in the name; new ones always do."""
        result = check(pointing("acme.elasticbeanstalk.com", extra={"elasticbeanstalk.com": SOA}))
        self.assertEqual((result["outcome"], result["findings"]), ("could_not_check", []))
        self.assertIn("an Elastic Beanstalk name without a region", result["reason"])
        self.assertEqual(check(pointing("acme.us-gov-west-1.elasticbeanstalk.com",
                                        extra={"elasticbeanstalk.com": SOA}))["outcome"], "failed")


class ChainShapesTest(unittest.TestCase):
    def test_a_chain_through_the_hosts_own_domain_then_out(self):
        records = pointing("edge.acme.example", extra={"edge.acme.example": {"CNAME": "gone.azurewebsites.net"},
                                                       "azurewebsites.net": SOA})
        made = check(records)["findings"][0]
        self.assertIn("gone.azurewebsites.net, a name on Azure that no longer exists", made["actually"])

    def test_a_loop_and_a_name_with_no_address(self):
        loop = pointing("a.loop-host.example", extra={"a.loop-host.example": {"CNAME": "b.loop-host.example"},
                                                      "b.loop-host.example": {"CNAME": "a.loop-host.example"}})
        self.assertEqual(check(loop)["outcome"], "could_not_check")
        ipv6 = pointing("v6.cdn-host.example", extra={"v6.cdn-host.example": {"AAAA": ["2001:db8::1"]},
                                                      "cdn-host.example": SOA, "example": SOA})
        self.assertEqual(check(ipv6)["outcome"], "could_not_check")

    def test_names_in_any_case(self):
        records = pointing("ACME-Status.AzureWebsites.NET.", extra={"azurewebsites.net": SOA})
        self.assertEqual(where(check(records)), [("dns: status.acme.example", 1)])


if __name__ == "__main__":
    unittest.main()
