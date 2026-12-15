"""lib.doh: resolver answers read the same whichever resolver gave them, and the questions gather() asks."""
import threading
import time
import unittest
from unittest import mock

import _path  # noqa: F401
from lib import doh
import mock_dns
from test_scan import RawServer

ZONE = {
    "acme.example": {"A": ["203.0.113.10"], "TXT": ["v=spf1 include:_spf.mailer.example ~all", "site-check=1"]},
    "_dmarc.acme.example": {"TXT": ["v=DMARC1; p=reject"]},
    "_spf.mailer.example": {"TXT": ["v=spf1 ip4:198.51.100.0/24 include:_spf2.mailer.example -all"]},
    "_spf2.mailer.example": {"TXT": ["v=spf1 a mx -all"]},
    "www.acme.example": {"CNAME": "acme.example"},
    "status.acme.example": {"CNAME": "acme-status.azurewebsites.net"},
    "azurewebsites.net": {"SOA": [mock_dns.SOA]},
    "docs.acme.example": {"CNAME": "acme-docs.lapsed-host.example"},
    "long.acme.example": {"TXT": ["v=spf1 " + "ip4:192.0.2.%d " % 1 * 40 + "-all"]},
    "_compact": ["signed.example"],
    "_servfail": ["broken.acme.example"],
}


def row(name, kind, shape="cloudflare", zone=None):
    return doh.answer(mock_dns.shaped(zone or ZONE, name, kind, shape))


def asker(zone=None, shape="cloudflare"):
    asked = []

    def ask(name, kind):
        asked.append((name, kind))
        return row(name, kind, shape, zone)
    return ask, asked


class NamesTest(unittest.TestCase):
    def test_registrable_domain(self):
        self.assertEqual(doh.registrable("app.acme.example"), "acme.example")
        self.assertEqual(doh.registrable("Shop.Acme.CO.UK."), "acme.co.uk")
        self.assertEqual(doh.registrable("x.y.acme.com.au"), "acme.com.au")
        self.assertEqual(doh.registrable("acme-status.azurewebsites.net"), "azurewebsites.net")
        self.assertEqual(doh.registrable("bucket.s3.amazonaws.com"), "amazonaws.com")
        self.assertEqual(doh.registrable("acme.co.zw"), "co.zw", "a suffix not in the list gives a domain too short")

    def test_climb_and_names(self):
        self.assertEqual(doh.climb("a.b.acme.example", "acme.example"),
                         ["a.b.acme.example", "b.acme.example", "acme.example"])
        self.assertEqual(doh.climb("acme.example", "acme.example"), ["acme.example"])
        self.assertEqual(doh.climb("other.example", "acme.example"), ["other.example"])
        self.assertTrue(doh.valid_name("_dmarc.acme.example"))
        for bad in ("localhost", "a..example", "-a.example", "a.example/x", "192.0.2.1", "a" * 64 + ".example", 7):
            self.assertFalse(doh.valid_name(bad), bad)


class AnswerTest(unittest.TestCase):
    def test_both_resolvers_give_the_same_rows(self):
        for name, kind in (("acme.example", "TXT"), ("www.acme.example", "A"), ("status.acme.example", "A"),
                           ("long.acme.example", "TXT"), ("nothing.acme.example", "CAA"), ("acme.example", "CAA")):
            with self.subTest(name=name, kind=kind):
                self.assertEqual(row(name, kind, "cloudflare"), row(name, kind, "google"))
        cloudflare = mock_dns.shaped(ZONE, "long.acme.example", "TXT", "cloudflare")
        self.assertIn('" "', cloudflare["Answer"][0]["data"], "Cloudflare splits a long TXT record into strings")
        self.assertTrue(row("long.acme.example", "TXT")["answer"][0]["data"].endswith(" -all"))

    def test_shape(self):
        made = row("www.acme.example", "A", "google")
        self.assertEqual(made, {"name": "www.acme.example", "type": "A", "status": 0, "answer": [
            {"name": "www.acme.example", "type": "CNAME", "data": "acme.example"},
            {"name": "acme.example", "type": "A", "data": "203.0.113.10"}]})

    def test_no_record_no_name_and_a_dangling_chain(self):
        self.assertEqual(row("acme.example", "CAA")["status"], 0)
        self.assertEqual(row("acme.example", "CAA")["answer"], [], "NODATA: no Answer key at all")
        self.assertNotIn("Answer", mock_dns.shaped(ZONE, "acme.example", "CAA", "cloudflare"))
        self.assertEqual(row("nothing.acme.example", "A")["status"], 3)
        dangling = row("status.acme.example", "A")
        self.assertEqual((dangling["status"], doh.records(dangling, "CNAME")), (3, ["acme-status.azurewebsites.net"]))
        self.assertEqual(row("gone.signed.example", "A"), {"name": "gone.signed.example", "type": "A", "status": 0,
                                                          "answer": []}, "compact denial looks like NODATA")

    def test_txt_text(self):
        self.assertEqual(doh.txt_text('"v=spf1 include:_spf.mailer.example" " -all"'),
                         "v=spf1 include:_spf.mailer.example -all", "joined with no space (RFC 7208, 3.3)")
        self.assertEqual(doh.txt_text(r'"say \"hi\" \\ \065"'), 'say "hi" \\ A')
        self.assertEqual(doh.txt_text("v=spf1 -all"), "v=spf1 -all", "Google sends it joined")
        self.assertEqual(doh.txt_text(mock_dns.quoted('a "quoted" \\ value')), 'a "quoted" \\ value')

    def test_caa(self):
        self.assertEqual(doh.caa('0 issue "letsencrypt.org"'), (0, "issue", "letsencrypt.org"))
        self.assertEqual(doh.caa('128 issuewild ";"'), (128, "issuewild", ";"))
        generic = "\\# 22 00 05 69 73 73 75 65 6c 65 74 73 65 6e 63 72 79 70 74 2e 6f 72 67"
        self.assertEqual(doh.caa(generic), (0, "issue", "letsencrypt.org"))
        self.assertIsNone(doh.caa("issue letsencrypt.org"))
        self.assertIsNone(doh.caa('\u00b2 issue "letsencrypt.org"'), "a digit that is not 0 to 9 is no flag")
        self.assertEqual(doh.txt_text('"a\\\u00b2\u00b2\u00b2"'), "a\u00b2\u00b2\u00b2")

    def test_what_is_not_an_answer(self):
        for bad in ([], {"Question": [{"name": "a.example", "type": 16}]}, {"Status": True, "Question": []},
                    {"Status": 0}, {"Status": 0, "Question": [{"name": "a.example", "type": 16}], "Answer": {}},
                    {"Status": 0, "Question": [{"name": "a.example", "type": 16}], "Answer": [{"type": 16}]},
                    {"Status": 0, "Question": [{"name": "a.example", "type": "nonsense"}]},
                    {"Status": 0, "Question": [{"name": "a.example", "type": "\u00b2"}]},
                    {"Status": 0, "Question": [{"name": "a.example", "type": 16}], "Answer": [
                        {"name": "a.example", "type": "TYPE\u0663", "data": "x"}]}):
            with self.assertRaises(doh.Failed):
                doh.answer(bad)
        odd = doh.answer({"Status": 0, "Question": [{"name": "a.example.", "type": 65}], "Answer": [
            {"name": "a.example.", "type": 65, "TTL": 1, "data": "1 . alpn=h2"}]})
        self.assertEqual((odd["type"], odd["answer"][0]["type"]), ("TYPE65", "TYPE65"))


class TableTest(unittest.TestCase):
    def test_chain(self):
        table = doh.Table([row("www.acme.example", "A"), row("status.acme.example", "A"),
                           row("acme.example", "A")])
        self.assertEqual(table.chain("www.acme.example"), doh.Chain([("www.acme.example", "acme.example")],
                                                                    "acme.example", 0, ["203.0.113.10"]))
        self.assertEqual(table.chain("status.acme.example").end, "acme-status.azurewebsites.net")
        self.assertEqual(table.chain("acme.example").hops, [])
        self.assertIsNone(table.chain("docs.acme.example"))
        self.assertEqual(table.found("acme.example", "A"), ["203.0.113.10"])
        self.assertIsNone(table.found("broken.acme.example", "A"))
        self.assertIsNone(doh.Table([row("broken.acme.example", "A")]).found("broken.acme.example", "A"),
                          "SERVFAIL is no answer")


class SpfTest(unittest.TestCase):
    def walk(self, records):
        zone = {name: {"TXT": [text]} for name, text in records.items()}
        return doh.spf_walk("acme.example", lambda name: row(name, "TXT", zone=zone))

    def test_terms(self):
        self.assertEqual(doh.spf_terms("v=spf1 a:mail.acme.example -ip4:192.0.2.0/24 ~all redirect=_spf.x.example"),
                         [("mechanism", "+", "a", "mail.acme.example"), ("mechanism", "-", "ip4", "192.0.2.0/24"),
                          ("mechanism", "~", "all", ""), ("modifier", "", "redirect", "_spf.x.example")])
        self.assertEqual(doh.spf_records(["v=spf1 -all", "V=SPF1 ~all", "v=spf10 -all", "other"]),
                         ["v=spf1 -all", "V=SPF1 ~all"])

    def test_lookups_follow_includes_and_stop_at_all(self):
        walk = self.walk({"acme.example": "v=spf1 a mx include:_spf.a.example -all include:after.example",
                          "_spf.a.example": "v=spf1 include:_spf.b.example exists:%{i}.x.example ~all",
                          "_spf.b.example": "v=spf1 ptr ?all"})
        self.assertEqual(walk.lookups, 6)
        self.assertEqual((walk.broken, walk.missing, walk.ptr, walk.all_qualifier), ([], [], False, "-"))

    def test_redirect_voids_macros_and_ptr(self):
        walk = self.walk({"acme.example": "v=spf1 ptr include:gone.example include:%{d}.spf.example "
                                          "redirect=_spf.a.example",
                          "_spf.a.example": "v=spf1 +all"})
        self.assertEqual((walk.lookups, walk.ptr, walk.all_qualifier), (4, True, "+"))
        self.assertEqual(walk.broken, [("include:gone.example", "does not exist")])
        self.assertEqual(walk.macros, ["%{d}.spf.example"])
        self.assertEqual(self.walk({"acme.example": "v=spf1 mx"}).all_qualifier, "?", "no all acts like ?all")

    def test_what_is_not_in_hand(self):
        walk = doh.spf_walk("acme.example", lambda name: row(name, "TXT") if name == "acme.example" else None)
        self.assertEqual((walk.lookups, walk.missing), (1, ["_spf.mailer.example"]))
        walk = doh.spf_walk("acme.example", lambda name: {"name": name, "type": "TXT", "status": 0, "answer": [
            {"name": name, "type": "TXT", "data": "v=spf1 redirect=next.example"}]} if name == "acme.example"
            else None)
        self.assertEqual((walk.all_qualifier, walk.missing), (None, ["next.example"]))

    def test_a_loop_ends(self):
        walk = self.walk({"acme.example": "v=spf1 include:a.example -all", "a.example": "v=spf1 include:acme.example"})
        self.assertEqual((walk.lookups, walk.loops), (2, ["include:acme.example"]))

    def test_every_evaluation_counts(self):
        """RFC 7208, 4.6.4: an include reached twice is evaluated, and counted, twice: 2 + 2 * (1 + 5) = 14."""
        walk = self.walk({"acme.example": "v=spf1 include:a.example include:b.example -all",
                          "a.example": "v=spf1 include:c.example -all", "b.example": "v=spf1 include:c.example -all",
                          "c.example": "v=spf1 " + " ".join("a:h%d.example" % n for n in range(5)) + " -all"})
        self.assertEqual(walk.lookups, 14)
        self.assertEqual((walk.loops, walk.all_qualifier), ([], "-"))

    def test_what_lets_every_sender_pass(self):
        cases = {
            "v=spf1 include:open.example -all": ("+", "include:open.example"),
            "v=spf1 include:plain.example -all": ("+", "include:plain.example"),
            "v=spf1 include:deep.example -all": ("+", "include:deep.example"),
            "v=spf1 ip4:0.0.0.0/0 -all": ("+", "ip4:0.0.0.0/0"),
            "v=spf1 ip6:::/0 -all": ("+", "ip6:::/0"),
            "v=spf1 mx a/0 -all": ("+", "a/0"),
            "v=spf1 ip4:192.0.2.0/24 ip4:198.51.100.10 -all": ("-", "all"),
            "v=spf1 -include:open.example ~all": ("-", "-include:open.example"),
            "v=spf1 include:closed.example ~all": ("~", "all"),
        }
        for record, expected in cases.items():
            with self.subTest(record):
                walk = self.walk({"acme.example": record, "open.example": "v=spf1 +all", "plain.example": "v=spf1 all",
                                  "deep.example": "v=spf1 ip4:192.0.2.1 include:open.example -all",
                                  "closed.example": "v=spf1 -all"})
                self.assertEqual((walk.all_qualifier, walk.decided_by), expected)

    def test_targets_without_one_spf_record(self):
        walk = self.walk({"acme.example": "v=spf1 include:none.example include:gone.example "
                                          "include:none.example redirect=none.example",
                          "none.example": "site-check=1"})
        self.assertEqual(walk.broken, [("include:none.example", "has no SPF record"),
                                       ("include:gone.example", "does not exist"),
                                       ("redirect=none.example", "has no SPF record")])
        self.assertIsNone(walk.all_qualifier, "a redirect target with no SPF record gives no result")
        zone = {"acme.example": {"TXT": ["v=spf1 include:two.example -all"]},
                "two.example": {"TXT": ["v=spf1 -all", "v=spf1 ~all"]}}
        walk = doh.spf_walk("acme.example", lambda name: row(name, "TXT", zone=zone))
        self.assertEqual(walk.broken, [("include:two.example", "has 2 SPF records")])

    def test_targets_that_are_not_names(self):
        walk = self.walk({"acme.example": "v=spf1 include:192.0.2.10 include:spf-mailer -all"})
        self.assertEqual((walk.invalid, walk.missing, walk.lookups), (["include:192.0.2.10", "include:spf-mailer"], [], 2))
        walk = self.walk({"acme.example": "v=spf1 mx redirect=spf-mailer"})
        self.assertEqual((walk.invalid, walk.all_qualifier), (["redirect=spf-mailer"], None))

    def test_dmarc(self):
        self.assertEqual(doh.dmarc_records(["v=DMARC1; p=none", "v=dmarc1;p=reject", "v=spf1 -all"]),
                         ["v=DMARC1; p=none", "v=dmarc1;p=reject"])
        self.assertEqual(doh.dmarc_tags("v=DMARC1; P=Reject ; sp=none;rua=mailto:d@acme.example"),
                         {"v": "DMARC1", "p": "Reject", "sp": "none", "rua": "mailto:d@acme.example"})


class GatherTest(unittest.TestCase):
    def test_questions_in_order(self):
        ask, asked = asker()
        rows, stopped = doh.gather(["acme.example", "www.acme.example", "status.acme.example", "docs.acme.example"],
                                   ["acme.example"], ask)
        self.assertIsNone(stopped)
        self.assertEqual(asked, [
            ("acme.example", "TXT"), ("_dmarc.acme.example", "TXT"),
            ("_spf.mailer.example", "TXT"), ("_spf2.mailer.example", "TXT"),
            ("acme.example", "CNAME"), ("acme.example", "A"),
            ("www.acme.example", "CNAME"), ("www.acme.example", "A"),
            ("status.acme.example", "CNAME"), ("status.acme.example", "A"), ("asuid.status.acme.example", "TXT"),
            ("azurewebsites.net", "SOA"),
            ("docs.acme.example", "CNAME"), ("docs.acme.example", "A"), ("lapsed-host.example", "SOA"),
            ("example", "SOA"),
            ("acme.example", "CAA"), ("www.acme.example", "CAA"), ("status.acme.example", "CAA"),
            ("docs.acme.example", "CAA")])
        self.assertEqual(len(rows), len(asked))

    def test_caa_is_asked_on_every_climb(self):
        """A host's own CAA record set comes before its apex's, so each host and parent is asked even when the apex
        has a record."""
        zone = dict(ZONE, **{"acme.example": dict(ZONE["acme.example"], CAA=['0 issue "letsencrypt.org"'])})
        for records in (zone, ZONE):
            ask, asked = asker(records)
            doh.gather(["acme.example", "a.b.acme.example"], [], ask)
            self.assertEqual([item for item in asked if item[1] == "CAA"],
                             [("acme.example", "CAA"), ("a.b.acme.example", "CAA"), ("b.acme.example", "CAA")])

    def test_soa_questions_for_a_chain_that_does_not_resolve(self):
        zone = {"vpn.acme.example": {"CNAME": "vpn.corp.internal"}, "nas.acme.example": {"CNAME": "nas.home.arpa"},
                "www.acme.co.zw": {"CNAME": "shop.lapsed-vendor.co.zw"}, "co.zw": {"SOA": [mock_dns.SOA]},
                "www.acme.co.at": {"CNAME": "shop.lapsed-vendor.co.at"},
                "old.acme.example": {"CNAME": "gone.acme.example"}}
        ask, asked = asker(zone)
        doh.gather(["vpn.acme.example", "nas.acme.example", "www.acme.co.zw", "www.acme.co.at", "old.acme.example"],
                   [], ask)
        self.assertEqual([name for name, kind in asked if kind == "SOA"], ["co.zw", "lapsed-vendor.co.at", "at"],
                         "never a local top-level domain; co.zw may be a suffix, so it is asked though it is the "
                         "host's own; the top-level domain of a domain that does not exist")
        self.assertTrue(doh.maybe_suffix("co.zw") and doh.maybe_suffix("com.xx"))
        for name in ("acme.example", "acme.de", "co.example", "a.co.zw"):
            self.assertFalse(doh.maybe_suffix(name), name)

    def test_an_app_service_host_asks_its_verification_id(self):
        """MAIL-002 tells an App Service host another subscription cannot take by its TXT at asuid.<host>."""
        zone = {"shop.acme.example": {"CNAME": "acme-shop.azurewebsites.net"},
                "www.acme.example": {"CNAME": "acme.vercel-dns.example"}}
        ask, asked = asker(zone)
        doh.gather(["shop.acme.example", "www.acme.example"], [], ask)
        self.assertIn(("asuid.shop.acme.example", "TXT"), asked)
        self.assertNotIn(("asuid.www.acme.example", "TXT"), asked)

    def test_spf_targets_until_ten_lookups(self):
        zone = {"acme.example": {"TXT": ["v=spf1 include:s1.example -all"]}}
        for number in range(1, 15):
            zone["s%d.example" % number] = {"TXT": ["v=spf1 a include:s%d.example -all" % (number + 1)]}
        ask, asked = asker(zone)
        doh.gather([], ["acme.example"], ask)
        targets = [name for name, kind in asked if name.startswith("s")]
        self.assertEqual(targets, ["s1.example", "s2.example", "s3.example", "s4.example", "s5.example"],
                         "no target is asked once the count passes ten")
        table = doh.Table([row(name, "TXT", zone=zone) for name, _kind in asked])
        self.assertEqual(doh.spf_walk("acme.example", lambda name: table.get(name, "TXT")).lookups, 11)
        many = {"acme.example": {"TXT": ["v=spf1 " + "a " * 11 + "include:s1.example -all"]}}
        ask, asked = asker(many)
        doh.gather([], ["acme.example"], ask)
        self.assertEqual(asked, [("acme.example", "TXT"), ("_dmarc.acme.example", "TXT")],
                         "a record over the limit by itself needs no more questions")

    def test_the_limit(self):
        ask, asked = asker()
        names = ["h%d.acme.example" % number for number in range(80)]
        rows, stopped = doh.gather(names, ["acme.example"], ask)
        self.assertEqual(len(asked), doh.MAX_QUERIES)
        self.assertEqual(stopped, "the limit of 120 questions was reached")
        _rows, stopped = doh.gather(names, [], asker()[0], limit=5)
        self.assertIn("limit of 5", stopped)

    def test_a_target_that_is_not_a_name_ends_the_reading(self):
        """include:192.0.2.10 and include:spf-mailer are never asked, and the reading still ends."""
        for record in ("v=spf1 include:192.0.2.10 -all", "v=spf1 include:spf-mailer -all", "v=spf1 redirect=x_y"):
            with self.subTest(record):
                ask, asked = asker({"acme.example": {"TXT": [record]}})
                done = {}
                thread = threading.Thread(target=lambda: done.setdefault("got", doh.gather([], ["acme.example"], ask)),
                                          daemon=True)
                thread.start()
                thread.join(5)
                self.assertFalse(thread.is_alive(), "gather() did not end")
                self.assertEqual(asked, [("acme.example", "TXT"), ("_dmarc.acme.example", "TXT")])
                rows, stopped = done["got"]
                self.assertIsNone(stopped)
                walk = doh.spf_walk("acme.example", lambda name: doh.Table(rows).get(name, "TXT"))
                self.assertEqual(len(walk.invalid), 1, walk)

    def test_a_refused_name_counts_as_tried(self):
        """A name that is not one is never asked and counts as tried, so a loop that waits for its answer ends."""
        asked = []
        asker = doh._Asker(lambda name, kind: asked.append((name, kind)), 5)
        for name in ("192.0.2.10", "spf-mailer", "bad..example"):
            with self.subTest(name):
                self.assertIsNone(asker.put(name, "TXT"))
                self.assertTrue(asker.asked(name))
        self.assertEqual(asked, [])
        self.assertFalse(asker.asked("acme.example"), "a name not yet put is not tried")

    def test_failures_and_bad_names(self):
        asked = []

        def ask(name, kind):
            asked.append((name, kind))
            if kind == "TXT":
                return None
            raise doh.Stop("the resolver could not be reached (ConnectionRefusedError)")
        rows, stopped = doh.gather(["bad_host..example", "acme.example"], ["acme.example"], ask)
        self.assertEqual(rows, [])
        self.assertEqual(stopped, "the resolver could not be reached (ConnectionRefusedError)")
        self.assertEqual(asked, [("acme.example", "TXT"), ("_dmarc.acme.example", "TXT"), ("acme.example", "CNAME")])


class ResolverTest(unittest.TestCase):
    def test_both_shapes_over_http(self):
        with mock_dns.MockResolver(ZONE) as server:
            for shape in ("cloudflare", "google"):
                data, made = doh.Resolver(server.url(shape)).fetch("status.acme.example", "A")
                self.assertEqual(made, row("status.acme.example", "A"))
                self.assertEqual(data["Status"], 3)
        self.assertEqual(server.questions, [("status.acme.example", "A")] * 2)

    def test_what_fails(self):
        with mock_dns.MockResolver(ZONE) as server:
            resolver = doh.Resolver(server.url().replace("/dns-query", "/elsewhere"))
            with self.assertRaisesRegex(doh.Failed, "answered HTTP 404"):
                resolver.fetch("acme.example", "TXT")
        with self.assertRaisesRegex(doh.Failed, "answered another question"):
            doh.checked("r.example", 200, b'{"Status":0,"Question":[{"name":"b.example","type":16}]}', "a.example",
                        "TXT")
        with self.assertRaisesRegex(doh.Failed, "did not answer JSON"):
            doh.checked("r.example", 200, b"<html>", "a.example", "TXT")
        with self.assertRaises(doh.Stop):
            doh.Resolver("http://127.0.0.1:9/dns-query", timeout=2).fetch("acme.example", "TXT")
        with self.assertRaises(ValueError):
            doh.Resolver("ftp://dns.example/")


    def test_one_deadline_bounds_a_question(self):
        """A resolver, or something in its place, that answers a byte at a time cannot hold the lookup."""
        stop = threading.Event()
        self.addCleanup(stop.set)

        def drip(conn):
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
            for _ in range(20):
                if stop.wait(0.3):
                    return
                conn.sendall(b"x")
        with RawServer(drip) as server, mock.patch.object(doh, "DEADLINE", 1.0):
            started = time.monotonic()
            with self.assertRaisesRegex(doh.Stop, "took more than 1 seconds"):
                doh.Resolver(server.base_url + "/dns-query", timeout=2).fetch("acme.example", "TXT")
        self.assertLess(time.monotonic() - started, 4)

    def test_the_resolvers(self):
        self.assertEqual(doh.RESOLVERS, {"cloudflare": "https://cloudflare-dns.com/dns-query",
                                         "google": "https://dns.google/resolve"})
        self.assertEqual(doh.Resolver(doh.RESOLVERS["cloudflare"]).path_for("_dmarc.Acme.example.", "TXT"),
                         "/dns-query?name=_dmarc.acme.example&type=TXT")


if __name__ == "__main__":
    unittest.main()
