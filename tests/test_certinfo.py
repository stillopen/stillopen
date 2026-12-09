"""lib.certinfo: the validity and names of a certificate, read from its DER without ssl's private functions."""
import calendar
import unittest

import _path  # noqa: F401
import cert_fixtures
from lib import certinfo


def tlv(tag, content):
    if len(content) < 128:
        return bytes((tag, len(content))) + content
    size = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes((tag, 0x80 | len(size))) + size + content


def name(**parts):
    oids = {"CN": b"\x55\x04\x03", "O": b"\x55\x04\x0a"}
    return tlv(0x30, b"".join(tlv(0x31, tlv(0x30, tlv(0x06, oids[key]) + value)) for key, value in parts.items()))


def built(not_before, not_after, version=True, issuer=None):
    """A certificate's DER, made here: validity and names only, an empty signature."""
    fields = (tlv(0xA0, tlv(0x02, b"\x02")) if version else b"") + tlv(0x02, b"\x01") + tlv(0x30, tlv(0x06, b"\x2a"))
    fields += issuer if issuer is not None else name(O=tlv(0x13, b"Example Trust"), CN=tlv(0x0C, b"Issuer 1"))
    fields += tlv(0x30, not_before + not_after) + name(CN=tlv(0x0C, b"app.acme.example")) + tlv(0x30, b"")
    return tlv(0x30, tlv(0x30, fields) + tlv(0x30, tlv(0x06, b"\x2a")) + tlv(0x03, b"\x00"))


def utc(text):
    return tlv(0x17, text.encode())


def generalized(text):
    return tlv(0x18, text.encode())


class FixtureTest(unittest.TestCase):
    def test_the_demo_certificates(self):
        made = certinfo.parse(cert_fixtures.der("vulnerable"))
        self.assertEqual((made.subject_cn, made.issuer_o, made.issuer_cn),
                         ("app.acme-insights.example", "Let's Encrypt", "Stand-in"))
        self.assertEqual(made.not_before, calendar.timegm((2026, 9, 10, 9, 0, 0)))
        self.assertEqual(made.not_after, calendar.timegm((2026, 12, 9, 8, 59, 59)))
        self.assertEqual(len(made.sha256), 64)
        fixed = certinfo.parse(cert_fixtures.der("fixed"))
        self.assertEqual(fixed.not_after, calendar.timegm((2027, 2, 18, 8, 59, 59)))
        self.assertNotEqual(fixed.sha256, made.sha256)

    def test_both_time_forms(self):
        edges = certinfo.parse(cert_fixtures.der("edges"))
        self.assertEqual(edges.not_before, calendar.timegm((1999, 12, 31, 23, 59, 59)), "a UTCTime")
        self.assertEqual(edges.not_after, calendar.timegm((2050, 1, 1, 0, 0, 0)), "a GeneralizedTime")


class BuiltTest(unittest.TestCase):
    def test_two_digit_years(self):
        made = certinfo.parse(built(utc("500101000000Z"), utc("491231235959Z")))
        self.assertEqual(made.not_before, calendar.timegm((1950, 1, 1, 0, 0, 0)))
        self.assertEqual(made.not_after, calendar.timegm((2049, 12, 31, 23, 59, 59)))
        self.assertEqual((made.issuer_o, made.issuer_cn, made.subject_cn),
                         ("Example Trust", "Issuer 1", "app.acme.example"))

    def test_the_last_day_of_each_month(self):
        made = certinfo.parse(built(generalized("20240229120000Z"), utc("270430235959Z")))
        self.assertEqual(made.not_before, calendar.timegm((2024, 2, 29, 12, 0, 0)), "a leap day")
        self.assertEqual(made.not_after, calendar.timegm((2027, 4, 30, 23, 59, 59)))

    def test_a_version_1_certificate_and_other_strings(self):
        issuer = name(O=tlv(0x1E, "Trust".encode("utf-16-be")))
        made = certinfo.parse(built(generalized("20260101000000Z"), generalized("20270101000000Z"), version=False,
                                    issuer=issuer))
        self.assertEqual((made.issuer_o, made.issuer_cn), ("Trust", None))

    def test_what_is_refused(self):
        good = built(utc("260101000000Z"), utc("270101000000Z"))
        bad = [b"", b"\x30", good[:-3], b"\x31" + good[1:], good + b"\x00",
               built(utc("260101000000+0100"), utc("270101000000Z")),
               built(utc("2601010000Z"), utc("270101000000Z")),
               built(generalized("20261301000000Z"), utc("270101000000Z")),
               built(generalized("20260231000000Z"), generalized("20270101000000Z")),
               built(utc("260101000000Z"), utc("270229000000Z")),
               built(utc("260101000000Z"), generalized("00000101000000Z")),
               built(utc("260101000000Z"), generalized("2027010100000.5Z")),
               built(utc("260101000000Z"), b""),
               "not bytes"]
        for der in bad:
            with self.subTest(der=der[:20]):
                with self.assertRaises(ValueError):
                    certinfo.parse(der)


if __name__ == "__main__":
    unittest.main()
