"""Certificates for the tests and the demo: certificates only, never a private key.

Made with openssl 3.5 and a throwaway P-256 key for each, which was not kept, so none of them can serve a site. The
issuer is a stand-in named Let's Encrypt, so the demo's CAA record (letsencrypt.org) fits the certificate; no real
authority signed them. Each is DER, base64 encoded:
- VULNERABLE: app.acme-insights.example (and preview), valid from 10 September 2026 09:00 to 9 December 2026 08:59:59
  UTC, 90 days, the demo's vulnerable twin's certificate, in its last week on the demo's day;
- FIXED: the same names, valid from 20 November 2026 09:00 to 18 February 2027 08:59:59 UTC;
- EDGES: edge.acme-insights.example, valid from 31 December 1999 23:59:59 (a UTCTime) to 1 January 2050 00:00
  (a GeneralizedTime).
"""
import base64
import calendar

VULNERABLE = (
    "MIIB9zCCAZ6gAwIBAgICEAUwCgYIKoZIzj0EAwIwODELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUxldCdzIEVuY3J5cHQxETAP"
    "BgNVBAMMCFN0YW5kLWluMB4XDTI2MDkxMDA5MDAwMFoXDTI2MTIwOTA4NTk1OVowJDEiMCAGA1UEAwwZYXBwLmFjbWUtaW5z"
    "aWdodHMuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBu45jrx4ARSOQBat3O3aJ6loyrGJO0deHVyAI8rH6/k"
    "elhFSu0kBAuWmxJKa2uYvD8czsHv+l5QGakZ2scJNj+jgaswgagwQwYDVR0RBDwwOoIZYXBwLmFjbWUtaW5zaWdodHMuZXhh"
    "bXBsZYIdcHJldmlldy5hY21lLWluc2lnaHRzLmV4YW1wbGUwDAYDVR0TAQH/BAIwADATBgNVHSUEDDAKBggrBgEFBQcDATAd"
    "BgNVHQ4EFgQUv2zf5+CiAAr/M+YmgT1qT/qMD5UwHwYDVR0jBBgwFoAUvt6l5OfPYqhAArIKudQCw/jFLkswCgYIKoZIzj0E"
    "AwIDRwAwRAIgIzSrmFa06Cy629Yh6J407F1yktczaP9J0gr3rGqAKIwCIAMOwwBn2B6lrvGdLBgN7vhuiasvVC+1ku3WIE65"
    "KRwv")

FIXED = (
    "MIIB+TCCAZ6gAwIBAgICEAYwCgYIKoZIzj0EAwIwODELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUxldCdzIEVuY3J5cHQxETAP"
    "BgNVBAMMCFN0YW5kLWluMB4XDTI2MTEyMDA5MDAwMFoXDTI3MDIxODA4NTk1OVowJDEiMCAGA1UEAwwZYXBwLmFjbWUtaW5z"
    "aWdodHMuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEnM2N/e+Wa32NyzQj/bu8aYKnWds/M1GzrR9l48/OWV"
    "WUdsMVLV3Yg9/SQzH1HVZvbdI/lDaq+wGbRrjpqPr7ejgaswgagwQwYDVR0RBDwwOoIZYXBwLmFjbWUtaW5zaWdodHMuZXhh"
    "bXBsZYIdcHJldmlldy5hY21lLWluc2lnaHRzLmV4YW1wbGUwDAYDVR0TAQH/BAIwADATBgNVHSUEDDAKBggrBgEFBQcDATAd"
    "BgNVHQ4EFgQU4R6ExJlDdsGtABub4M9Y/UP5v5cwHwYDVR0jBBgwFoAUvt6l5OfPYqhAArIKudQCw/jFLkswCgYIKoZIzj0E"
    "AwIDSQAwRgIhAJQcjjKMEBdXG3ttjKrpAPkT/MojO5hHzu9n3dQax7YTAiEAhDUB8FblJVTizZx16gvSmJBPiZcydn9CqQZT"
    "VKdmoHQ=")

EDGES = (
    "MIIB+zCCAaGgAwIBAgICEAcwCgYIKoZIzj0EAwIwODELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUxldCdzIEVuY3J5cHQxETAP"
    "BgNVBAMMCFN0YW5kLWluMCAXDTk5MTIzMTIzNTk1OVoYDzIwNTAwMTAxMDAwMDAwWjAlMSMwIQYDVQQDDBplZGdlLmFjbWUt"
    "aW5zaWdodHMuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBlqU8IYwtBQZn5lB+oBY+Y2AB/XuhDaTmVMjBnl"
    "JO2zcklk96QIkcwHzm3lCV/iX1YvJLWmmPfX6tCf+vnZn0SjgaswgagwQwYDVR0RBDwwOoIZYXBwLmFjbWUtaW5zaWdodHMu"
    "ZXhhbXBsZYIdcHJldmlldy5hY21lLWluc2lnaHRzLmV4YW1wbGUwDAYDVR0TAQH/BAIwADATBgNVHSUEDDAKBggrBgEFBQcD"
    "ATAdBgNVHQ4EFgQU4FeYpLY9xI3LxYTIZ6HCiKDd28IwHwYDVR0jBBgwFoAUvt6l5OfPYqhAArIKudQCw/jFLkswCgYIKoZI"
    "zj0EAwIDSAAwRQIgGXyeAAinGG5NK8Ly6B80ivdfahVT3GDFsdO2Fwx3rkgCIQDhoRUJ0bPybZxlFSljRUzXHI70OBXz7R5r"
    "MgTzVtd0ug==")

# The demo's day, at which the live scan judges the certificates (render_demo.py).
DEMO_NOW = calendar.timegm((2026, 12, 4, 9, 0, 0, 0, 0, 0))


def der(name):
    return base64.b64decode("".join({"vulnerable": VULNERABLE, "fixed": FIXED, "edges": EDGES}[name]))


def reader(served):
    """A TLS reader for the live scan that serves {host: (DER or None, verify error or None)} and counts each
    handshake against the scan's budget, as the real one does. A host it does not serve fails to connect."""
    def read(host, port, timeout, take):
        take()
        if host not in served:
            return {"der": None, "error": None, "failure": "ConnectionRefusedError"}
        data, error = served[host]
        return {"der": data, "error": error, "failure": None}
    return read


def demo_reader(variant):
    """The demo's TLS: each twin's certificate on its site. The vulnerable twin's preview is no longer served by its
    platform, so its handshake fails."""
    served = {"app.acme-insights.example": (der(variant), None)}
    if variant == "fixed":
        served["preview.acme-insights.example"] = (der("fixed"), None)
    return reader(served)
