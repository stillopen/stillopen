"""A stand-in DNS-over-HTTPS resolver, answering from a table, in both resolvers' shapes.

A zone is {name: {type: [data, ...]}} with "CNAME" as one name, plus two optional keys: "_servfail", names the
resolver cannot answer for (Status 2), and "_compact", domains whose missing names answer Status 0 and nothing, as
zones signed online do (RFC 9824). Any other name that is not in the table does not exist (Status 3).

respond() answers a GET as Cloudflare does at /dns-query (it needs accept: application/dns-json, else 400; names
without the final dot; TXT as quoted strings of at most 255 bytes) or as Google does at /resolve (names with the
final dot; TXT joined; a Comment). MockResolver serves a zone on 127.0.0.1 and records each question.
"""
import http.server
import json
import threading
from urllib.parse import parse_qs, urlsplit

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
SOA = "ns1.dns-host.example. hostmaster.dns-host.example. 2026120701 7200 3600 1209600 300"
_PLATFORMS = {
    "azurewebsites.net": {"SOA": [SOA]},
    "vercel-dns.com": {"SOA": [SOA]},
    "cname.vercel-dns.com": {"A": ["192.0.2.20"]},
    "_spf.mailer.example": {"TXT": ["v=spf1 ip4:198.51.100.0/24 -all"]},
}
# The demo's DNS (demo/PLANTED.md). The vulnerable twin: DMARC p=none and SPF +all; status.acme-insights.example
# still points at an Azure app that was deleted; preview.acme-insights.example points at Vercel, which no longer
# serves it (the live scan reads its page); no CAA record. The fixed twin: DMARC p=reject, SPF -all, the Azure app
# is there, Vercel serves the preview (only the live scan can tell), and CAA names Let's Encrypt.
ZONES = {
    "vulnerable": dict(_PLATFORMS, **{
        "acme-insights.example": {"A": ["203.0.113.10"], "TXT": ["v=spf1 include:_spf.mailer.example +all"]},
        "_dmarc.acme-insights.example": {"TXT": ["v=DMARC1; p=none; rua=mailto:dmarc@acme-insights.example"]},
        "app.acme-insights.example": {"A": ["203.0.113.10"]},
        "www.acme-insights.example": {"CNAME": "app.acme-insights.example"},
        "status.acme-insights.example": {"CNAME": "acme-insights-status.azurewebsites.net"},
        "preview.acme-insights.example": {"CNAME": "cname.vercel-dns.com"},
    }),
    "fixed": dict(_PLATFORMS, **{
        "acme-insights.example": {"A": ["203.0.113.10"], "TXT": ["v=spf1 include:_spf.mailer.example -all"],
                                  "CAA": ['0 issue "letsencrypt.org"',
                                          '0 iodef "mailto:security@acme-insights.example"']},
        "_dmarc.acme-insights.example": {"TXT": ["v=DMARC1; p=reject; rua=mailto:dmarc@acme-insights.example"]},
        "app.acme-insights.example": {"A": ["203.0.113.10"]},
        "www.acme-insights.example": {"CNAME": "app.acme-insights.example"},
        "status.acme-insights.example": {"CNAME": "acme-insights-status.azurewebsites.net"},
        "acme-insights-status.azurewebsites.net": {"A": ["198.51.100.30"]},
        "preview.acme-insights.example": {"CNAME": "cname.vercel-dns.com"},
    }),
}


def _norm(name):
    return name.strip().lower().rstrip(".")


def _compact(zone, name):
    return any(name == domain or name.endswith("." + domain) for domain in zone.get("_compact", ()))


def resolve(zone, name, kind):
    """(status, [(name, type, data)]) as a recursive resolver finds them, CNAMEs followed."""
    name, found = _norm(name), []
    for _ in range(12):
        if name in zone.get("_servfail", ()):
            return 2, found
        node = zone.get(name)
        if node is None:
            return (0 if _compact(zone, name) else 3), found
        if "CNAME" in node and kind != "CNAME":
            found.append((name, "CNAME", node["CNAME"]))
            name = _norm(node["CNAME"])
            continue
        if kind == "CNAME":
            return 0, found + ([(name, "CNAME", node["CNAME"])] if "CNAME" in node else [])
        return 0, found + [(name, kind, data) for data in node.get(kind, ())]
    return 2, found


def quoted(text):
    """TXT presentation format: strings of at most 255 bytes, quoted, with \" and \\ escaped."""
    raw = text.encode("utf-8")
    parts = [raw[index:index + 255] for index in range(0, len(raw), 255)] or [b""]
    return " ".join('"%s"' % part.decode("utf-8", "replace").replace("\\", "\\\\").replace('"', '\\"')
                    for part in parts)


def shaped(zone, name, kind, shape):
    """The JSON a resolver of this shape ("cloudflare" or "google") sends for one question."""
    status, found = resolve(zone, name, kind)
    dot = "." if shape == "google" else ""
    number = TYPES.get(kind.upper(), 0)
    body = {"Status": status, "TC": False, "RD": True, "RA": True, "AD": False, "CD": False,
            "Question": [{"name": _norm(name) + dot, "type": number}]}
    records = []
    for owner, rtype, data in found:
        if rtype == "TXT":
            data = data if shape == "google" else quoted(data)
        elif rtype == "CNAME":
            data = _norm(data) + "."
        records.append({"name": owner + dot, "type": TYPES[rtype], "TTL": 300, "data": data})
    if records:
        body["Answer"] = records
    if status == 3 or (status == 0 and not [r for r in found if r[1] == kind]):
        body["Authority"] = [{"name": "dns-host.example" + dot, "type": 6, "TTL": 300, "data": SOA}]
    if shape == "google":
        body["Comment"] = "Response from 192.0.2.53."
    return body


def respond(zone, path, query, headers):
    """(status, body text) for a GET of a DoH path, or None for a path that is not one."""
    if path not in ("/dns-query", "/resolve"):
        return None
    shape = "cloudflare" if path == "/dns-query" else "google"
    if shape == "cloudflare" and "application/dns-json" not in (headers.get("accept") or ""):
        return 400, "Bad Request"
    name, kind = (query.get("name") or [""])[0], (query.get("type") or ["A"])[0].upper()
    if not name or kind not in TYPES:
        return 400, json.dumps({"Status": 1, "Comment": "bad question"})
    return 200, json.dumps(shaped(zone, name, kind, shape))


class MockResolver:
    def __init__(self, zone):
        self.zone = zone
        self.questions = []
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True)

    def url(self, shape="cloudflare"):
        return "http://127.0.0.1:%d%s" % (self.server.server_address[1],
                                         "/dns-query" if shape == "cloudflare" else "/resolve")

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def _handler(self):
        mock = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                parts = urlsplit(self.path)
                query = parse_qs(parts.query)
                mock.questions.append(((query.get("name") or [""])[0], (query.get("type") or [""])[0]))
                made = respond(mock.zone, parts.path, query, {"accept": self.headers.get("Accept")})
                status, text = made if made is not None else (404, "not found")
                data = text.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/dns-json" if status == 200 else "text/plain")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return Handler


def reading(zone, hosts, mail, shape="cloudflare"):
    """The rows dnslookup.py and snapshot.py record for these names, read from a zone."""
    from lib import doh
    rows, _stopped = doh.gather(hosts, mail, lambda name, kind: doh.answer(shaped(zone, name, kind, shape)))
    return rows


def demo_snapshot(variant, hosts, mail):
    """demo/snapshots/<variant>/dns.json as recorded: the demo zone's answers for the demo app's names."""
    return {"provider": "dns", "source": "fixture", "collected_at": "2026-12-04T00:00:00Z",
            "operations": ["DNS answers, recorded for the demo"],
            "items": {"answers": reading(ZONES[variant], hosts, mail)}}


class Snapshots:
    """A temporary snapshots folder whose dns.json holds a zone's answers for these names."""

    def __init__(self, zone, hosts=(), mail=(), shape="cloudflare", rows=None):
        self.data = {"provider": "dns", "source": "fixture", "collected_at": "2026-12-07T00:00:00Z",
                     "operations": ["answers"],
                     "items": {"answers": rows if rows is not None else reading(zone, list(hosts), list(mail),
                                                                                shape)}}
        self.folder = None

    def __enter__(self):
        import tempfile
        self.folder = tempfile.mkdtemp(prefix="stillopen-dns-")
        with open(self.folder + "/dns.json", "w", encoding="utf-8") as handle:
            json.dump(self.data, handle)
        return self.folder

    def __exit__(self, *exc):
        import shutil
        shutil.rmtree(self.folder, ignore_errors=True)
