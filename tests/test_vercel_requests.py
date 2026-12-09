"""Vercel's request logs end to end: the CLI's lines (no client address) and a log drain's (with one), through a hunt
with web rules that read the user agent, the host and the address. Every value is made up; the field names are those
of a live `vercel logs requests --json` line."""
import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
import hunt
from hunt_helpers import TempRules

RULE = ("title: %s\nstatus: experimental\nlogsource:\n    category: webserver\ndetection:\n    selection:\n"
        "%s    condition: selection\nlevel: medium\n")
RULES = {
    "preview_host.yml": RULE % ("Preview host answered", "        cs-host|endswith: .preview.app.example\n"),
    "far_country.yml": RULE % ("Request from a far country", "        country: XB\n"),
    "known_address.yml": RULE % ("Request from a known address", "        c-ip|cidr: 203.0.113.0/24\n"),
}


def cli_line(n, when, path="/", agent="Mozilla/5.0 (X11; Linux x86_64)", host="app.example", country="XA",
             status=200):
    return {"type": "request", "data": {
        "timestamp": "2026-12-06T10:%02d:00.000Z" % when, "projectId": "prj_example0001",
        "requestId": "req_example%04d" % n, "deploymentId": "dpl_example0001", "environment": "production",
        "requestHostname": host, "requestPath": path, "requestMethod": "GET", "httpStatus": status, "route": path,
        "pathType": "static", "cacheResult": "HIT", "edgeNetworkRegion": "xx1", "service": "web",
        "clientIpCountry": country, "clientUserAgent": agent, "wafAction": "allow"}}


def summary_line(count, more=False):
    return {"type": "summary", "recordsReturned": count, "pagination": {"hasMore": more, "next": "c1" if more else None}}


DRAIN = {"id": "log_example0001", "requestId": "req_example9001", "timestamp": 1796637600000, "source": "edge",
         "proxy": {"clientIp": "203.0.113.77", "method": "GET", "host": "app.example", "path": "/admin",
                   "userAgent": ["nuclei/3.1"], "statusCode": 404, "wafAction": "log", "vercelCache": "MISS"}}


def write_lines(path, records):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("".join(json.dumps(record) + "\n" for record in records))


class VercelRequestsTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="stillopen-vercel-req-")
        self.logs = os.path.join(self.root, "logs")
        page_one = [cli_line(1, 0), cli_line(2, 1, "/pricing"), cli_line(3, 2, "/search", agent="sqlmap/1.8#stable"),
                    cli_line(4, 3, host="feature-x.preview.app.example", country="XB"), summary_line(4, more=True)]
        # Page 2 read twice, as two collections that overlap would: its requests count once.
        page_two = [cli_line(4, 3, host="feature-x.preview.app.example", country="XB"), cli_line(5, 4, "/about"),
                    summary_line(2)]
        write_lines(os.path.join(self.logs, "vercel-requests", "page-0001.jsonl"), page_one)
        write_lines(os.path.join(self.logs, "vercel-requests", "page-0002.jsonl"), page_two)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def run_hunt(self):
        with TempRules(RULES) as rules_dir:
            return hunt.hunt(self.logs, specs={}, rules_dir=rules_dir, include_pack=True,
                             filters={"include_rules": ["HUNT-012", "preview_host", "far_country", "known_address"]})

    def test_the_cli_lines(self):
        result = self.run_hunt()
        (source,) = [s for s in result["sources"] if s["events"]]
        self.assertEqual((source["source"], source["events"]), ("vercel-requests", 5))
        self.assertEqual(result["summary"]["duplicates"], 1, "a request read twice counts once, by its requestId")
        hits = sorted((hit["rule"], hit["summary"]) for hit in result["hits"])
        self.assertEqual(hits, [("HUNT-012", "GET /search, status 200"), ("far_country", "GET /, status 200"),
                                ("preview_host", "GET /, status 200")])
        rows = {row["id"]: row for row in result["rules"]}
        self.assertEqual((rows["HUNT-012"]["status"], rows["HUNT-012"]["hits"]), ("ran", 1))
        self.assertEqual((rows["known_address"]["status"], rows["known_address"]["reason"]),
                         ("ran", "these logs never had c-ip"), "an address rule says the CLI's lines have none")
        evidence = [hit for hit in result["hits"] if hit["rule"] == "HUNT-012"][0]
        self.assertIn("sqlmap/1.8#stable", json.dumps(evidence))

    def test_a_log_drain_gives_the_address(self):
        write_lines(os.path.join(self.logs, "vercel-requests", "drain.ndjson"), [DRAIN])
        result = self.run_hunt()
        (source,) = [s for s in result["sources"] if s["events"]]
        self.assertEqual(source["events"], 6)
        found = sorted((hit["rule"], hit["summary"]) for hit in result["hits"])
        self.assertIn(("HUNT-012", "GET /admin from 203.0.113.77, status 404"), found)
        self.assertIn(("known_address", "GET /admin from 203.0.113.77, status 404"), found)
        rows = {row["id"]: row for row in result["rules"]}
        self.assertEqual((rows["known_address"]["reason"], rows["HUNT-012"]["hits"]), ("", 2))


if __name__ == "__main__":
    unittest.main()
