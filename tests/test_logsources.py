import gzip
import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from lib import logsources, sigma
from lib.timeparse import iso

GOTRUE = json.dumps({"component": "api", "method": "POST", "path": "/token", "referer": "https://acme.example",
                     "remote_addr": "198.51.100.7", "status": 400, "grant_type": "password",
                     "msg": "request completed"})
AUTH_STREAM = {"type": "log-entry", "data": {"id": "a1", "timestamp": 1764684131000000, "event_message": GOTRUE}}
AUTH_ATTRS = {"timestamp": "2025-12-02T14:02:11.250Z", "event_message": "request completed", "log_attributes": {
    "path": "/verify?type=signup&redirect_to=https%3A%2F%2Fevil-preview.vercel.app%2Fcb", "method": "GET",
    "status": "303", "remote_addr": "203.0.113.9", "auth_event.action": "user_signedup",
    "auth_event.actor_username": "sam@example.com"}}
AUTH_OLD = {"timestamp": 1764684140000000,
            "metadata": [{"path": "/token?grant_type=refresh_token", "status": 200, "remote_addr": "192.0.2.10"}]}
API_ATTRS = {"timestamp": 1764684131000000, "log_attributes": {
    "request.method": "GET", "request.path": "/rest/v1/invoices", "request.search": "?select=*&limit=1000",
    "response.status_code": 200, "request.headers.cf_connecting_ip": "198.51.100.23",
    "request.sb.jwt.apikey.payload.role": "anon"}}
API_OLD = {"timestamp": 1764684150000000, "metadata": [{
    "request": [{"method": "POST", "path": "/rest/v1/rpc/grant_credits",
                 "headers": [{"x_real_ip": "192.0.2.4", "user_agent": "supabase-js/2"}],
                 "sb": [{"jwt": [{"authorization": [{"payload": [{"role": "authenticated"}]}]}]}]}],
    "response": [{"status_code": 403}]}]}
API_MESSAGE = {"timestamp": "2025-12-02T14:05:00Z",
               "event_message": "GET | 200 | 198.51.100.23 | 8f1 | https://abc.supabase.co/rest/v1/profiles?select=* | node"}
# A line of `vercel logs requests --json` as the CLI writes it: every field it has, made-up values, no client address.
VERCEL_CLI = {"type": "request", "data": {
    "timestamp": "2025-12-02T14:09:00.000Z", "projectId": "prj_example0001", "requestId": "req_example0001",
    "deploymentId": "dpl_example0001", "environment": "production", "requestHostname": "app.example",
    "requestPath": "/.env?x=1", "requestMethod": "GET", "httpStatus": 404, "route": "/[slug]", "pathType": "static",
    "cacheResult": "MISS", "edgeNetworkRegion": "xx1", "service": "web", "clientIpCountry": "XA",
    "clientUserAgent": "Mozilla/5.0 zgrab/0.x", "wafAction": "allow"}}
# Older names some exports and the demo's logs use, still read.
VERCEL_OLDER = {"type": "request", "data": {"timestamp": "2025-12-02T14:09:00.000Z", "requestMethod": "GET",
                                            "requestPath": "/.env", "httpStatus": 404, "clientIp": "203.0.113.77",
                                            "userAgent": "Mozilla/5.0 zgrab/0.x", "domain": "acme.example"}}
VERCEL_DRAIN = {"timestamp": 1764684540000, "proxy": {"clientIp": "203.0.113.77", "method": "GET",
                                                      "host": "acme.example", "path": "/.git/config?x=1",
                                                      "userAgent": ["curl/8.4"], "statusCode": 200, "referer": ""}}
STRIPE_PAGE = {"object": "list", "has_more": False, "data": [
    {"id": "evt_1", "object": "event", "type": "customer.subscription.created", "created": 1764684600,
     "livemode": True, "request": {"id": "req_1"},
     "data": {"object": {"id": "sub_1", "customer": "cus_1", "items": {"data": [{"price": {"id": "price_cheap"}}]}}}},
    {"id": "evt_2", "object": "event", "type": "charge.failed", "created": 1764684601, "request": "req_old",
     "data": {"object": {"id": "ch_1", "amount": 100, "currency": "usd", "failure_code": "card_declined",
                         "billing_details": {"email": "kim@example.com"}}}}]}
ACCESS_LINES = [
    '203.0.113.50 - - [02/Dec/2025:16:09:52 +0200] "POST /webhooks/stripe HTTP/1.1" 200 2 "-" "Stripe/1.0"',
    '10.0.0.2 - - [02/Dec/2025:14:10:00 +0000] "GET /api/x?y=1 HTTP/1.1" 404 10 "-" "curl" "198.51.100.5, 10.0.0.1"',
]
APP_LINE = {"time": "2025-12-02T14:20:00Z", "event": "premium_field_served", "user_plan": "free",
            "route": "/api/forecast", "user": {"email": "lee@example.com"}}


def one(source, record):
    events = logsources.events_from_records(source, [record])
    return {key: value for key, value in events[0].items() if not key.startswith("_")}, events[0]


class NormaliseTest(unittest.TestCase):
    def test_supabase_auth_shapes(self):
        fields, event = one("supabase-auth", AUTH_STREAM)
        self.assertEqual(fields, {"path": "/token", "method": "POST", "status": 400, "client_ip": "198.51.100.7",
                                  "grant_type": "password", "referer": "https://acme.example",
                                  "referer_host": "acme.example"})
        self.assertEqual(iso(event["_time"]), "2025-12-02T14:02:11.000Z")
        fields, _ = one("supabase-auth", AUTH_ATTRS)
        self.assertEqual(fields["redirect_to"], "https://evil-preview.vercel.app/cb")
        self.assertEqual(fields["redirect_host"], "evil-preview.vercel.app")
        self.assertEqual((fields["status"], fields["action"], fields["actor_username"]),
                         (303, "user_signedup", "sam@example.com"))
        fields, _ = one("supabase-auth", AUTH_OLD)
        self.assertEqual((fields["path"], fields["grant_type"], fields["client_ip"]),
                         ("/token", "refresh_token", "192.0.2.10"))
        events = logsources.events_from_records("supabase-auth", [{"result": [AUTH_OLD, AUTH_OLD]}])
        self.assertEqual(len(events), 2)

    def test_gotrue_referer(self):
        """GoTrue logs the path without its query (r.URL.Path) and puts the redirect_to it accepted in referer, else
        the Referer header, else the Site URL (internal/utilities/request.go GetReferrer); the log field reference
        lists log_attributes['referer']. So a real line carries the redirect target in referer, never in path."""
        line = {"component": "api", "method": "GET", "path": "/verify", "referer": "https://evil-preview.vercel.app/cb",
                "remote_addr": "203.0.113.9", "status": 303, "time": "2026-12-02T14:02:11Z"}
        stream = {"type": "log-entry", "data": {"id": "r1", "timestamp": 1764684131000000,
                                                "event_message": json.dumps(line)}}
        attrs = {"timestamp": "2026-12-02T14:02:11.250Z", "event_message": "request completed",
                 "log_attributes": dict(line, referer="https://Evil-Preview.vercel.app/cb?token=abc123")}
        for record in (stream, attrs):
            fields, _ = one("supabase-auth", record)
            self.assertEqual((fields["path"], fields["referer_host"]), ("/verify", "evil-preview.vercel.app"))
            self.assertNotIn("redirect_to", fields, "the path held no query")
            self.assertNotIn("abc123", fields["referer"], "a signed link's token in it is hidden")
        fields, _ = one("supabase-auth", AUTH_OLD)
        self.assertNotIn("referer", fields, "a line without one has none")

    def test_gotrue_metering_line(self):
        """An anonymous sign-in writes no audit entry; its metering line is the only one that marks it (AUTH-010)."""
        metering = {"type": "log-entry", "data": {"id": "m1", "timestamp": 1764684131000000, "event_message": json.dumps(
            {"metering": True, "action": "login", "login_method": "anonymous", "msg": "Login",
             "instance_id": "00000000-0000-0000-0000-000000000000", "user_id": "5b1c0d1e-0000-4000-8000-000000000001"})}}
        fields, _ = one("supabase-auth", metering)
        self.assertEqual(fields, {"action": "login", "actor_id": "5b1c0d1e-0000-4000-8000-000000000001",
                                  "login_method": "anonymous"})
        self.assertEqual(logsources.events_from_records("supabase-auth", [{"metering": False, "msg": "x"}]), [])

    def test_supabase_api_shapes(self):
        fields, _ = one("supabase-api", API_ATTRS)
        self.assertEqual(fields, {"path": "/rest/v1/invoices", "query": "select=*&limit=1000", "method": "GET",
                                  "status": 200, "client_ip": "198.51.100.23", "api": "rest", "table": "invoices",
                                  "jwt_role": "anon", "apikey_role": "anon", "caller": "none"})
        signed_in = {"timestamp": API_ATTRS["timestamp"], "log_attributes": dict(API_ATTRS["log_attributes"], **{
            "request.sb.jwt.authorization.payload.role": "authenticated",
            "request.sb.jwt.authorization.payload.subject": "00000000-0000-4000-8000-000000000001"})}
        fields, _ = one("supabase-api", signed_in)
        self.assertEqual((fields["jwt_role"], fields["jwt_subject"], fields["caller"]),
                         ("authenticated", "00000000-0000-4000-8000-000000000001",
                          "00000000-0000-4000-8000-000000000001"))
        fields, _ = one("supabase-api", API_OLD)
        self.assertEqual((fields["rpc"], fields.get("table"), fields["jwt_role"], fields["status"],
                          fields["client_ip"], fields["user_agent"]),
                         ("grant_credits", None, "authenticated", 403, "192.0.2.4", "supabase-js/2"))
        fields, _ = one("supabase-api", API_MESSAGE)
        self.assertEqual((fields["method"], fields["path"], fields["query"], fields["status"], fields["table"]),
                         ("GET", "/rest/v1/profiles", "select=*", 200, "profiles"))

    def test_vercel_shapes(self):
        fields, event = one("vercel-requests", VERCEL_CLI)
        self.assertEqual(fields, {"cs-method": "GET", "cs-uri-stem": "/.env", "cs-uri-query": "x=1",
                                  "cs-uri-stem-decoded": "/.env", "cs-uri-query-decoded": "x=1", "sc-status": 404,
                                  "cs-user-agent": "Mozilla/5.0 zgrab/0.x", "cs-host": "app.example", "country": "XA",
                                  "waf_action": "allow", "cache_result": "MISS", "route": "/[slug]",
                                  "environment": "production", "request_id": "req_example0001"})
        self.assertEqual(event["_id"], "req_example0001")
        self.assertEqual(logsources.get("vercel-requests").summary(fields), "GET /.env?x=1, status 404")
        fields, event = one("vercel-requests", VERCEL_OLDER)
        self.assertEqual(fields, {"c-ip": "203.0.113.77", "cs-method": "GET", "cs-uri-stem": "/.env",
                                  "cs-uri-stem-decoded": "/.env", "sc-status": 404,
                                  "cs-user-agent": "Mozilla/5.0 zgrab/0.x", "cs-host": "acme.example"})
        self.assertIsNone(event["_id"])
        fields, event = one("vercel-requests", VERCEL_DRAIN)
        self.assertEqual((fields["cs-uri-stem"], fields["cs-uri-query"], fields["sc-status"], fields["cs-user-agent"],
                          fields["c-ip"], fields["cs-host"]), ("/.git/config", "x=1", 200, "curl/8.4", "203.0.113.77",
                                                               "acme.example"))
        fields, event = one("vercel-requests", dict(VERCEL_DRAIN, requestId="req_example0002", proxy=dict(
            VERCEL_DRAIN["proxy"], wafAction="deny", vercelCache="HIT")))
        self.assertEqual((fields["waf_action"], fields["cache_result"], fields["request_id"], event["_id"]),
                         ("deny", "HIT", "req_example0002", "req_example0002"))
        fields, event = one("vercel-requests", {"type": "request", "data": dict(VERCEL_CLI["data"], requestId="",
                                                                                 cacheResult="")})
        self.assertNotIn("cache_result", fields)
        self.assertIsNone(event["_id"], "an empty requestId, which the CLI writes, is not an id")
        skipped = logsources.events_from_records("vercel-requests", [{"type": "summary", "recordsReturned": 1},
                                                                     {"type": "log", "data": {}}])
        self.assertEqual(skipped, [])

    def test_stripe_events(self):
        events = logsources.events_from_records("stripe-events", [STRIPE_PAGE])
        first, second = [{k: v for k, v in e.items() if not k.startswith("_")} for e in events]
        self.assertEqual(first, {"type": "customer.subscription.created", "livemode": True, "object_id": "sub_1",
                                 "customer": "cus_1", "price_id": ["price_cheap"], "request_id": "req_1"})
        self.assertEqual((second["failure_code"], second["email"], second["amount"], second["request_id"]),
                         ("card_declined", "kim@example.com", 100, "req_old"))
        self.assertEqual(logsources.get("stripe-events").summary(second),
                         "charge.failed ch_1, amount 100 usd, card_declined")
        session = {"id": "evt_3", "object": "event", "type": "checkout.session.completed", "created": 1764684602,
                   "data": {"object": {"id": "cs_1", "payment_status": "unpaid"}}}
        fields, _ = one("stripe-events", session)
        self.assertEqual(fields["payment_status"], "unpaid")

    def test_decoded_address(self):
        line = ('203.0.113.9 - - [02/Dec/2025:14:10:00 +0000] "GET %s HTTP/1.1" 404 10 "-" "curl"')
        cases = (("/static/%2e%2e/%2e%2e/etc/passwd", "/static/../../etc/passwd", None),
                 ("/a/%252e%252e%252fetc", "/a/../etc", None),                  # encoded twice
                 ("/a/%25252e", "/a/.", None),                                  # three times
                 ("/a/%2525252e", "/a/%2e", None),                              # four: the bound holds
                 ("/x%zz%2", "/x%zz%2", None),                                  # broken escapes stay
                 ("/a+b?q=union+select%2B1&r=%2527", "/a+b", "q=union select+1&r='"),
                 ("/plain", "/plain", None),
                 ("/a/..%c0%af..%c0%afetc", "/a/../../etc", None),               # overlong UTF-8
                 ("/a/%e0%80%ae%e0%80%ae/x", "/a/../x", None),                  # overlong, three bytes
                 ("/a/..%25c0%25af", "/a/../", None),                           # overlong, encoded twice
                 ("/a/%u002e%u002e%u002fx", "/a/../x", None),                   # %uXXXX
                 ("/a/%ud800", "/a/�", None),                               # a lone surrogate
                 ("/a/%2500b%00c%0d%0a", "/a/\\x00b\\x00c\\x0d\\x0a", None),     # control characters escaped
                 ("/s?password=correct+horse&x=1", "/s", "password=[redacted]&x=1"),
                 ("/s?password=p%26ss%20w0rd", "/s", "password=[redacted]"))
        for target, stem, query in cases:
            with self.subTest(target):
                fields, _ = one("webserver", line % target)
                self.assertEqual(fields["cs-uri-stem-decoded"], stem)
                self.assertEqual(fields.get("cs-uri-query-decoded"), query)
        fields, _ = one("vercel-requests", {"type": "request", "data": {
            "timestamp": "2025-12-02T14:09:00.000Z", "requestMethod": "GET", "httpStatus": 200,
            "requestPath": "/api/%2E%2E%2Fadmin?next=%252F%252Fevil.example"}})
        self.assertEqual((fields["cs-uri-stem"], fields["cs-uri-stem-decoded"], fields["cs-uri-query-decoded"]),
                         ("/api/%2E%2E%2Fadmin", "/api/../admin", "next=//evil.example"))
        for source in ("webserver", "vercel-requests"):
            self.assertIn("cs-uri-query-decoded", logsources.get(source).sparse)
        # Redaction: what the raw field would hide stays hidden once decoded, and decoding never joins a secret to
        # the parameter after it (a decoded & or space).
        from lib import redact
        key = "sk_" + "live_" + "Zq81Wx27Ab94Kd30"
        for target, secret in (("/s?password=correct+horse+battery+staple&x=1", "horse"),
                               ("/s?password=p%26ss%20w0rd&x=1", "w0rd"),
                               ("/s?k=" + key.replace("_", "%5F"), key[8:16]),
                               ("/s/" + key.replace("_", "%255F") + "/x", key[8:16])):
            with self.subTest(target):
                fields, _ = one("webserver", line % target)
                shown = redact.redact_deep(fields)
                self.assertNotIn(secret, json.dumps(shown))
        self.assertNotIn("\x00", json.dumps(one("webserver", line % "/a%00b")[0]["cs-uri-stem-decoded"]))

    def test_coupon_terms(self):
        coupon = {"id": "evt_c", "object": "event", "type": "coupon.created", "created": 1764684602, "livemode": True,
                  "data": {"object": {"id": "LONG", "object": "coupon", "duration": "repeating",
                                      "duration_in_months": 1200, "amount_off": 500, "currency": "usd"}}}
        fields, _ = one("stripe-events", coupon)
        self.assertEqual((fields["duration"], fields["duration_in_months"], fields["amount_off"]),
                         ("repeating", 1200, 500))
        promo = {"id": "evt_p", "object": "event", "type": "promotion_code.created", "created": 1764684602,
                 "data": {"object": {"id": "promo_1", "object": "promotion_code",
                                     "coupon": {"duration": "repeating", "duration_in_months": "36",
                                                "amount_off": 250}}}}
        fields, _ = one("stripe-events", promo)
        self.assertEqual((fields["duration_in_months"], fields["amount_off"]), (36, 250))
        newer = {"id": "evt_n", "object": "event", "type": "promotion_code.created", "created": 1764684602,
                 "data": {"object": {"id": "promo_2", "promotion": {"coupon": {"duration_in_months": 24,
                                                                               "amount_off": 100}}}}}
        fields, _ = one("stripe-events", newer)
        self.assertEqual((fields["duration_in_months"], fields["amount_off"]), (24, 100))
        bad = dict(coupon, data={"object": {"id": "X", "duration_in_months": True, "amount_off": "lots"}})
        fields, _ = one("stripe-events", bad)
        self.assertNotIn("duration_in_months", fields)
        self.assertNotIn("amount_off", fields)

    def test_access_log_lines(self):
        events = logsources.events_from_records("webserver", ACCESS_LINES + ["not a log line"])
        self.assertEqual(len(events), 2)
        self.assertEqual(iso(events[0]["_time"]), "2025-12-02T14:09:52.000Z")
        self.assertEqual((events[0]["c-ip"], events[0]["cs-method"], events[0]["cs-uri-stem"], events[0]["sc-status"]),
                         ("203.0.113.50", "POST", "/webhooks/stripe", 200))
        self.assertEqual((events[1]["c-ip"], events[1]["cs-uri-query"]), ("198.51.100.5", "y=1"))
        self.assertNotIn("cs-referer", events[0])

    def test_forwarded_for_cannot_be_forged(self):
        line = '%s - - [02/Dec/2025:14:10:00 +0000] "POST /webhooks/stripe HTTP/1.1" 200 2 "-" "curl" "%s"'
        cases = (("10.0.0.2", "3.18.12.63, 203.0.113.50", "203.0.113.50"),
                 ("10.0.0.2", "3.18.12.63, 203.0.113.50, 10.0.0.7", "203.0.113.50"),
                 ("203.0.113.50", "3.18.12.63", "203.0.113.50"),
                 ("10.0.0.2", "-", "10.0.0.2"),
                 ("10.0.0.2", "10.0.0.9", "10.0.0.9"))
        for remote, forwarded, expected in cases:
            with self.subTest(forwarded):
                event = logsources.events_from_records("webserver", [line % (remote, forwarded)])[0]
                self.assertEqual(event["c-ip"], expected)
        # Azure Application Gateway writes each forwarded-for entry as IP:port; the port is no part of the address.
        for forwarded, expected in (("203.0.113.50:51234", "203.0.113.50"),
                                    ("198.51.100.9:443, 203.0.113.50:51234", "203.0.113.50"),
                                    ("203.0.113.50:51234, 10.0.0.7:8080", "203.0.113.50"),
                                    ("[2001:db8::5]:51234", "2001:db8::5"),
                                    ("2001:db8::5", "2001:db8::5")):
            with self.subTest(forwarded):
                event = logsources.events_from_records("webserver", [line % ("10.0.0.2", forwarded)])[0]
                self.assertEqual(event["c-ip"], expected)
        edge = {"timestamp": 1764684131000000, "log_attributes": {
            "request.path": "/rest/v1/x", "request.headers.x_forwarded_for": "3.18.12.63, 198.51.100.2"}}
        self.assertEqual(one("supabase-api", edge)[0]["client_ip"], "198.51.100.2")

    def test_apache_escaped_quotes(self):
        line = ('203.0.113.5 - - [02/Dec/2025:14:10:00 +0000] "GET /?id=1\\"or\\"1 HTTP/1.1" 200 10 "-" '
                '"sqlmap\\"x"')
        events = logsources.events_from_records("webserver", [line])
        self.assertEqual(len(events), 1)
        self.assertEqual((events[0]["cs-uri-query"], events[0]["cs-user-agent"]), ('id=1"or"1', 'sqlmap"x'))

    def test_request_line_with_spaces(self):
        """nginx logs a request line whole as $request, a target with spaces included (served from 0.8.41 to 1.21.0,
        refused with an error since 1.21.1 and still logged): the target runs to the protocol at the end, so an
        attack string after a space is not cut off."""
        line = '203.0.113.9 - - [02/Dec/2025:14:10:00 +0000] "%s" 400 157 "-" "curl"'
        cases = (("GET /items?id=1 union select password HTTP/1.1", "GET", "/items", "id=1 union select password"),
                 ("GET   /x   HTTP/1.1", "GET", "/x", None),
                 ("GET /a b/c HTTP/2.0", "GET", "/a b/c", None),
                 ("GET /x?y=1 http/1.0", "GET", "/x", "y=1"),
                 ("GET /old", "GET", "/old", None),                           # HTTP/0.9: no protocol
                 ("PROPFIND /dav/ HTTP/1.1", "PROPFIND", "/dav/", None),
                 ("-", None, None, None),                                    # nginx: no request line
                 ("\\x16\\x03\\x01\\x00", None, None, None),                 # a TLS handshake on a plain port
                 ("GET", None, None, None))
        for request, method, stem, query in cases:
            with self.subTest(request):
                events = logsources.events_from_records("webserver", [line % request])
                self.assertEqual(len(events), 1, "the line is read, not dropped")
                fields = events[0]
                self.assertEqual((fields.get("cs-method"), fields.get("cs-uri-stem"), fields.get("cs-uri-query")),
                                 (method, stem, query))
        fields = logsources.events_from_records("webserver", [line % cases[0][0]])[0]
        self.assertIn("union select", fields["cs-uri-query-decoded"])

    def test_only_a_target_with_a_scheme_is_a_url(self):
        """RFC 9112: a target is a path (origin-form, whose absolute-path allows an empty first segment) unless it is
        an absolute URI, which starts with a scheme. //api/admin stays //api/admin when its query holds a URL, and a
        URL urlsplit refuses does not make the request unreadable."""
        line = '203.0.113.9 - - [02/Dec/2025:14:10:00 +0000] "GET %s HTTP/1.1" 400 157 "-" "curl"'
        cases = (("//api/admin?next=https://evil.example", "//api/admin", "next=https://evil.example"),
                 ("//api/admin", "//api/admin", None),
                 ("/go?url=http://evil.example/x", "/go", "url=http://evil.example/x"),
                 ("http://app.example/api/x?y=1", "/api/x", "y=1"),
                 ("HTTPS://app.example", "/", None),
                 ("http://[::1/x?y=1", "http://[::1/x", "y=1"))
        for target, stem, query in cases:
            with self.subTest(target):
                events = logsources.events_from_records("webserver", [line % target])
                self.assertEqual(len(events), 1)
                self.assertEqual((events[0]["cs-uri-stem"], events[0].get("cs-uri-query")), (stem, query))
        api = {"timestamp": 1764684131000000, "log_attributes": {
            "request.method": "GET", "request.url": "https://abc.supabase.co/rest/v1/profiles?select=*"}}
        self.assertEqual((one("supabase-api", api)[0]["path"], one("supabase-api", api)[0]["query"]),
                         ("/rest/v1/profiles", "select=*"))

    def test_nginx_escaped_quotes(self):
        """nginx's default escaping writes " and \\ as \\x22 and \\x5C; they read as Apache's \\" and \\\\ do. A literal
        backslash before x22, which Apache writes as \\\\x22, stays a backslash."""
        nginx = ('203.0.113.5 - - [02/Dec/2025:14:10:00 +0000] "GET /?id=1\\x22or\\x221 HTTP/1.1" 200 10 "-" '
                 '"sqlmap\\x22x \\x5Cy"')
        apache = ('203.0.113.5 - - [02/Dec/2025:14:10:00 +0000] "GET /?id=1\\"or\\"1 HTTP/1.1" 200 10 "-" '
                  '"sqlmap\\"x \\\\y"')
        read = [logsources.events_from_records("webserver", [text])[0] for text in (nginx, apache)]
        for event in read:
            self.assertEqual((event["cs-uri-query"], event["cs-user-agent"]), ('id=1"or"1', 'sqlmap"x \\y'))
        literal = ('203.0.113.5 - - [02/Dec/2025:14:10:00 +0000] "GET /?q=\\\\x22 HTTP/1.1" 200 10 "-" '
                   '"a\\x5Cx22"')
        event = logsources.events_from_records("webserver", [literal])[0]
        self.assertEqual((event["cs-uri-query"], event["cs-user-agent"]), ("q=\\x22", "a\\x22"))

    def test_a_user_name_with_a_space(self):
        """nginx logs as $remote_user the name in any Basic Authorization header, whether or not the site asks for
        one, and escapes no space in it: a client sending one with a space must not make its request unreadable."""
        line = '203.0.113.9 - %s [02/Dec/2025:14:10:00 +0000] "GET /.env HTTP/1.1" 200 512 "-" "curl/8.4"'
        for user, expected in (("a b", "a b"), ("x [02/Dec/2025:14:10:00 +0000]", "x [02/Dec/2025:14:10:00 +0000]"),
                               ('q\\x22 [y', 'q" [y'), ('q\\" r', 'q" r'), ("-", None), ("frank", "frank"),
                               ('""', None)):     # Apache's empty user name
            with self.subTest(user):
                events = logsources.events_from_records("webserver", [line % user])
                self.assertEqual(len(events), 1)
                self.assertEqual((events[0].get("cs-username"), events[0]["cs-uri-stem"], events[0]["sc-status"],
                                  iso(events[0]["_time"])), (expected, "/.env", 200, "2025-12-02T14:10:00.000Z"))
        # An identd answer before the user still reads; a line with a field in front of the address (Apache's
        # vhost_combined) is not taken for one with a spaced user, which would make the host name its client.
        event = logsources.events_from_records("webserver", [line.replace(" - %s", " ident7 %s") % "frank"])[0]
        self.assertEqual((event["c-ip"], event["cs-username"]), ("203.0.113.9", "frank"))
        vhost = ('app.example:443 203.0.113.9 - - [02/Dec/2025:14:10:00 +0000] "GET / HTTP/1.1" 200 5 "-" "curl"')
        self.assertEqual(logsources.events_from_records("webserver", [vhost]), [])
        # A line that is no access log stays unread, and a long hostile one costs time in proportion to its length.
        import time
        hostile = ('203.0.113.9 - ' + ' [x' * 20000 + ' [02/Dec/2025:14:10:00 +0000] "GET / HTTP/1.1" 200 1 "'
                   + "a" * 200000)
        began = time.monotonic()
        self.assertEqual(logsources.events_from_records("webserver", [hostile]), [])
        self.assertLess(time.monotonic() - began, 2.0)

    def test_vercel_drain_host_is_the_requested_host(self):
        """A log drain's top-level host is the deployment's own address (my-app-abc123.vercel.app in Vercel's schema
        example), proxy.host the host the client asked for. Read the other way, every request to a custom domain
        would look like one answered on a vercel.app host (CFG-005)."""
        drain = {"id": "1573817250283254651097202070", "deploymentId": "dpl_example0001", "source": "lambda",
                 "host": "my-app-abc123.vercel.app", "timestamp": 1764684540000, "projectId": "prj_example0001",
                 "level": "info", "requestId": "req_example0003", "statusCode": 200, "path": "/api/users",
                 "proxy": {"timestamp": 1764684540000, "method": "GET", "host": "app.example",
                           "path": "/api/users?page=1", "userAgent": ["Mozilla/5.0"], "statusCode": 200,
                           "clientIp": "203.0.113.77", "scheme": "https", "vercelCache": "MISS"}}
        fields, _ = one("vercel-requests", drain)
        self.assertEqual((fields["cs-host"], fields["cs-uri-stem"], fields["cs-uri-query"]),
                         ("app.example", "/api/users", "page=1"))
        build = {k: v for k, v in drain.items() if k != "proxy"}
        self.assertEqual(one("vercel-requests", build)[0]["cs-host"], "my-app-abc123.vercel.app",
                         "without a proxy object the top-level host is all there is")

    def test_app_lines_keep_their_shape(self):
        fields, _ = one("app", APP_LINE)
        self.assertEqual(fields["user"], {"email": "lee@example.com"})
        source = logsources.get("app")
        self.assertIn("user.email", source.seen(fields))
        self.assertEqual(source.summary(fields), "event=premium_field_served route=/api/forecast user_plan=free")

    def test_app_keeps_empty_and_null_values(self):
        """App records are kept as logged, so a rule's empty value ('') and null, and exists (presence, whatever the
        value), read a top-level key as they read a nested one. Only a key with a value counts as seen."""
        record = dict(APP_LINE, coupon="", referrer=None, tags=[], user={"email": "lee@example.com", "plan": None})
        fields, event = one("app", record)
        detection = lambda body: {"selection": body, "condition": "selection"}  # noqa: E731
        self.assertTrue(sigma.compile_detection(detection({"coupon": ""})).match(event))
        self.assertTrue(sigma.compile_detection(detection({"referrer": None})).match(event))
        self.assertTrue(sigma.compile_detection(detection({"referrer|exists": True})).match(event))
        self.assertTrue(sigma.compile_detection(detection({"user.plan|exists": True})).match(event))
        self.assertFalse(sigma.compile_detection(detection({"coupon": None, "user_plan": ""})).match(event))
        source = logsources.get("app")
        self.assertFalse({"coupon", "referrer", "tags"} & source.seen(fields))
        self.assertIn("user.email", source.seen(fields))
        self.assertEqual(source.summary(dict(fields, message="", status=None)),
                         "event=premium_field_served route=/api/forecast user_plan=free")

    def test_summaries(self):
        fields, _ = one("supabase-api", API_ATTRS)
        self.assertEqual(logsources.get("supabase-api").summary(fields),
                         "GET /rest/v1/invoices?select=*&limit=1000 from 198.51.100.23, status 200, role anon")
        fields, _ = one("supabase-auth", AUTH_STREAM)
        self.assertEqual(logsources.get("supabase-auth").summary(fields), "POST /token from 198.51.100.7, status 400")

    def test_logsource_matching(self):
        names = lambda ls: [s.name for s in logsources.for_logsource(ls)]  # noqa: E731
        self.assertEqual(names({"category": "webserver"}), ["vercel-requests", "webserver"])
        self.assertEqual(names({"product": "supabase", "service": "auth"}), ["supabase-auth"])
        self.assertEqual(names({"product": "webapp", "service": "api"}), ["app"])
        self.assertEqual(names({"product": "windows", "service": "security"}), [])


class FileTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, rel, text, gz=False):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if gz:
            with gzip.open(path, "wt", encoding="utf-8") as handle:
                handle.write(text)
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        return path

    def test_json_lines_with_a_bad_line(self):
        path = self.write("supabase-auth/a.jsonl", "\n".join([json.dumps(AUTH_STREAM), "{oops", "",
                                                              json.dumps(AUTH_OLD)]) + "\n")
        reader = logsources.FileReader(path, "supabase-auth/a.jsonl", "supabase-auth")
        refs = [event["_ref"] for event in reader]
        self.assertEqual(refs, ["supabase-auth/a.jsonl:1", "supabase-auth/a.jsonl:4"])
        self.assertEqual((reader.events, reader.skipped, reader.skipped_refs), (2, 1, ["supabase-auth/a.jsonl:2"]))

    def test_whole_file_json_and_gzip(self):
        path = self.write("export.json", json.dumps([AUTH_ATTRS, AUTH_OLD], indent=2))
        refs = [event["_ref"] for event in logsources.FileReader(path, "export.json", "supabase-auth")]
        self.assertEqual(refs, ["export.json#1", "export.json#2"])
        path = self.write("page.json", json.dumps(STRIPE_PAGE, indent=2))
        self.assertEqual(len(list(logsources.FileReader(path, "page.json", "stripe-events"))), 2)
        path = self.write("access.log.gz", "\n".join(ACCESS_LINES) + "\n", gz=True)
        events = list(logsources.FileReader(path, "access.log.gz", "webserver"))
        self.assertEqual([event["_ref"] for event in events], ["access.log.gz:1", "access.log.gz:2"])

    def test_a_record_written_again_keeps_its_letters(self):
        """A keyword reads the record's text. A record from a whole-file JSON document (or one of several on a line)
        is written again, with letters outside ASCII as they are, so a keyword finds it as it finds the same record
        on a line of its own."""
        record = {"time": "2026-12-02T10:00:00Z", "event": "comment", "text": "na\u00efve caf\u00e9 \u2013 \u6f22"}
        keyword = sigma.compile_detection({"keywords": ["caf\u00e9 \u2013 \u6f22"], "condition": "keywords"}).match
        paths = {"doc.json": self.write("doc.json", json.dumps([record], indent=2)),
                 "pair.jsonl": self.write("pair.jsonl", json.dumps([record, record]) + "\n"),
                 "line.jsonl": self.write("line.jsonl", json.dumps(record, ensure_ascii=False) + "\n")}
        for name, path in paths.items():
            with self.subTest(name):
                events = list(logsources.FileReader(path, name, "app"))
                self.assertTrue(events)
                for event in events:
                    self.assertIn("caf\u00e9", event["_raw"])
                    self.assertTrue(keyword(event))
        self.assertTrue(keyword(logsources.events_from_records("app", [record])[0]))

    def test_damaged_and_hostile_files_never_stop_the_read(self):
        path = self.write("access.log.gz", "\n".join(ACCESS_LINES * 200) + "\n", gz=True)
        with open(path, "rb") as handle:
            data = handle.read()
        with open(path, "wb") as handle:
            handle.write(data[:len(data) // 2])
        reader = logsources.FileReader(path, "access.log.gz", "webserver")
        events = list(reader)
        self.assertGreater(len(events), 0)
        self.assertIn("stopped reading access.log.gz: the file ends early or is damaged (EOFError)", reader.error)
        deep = self.write("app/deep.jsonl", json.dumps(APP_LINE) + "\n" + "[" * 100000 + "\n")
        reader = logsources.FileReader(deep, "app/deep.jsonl", "app")
        self.assertEqual((len(list(reader)), reader.skipped), (1, 1))
        long = self.write("app/long.jsonl", "x" * (logsources.MAX_LINE + 50) + "\n" + json.dumps(APP_LINE) + "\n")
        reader = logsources.FileReader(long, "app/long.jsonl", "app")
        self.assertEqual([e["_ref"] for e in reader], ["app/long.jsonl:2"])
        self.assertEqual(reader.skipped_refs, ["app/long.jsonl:1"])

    def test_json_lines_of_arrays(self):
        """Vercel's JSON drains send each batch as an array; a file of such batches, one a line, is read a line at a
        time, every record of every line, not taken for one broken document and skipped whole."""
        drain = lambda n: dict(VERCEL_DRAIN, requestId="req_example%04d" % n,  # noqa: E731
                               proxy=dict(VERCEL_DRAIN["proxy"], path="/p%d" % n))
        text = json.dumps([drain(1), drain(2)]) + "\n" + json.dumps([drain(3)]) + "\n"
        path = self.write("misc/drain.json", text)
        reader = logsources.FileReader(path, "misc/drain.json", "vercel-requests")
        self.assertEqual([(event["_ref"], event["cs-uri-stem"]) for event in reader],
                         [("misc/drain.json:1#1", "/p1"), ("misc/drain.json:1#2", "/p2"), ("misc/drain.json:2", "/p3")])
        self.assertEqual(reader.skipped, 0)
        self.assertEqual(logsources.sniff(path), "vercel-requests")
        # A document over several lines, an array alone on its line, or one line too long to be a record, is still
        # read whole.
        for name, text in (("pretty.json", json.dumps([drain(1), drain(2)], indent=2)),
                           ("one-line.json", json.dumps([drain(1), drain(2)]) + "\n\n")):
            path = self.write("misc/" + name, text)
            self.assertEqual([e["_ref"] for e in logsources.FileReader(path, name, "vercel-requests")],
                             [name + "#1", name + "#2"])
        long_page = [dict(drain(n), message="m" * 1000) for n in range(1100)]
        path = self.write("misc/long.json", json.dumps(long_page))
        reader = logsources.FileReader(path, "long.json", "vercel-requests")
        self.assertEqual((len(list(reader)), reader.skipped), (1100, 0))

    def test_a_time_too_large_for_a_float_skips_one_record(self):
        """An integer time with hundreds of digits parses as JSON but overflows a float: that record is skipped and
        counted, and neither the read nor the sniff that chooses the file's source stops."""
        huge = "1" + "0" * 400
        bad = {"app": '{"time": %s, "event": "x"}' % huge,
               "stripe-events": '{"id": "evt_9", "object": "event", "type": "charge.failed", "created": %s}' % huge,
               "vercel-requests": '{"timestamp": %s, "proxy": {"method": "GET", "path": "/"}}' % huge,
               "supabase-auth": '{"timestamp": %s, "log_attributes": {"path": "/token"}}' % huge}
        good = {"app": APP_LINE, "stripe-events": STRIPE_PAGE["data"][0], "vercel-requests": VERCEL_DRAIN,
                "supabase-auth": AUTH_STREAM}
        for source, line in bad.items():
            with self.subTest(source):
                path = self.write("%s/odd.jsonl" % source, json.dumps(good[source]) + "\n" + line + "\n")
                reader = logsources.FileReader(path, "odd.jsonl", source)
                self.assertEqual((len(list(reader)), reader.skipped, reader.skipped_refs, reader.error),
                                 (1, 1, ["odd.jsonl:2"], None))
        path = self.write("misc/odd-app.jsonl", bad["app"] + "\n" + json.dumps(APP_LINE) + "\n")
        self.assertIsNone(logsources.sniff(path), "one readable record of two is not most")
        path = self.write("misc/odd-app-2.jsonl", "\n".join([bad["app"]] + [json.dumps(APP_LINE)] * 2) + "\n")
        self.assertEqual(logsources.sniff(path), "app")

    def test_finding_and_sniffing(self):
        self.write("supabase-api/x.jsonl", json.dumps(API_ATTRS) + "\n")
        self.write("misc/auth.json", json.dumps([AUTH_STREAM, AUTH_ATTRS]))
        self.write("misc/edge.jsonl", "\n".join(json.dumps(r) for r in (API_ATTRS, API_OLD, API_MESSAGE)) + "\n")
        self.write("misc/vercel.jsonl", json.dumps(VERCEL_CLI) + "\n" + json.dumps({"type": "summary"}) + "\n")
        self.write("misc/stripe.json", json.dumps(STRIPE_PAGE))
        self.write("misc/access.log", "\n".join(ACCESS_LINES) + "\n")
        self.write("misc/app.jsonl", json.dumps(APP_LINE) + "\n")
        self.write("misc/notes.txt", "hello\nworld\n")
        self.write("collect.json", "{}")
        self.write(".hidden/x.jsonl", "{}")
        found = logsources.find_files(self.root)
        rels = [rel for _path, rel in found]
        self.assertEqual(rels, ["misc/access.log", "misc/app.jsonl", "misc/auth.json", "misc/edge.jsonl",
                                "misc/notes.txt", "misc/stripe.json", "misc/vercel.jsonl", "supabase-api/x.jsonl"])
        self.assertEqual(logsources.folder_source("supabase-api/x.jsonl"), "supabase-api")
        self.assertIsNone(logsources.folder_source("misc/auth.json"))
        sniffed = {rel: logsources.sniff(path) for path, rel in found if rel.startswith("misc/")}
        self.assertEqual(sniffed, {"misc/access.log": "webserver", "misc/app.jsonl": "app",
                                   "misc/auth.json": "supabase-auth", "misc/edge.jsonl": "supabase-api",
                                   "misc/notes.txt": None, "misc/stripe.json": "stripe-events",
                                   "misc/vercel.jsonl": "vercel-requests"})


if __name__ == "__main__":
    unittest.main()
