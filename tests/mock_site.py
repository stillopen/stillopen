"""A stand-in for the demo app's live site, for scan tests and the demo report.

It binds to 127.0.0.1 only and answers as the demo app would, in "vulnerable" mode with
its planted flaws (demo/PLANTED.md) and in "fixed" mode as its fixed twin:
- three test accounts sign in with a bearer token or the sb-access-token cookie: free,
  paid (plan pro) and second (another free account);
- /api/dashboard sends the Pro forecast to free accounts too (PW-001), the per-id report
  route skips the Pro check its list route makes (PW-004), and any account reads any
  subscription by id (PW-011);
- the entry page loads scripts holding the demo's planted Stripe secret key and its
  service-role key (demo/plant.py), a Supabase client that keeps the implicit flow, and a
  source map comment, and the map is served (SEC-001, AUTH-001, CFG-003); it also loads a
  script from another host, which a scan must not fetch;
- the billing API echoes any origin with credentials (CFG-001), and the site sends no
  security headers (CFG-002); its limiter reports its count on GET /invoices, counting
  visitors by the first X-Forwarded-For entry in the vulnerable twin (AB-002);
- the demo's Supabase project is served by the same server (MockSite.supabase): its public
  auth settings say sign-up is open with email confirmation and anonymous sign-ins as the twin
  has them (AUTH-009, AUTH-010), and a HEAD of /rest/v1/<table> gives the rows the public key
  sees in Content-Range (DB-001), for a request with the planted anon key only;
- the server answers DNS-over-HTTPS questions from the twin's zone (tests/mock_dns.py, or `zone`)
  at /dns-query and /resolve, as Cloudflare and Google do (P-08), and serves the page Vercel shows
  for preview.acme-insights.example at PLATFORM_PAGE: its "nothing here" page in the vulnerable
  twin (MAIL-002), the site in the fixed one.
`spa=True` answers every unknown path with the entry page, as many hosts do. `routes`
adds answers for a test: {path: function(user, query) -> (status, body)}, with user None
when nobody signed in; a dict or list body is sent as JSON, text as text and bytes as
bytes. `headers` replaces the security headers of every answer, and `cors` the CORS
answer: a function(origin, path) -> headers. Every request is recorded, with whether it carried credentials but
never their value.
"""
import http.server
import json
import threading
from urllib.parse import parse_qs, urljoin, urlsplit

import mock_dns
import plant

OWN_ORIGIN = "https://app.acme-insights.example"
TOKENS = {"free": "free-token", "paid": "paid-token", "second": "second-token"}
USERS = {"free-token": {"id": "u-free", "plan": "free"}, "paid-token": {"id": "u-paid", "plan": "pro"},
         "second-token": {"id": "u-second", "plan": "free"}}
SUBSCRIPTIONS = {"s-free": "u-free", "s-paid": "u-paid", "s-second": "u-second"}
REPORTS = {"r-1": "Week 48: churn and renewals", "r-2": "Week 49: pricing tests"}
FORECAST = "Q1 forecast: churn falls to 2.1% as annual plans renew"
INSIGHTS = {"headline": "Weekly traffic is up 12%", "forecast": [118, 124, 131, 140],
            "drivers": ["Organic search", "Partner referrals"]}
CHUNK = "/_next/static/chunks/main-4f1c2a.js"
APP_CHUNK = "/_next/static/chunks/app-9d8e7b.js"
LAZY_CHUNK = "/_next/static/chunks/lazy-77aa01.js"
THIRD_PARTY = "https://cdn.analytics.example/tag.js"
SUPABASE_URL = "https://demoproject.supabase.co"
# A preview deployment of each twin (P-10), served under this path: the vulnerable twin's is open, the fixed
# twin's sends visitors to Vercel's sign-in, as Vercel Authentication does.
PREVIEW = "/__preview"
PREVIEW_SIGN_IN = "https://vercel.com/sso-api?url=https%3A%2F%2Facme-insights-git-main-acme.vercel.app%2F"
# What Vercel serves for preview.acme-insights.example (P-08): in the vulnerable twin no project holds the domain any
# more, so Vercel's own page answers.
PLATFORM_PAGE = "/__vercel"
NOT_FOUND_PAGE = "The deployment could not be found on Vercel.\n\nDEPLOYMENT_NOT_FOUND\n\nsyd1::stand-in-request\n"
# The demo database's tables, and the rows the public key sees (P-03): in the vulnerable twin, reports has
# row-level security off and report previews an always-true policy for anon; in both, published previews
# are public on purpose. Row-level security hides the rest.
SUPABASE_TABLES = ("profiles", "reports", "report_previews", "receipts", "subscriptions", "processed_events",
                   "support_notes", "team_notes", "terms_acceptances")
OPEN_ROWS = {"reports": 3, "report_previews": 2}
PUBLIC_ROWS = {"report_previews": 2}


def env_for(*names):
    """The environment variables a scan reads, for these test accounts."""
    return {"STILLOPEN_%s_TOKEN" % name.upper(): TOKENS[name] for name in names}


class MockSite:
    def __init__(self, mode, spa=False, routes=None, headers=None, cors=None, zone=None):
        if mode not in ("vulnerable", "fixed"):
            raise ValueError("unknown mode " + mode)
        self.mode = mode
        self.spa = spa
        self.routes = dict(routes or {})
        self.headers = headers
        self.cors = cors
        self.zone = mock_dns.ZONES[mode] if zone is None else zone
        self.requests = []
        self.limit_counts = {}     # the billing limiter's counts, by the key each twin's code uses
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True)

    @property
    def base_url(self):
        return "http://127.0.0.1:%d" % self.server.server_address[1]

    @property
    def vulnerable(self):
        return self.mode == "vulnerable"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def entry_page(self):
        return ('<!doctype html><html><head><title>Acme Insights</title>'
                '<link rel="modulepreload" href="%s"><script async src="%s"></script></head>'
                '<body><div id="root"></div><script src="%s" defer></script></body></html>'
                % (APP_CHUNK, THIRD_PARTY, CHUNK))

    def chunk(self, path):
        if path == CHUNK:
            if self.vulnerable:
                return ('const a="%s";function p(){return fetch("https://api.stripe.com/v1/prices",{headers:'
                        '{Authorization:"Bearer "+a}})}'
                        'const s=(0,r.createClient)("%s","%s",{auth:{persistSession:!0}});'
                        '\n//# sourceMappingURL=main-4f1c2a.js.map\n'
                        % (plant.PLANTS["__PLANT_STRIPE_SECRET__"], SUPABASE_URL,
                           plant.PLANTS["__PLANT_SUPABASE_SERVICE_JWT__"]))
            return ('const s=(0,r.createClient)("%s","%s",{auth:{persistSession:!0,flowType:"pkce"}});\n'
                    % (SUPABASE_URL, plant.PLANTS["__PLANT_SUPABASE_ANON_JWT__"]))
        if path == APP_CHUNK:
            return 'import("./lazy-77aa01.js");export const plans=["free","pro"];\n'
        if path == LAZY_CHUNK:
            return "export const lazy=1;\n"
        if path == CHUNK + ".map" and self.vulnerable:
            return json.dumps({"version": 3, "sources": ["webpack://app/lib/supabaseBrowser.ts"], "mappings": ""})
        return None

    def api(self, path, query, user):
        """(status, body) for an API route, as the demo app's code answers, or None for no route."""
        if path in self.routes:
            return self.routes[path](user, query)
        pro = user is not None and user["plan"] == "pro"
        if path == "/api/dashboard":
            if user is None:
                return 401, {"error": "Sign in first"}
            latest = REPORTS["r-2"]
            return 200, {"plan": user["plan"], "headline": latest,
                         "forecast": FORECAST if self.vulnerable or pro else None}
        if path in ("/api/reports", "/api/export"):
            if user is None:
                return 401, {"error": "Sign in first"}
            if not pro:
                return 403, {"error": "pro_required"}
            if path == "/api/export":
                return 200, "id,title\n" + "".join("%s,%s\n" % item for item in REPORTS.items())
            return 200, {"reports": [{"id": key, "title": title} for key, title in REPORTS.items()]}
        if path.startswith("/api/reports/"):
            key = path.rsplit("/", 1)[1]
            if user is None:
                return 401, {"error": "Sign in first"}
            if not pro and not self.vulnerable:
                return 403, {"error": "pro_required"}
            if key not in REPORTS:
                return 404, {"error": "Not found"}
            return 200, {"report": {"id": key, "title": REPORTS[key], "body": "Renewals up 4%"}}
        if path.startswith("/api/billing/subscriptions/"):
            key = path.rsplit("/", 1)[1]
            if user is None:
                return 401, {"error": "Sign in first"}
            owner = SUBSCRIPTIONS.get(key)
            if owner is None or (owner != user["id"] and not self.vulnerable):
                return 404, {"error": "Not found"}
            return 200, {"subscription": {"id": key, "user_id": owner, "status": "active",
                                          "plan": "pro" if owner == "u-paid" else "free"}}
        if path == "/api/admin/reports":
            return 403, {"error": "Staff only"}
        if path == "/api/embed":
            if user is None:
                return 401, {"error": "Sign in to see reports"}
            return 200, {"reports": [{"id": key, "title": title} for key, title in REPORTS.items()]}
        if path == "/api/insights":
            asked_pro = query.get("plan", ["free"])[0] == "pro" if self.vulnerable else pro
            return 200, INSIGHTS if asked_pro else {"headline": INSIGHTS["headline"]}
        if path == "/invoices":
            if user is None:
                return 401, {"detail": "Not authenticated"}
            return 200, [{"id": "in-" + user["id"], "user_id": user["id"], "amount": 900}]
        if path == "/health":
            return 200, {"ok": True}
        return None

    def security_headers(self):
        if self.headers is not None:
            return dict(self.headers)
        if self.vulnerable:
            return {}
        return {"Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; "
                                           "frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin-when-cross-origin"}

    def cors_headers(self, origin, path):
        if self.cors is not None:
            return self.cors(origin, path) if origin else {}
        if not origin or not (path == "/invoices" or path == "/health"):
            return {}
        allowed = origin if self.vulnerable else OWN_ORIGIN
        return {"Access-Control-Allow-Origin": allowed, "Access-Control-Allow-Credentials": "true",
                "Vary": "Origin"}

    def limit_headers(self, headers, address):
        """The billing limiter's headers for GET /invoices (60 a minute, slowapi with headers_enabled, counted once
        sign-in has passed). The vulnerable twin counts visitors by the first X-Forwarded-For entry, which the client
        writes (AB-002); the fixed twin by the connecting address."""
        key = address
        if self.vulnerable:
            key = (headers.get("X-Forwarded-For") or "").split(",")[0].strip() or address
        self.limit_counts[key] = self.limit_counts.get(key, 0) + 1
        return {"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": str(max(0, 60 - self.limit_counts[key]))}

    def callback_target(self, query):
        """Where app/auth/callback/route.ts sends the visitor, with or without a sign-in code: `next` (default
        /dashboard) read against the site as browsers read it (a backslash is a slash). The vulnerable twin only
        checks that it starts with /, which //host passes (AUTH-003); the fixed twin keeps the site's origin."""
        origin = self.base_url + "/"
        wanted = (query.get("next") or ["/dashboard"])[0]
        target = urljoin(origin, wanted.replace("\\", "/"))
        if self.vulnerable:
            return target if wanted.startswith("/") else urljoin(origin, "/dashboard")
        return target if urlsplit(target).netloc == urlsplit(origin).netloc else urljoin(origin, "/dashboard")

    def supabase(self, path, query, headers):
        """The demo's Supabase project, served by the same server for P-02 and P-03: (status, body, headers), or
        None for a path it does not know. Like the real gateway, it answers only a request with the public key."""
        if headers.get("apikey") != plant.PLANTS["__PLANT_SUPABASE_ANON_JWT__"]:
            return 401, {"message": "Invalid API key"}, {}
        if path in self.routes:      # a test's own answer: (status, body) or (status, body, headers)
            made = self.routes[path](None, query)
            return made if len(made) == 3 else (made[0], made[1], {})
        if path == "/auth/v1/settings":
            return 200, {"disable_signup": False, "mailer_autoconfirm": self.vulnerable, "phone_autoconfirm": False,
                         "sms_provider": "", "saml_enabled": False,
                         "external": {"anonymous_users": self.vulnerable, "email": True, "phone": False,
                                      "google": True}}, {}
        if path.startswith("/rest/v1/") and path.count("/") == 3:
            table = path.rsplit("/", 1)[1]
            if table not in SUPABASE_TABLES:
                return 404, {"code": "PGRST205", "message": "Could not find the table 'public.%s' in the schema "
                                                            "cache" % table}, {}
            rows = (OPEN_ROWS if self.vulnerable else PUBLIC_ROWS).get(table, 0)
            return 206, [], {"Content-Range": "*/%d" % rows}
        return None

    def _handler(self):
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _user(self):
                token = (self.headers.get("Authorization") or "")[len("Bearer "):]
                if not token:
                    for part in (self.headers.get("Cookie") or "").split(";"):
                        name, _, value = part.strip().partition("=")
                        if name == "sb-access-token":
                            token = value
                return USERS.get(token)

            def _send(self, status, body, content_type, extra=None):
                data = body.encode() if isinstance(body, str) else body
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)) if self.command != "HEAD" else "0")
                for name, value in (extra or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def _record(self):
                site.requests.append((self.command, self.path, bool(self.headers.get("Authorization")
                                                                     or self.headers.get("Cookie")),
                                      self.headers.get("Origin")))

            def do_GET(self):
                self._record()
                parts = urlsplit(self.path)
                path, query = parts.path, parse_qs(parts.query)
                extra = dict(site.security_headers())
                extra.update(site.cors_headers(self.headers.get("Origin"), path))
                if path == "/":
                    return self._send(200, site.entry_page(), "text/html; charset=utf-8", extra)
                if path.rstrip("/") == PREVIEW:
                    if site.vulnerable:     # open to anyone, as previews were before Vercel Authentication
                        return self._send(200, site.entry_page(), "text/html; charset=utf-8",
                                          dict(extra, **{"X-Robots-Tag": "noindex"}))
                    return self._send(302, "", "text/plain", dict(extra, Location=PREVIEW_SIGN_IN))
                if path == "/auth/callback":
                    return self._send(307, "", "text/plain", dict(extra, Location=site.callback_target(query)))
                dns = mock_dns.respond(site.zone, path, query, {"accept": self.headers.get("Accept")})
                if dns is not None:
                    return self._send(dns[0], dns[1], "application/dns-json" if dns[0] == 200 else "text/plain")
                if path.rstrip("/") == PLATFORM_PAGE:
                    if site.vulnerable:
                        return self._send(404, NOT_FOUND_PAGE, "text/plain; charset=utf-8", extra)
                    return self._send(200, site.entry_page(), "text/html; charset=utf-8", extra)
                if path.startswith(("/auth/v1/", "/rest/v1/")):
                    made = site.supabase(path, query, self.headers)
                    if made is not None:
                        status, body, more = made
                        return self._send(status, json.dumps(body), "application/json", dict(extra, **more))
                user = self._user()
                answer = site.api(path, query, user)
                if answer is not None:
                    status, body = answer
                    if path == "/invoices" and user is not None:
                        extra.update(site.limit_headers(self.headers, self.client_address[0]))
                    if isinstance(body, bytes):
                        return self._send(status, body, "application/octet-stream", extra)
                    if isinstance(body, str):
                        return self._send(status, body, "text/plain; charset=utf-8", extra)
                    return self._send(status, json.dumps(body), "application/json", extra)
                text = site.chunk(path)
                if text is not None:
                    kind = "application/json" if path.endswith(".map") else "application/javascript"
                    return self._send(200, text, kind, extra)
                if site.spa and not path.startswith(("/api/", "/_next/")):
                    return self._send(200, site.entry_page(), "text/html; charset=utf-8", extra)
                return self._send(404, "not found", "text/plain", extra)

            do_HEAD = do_GET

            def do_OPTIONS(self):
                self._record()
                path = urlsplit(self.path).path
                extra = site.cors_headers(self.headers.get("Origin"), path)
                if extra:
                    extra["Access-Control-Allow-Methods"] = "GET, POST"
                self._send(204, "", "text/plain", extra)

            def do_other(self):
                self._record()
                self._send(405, "", "text/plain")

            do_POST = do_PUT = do_PATCH = do_DELETE = do_other

        return Handler
