"""Write three days of synthetic logs for the vulnerable demo app, with attacks planted in them.

Everything is seeded, so the output is the same on every run. Addresses come from the
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and emails are
at example.com. STORIES lists the planted attacks: what happens, the flaw in demo/PLANTED.md it
uses, and the rules that must find it. tests/test_demo_stories.py hunts the logs and checks that
each story's rules fire inside the story's own minutes, and that PLANTED.md's table of attacks
says the same.

Usage: py -3 demo/make_logs.py OUT
"""
import json
import os
import random
import sys
import time

# (number, what happens, the planted flaws it uses, the rules that must find it)
STORIES = (
    (1, "Forged payment messages to the billing service: rejected tries, then accepted ones", ("WH-001",),
     ("WH-001", "HUNT-016")),
    (2, "A table sweep with the public key: schema, many tables, then paging out reports", ("DB-001",),
     ("DB-001", "HUNT-007", "HUNT-008", "HUNT-009")),
    (3, "Credential stuffing that gets in", ("AUTH-007",), ("AUTH-007", "HUNT-001", "HUNT-002")),
    (4, "A scanner on the web app, with attack strings", (), ("HUNT-012", "HUNT-014", "HUNT-015", "HUNT-074")),
    (5, "Card testing on checkout", (), ("HUNT-017",)),
    (6, "Free users served the Pro forecast", ("PW-001",), ("PW-001",)),
    (7, "A free user reading paid reports by id", ("PW-004",), ("PW-004",)),
    (8, "A subscription on a price the pricing page does not offer", ("PAY-001",), ("PAY-001",)),
    (9, "A magic link sent to a look-alike preview host", ("AUTH-002",), ("AUTH-002",)),
    (10, "An unknown client runs the reports agent's MCP tools with no key", ("AUTH-011",), ("AUTH-011",)),
    (11, "Refunds issued through the admin route from an outside address", ("AUTH-008",), ("AUTH-008",)),
    (12, "A signed-in customer reads other customers' subscriptions by id", ("PW-011",), ("PW-011",)),
    (13, "A free user asks for the paid forecast with ?plan=pro", ("PW-005",), ("PW-005",)),
    (14, "grant_pro called through the API with the public key", ("DB-005",), ("DB-005",)),
    (15, "A sign-in link that sends the user on to a look-alike site", ("AUTH-003",), ("AUTH-003",)),
    (16, "Pro switched on from the checkout success page without a payment", ("PAY-008",), ("PAY-008",)),
    (17, "One account runs the AI summary hundreds of times an hour", ("AB-003",), ("AB-003",)),
    (18, "The exports bucket listed and downloaded with the public key", ("DB-006",), ("DB-006",)),
    (19, "A plan switched on for a checkout whose payment had not arrived", ("PAY-002",), ("PAY-002",)),
    (20, "A user who set role: admin in their own metadata opens the admin reports", ("AUTH-006",), ("AUTH-006",)),
    (21, "A user sets their own plan to pro from the browser", ("DB-003",), ("DB-003",)),
)

START = 1796115600  # 2026-12-01T09:00:00Z
END = START + 3 * 86400
SERVER = "192.0.2.10"
STRIPE_IPS = ("3.18.12.63", "54.187.174.169", "13.235.14.237")
USERS = [("198.51.100.%d" % (10 + n), "user%02d@example.com" % (n + 1), "pro" if n % 3 else "free")
         for n in range(12)]
TABLES = ("profiles", "report_previews", "receipts")
SWEEP = ("profiles", "reports", "report_previews", "receipts", "users", "accounts", "payments", "invoices",
         "subscriptions", "api_keys", "admin", "secrets", "orders")


def at(day, hour, minute=0, second=0):
    """Epoch seconds for 2026-12-<day> hh:mm:ss UTC."""
    return 1796083200 + (day - 1) * 86400 + hour * 3600 + minute * 60 + second


def iso(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(epoch)) + ".000Z"


def clf(epoch):
    return time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(epoch))


class Logs:
    def __init__(self, seed=20261204):
        self.rng = random.Random(seed)
        self.auth, self.api, self.web, self.vercel, self.stripe, self.app = [], [], [], [], [], []
        self.event_number = 0

    def spread(self, count, start=START, end=END):
        return sorted(self.rng.randint(start, end - 1) for _ in range(count))

    def auth_entry(self, epoch, ip, path, status, method="POST", **extra):
        message = {"component": "api", "method": method, "path": path, "remote_addr": ip, "status": status,
                   "msg": "request completed", "level": "info"}
        message.update(extra)
        self.auth.append((epoch, json.dumps({"type": "log-entry", "data": {
            "id": "a%06d" % len(self.auth), "timestamp": epoch * 1000000, "event_message": json.dumps(message)}})))

    def api_entry(self, epoch, ip, path, status, role, search=None, method="GET", user_role=None):
        attrs = {"request.method": method, "request.path": path, "request.host": "abcdefghijklmnopqrst.supabase.co",
                 "response.status_code": status, "request.headers.cf_connecting_ip": ip,
                 "request.headers.user_agent": "supabase-js/2.47", "request.sb.jwt.apikey.payload.role": role}
        if user_role:
            attrs["request.sb.jwt.authorization.payload.role"] = user_role
        if search:
            attrs["request.search"] = search
        self.api.append((epoch, json.dumps({"type": "log-entry", "data": {
            "id": "e%06d" % len(self.api), "timestamp": epoch * 1000000, "log_attributes": attrs}})))

    def web_entry(self, epoch, ip, method, target, status, agent):
        self.web.append((epoch, '%s - - [%s] "%s %s HTTP/1.1" %d %d "-" "%s"' % (
            ip, clf(epoch), method, target, status, self.rng.randint(80, 4000), agent)))

    def vercel_entry(self, epoch, ip, path, status, agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)", method="GET"):
        self.vercel.append((epoch, json.dumps({"type": "request", "data": {
            "timestamp": iso(epoch), "requestMethod": method, "requestPath": path, "httpStatus": status,
            "clientIp": ip, "userAgent": agent, "domain": "app.acme-insights.example"}})))

    def stripe_event(self, epoch, kind, obj):
        self.event_number += 1
        self.stripe.append({"id": "evt_demo%05d" % self.event_number, "object": "event", "type": kind,
                            "created": epoch, "livemode": True, "data": {"object": obj}})

    def app_entry(self, epoch, **fields):
        record = {"time": iso(epoch)}
        record.update(fields)
        self.app.append((epoch, json.dumps(record, sort_keys=True)))

    def background(self):
        for ip, email, plan in USERS:
            for epoch in self.spread(3, START, END - 3600):
                self.auth_entry(epoch, ip, "/token?grant_type=password", 200,
                                auth_event={"action": "login", "actor_username": email, "log_type": "account"})
                session = "s-%s-%d" % (ip.split(".")[-1], epoch)
                for step in range(1, 4):
                    if epoch + step * 3600 < END:
                        self.auth_entry(epoch + step * 3600, ip, "/token?grant_type=refresh_token", 200,
                                        session_id=session)
                for table in TABLES:
                    self.api_entry(epoch + self.rng.randint(5, 900), ip, "/rest/v1/" + table, 200, "anon",
                                   "?select=*", user_role="authenticated")
                for path in ("/", "/dashboard", "/pricing"):
                    self.vercel_entry(epoch + self.rng.randint(1, 600), ip, path, 200)
                self.app_entry(epoch + 30, event="dashboard_served", route="/api/dashboard", user_plan=plan,
                               status=200, email=email)
        for epoch in self.spread(40):
            self.api_entry(epoch, SERVER, "/rest/v1/reports", 200, "service_role", "?select=*&limit=20")
        for epoch in self.spread(20):
            self.web_entry(epoch, self.rng.choice(STRIPE_IPS), "POST", "/webhooks/stripe", 200, "Stripe/1.0")
            self.stripe_event(epoch, "invoice.paid", {"id": "in_%d" % epoch, "amount_paid": 2900, "currency": "usd"})
            self.stripe_event(epoch + 1, "charge.succeeded", {"id": "ch_%d" % epoch, "amount": 2900,
                                                              "currency": "usd"})
        for epoch in self.spread(12):       # the reports agent, with its key
            self.app_entry(epoch, event="mcp_request", route="/api/mcp", mcp_method="tools/call", tool="list_reports",
                           status=200, user_id="reports-agent", client_ip="192.0.2.20")
        for epoch in self.spread(3):        # refunds by staff, from the office
            self.vercel_entry(epoch, "192.0.2.5", "/api/admin/refunds", 200, method="POST")
        for epoch in self.spread(5):
            self.stripe_event(epoch, "customer.subscription.created", {
                "id": "sub_%d" % epoch, "customer": "cus_%d" % epoch,
                "items": {"data": [{"price": {"id": self.rng.choice(("price_pro_monthly", "price_pro_yearly"))}}]}})

    def stories(self):
        """Write every story and note each one's first and last second in self.windows."""
        self.windows = {}
        for number, _what, _flaws, _rules in STORIES:
            before = self._marks()
            getattr(self, "story_%d" % number)()
            times = self._since(before)
            self.windows[number] = (min(times), max(times))

    def _marks(self):
        return {name: len(getattr(self, name)) for name in ("auth", "api", "web", "vercel", "stripe", "app")}

    def _since(self, marks):
        times = []
        for name, count in marks.items():
            rows = getattr(self, name)[count:]
            times.extend(row["created"] if name == "stripe" else row[0] for row in rows)
        return times

    def story_1(self):
        for n in range(12):
            self.web_entry(at(2, 14, n // 2, (n % 2) * 30), "203.0.113.50", "POST", "/webhooks/stripe", 422,
                           "python-requests/2.32.3")
        for n in range(3):
            self.web_entry(at(2, 14, 9 + n), "203.0.113.50", "POST", "/webhooks/stripe", 200, "python-requests/2.32.3")

    def story_2(self):
        self.api_entry(at(3, 2, 14), "198.51.100.23", "/rest/v1/", 200, "anon")
        for n, table in enumerate(SWEEP):
            status = 200 if table in TABLES + ("reports",) else 404
            self.api_entry(at(3, 2, 14, 20 + n * 12), "198.51.100.23", "/rest/v1/" + table, status, "anon",
                           "?select=*&limit=1")
        for n in range(105):
            self.api_entry(at(3, 2, 18, 0) + n * 4, "198.51.100.23", "/rest/v1/reports", 200, "anon",
                           "?select=*&offset=%d&limit=100" % (n * 100))

    def story_3(self):
        for n in range(40):
            self.auth_entry(at(2, 21, 30) + n * 12, "203.0.113.77", "/token?grant_type=password", 400,
                            error_code="invalid_credentials")
        self.auth_entry(at(2, 21, 41), "203.0.113.77", "/token?grant_type=password", 200,
                        auth_event={"action": "login", "actor_username": "user07@example.com", "log_type": "account"})

    def story_4(self):
        nuclei = "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))"
        for n in range(112):
            agent = nuclei if n < 10 else "Mozilla/5.0 (X11; Linux x86_64)"
            path = ("/.env", "/.git/config", "/wp-login.php", "/backup.zip")[n] if n < 4 else "/guess-%03d" % n
            self.vercel_entry(at(3, 11, 0) + n * 2, "192.0.2.66", path, 404, agent)
        self.vercel_entry(at(3, 11, 5), "192.0.2.66", "/download?file=..%2f..%2fetc%2fpasswd", 400, nuclei)
        self.vercel_entry(at(3, 11, 6), "192.0.2.66", "/search?q=1%20union%20select%20password", 500, nuclei)

    def story_5(self):
        for n in range(26):
            self.stripe_event(at(3, 18, 20) + n * 16, "charge.failed", {
                "id": "ch_test%02d" % n, "amount": 100, "currency": "usd", "failure_code": "card_declined",
                "billing_details": {"email": "tester%02d@example.com" % n}})

    def story_6(self):
        for n, (ip, email, _plan) in enumerate([u for u in USERS if u[2] == "free"][:2]):
            for k in range(3):
                self.app_entry(at(2, 9 + n * 4 + k), event="premium_field_served", field="pro_forecast",
                               route="/api/dashboard", user_plan="free", status=200, email=email)

    def story_7(self):
        for n in range(8):
            self.app_entry(at(3, 15, n * 3), route="/api/reports/r-%04d" % (1001 + n), user_plan="free", status=200,
                           email=USERS[0][1])

    def story_8(self):
        self.stripe_event(at(4, 6, 12), "customer.subscription.created", {
            "id": "sub_cheap", "customer": "cus_cheap",
            "items": {"data": [{"price": {"id": "price_1QStarterHidden"}}]}})

    def story_9(self):
        self.auth_entry(at(2, 16, 40), "203.0.113.9",
                        "/verify?type=magiclink&redirect_to=https%3A%2F%2Facme-insights-evil.vercel.app%2Fcallback",
                        303, method="GET")

    def story_10(self):
        # No Authorization header: withMcpAuth hands the requests on with no caller (app/api/mcp/route.ts).
        ip = "203.0.113.120"
        for second, method in ((0, "initialize"), (2, "tools/list")):
            self.app_entry(at(3, 20, 4, second), event="mcp_request", route="/api/mcp", mcp_method=method, status=200,
                           client_ip=ip)
        for n in range(6):
            self.app_entry(at(3, 20, 5 + n), event="mcp_request", route="/api/mcp", mcp_method="tools/call",
                           tool="list_reports", status=200, client_ip=ip, rows=100)

    def story_11(self):
        for n in range(4):
            self.vercel_entry(at(4, 1, 10 + n * 2), "203.0.113.90", "/api/admin/refunds", 200,
                              agent="python-requests/2.32.3", method="POST")
            self.stripe_event(at(4, 1, 10 + n * 2, 3), "charge.refunded", {
                "id": "ch_ref%02d" % n, "amount": 29000, "amount_refunded": 29000, "currency": "usd"})

    def story_12(self):
        ip = USERS[3][0]
        for n in range(60):
            self.vercel_entry(at(2, 19, 0) + n * 5, ip, "/api/billing/subscriptions/sub_%04d" % (1000 + n), 200,
                              agent="python-requests/2.32.3")

    def story_13(self):
        ip = USERS[9][0]
        for n in range(3):
            self.vercel_entry(at(3, 9, 30 + n * 4), ip, "/api/insights?plan=pro", 200)

    def story_14(self):
        ip = "198.51.100.44"
        self.api_entry(at(2, 23, 5), ip, "/rest/v1/rpc/grant_pro", 204, "anon", method="POST")
        self.api_entry(at(2, 23, 6), ip, "/rest/v1/profiles", 200, "anon", "?select=plan&id=eq.41")

    def story_15(self):
        self.vercel_entry(at(2, 12, 0), USERS[2][0],
                          "/auth/callback?code=4f1c2a9e&next=%2F%2Facme-insights-login.example%2Fsession", 307)

    def story_16(self):
        _ip, email, _plan = USERS[3]
        self.app_entry(at(3, 13, 0), event="entitlement_changed", route="/api/billing/confirm", plan="pro",
                       payment_verified=False, user_id="u-0004", email=email)

    def story_17(self):
        for n in range(140):
            self.app_entry(at(3, 21, 0) + n * 17, event="paid_api_call", service="ai", route="/api/reports/summarize",
                           user_id="u-0010", status=200)

    def story_18(self):
        ip = "198.51.100.47"
        self.api_entry(at(3, 22, 40), ip, "/storage/v1/object/list/exports", 200, "anon", method="POST")
        for n in range(12):
            self.api_entry(at(3, 22, 41) + n * 9, ip, "/storage/v1/object/exports/export-%04d.csv" % (2201 + n), 200,
                           "anon")

    def story_19(self):
        self.stripe_event(at(2, 17, 20), "checkout.session.completed", {
            "id": "cs_bank_debit", "client_reference_id": "u-0007", "payment_status": "unpaid",
            "payment_method_types": ["us_bank_account"]})
        self.app_entry(at(2, 17, 20, 2), event="plan_changed", plan="pro", user_id="u-0007",
                       route="/api/stripe/webhook")

    def story_20(self):
        ip, email, _plan = USERS[9]
        self.auth_entry(at(3, 15, 58), ip, "/user", 200, method="PUT")
        self.app_entry(at(3, 16, 0), event="admin_access_granted", granted_by="user_metadata",
                       route="/api/admin/reports", user=email)

    def story_21(self):
        ip, email, _plan = USERS[0]
        self.api_entry(at(2, 11, 0), ip, "/rest/v1/profiles", 200, "anon", "?id=eq.u-0001", method="PATCH",
                       user_role="authenticated")
        self.app_entry(at(2, 11, 0, 4), event="entitlement_changed", field="plan", source="client", to="pro",
                       user=email)

    def write(self, out):
        def lines(rows):
            return "\n".join(text for _epoch, text in sorted(rows, key=lambda row: (row[0], row[1]))) + "\n"
        files = {
            "supabase-auth/2026-12-01T09-00-00Z_2026-12-04T09-00-00Z.jsonl": lines(self.auth),
            "supabase-api/2026-12-01T09-00-00Z_2026-12-04T09-00-00Z.jsonl": lines(self.api),
            "webserver/billing-access.log": lines(self.web),
            "vercel-requests/page-0001.jsonl": lines(self.vercel) + json.dumps({
                "type": "summary", "recordsReturned": len(self.vercel), "pagination": {"hasMore": False}}) + "\n",
            "stripe-events/page-0001.json": json.dumps({
                "object": "list", "url": "/v1/events", "has_more": False,
                "data": sorted(self.stripe, key=lambda e: (-e["created"], e["id"]))}, indent=2) + "\n",
            "app/api.jsonl": lines(self.app),
        }
        for rel, text in files.items():
            path = os.path.join(out, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        return {rel: text.count("\n") for rel, text in files.items()}


def write(out):
    logs = Logs()
    logs.background()
    logs.stories()
    return logs.write(out)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("Usage: make_logs.py OUT", file=sys.stderr)
        return 1
    counts = write(argv[0])
    for rel, count in sorted(counts.items()):
        print("%6d  %s" % (count, rel))
    return 0


if __name__ == "__main__":
    sys.exit(main())
