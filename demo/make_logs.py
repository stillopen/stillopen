"""Write three days of synthetic logs for the vulnerable demo app, with attacks planted in them.

Everything is seeded, so the output is the same on every run. Addresses come from the
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and emails are
at example.com. Planted stories, each with the rules that should find it:

  1. Forged payment messages to the billing service: rejected tries, then accepted ones (WH-001, HUNT-016)
  2. A table sweep with the public key: schema, many tables, then paging out `reports` (HUNT-007, HUNT-008,
     HUNT-009, DB-001)
  3. Credential stuffing that gets in (HUNT-001, HUNT-002)
  4. A scanner on the web app, with attack strings (HUNT-012, HUNT-014, HUNT-015; HUNT-074 for its encoded traversal)
  5. Card testing on checkout (HUNT-017)
  6. Free users served the Pro forecast (PW-001)
  7. A free user reading paid reports by id (PW-004)
  8. A subscription on a price the pricing page does not offer (PAY-001)
  9. A magic link sent to a look-alike preview host (AUTH-002)

Usage: py -3 demo/make_logs.py OUT
"""
import json
import os
import random
import sys
import time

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

    def vercel_entry(self, epoch, ip, path, status, agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)"):
        self.vercel.append((epoch, json.dumps({"type": "request", "data": {
            "timestamp": iso(epoch), "requestMethod": "GET", "requestPath": path, "httpStatus": status,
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
        for epoch in self.spread(5):
            self.stripe_event(epoch, "customer.subscription.created", {
                "id": "sub_%d" % epoch, "customer": "cus_%d" % epoch,
                "items": {"data": [{"price": {"id": self.rng.choice(("price_pro_monthly", "price_pro_yearly"))}}]}})

    def stories(self):
        # 1. Forged payment messages: twelve rejected, then three accepted
        for n in range(12):
            self.web_entry(at(2, 14, n // 2, (n % 2) * 30), "203.0.113.50", "POST", "/webhooks/stripe", 422,
                           "python-requests/2.32.3")
        for n in range(3):
            self.web_entry(at(2, 14, 9 + n), "203.0.113.50", "POST", "/webhooks/stripe", 200, "python-requests/2.32.3")
        # 2. Table sweep with the public key
        self.api_entry(at(3, 2, 14), "198.51.100.23", "/rest/v1/", 200, "anon")
        for n, table in enumerate(SWEEP):
            status = 200 if table in TABLES + ("reports",) else 404
            self.api_entry(at(3, 2, 14, 20 + n * 12), "198.51.100.23", "/rest/v1/" + table, status, "anon",
                           "?select=*&limit=1")
        for n in range(105):
            self.api_entry(at(3, 2, 18, 0) + n * 4, "198.51.100.23", "/rest/v1/reports", 200, "anon",
                           "?select=*&offset=%d&limit=100" % (n * 100))
        # 3. Credential stuffing that gets in
        for n in range(40):
            self.auth_entry(at(2, 21, 30) + n * 12, "203.0.113.77", "/token?grant_type=password", 400,
                            error_code="invalid_credentials")
        self.auth_entry(at(2, 21, 41), "203.0.113.77", "/token?grant_type=password", 200,
                        auth_event={"action": "login", "actor_username": "user07@example.com", "log_type": "account"})
        # 4. A scanner on the web app
        nuclei = "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))"
        for n in range(112):
            agent = nuclei if n < 10 else "Mozilla/5.0 (X11; Linux x86_64)"
            path = ("/.env", "/.git/config", "/wp-login.php", "/backup.zip")[n] if n < 4 else "/guess-%03d" % n
            self.vercel_entry(at(3, 11, 0) + n * 2, "192.0.2.66", path, 404, agent)
        self.vercel_entry(at(3, 11, 5), "192.0.2.66", "/download?file=..%2f..%2fetc%2fpasswd", 400, nuclei)
        self.vercel_entry(at(3, 11, 6), "192.0.2.66", "/search?q=1%20union%20select%20password", 500, nuclei)
        # 5. Card testing
        for n in range(26):
            self.stripe_event(at(3, 18, 20) + n * 16, "charge.failed", {
                "id": "ch_test%02d" % n, "amount": 100, "currency": "usd", "failure_code": "card_declined",
                "billing_details": {"email": "tester%02d@example.com" % n}})
        # 6. Free users served the Pro forecast
        for n, (ip, email, _plan) in enumerate([u for u in USERS if u[2] == "free"][:2]):
            for k in range(3):
                self.app_entry(at(2, 9 + n * 4 + k), event="premium_field_served", field="pro_forecast",
                               route="/api/dashboard", user_plan="free", status=200, email=email)
        # 7. A free user reading paid reports by id
        for n in range(8):
            self.app_entry(at(3, 15, n * 3), route="/api/reports/r-%04d" % (1001 + n), user_plan="free", status=200,
                           email=USERS[0][1])
        # 8. A subscription on a price the pricing page does not offer
        self.stripe_event(at(4, 6, 12), "customer.subscription.created", {
            "id": "sub_cheap", "customer": "cus_cheap",
            "items": {"data": [{"price": {"id": "price_1QStarterHidden"}}]}})
        # 9. A magic link sent to a look-alike preview host
        self.auth_entry(at(2, 16, 40), "203.0.113.9",
                        "/verify?type=magiclink&redirect_to=https%3A%2F%2Facme-insights-evil.vercel.app%2Fcallback",
                        303, method="GET")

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
