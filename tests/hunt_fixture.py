"""A small folder of logs with planted attacks, for the hunt CLI tests."""
import json
import os

ATTACKER = "203.0.113.50"
USER = "198.51.100.7"
BASE = 1796205600  # 2026-12-02T10:00:00Z


def stamp(offset):
    seconds = BASE + offset
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def clf(offset):
    import time
    return time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(BASE + offset))


def auth_line(offset, path, ip, status):
    record = {"timestamp": stamp(offset), "event_message": json.dumps(
        {"method": "POST", "path": path, "remote_addr": ip, "status": status, "msg": "request completed"})}
    return json.dumps({"type": "log-entry", "data": record})


def write(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def build(root):
    """Planted: 22 failed logins then a success (HUNT-001, HUNT-002), a forged webhook (WH-001),
    a scanner (HUNT-012) and card testing (HUNT-017). Also normal traffic, a file nobody can read and
    a collect.json that marks Supabase auth as partly collected."""
    lines = [auth_line(n * 5, "/token?grant_type=password", ATTACKER, 400) for n in range(22)]
    lines.append(auth_line(400, "/token?grant_type=password", ATTACKER, 200))
    lines += [auth_line(3600 + n * 600, "/token?grant_type=password", USER, 200) for n in range(4)]
    write(root, "supabase-auth/2026-12-02.jsonl", "\n".join(lines) + "\n")
    access = [
        '%s - - [%s] "POST /webhooks/stripe HTTP/1.1" 200 2 "-" "python-requests/2.32"' % (ATTACKER, clf(900)),
        '3.18.12.63 - - [%s] "POST /webhooks/stripe HTTP/1.1" 200 2 "-" "Stripe/1.0"' % clf(950),
        '%s - - [%s] "GET / HTTP/1.1" 200 512 "-" "sqlmap/1.8"' % (ATTACKER, clf(1000)),
        '%s - - [%s] "GET /pricing HTTP/1.1" 200 4096 "-" "Mozilla/5.0"' % (USER, clf(1100)),
    ]
    write(root, "webserver/api-access.log", "\n".join(access) + "\n")
    events = [{"id": "evt_%d" % n, "object": "event", "type": "charge.failed", "created": BASE + 7200 + n * 10,
               "livemode": True, "data": {"object": {"id": "ch_%d" % n, "amount": 100, "currency": "usd",
                                                     "failure_code": "card_declined",
                                                     "billing_details": {"email": "buyer%d@example.com" % n}}}}
              for n in range(20)]
    write(root, "stripe-events/page-0001.json", json.dumps({"object": "list", "data": events, "has_more": False}))
    write(root, "misc/notes.txt", "remember to rotate keys\n")
    write(root, "collect.json", json.dumps({"schema_version": "1.0", "sources": [
        {"source": "supabase-auth", "partial": True, "reason": "rate limited after 3 tries"}],
        "run": {"activity": [
            {"id": "collect:1", "at": "2026-12-04T08:00:00.000Z", "source": "logs", "action": "collect.approve",
             "text": "Approved 1 read-only command", "check_id": None, "status": None, "duration_ms": None,
             "url": None},
            {"id": "collect:2", "at": "2026-12-04T08:00:01.000Z", "source": "logs", "action": "collect.run",
             "text": "supabase logs: 27 rows", "check_id": None, "status": "0", "duration_ms": 900, "url": None}]}}))
    return root
