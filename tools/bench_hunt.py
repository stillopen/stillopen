"""Time the hunt on synthetic logs: events read a second, for each worker count.

It writes web server lines and Supabase auth records (seeded, so every run reads the
same logs) into a temporary folder, hunts them with every check and pack rule, and
prints the time and rate for each worker count. The results must be the same for every
worker count; it says so if they are not. docs/hunt.md keeps the numbers.

Usage: py -3 tools/bench_hunt.py [--web N] [--auth N] [--workers 1,4]
"""
import argparse
import json
import os
import random
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "skills", "stillopen", "scripts"))

import hunt  # noqa: E402

PATHS = ("/", "/api/reports", "/api/insights", "/pricing", "/login", "/api/account", "/static/app.js", "/favicon.ico")


def write_logs(root, web, auth, seed=7):
    """Seeded synthetic logs: web server lines and Supabase auth records over one day."""
    rng = random.Random(seed)
    os.makedirs(os.path.join(root, "webserver"))
    os.makedirs(os.path.join(root, "supabase-auth"))
    with open(os.path.join(root, "webserver", "access.log"), "w", encoding="utf-8", newline="\n") as handle:
        for n in range(web):
            second = n % 86400
            handle.write('198.51.100.%d - - [02/Dec/2026:%02d:%02d:%02d +0000] "GET %s HTTP/1.1" %d 512 "-" '
                         '"Mozilla/5.0"\n' % (rng.randint(1, 250), second // 3600, (second // 60) % 60, second % 60,
                                              rng.choice(PATHS), rng.choice((200, 200, 200, 304, 404, 401))))
    with open(os.path.join(root, "supabase-auth", "auth.jsonl"), "w", encoding="utf-8", newline="\n") as handle:
        for n in range(auth):
            second = n % 86400
            handle.write(json.dumps({
                "timestamp": "2026-12-02T%02d:%02d:%02dZ" % (second // 3600, (second // 60) % 60, second % 60),
                "method": "POST", "path": "/token?grant_type=password",
                "remote_addr": "203.0.113.%d" % rng.randint(1, 250), "status": rng.choice((200, 400))}) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Time the hunt on synthetic logs.")
    parser.add_argument("--web", type=int, default=200000, help="web server lines (default 200,000)")
    parser.add_argument("--auth", type=int, default=100000, help="Supabase auth records (default 100,000)")
    parser.add_argument("--workers", default="1,4", help="worker counts to time, such as 1,4 (default)")
    args = parser.parse_args(argv)
    counts = [int(part) for part in args.workers.split(",") if part.strip()]
    root = tempfile.mkdtemp(prefix="stillopen-bench-")
    try:
        write_logs(root, args.web, args.auth)
        events = args.web + args.auth
        print("%s events (%s web server lines, %s auth records), %d processors" % (
            "{:,}".format(events), "{:,}".format(args.web), "{:,}".format(args.auth), os.cpu_count() or 1))
        first = None
        for workers in counts:
            began = time.perf_counter()
            result = hunt.hunt(root, workers=workers)
            seconds = time.perf_counter() - began
            result.pop("run")
            text = json.dumps(result, sort_keys=True)
            same = "" if first is None or text == first else "  RESULT DIFFERS FROM THE FIRST RUN"
            first = first or text
            print("%2d worker%s  %6.1f s  %9s events a second%s" % (
                workers, " " if workers == 1 else "s", seconds, "{:,}".format(int(events / seconds)), same))
            if same:
                return 1
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
