"""Watch your own logs: read Supabase, Vercel, Stripe and GitHub every few minutes through the vendors' CLIs, read-only,
run the hunt's rules over the recent days, and tell you once about each new hit at or above a level. A dashboard at
127.0.0.1 shows the hits and, for each log, the hours it read and the hours it could not.

It reads what the providers keep and nothing else. Supabase keeps logs 1 day on the Free plan (7 Pro, 28 Team, 90
Enterprise), Vercel keeps request logs 1 hour on Hobby (1 day Pro, 3 Enterprise, 30 with Observability Plus), and
Stripe and GitHub keep 30 days. While the watcher is stopped or the computer sleeps nothing is read; when it starts
again it asks from where it stopped, and the dashboard marks the hours the provider may have dropped by then. Tell it
your plans (--supabase-plan, --vercel-plan) or it assumes the shortest.

Credentials stay with each CLI, as in collect.py: the watcher never reads, prints or stores a token. The first start
prints the plan and asks (or needs --yes); the answer holds until the sources change. Raw logs are kept under
DIR/logs for --keep-days, then deleted. The dashboard listens on 127.0.0.1 only, at a link with a random secret, and
refuses any other host name, so another site in your browser cannot read it or change it.

Usage: watch.py --dir DIR [--every MIN] [--first-hours H] [--keep-days D] [--alert LEVEL] [--config hunt.config.json]
                [--supabase-plan PLAN] [--vercel-plan PLAN] [--port N] [--no-browser] [--once] [--yes]
                [the source flags of collect.py: --supabase-ref, --vercel-project, --stripe, --github-repo, ...]
"""
import argparse
import calendar
import copy
import hashlib
import html
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import hunt as hunt_module
from lib import correlation, hunt_rules, outfile, redact, sigma, version
from lib.collectors import PROVIDERS
from lib.collectors.base import CollectError, Runner, iso_z
from lib import spec as speclib
from lib import paths

# The provider flags that each read a log of their own: read apart, so one that fails asks again from where it stopped
# while the other moves on. {provider: ((flag, the log's source), ...)}
LOGS = {"stripe": (("stripe", "stripe-events"), ("stripe_activity", "stripe-activity")),
        "vercel": (("vercel_project", "vercel-requests"), ("vercel_activity", "vercel-activity"))}
OVERLAP = 300                       # each read reaches 5 minutes back over the last one
DAY = 86400
HOLD = 3600                         # how long a read that stops early keeps asking from the same place
# How long each provider keeps what it reads, in hours, by plan (the vendors' docs, December 2026).
RETENTION = {
    "supabase": {"free": 24, "pro": 168, "team": 672, "enterprise": 2160},
    "vercel": {"hobby": 1, "pro": 24, "enterprise": 72, "observability-plus": 720},
    "stripe": {"any": 720},
    "github": {"any": 720},
}
ASSUMED = {"supabase": "free", "vercel": "hobby", "stripe": "any", "github": "any"}
LEVELS = sigma.LEVELS
OWN_KEYS = ("dir", "every", "first_hours", "keep_days", "alert", "config", "supabase_plan", "vercel_plan", "port",
            "no_browser", "once", "yes")


class WatchError(Exception):
    pass


def build_parser():
    parser = argparse.ArgumentParser(description="Watch your own logs, read-only, and alert on new hits.")
    parser.add_argument("--dir", required=True, help="the folder the watcher keeps its logs and state in")
    parser.add_argument("--every", type=int, default=5, help="minutes between reads (default 5)")
    parser.add_argument("--first-hours", type=int, default=24, help="how far back the first read goes (default 24)")
    parser.add_argument("--keep-days", type=int, default=7, help="days of raw logs to keep (default 7)")
    parser.add_argument("--alert", default="high", choices=LEVELS, help="lowest level that alerts (default high)")
    parser.add_argument("--config", help="a hunt.config.json with placeholder values, exclusions and thresholds")
    parser.add_argument("--supabase-plan", choices=sorted(RETENTION["supabase"]), help="your Supabase plan")
    parser.add_argument("--vercel-plan", choices=sorted(RETENTION["vercel"]), help="your Vercel plan")
    parser.add_argument("--port", type=int, default=0, help="the dashboard's port on 127.0.0.1 (default any free)")
    parser.add_argument("--no-browser", action="store_true", help="do not open the dashboard")
    parser.add_argument("--once", action="store_true", help="read and hunt once, then stop (no dashboard)")
    parser.add_argument("--yes", action="store_true", help="approve the reads without asking (the plan is printed)")
    for provider in PROVIDERS:
        provider.add_arguments(parser)
    return parser


def plan_of(args, name):
    """(plan, whether it was assumed) for a provider."""
    given = getattr(args, "%s_plan" % name, None)
    return (given, False) if given else (ASSUMED[name], True)


def retention_hours(args, name):
    plan, _assumed = plan_of(args, name)
    return RETENTION[name][plan]


def sources_key(args):
    """What the reads were approved for: every source flag and its value."""
    return json.dumps({key: value for key, value in sorted(vars(args).items()) if key not in OWN_KEYS},
                      sort_keys=True, default=str)


class State:
    """DIR/watch.json: the approval, where each provider's reads stopped, every read with what it covered, the hits
    already told, muted rules and the recent cycles. One lock guards it between the reader and the dashboard."""

    def __init__(self, folder):
        self.folder = folder
        self.path = os.path.join(folder, "watch.json")
        self.lock = threading.Lock()
        self.data = {"schema": 1, "approved": None, "cursor": {}, "reads": [], "told": {}, "muted": [],
                     "cycles": [], "baseline": False}
        if os.path.isfile(self.path):
            with open(self.path, encoding="utf-8") as handle:
                loaded = json.load(handle)
            if isinstance(loaded, dict) and loaded.get("schema") == 1:
                self.data.update(loaded)

    def save(self):
        outfile.write_text(self.path, json.dumps(self.data, indent=1, sort_keys=True) + "\n", self.folder)


def chosen_providers(args):
    return [provider for provider in PROVIDERS if provider.wanted(args)]


def approve(args, state, stdin, stdout, now):
    """True when the reads may run: approved before for these sources, or now."""
    key = sources_key(args)
    approved = state.data.get("approved") or {}
    if approved.get("sources") == key:
        return True
    start = now - args.first_hours * 3600
    lines = ["Every %d minutes, until you stop it, these read-only commands will run, each from where the last read "
             "stopped (the first from %s), writing into %s:" % (args.every, iso_z(start),
                                                                 os.path.join(os.path.abspath(args.dir), "logs"))]
    for provider in chosen_providers(args):
        lines += ["  " + line for line in provider.plan(args, start, now)]
    lines.append("Each CLI's output is saved as it prints it, secrets included, for %d days, then deleted. Alerts "
                 "name the rule and what it saw." % args.keep_days)
    stdout.write("\n".join(lines) + "\n")
    if not args.yes:
        if not (hasattr(stdin, "isatty") and stdin.isatty()):
            raise WatchError("watch.py needs --yes when it cannot ask you (no terminal).")
        stdout.write("Run these reads every %d minutes? [y/N] " % args.every)
        stdout.flush()
        if stdin.readline().strip().lower() not in ("y", "yes"):
            return False
    with state.lock:
        state.data["approved"] = {"sources": key, "at": iso_z(now), "by": "--yes" if args.yes else "yes"}
        state.save()
    return True


def log_jobs(args, providers):
    """[(provider, the key its reads are remembered by, the source a failed read is shown as, args for it alone)]."""
    jobs = []
    for provider in providers:
        flags = [(flag, source) for flag, source in LOGS.get(provider.NAME, ()) if getattr(args, flag, None)]
        for flag, source in flags or [(None, provider.NAME)]:
            alone = copy.copy(args)
            for other, _source in flags:
                if other != flag:
                    setattr(alone, other, None)
            jobs.append((provider, source, source, alone))
    return jobs


def read_logs(args, state, logs, runner, now, sleep, providers=None):
    """One read of each log, from where its last read stopped. A read that fails asks again from the same place next
    time, and so does one that stopped early (partial), for up to HOLD. Returns the reads, as stored."""
    reads = []
    for provider, key, shown, args in log_jobs(args, providers if providers is not None else chosen_providers(args)):
        with state.lock:
            cursor = state.data["cursor"].get(key, state.data["cursor"].get(provider.NAME))
        start = int(cursor - OVERLAP if cursor else now - args.first_hours * 3600)
        end = int(now)
        args.stamp = "%s_%s" % (iso_z(start).replace(":", "-"), iso_z(end).replace(":", "-"))
        base = {"provider": provider.NAME, "asked": [iso_z(start), iso_z(end)], "at": iso_z(now)}
        try:
            results = provider.collect(runner, args, start, end, logs, sleep, None)
        except Exception as exc:     # one provider's failure is shown, and the others still read
            reads.append(dict(base, source=shown, ok=False, reason=redact.redact_text(str(exc))[:300]))
            continue
        for item in results:
            reads.append(dict(base, source=item["source"], ok=True, rows=item["rows"], covered=item["covered"],
                              partial=item["partial"], reason=redact.redact_text(item.get("reason") or "")[:300]))
        with state.lock:
            if not any(item["partial"] for item in results) or (cursor and now - cursor > HOLD):
                state.data["cursor"][key] = end
            elif not cursor:
                state.data["cursor"][key] = start + OVERLAP
    return reads


def prune(logs, keep_days, now):
    """Delete raw log files older than keep_days, never following a link."""
    removed = 0
    for folder, dirs, names in os.walk(logs):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(folder, d))]
        for name in names:
            path = os.path.join(folder, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            if now - os.path.getmtime(path) > keep_days * DAY:
                os.remove(path)
                removed += 1
    return removed


def window_seconds(ruleset, keep_days):
    """The rolling window each hunt reads: a day, or the longest correlation's timespan and an hour, if longer;
    never more than the days the logs are kept."""
    longest = 0
    for rule in ruleset.ready():
        if rule.kind == "correlation" and rule.spec and rule.spec.get("timespan"):
            span = rule.spec["timespan"]     # seconds once a rule is prepared; text as a rule writes it
            longest = max(longest, span if isinstance(span, (int, float)) else correlation.timespan_seconds(span))
    return min(max(DAY, longest + 3600), keep_days * DAY)


def hit_key(hit):
    """A hit's identity across hunts: its rule, its first moment, its group and its first event."""
    events = hit.get("events") or []
    first = json.dumps(events[0].get("fields", {}), sort_keys=True, default=str) if events else ""
    parts = [hit.get("rule", ""), "" if hit.get("standing") else hit.get("first", ""),
             json.dumps(hit.get("group") or {}, sort_keys=True), first]
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()[:24]


def at_least(level, floor):
    return LEVELS.index(level if level in LEVELS else "informational") >= LEVELS.index(floor)


def cycle(args, state, folder, runner, config, ruleset, now, sleep=time.sleep, notify=None, providers=None):
    """Read, prune, hunt the rolling window, and tell the new hits. Returns the cycle's summary."""
    began = time.monotonic()
    logs = os.path.join(folder, "logs")
    reads = read_logs(args, state, logs, runner, now, sleep, providers)
    removed = prune(logs, args.keep_days, now)
    result = hunt_module.hunt(logs, config=config, ruleset=ruleset, start=now - window_seconds(ruleset, args.keep_days),
                              end=now + 60)
    outfile.write_text(os.path.join(folder, "last-hunt.json"), json.dumps(result, indent=1, default=str) + "\n",
                       folder)
    new = []
    with state.lock:
        told, muted, first = state.data["told"], set(state.data["muted"]), not state.data["baseline"]
        for hit in result["hits"]:
            key = hit_key(hit)
            if key in told:
                continue
            told[key] = iso_z(now)
            if not first and at_least(hit.get("level"), args.alert) and hit.get("rule") not in muted:
                new.append(hit)
        keep_from = now - (args.keep_days + 1) * DAY
        state.data["told"] = {key: when for key, when in told.items() if _epoch(when) >= keep_from}
        state.data["reads"] = [read for read in state.data["reads"] + reads if _epoch(read["at"]) >= keep_from]
        summary = {"at": iso_z(now), "reads": len(reads), "failed": sum(1 for read in reads if not read["ok"]),
                   "events": result["summary"].get("events", 0), "hits": len(result["hits"]), "new": len(new),
                   "problems": ["%s: %s" % (read["source"], read["reason"]) for read in reads
                                if not read["ok"] or read["partial"]],
                   "first": first, "removed": removed, "seconds": round(time.monotonic() - began, 1)}
        state.data["cycles"] = (state.data["cycles"] + [summary])[-200:]
        # what was there before the watcher is told apart by the first read that got something to read
        state.data["baseline"] = state.data["baseline"] or any(read["ok"] for read in reads)
        state.save()
    if new and notify:
        notify(*alert_text(new))
    return summary


def _epoch(text):
    """Epoch seconds of a UTC time written by iso_z."""
    return calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")) if text else 0


def alert_text(hits):
    """(title, body) for one notification about the new hits."""
    by_rule = {}
    for hit in hits:
        by_rule.setdefault(hit["rule"], []).append(hit)
    worst = max(hits, key=lambda hit: LEVELS.index(hit.get("level", "informational")))
    title = "stillopen: %d new %s hit%s" % (len(hits), worst.get("level"), "" if len(hits) == 1 else "s")
    parts = ["%s%s: %s" % (rule, " x%d" % len(items) if len(items) > 1 else "", items[0].get("title", ""))
             for rule, items in sorted(by_rule.items(), key=lambda pair: -len(pair[1]))]
    return title, "; ".join(parts)[:240]


def notify(title, body):
    """A desktop notification: Windows' own toasts, macOS's osascript, Linux's notify-send; and the terminal."""
    title, body = title[:120], body[:400]
    env = dict(os.environ, STILLOPEN_TITLE=title, STILLOPEN_BODY=body)
    try:
        subprocess.run(notify_command(title, body, _system()), env=env, timeout=20, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.SubprocessError):
        pass
    if sys.stdout is not None:        # none under pyw, which has no console: the log file has the cycle lines
        print("%s %s: %s" % (time.strftime("%H:%M"), title, body))


def _system():
    return "windows" if os.name == "nt" else "macos" if sys.platform == "darwin" else "linux"


def notify_command(title, body, system):
    """The command that shows one notification. Its text (rule ids and titles; a rules folder can be anyone's) is
    never parsed by a shell or a script: on Windows and macOS the script reads it from the environment
    (STILLOPEN_TITLE, STILLOPEN_BODY), and notify-send takes it as two whole arguments after --."""
    if system == "windows":
        script = (
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, "
            "ContentType = WindowsRuntime] | Out-Null;"
            "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, "
            "ContentType = WindowsRuntime] | Out-Null;"
            "$t = [Security.SecurityElement]::Escape($env:STILLOPEN_TITLE);"
            "$b = [Security.SecurityElement]::Escape($env:STILLOPEN_BODY);"
            "$x = New-Object Windows.Data.Xml.Dom.XmlDocument;"
            "$x.LoadXml(\"<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text>"
            "</binding></visual></toast>\");"
            "$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';"
            "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show("
            "[Windows.UI.Notifications.ToastNotification]::new($x))")
        return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]
    if system == "macos":
        return ["osascript", "-e",
                'display notification (system attribute "STILLOPEN_BODY") with title '
                '(system attribute "STILLOPEN_TITLE")']
    return ["notify-send", "--", title, body]


# The coverage the dashboard shows: per source, the hours read, and the hours a provider may have dropped first.
def coverage(args, state, now):
    rows = []
    with state.lock:
        reads = list(state.data["reads"])
    for source in sorted({read["source"] for read in reads}):
        mine = [read for read in reads if read["source"] == source]
        provider = mine[-1]["provider"]
        hours = retention_hours(args, provider)
        plan, assumed = plan_of(args, provider)
        lost, failed = [], []
        for read in mine:
            asked_from, at = _epoch(read["asked"][0]), _epoch(read["at"])
            if not read["ok"]:
                failed.append("%s: %s" % (read["at"][:16].replace("T", " "), read["reason"]))
            elif at - asked_from > hours * 3600 + OVERLAP:
                lost.append((read["asked"][0], iso_z(at - hours * 3600)))
        last_ok = next((read for read in reversed(mine) if read["ok"]), None)
        rows.append({"source": source, "provider": provider, "plan": plan, "assumed": assumed, "hours": hours,
                     "last_read": last_ok["at"] if last_ok else None,
                     "covered_to": (last_ok.get("covered") or {}).get("last") if last_ok else None,
                     "partial": [read["reason"] for read in mine[-10:] if read.get("partial")],
                     "lost": lost[-10:], "failed": failed[-5:]})
    return rows


def _e(value):
    return html.escape(str(value), quote=True)


def page(args, state, token, now):
    """The dashboard: coverage, the latest hunt's hits, muted rules and recent cycles. Every value is escaped."""
    last = {}
    path = os.path.join(state.folder, "last-hunt.json")
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as handle:
            last = json.load(handle)
    with state.lock:
        cycles = list(state.data["cycles"][-10:])
        muted = sorted(state.data["muted"])
    rows = []
    for item in coverage(args, state, now):
        notes = []
        if item["assumed"]:
            notes.append("plan not given: assuming %s, which keeps %s" % (item["plan"], _hours(item["hours"])))
        else:
            notes.append("%s plan keeps %s" % (item["plan"], _hours(item["hours"])))
        notes += ["may have been dropped before it was read: %s to %s" % (a[:16].replace("T", " "),
                                                                         b[:16].replace("T", " "))
                  for a, b in item["lost"]]
        notes += ["read failed %s" % text for text in item["failed"]]
        notes += ["partial: %s" % text for text in item["partial"][-3:]]
        rows.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            _e(item["source"]), _e((item["last_read"] or "never")[:16].replace("T", " ")),
            _e((item["covered_to"] or "no records yet")[:16].replace("T", " ")),
            "<br>".join(_e(note) for note in notes)))
    hits = sorted(last.get("hits") or [], key=lambda hit: hit.get("time", ""), reverse=True)[:200]
    hit_rows = []
    for hit in hits:
        hit_rows.append(
            "<tr><td class='nw'>%s</td><td class='nw lv-%s'>%s</td><td class='nw'>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td>"
            "<td><form method='post' action='/%s/mute'><input type='hidden' name='rule' value='%s'>"
            "<button>Mute</button></form></td></tr>" % (
                _e(hit.get("time", "")[:19].replace("T", " ")), _e(hit.get("level", "")), _e(hit.get("level", "")),
                _e(hit.get("rule", "")), _e(hit.get("title", "")), _e(hit.get("source", "")),
                _e(hit.get("summary", "")), _e(token), _e(hit.get("rule", ""))))
    muted_rows = ["<li>%s <form method='post' action='/%s/unmute'><input type='hidden' name='rule' value='%s'>"
                  "<button>Unmute</button></form></li>" % (_e(rule), _e(token), _e(rule)) for rule in muted]
    cycle_rows = ["<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
        _e(c["at"][:16].replace("T", " ")), _e(c["events"]), _e(c["hits"]), _e(c["new"]),
        _e(c["failed"]), _e(c["seconds"])) for c in reversed(cycles)]
    return PAGE % {
        "version": _e(version.TOOL_VERSION), "every": _e(args.every), "alert": _e(args.alert),
        "updated": _e(cycles[-1]["at"][:16].replace("T", " ") if cycles else "not yet"),
        "coverage": "".join(rows) or "<tr><td colspan='4'>Nothing read yet.</td></tr>",
        "hits": "".join(hit_rows) or "<tr><td colspan='8'>No hits in the recent window.</td></tr>",
        "muted": "".join(muted_rows) or "<li>None.</li>",
        "cycles": "".join(cycle_rows) or "<tr><td colspan='6'>None yet.</td></tr>",
    }


def _hours(hours):
    if hours % 24 == 0:
        days = hours // 24
        return "%d day%s" % (days, "" if days == 1 else "s")
    return "%d hour%s" % (hours, "" if hours == 1 else "s")


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="60">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>stillopen watch</title>
<style>
:root{color-scheme:light dark;--ink:#0a0a0a;--dim:#666;--line:#ddd;--hot:#cc2a20;--bg:#fafafa}
@media (prefers-color-scheme:dark){:root{--ink:#f5f5f5;--dim:#999;--line:#333;--bg:#0a0a0a}}
body{font:14px/1.5 system-ui,sans-serif;margin:0;padding:24px;background:var(--bg);color:var(--ink)}
h1{font-size:22px;font-weight:500;margin:0 0 4px}h2{font-size:12px;letter-spacing:.08em;text-transform:uppercase;
color:var(--dim);font-weight:500;margin:28px 0 8px}p{color:var(--dim);margin:0 0 8px}
table{border-collapse:collapse;width:100%%}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);
vertical-align:top}th{font-size:11px;color:var(--dim);font-weight:500;text-transform:uppercase}
.lv-critical,.lv-high{color:var(--hot);font-weight:600}button{font:inherit;font-size:12px;cursor:pointer}
form{display:inline}ul{padding-left:18px}.nw{white-space:nowrap}
</style></head><body>
<h1>stillopen watch</h1>
<p>Version %(version)s. Reads every %(every)s minutes and alerts at %(alert)s and above. Last read %(updated)s UTC.
This page refreshes every minute.</p>
<h2>What was read</h2>
<p>Only what each provider still kept when it was read. Hours a provider may have dropped before a read are named.</p>
<table><tr><th>Log</th><th>Last read (UTC)</th><th>Records up to</th><th>Notes</th></tr>%(coverage)s</table>
<h2>Hits in the recent window</h2>
<table><tr><th>Time (UTC)</th><th>Level</th><th>Rule</th><th>Title</th><th>Source</th><th>Details</th><th></th></tr>
%(hits)s</table>
<h2>Muted rules</h2><ul>%(muted)s</ul>
<h2>Recent reads</h2>
<table><tr><th>At (UTC)</th><th>Events</th><th>Hits</th><th>New</th><th>Failed reads</th><th>Seconds</th></tr>
%(cycles)s</table>
</body></html>
"""


def handler_for(args, state, token, port_box):
    """The dashboard's request handler: 127.0.0.1 only, at /<token>/, with a Host of 127.0.0.1 or localhost and its
    own port (another site's name pointed at 127.0.0.1 is refused), and a POST only to mute or unmute a rule."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _allowed(self):
            host = self.headers.get("Host", "")
            return host in ("127.0.0.1:%d" % port_box[0], "localhost:%d" % port_box[0])

        def _send(self, status, body=b"", kind="text/plain; charset=utf-8", location=None):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                                                        "form-action 'self'; frame-ancestors 'none'")
            if location:
                self.send_header("Location", location)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not self._allowed():
                return self._send(403, b"Forbidden")
            if self.path.rstrip("/") != "/" + token:
                return self._send(404, b"Not found")
            body = page(args, state, token, time.time()).encode("utf-8")
            return self._send(200, body, "text/html; charset=utf-8")

        def do_POST(self):
            if not self._allowed():
                return self._send(403, b"Forbidden")
            action = self.path.rsplit("/", 1)[-1]
            if self.path not in ("/%s/mute" % token, "/%s/unmute" % token):
                return self._send(404, b"Not found")
            length = min(int(self.headers.get("Content-Length") or 0), 4096)
            rule = (parse_qs(self.rfile.read(length).decode("utf-8", "replace")).get("rule") or [""])[0]
            if not rule or len(rule) > 64:
                return self._send(400, b"No rule")
            with state.lock:
                muted = set(state.data["muted"])
                (muted.add if action == "mute" else muted.discard)(rule)
                state.data["muted"] = sorted(muted)
                state.save()
            return self._send(303, location="/%s/" % token)

    return Handler


def serve(args, state):
    """Start the dashboard in a thread. Returns (server, url)."""
    token = secrets.token_urlsafe(18)
    port_box = [0]
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler_for(args, state, token, port_box))
    port_box[0] = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "http://127.0.0.1:%d/%s/" % (port_box[0], token)


def load(args):
    config = hunt_rules.load_config(args.config) if args.config else hunt_rules.load_config()
    ruleset = hunt_rules.load_rules(specs=speclib.load_all(paths.CHECKS_DIR), config=config)
    return config, ruleset


def main(argv=None, stdin=None, stdout=None, runner=None, now=time.time, sleep=time.sleep, wait=None):
    args = build_parser().parse_args(argv)
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    if stdout is None:      # started with pyw, no console: what it says goes to DIR/watch.log, never through a link
        folder = outfile.prepare(args.dir)
        outfile.check(os.path.join(folder, "watch.log"), folder)
        stdout = open(os.path.join(folder, "watch.log"), "a", encoding="utf-8", buffering=1)
    try:
        if not chosen_providers(args):
            raise WatchError("Choose at least one source: %s" % ", ".join(p.FLAG for p in PROVIDERS))
        if args.every < 1 or args.keep_days < 1 or args.first_hours < 1:
            raise WatchError("--every, --keep-days and --first-hours must be 1 or more")
        folder = outfile.prepare(args.dir)
        logs = outfile.prepare(os.path.join(folder, "logs"))
        ignore = os.path.join(folder, ".gitignore")
        if not os.path.lexists(ignore):
            outfile.write_text(ignore, "# The watcher's raw logs and state hold log values. Keep them out of git.\n*\n",
                               folder)
        state = State(folder)
        if not approve(args, state, stdin, stdout, now()):
            stdout.write("Stopped: nothing was read.\n")
            return 1
        config, ruleset = load(args)
    except (WatchError, CollectError, ValueError, OSError) as exc:
        stdout.write("Watch failed: %s\n" % redact.redact_text(str(exc)))
        return 1
    runner = runner or Runner()
    if args.once:
        summary = cycle(args, state, folder, runner, config, ruleset, now(), sleep, notify)
        stdout.write(_said(summary, "") + "\n" + "".join("  %s\n" % text for text in summary["problems"]))
        return 1 if summary["failed"] else 0
    server, url = serve(args, state)
    stdout.write("Dashboard: %s\nReading every %d minutes. Stop with Ctrl+C.\n" % (url, args.every))
    if not args.no_browser:
        import webbrowser
        webbrowser.open(url)
    stop = threading.Event()
    wait = wait or stop.wait
    try:
        while not stop.is_set():
            started = now()
            try:
                summary = cycle(args, state, folder, runner, config, ruleset, started, sleep, notify)
                stdout.write(_said(summary) + "\n")
            except Exception as exc:     # a bad cycle is reported and the next one still runs
                stdout.write("%s read failed: %s\n" % (time.strftime("%H:%M"), redact.redact_text(str(exc))[:300]))
            if wait(max(1.0, args.every * 60 - (now() - started))):
                break
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    stdout.write("Stopped.\n")
    return 0


def _said(summary, where=" (see the dashboard)"):
    text = "%s read %s: %d events, %d hits" % (summary["at"][11:16], "first" if summary["first"] else "again",
                                              summary["events"], summary["hits"])
    if summary["first"]:
        text += "; the first read only shows them, and alerts start with the next new hit"
    elif summary["new"]:
        text += ", %d new" % summary["new"]
    if summary["failed"]:
        text += "; %d read%s failed%s" % (summary["failed"], "" if summary["failed"] == 1 else "s", where)
    return text


if __name__ == "__main__":
    sys.exit(main())
