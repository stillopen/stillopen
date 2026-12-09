"""Supabase logs through the Supabase CLI (v3 or later): auth and its audit log, the API gateway, the
database, the pooler, storage and edge functions.

    supabase logs --remote=<ref> --service <service> --from <t> --to <t> --limit 1000 --output-format stream-json

with <service> one of auth, auth-audit, edge, postgres, supavisor, storage, function-edge and functions
(--supabase-services chooses; all by default). Hosted reads span at most 24 hours, so the
window is cut into days, newest first. There is no cursor, so a window that returns a full
1,000 rows is halved and read again while each half is a minute or more (a full window
shorter than two minutes marks the source partial), and at most MAX_READS times per
service. Windows share their edges and the CLI may widen a window to whole minutes, so one
row can come back from two reads: a row is written once per service in a run, known by its
id (or a digest of its line when it has none); its later copies are left out of the files.
A failure on an older day after newer ones worked marks the source partial rather
than losing what was read; a service that fails outright is reported as such while the
others are kept. function-edge (requests) and functions (console output) both feed
supabase-functions, so their files carry the service name. A line the CLI prints that is not
JSON (a <claude-code-hint ... /> tag, a notice) is left out of the files (base.json_lines). When
a read fails, the CLI's final error is reported: the CLI retries a rate limit once by itself
("Rate limited. Retrying in 60s"), and a read that then fails for another reason, such as "The
logs API denied access (HTTP 403)", is reported as that, not as a rate limit. A read that exits
0 but ends with an error line ({"_tag": "Error", ...}) keeps its rows and makes the source
partial, with that error.
"""
import hashlib
import json

from lib import redact
from lib.collectors.base import (CollectError, Output, RateLimited, checked, error_of, iso_z, json_lines,
                                 run_command, summary, version)
from lib.timeparse import parse_time

NAME = "supabase"
LABEL = "Supabase"
FLAG = "--supabase-ref"
CLI = "supabase"
MIN_VERSION = (3, 0, 0)
INSTALL = "https://supabase.com/docs/guides/local-development/cli/getting-started"
LOGIN = "supabase login"
LIMIT = 1000
SERVICES = (("auth", "supabase-auth"), ("auth-audit", "supabase-auth-audit"), ("edge", "supabase-api"), ("postgres", "supabase-postgres"),
            ("supavisor", "supabase-pooler"), ("storage", "supabase-storage"), ("function-edge", "supabase-functions"),
            ("functions", "supabase-functions"))
SERVICE = r"^(auth|auth-audit|edge|postgres|supavisor|storage|function-edge|functions)$"
DAY = 86400
REF = r"^[a-z]{20}$"
MAX_READS = 2000
MINUTE = 60          # the shortest window a full read is split into


class ReadLimit(CollectError):
    pass


def add_arguments(parser):
    parser.add_argument("--supabase-ref", help="the Supabase project ref (20 lowercase letters) to read logs from")
    parser.add_argument("--supabase-services", help="the Supabase log services to read, separated by commas "
                                                    "(default all: %s)" % ",".join(name for name, _ in SERVICES))


def wanted(args):
    return bool(getattr(args, "supabase_ref", None))


def chosen(args):
    """(service, source) pairs to read, in SERVICES order."""
    text = getattr(args, "supabase_services", None)
    if not text:
        return list(SERVICES)
    names = [name.strip() for name in str(text).split(",") if name.strip()]
    known = [name for name, _source in SERVICES]
    unknown = [name for name in names if name not in known]
    if unknown or not names:
        raise CollectError("--supabase-services takes %s; not %s" % (", ".join(known), ", ".join(unknown) or "none"))
    return [pair for pair in SERVICES if pair[0] in names]


def command(ref, service, start, end):
    return ["supabase", "logs", "--remote=" + checked(ref, REF, "The Supabase project ref"), "--service",
            checked(service, SERVICE, "The service"), "--from", iso_z(start), "--to", iso_z(end),
            "--limit", str(LIMIT), "--output-format", "stream-json"]


def days(start, end):
    """(from, to) windows of at most a day, newest first."""
    out = []
    cursor = end
    while cursor > start:
        out.append((max(start, cursor - DAY), cursor))
        cursor -= DAY
    return out


def plan(args, start, end):
    first = days(start, end)[0]
    lines = [" ".join([CLI, "--version"])]
    for service, _source in chosen(args):
        lines.append(" ".join(command(args.supabase_ref, service, first[0], first[1])))
    lines.append("  ... one read per day back to %s, halving any day with 1,000 rows" % iso_z(start))
    return lines


def _ended_with_error(lines):
    """The error a read's last line holds as JSON (the CLI failed part way and still exited 0), or None."""
    last = next((line for line, _key, _when in reversed(lines) if line.strip()), "")
    try:
        return error_of(json.loads(last))
    except (ValueError, RecursionError):
        return None


def _lines(text):
    """[(line, row key or None, time or None)] of one read, split at newlines only. A row is a log-entry line, known
    by its id, or by a digest of the line when it has none."""
    out = []
    for line in text.split("\n"):
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):
            value = None
        if not isinstance(value, dict) or value.get("type") != "log-entry":
            out.append((line, None, None))
            continue
        data = value.get("data") if isinstance(value.get("data"), dict) else {}
        found = data.get("id")
        if isinstance(found, (str, int)) and not isinstance(found, bool) and str(found):
            key = "id:%s" % found
        else:
            key = "line:" + hashlib.sha256(line.strip().encode("utf-8", "replace")).hexdigest()
        out.append((line, key, parse_time(data.get("timestamp"))))
    return out


class _Service:
    def __init__(self, runner, args, service, output, sleep, recorder, prefix=""):
        self.runner, self.args, self.service, self.sleep, self.recorder = runner, args, service, sleep, recorder
        self.output, self.prefix = output, prefix
        self.commands, self.rows, self.first, self.last = [], 0, None, None
        self.partial, self.reason = False, ""
        self.seen = set()   # the keys of the rows already written in this run

    def fetch(self, start, end):
        if len(self.commands) >= MAX_READS:
            raise ReadLimit("stopped after %d reads; the CLI may be ignoring --from and --to" % MAX_READS)
        argv = command(self.args.supabase_ref, self.service, start, end)
        self.commands.append(argv)
        label = "supabase logs --service %s %s to %s" % (self.service, iso_z(start), iso_z(end))
        text = run_command(self.runner, argv, CLI, LOGIN, self.sleep, self.recorder, label)
        lines = _lines(json_lines(text))
        returned = sum(1 for _line, key, _when in lines if key is not None)
        failed = _ended_with_error(lines)
        if failed and not self.partial:
            self.partial = True
            self.reason = "the read from %s to %s ended with an error after %d rows: %s" % (
                iso_z(start), iso_z(end), returned, redact.redact_text(failed)[:300])
        if returned >= LIMIT and end - start >= 2 * MINUTE and not failed:
            middle = start + (end - start) // 2
            self.fetch(middle, end)
            self.fetch(start, middle)
            return
        if returned >= LIMIT:
            self.partial = True
            self.reason = "more than %d rows in the %d seconds from %s; a read is not split below a minute" % (
                LIMIT, end - start, iso_z(start))
        kept = []
        for line, key, when in lines:
            if key is not None:
                if key in self.seen:
                    continue
                self.seen.add(key)
                self.rows += 1
                if when is not None:
                    self.first = when if self.first is None else min(self.first, when)
                    self.last = when if self.last is None else max(self.last, when)
            kept.append(line)
        name = "%s%s_%s.jsonl" % (self.prefix, iso_z(start).replace(":", "-"), iso_z(end).replace(":", "-"))
        self.output.write(name, "\n".join(kept))


def _read_service(job, start, end, failures):
    for index, (a, b) in enumerate(days(start, end)):
        try:
            job.fetch(a, b)
        except (RateLimited, ReadLimit) as exc:
            job.partial, job.reason = True, "%s; stopped at %s" % (exc, iso_z(b))
            return
        except CollectError as exc:
            if index == 0 and not job.commands[1:]:
                failures.append(exc)
                job.partial, job.reason = True, "could not be read: %s" % exc
            else:
                job.partial, job.reason = True, "could not read before %s: %s" % (iso_z(b), exc)
            return


def collect(runner, args, start, end, out_root, sleep, recorder=None):
    cli = version(runner, CLI, MIN_VERSION, INSTALL)
    notes = ["Supabase keeps logs for 1 day on Free, 7 on Pro, 28 on Team and 90 on Enterprise."]
    services = chosen(args)
    sources = []
    for _service, source in services:
        if source not in sources:
            sources.append(source)
    results, failures = [], []
    for source in sources:
        mine = [service for service, name in services if name == source]
        shared = sum(1 for _service, name in SERVICES if name == source) > 1
        output = Output(out_root, source)
        jobs = []
        for service in mine:
            job = _Service(runner, args, service, output, sleep, recorder, service + "_" if shared else "")
            _read_service(job, start, end, failures)
            jobs.append(job)
        firsts = [job.first for job in jobs if job.first is not None]
        lasts = [job.last for job in jobs if job.last is not None]
        reasons = [job.reason if len(jobs) == 1 else "%s: %s" % (job.service, job.reason)
                   for job in jobs if job.partial]
        commands = [argv for job in jobs for argv in job.commands]
        results.append(summary(source, cli, commands, start, end, min(firsts) if firsts else None,
                               max(lasts) if lasts else None, sum(job.rows for job in jobs), len(commands),
                               output.files, any(job.partial for job in jobs), "; ".join(reasons), notes))
    if len(failures) == len(services):
        raise failures[0]
    return results
