"""Vercel request logs and the activity log through the Vercel CLI (v64 or later).

    vercel logs requests --project <name> --since <t> --until <t> --limit 10000 --json --non-interactive
                         [--scope <team>]
    vercel logs requests --limit 10000 --json --non-interactive --next=<cursor>      (each further page)
    vercel activity --all --since <t> --until <t> --limit 100 --json --non-interactive
                    [--scope <team>] [--next=<cursor>]

Request logs are JSON lines ({"type": "request", "data": {...}}) ending with a summary
line whose pagination says whether there is more and gives the next cursor. The activity
log is one JSON object a page, with `events` and `scope`; `--next` became its one paging
flag in CLI 64.7.0, which this needs for it. Vercel does not document where the JSON puts
the next cursor, so it is read from `pagination.next`, `next`, or the "Next page:" line the
CLI prints on stderr; a full page with none of these is reported as partial, never as all
there was. Vercel tokens cannot be made read-only; this collector only ever runs
`vercel logs` and `vercel activity`. A cursor is passed inside --next=<cursor>, so one that
starts with a dash can never be read as another flag. Request log cursors are base64 JSON with
another cursor inside, 600 to 900 characters in practice, so up to 4,096 are read. A request log cursor
keeps the original project, window and team: the CLI refuses --project, --since and --until
beside --next ("The cursor keeps the original target, filter, and time window"), and --scope
unless it names the cursor's own team, so a further page is asked with the cursor alone. The
activity log's own hint repeats every flag beside --next, so its pages keep them. The CLI's
output is read through base.json_lines and base.document, so a stray line it prints (such as
<claude-code-hint ... />) is neither read nor saved. As a cursor page names no window, each
page's request rows are kept only inside the window asked for (the file holds those, and
`covered` is theirs), and a page whose every row is older than the window ends the read.
"""
import json
import re

from lib.collectors.base import (CollectError, Output, RateLimited, checked, document, iso_z, json_lines, run_command,
                                 summary, version, version_tuple)
from lib.fieldpath import dig
from lib.timeparse import parse_time

NAME = "vercel"
LABEL = "Vercel"
FLAG = "--vercel-project, --vercel-activity"
CLI = "vercel"
MIN_VERSION = (64, 0, 0)
INSTALL = "https://vercel.com/docs/cli"
LOGIN = "vercel login"
LIMIT = 10000
MAX_PAGES = 100
SLUG = r"^[a-z0-9._-]{1,100}$"
CURSOR = r"^[A-Za-z0-9._~=+/-]{1,4096}$"
SOURCE = "vercel-requests"
ACTIVITY_SOURCE = "vercel-activity"
ACTIVITY_LIMIT = 100
ACTIVITY_MIN_VERSION = (64, 7, 0)
_NEXT_HINT = re.compile(r"--next[ =]([A-Za-z0-9._~=+/-]{1,4096})")


def add_arguments(parser):
    parser.add_argument("--vercel-project", help="the Vercel project name to read request logs from")
    parser.add_argument("--vercel-activity", action="store_true",
                        help="read the Vercel activity log of the whole team (who changed settings, variables, "
                             "members and tokens)")
    parser.add_argument("--vercel-scope", help="the Vercel team slug, when the project belongs to a team")


def wanted(args):
    return bool(getattr(args, "vercel_project", None)) or bool(getattr(args, "vercel_activity", False))


def command(project, start, end, scope=None, cursor=None):
    """The first page names the project, the window and the team; a further page gives only its cursor, which keeps
    them (the CLI refuses them beside --next)."""
    if cursor:
        return ["vercel", "logs", "requests", "--limit", str(LIMIT), "--json", "--non-interactive",
                "--next=" + checked(cursor, CURSOR, "The Vercel page cursor")]
    argv = ["vercel", "logs", "requests", "--project", checked(project, SLUG, "The Vercel project name"),
            "--since", iso_z(start), "--until", iso_z(end), "--limit", str(LIMIT), "--json", "--non-interactive"]
    if scope:
        argv += ["--scope", checked(scope, SLUG, "The Vercel team slug")]
    return argv


def activity_command(start, end, scope=None, cursor=None):
    argv = ["vercel", "activity", "--all", "--since", iso_z(start), "--until", iso_z(end), "--limit",
            str(ACTIVITY_LIMIT), "--json", "--non-interactive"]
    if scope:
        argv += ["--scope", checked(scope, SLUG, "The Vercel team slug")]
    if cursor:
        argv.append("--next=" + checked(cursor, CURSOR, "The Vercel page cursor"))
    return argv


def plan(args, start, end):
    lines = [" ".join([CLI, "--version"])]
    if getattr(args, "vercel_project", None):
        lines.append(" ".join(command(args.vercel_project, start, end, args.vercel_scope)))
        lines.append("  ... then vercel logs requests --limit %d --json --non-interactive --next=<cursor> for each "
                     "further page (the cursor keeps the project, window and team), up to %d pages" % (
                         LIMIT, MAX_PAGES))
    if getattr(args, "vercel_activity", False):
        lines.append(" ".join(activity_command(start, end, args.vercel_scope)))
        lines.append("  ... then the same with --next=<cursor> for each further page, up to %d pages" % MAX_PAGES)
    return lines


def _read(text, start, end):
    """(the page without its request rows outside the window, rows kept, first, last, more, cursor, request rows read,
    of those older than the window). A row whose time cannot be read is kept."""
    kept, rows, first, last, more, cursor, total, older = [], 0, None, None, False, None, 0, 0
    for line in text.split("\n"):
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):
            value = None
        if isinstance(value, dict) and value.get("type") == "request":
            total += 1
            data = value.get("data") if isinstance(value.get("data"), dict) else {}
            when = parse_time(data.get("timestamp") or data.get("timestampInMs"))
            if when is not None and not start <= when <= end:
                older += when < start
                continue
            rows += 1
            if when is not None:
                first = when if first is None else min(first, when)
                last = when if last is None else max(last, when)
        elif isinstance(value, dict) and value.get("type") == "summary":
            paging = value.get("pagination") if isinstance(value.get("pagination"), dict) else {}
            more, cursor = bool(paging.get("hasMore")), paging.get("next")
        kept.append(line)
    return "\n".join(kept), rows, first, last, more, cursor, total, older


def collect(runner, args, start, end, out_root, sleep, recorder=None):
    cli = version(runner, CLI, MIN_VERSION, INSTALL)
    parts = []
    if getattr(args, "vercel_project", None):
        parts.append((SOURCE, _requests))
    if getattr(args, "vercel_activity", False):
        parts.append((ACTIVITY_SOURCE, _activity))
    results, failures = [], []
    for name, part in parts:
        try:
            results += part(runner, args, start, end, out_root, sleep, recorder, cli)
        except CollectError as exc:
            if len(parts) == 1:
                raise
            failures.append(exc)
            results.append(summary(name, cli, [], start, end, None, None, 0, 0, [], True,
                                   "could not be read: %s" % exc))
    if len(failures) == len(parts):
        raise failures[0]
    return results


def _requests(runner, args, start, end, out_root, sleep, recorder, cli):
    output = Output(out_root, SOURCE, getattr(args, "stamp", ""))
    commands, rows, first, last = [], 0, None, None
    partial, reason, cursor = False, "", None
    for page in range(1, MAX_PAGES + 1):
        try:
            argv = command(args.vercel_project, start, end, args.vercel_scope, cursor)
        except CollectError as exc:
            partial, reason = True, "stopped at page %d: %s" % (page, exc)
            break
        commands.append(argv)
        try:
            text = run_command(runner, argv, CLI, LOGIN, sleep, recorder, "vercel logs requests page %d" % page)
        except RateLimited as exc:
            partial, reason = True, "%s at page %d" % (exc, page)
            break
        except CollectError as exc:
            if page == 1:
                raise
            partial, reason = True, "stopped at page %d: %s" % (page, exc)
            break
        text, count, a, b, more, cursor, total, older = _read(json_lines(text), start, end)
        output.write("page-%04d.jsonl" % page, text, count)
        rows += count
        if a is not None:
            first = a if first is None else min(first, a)
            last = b if last is None else max(last, b)
        if more and not cursor and not (total and older == total):
            partial, reason = True, "page %d says there is more but gives no next page" % page
        if not more or not cursor or (total and older == total):
            break   # the last page, or one wholly older than the window: so are the rest
    else:
        partial, reason = True, "stopped after %d pages" % MAX_PAGES
    return [summary(SOURCE, cli, commands, start, end, first, last, rows, len(commands), output.files, partial,
                    reason, ["Vercel keeps request logs for 1 hour on Hobby, 1 day on Pro and 3 days on Enterprise, "
                             "or 30 days with Observability Plus."])]


def read_activity(text, err=""):
    """(events in the window's page, first, last, next cursor or None) from one page of `vercel activity --json`, a
    stray line around its JSON left out."""
    return _activity_page(text, err)[:4]


def _activity_page(text, err):
    """read_activity's answer, then the JSON's text without the stray lines, as it is saved."""
    found = document(text)
    if found is None:
        raise CollectError("vercel activity returned something that is not JSON")
    data = found[0]
    events = data.get("events") if isinstance(data, dict) else data
    if not isinstance(events, list):
        raise CollectError("vercel activity returned something that is not a list of events")
    first = last = None
    for event in events:
        when = parse_time(event.get("createdAt")) if isinstance(event, dict) else None
        if when is not None:
            first = when if first is None else min(first, when)
            last = when if last is None else max(last, when)
    cursor = None
    if isinstance(data, dict):
        for value in (dig(data, "pagination.next"), data.get("next")):
            if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value):
                cursor = str(value)
                break
    if cursor is None:
        hint = _NEXT_HINT.search(err or "")
        cursor = hint.group(1) if hint else None
    return events, first, last, cursor, text[found[1]:found[2]]


def _activity(runner, args, start, end, out_root, sleep, recorder, cli):
    found = version_tuple(cli)
    if found is not None and found < ACTIVITY_MIN_VERSION:
        raise CollectError("The vercel CLI is %s; the activity log needs %s or later. Update it from %s" % (
            ".".join(map(str, found)), ".".join(map(str, ACTIVITY_MIN_VERSION)), INSTALL))
    output = Output(out_root, ACTIVITY_SOURCE, getattr(args, "stamp", ""))
    commands, rows, first, last = [], 0, None, None
    partial, reason, cursor, seen = False, "", None, set()
    for page in range(1, MAX_PAGES + 1):
        try:
            argv = activity_command(start, end, args.vercel_scope, cursor)
        except CollectError as exc:
            partial, reason = True, "stopped at page %d: %s" % (page, exc)
            break
        commands.append(argv)
        try:
            text, err = run_command(runner, argv, CLI, LOGIN, sleep, recorder, "vercel activity page %d" % page,
                                    both=True)
            events, a, b, cursor, saved = _activity_page(text, err)
        except RateLimited as exc:
            partial, reason = True, "%s at page %d" % (exc, page)
            break
        except CollectError as exc:
            if page == 1:
                raise
            partial, reason = True, "stopped at page %d: %s" % (page, exc)
            break
        output.write("page-%04d.json" % page, saved, len(events))
        rows += len(events)
        if a is not None:
            first = a if first is None else min(first, a)
            last = b if last is None else max(last, b)
        if not events:
            break
        if cursor is None:
            if len(events) >= ACTIVITY_LIMIT:
                partial, reason = True, "page %d was full but the CLI gave no next page" % page
            break
        if cursor in seen:
            partial, reason = True, "the CLI gave the same next page twice, at page %d" % page
            break
        seen.add(cursor)
    else:
        partial, reason = True, "stopped after %d pages" % MAX_PAGES
    return [summary(ACTIVITY_SOURCE, cli, commands, start, end, first, last, rows, len(commands), output.files,
                    partial, reason, ["Vercel does not publish how long it keeps the activity log. Its events carry "
                                      "no IP address."])]
