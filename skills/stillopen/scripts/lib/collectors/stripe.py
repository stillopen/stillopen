"""Stripe events and the activity log through the Stripe CLI.

    stripe get /v1/events -l 100 [-a <last event id>] [--live]
    stripe get /v2/iam/activity_logs -v 2026-11-18.preview -l 20 [--live]
    stripe get "/v2/iam/activity_logs?page=<page>" -v 2026-11-18.preview [--live]

Events come newest first. Pages are read until one holds an event older than the
window, or Stripe says there are no more. The activity log is a public preview: its
requests carry the preview's Stripe-Version, which `stripe get` sends with -v, and each
page names the next in next_page_url. The CLI refuses -d for a /v2 path ("v2 API takes a
single 'data' param"), so the next page is asked by that path, its page value
percent-encoded. Its entries can come oldest first, so no order is assumed: pages are
read to the last (or MAX_PAGES, which makes the read partial), keeping the entries inside
the window, and the read stops early only when a whole page is older than the window and
newest first is proven: two or more distinct times so far, each entry no newer than the one
before. A page token keeps a literal + (it is read with unquote, not as a form). The CLI can print a line that is not JSON before or
after a page (a notice, a tag): the JSON object is taken from the output (base.document()) and
saved without those lines. Use a restricted key with only "Events: Read" (and "Activity
logs: Read" for the activity log), in the STRIPE_API_KEY variable the CLI reads; this
script never sees it.
"""
from urllib.parse import quote, unquote, urlsplit

from lib import redact
from lib.collectors.base import (CollectError, Output, RateLimited, checked, checked_path, document, run_command,
                                 summary, version)
from lib.timeparse import parse_time

NAME = "stripe"
LABEL = "Stripe"
FLAG = "--stripe, --stripe-activity"
CLI = "stripe"
MIN_VERSION = (1, 0, 0)
INSTALL = "https://docs.stripe.com/stripe-cli"
LOGIN = "stripe login"
MAX_PAGES = 1000
EVENT = r"^evt_[A-Za-z0-9]{1,255}$"
SOURCE = "stripe-events"
ACTIVITY_SOURCE = "stripe-activity"
ACTIVITY_PATH = "/v2/iam/activity_logs"
PREVIEW_VERSION = "2026-11-18.preview"
ACTIVITY_LIMIT = 20
PAGE = r"^[A-Za-z0-9._~+/=-]{1,512}$"
PAGE_PATH = r"^/v2/iam/activity_logs\?page=(?:[A-Za-z0-9._~-]|%[0-9A-F]{2}){1,1536}$"


def add_arguments(parser):
    parser.add_argument("--stripe", action="store_true", help="read Stripe events (30 days are kept)")
    parser.add_argument("--stripe-activity", action="store_true",
                        help="read Stripe's activity log (a preview API; 6 months are kept)")
    parser.add_argument("--stripe-live", action="store_true", help="read live mode events instead of the sandbox")


def wanted(args):
    return bool(getattr(args, "stripe", False)) or bool(getattr(args, "stripe_activity", False))


def command(cursor=None, live=False):
    argv = ["stripe", "get", "/v1/events", "-l", "100"]
    if cursor:
        argv += ["-a", checked(cursor, EVENT, "The Stripe event id")]
    if live:
        argv.append("--live")
    return argv


def activity_command(page=None, live=False):
    """Page 1 asks for ACTIVITY_LIMIT entries; a later page is asked by the path its next_page_url gives, since the
    CLI refuses -d for a /v2 path."""
    if page:
        path = "%s?page=%s" % (ACTIVITY_PATH, quote(checked(page, PAGE, "The Stripe page value"), safe=""))
        argv = ["stripe", "get", checked_path(path, PAGE_PATH, "The Stripe page"), "-v", PREVIEW_VERSION]
    else:
        argv = ["stripe", "get", ACTIVITY_PATH, "-v", PREVIEW_VERSION, "-l", str(ACTIVITY_LIMIT)]
    if live:
        argv.append("--live")
    return argv


def plan(args, start, end):
    lines = [" ".join([CLI, "--version"])]
    if getattr(args, "stripe", False):
        lines += [" ".join(command(None, args.stripe_live)),
                  "  ... then -a <last event id> for each older page, until the window starts"]
    if getattr(args, "stripe_activity", False):
        lines += [" ".join(activity_command(None, args.stripe_live)),
                  "  ... then stripe get \"%s?page=<next page>\" -v %s for each page next_page_url names, to the "
                  "last (at most %d pages)" % (ACTIVITY_PATH, PREVIEW_VERSION, MAX_PAGES)]
    return lines


def _problem(data, what="events"):
    """Why a reply is not a page of events (or what), or None. The CLI can print an API error and still exit 0."""
    if isinstance(data, dict) and isinstance(data.get("error"), dict):
        error = data["error"]
        return "stripe failed: %s" % redact.redact_text(str(error.get("message") or error.get("type") or "error"))
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        return "stripe returned something that is not a list of %s" % what
    return None


def collect(runner, args, start, end, out_root, sleep, recorder=None):
    cli = version(runner, CLI, MIN_VERSION, INSTALL)
    parts = []
    if getattr(args, "stripe", False):
        parts.append((SOURCE, _events))
    if getattr(args, "stripe_activity", False):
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


def _events(runner, args, start, end, out_root, sleep, recorder, cli):
    output = Output(out_root, SOURCE, getattr(args, "stamp", ""))
    commands, rows, first, last = [], 0, None, None
    partial, reason, cursor = False, "", None
    for page in range(1, MAX_PAGES + 1):
        argv = command(cursor, args.stripe_live)
        commands.append(argv)
        try:
            text = run_command(runner, argv, CLI, LOGIN, sleep, recorder, "stripe get /v1/events page %d" % page)
        except RateLimited as exc:
            partial, reason = True, "%s at page %d" % (exc, page)
            break
        except CollectError as exc:
            if page == 1:
                raise
            partial, reason = True, "stopped at page %d: %s" % (page, exc)
            break
        found = document(text)
        if found is None:
            raise CollectError("stripe returned something that is not JSON on page %d" % page)
        data = found[0]
        problem = _problem(data)
        if problem and page == 1:
            raise CollectError(problem)
        if problem:
            partial, reason = True, "stopped at page %d: %s" % (page, problem)
            break
        events = data["data"]
        older, before = False, rows
        for event in events:
            created = event.get("created") if isinstance(event, dict) else None
            if not isinstance(created, int):
                continue
            if created < start:
                older = True
            elif created <= end:
                rows += 1
                first = created if first is None else min(first, created)
                last = created if last is None else max(last, created)
        output.write("page-%04d.json" % page, text[found[1]:found[2]], rows - before)
        if older or not data.get("has_more") or not events:
            break
        cursor = events[-1].get("id")
        if not isinstance(cursor, str):
            partial, reason = True, "page %d ended without an event id" % page
            break
    else:
        partial, reason = True, "stopped after %d pages" % MAX_PAGES
    return [summary(SOURCE, cli, commands, start, end, first, last, rows, len(commands), output.files, partial,
                    reason, ["Stripe keeps events for 30 days."])]


def next_page(data):
    """The page value of a v2 list's next_page_url, '' when there is no next page, or None when it cannot be read."""
    url = data.get("next_page_url")
    if not url:
        return ""
    if not isinstance(url, str):
        return None
    for part in urlsplit(url).query.split("&"):
        name, equals, value = part.partition("=")
        if name == "page" and equals:
            return unquote(value) or None    # unquote, not a form's unquote_plus: a + in the token stays a +
    return None


def _activity(runner, args, start, end, out_root, sleep, recorder, cli):
    output = Output(out_root, ACTIVITY_SOURCE, getattr(args, "stamp", ""))
    commands, rows, first, last = [], 0, None, None
    partial, reason, page_value, previous, newest_first, fell = False, "", None, None, True, False
    for page in range(1, MAX_PAGES + 1):
        try:
            argv = activity_command(page_value, args.stripe_live)
        except CollectError as exc:
            partial, reason = True, "stopped at page %d: %s" % (page, exc)
            break
        commands.append(argv)
        try:
            text = run_command(runner, argv, CLI, LOGIN, sleep, recorder, "stripe get %s page %d" % (
                ACTIVITY_PATH, page))
        except RateLimited as exc:
            partial, reason = True, "%s at page %d" % (exc, page)
            break
        except CollectError as exc:
            if page == 1:
                raise
            partial, reason = True, "stopped at page %d: %s" % (page, exc)
            break
        found = document(text)
        data = found[0] if found is not None else None
        problem = _problem(data, "activity log entries") if found is not None else (
            "stripe returned something that is not JSON")
        if problem and page == 1:
            raise CollectError(problem)
        if problem:
            partial, reason = True, "stopped at page %d: %s" % (page, problem)
            break
        older, before = 0, rows
        for entry in data["data"]:
            created = parse_time(entry.get("created")) if isinstance(entry, dict) else None
            if created is None:
                continue
            newest_first = newest_first and (previous is None or created <= previous)
            fell = fell or (previous is not None and created < previous)
            previous = created
            if created < start:
                older += 1
            elif created <= end:
                rows += 1
                first = created if first is None else min(first, created)
                last = created if last is None else max(last, created)
        output.write("page-%04d.json" % page, text[found[1]:found[2]], rows - before)
        page_value = next_page(data)
        if not data["data"] or page_value == "":
            break
        if page_value is None:
            partial, reason = True, "page %d gave a next page this cannot read" % page
            break
        if fell and newest_first and older == len(data["data"]):
            break   # newest first, proven by times that fell, and this page is older than the window: so are the rest
    else:
        partial, reason = True, "stopped after %d pages" % MAX_PAGES
    return [summary(ACTIVITY_SOURCE, cli, commands, start, end, first, last, rows, len(commands), output.files,
                    partial, reason, ["Stripe keeps the activity log for 6 months, and an entry can take 10 minutes "
                                      "or more to appear. It is a public preview (Stripe-Version %s)." %
                                      PREVIEW_VERSION])]
