"""A stand-in for the vendor CLIs: records every argv and answers from a handler."""
import json
from urllib.parse import parse_qs

from lib.collectors.base import ESCAPED_VALUE, SAFE_VALUE

REF = "abcdefghijklmnopqrst"


class FakeRunner:
    def __init__(self, handler, installed=True):
        self.handler = handler
        self.installed = installed
        self.calls = []

    def which(self, name):
        return name if self.installed else None

    def run(self, argv, timeout=600):
        if not self.installed:
            raise FileNotFoundError(argv[0])
        self.calls.append(list(argv))
        return self.handler(list(argv))

    def unsafe_values(self, escaped=False):
        """Every argv value that a shell or .cmd shim could treat specially (should be none). With escaped, an API path
        with a query and percent escapes (ESCAPED_VALUE) passes too: the runner keeps those from batch files."""
        allowed = ESCAPED_VALUE if escaped else SAFE_VALUE
        return [value for call in self.calls for value in call if not allowed.fullmatch(value)]


def flag(argv, name):
    for index, value in enumerate(argv):
        if value == name:
            return argv[index + 1]
        if value.startswith(name + "="):
            return value.split("=", 1)[1]
    return None


def supabase_handler(rows_for, version="3.2.1", fail=None):
    """rows_for(service, start, end) -> number of rows; fail(argv) -> (code, out, err) or None."""
    from lib.collectors.base import epoch_of

    def handle(argv):
        if argv[1] == "--version":
            return 0, version + "\n", ""
        if fail:
            answer = fail(argv)
            if answer:
                return answer
        start, end = epoch_of(flag(argv, "--from")), epoch_of(flag(argv, "--to"))
        service = flag(argv, "--service")
        count = min(1000, rows_for(service, start, end))
        lines = [json.dumps({"type": "log-marker", "data": {}})]
        for n in range(count):
            when = start + (end - start) * n // max(count, 1)
            lines.append(json.dumps({"type": "log-entry", "data": {
                "timestamp": when * 1000000, "id": "%s-%d-%d-%d" % (service, start, end, n), "event_message": "{}"}}))
        return 0, "\n".join(lines) + "\n", ""
    return handle


# What `vercel logs` refuses beside --next (CLI 68.6.0): the cursor keeps the original target, filter and window.
VERCEL_CURSOR_CONFLICTS = ("--project", "--deployment", "--environment", "--query", "--since", "--until")


def vercel_handler(pages, version="Vercel CLI 64.2.0", fail=None):
    """pages: a list of lists of epoch times; --next c<N> asks for page N (1-based). As the CLI does, a flag the cursor
    keeps is refused beside --next, and so is --scope (these cursors name no team, so any team differs)."""
    def handle(argv):
        if argv[1] == "--version":
            return 0, version + "\n", ""
        if fail:
            answer = fail(argv)
            if answer:
                return answer
        cursor = flag(argv, "--next")
        if cursor:
            for name in VERCEL_CURSOR_CONFLICTS:
                if flag(argv, name) is not None:
                    return 1, "", ("Error: %s can't be combined with --next. The cursor keeps the original target, "
                                   "filter, and time window.\n" % name)
            if flag(argv, "--scope") is not None:
                return 1, "", ("Error: The --next cursor belongs to a different team than --scope. Remove --scope to "
                               "use the team in the cursor.\n")
        index = int(cursor[1:]) if cursor else 0
        lines = [json.dumps({"type": "request", "data": {"timestamp": when * 1000, "requestMethod": "GET",
                                                          "requestPath": "/", "httpStatus": 200}})
                 for when in pages[index]]
        lines.append(json.dumps({"type": "log", "data": {"message": "ignored"}}))
        more = index + 1 < len(pages)
        lines.append(json.dumps({"type": "summary", "recordsReturned": len(pages[index]),
                                 "pagination": {"hasMore": more, "next": "c%d" % (index + 1) if more else None}}))
        return 0, "\n".join(lines) + "\n", ""
    return handle


def stripe_handler(created, version="stripe version 1.21.0", fail=None):
    """created: epoch times of every event, newest first. Pages of 100, -a <id> starts after that id."""
    ids = ["evt_%04d" % n for n in range(len(created))]

    def handle(argv):
        if argv[1] == "--version":
            return 0, version + "\n", ""
        if fail:
            answer = fail(argv)
            if answer:
                return answer
        after = flag(argv, "-a")
        start = ids.index(after) + 1 if after else 0
        chunk = list(range(start, min(start + 100, len(ids))))
        body = {"object": "list", "url": "/v1/events", "has_more": chunk[-1] + 1 < len(ids) if chunk else False,
                "data": [{"id": ids[n], "object": "event", "type": "charge.succeeded", "created": created[n],
                          "data": {"object": {"id": "ch_%d" % n}}} for n in chunk]}
        return 0, json.dumps(body, indent=2), ""
    return handle


def vercel_activity_handler(pages, version="Vercel CLI 64.7.1", fail=None, cursor_in="pagination"):
    """pages: lists of epoch times, newest first; --next n<N> asks for page N (0-based). cursor_in says where the
    next page's cursor is: "pagination" (pagination.next), "next", "stderr" (the CLI's hint) or None (nowhere)."""
    def handle(argv):
        if argv[1] == "--version":
            return 0, version + "\n", ""
        if fail:
            answer = fail(argv)
            if answer:
                return answer
        cursor = flag(argv, "--next")
        index = int(cursor[1:]) if cursor else 0
        events = [{"id": "uev_%d_%d" % (index, n), "type": "env-variable-read:cli:env:pull", "createdAt": when * 1000,
                   "text": "dev-2 pulled environment variables for acme-web", "principalId": "usr_7",
                   "principal": {"type": "user", "username": "dev-2"}} for n, when in enumerate(pages[index])]
        body = {"events": events, "scope": {"teamSlug": "acme"}}
        more = "n%d" % (index + 1) if index + 1 < len(pages) else None
        err = ""
        if more and cursor_in == "pagination":
            body["pagination"] = {"next": more}
        elif more and cursor_in == "next":
            body["next"] = more
        elif more and cursor_in == "stderr":
            err = "> Next page: vercel activity --all --next %s\n" % more
        return 0, json.dumps(body), err
    return handle


def stripe_activity_handler(created, version="stripe version 1.21.0", fail=None, per_page=20):
    """created: ISO times of every entry, in the order Stripe gives them. The path
    /v2/iam/activity_logs?page=p<N> asks for the page starting at entry N; -d is refused, as the live CLI refuses it
    for a /v2 path."""
    def handle(argv):
        if argv[1] == "--version":
            return 0, version + "\n", ""
        if fail:
            answer = fail(argv)
            if answer:
                return answer
        if "-d" in argv:
            return 1, "", "v2 API takes a single 'data' param containing a full JSON string\n"
        page = parse_qs(argv[2].partition("?")[2]).get("page", [None])[0]
        start = int(page[1:]) if page else 0
        chunk = list(range(start, min(start + per_page, len(created))))
        after = start + per_page
        body = {"data": [{"id": "accact_%04d" % n, "object": "v2.iam.activity_log", "type": "api_key_viewed",
                          "created": created[n], "livemode": True, "context": "acct_1",
                          "actor": {"type": "user", "user": {"email": "ops@acme.example"}}} for n in chunk],
                "next_page_url": "/v2/iam/activity_logs?limit=20&page=p%d" % after if after < len(created) else None,
                "previous_page_url": None}
        return 0, json.dumps(body, indent=2), ""
    return handle


def github_handler(replies, version="gh version 2.63.0 (2026-11-20)"):
    """replies: {endpoint after repos/<owner>/<repo>/, with ?page=<n> for pages after the first: JSON value, or a
    (code, out, err) answer}. An endpoint with no reply answers as GitHub does for a missing one (HTTP 404)."""
    def handle(argv):
        if argv[1] == "--version":
            return 0, version + "\n", ""
        assert argv[1:4] == ["api", "--method", "GET"], argv
        endpoint = argv[4].split("/", 3)[3]
        params = [argv[i + 1] for i, value in enumerate(argv) if value == "-f"]
        page = next((p.split("=", 1)[1] for p in params if p.startswith("page=")), "1")
        key = endpoint if page == "1" else "%s?page=%s" % (endpoint, page)
        if key not in replies:
            return 1, json.dumps({"message": "Not Found", "status": "404"}), "gh: Not Found (HTTP 404)\n"
        answer = replies[key]
        if isinstance(answer, tuple):
            return answer
        return 0, json.dumps(answer), ""
    return handle


def dispatch(**handlers):
    """One runner for several CLIs: dispatch(supabase=h1, vercel=h2, stripe=h3)."""
    return lambda argv: handlers[argv[0]](argv)
