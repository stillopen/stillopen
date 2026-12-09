"""Read-only HTTP for the live probes, with the rules enforced here, not just documented:
- only GET, HEAD and OPTIONS are ever sent, and redirects are never followed;
- a request budget, shared by every host one run talks to;
- one request a second unless the target is this machine (at most MAX_RATE when asked);
- any 5xx answer stops the probe that got it;
- test accounts come from environment variables only; requests name the account ("as
  the free account"), and no token or cookie is ever recorded or written. A value that is
  not one line of header text, or two accounts with the same session, are refused before
  anything is sent;
- one deadline bounds a whole request, so a target that answers a byte at a time cannot
  hold the scan;
- any failure stops the probe with the kind of error only, never its message, which can
  hold what was sent;
- a path that matches a route the scan has not shown to only read (its code changes data on a GET,
  or could not be followed to the end) is never sent, by any probe (Client.refuse): it is compared
  percent-decoded, as written and case-folded, with and without a trailing slash (fits), except a
  GET of a path as it is sent that a route answering first matches (stage 5e, decision 2: the
  refused route's winners). The client raises Refused, which is no
  ProbeStop: a probe that walks routes skips that route, lists it as not asked with the client's
  reason and goes on, and a probe that needed that one path says it could not check, and why.
Every request is recorded as a timestamped activity event, including one that failed.
"""
import http.client
import json
import os
import re
import socket
import ssl
import threading
import time
from urllib.parse import quote, unquote, urlsplit

from lib import activity

ALLOWED_METHODS = ("GET", "HEAD", "OPTIONS")
DEFAULT_BUDGET = 200
SCAN_BUDGET = 600
MAX_BODY = 2 * 1024 * 1024
MAX_RATE = 10.0
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
USER_AGENT = "stillopen-probe/0.1 (read-only)"
ACCOUNTS = ("free", "paid", "second")
DEADLINE = 30.0      # seconds for a whole request, headers and body
PATH_SAFE = "/?&=%:@!$'()*+,;~"
NOT_ASKED = "not asked: its code changes data on a GET"
_HEADER_TEXT = re.compile(r"^[\x20-\x7e\xa0-\xff]+$")


class ProbeStop(Exception):
    """The probe must stop: budget reached, a 5xx answer, or the target is unreachable."""


class Refused(Exception):
    """The path belongs to a route the scan has not shown to only read, or fits its pattern, so it is never asked. It
    is no ProbeStop: a probe that walks routes skips the route and goes on (stage 5e, decision 1)."""


class Budget:
    """Requests one run may still send, shared by every client of the run."""

    def __init__(self, limit):
        self.limit = limit
        self.used = 0

    def take(self):
        if self.used >= self.limit:
            raise ProbeStop("the request budget of %d was reached" % self.limit)
        self.used += 1


class Account:
    """Who a request is sent as. Its headers live in memory only."""

    def __init__(self, name, headers=None, phrase=None):
        self.name = name
        self._headers = dict(headers or {})
        self.phrase = phrase        # how requests sent as it are described, when not "as the <name> account"

    @property
    def headers(self):
        return dict(self._headers)

    def __repr__(self):
        return "<account %s>" % self.name


NOBODY = Account("nobody")


def accounts_from_env(env=None):
    """{name: Account} for the test accounts the environment holds: STILLOPEN_<NAME>_TOKEN (sent as a
    bearer token) or STILLOPEN_<NAME>_COOKIE (sent as the Cookie header), for free, paid and second.
    Raises ValueError, naming the variable but never its value, for a value that is not one line
    of header text, or for two accounts with the same session."""
    env = os.environ if env is None else env
    found, seen = {}, {}
    for name in ACCOUNTS:
        for kind, header, prefix in (("TOKEN", "Authorization", "Bearer "), ("COOKIE", "Cookie", "")):
            variable = "STILLOPEN_%s_%s" % (name.upper(), kind)
            value = (env.get(variable) or "").strip()
            if not value:
                continue
            if not _HEADER_TEXT.match(value):
                raise ValueError("%s holds a line break or a character a header cannot carry: set it to the "
                                 "value on one line" % variable)
            if value in seen:
                raise ValueError("%s and %s hold the same session: each test account needs its own"
                                 % (seen[value], variable))
            seen[value] = variable
            found[name] = Account(name, {header: prefix + value})
            break
    return found


def describe(account):
    if account is None or account is NOBODY:
        return "signed out"
    return account.phrase or "as the %s account" % account.name


def refused_reason(method, path, label, note):
    """Why a request is never sent: "GET /x not asked: <note>" for the refused route's own path, and "GET /x not asked:
    its path fits GET /[id], whose code ..." for another path its pattern fits."""
    shown = path.split("?")[0]
    own = label.split(" ", 1)[1] if " " in label else label
    if shown != own and note.startswith("not asked: its "):
        return "%s %s not asked: its path fits %s, whose %s" % (method, shown, label, note[len("not asked: its "):])
    return "%s %s %s" % (method, shown, note)


class Response:
    def __init__(self, method, path, url, status, headers, body, event, account):
        self.method, self.path, self.url = method, path, url
        self.status, self.headers, self.body = status, headers, body
        self.event, self.account = event, account

    def text(self):
        return self.body.decode("utf-8", errors="replace")

    def json(self):
        """The parsed body, or None when it is not JSON."""
        text = self.text().lstrip()
        if not text[:1] in ("{", "["):
            return None
        try:
            return json.loads(text)
        except (ValueError, RecursionError):
            return None


def _forms(path):
    """The spellings a refused route's pattern is compared with: the path without its query, percent-decoded, as
    written and case-folded, each with and without its trailing slashes and a final line break (which a framework's
    `$` lets through)."""
    raw = unquote(path.split("?", 1)[0].split("#", 1)[0])
    found = set()
    for text in (raw, raw.casefold()):
        for form in (text, text[:-1] if text.endswith("\n") else text):
            found.update((form, form.rstrip("/") or "/"))
    return found


def fits(compiled, path):
    """True when a refused route's pattern fits a request path, in any of its spellings (_forms)."""
    return any(compiled.fullmatch(form) for form in _forms(path))


def _cut(conn, flag):
    """The deadline passed: close the connection under the request, so a slow answer ends."""
    flag.append(True)
    sock = conn.sock
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class Client:
    def __init__(self, base_url, budget=DEFAULT_BUDGET, timeout=10.0, recorder=None, rate=1.0, check_id=None,
                 deadline=DEADLINE):
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("the base URL must look like https://host")
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = parts.port
        self.prefix = parts.path.rstrip("/")
        host = "[%s]" % self.host if ":" in self.host else self.host
        # Any user name or password in the URL is left out: it is never sent, and never written down.
        self.base = "%s://%s%s%s" % (parts.scheme, host, ":%d" % self.port if self.port else "", self.prefix)
        self.deadline = deadline
        self.budget = budget if isinstance(budget, Budget) else Budget(budget)
        self.timeout = timeout
        rate = min(MAX_RATE, max(0.1, float(rate)))
        self.interval = 0.0 if self.host in LOCAL_HOSTS else 1.0 / rate
        self.recorder = recorder or activity.Recorder("probe")
        self.check_id = check_id
        self.sent = []
        self.refused = []       # (pattern, label, note, methods, winners) of the routes never asked, why, by which
        #                         methods, and the exact patterns of the routes that answer first where both fit
        self._last = None

    def refuse(self, routes):
        """Never send a request to these routes: [(pattern, label)], [(pattern, label, note)], [(pattern, label, note,
        methods)] or [(pattern, label, note, methods, winners)] (lib.scan_routes.pattern), note saying why ("not asked:
        ..."), methods the requests refused (every method the probes send when not given), winners the exact patterns of
        the routes that answer first where both fit (lib.scan_routes.shadow): a GET of a path as it is sent that one
        of them matches is asked."""
        self.refused.extend((item[0], item[1], item[2] if len(item) > 2 else NOT_ASKED,
                             tuple(item[3]) if len(item) > 3 else ALLOWED_METHODS,
                             tuple(item[4]) if len(item) > 4 else ()) for item in routes)

    def refusal(self, path, method="GET"):
        """The label of the route a request (its method and path) belongs to when it must not be asked, else None."""
        found = self._refused(path, method)
        return found[0] if found else None

    def _refused(self, path, method="GET"):
        forms = _forms(path)
        plain = path.split("?", 1)[0].split("#", 1)[0]
        as_sent = method == "GET" and "%" not in plain and quote(plain, safe=PATH_SAFE) == plain
        for compiled, label, note, methods, winners in self.refused:
            if method in methods and any(compiled.fullmatch(form) for form in forms):
                if as_sent and any(winner.fullmatch(plain) for winner in winners):
                    continue        # a route that answers first matches the path as it is sent: it answers
                return label, note
        return None

    def fetch(self, method, path, account=None, headers=None, check_id=None, label=None):
        """Send one request; the answer as a Response. Raises ProbeStop. The activity log names the path without its
        query, or `label` when given (P-08 names the DNS question it asked)."""
        if method not in ALLOWED_METHODS:
            raise ValueError("probes never send %s" % method)
        refused = self._refused(path, method)
        if refused is not None:
            raise Refused(refused_reason(method, path, *refused))
        path = quote(path, safe=PATH_SAFE)
        self.budget.take()
        if self._last is not None:
            wait = self.interval - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
        if self.scheme == "https":
            conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout,
                                               context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        sent_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        sent_headers.update(headers or {})
        sent_headers.update(account.headers if account is not None else {})
        started = time.monotonic()
        cut, failure = [], None
        timer = threading.Timer(self.deadline, _cut, args=(conn, cut))
        timer.daemon = True
        try:
            timer.start()
            conn.request(method, self.prefix + path, headers=sent_headers)
            answer = conn.getresponse()
            body = answer.read(MAX_BODY) if method != "HEAD" else b""
            status = answer.status
            got = {}
            for name, value in answer.getheaders():
                name = name.lower()
                got[name] = got[name] + ", " + value if name in got else value
        except OSError as exc:
            failure = "the target could not be reached (%s)" % type(exc).__name__
        except http.client.HTTPException as exc:
            failure = "the target answered with a broken response (%s)" % type(exc).__name__
        except Exception as exc:  # noqa: BLE001 - only the kind is told: a message can hold a header that was sent
            failure = "the request could not be sent (%s)" % type(exc).__name__
        finally:
            timer.cancel()
            conn.close()
            self._last = time.monotonic()
        if cut:
            failure = "the target took more than %d seconds to answer" % self.deadline
        who = "" if account is None else " " + describe(account)
        shown = label or path.split("?")[0]
        if failure is not None:
            self.recorder.add("probe", "probe.request",
                              "%s %s%s failed: %s" % (method, shown, who, failure),
                              check_id=check_id or self.check_id, duration_ms=round((self._last - started) * 1000),
                              url=self.base + path)
            raise ProbeStop(failure)
        event = self.recorder.add("probe", "probe.request", "%s %s%s answered %d" % (
            method, shown, who, status), check_id=check_id or self.check_id, status=status,
            duration_ms=round((self._last - started) * 1000), url=self.base + path)
        self.sent.append((method, path, status))
        if status >= 500:
            raise ProbeStop("the target answered %d, so the probe stopped" % status)
        return Response(method, path, self.base + path, status, got, body, event, account)

    def request(self, method, path):
        """(status, headers, event id): the form P-01 reads."""
        answer = self.fetch(method, path)
        return answer.status, answer.headers, answer.event
