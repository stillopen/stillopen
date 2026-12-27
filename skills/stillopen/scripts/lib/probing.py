"""Read-only HTTP for the live probes, with the rules enforced here, not just documented:
- only GET, HEAD and OPTIONS are ever sent, and redirects are never followed;
- a request budget, shared by every host one run talks to;
- one request a second unless the target is this machine (at most MAX_RATE when asked);
- any 5xx answer stops the probe that got it;
- test accounts come from environment variables only; requests name the account ("as
  the free account"), and no token or cookie is ever recorded or written. A value that is
  not one line of header text, or two accounts with the same session, are refused before
  anything is sent;
- one deadline bounds a whole request, connecting included, so a target that answers a byte at a
  time cannot hold the scan;
- a test account's session goes over https only, except to this machine;
- a host's addresses are looked up once per run (the budget keeps them): every later request to it
  goes to one of those addresses, so a DNS answer that changes during the scan cannot send a
  request, or a test account's session, somewhere else;
- any failure stops the probe with the kind of error only, never its message, which can
  hold what was sent;
- a probe can never name the host or the method another way: a Host, Content-Length,
  Transfer-Encoding or method-override header is a programming error, and a path that does not
  start with one "/" (an absolute address, //host) or whose query names _method is refused;
- a path that matches a route the scan has not shown to only read (its code changes data on a GET,
  or could not be followed to the end) is never sent, by any probe (Client.refuse): it is compared
  as it is sent (percent-encoded, "#" included), percent-decoded once and twice, and decoded except
  for its encoded slashes, each as written and tidied (a backslash as a slash, ";parameters"
  dropped, runs of slashes as one, "." and ".." resolved), as written and case-folded, with and
  without a trailing slash (fits), under the base URL's path and without it, except a GET of a path
  as it is sent, already tidy, that a route answering first matches (stage 5e, decision 2: the
  refused route's winners). The client raises Refused, which is no
  ProbeStop: a probe that walks routes skips that route, lists it as not asked with the client's
  reason and goes on, and a probe that needed that one path says it could not check, and why.
Every request is recorded as a timestamped activity event, including one that failed.
"""
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import unicodedata
from urllib.parse import quote, unquote, urlsplit

from lib import activity


def error_kind(exc):
    """The name an error is reported by. Python 3.9's socket.timeout is its own class, named "timeout"; from 3.10 it
    is TimeoutError, so a timeout is named TimeoutError on every version."""
    return "TimeoutError" if isinstance(exc, socket.timeout) else type(exc).__name__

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
# Headers that would name another host, give the request a body or turn a GET into another method.
FORBIDDEN_HEADERS = frozenset(("host", "content-length", "transfer-encoding", "x-http-method-override",
                               "x-http-method", "x-method-override"))
METHOD_PARAMETERS = frozenset(("_method",))
_ENCODED_SLASH = re.compile(r"%(?:2[fF]|5[cC])")
MAX_ADDRESSES = 8       # addresses of one host tried in turn, within the deadline


class ProbeStop(Exception):
    """The probe must stop: budget reached, a 5xx answer, or the target is unreachable."""


class Refused(Exception):
    """The path belongs to a route the scan has not shown to only read, or fits its pattern, so it is never asked. It
    is no ProbeStop: a probe that walks routes skips the route and goes on (stage 5e, decision 1)."""


class Budget:
    """Requests one run may still send, shared by every client of the run, with the addresses each host was found at
    (`pinned`, {(host, port): [getaddrinfo entries]}), looked up once per run."""

    def __init__(self, limit):
        self.limit = limit
        self.used = 0
        self.pinned = {}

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


_HOST_NAME = re.compile(r"[a-z0-9_](?:[a-z0-9_.-]{0,252})")


def host_name(host):
    """True for a host the user can confirm as it is reached: an ASCII name (one in another script in its xn-- form,
    since the system's lookup maps look-alikes such as fullwidth letters onto ASCII ones) or an IP address."""
    host = (host or "").lower()
    if _HOST_NAME.fullmatch(host):
        return True
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    return host.isascii()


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


def wire(path):
    """A path as the client sends it: percent-encoded where it must be ("#" and spaces included), what is already
    encoded kept."""
    return quote(path, safe=PATH_SAFE)


def tidy(path):
    """A path as a server or a proxy that tidies it reads it: a backslash as a slash, each segment's ;parameters
    dropped, runs of slashes as one, and "." and ".." segments resolved."""
    out = []
    for segment in path.replace("\\", "/").split("/"):
        segment = segment.split(";", 1)[0]
        if segment in ("", "."):
            continue
        if segment == "..":
            if out:
                out.pop()
            continue
        out.append(segment)
    return "/" + "/".join(out)


def _decodings(path):
    """The ways a server may read a path's percent escapes: as sent, decoded once, decoded twice, and decoded but for
    its encoded slashes (a router that splits at "/" first); a decoded one also cut at its first "#" or "?", as a
    proxy that decodes a path and passes it on may have it read."""
    once = unquote(path)
    kept = "%2F".join(unquote(piece) for piece in _ENCODED_SLASH.split(path))
    found = {path}
    for text in (once, unquote(once), kept):
        found.update((text, text.split("#", 1)[0], text.split("?", 1)[0]))
    return found


def _forms(path):
    """The spellings a refused route's pattern is compared with: the path as it is sent, without its query, each way a
    server may decode it (_decodings), as written and tidied (tidy, also after Unicode's compatibility mapping, which
    reads a fullwidth solidus as "/"), as written and case-folded, each with and without its trailing slashes and a
    final line break (which a framework's `$` lets through)."""
    target = wire(path).split("?", 1)[0]
    found = set()
    for decoded in _decodings(target):
        for tidied in {decoded, tidy(decoded), tidy(unicodedata.normalize("NFKC", decoded))}:
            for text in (tidied, tidied.casefold()):
                for form in (text, text[:-1] if text.endswith("\n") else text):
                    found.update((form, form.rstrip("/") or "/"))
    return found


def fits(compiled, path):
    """True when a refused route's pattern fits a request path, in any of its spellings (_forms)."""
    return any(compiled.fullmatch(form) for form in _forms(path))


def _cut(conn, flag):
    """The deadline passed: close the connection under the request, so a slow answer ends."""
    shut(conn.sock, flag)


def connect_within(addresses, timeout, end, source_address=None):
    """A socket connected to the first of these getaddrinfo entries that answers, each given what is left until `end`
    (a time.monotonic() value), at most `timeout`; the socket keeps `timeout` for what follows. OSError when none
    answers in time."""
    last = None
    for family, kind, proto, _name, where in addresses[:MAX_ADDRESSES]:
        left = end - time.monotonic()
        if left <= 0:
            raise socket.timeout("the deadline passed while connecting")
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(min(timeout, left))
            if source_address:
                sock.bind(source_address)
            sock.connect(where)
            sock.settimeout(timeout)
            return sock
        except OSError as exc:
            last = exc
            sock.close()
    raise last if last is not None else OSError("no address to connect to")


def shut(sock, flag=None):
    """Close the connection under a socket another thread is reading, so its read ends (a deadline passed)."""
    if flag is not None:
        flag.append(True)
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
        if not host_name(parts.hostname):
            raise ValueError("the host of %s://... must be written in ASCII letters, digits, dots and dashes (a name "
                             "in another script in its xn-- form) or as an IP address" % parts.scheme)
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
        sent = wire(path)
        forms = _forms(sent)
        if self.prefix:
            forms |= _forms(self.prefix + sent)     # the whole path the target reads, under the base URL's path
        plain = sent.split("?", 1)[0]
        as_sent = method == "GET" and "%" not in plain and wire(plain) == plain and tidy(plain) == plain
        for compiled, label, note, methods, winners in self.refused:
            if method in methods and any(compiled.fullmatch(form) for form in forms):
                if as_sent and any(winner.fullmatch(plain) for winner in winners):
                    continue        # a route that answers first matches the path as it is sent: it answers
                return label, note
        return None

    def _unsendable(self, method, path):
        """Why a request is never sent whatever the routes, or None: its target does not start with one "/" (an
        absolute address or //host, which a server can read as another host), or its query names _method (which some
        frameworks read as the request's method)."""
        sent = wire(path)
        target, _mark, query = (self.prefix + sent).partition("?")
        shown = sent.split("?")[0]
        if not target.startswith("/") or target.startswith("//"):
            return "%s %s not asked: a path the client sends starts with one /" % (method, shown)
        names = {unquote(unquote(pair.split("=", 1)[0])).strip().lower() for pair in re.split(r"[&;]", query)}
        if names & METHOD_PARAMETERS:
            return "%s %s not asked: its query names the request's method" % (method, shown)
        return None

    def _addresses(self, port):
        """The host's addresses, looked up once per run (Budget.pinned), at most MAX_ADDRESSES."""
        key = (self.host, port)
        if key not in self.budget.pinned:
            found = socket.getaddrinfo(self.host, port, 0, socket.SOCK_STREAM)
            self.budget.pinned[key] = found[:MAX_ADDRESSES]
        return self.budget.pinned[key]

    def _connector(self, end):
        """http.client's connect, to the host's pinned addresses only and within the request's deadline (`end`, a
        time.monotonic() value): each address gets what is left of it, at most the client's timeout."""
        def connect(address, timeout=None, source_address=None):
            return connect_within(self._addresses(address[1]), self.timeout, end, source_address)
        return connect


    def fetch(self, method, path, account=None, headers=None, check_id=None, label=None):
        """Send one request; the answer as a Response. Raises ProbeStop. The activity log names the path without its
        query, or `label` when given (P-08 names the DNS question it asked)."""
        if method not in ALLOWED_METHODS:
            raise ValueError("probes never send %s" % method)
        named = sorted(str(name) for name in headers or {} if str(name).strip().lower() in FORBIDDEN_HEADERS)
        if named:
            raise ValueError("probes never send a %s header" % ", ".join(named))
        unsent = self._unsendable(method, path)
        if unsent is not None:
            raise Refused(unsent)
        refused = self._refused(path, method)
        if refused is not None:
            raise Refused(refused_reason(method, path, *refused))
        if self.scheme != "https" and self.host not in LOCAL_HOSTS and account is not None and account.headers:
            raise ValueError("a test account's session is never sent over plain http to another machine")
        path = wire(path)
        self.budget.take()
        if self._last is not None:
            wait = self.interval - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
        # The port is always given: without one, http.client reads an IPv6 address's last group as a port
        # (2001:db8::1:5 would be 2001:db8::1, port 5), another address than the one confirmed.
        port = self.port or (443 if self.scheme == "https" else 80)
        if self.scheme == "https":
            conn = http.client.HTTPSConnection(self.host, port, timeout=self.timeout,
                                               context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(self.host, port, timeout=self.timeout)
        sent_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        sent_headers.update(headers or {})
        sent_headers.update(account.headers if account is not None else {})
        started = time.monotonic()
        conn._create_connection = self._connector(started + self.deadline)
        cut, failure, answer = [], None, None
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
            failure = "the target could not be reached (%s)" % error_kind(exc)
        except http.client.HTTPException as exc:
            failure = "the target answered with a broken response (%s)" % error_kind(exc)
        except Exception as exc:  # noqa: BLE001 - only the kind is told: a message can hold a header that was sent
            failure = "the request could not be sent (%s)" % error_kind(exc)
        finally:
            timer.cancel()
            if answer is not None:
                # After a HEAD, an HTTP/1.0 answer or a body cut at MAX_BODY the answer holds the socket, and
                # conn.close() leaves it open until the garbage collector finds it.
                answer.close()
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
