"""Web request logs: Vercel request logs and nginx or Apache access logs.

Both produce Sigma's webserver taxonomy (c-ip, cs-method, cs-uri-stem, ...).
Vercel: the CLI's --json lines ({"type": "request", "data": {...}}, with log and
summary lines skipped) and log drain NDJSON (proxy.* fields). A live CLI line (read
on 7 December 2026) holds requestMethod, requestPath, httpStatus, clientUserAgent,
requestHostname, clientIpCountry, wafAction, cacheResult, route, environment,
requestId and a few ids, and no client address, only its country; a log drain's
proxy.clientIp is one. Each field is read from the CLI's name first, then the drain's
and the older names. A drain's host is proxy.host, the host the client asked for; its
top-level host is the deployment's own address. A request is known by its requestId, so
one read twice counts once.
Access logs: the combined format, with an optional trailing quoted forwarded-for
field. c-ip is the connecting address, unless that is a private address (a proxy or
load balancer); then it is the right-most forwarded-for entry that is not private, since
entries to its left come from the client and can be forged. Apache writes a quote or a
backslash inside a field as \\" and \\\\, nginx as \\x22 and \\x5C; both are read back as a
quote and a backslash. The user may hold spaces (nginx logs the name in any Basic
Authorization header). A port a proxy adds to a forwarded-for entry (Azure Application
Gateway writes IP:port) is dropped. The request line's target runs from the method to the
protocol at its end, spaces and all: nginx served a target with spaces from 0.8.41 to
1.21.0, and since 1.21.1 refuses it but still logs the whole line as $request.
"""
import ipaddress
import re
from urllib.parse import unquote, unquote_plus

from lib import redact
from lib.logsources.base import Source, as_int, clean, first_text, last_address, joined, pick, plain_id, split_url
from lib.timeparse import parse_time

_WEB_FIELDS = ("c-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "sc-status", "cs-user-agent", "cs-referer",
               "cs-uri-stem-decoded", "cs-uri-query-decoded")
_DECODE_ROUNDS = 3   # %2e, %252e and %25252e all read as a dot
_OVERLONG = re.compile(r"%[eE]0%[89][0-9a-fA-F]%[89aAbB][0-9a-fA-F]|%[cC][01]%[89aAbB][0-9a-fA-F]")
_WIDE = re.compile(r"%[uU]([0-9a-fA-F]{4})")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_FIELD = r'(?:[^"\\]|\\.)*'
# The user may hold spaces when the ident field before it is "-" (nginx's combined format writes that dash as text;
# Apache's %l is one unless identd is asked): nginx's $remote_user is the name in any Basic Authorization header a
# client sends, and neither server escapes a space, so a client could otherwise make its own requests unreadable. With
# any other ident the user is one word, so a line with a field in front (Apache's vhost_combined) is not misread. The
# user never holds a bare quote (both servers escape one; Apache writes an empty name as "") and the time never holds
# a bracket, so matching stays linear in the line's length.
_USER = r'""|(?:[^"\\]|\\.)+?'
_COMBINED = re.compile(r'^(?P<ip>\S+) (?:- (?P<user>' + _USER + r')|\S+ (?P<word_user>\S+)) \[(?P<time>[^\[\]]+)\] '
                       r'"(?P<request>' + _FIELD + r')" '
                       r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<referer>' + _FIELD + r')" "(?P<ua>' + _FIELD + r')")?'
                       r'(?: "(?P<xff>' + _FIELD + r')")?\s*$')
_PRIVATE = [ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                                  "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7",
                                                  "fe80::/10")]


_ESCAPED = re.compile(r'\\(["\\])|\\x(22|5[cC])')


def _unescape(text):
    """A field with the quote or backslash its server escaped read back: Apache writes them as \\" and \\\\, nginx
    (its default escaping) as \\x22 and \\x5C. One pass from the left, so an escaped backslash before x22 stays a
    backslash. Other \\xhh escapes (a control character, a byte outside ASCII) are kept as logged."""
    if text is None:
        return None
    return _ESCAPED.sub(lambda found: found.group(1) or chr(int(found.group(2), 16)), text)


def request_parts(line):
    """(method, target) of a request line, or (None, None) when it has no target ("-", a TLS handshake sent to a plain
    port). The target is everything between the method and the protocol at the end (HTTP/1.1, HTTP/2.0, HTTP/3),
    so one holding spaces (GET /items?id=1 union select x HTTP/1.1) is kept whole and runs of spaces are read as one."""
    method, _, rest = line.strip(" ").partition(" ")
    rest = rest.strip(" ")
    head, space, protocol = rest.rpartition(" ")
    if space and protocol.upper().startswith("HTTP/"):
        rest = head.rstrip(" ")
    return (method, rest) if method and rest else (None, None)


def _private(text):
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return any(address in net for net in _PRIVATE if net.version == address.version)


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _without_port(entry):
    """A forwarded-for entry without the port some proxies add (Azure Application Gateway writes IP:port):
    203.0.113.9:51234 is 203.0.113.9 and [2001:db8::1]:51234 is 2001:db8::1; anything else stays as written."""
    if entry.startswith("[") and "]" in entry:
        inner = entry[1:entry.index("]")]
        return inner if _is_ip(inner) else entry
    host, colon, port = entry.rpartition(":")
    if colon and ":" not in host and port.isdigit() and _is_ip(host):
        return host
    return entry


def client_ip(remote, forwarded):
    """The connecting address, or behind a private proxy the right-most public forwarded-for entry."""
    if not forwarded or forwarded == "-" or not _private(remote):
        return remote
    entries = [_without_port(entry.strip()) for entry in forwarded.split(",") if entry.strip()]
    for entry in reversed(entries):
        if not _private(entry):
            return entry
    return entries[0] if entries else remote


def _overlong(match):
    """The character an overlong UTF-8 form spells (%c0%af and %e0%80%af are both a slash)."""
    raw = match.group(0)
    octets = [int(raw[at + 1:at + 3], 16) for at in range(0, len(raw), 3)]
    if len(octets) == 2:
        return chr(((octets[0] & 0x1F) << 6) | (octets[1] & 0x3F))
    return chr(((octets[0] & 0x0F) << 12) | ((octets[1] & 0x3F) << 6) | (octets[2] & 0x3F))


def _wide(match):
    """%uXXXX, a code point written the way IIS reads it; a lone surrogate becomes the replacement character."""
    point = int(match.group(1), 16)
    return "�" if 0xD800 <= point <= 0xDFFF else chr(point)


def _round(text, plus):
    """One pass of decoding: overlong UTF-8 forms, %uXXXX, then percent escapes (invalid UTF-8 becomes U+FFFD)."""
    if "%" in text:
        text = _OVERLONG.sub(_overlong, text)
        text = _WIDE.sub(_wide, text)
    return unquote_plus(text) if plus else unquote(text)


def decoded(text, plus=False):
    """The text decoded until it stops changing, at most three times (an attack string encoded twice is still read):
    percent escapes, overlong UTF-8 forms of a character and %uXXXX. With plus, a + in the text as logged is a space,
    as in a query string (a + that decoding made, from %2B, stays a plus). A control character, NUL included, is
    written as \\x00 and never kept raw. None for no text."""
    if not isinstance(text, str):
        return None
    for round_ in range(_DECODE_ROUNDS):
        found = _round(text, plus and round_ == 0)
        if found == text:
            break
        text = found
    return _CONTROL.sub(lambda m: "\\x%02x" % ord(m.group(0)), text)


def _changes(text):
    return "%" in text or "+" in text


def decoded_query(query):
    """The query decoded a parameter at a time, so a decoded & or space never joins a secret to its neighbour: a
    parameter whose name says it holds a secret, or whose raw form redaction would change, has its value written as
    [redacted]; then the whole is redacted again, so a known shape hidden by its encoding is caught too."""
    if not isinstance(query, str):
        return None
    if not _changes(query):
        return decoded(query)
    parts = []
    for part in query.split("&"):
        if not _changes(part):
            parts.append(part)
            continue
        name, equals, value = part.partition("=")
        plain = decoded(name, plus=True)
        if equals and (redact.secret_name(plain) or redact.redact_text(part) != part):
            parts.append(plain + equals + redact.REDACTED)
        else:
            parts.append(plain + equals + decoded(value, plus=True))
    return redact.redact_text("&".join(parts))


def decoded_stem(stem):
    """The path decoded a segment at a time, a segment whose raw form redaction would change written as [redacted],
    then the whole redacted again."""
    if not isinstance(stem, str):
        return None
    if not _changes(stem):
        return decoded(stem)
    segments = []
    for segment in stem.split("/"):
        if "%" in segment and redact.redact_text(segment) != segment:
            segments.append(redact.REDACTED)
        else:
            segments.append(decoded(segment))
    return redact.redact_text("/".join(segments))


def _decode(fields):
    """The fields with the decoded stem and query added."""
    fields["cs-uri-stem-decoded"] = decoded_stem(fields.get("cs-uri-stem"))
    fields["cs-uri-query-decoded"] = decoded_query(fields.get("cs-uri-query"))
    return fields


def _summary(fields):
    target = fields.get("cs-uri-stem") or ""
    if fields.get("cs-uri-query"):
        target += "?" + fields["cs-uri-query"]
    text = joined(fields.get("cs-method"), target)
    if fields.get("c-ip"):
        text += " from %s" % fields["c-ip"]
    if fields.get("sc-status") is not None:
        text += ", status %s" % fields["sc-status"]
    return text or "request"


class Vercel(Source):
    name = "vercel-requests"
    label = "Vercel requests"
    logsources = ({"category": "webserver", "product": "vercel"},)
    fields = _WEB_FIELDS + ("cs-host", "country", "waf_action", "cache_result", "route", "environment", "request_id")
    sparse = ("cs-uri-query", "cs-referer", "cs-uri-query-decoded", "waf_action", "cache_result", "route")
    _MARKERS = ("requestMethod", "httpStatus", "requestPath", "responseStatusCode", "proxy")

    def unwrap(self, value):
        if isinstance(value, list):
            for item in value:
                yield from self.unwrap(item)
            return
        if not isinstance(value, dict):
            return
        kind = value.get("type")
        if kind == "request" and isinstance(value.get("data"), dict):
            yield value["data"]
        elif kind in ("log", "summary"):
            return
        else:
            yield value

    def recognise(self, record):
        return any(key in record for key in self._MARKERS)

    def record_id(self, record):
        return plain_id(record.get("requestId"))

    def normalise(self, record):
        c = [record]
        stem, query = split_url(pick(c, ("requestPath", "proxy.path", "path", "requestUrl", "url")))
        fields = {
            "c-ip": last_address(pick(c, ("clientIp", "proxy.clientIp", "requestIp", "ip", "client_ip"))),
            "cs-method": pick(c, ("requestMethod", "proxy.method", "method")),
            "cs-uri-stem": stem,
            "cs-uri-query": query or pick(c, ("requestQuery", "query")),
            "sc-status": as_int(pick(c, ("httpStatus", "responseStatusCode", "proxy.statusCode", "statusCode",
                                         "status"))),
            "cs-user-agent": first_text(pick(c, ("clientUserAgent", "userAgent", "proxy.userAgent", "requestUserAgent",
                                                 "user_agent"))),
            # A log drain's top-level host is the deployment's own address (my-app-abc123.vercel.app in Vercel's
            # example) and proxy.host the one the client asked for (my-app.vercel.app, or a custom domain): the
            # request's host is proxy.host.
            "cs-host": pick(c, ("requestHostname", "proxy.host", "domain", "host", "requestHost")),
            "cs-referer": pick(c, ("referer", "proxy.referer", "requestReferer")),
            "country": pick(c, ("clientIpCountry",)),
            "waf_action": pick(c, ("wafAction", "proxy.wafAction")),
            "cache_result": pick(c, ("cacheResult", "proxy.vercelCache")),
            "route": pick(c, ("route",)),
            "environment": pick(c, ("environment",)),
            "request_id": plain_id(pick(c, ("requestId",))),
        }
        when = parse_time(pick(c, ("timestamp", "timestampInMs", "time", "date", "requestTime")))
        return clean(_decode(fields)), when

    def summary(self, fields):
        return _summary(fields)


class Access(Source):
    name = "webserver"
    label = "Web server"
    logsources = ({"category": "webserver"}, {"category": "webserver", "product": "nginx"},
                  {"category": "webserver", "product": "apache"})
    fields = _WEB_FIELDS + ("sc-bytes", "cs-username")
    sparse = ("cs-uri-query", "cs-referer", "cs-username", "cs-uri-query-decoded")
    text = True

    def recognise(self, record):
        return isinstance(record, str) and _COMBINED.match(record) is not None

    def normalise(self, record):
        match = _COMBINED.match(record) if isinstance(record, str) else None
        if not match:
            return None, None
        method, target = request_parts(_unescape(match.group("request")))
        stem, query = split_url(target)
        ip = client_ip(match.group("ip"), match.group("xff"))
        dash = lambda value: None if value in (None, "-") else value  # noqa: E731
        user = match.group("user") if match.group("user") is not None else match.group("word_user")
        fields = {
            "c-ip": ip,
            "cs-method": method,
            "cs-uri-stem": stem,
            "cs-uri-query": query,
            "sc-status": as_int(match.group("status")),
            "sc-bytes": as_int(match.group("size")),
            "cs-user-agent": dash(_unescape(match.group("ua"))),
            "cs-referer": dash(_unescape(match.group("referer"))),
            # Apache writes an empty user name as "" (log_remote_user in mod_log_config.c).
            "cs-username": None if user == '""' else dash(_unescape(user)),
        }
        return clean(_decode(fields)), parse_time(match.group("time"))

    def summary(self, fields):
        return _summary(fields)


VERCEL = Vercel()
ACCESS = Access()
