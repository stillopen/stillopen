"""Supabase database (Postgres), pooler (Supavisor), storage and edge function logs.

Each comes from `supabase logs --remote REF --service postgres|supavisor|storage|function-edge|functions`
or the logs endpoint (rows of id, timestamp, event_message, severity_text, source and a
log_attributes map of dotted keys to text), in the same shapes as the auth and API gateway
logs (see supabase.py), including the older metadata arrays. Values in log_attributes are
text, sometimes still in JSON quotes; both are read. Field names follow Supabase's log
field reference as of December 2026 and have not yet been checked against a live project;
the pooler's fields other than event_message are not documented at all, so they are read
from candidates and a rule that needs one says so when no record had it.

Two things are hidden as records are read, in every field and in the record's text:
- a secret in a SQL statement (ALTER ROLE ... PASSWORD '...', a connection string's password=...
  or a connection URI's password, SET of a setting named for a secret, key, password or token),
  which Postgres logs as written; the event then carries password_redacted. The record's text is
  parsed and written again for this, so no JSON escape (a newline as \\n) can keep a secret apart
  from the word before it;
- a signed storage link's token= value, replaced by a short hash (signed_link), so the same
  link used from several addresses can still be seen without the link being kept. The error
  text and a referer (where the link can be percent-encoded) are covered too.

A record that names another log table than its source's is skipped, never read as that source.
"""
import csv
import io
import ipaddress
import json
import re

from lib import redact
from lib.logsources.base import (as_int, as_number, clean, joined, last_address, pick, record_text, split_url,
                                 unquoted)
from lib.logsources.supabase import _Supabase, attributes, hide_signed_tokens, is_token_name, link_hash, table_of
from lib.timeparse import parse_time

_TIME = ("timestamp", "time", "@timestamp")
_STATEMENT = re.compile(r"^(?:duration: [0-9.]+ ms\s+)?(?:statement|(?:execute|parse|bind) [^:]*): ([\s\S]*)$")
_STORAGE_PREFIX = re.compile(r"^/storage/v1(?=/)")
_STORAGE_ACCESS = re.compile(r"^/(?:object|render/image)/(public|sign|authenticated|list-v2|list|info|upload/sign)"
                             r"/([^/]+)(?:/(.+))?$")
_STORAGE_OBJECT = re.compile(r"^/object/([^/]+)(?:/(.+))?$")
_STORAGE_S3 = re.compile(r"^/s3(?:/([^/]+)(?:/(.+))?)?/?$")
_STORAGE_OTHER = re.compile(r"^/(bucket|upload/resumable)(?:/([^/]+))?(?:/.*)?$")
# The query parameters of an S3 ListObjects or ListObjectsV2 request; a bucket GET with any other (?location,
# ?versioning) reads a setting instead.
_S3_LISTING = frozenset(("list-type", "prefix", "delimiter", "max-keys", "continuation-token", "start-after", "marker",
                         "encoding-type", "fetch-owner"))
_FUNCTION_PREFIX = re.compile(r"^/functions/v1(?=/|$)")


def _get(containers, paths):
    """The first value for any path, without JSON quotes left by a flattened map."""
    return unquoted(pick(containers, paths))


def _text(containers, paths):
    found = _get(containers, paths)
    if found is None or isinstance(found, (dict, list)):
        return None
    return str(found)


def _ip(text):
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _address(value):
    """The address in a connecting-host value: 203.0.113.24, 203.0.113.24:5432, 203.0.113.24(5432),
    [2001:db8::1]:5432, or 2001:db8::1:5432 as Postgres's csvlog writes it (remote host, a colon, remote port, with
    no brackets around an IPv6 host). None for a local socket or anything that is not an address."""
    text = last_address(value)
    if not text:
        return None
    text = re.sub(r"\(\d+\)$", "", text.strip())
    if text.startswith("[") and "]" in text:
        return _ip(text[1:text.index("]")])
    if text.count(":") == 1:
        return _ip(text.split(":")[0])
    host, colon, port = text.rpartition(":")
    # Postgres writes the port after every TCP host, so a last group of digits that leaves a valid address is the
    # port, though the whole may parse too (2001:db8::1:5432); the whole counts only when the rest does not parse.
    if colon and port.isdigit() and len(port) <= 5 and int(port) <= 65535 and _ip(host):
        return _ip(host)
    return _ip(text)


def _short(text, limit=200):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _without_sql_secrets(value):
    """(the parsed value with every text in it, keys too, through redact.sql_passwords, whether one changed)."""
    if isinstance(value, str):
        text, count = redact.sql_passwords(value)
        return text, count > 0
    if isinstance(value, list):
        items = [_without_sql_secrets(item) for item in value]
        return [item for item, _hidden in items], any(hidden for _item, hidden in items)
    if isinstance(value, dict):
        out, changed = {}, False
        for key, item in value.items():
            key, hid_key = _without_sql_secrets(key)
            out[key], hid_item = _without_sql_secrets(item)
            changed = changed or hid_key or hid_item
        return out, changed
    return value, False


class _Service(_Supabase):
    def recognise(self, record):
        table = table_of(record)
        if table:
            return table in self.tables
        return self.looks_like(attributes(record))

    def looks_like(self, containers):
        return False


def audit_line(message):
    """(class, command, statement) of a pgAudit line, else (None, None, None). Its format is
    AUDIT: SESSION or OBJECT, statement id, substatement id, class, command, object type,
    object name, statement, parameter (CSV, so a statement with a comma is quoted)."""
    if not message.startswith("AUDIT: "):
        return None, None, None
    try:
        row = next(csv.reader(io.StringIO(message[len("AUDIT: "):])))
    except (csv.Error, StopIteration):
        return None, None, None
    if len(row) < 8 or row[0] not in ("SESSION", "OBJECT"):
        return None, None, None
    return row[3] or None, row[4] or None, row[7] or None


class Postgres(_Service):
    name = "supabase-postgres"
    label = "Supabase database"
    tables = ("postgres_logs",)
    logsources = ({"product": "supabase", "service": "postgres"},)
    fields = ("event_message", "statement", "error_severity", "user_name", "database_name", "connection_from",
              "client_ip", "command_tag", "sql_state_code", "session_id", "backend_type", "audit_class",
              "audit_command", "password_redacted", "line_kind")
    # A statement is logged only for DDL (Supabase's log_statement=ddl) or a failing statement; a password
    # only when someone wrote one. pgAudit's fields are not sparse: without pgAudit no record has them, and a
    # rule that needs them says so.
    sparse = ("statement", "password_redacted")
    scrubs = True

    def looks_like(self, containers):
        return pick(containers, ("parsed.error_severity", "parsed.sql_state_code")) is not None

    def scrub(self, text):
        """The record's text parsed, every text in it without its SQL secrets, and written again: in the JSON text
        a newline or a backslash is an escape, which no SQL pattern can read through."""
        if "\\" not in text and not redact.sql_secret_possible(text):
            return text
        try:
            value = json.loads(text)
        except (ValueError, RecursionError):
            return redact.sql_passwords(text)[0]
        value, hidden = _without_sql_secrets(value)
        return record_text(value) if hidden else text

    def normalise(self, record):
        c = attributes(record)
        message = _text(c, ("event_message", "message")) or ""
        audit_class, audit_command, statement = audit_line(message)
        kind = "audit" if statement is not None else None
        if statement is None:
            found = _STATEMENT.match(message)
            statement = found.group(1) if found else _text(c, ("parsed.query", "query"))
            kind = "statement" if found else "error" if statement is not None else "other"
        message, hidden = redact.sql_passwords(message)
        statement, more = redact.sql_passwords(statement)
        where = _text(c, ("parsed.connection_from", "connection_from"))
        fields = {
            "event_message": message,
            "statement": statement,
            # Postgres's own severity first, wherever it sits; the endpoint's severity_text column only without it.
            "error_severity": _text(c, ("parsed.error_severity", "error_severity")) or _text(c, ("severity_text",)),
            "user_name": _text(c, ("parsed.user_name", "user_name")),
            "database_name": _text(c, ("parsed.database_name", "database_name")),
            "connection_from": where,
            "client_ip": _address(where),
            "command_tag": _text(c, ("parsed.command_tag", "command_tag")),
            "sql_state_code": _text(c, ("parsed.sql_state_code", "sql_state_code")),
            "session_id": _text(c, ("parsed.session_id", "session_id")),
            "backend_type": _text(c, ("parsed.backend_type", "backend_type")),
            "audit_class": audit_class,
            "audit_command": audit_command,
            # A refused statement is logged twice: its statement line, then the error line that repeats it as
            # parsed.query. line_kind (statement, error, audit or other) lets a rule count the attempt once.
            "line_kind": kind,
            "password_redacted": True if hidden or more else None,
        }
        return clean(fields), parse_time(_get(c, _TIME))

    def summary(self, fields):
        code = fields.get("sql_state_code")
        head = joined(fields.get("error_severity"), code if code and code != "00000" else None)
        text = _short(fields.get("statement") or fields.get("event_message") or "database log line")
        text = "%s: %s" % (head, text) if head else text
        who = joined("as " + fields["user_name"] if fields.get("user_name") else None,
                     "from " + fields["client_ip"] if fields.get("client_ip") else None)
        return "%s (%s)" % (text, who) if who else text


class Pooler(_Service):
    name = "supabase-pooler"
    label = "Supabase pooler"
    tables = ("supavisor_logs",)
    logsources = ({"product": "supabase", "service": "pooler"}, {"product": "supabase", "service": "supavisor"})
    # Supabase does not document the pooler's fields beyond event_message; the others are candidates.
    fields = ("event_message", "severity", "user_name", "database_name", "client_ip")

    def looks_like(self, containers):
        message = _text(containers, ("event_message",)) or ""
        return message.startswith(("ClientHandler", "DbHandler")) or "Tenant or user not found" in message

    def normalise(self, record):
        c = attributes(record)
        fields = {
            "event_message": _text(c, ("event_message", "message")),
            "severity": _text(c, ("severity_text", "level", "severity")),
            "user_name": _text(c, ("user", "user_name", "db_user")),
            "database_name": _text(c, ("db_name", "database_name", "database")),
            "client_ip": _address(_text(c, ("peer_ip", "client_ip", "ip"))),
        }
        return clean(fields), parse_time(_get(c, _TIME))

    def summary(self, fields):
        text = _short(fields.get("event_message") or "pooler log line")
        if fields.get("severity"):
            text = "%s: %s" % (fields["severity"], text)
        who = joined("as " + fields["user_name"] if fields.get("user_name") else None,
                     "from " + fields["client_ip"] if fields.get("client_ip") else None)
        return "%s (%s)" % (text, who) if who else text


def storage_target(path, method=None, query=None):
    """(access, bucket, object) from a storage path, with or without /storage/v1 in front. access is
    public, sign, authenticated, list (also list-v2), info or upload_sign (from the path), object (a request with
    the caller's own key), move, copy, bucket, resumable, s3 (the S3 protocol: /s3/<bucket>/<key>) or s3_list (an S3
    listing: a GET of /s3 or /s3/<bucket> with no query or a listing's, such as ?list-type=2); None when the path is
    none of these."""
    path = _STORAGE_PREFIX.sub("", path or "")
    found = _STORAGE_ACCESS.match(path)
    if found:
        access = "list" if found.group(1) == "list-v2" else found.group(1).replace("/", "_")
        return access, found.group(2), found.group(3)
    found = _STORAGE_S3.match(path)
    if found:
        bucket, key = found.group(1), found.group(2)
        names = {part.partition("=")[0] for part in (query or "").split("&") if part}
        listing = not key and (method or "GET").upper() == "GET" and names <= _S3_LISTING
        return "s3_list" if listing else "s3", bucket, key
    if path in ("/object/move", "/object/copy"):
        return path.rsplit("/", 1)[1], None, None
    found = _STORAGE_OBJECT.match(path)
    if found:
        return "object", found.group(1), found.group(2)
    found = _STORAGE_OTHER.match(path)
    if found:
        return found.group(1).rsplit("/", 1)[-1], found.group(2) if found.group(1) == "bucket" else None, None
    return None, None, None


class Storage(_Service):
    name = "supabase-storage"
    label = "Supabase storage"
    tables = ("storage_logs",)
    logsources = ({"product": "supabase", "service": "storage"},)
    fields = ("method", "path", "query", "status", "client_ip", "user_agent", "referer", "access", "bucket",
              "object", "signed_link", "response_time", "error", "request_id")
    sparse = ("query", "referer", "bucket", "object", "signed_link", "error")
    scrubs = True

    def looks_like(self, containers):
        return pick(containers, ("req.url",)) is not None and pick(containers, ("res.statusCode",)) is not None

    def scrub(self, text):
        return hide_signed_tokens(text)

    def normalise(self, record):
        c = attributes(record)
        path, query = split_url(_text(c, ("req.url", "request.url", "url", "path")))
        token = None
        for part in (query or "").split("&"):
            name, equals, value = part.partition("=")
            if equals and is_token_name(name):
                token = value or None
                break
        method = _text(c, ("req.method", "request.method", "method"))
        access, bucket, name = storage_target(path, method, query)
        error = _get(c, ("rawError", "error"))
        fields = {
            "method": method,
            "path": path,
            "query": hide_signed_tokens(query),
            "status": as_int(_get(c, ("res.statusCode", "response.status_code", "statusCode", "status"))),
            "client_ip": last_address(_text(c, ("req.headers.cf_connecting_ip", "req.headers.x_real_ip",
                                                 "cf_connecting_ip", "client_ip"))),
            "user_agent": _text(c, ("req.headers.user_agent", "user_agent")),
            "referer": hide_signed_tokens(_text(c, ("req.headers.referer", "referer"))),
            "access": access,
            "bucket": bucket,
            "object": name,
            "signed_link": link_hash(token) if token else None,
            "response_time": as_number(_get(c, ("responseTime", "response_time"))),
            "error": _short(hide_signed_tokens(str(error)), 500) if error is not None and not isinstance(
                error, (dict, list)) else None,
            "request_id": _text(c, ("reqId", "request_id")),
        }
        return clean(fields), parse_time(_get(c, _TIME))

    def summary(self, fields):
        target = fields.get("path") or ""
        if fields.get("query"):
            target += "?" + fields["query"]
        text = joined(fields.get("method"), target)
        if fields.get("client_ip"):
            text += " from %s" % fields["client_ip"]
        if fields.get("status") is not None:
            text += ", status %s" % fields["status"]
        return text or "storage request"


def function_name(path):
    """hello-world from /functions/v1/hello-world/x or /hello-world/x."""
    rest = _FUNCTION_PREFIX.sub("", path or "").strip("/")
    return rest.split("/")[0] if rest else None


class Functions(_Service):
    name = "supabase-functions"
    label = "Supabase functions"
    tables = ("function_edge_logs", "function_logs")
    logsources = ({"product": "supabase", "service": "functions"},)
    fields = ("log_type", "method", "path", "query", "function_name", "status", "user_agent", "execution_time_ms",
              "function_id", "deployment_id", "version", "execution_id", "message", "level", "event_type")
    sparse = ("query",)

    def looks_like(self, containers):
        return pick(containers, ("function_id", "execution_id", "deployment_id")) is not None

    def normalise(self, record):
        c = attributes(record)
        table = table_of(record)
        url = _text(c, ("request.url", "url"))
        path, query = split_url(_text(c, ("request.pathname", "request.path", "path")) or url)
        if query is None and url:
            query = split_url(url)[1]
        method = _text(c, ("request.method", "method"))
        status = as_int(_get(c, ("response.status_code", "status_code", "status")))
        request = table == "function_edge_logs" or (table is None and (method is not None or status is not None))
        fields = {
            "log_type": "request" if request else "console",
            "method": method,
            "path": path,
            "query": query,
            "function_name": function_name(path),
            "status": status,
            "user_agent": _text(c, ("request.headers.user_agent", "user_agent")),
            "execution_time_ms": as_number(_get(c, ("execution_time_ms",))),
            "function_id": _text(c, ("function_id",)),
            "deployment_id": _text(c, ("deployment_id",)),
            "version": _text(c, ("version",)),
            "execution_id": _text(c, ("execution_id",)),
            "message": None if request else _text(c, ("event_message", "message")),
            "level": _text(c, ("level",)) or _text(c, ("severity_text",)),
            "event_type": _text(c, ("event_type",)),
        }
        return clean(fields), parse_time(_get(c, _TIME))

    def summary(self, fields):
        if fields.get("log_type") == "request":
            text = joined(fields.get("method"), fields.get("path")) or "function request"
            if fields.get("status") is not None:
                text += ", status %s" % fields["status"]
            if fields.get("execution_time_ms") is not None:
                text += ", %s ms" % fields["execution_time_ms"]
            return text
        head = joined(fields.get("function_id") and "function %s" % fields["function_id"], fields.get("level"),
                      fields.get("event_type"))
        text = _short(fields.get("message") or "function log line")
        return "%s: %s" % (head, text) if head else text


POSTGRES = Postgres()
POOLER = Pooler()
STORAGE = Storage()
FUNCTIONS = Functions()
