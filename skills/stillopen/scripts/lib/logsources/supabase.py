"""Supabase auth (GoTrue) and API gateway (edge) logs.

Accepted shapes: the CLI's stream-json events ({"type": "log-entry", "data": {...}}),
its json arrays, the Management API's {"result": [...]}, dashboard exports, and
records whose fields sit flat, under log_attributes, under the older metadata arrays,
or (for auth) inside a JSON event_message. Supabase documents few of these fields,
so each is read from a list of candidate paths; see docs/hunt.md.

A record that names its log table (the logs endpoint's `source` column, which a July 2026
changelog calls `source_name`) is recognised by that name alone, so a function's request
or a storage read is never taken for an API gateway line; read as one, it is skipped.

A token= value in a query (a signed storage link's, an email link's) is a secret: the API
gateway source replaces it with a short hash (link_hash) in its fields and in the record's text.
"""
import hashlib
import json
import re
from urllib.parse import unquote

from lib.logsources.base import (Source, as_int, clean, last_address, host_of, joined, pick, plain_id,
                                 query_param, split_url)
from lib.timeparse import parse_time

_AUTH_PATH = re.compile(r"^/(?:token|signup|verify|recover|otp|magiclink|user|authorize|callback|logout|admin"
                        r"|settings|health|factors|invite|sso|saml|reauthenticate|resend)(?:[/?]|$)")
_API_PATH = re.compile(r"^/(rest|auth|storage|realtime|functions|graphql|pg)/v1(?:/|$)")
_TABLE = re.compile(r"^/rest/v1/([^/?]+)/?$")
_RPC = re.compile(r"^/rest/v1/rpc/([^/?]+)")
_TIME = ("timestamp", "time", "@timestamp")
# A query parameter: its name after the start of the text, ?, & or ;, an & written as \u0026 in a record's JSON
# text, or a percent-encoded ? or & (a link inside another address, as in a referer's next=...), then = or %3D.
# The name may be percent-encoded itself (%74oken is token) but never holds an encoded ?, &, = or #.
_PARAMETER = re.compile(r"(?:^|[?&;]|\\u0026|%3[Ff]|%26)((?:[A-Za-z0-9_.~-]|%(?!3[DdFf]|2[36])[0-9A-Fa-f]{2}){1,64})"
                        r"(?:=|%3[Dd])")
_TOKEN_VALUE = re.compile(r"(?:[^&#\s\"'\\%]|%(?!2[36]))+")


def link_hash(token):
    """A short, stable stand-in for a signed link's token."""
    return "sha256:" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def is_token_name(name):
    """True for a query parameter named token, in any case, its name percent-encoded or not."""
    return unquote(name).lower() == "token"


def hide_signed_tokens(text):
    """Text with the value of every parameter named token replaced by its link_hash."""
    if not text or ("token" not in text.lower() and "%" not in text):
        return text
    pieces, last = [], 0
    for found in _PARAMETER.finditer(text):
        if found.start() < last or not is_token_name(found.group(1)):
            continue
        value = _TOKEN_VALUE.match(text, found.end())
        if value is None:
            continue
        pieces += [text[last:value.start()], link_hash(value.group(0))]
        last = value.end()
    return "".join(pieces) + text[last:] if pieces else text


def table_of(record):
    """The log table a record names (auth_logs, postgres_logs, ...), or None."""
    for key in ("source", "source_name"):
        value = record.get(key)
        if isinstance(value, str) and value.endswith("_logs"):
            return value
    return None


def attributes(record):
    """The record and the maps its fields sit in: the logs endpoint's log_attributes, or the older metadata
    arrays. A JSON event_message is not among them: what a service prints is not the log's own fields."""
    out = [record]
    for key in ("log_attributes", "attributes", "metadata"):
        if key in record:
            out.append(record[key])
    return out


def _containers(record):
    out = attributes(record)
    message = record.get("event_message")
    if isinstance(message, str) and message.lstrip().startswith("{"):
        try:
            parsed = json.loads(message)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            out.append(parsed)
    return out


class _Supabase(Source):
    tables = ()   # the log tables this source reads, as the logs endpoint names them

    def foreign(self, record):
        table = table_of(record)
        return bool(table) and table not in self.tables

    def record_id(self, record):
        return plain_id(record.get("id"))

    def unwrap(self, value):
        if isinstance(value, list):
            for item in value:
                yield from self.unwrap(item)
            return
        if not isinstance(value, dict):
            return
        kind = value.get("type")
        if kind in ("log-entry", "result") and "data" in value:
            yield from self.unwrap(value["data"])
        elif kind == "log-marker":
            return
        elif isinstance(value.get("result"), list):
            yield from self.unwrap(value["result"])
        else:
            yield value


class Auth(_Supabase):
    name = "supabase-auth"
    label = "Supabase auth"
    logsources = ({"product": "supabase", "service": "auth"},)
    fields = ("path", "method", "status", "client_ip", "grant_type", "redirect_to", "redirect_host", "referer",
              "referer_host", "action", "actor_id", "actor_username", "session_id", "error", "login_method")
    personal = ("actor_username",)
    sparse = ("grant_type", "redirect_to", "redirect_host", "referer", "referer_host", "action", "actor_id",
              "actor_username", "error", "login_method")
    tables = ("auth_logs",)

    def recognise(self, record):
        table = table_of(record)
        if table:
            return table in self.tables
        containers = _containers(record)
        if pick(containers, ("auth_event",)) is not None:
            return True
        # GoTrue's metering line ({"metering": true, "action": "login", "login_method": ...}): the only line that
        # marks a sign-in as anonymous (its request line is a plain POST /signup, and it writes no audit entry).
        if pick(containers, ("metering",)) is True and pick(containers, ("login_method",)):
            return True
        path, _query = split_url(pick(containers, ("path", "request.path")))
        return bool(path and _AUTH_PATH.match(path))

    def normalise(self, record):
        c = _containers(record)
        path, query = split_url(pick(c, ("path", "request.path", "url")))
        query = query or pick(c, ("query", "request.search"))
        if isinstance(query, str):
            query = query.lstrip("?") or None
        redirect = pick(c, ("redirect_to",)) or query_param(query, "redirect_to")
        # GoTrue logs the path without its query (r.URL.Path), so redirect_to is only read from records that kept it.
        # Its referer is the redirect_to it accepted, else the request's Referer header, else the Site URL
        # (utilities.GetReferrer); the log field reference lists it as log_attributes['referer'].
        referer = pick(c, ("referer",))
        referer = hide_signed_tokens(referer) if isinstance(referer, str) else None
        fields = {
            "path": path,
            "method": pick(c, ("method", "request.method")),
            "status": as_int(pick(c, ("status", "status_code", "response.status_code"))),
            "client_ip": last_address(pick(c, ("remote_addr", "client_ip", "ip", "x_forwarded_for",
                                                "request.headers.x_real_ip"))),
            "grant_type": pick(c, ("grant_type",)) or query_param(query, "grant_type"),
            "redirect_to": redirect,
            "redirect_host": host_of(redirect),
            "referer": referer,
            "referer_host": host_of(referer),
            "action": pick(c, ("auth_event.action", "action")),
            "actor_id": pick(c, ("auth_event.actor_id", "actor_id", "user_id")),
            "actor_username": pick(c, ("auth_event.actor_username", "actor_username")),
            "session_id": pick(c, ("session_id", "auth_event.session_id", "auth_event.traits.session_id")),
            "error": pick(c, ("error_code", "error")),
            "login_method": pick(c, ("login_method",)),
        }
        return clean(fields), parse_time(pick(c, _TIME))

    def summary(self, fields):
        text = joined(fields.get("method"), fields.get("path"))
        if fields.get("client_ip"):
            text += " from %s" % fields["client_ip"]
        if fields.get("status") is not None:
            text += ", status %s" % fields["status"]
        if fields.get("action"):
            text += ", %s" % fields["action"]
        if fields.get("login_method"):
            text += " (%s)" % fields["login_method"]
        return text or "auth event"


class Api(_Supabase):
    name = "supabase-api"
    label = "Supabase API"
    logsources = ({"product": "supabase", "service": "api_gateway"},)
    fields = ("path", "query", "method", "status", "client_ip", "host", "user_agent", "api", "table", "rpc",
              "jwt_role", "apikey_role", "jwt_subject", "caller")
    sparse = ("query", "table", "rpc", "jwt_subject")
    tables = ("edge_logs",)
    scrubs = True

    def scrub(self, text):
        return hide_signed_tokens(text)

    def recognise(self, record):
        table = table_of(record)
        if table:
            return table in self.tables
        if pick(attributes(record), ("function_id", "execution_id")) is not None:
            return False   # an edge function's own request line, which supabase-functions reads
        containers = _containers(record)
        path, _query = split_url(pick(containers, ("request.path", "path", "request.url")))
        if path and _API_PATH.match(path):
            return True
        return pick(containers, ("request.sb",)) is not None

    def normalise(self, record):
        c = _containers(record)
        method = pick(c, ("request.method", "method"))
        path, query = split_url(pick(c, ("request.path", "path", "request.url")))
        status = pick(c, ("response.status_code", "status_code", "status"))
        ip = pick(c, ("request.headers.cf_connecting_ip", "request.headers.x_real_ip",
                      "request.headers.x_forwarded_for", "cf_connecting_ip", "client_ip", "ip"))
        message = record.get("event_message")
        if (not method or not path) and isinstance(message, str) and message.count(" | ") >= 4:
            parts = message.split(" | ")
            method = method or parts[0].strip()
            status = status or parts[1].strip()
            ip = ip or parts[2].strip()
            path, query = split_url(parts[4].strip())
        query = pick(c, ("request.search", "search", "query")) or query
        if isinstance(query, str):
            query = query.lstrip("?") or None
        api = _API_PATH.match(path or "")
        table = _TABLE.match(path or "")
        rpc = _RPC.match(path or "")
        fields = {
            "path": hide_signed_tokens(path),
            "query": hide_signed_tokens(query),
            "method": method,
            "status": as_int(status),
            "client_ip": last_address(ip),
            "host": pick(c, ("request.host", "host")),
            "user_agent": pick(c, ("request.headers.user_agent", "user_agent")),
            "api": api.group(1) if api else None,
            "table": table.group(1) if table and table.group(1) != "rpc" else None,
            "rpc": rpc.group(1) if rpc else None,
            "jwt_role": pick(c, ("request.sb.jwt.authorization.payload.role", "request.sb.jwt.apikey.payload.role",
                                 "jwt_role")),
            # The apikey header's own role, apart from the signed-in user's token: a browser app built with the
            # service key sends apikey=service_role while the user's token rides in Authorization.
            "apikey_role": pick(c, ("request.sb.jwt.apikey.payload.role", "apikey_role")),
            "jwt_subject": pick(c, ("request.sb.jwt.authorization.payload.subject",
                                    "request.sb.jwt.authorization.payload.sub", "jwt_subject")),
        }
        # Whom the request is for: the signed-in user (the JWT's subject), or none for the anon or service key
        # alone. A correlation can group by it, so a backend serving many users from one address is not one actor.
        fields["caller"] = str(fields["jwt_subject"]) if fields["jwt_subject"] not in (None, "") else "none"
        return clean(fields), parse_time(pick(c, _TIME))

    def summary(self, fields):
        target = fields.get("path") or ""
        if fields.get("query"):
            target += "?" + fields["query"]
        text = joined(fields.get("method"), target)
        if fields.get("client_ip"):
            text += " from %s" % fields["client_ip"]
        if fields.get("status") is not None:
            text += ", status %s" % fields["status"]
        if fields.get("jwt_role"):
            text += ", role %s" % fields["jwt_role"]
        if fields.get("apikey_role") and fields["apikey_role"] != fields.get("jwt_role"):
            text += ", key %s" % fields["apikey_role"]
        return text or "API request"


AUTH = Auth()
API = Api()
