"""Supabase's auth audit log: what Supabase Auth (GoTrue) did to accounts, one entry an action.

Read with `supabase logs --remote REF --service auth-audit` (the `auth_audit_logs` table) or the logs endpoint.
A row is {id, timestamp, ts_ms, event_message, level, severity_text, service, source, log_attributes}, in the
same shapes as the other Supabase logs (see supabase.py). Its event_message is JSON text:
{"auth_audit_event": {...}, "level", "msg", "time"}; log_attributes.auth_audit_event sometimes holds the same
object, nested, as dotted keys or as JSON text. The message is read first, the attributes after.

An entry (auth_audit_event) has action, actor_id, actor_name, actor_username (the account's email, or its phone
when it has one), actor_via_sso (whether the account itself is a single sign-on account, not how this sign-in
happened), audit_log_id, created_at, ip_address, log_type, request_id, traits {provider, ...} and user_agent.
Supabase Auth writes ip_address empty for sign-ins, sign-ups, confirmations, recoveries and tokens today, so no rule
groups by the address; it is read as a plain address (no port) in case a later version fills it. Actions:
login, logout, token_refreshed, token_revoked, user_signedup, user_confirmation_requested, user_repeated_signup,
user_recovery_requested, user_invited, invite_accepted, user_deleted, user_modified, user_updated_password,
user_reauthenticate_requested, generate_recovery_codes and the second factor's (factor_in_progress,
factor_unenrolled, factor_deleted, factor_updated, challenge_created, verification_attempted, mfa_code_login,
recovery_codes_deleted), and identity_unlinked. A magic link or email code sent to an existing account is logged
as user_recovery_requested. Field names were read from live output in December 2026.

An entry is known by its audit_log_id (else the row's id), so one read twice counts once. token_refreshed and
token_revoked come in near-equal numbers under refresh-token rotation; no rule reads that pair alone.
"""
import ipaddress
import json

from lib.logsources.base import clean, joined, pick, plain_id, unquoted
from lib.logsources.supabase import _Supabase, attributes, table_of
from lib.timeparse import parse_time

ENTRY = "auth_audit_event"
_ROW_TIME = ("timestamp", "@timestamp")
_ENTRY_TIME = (ENTRY + ".created_at", "time")


def _parsed(value):
    """A JSON object written as text, or as JSON text of that text (encoded twice), else None."""
    for _round in range(2):
        if not isinstance(value, str) or not value.lstrip().startswith(("{", '"')):
            return None
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return None
        if isinstance(value, dict):
            return value
    return None


def _plain_ip(text):
    """The address GoTrue wrote (a bare IPv4 or IPv6 address, never with a port), or None."""
    try:
        return str(ipaddress.ip_address(text.strip())) if text else None
    except ValueError:
        return None


def containers(record):
    """The maps an entry's fields sit in, the event_message's first: the message, then the attributes (an entry
    written as JSON text is read as an object), then the record and its other maps."""
    out = []
    message = _parsed(record.get("event_message"))
    if message is not None:
        out.append(message)
    for found in attributes(record)[1:]:
        if isinstance(found, dict) and isinstance(found.get(ENTRY), str):
            entry = _parsed(found[ENTRY])
            found = dict(found, **{ENTRY: entry}) if entry is not None else found
        out.append(found)
    out.append(record)
    return out


def _get(containers_, name):
    return unquoted(pick(containers_, (ENTRY + "." + name,)))


def _text(containers_, name):
    found = _get(containers_, name)
    if found is None or isinstance(found, (dict, list)):
        return None
    return str(found)


def _flag(value):
    """True or False from a boolean or its text ("true", "false"), else None."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    return None


class AuthAudit(_Supabase):
    name = "supabase-auth-audit"
    label = "Supabase auth audit"
    logsources = ({"product": "supabase", "service": "auth_audit"}, {"product": "supabase", "service": "auth-audit"})
    fields = ("action", "log_type", "actor_id", "actor_email", "actor_phone", "via_sso", "provider", "client_ip",
              "user_agent", "request_id")
    personal = ("actor_email", "actor_phone")
    sparse = ("actor_email", "actor_phone", "via_sso", "provider", "client_ip", "user_agent", "request_id")
    tables = ("auth_audit_logs",)

    def recognise(self, record):
        table = table_of(record)
        if table:
            return table in self.tables
        return pick(containers(record), (ENTRY + ".action",)) is not None

    def record_id(self, record):
        return plain_id(_get(containers(record), "audit_log_id")) or plain_id(record.get("id"))

    def normalise(self, record):
        c = containers(record)
        username = _text(c, "actor_username")
        email = username if username and "@" in username else None
        fields = {
            "action": _text(c, "action"),
            "log_type": _text(c, "log_type"),
            "actor_id": _text(c, "actor_id"),
            "actor_email": email,
            "actor_phone": username if username and not email else None,
            "via_sso": _flag(_get(c, "actor_via_sso")),
            "provider": _text(c, "traits.provider"),
            "client_ip": _plain_ip(_text(c, "ip_address")),
            "user_agent": _text(c, "user_agent"),
            "request_id": _text(c, "request_id"),
        }
        # The row's own time first, as for every Supabase log; the entry's created_at, then the message's, without it.
        when = parse_time(unquoted(pick(attributes(record), _ROW_TIME)))
        if when is None:
            when = parse_time(unquoted(pick(c, _ENTRY_TIME)))
        return clean(fields), when

    def summary(self, fields):
        text = fields.get("action") or "auth audit entry"
        who = fields.get("actor_email") or fields.get("actor_phone") or fields.get("actor_id")
        if who:
            text += " by %s" % who
        if fields.get("client_ip"):
            text += " from %s" % fields["client_ip"]
        how = joined("single sign-on" if fields.get("via_sso") else None, fields.get("provider"))
        return "%s (%s)" % (text, how) if how else text


AUTH_AUDIT = AuthAudit()
