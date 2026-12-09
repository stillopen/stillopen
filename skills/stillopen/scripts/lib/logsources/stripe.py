"""Stripe events (GET /v1/events pages, single event objects, or JSON lines of events) and
Stripe's activity log (GET /v2/iam/activity_logs, a public preview).

Events carry no IP addresses. Price ids are gathered from subscription items, invoice
lines and expanded line items, so PAY-001 can see which prices were sold. Each event is
rendered in the API version it was created with, so a field is read from every place the
versions put it (a promotion code's coupon sits under `promotion` in newer versions).

The activity log records what people and keys did in the account: a sign-in to the
dashboard, a live key created or viewed, a user invited, two-step authentication removed,
a payout destination added. Its objects (v2.iam.activity_log) have id, type, created (ISO
8601), livemode, context (the account), actor {type, user {email}}, details {type, ...},
related_object and request. Field names follow Stripe's preview reference of November
2026; the sign-in, key and export entries (user_access_started, api_key_created,
api_key_deleted, data_export_requested) and their details were read from live output in
December 2026. The kinds of actor other than a user are not documented.

details.user_access (a sign-in): dashboard_client ({user_agent} as the reference writes it,
or the user agent as text), expires_at, network {city, country, ip_address, region}, risk
{signals: [{type, ...}]} (novel_device is the only signal documented), roles and surface.
details.api_key: id, created, expires_at, ip_allowlist, managed_by, name, new_key, note and
type (publishable_key or secret_key; a restricted key is logged as secret_key too, so the log
cannot tell it from a full-access one). details.data_export: type. Stripe documents new_key as
the new key's id; it is hidden anyway, in case a form of the log carries the key itself, as
the record is read, with any value in details under a secret's name, wherever the record
repeats either, and known key shapes in the rest of details: in the fields and in the record's
text (hide_record), in every entry of a page and at any depth.
"""
import ipaddress
import json

from lib import redact
from lib.fieldpath import dig, leaves
from lib.logsources.base import Source, as_int, clean, pick, plain_id
from lib.timeparse import parse_time

_PRICE_LISTS = ("data.object.items.data", "data.object.lines.data", "data.object.line_items.data")


def _price_ids(record):
    found = []
    for path in _PRICE_LISTS:
        rows = dig(record, path)
        if isinstance(rows, list):
            for row in rows:
                value = dig(row, "price.id")
                if isinstance(value, str) and value not in found:
                    found.append(value)
    for path in ("data.object.price.id", "data.object.plan.id"):
        value = dig(record, path)
        if isinstance(value, str) and value not in found:
            found.append(value)
    return found


class Events(Source):
    name = "stripe-events"
    label = "Stripe events"
    logsources = ({"product": "stripe", "service": "events"},)
    fields = ("type", "livemode", "object_id", "customer", "amount", "currency", "price_id", "percent_off",
              "failure_code", "payment_status", "request_id", "email", "previous_attributes", "payouts_enabled",
              "destination", "card_fingerprint", "fraud_type", "reason", "duration", "max_redemptions",
              "unit_amount", "duration_in_months", "amount_off")
    personal = ("email",)
    sparse = ("customer", "amount", "currency", "price_id", "percent_off", "failure_code", "payment_status",
              "request_id", "email", "previous_attributes", "payouts_enabled", "destination", "card_fingerprint",
              "fraud_type", "reason", "duration", "max_redemptions", "unit_amount", "duration_in_months", "amount_off")

    def unwrap(self, value):
        if isinstance(value, list):
            for item in value:
                yield from self.unwrap(item)
        elif isinstance(value, dict):
            if value.get("object") == "list" and isinstance(value.get("data"), list):
                yield from self.unwrap(value["data"])
            else:
                yield value

    def recognise(self, record):
        return record.get("object") == "event" and isinstance(record.get("type"), str)

    def record_id(self, record):
        return plain_id(record.get("id"))

    def normalise(self, record):
        c = [record]
        request = record.get("request")
        request_id = request.get("id") if isinstance(request, dict) else request
        percent = pick(c, ("data.object.percent_off", "data.object.coupon.percent_off",
                           "data.object.promotion.coupon.percent_off"))
        previous = dig(record, "data.previous_attributes")
        payouts = dig(record, "data.object.payouts_enabled")
        kind = record.get("type") if isinstance(record.get("type"), str) else ""
        fields = {
            "type": _text(record.get("type")),
            "livemode": record.get("livemode") if isinstance(record.get("livemode"), bool) else None,
            "object_id": _text(pick(c, ("data.object.id",))),
            "customer": pick(c, ("data.object.customer",)) if isinstance(dig(record, "data.object.customer"), str)
            else None,
            "amount": as_int(pick(c, ("data.object.amount", "data.object.amount_total"))),
            # A promotion code's currency is its coupon's (the coupon's amount_off is in it).
            "currency": pick(c, ("data.object.currency", "data.object.coupon.currency",
                                 "data.object.promotion.coupon.currency")),
            "price_id": _price_ids(record),
            "percent_off": percent if isinstance(percent, (int, float)) and not isinstance(percent, bool) else None,
            "failure_code": pick(c, ("data.object.failure_code",)),
            "payment_status": pick(c, ("data.object.payment_status",)),
            "request_id": request_id if isinstance(request_id, str) else None,
            "email": pick(c, ("data.object.customer_email", "data.object.billing_details.email",
                              "data.object.receipt_email", "data.object.email")),
            "previous_attributes": sorted(leaves(previous)) if isinstance(previous, dict) else None,
            "payouts_enabled": payouts if isinstance(payouts, bool) else None,
            "destination": _text(pick(c, ("data.object.destination.id", "data.object.destination")))
            or (_text(pick(c, ("data.object.id",))) if kind.startswith("account.external_account.") else None),
            "card_fingerprint": _text(pick(c, ("data.object.card.fingerprint",
                                               "data.object.payment_method_details.card.fingerprint"))),
            "fraud_type": _text(pick(c, ("data.object.fraud_type",))),
            "reason": _text(pick(c, ("data.object.reason",))),
            "duration": _text(pick(c, ("data.object.duration", "data.object.coupon.duration",
                                       "data.object.promotion.coupon.duration"))),
            "max_redemptions": as_int(pick(c, ("data.object.max_redemptions",))),
            "unit_amount": as_int(pick(c, ("data.object.unit_amount",))),
            "duration_in_months": as_int(pick(c, ("data.object.duration_in_months",
                                                  "data.object.coupon.duration_in_months",
                                                  "data.object.promotion.coupon.duration_in_months"))),
            "amount_off": as_int(pick(c, ("data.object.amount_off", "data.object.coupon.amount_off",
                                          "data.object.promotion.coupon.amount_off"))),
        }
        return clean(fields), parse_time(record.get("created"))

    def summary(self, fields):
        text = fields.get("type") or "event"
        if fields.get("object_id"):
            text += " " + fields["object_id"]
        if fields.get("amount") is not None and fields.get("currency"):
            text += ", amount %s %s" % (fields["amount"], fields["currency"])
        if fields.get("failure_code"):
            text += ", %s" % fields["failure_code"]
        return text


def _text(value):
    return value if isinstance(value, str) else None


NEW_KEY = "new_key"
_SHORTEST_KNOWN = 8   # a hidden value this long or longer is also hidden wherever else the record repeats it


def _hidden_here(name, value):
    """True for a value hidden by where it sits: under new_key whatever its form, or a text or number under a
    secret's name."""
    if name == NEW_KEY:
        return True
    return name is not None and value is not None and not isinstance(value, (dict, list)) and redact.secret_name(name)


def _known(value, name=None, found=None):
    """The texts hide_keys hides by where they sit, to hide them wherever else the record repeats them."""
    found = [] if found is None else found
    if _hidden_here(name, value):
        for item in (value if isinstance(value, list) else [value]):
            if isinstance(item, dict):
                _known(item, None, found)
                found += [text for text in item.values() if isinstance(text, str)]
            elif isinstance(item, (str, int)) and not isinstance(item, bool):
                found.append(str(item))
    elif isinstance(value, dict):
        for key, item in value.items():
            _known(item, key if isinstance(key, str) else None, found)
    elif isinstance(value, list):
        for item in value:
            _known(item, name, found)
    return found


def _hide(value, name, known):
    if _hidden_here(name, value):
        return redact.REDACTED
    if isinstance(value, dict):
        return {key: _hide(item, key if isinstance(key, str) else None, known) for key, item in value.items()}
    if isinstance(value, list):
        return [_hide(item, name, known) for item in value]
    if isinstance(value, str):
        for secret in known:
            value = value.replace(secret, redact.REDACTED)
        return redact.redact_text(value)
    return value


def known_secrets(details):
    """The values hide_keys hides by where they sit that are long enough to be hidden elsewhere too, longest first."""
    return sorted({text for text in _known(details) if len(text) >= _SHORTEST_KNOWN}, key=len, reverse=True)


def hide_keys(details):
    """details with the new key hidden whatever its form, any value under a secret's name hidden, each of those
    repeated elsewhere in details hidden too, and the rest of its text through redact.redact_text (a known key shape
    keeps its prefix and last four characters)."""
    return _hide(details, None, known_secrets(details))


def _replaced(value, known):
    if isinstance(value, dict):
        return {key: _replaced(item, known) for key, item in value.items()}
    if isinstance(value, list):
        return [_replaced(item, known) for item in value]
    if isinstance(value, str):
        for secret in known:
            value = value.replace(secret, redact.REDACTED)
    return value


def hide_all(value):
    """A parsed value (a page, a list or one entry) with every activity entry in it through hide_record, and every
    new_key at any depth, in lists too, hidden."""
    if isinstance(value, list):
        return [hide_all(item) for item in value]
    if not isinstance(value, dict):
        return value
    if isinstance(value.get("details"), (dict, list)):
        value = hide_record(value)
    return {key: redact.REDACTED if key == NEW_KEY else hide_all(item) for key, item in value.items()}


def hide_record(record):
    """The record with its details through hide_keys, and what they hid by where it sat hidden wherever else the
    record repeats it; the record itself when it has no details."""
    details = record.get("details")
    if not isinstance(details, (dict, list)):
        return record
    known = known_secrets(details)
    return _replaced(dict(record, details=_hide(details, None, known)), known)


def _ip(value):
    try:
        return str(ipaddress.ip_address(value.strip())) if isinstance(value, str) else None
    except ValueError:
        return None


def _signals(value):
    """(the risk signals as text, how many), from a list of names or of objects naming their type."""
    if not isinstance(value, list):
        return None, None
    names = []
    for item in value:
        if isinstance(item, dict):
            item = item.get("type") or item.get("name") or json.dumps(item, sort_keys=True)
        if item is not None and str(item):
            names.append(str(item))
    return ", ".join(names) or None, len(value)


def _is_set(details, key):
    """True when details holds key with a value, False when it holds it empty (null, "", [] or {}), None when it
    does not hold it. An address list written as an object counts as set when it is enabled or lists any."""
    if not isinstance(details, dict) or key not in details:
        return None
    value = details[key]
    if isinstance(value, dict) and isinstance(value.get("enabled"), bool):
        return value["enabled"]
    if isinstance(value, dict):
        return any(item not in (None, "", [], {}) for item in value.values())
    return value not in (None, "", [], {}, False)


def _named(value):
    """A managed_by value as text: itself, or an object's type."""
    if isinstance(value, dict):
        value = value.get("type") or value.get("name")
    return value if isinstance(value, str) else None


class Activity(Source):
    name = "stripe-activity"
    label = "Stripe activity"
    logsources = ({"product": "stripe", "service": "activity"},)
    fields = ("type", "livemode", "account", "actor_type", "actor_email", "actor_key", "details_type",
              "related_object", "related_type", "request_id", "client_ip", "country", "city", "region",
              "risk_signals", "risk_signal_count", "roles", "surface", "user_agent", "api_key_id", "api_key_name",
              "api_key_type", "api_key_expires", "api_key_ip_allowlist", "api_key_managed_by", "export_type")
    personal = ("actor_email",)
    sparse = ("actor_email", "actor_key", "details_type", "related_object", "related_type", "request_id",
              "client_ip", "country", "city", "region", "risk_signals", "risk_signal_count", "roles", "surface",
              "user_agent", "api_key_id", "api_key_name", "api_key_type", "api_key_expires", "api_key_ip_allowlist",
              "api_key_managed_by", "export_type")
    scrubs = True
    # collect.py reads every page of the log (its order is not known), which reaches back six months: the hunt keeps
    # the window it read for, so a run reports its own window, not the whole log again.
    collection_window = True

    def scrub(self, text):
        """The record's text with every entry in it through hide_record and any new_key at any depth hidden: the text
        is a whole line, which can be a page or a list of entries. Written again only when that changed it."""
        if "details" not in text and NEW_KEY not in text:
            return text
        try:
            value = json.loads(text)
        except (ValueError, RecursionError):
            return redact.redact_text(text)
        hidden = hide_all(value)
        return text if hidden == value else json.dumps(hidden, sort_keys=True)

    def unwrap(self, value):
        if isinstance(value, list):
            for item in value:
                yield from self.unwrap(item)
        elif isinstance(value, dict):
            if isinstance(value.get("data"), list) and value.get("object") != "v2.iam.activity_log":
                yield from self.unwrap(value["data"])
            else:
                yield value

    def record_id(self, record):
        return plain_id(record.get("id"))

    def recognise(self, record):
        return record.get("object") == "v2.iam.activity_log" or (
            str(record.get("id", "")).startswith("accact_") and isinstance(record.get("type"), str))

    def normalise(self, record):
        record = hide_record(record)
        c = [record]
        related = dig(record, "related_object")
        request = record.get("request")
        details = record.get("details") if isinstance(record.get("details"), dict) else {}
        access = details.get("user_access") if isinstance(details.get("user_access"), dict) else {}
        key = details.get("api_key") if isinstance(details.get("api_key"), dict) else {}
        signals, count = _signals(dig(access, "risk.signals"))
        roles = access.get("roles")
        fields = {
            "type": _text(record.get("type")),
            "livemode": record.get("livemode") if isinstance(record.get("livemode"), bool) else None,
            "account": _text(pick(c, ("context", "context.account", "account"))),
            "actor_type": _text(pick(c, ("actor.type",))),
            "actor_email": _text(pick(c, ("actor.user.email",))),
            "actor_key": _text(pick(c, ("actor.api_key.id", "actor.api_key"))),
            "details_type": _text(pick(c, ("details.type",))),
            "related_object": _text(related) or _text(dig(record, "related_object.id")),
            "related_type": _text(dig(record, "related_object.type")) if isinstance(related, dict) else None,
            "request_id": _text(request) or _text(request.get("id") if isinstance(request, dict) else None),
            # A dashboard sign-in (details.user_access).
            "client_ip": _ip(dig(access, "network.ip_address")),
            "country": _text(dig(access, "network.country")),
            "city": _text(dig(access, "network.city")),
            "region": _text(dig(access, "network.region")),
            "risk_signals": signals,
            "risk_signal_count": count,
            "roles": [role for role in roles if isinstance(role, str)] if isinstance(roles, list) else _text(roles),
            "surface": _text(access.get("surface")),
            "user_agent": _text(dig(access, "dashboard_client.user_agent")) or _text(access.get("dashboard_client")),
            # An API key (details.api_key); new_key is never read.
            "api_key_id": _text(key.get("id")) or (_text(dig(record, "related_object.id")) if _text(
                dig(record, "related_object.type")) == "api_key" else None),
            "api_key_name": _text(key.get("name")),
            "api_key_type": _text(key.get("type")),
            "api_key_expires": _is_set(key, "expires_at"),
            "api_key_ip_allowlist": _is_set(key, "ip_allowlist"),
            "api_key_managed_by": _named(key.get("managed_by")),
            "export_type": _text(dig(details, "data_export.type")),
        }
        return clean(fields), parse_time(record.get("created"))

    def summary(self, fields):
        text = fields.get("type") or "activity"
        who = fields.get("actor_email") or fields.get("actor_key") or fields.get("actor_type")
        if who:
            text += " by %s" % who
        where = ", ".join(part for part in (fields.get("city"), fields.get("country")) if part)
        if fields.get("client_ip"):
            text += " from %s" % fields["client_ip"] + (" (%s)" % where if where else "")
        if fields.get("risk_signal_count"):
            text += ", risk signals: %s" % (fields.get("risk_signals") or fields["risk_signal_count"])
        if fields.get("api_key_name") or fields.get("api_key_type"):
            text += ", key %s" % " ".join(part for part in (fields.get("api_key_type"), fields.get("api_key_name"))
                                          if part)
        if fields.get("export_type"):
            text += ", export of %s" % fields["export_type"]
        if fields.get("related_object"):
            text += ", %s" % fields["related_object"]
        if fields.get("livemode") is not None:
            text += " (live)" if fields["livemode"] else " (sandbox)"
        return text


EVENTS = Events()
ACTIVITY = Activity()
