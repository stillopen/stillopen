"""Vercel's activity log: who changed what in the team and its projects.

From `vercel activity --all --json` (an object with `events` and `scope`), the REST API's
GET /v3/events (`{"events": [...]}`), a list of events, or JSON lines of single events.
Each event has an id, a type (env-variable-read:cli:env:pull, user-token-created, ...),
createdAt in milliseconds, the text the dashboard shows, and who did it: principalId and
principal {type, username, email}, userId, tokenId when a token was used, and viaIds (with
via, the same principals as objects {uid, type, username, ...}). The
payload (with the project) comes only when asked for, so the project is read from the
payload or from the event's own fields, when either has it. Events carry no IP address.
Field names follow Vercel's REST reference as of December 2026; they have not yet been
checked against live output.
"""
from lib.logsources.base import Source, clean, first_text, pick, plain_id
from lib.timeparse import parse_time


def _texts(value, keys):
    """The text items of a list, or each item's first key that has a value when the items are objects."""
    if not isinstance(value, list):
        return []
    out = []
    for item in value:
        if isinstance(item, dict):
            item = next((item[key] for key in keys if item.get(key) not in (None, "")), None)
        if isinstance(item, (str, int)) and not isinstance(item, bool) and str(item) not in out:
            out.append(str(item))
    return out


class VercelActivity(Source):
    name = "vercel-activity"
    label = "Vercel activity"
    logsources = ({"product": "vercel", "service": "activity"},)
    fields = ("type", "text", "principal_id", "principal_type", "principal", "principal_email", "user_id",
              "token_id", "via", "session_id", "request_id", "project")
    personal = ("principal", "principal_email")
    sparse = ("principal_email", "token_id", "via", "session_id", "request_id")

    def unwrap(self, value):
        if isinstance(value, list):
            for item in value:
                yield from self.unwrap(item)
        elif isinstance(value, dict):
            if isinstance(value.get("events"), list):
                yield from self.unwrap(value["events"])
            else:
                yield value

    def record_id(self, record):
        return plain_id(record.get("id"))

    def recognise(self, record):
        return (isinstance(record.get("type"), str) and record.get("createdAt") is not None
                and any(key in record for key in ("principalId", "principal", "userId", "text")))

    def normalise(self, record):
        c = [record]
        principal = record.get("principal") if isinstance(record.get("principal"), dict) else {}
        fields = {
            "type": record.get("type") if isinstance(record.get("type"), str) else None,
            "text": first_text(record.get("text")),
            "principal_id": pick(c, ("principalId", "principal.id")),
            "principal_type": principal.get("type"),
            "principal": principal.get("username") or principal.get("slug") or principal.get("name"),
            "principal_email": principal.get("email"),
            "user_id": pick(c, ("userId",)),
            "token_id": pick(c, ("tokenId",)),
            # viaIds holds the ids; via is their metadata, objects whose id is uid in Vercel's reference.
            "via": _texts(record.get("viaIds"), ("id",)) or _texts(record.get("via"), ("uid", "id")),
            "session_id": pick(c, ("sessionId",)),
            "request_id": pick(c, ("requestId",)),
            "project": pick(c, ("payload.projectName", "payload.project.name", "projectName", "payload.projectId",
                                "projectId")),
        }
        return clean(fields), parse_time(record.get("createdAt"))

    def summary(self, fields):
        text = fields.get("text") or fields.get("type") or "activity"
        if fields.get("text") and fields.get("type"):
            text = "%s: %s" % (fields["type"], fields["text"])
        if fields.get("token_id"):
            text += " (with token %s)" % fields["token_id"]
        return text


VERCEL_ACTIVITY = VercelActivity()
