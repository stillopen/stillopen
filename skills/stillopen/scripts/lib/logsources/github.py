"""GitHub: a repository's events, and its deploy keys, webhooks, Actions secrets and workflow
runs, each turned into an event.

From `gh api` (or the REST API): GET /repos/{o}/{r}/events (the last 30 days, at most 300
events), /keys, /hooks, /actions/secrets, /environments/{env}/secrets and /actions/runs, as
saved replies (lists, or objects holding `secrets` or `workflow_runs`), or JSON lines of
single items. `record` says which: event, deploy_key, webhook, secret or workflow_run.

The settings are read as they stand, so each becomes one event at the time it last changed:
a deploy key when it was added, a webhook or secret when it was last updated, a run when it
started. A webhook's address can hold a secret in its path (chat services put one there), so
only its host and a short hash of the whole address are kept, in its fields and in the record's
text; the same hash in two reads means the address did not change. A secret is known only by its container, so the reply's `secrets`
list marks its items. Field names follow GitHub's REST reference as of December 2026; the
events' payloads were slimmed in October 2025 and are read for what they still hold.
"""
import hashlib
import json
from urllib.parse import urlsplit

from lib.logsources.base import Source, as_int, clean, pick, plain_id
from lib.timeparse import parse_time

SECRET_MARK = "_stillopen_list"   # set by unwrap on the items of a {"secrets": [...]} reply


def url_hash(url):
    """A short, stable stand-in for an address that may hold a secret."""
    return "sha256:" + hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]


def _repo_from_api_url(url):
    """owner/repo from https://api.github.com/repos/owner/repo/..., else None."""
    if not isinstance(url, str):
        return None
    parts = urlsplit(url).path.strip("/").split("/")
    return "/".join(parts[1:3]) if len(parts) >= 3 and parts[0] == "repos" else None


def _login(value):
    if isinstance(value, dict):
        value = value.get("login")
    return value if isinstance(value, str) else None


def _text(value):
    return value if isinstance(value, str) else None


def _bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, str)) and str(value) in ("0", "1"):
        return str(value) == "1"
    return None


def _hide_hook_urls(value, depth=0):
    """Replace, in place, the address of every webhook inside a parsed value; True when one was."""
    changed = False
    if depth > 20:
        return False
    if isinstance(value, list):
        for item in value:
            changed = _hide_hook_urls(item, depth + 1) or changed
    elif isinstance(value, dict):
        config = value.get("config")
        if kind_of(value) == "webhook" and isinstance(config.get("url"), str):
            config["url"] = url_hash(config["url"])
            changed = True
        for item in value.values():
            if isinstance(item, (dict, list)):
                changed = _hide_hook_urls(item, depth + 1) or changed
    return changed


def kind_of(record):
    """What a record is: event, deploy_key, webhook, secret, workflow_run, or None."""
    if record.get(SECRET_MARK) == "secrets":
        return "secret"
    kind = record.get("type")
    if isinstance(kind, str) and kind.endswith("Event") and "actor" in record and "created_at" in record:
        return "event"
    if "read_only" in record and "key" in record:
        return "deploy_key"
    if isinstance(record.get("config"), dict) and isinstance(record.get("events"), list):
        return "webhook"
    if "workflow_id" in record and ("run_attempt" in record or "run_number" in record):
        return "workflow_run"
    return None


class Events(Source):
    name = "github-events"
    label = "GitHub repository"
    logsources = ({"product": "github", "service": "events"},)
    fields = ("record", "type", "action", "actor", "repo", "ref", "ref_type", "member", "release_tag", "key_id",
              "key_title", "read_only", "hook_id", "hook_host", "hook_url_hash", "insecure_ssl", "active",
              "hook_events", "secret_name", "secret_changed", "run_id", "workflow", "run_event", "path",
              "head_branch", "head_repository", "from_fork", "triggering_actor", "run_attempt", "conclusion", "public",
              "standing")
    personal = ("actor", "member", "triggering_actor")
    # A branch called main stays main in the report though someone's login is main; a repository's owner is a login.
    identifiers = ("record", "type", "action", "ref", "ref_type", "release_tag", "key_title", "hook_host",
                   "hook_url_hash", "hook_events", "secret_name", "workflow", "run_event", "path", "head_branch",
                   "conclusion")
    owned = ("repo", "head_repository")
    scrubs = True
    text_keys = True   # settings and runs carry no id the hunt keeps; a repository has few of them
    collection_window = True   # GitHub gives 30 days of events whatever the window asked for
    settings = True   # deploy keys, webhooks and secrets, timed by their last change
    # Each field belongs to one kind of record; a rule about a kind says so when no record of it was read.
    sparse = ("action", "ref", "ref_type", "member", "release_tag", "key_title", "hook_events", "head_branch",
              "head_repository", "from_fork", "triggering_actor", "conclusion", "repo", "public", "standing")
    SETTINGS = ("deploy_key", "webhook", "secret")

    def unwrap(self, value):
        if isinstance(value, list):
            for item in value:
                yield from self.unwrap(item)
        elif isinstance(value, dict):
            if isinstance(value.get("secrets"), list):
                for item in value["secrets"]:
                    if isinstance(item, dict):
                        yield dict(item, **{SECRET_MARK: "secrets"})
            elif isinstance(value.get("workflow_runs"), list):
                yield from self.unwrap(value["workflow_runs"])
            elif isinstance(value.get("environments"), list):
                return   # the list of environments, read only to find their secrets
            else:
                yield value

    def recognise(self, record):
        return kind_of(record) is not None

    def record_id(self, record):
        """An event's id. Settings and runs are known by their text: a webhook read twice unchanged is one record,
        and changed it is two."""
        return plain_id(record.get("id")) if kind_of(record) == "event" else None

    def standing(self, fields):
        """Deploy keys, webhooks and secrets are read as they stand, timed when they were added or last changed."""
        return fields.get("record") in self.SETTINGS

    def scrub(self, text):
        """The record's text with each webhook's address replaced by its hash, as in its fields."""
        if '"config"' not in text:
            return text
        try:
            value = json.loads(text)
        except (ValueError, RecursionError):
            return text
        return json.dumps(value, sort_keys=True) if _hide_hook_urls(value) else text

    def normalise(self, record):
        kind = kind_of(record)
        if kind is None:
            return None, None
        return getattr(self, "_" + kind)(record)

    def _event(self, record):
        c = [record]
        payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
        fields = {
            "record": "event",
            "type": record.get("type"),
            "action": _text(payload.get("action")),
            "actor": _login(record.get("actor")),
            "repo": _text(pick(c, ("repo.name",))),
            "ref": _text(payload.get("ref")),
            "ref_type": _text(payload.get("ref_type")),
            "member": _login(payload.get("member")),
            "release_tag": _text(pick([payload], ("release.tag_name",))),
            "public": record.get("public") if isinstance(record.get("public"), bool) else None,
        }
        return clean(fields), parse_time(record.get("created_at"))

    def _deploy_key(self, record):
        fields = {
            "record": "deploy_key",
            "actor": _login(record.get("added_by")),
            "repo": _repo_from_api_url(record.get("url")),
            "key_id": as_int(record.get("id")),
            "key_title": _text(record.get("title")),
            "read_only": _bool(record.get("read_only")),
        }
        return clean(fields), parse_time(record.get("created_at"))

    def _webhook(self, record):
        config = record["config"]
        url = _text(config.get("url"))
        fields = {
            "record": "webhook",
            "repo": _repo_from_api_url(record.get("url")),
            "hook_id": as_int(record.get("id")),
            "hook_host": urlsplit(url).hostname if url else None,
            "hook_url_hash": url_hash(url) if url else None,
            "insecure_ssl": _bool(config.get("insecure_ssl")),
            "active": _bool(record.get("active")),
            "hook_events": [item for item in record.get("events") if isinstance(item, str)],
        }
        return clean(fields), parse_time(record.get("updated_at") or record.get("created_at"))

    def _secret(self, record):
        created, updated = parse_time(record.get("created_at")), parse_time(record.get("updated_at"))
        fields = {
            "record": "secret",
            "secret_name": _text(record.get("name")),
            "secret_changed": (updated > created) if created is not None and updated is not None else None,
        }
        return clean(fields), updated if updated is not None else created

    def _workflow_run(self, record):
        c = [record]
        head = _text(pick(c, ("head_repository.full_name",)))
        base = _text(pick(c, ("repository.full_name",)))
        fields = {
            "record": "workflow_run",
            "repo": base,
            "run_id": as_int(record.get("id")),
            "workflow": _text(record.get("name")),
            "run_event": _text(record.get("event")),
            "path": _text(record.get("path")),
            "head_branch": _text(record.get("head_branch")),
            "head_repository": head,
            "from_fork": (head != base) if head and base else None,
            "actor": _login(record.get("actor")),
            "triggering_actor": _login(record.get("triggering_actor")),
            "run_attempt": as_int(record.get("run_attempt")),
            "conclusion": _text(record.get("conclusion")),
        }
        return clean(fields), parse_time(record.get("run_started_at") or record.get("created_at"))

    def summary(self, fields):
        kind = fields.get("record")
        who = " by %s" % fields["actor"] if fields.get("actor") else ""
        if kind == "event":
            text = fields.get("type") or "event"
            detail = [fields.get("action"), fields.get("ref_type"), fields.get("ref"), fields.get("member"),
                      fields.get("release_tag")]
            detail = " ".join(str(part) for part in detail if part)
            return text + (" " + detail if detail else "") + who
        if kind == "deploy_key":
            access = "read-only" if fields.get("read_only") else "read and write" if fields.get(
                "read_only") is False else "access unknown"
            return "deploy key %s (%s)%s" % (fields.get("key_title") or fields.get("key_id") or "?", access, who)
        if kind == "webhook":
            text = "webhook %s to %s" % (fields.get("hook_id") or "?", fields.get("hook_host") or "?")
            if fields.get("insecure_ssl"):
                text += ", certificate checks off"
            if fields.get("active") is False:
                text += ", inactive"
            return text
        if kind == "secret":
            return "Actions secret %s%s" % (fields.get("secret_name") or "?",
                                            " updated" if fields.get("secret_changed") else "")
        if kind == "workflow_run":
            text = "workflow run %s on %s" % (fields.get("workflow") or fields.get("path") or "?",
                                              fields.get("run_event") or "?")
            if fields.get("from_fork"):
                text += " from %s" % fields.get("head_repository")
            return text + who
        return "GitHub record"


EVENTS = Events()
