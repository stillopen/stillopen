"""What every log source provides, and helpers they share."""
import json
import re
from urllib.parse import parse_qs, urlsplit

from lib.fieldpath import MISSING, first, leaves


class Source:
    """One kind of log. Subclasses set the attributes and implement recognise and normalise."""

    name = ""
    logsources = ()   # the Sigma logsource mappings this source satisfies
    fields = ()       # canonical fields it can produce; None means any (app logs)
    personal = ()     # fields that hold personal data, for the report's pseudonyms
    identifiers = ()  # fields that name things (a branch, a tag, a path): pseudonyms never replace words inside them
    owned = ()        # owner/name fields: the owner becomes a pseudonym when it is a person's value
    sparse = ()       # fields only some kinds of record carry; never counted as missing
    text = False      # True: one record per text line; False: JSON
    label = ""        # how the report names it
    kind = None       # the field naming what happened, when the owner chooses what to log (app logs: event)
    scrubs = False    # True: scrub() hides secrets in the record's text before keyword searches see it
    text_keys = False  # True: a record without an id is known by its text, to read it once (few, small records)
    settings = False   # True: some records are settings read as they stand (standing()), timed by their last change

    def unwrap(self, value):
        """The records inside one parsed JSON value (a line or a whole file)."""
        if isinstance(value, list):
            for item in value:
                yield from self.unwrap(item)
        elif isinstance(value, dict):
            yield value

    def recognise(self, record):
        raise NotImplementedError

    def normalise(self, record):
        """(canonical fields without empty values, epoch seconds or None)."""
        raise NotImplementedError

    def summary(self, fields):
        raise NotImplementedError

    def scrub(self, text):
        """The record's text with what normalise hides hidden here too (only when scrubs is True)."""
        return text

    def record_id(self, record):
        """The record's own id, which another copy of the same record carries too (a Supabase row's id, a Stripe
        event's), as text; None when the source has none, and the hunt then knows a record by its text."""
        return None

    collection_window = False   # True: the provider keeps more history than was asked for (GitHub's 30 days)

    def standing(self, fields):
        """True when the event is a setting read as it stands (a deploy key, a webhook), timed when it was added or
        last changed rather than when something happened. A setting is reported on every run, whatever the window;
        one added or changed before the window's start is labelled standing."""
        return False

    def foreign(self, record):
        """True when the record says it belongs to another source (a Supabase record naming another log table):
        it is skipped, never read as this source."""
        return False

    def seen(self, fields):
        """The field names an event shows, for the blind-rule check."""
        return set(fields) if self.fields is not None else leaves(fields)

    def satisfies(self, logsource):
        wanted = {key: logsource[key] for key in ("category", "product", "service") if key in logsource}
        return bool(wanted) and any(all(option.get(key) == value for key, value in wanted.items())
                                    for option in self.logsources)


def pick(containers, paths):
    """The first value found for any path in any container, or None."""
    for container in containers:
        found = first(container, paths)
        if found is not MISSING:
            return found
    return None


def plain_id(value):
    """An id as text: a non-empty string or an integer, else None."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    return str(value) or None


def as_int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def as_number(value):
    """An int or float from a number or its text, else None."""
    whole = as_int(value)
    if whole is not None:
        return whole
    if isinstance(value, float):
        return value
    if isinstance(value, str):
        try:
            found = float(value.strip())
        except ValueError:
            return None
        return found if found == found and found not in (float("inf"), float("-inf")) else None
    return None


def unquoted(value):
    """A text value without the JSON quotes a flattened attribute map can keep ('"GET"' is GET)."""
    if isinstance(value, str) and len(value) >= 2 and value[0] == value[-1] == '"':
        try:
            found = json.loads(value)
        except ValueError:
            return value
        return found if isinstance(found, str) else value
    return value


def first_text(value):
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None:
        return None
    return str(value)


def last_address(value):
    """The last address in a forwarded-for style list: the one the provider's own proxy wrote.
    Earlier entries come from the client and can be forged."""
    text = first_text(value)
    if not text:
        return None
    return text.split(",")[-1].strip() or None


_ABSOLUTE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def split_url(value):
    """(path, query) from a path or URL; query without the leading ?. Only text that starts with a scheme is a URL
    (an absolute-form target); a path that starts with // is a path (RFC 9110's absolute-path allows empty segments),
    so //api/admin?next=https://x.example keeps //api/admin. A URL urlsplit refuses (http://[::1/x) is split as text."""
    text = first_text(value)
    if not text:
        return None, None
    if _ABSOLUTE.match(text):
        try:
            parts = urlsplit(text)
        except ValueError:
            parts = None
        if parts is not None:
            return parts.path or "/", parts.query or None
    path, _, query = text.partition("?")
    return path or None, query or None


def query_param(query, name):
    if not query:
        return None
    values = parse_qs(query, keep_blank_values=True).get(name)
    return values[0] if values else None


def host_of(url):
    if not url:
        return None
    try:
        return urlsplit(url if "://" in url else "//" + url).hostname
    except ValueError:
        return None


def record_text(value):
    """A parsed record written again as text, for keyword searches (Sigma keywords read it as the record's text).
    Letters outside ASCII stay as they are, not as \\u escapes, so a keyword matches a record from a whole-file JSON
    export as it matches the same record read from a line."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def clean(fields):
    return {key: value for key, value in fields.items() if value is not None and value != "" and value != []}


def joined(*parts):
    return " ".join(str(part) for part in parts if part not in (None, ""))
