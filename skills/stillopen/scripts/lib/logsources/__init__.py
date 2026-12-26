"""The log sources, and reading log files into events.

An event is a dict of canonical fields plus `_time` (epoch seconds), `_source`,
`_ref` (where the raw record is: `path:line`, or `path#n` for the n-th record of a
whole-file JSON document), `_raw` (the record's text, for keyword searches) and `_id`
(the record's own id, or None; see Repeats).
"""
import gzip
import hashlib
import io
import json
import os
import zlib

from lib.logsources.app import APP
from lib.logsources.base import record_text
from lib.logsources.github import EVENTS as GITHUB
from lib.logsources.stripe import ACTIVITY, EVENTS
from lib.logsources.supabase import API, AUTH
from lib.logsources.supabase_audit import AUTH_AUDIT
from lib.logsources.supabase_services import FUNCTIONS, POOLER, POSTGRES, STORAGE
from lib.logsources.vercel_activity import VERCEL_ACTIVITY
from lib.logsources.web import ACCESS, VERCEL

SOURCES = {source.name: source for source in (AUTH, AUTH_AUDIT, API, POSTGRES, POOLER, STORAGE, FUNCTIONS, VERCEL, VERCEL_ACTIVITY,
                                              EVENTS, ACTIVITY, GITHUB, ACCESS, APP)}
SNIFF = 20
READABLE = (".json", ".jsonl", ".ndjson", ".log", ".txt", ".gz")
MAX_LINE = 1000000          # characters; a longer line is skipped and counted
MAX_DOCUMENT = 256000000    # characters for a whole-file JSON document
DAMAGED = (EOFError, OSError, zlib.error, UnicodeDecodeError)
# What one odd record can raise while it is recognised or read (an integer time too large for a float raises
# OverflowError): the record is skipped and counted, and the file, the sniff and the hunt go on.
RECORD_ERRORS = (AttributeError, TypeError, ValueError, RecursionError, ArithmeticError)


def get(name):
    if name not in SOURCES:
        raise ValueError("unknown log source %s (known: %s)" % (name, ", ".join(SOURCES)))
    return SOURCES[name]


def for_logsource(logsource):
    """The sources that satisfy a Sigma logsource mapping."""
    return [source for source in SOURCES.values() if source.satisfies(logsource)]


def open_text(path):
    """A log file as text; a UTF-8 byte-order mark at its start is not part of its first record."""
    if path.endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8-sig", errors="replace")
    return open(path, "r", encoding="utf-8-sig", errors="replace")


def _whole_file(handle):
    text = handle.read(MAX_DOCUMENT + 1)
    if len(text) > MAX_DOCUMENT:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _lines(handle, first=1):
    """(line number, text without its line ending), or None for a line longer than MAX_LINE."""
    number = first - 1
    while True:
        line = handle.readline(MAX_LINE + 1)
        if not line:
            return
        number += 1
        if line.startswith("\ufeff"):
            line = line[1:]     # a byte-order mark at a line's start: files written on Windows, then joined
        if len(line) > MAX_LINE and not line.endswith("\n"):
            while True:
                rest = handle.readline(MAX_LINE + 1)
                if not rest or rest.endswith("\n"):
                    break
            yield number, None
            continue
        yield number, line.rstrip("\r\n")


def _document(handle):
    """True when a JSON file is one whole document (an array or an object over several
    lines, an array on one line of its own, or one line too long to be a record), not one
    value a line. A first line that parses on its own is a line of its own: an object
    always, an array when more lines follow it, so a file of arrays, one a line (Vercel's
    JSON drains send each batch as an array), is read a line at a time. Lines are read
    whole (up to MAX_LINE). Leaves the handle at the start."""
    head = handle.read(4096)
    handle.seek(0)
    stripped = head.lstrip()
    if not stripped.startswith(("[", "{")):
        return False
    whole = not _parses(_next_line(handle).strip())
    if not whole and stripped.startswith("["):
        whole = not _next_line(handle).strip()
    handle.seek(0)
    return whole


def _next_line(handle):
    """The next line that is not blank (up to MAX_LINE characters of it), or "" at the end."""
    line = ""
    while not line.strip():
        line = handle.readline(MAX_LINE + 1)
        if not line:
            return ""
    return line


def raw_records(path, label, source, part=None):
    """Yield (ref, record or None, raw text). None marks a line that could not be read.
    `part` is (start byte, end byte, number of its first line), from parts_of: a slice of a
    file read a line at a time, numbered as reading the whole file numbers it."""
    if part is not None:
        start, end, first = part
        with _part_handle(path, start, end) as handle:
            yield from _line_records(handle, label, source, first)
        return
    with open_text(path) as handle:
        if not source.text and _document(handle):
            yield from _from_document(handle, label, source)
            return
        yield from _line_records(handle, label, source)


def _line_records(handle, label, source, first=1):
    if source.text:
        for number, line in _lines(handle, first):
            if line is None:
                yield "%s:%d" % (label, number), None, ""
            elif line.strip():
                yield "%s:%d" % (label, number), line, line
        return
    for number, line in _lines(handle, first):
        ref = "%s:%d" % (label, number)
        if line is None:
            yield ref, None, ""
            continue
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):
            yield ref, None, line
            continue
        records = list(source.unwrap(value))
        for index, record in enumerate(records, start=1):
            text = line if len(records) == 1 else record_text(record)
            yield (ref if len(records) == 1 else "%s#%d" % (ref, index)), record, text


def _part_handle(path, start, end):
    with open(path, "rb") as raw:
        raw.seek(start)
        data = raw.read(end - start)
    return io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="replace")   # _lines reads past a mark


BLOCK = 8 * 1024 * 1024


def parts_of(path, source, part_bytes):
    """[None] to read the file whole, or its line-aligned parts as (start, end, first line).
    Only a plain file read a line at a time and bigger than part_bytes is split; each part
    starts just after a newline. Line numbers count line endings as text mode reads them:
    a newline, a carriage return and newline, or a carriage return alone."""
    size = os.path.getsize(path)
    if size <= part_bytes or path.endswith(".gz"):
        return [None]
    if not source.text:
        with open_text(path) as handle:
            if _document(handle):
                return [None]
    bounds = [0]
    with open(path, "rb") as raw:
        while bounds[-1] + part_bytes < size:
            raw.seek(bounds[-1] + part_bytes - 1)
            at = raw.tell()
            cut = None
            while cut is None:
                block = raw.read(1 << 16)
                if not block:
                    break
                found = block.find(b"\n")
                if found >= 0:
                    cut = at + found + 1
                at += len(block)
            if cut is None or cut >= size:
                break
            bounds.append(cut)
    bounds.append(size)
    firsts = _first_lines(path, bounds[1:-1])
    return [(bounds[i], bounds[i + 1], first) for i, first in enumerate([1] + firsts)]


def _first_lines(path, cuts):
    """The number of the line starting at each cut (each just after a newline)."""
    out = []
    count = 0
    position = 0
    pending_cr = False
    with open(path, "rb") as raw:
        for cut in cuts:
            while position < cut:
                block = raw.read(min(BLOCK, cut - position))
                if not block:
                    break
                if pending_cr and block[:1] == b"\n":
                    count -= 1
                count += block.count(b"\n") + block.count(b"\r") - block.count(b"\r\n")
                pending_cr = block[-1:] == b"\r"
                position += len(block)
            out.append(count + 1)
    return out


def _parses(line):
    try:
        json.loads(line)
        return True
    except (ValueError, RecursionError):
        return False


def _from_document(handle, label, source):
    value = _whole_file(handle)
    if value is None:
        yield "%s:1" % label, None, ""
        return
    for index, record in enumerate(source.unwrap(value), start=1):
        yield "%s#%d" % (label, index), record, record_text(record)


def folder_source(rel_path):
    """The source named by a folder in the path, as collect.py writes them."""
    parts = rel_path.replace("\\", "/").split("/")[:-1]
    for part in parts:
        if part in SOURCES:
            return part
    return None


def sniff(path):
    """The source that recognises the most of the first records, if it recognises most of what it read."""
    best, best_score = None, 0
    for source in SOURCES.values():
        if source is APP:
            continue
        score, seen = _score(path, source)
        if score > best_score and score * 2 > seen:
            best, best_score = source.name, score
    if best:
        return best
    score, seen = _score(path, APP)
    if seen and score * 2 > seen:
        return APP.name
    return None


def _score(path, source):
    score = seen = 0
    try:
        for _ref, record, _text in raw_records(path, "sniff", source):
            if record is None:
                continue
            seen += 1
            try:
                score += 1 if source.recognise(record) else 0
            except RECORD_ERRORS:
                pass
            if seen >= SNIFF:
                break
    except DAMAGED + (RecursionError, ValueError):
        return score, seen
    return score, seen


def to_event(source, ref, record, text):
    """One event, or None when the record has no readable time or belongs to another source (a file mixing
    Supabase log tables: what the sniffed source does not read is skipped and counted, text and all)."""
    if source.foreign(record):
        return None
    fields, when = source.normalise(record)
    if fields is None or when is None:
        return None
    event = dict(fields)
    if source.scrubs:
        text = source.scrub(text)
    event.update({"_time": when, "_source": source.name, "_ref": ref, "_raw": text, "_id": source.record_id(record)})
    return event


def record_key(event):
    """("id", digest) for an event whose record has its own id; ("text", digest) of the record's text when its source
    knows records by their text (Source.text_keys); else None. A record with no key is never taken for a repeat, so
    the hunt keeps nothing for each line of an access log or another source without ids, and its memory stays
    constant however long the logs are."""
    if event.get("_id") is not None:
        kind, value = "id", event["_id"]
    elif get(event["_source"]).text_keys:
        kind, value = "text", event.get("_raw") or ""
    else:
        return None
    digest = hashlib.blake2b(("%s\0%s" % (event["_source"], value)).encode("utf-8", "replace"), digest_size=8)
    return kind, digest.digest()


class Repeats:
    """The records one hunt has read, so that a record read twice (two collections that overlap, a file copied into
    the logs folder twice) counts once. A record with its own id (a Supabase row's, a Stripe event's, a Vercel
    request's or activity event's, a GitHub event's) is read once. One known by its text (record_key) is dropped only when a
    file other than the first one that held it holds it again: inside one file the same record twice is two events.
    At most max_texts texts are kept; past that, a text seen for the first time is not kept, so memory stays
    bounded and a later repeat of it counts again."""

    MAX_TEXTS = 100000

    def __init__(self, max_texts=MAX_TEXTS):
        self.ids = set()
        self.texts = {}
        self.max_texts = max_texts

    def repeat(self, label, kind, digest):
        """True when the record was already read; else it is noted as read from the file `label`."""
        if kind == "id":
            if digest in self.ids:
                return True
            self.ids.add(digest)
            return False
        known = self.texts.get(digest)
        if known is not None:
            return known != label
        if len(self.texts) < self.max_texts:
            self.texts[digest] = label
        return False


class FileReader:
    """Reads one file as events and counts what it skipped."""

    def __init__(self, path, label, source_name, part=None):
        self.path = path
        self.label = label
        self.source = get(source_name)
        self.part = part
        self.events = 0
        self.skipped = 0
        self.skipped_refs = []
        self.error = None

    def __iter__(self):
        records = raw_records(self.path, self.label, self.source, self.part)
        while True:
            try:
                ref, record, text = next(records)
            except StopIteration:
                return
            except DAMAGED as exc:
                self.error = "stopped reading %s: the file ends early or is damaged (%s)" % (
                    self.label, type(exc).__name__)
                return
            event = None
            if record is not None:
                try:
                    event = to_event(self.source, ref, record, text)
                except RECORD_ERRORS:
                    event = None
            if event is None:
                self.skipped += 1
                if len(self.skipped_refs) < 3:
                    self.skipped_refs.append(ref)
                continue
            self.events += 1
            yield event


def events_from_records(source_name, records, label="test"):
    """Events from raw records already in memory (dicts or text lines), for rule tests."""
    source = get(source_name)
    out = []
    for number, value in enumerate(records, start=1):
        values = [value] if source.text else list(source.unwrap(value))
        for record in values:
            text = record if isinstance(record, str) else record_text(record)
            event = to_event(source, "%s:%d" % (label, number), record, text)
            if event is not None:
                out.append(event)
    return out


def plan_files(root, forced=()):
    """(files to read as (path, label, source), files not read as {path, reason})."""
    overrides = []
    for name, path in forced:
        get(name)
        full = path if os.path.isabs(path) else os.path.join(root, path)
        overrides.append((os.path.normcase(os.path.abspath(full)), name))
    files, skipped = [], []
    unlisted = []
    for path, rel in find_files(root, unlisted.append):
        normal = os.path.normcase(os.path.abspath(path))
        source = next((name for prefix, name in overrides
                       if normal == prefix or normal.startswith(prefix.rstrip("\\/") + os.sep)), None)
        source = source or folder_source(rel) or sniff(path)
        if source:
            files.append((path, rel, source))
        else:
            skipped.append({"path": rel, "reason": "not a log format this tool knows"})
    for error in unlisted:
        if os.path.abspath(error.filename or root) == os.path.abspath(root):
            raise error         # the logs folder itself: a hunt over nothing is no hunt
        skipped.append({"path": os.path.relpath(error.filename, root).replace("\\", "/") + "/",
                        "reason": "the folder could not be read"})
    return files, skipped


def forced_sources(values):
    """--source NAME=PATH values as (name, path) pairs."""
    out = []
    for value in values or ():
        if "=" not in value:
            raise ValueError("--source needs NAME=PATH, such as webserver=nginx/access.log")
        name, path = value.split("=", 1)
        out.append((name, path))
    return out


def find_files(root, onerror=None):
    """Every readable file under root, as (absolute path, path relative to root), sorted. onerror is given the OSError
    of each folder that cannot be listed."""
    found = []
    if os.path.isfile(root):
        return [(root, os.path.basename(root))]
    for folder, dirs, names in os.walk(root, onerror=onerror):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(names):
            if name.startswith(".") or name in ("collect.json", "hunt.config.json"):
                continue
            if name.lower().endswith(READABLE):
                path = os.path.join(folder, name)
                found.append((path, os.path.relpath(path, root).replace("\\", "/")))
    return found
