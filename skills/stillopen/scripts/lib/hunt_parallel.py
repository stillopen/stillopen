"""Read logs and run the detection rules, in this process or in several.

scan_files() gives the detection matches, the per-source Stats and what each file held.
With several workers the files are shared out whole, and a big file read a line at a time
is cut into line-aligned parts (logsources.parts_of). Each worker builds the rules from
the same recipe, reads its parts and runs the detection rules; this process merges the
parts back in file order. Correlations run afterwards over the merged matches
(hunt_engine.finish), so the hunt's result is the same with one worker or many.

A record read twice counts once (logsources.Repeats). Each part notes the ref, time and record
key of every event that has a key (logsources.record_key), so a source without ids costs nothing
per event; the merge, in file order, takes a repeat out of the part's counts and matches.
A repeat is the same record, so the fields, times and kinds the part saw stay as they were.
"""
import concurrent.futures
import multiprocessing
import os

from lib import hunt_engine, hunt_rules, logsources

PART_BYTES = 8 * 1024 * 1024
MAX_WORKERS = 4


def default_workers():
    return max(1, min(MAX_WORKERS, os.cpu_count() or 1))


def _bound(first, second, pick):
    return first if second is None else second if first is None else pick(first, second)


def windowed(readers, start, end, outside, windows=None):
    """The readers' events inside [start, end]; counts the rest per reader label. windows is {source name: (from,
    to)}, the window collect.py read each source for (collect.json).
    - A setting (Source.standing: a deploy key, webhook or secret read as it stands) is never left out: what stands
      now is reported on every run, whatever the window. One added or last changed before the window's start (start,
      else its source's collection window) gets the label standing: true.
    - An event of a source whose provider keeps more history than was asked for (Source.collection_window: GitHub's
      30 days) is left out unless it is inside the collection window too, so it is reported in one run, not in
      every run while the provider keeps it."""
    windows = windows or {}
    for reader in readers:
        source = reader.source
        low, high = windows.get(source.name, (None, None))
        since = start if start is not None else low
        lowest = _bound(start, low, max) if source.collection_window else start
        highest = _bound(end, high, min) if source.collection_window else end
        for event in reader:
            if source.standing(event):
                if since is not None and event["_time"] < since:
                    event["standing"] = True
                yield event
                continue
            if (lowest is not None and event["_time"] < lowest) or (highest is not None and event["_time"] > highest):
                outside[reader.label] = outside.get(reader.label, 0) + 1
                continue
            yield event


class FileResult:
    """What reading one file gave: events, skipped lines, the first three of them, an error,
    events outside the window and records an earlier file or part had already given."""

    def __init__(self, label):
        self.label = label
        self.events = 0
        self.skipped = 0
        self.skipped_refs = []
        self.error = None
        self.outside = 0
        self.duplicates = 0

    def add(self, part):
        self.events += part["events"]
        self.skipped += part["skipped"]
        self.skipped_refs = (self.skipped_refs + part["skipped_refs"])[:3]
        self.outside += part["outside"]
        self.duplicates += part.get("duplicates", 0)
        if part["error"] and not self.error:
            self.error = part["error"]


class _Keyed:
    """A reader's events (or those of events, the reader's events the window kept) noted as they pass: (ref, time,
    key kind, key digest)."""

    def __init__(self, reader, events=None):
        self.reader, self.label, self.source, self.keys = reader, reader.label, reader.source, []
        self.events = reader if events is None else events

    def __iter__(self):
        for event in self.events:
            key = logsources.record_key(event)
            if key is not None:
                self.keys.append((event["_ref"], event["_time"]) + key)
            yield event


def drop_repeats(part, label, source, repeats):
    """Take the events of a part that this hunt already read (repeats) out of its counts and matches. Only events
    the window kept are keyed, so every repeat dropped was counted and scanned."""
    dropped = set()
    for ref, _when, kind, digest in part.pop("keys"):
        if repeats.repeat(label, kind, digest):
            dropped.add(ref)
    part["duplicates"] = len(dropped)
    if not dropped:
        return
    part["events"] -= len(dropped)
    if source in part["stats"]:
        part["stats"][source]["events"] -= len(dropped)
    part["matches"] = {key: [item for item in items if item["ref"] not in dropped]
                       for key, items in part["matches"].items()}


def _size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _parts(path, source, part_bytes):
    """The file's parts, or the whole file when it cannot be looked into now: whoever reads it
    then meets the same trouble one worker would, and records it the same way."""
    try:
        return logsources.parts_of(path, logsources.get(source), part_bytes)
    except logsources.DAMAGED + (ValueError,):
        return [None]


def _read(ruleset, path, label, source, part, start, end, use_index, windows=None):
    reader = logsources.FileReader(path, label, source, part)
    outside = {}
    keyed = _Keyed(reader, windowed([reader], start, end, outside, windows))
    matches, stats = hunt_engine.scan(ruleset, keyed, use_index)
    return {"matches": matches, "stats": stats.sources, "events": reader.events, "skipped": reader.skipped,
            "skipped_refs": reader.skipped_refs, "error": reader.error, "outside": outside.get(label, 0),
            "keys": keyed.keys}


_WORKER = {}


def _init(recipe):
    _WORKER["ruleset"] = hunt_rules.load_rules(**recipe)


def _work(job):
    path, label, source, part, start, end, use_index, windows = job
    return _read(_WORKER["ruleset"], path, label, source, part, start, end, use_index, windows)


def scan_files(ruleset, files, start=None, end=None, workers=1, recipe=None, part_bytes=PART_BYTES,
               use_index=True, windows=None):
    """(matches by rule key, Stats, {label: FileResult}, workers used) for files as (path,
    label, source). More than one worker needs the recipe (load_rules keyword arguments) that
    built ruleset, and logs bigger than two parts: starting processes costs more than it
    saves on less. windows is as for windowed."""
    results = {label: FileResult(label) for _path, label, _source in files}
    total = sum(_size(path) for path, _label, _source in files)
    if workers <= 1 or recipe is None or total <= 2 * part_bytes:
        workers = 1
        jobs = [(path, label, source, None) for path, label, source in files]
        parts = (_read(ruleset, path, label, source, part, start, end, use_index, windows)
                 for path, label, source, part in jobs)
    else:
        jobs = [(path, label, source, part) for path, label, source in files
                for part in _parts(path, source, part_bytes)]
        context = multiprocessing.get_context("spawn")
        workers = min(workers, len(jobs) or 1)
        pool = concurrent.futures.ProcessPoolExecutor(max_workers=workers,
                                                      mp_context=context, initializer=_init,
                                                      initargs=(recipe,))
        parts = pool.map(_work, [(path, label, source, part, start, end, use_index, windows)
                                 for path, label, source, part in jobs])
    matches = {}
    stats = hunt_engine.Stats()
    stopped = set()
    repeats = logsources.Repeats()
    try:
        for (_path, label, source, _part), part in zip(jobs, parts):
            if label in stopped:
                continue
            drop_repeats(part, label, source, repeats)
            for key, items in part["matches"].items():
                matches.setdefault(key, []).extend(items)
            stats.merge(part["stats"])
            results[label].add(part)
            if part["error"]:
                stopped.add(label)
    finally:
        if workers > 1:
            pool.shutdown()
    for rule in hunt_engine.detections(ruleset):
        matches.setdefault(rule.key, [])
    return matches, stats, results, workers
