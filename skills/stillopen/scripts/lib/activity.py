"""Timestamped activity events: what the tool did, for the report's audit trail.

Times live only here (and so only in the report's run block), never in findings,
so findings stay byte-identical between runs on the same input. Each event's text and
address are redacted (lib.redact) when it is recorded.
"""
import datetime

from . import redact

SOURCES = ("scan", "code", "config", "probe", "reasoning", "logs")
ACTIONS = ("scan.start", "recon", "snapshot.load", "check.run", "notes.verify", "probe.approve",
           "probe.request", "merge", "collect.approve", "collect.run", "hunt.start", "hunt.read", "hunt.rules",
           "hunt.done")


def now():
    """The current UTC time as ISO 8601 with milliseconds and a Z suffix."""
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
    return stamp.replace("+00:00", "Z")


class Recorder:
    """Collects events for one producer; ids look like run_checks:3."""

    def __init__(self, producer, clock=now):
        self.producer = producer
        self.clock = clock
        self.events = []

    def add(self, source, action, text, check_id=None, status=None, duration_ms=None, url=None):
        if source not in SOURCES:
            raise ValueError("unknown event source %r" % (source,))
        if action not in ACTIONS:
            raise ValueError("unknown event action %r" % (action,))
        event_id = "%s:%d" % (self.producer, len(self.events) + 1)
        self.events.append({
            "id": event_id,
            "at": self.clock(),
            "source": source,
            "action": action,
            "text": redact.redact_text(text),
            "check_id": check_id,
            "status": None if status is None else str(status),
            "duration_ms": None if duration_ms is None else int(duration_ms),
            "url": redact.redact_text(url) if url else url,
        })
        return event_id
