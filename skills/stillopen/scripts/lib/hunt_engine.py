"""Run loaded rules over events and turn matches into hits.

One pass over the events tries only the rules whose log source the event comes from.
Correlations then run in dependency order over the stored matches. A reported
detection rule gives one hit per matching event; a reported correlation gives one hit
per merged burst. Hits keep at most MAX_EVENTS evidence events (the first and last
half), with `more_events` counting the rest. Field values and summaries are redacted.
"""
from lib import correlation, logsources, redact, sigma
from lib.timeparse import iso

MAX_EVENTS = 20
MAX_KINDS = 1000


def _fields(event):
    return {key: value for key, value in event.items() if isinstance(key, str) and not key.startswith("_")}


def _item(event, rule_ref):
    return {"t": event["_time"], "ref": event["_ref"], "rule": rule_ref, "source": event["_source"],
            "fields": _fields(event)}


def _evidence(items):
    flat = []
    for item in items:
        flat += item.get("evidence") or [item]
    unique = {}
    for item in flat:
        unique.setdefault(item["ref"], item)
    return sorted(unique.values(), key=lambda item: (item["t"], item["ref"]))


def duration(seconds):
    seconds = int(round(seconds))
    if seconds < 60:
        return "%ds" % seconds
    if seconds < 3600:
        return "%dm %ds" % (seconds // 60, seconds % 60)
    return "%dh %dm" % (seconds // 3600, seconds % 3600 // 60)


def _group_text(group):
    """' for client_ip 198.51.100.7', or nothing when the rule does not group."""
    if not group:
        return ""
    return " for " + ", ".join("%s %s" % (key, value) for key, value in group.items())


def _correlation_summary(rule, hit, first, last):
    spec = rule.spec
    span = duration(last - first)
    who = _group_text(hit["group"])
    if spec["type"] == "event_count":
        return "%d events%s within %s" % (hit["count"], who, span)
    if spec["type"] == "value_count":
        return "%d different values of %s%s within %s" % (hit["distinct"], spec["field"], who, span)
    joiner = ", then " if spec["type"] == "temporal_ordered" else " and "
    titles = [used.title for used in rule.uses]
    titles = [titles[0]] + [title[:1].lower() + title[1:] for title in titles[1:]]
    return "%s%s within %s" % (joiner.join(titles), who, span)


def _hint(rule, evidence):
    """The rule's hint (hunt_rules: enough different values of a field among the events a hit rests on), as text
    to add to its summary, or ""."""
    hint = getattr(rule, "hint", None)
    if not hint:
        return ""
    values = set()
    for item in evidence:
        value = (item.get("fields") or {}).get(hint["field"])
        if value not in (None, "") and str(value) not in hint["except"]:
            values.add(str(value))
    return ". " + hint["text"] % len(values) if len(values) >= hint["at_least"] else ""


def _event_row(item):
    return {"ref": item["ref"], "time": iso(item["t"]), "source": item["source"],
            "fields": redact.redact_deep(item["fields"])}


def _hit(rule, time, first, last, items, group, count, distinct, summary):
    evidence = _evidence(items)
    sources = sorted({item["source"] for item in evidence})
    if len(evidence) > MAX_EVENTS:
        half = MAX_EVENTS // 2
        kept, more = evidence[:half] + evidence[-half:], len(evidence) - MAX_EVENTS
    else:
        kept, more = evidence, 0
    return {
        "rule": rule.key,
        "title": rule.title,
        "level": rule.level,
        "origin": rule.origin,
        "check_id": rule.check_id,
        "time": iso(time),
        "first": iso(first),
        "last": iso(last),
        "source": ", ".join(sources),
        "group": {key: redact.redact_text(str(value)) for key, value in group.items()},
        "count": count,
        "distinct": distinct,
        "summary": redact.redact_text(summary),
        "events": [_event_row(item) for item in kept],
        "more_events": more,
        "_t": time,
        "_first_ref": evidence[0]["ref"] if evidence else "",
        # A hit on settings as they stand (hunt_parallel.windowed): reported on every run, apart from new changes.
        **({"standing": True} if evidence and all((item.get("fields") or {}).get("standing") for item in evidence) else {}),
    }


class Stats:
    """Per-source counts, the fields seen and the event names seen, for coverage and blind rules.

    `kinds` holds the casefolded values of the source's kind field, or None once there are
    more than MAX_KINDS of them (then no rule is called blind for an event it never saw).
    """

    def __init__(self):
        self.sources = {}

    def add(self, event):
        name = event["_source"]
        source = logsources.get(name)
        entry = self.sources.get(name)
        if entry is None:
            entry = self.sources[name] = {"events": 0, "first": event["_time"], "last": event["_time"],
                                          "fields": set(), "kinds": set()}
        entry["events"] += 1
        entry["first"] = min(entry["first"], event["_time"])
        entry["last"] = max(entry["last"], event["_time"])
        entry["fields"] |= source.seen(_fields(event))
        if source.kind and entry["kinds"] is not None and event.get(source.kind) is not None:
            entry["kinds"].add(str(event[source.kind]).casefold())
            if len(entry["kinds"]) > MAX_KINDS:
                entry["kinds"] = None

    def merge(self, sources):
        """Add another Stats' `sources`, read after this one's events: the result is what
        one Stats over both streams of events gives."""
        for name, other in sources.items():
            entry = self.sources.get(name)
            if entry is None:
                self.sources[name] = {"events": other["events"], "first": other["first"], "last": other["last"],
                                      "fields": set(other["fields"]),
                                      "kinds": None if other["kinds"] is None else set(other["kinds"])}
                continue
            entry["events"] += other["events"]
            entry["first"] = min(entry["first"], other["first"])
            entry["last"] = max(entry["last"], other["last"])
            entry["fields"] |= other["fields"]
            if entry["kinds"] is not None:
                if other["kinds"] is None:
                    entry["kinds"] = None
                else:
                    entry["kinds"] |= other["kinds"]
                    if len(entry["kinds"]) > MAX_KINDS:
                        entry["kinds"] = None


class RuleIndex:
    """The detection rules of one source, indexed by the field values they pin (sigma
    Compiled.pin). `candidates(event)` gives every rule that could match the event: the
    unpinned ones and those pinned to a value the event holds. Leaving a rule out is only
    ever a rule that cannot match, so the index changes speed, never results."""

    def __init__(self, rules, use_index=True):
        self.unpinned = []
        self.pinned = {}
        for rule in rules:
            pin = rule.compiled.pin if use_index else None
            if pin is None:
                self.unpinned.append(rule)
                continue
            field, values = pin
            table = self.pinned.setdefault(field, {})
            for value in values:
                table.setdefault(value, []).append(rule)

    def candidates(self, event):
        if not self.pinned:
            return self.unpinned
        found = list(self.unpinned)
        seen = None
        for field, table in self.pinned.items():
            got = sigma.texts(event, field)
            if got is sigma.ABSENT:
                continue
            for text in got[2]:
                rules = table.get(text)
                if rules:
                    if seen is None:
                        seen = set()
                    for rule in rules:
                        if id(rule) not in seen:
                            seen.add(id(rule))
                            found.append(rule)
        return found


def run(ruleset, events, use_index=True):
    """(hits sorted by time, Stats, matches per rule key) for one pass over the events."""
    matches, stats = scan(ruleset, events, use_index)
    hits, matched, _flagged = finish(ruleset, matches)
    return hits, stats, matched


def detections(ruleset):
    """The ready detection rules, in rule order."""
    return [rule for rule in ruleset.ready() if rule.kind == "detection"]


def scan(ruleset, events, use_index=True):
    """({detection rule key: its matches, in event order}, Stats) for a stream of events.
    Streams scanned apart, in order, merge into what one scan of them all gives."""
    rules = detections(ruleset)
    per_source = {name: RuleIndex([rule for rule in rules if name in rule.sources], use_index)
                  for name in logsources.SOURCES}
    matches = {rule.key: [] for rule in rules}
    stats = Stats()
    for event in events:
        stats.add(event)
        index = per_source.get(event["_source"])
        if index is None:
            continue
        event[sigma.CACHE] = {}
        for rule in index.candidates(event):
            if rule.compiled.match(event):
                matches[rule.key].append(_item(event, rule.key))
        del event[sigma.CACHE]
    return matches, stats


def finish(ruleset, matches):
    """(hits sorted by time, matches per rule key, events behind a hit) from the detection
    matches. The last counts every event a reported hit rests on, before evidence is cut."""
    rules = detections(ruleset)
    hits = []
    flagged = set()
    for rule in rules:
        if rule.reported:
            for item in matches[rule.key]:
                flagged.add(item["ref"])
                source = logsources.get(item["source"])
                hits.append(_hit(rule, item["t"], item["t"], item["t"], [item], {}, 1, None,
                                 source.summary(item["fields"])))
    found = {}
    for rule in ruleset.correlations():
        inputs = []
        for ref, used in zip(rule.spec["rules"], rule.uses):
            if used.kind == "detection":
                inputs += [dict(item, rule=ref) for item in matches.get(used.key, [])]
            else:
                for hit in found.get(id(used), []):
                    evidence = _evidence(hit["items"])
                    for end in hit["ends"]:
                        inputs.append({"t": end, "ref": "%s@%s" % (hit["items"][0]["ref"], end), "rule": ref,
                                       "source": hit["items"][0].get("source", ""), "fields": dict(hit["group"]),
                                       "evidence": evidence})
        found[id(rule)] = correlation.evaluate(rule.spec, inputs)
        if rule.reported:
            for hit in found[id(rule)]:
                evidence = _evidence(hit["items"])
                flagged.update(item["ref"] for item in evidence)
                first, last = evidence[0]["t"], evidence[-1]["t"]
                hits.append(_hit(rule, hit["time"], first, last, hit["items"], hit["group"], len(evidence),
                                 hit["distinct"], _correlation_summary(rule, hit, first, last)
                                 + _hint(rule, evidence)))
    hits.sort(key=lambda hit: (hit["_t"], hit["rule"], hit["_first_ref"]))
    for number, hit in enumerate(hits, start=1):
        hit["id"] = "hit-%04d" % number
        del hit["_t"], hit["_first_ref"]
    matched = {rule.key: len(matches[rule.key]) for rule in rules}
    return hits, matched, len(flagged)


def _never_logged(rule, entries):
    """['a NAME event'] when the rule only matches event names none of these logs had, else []."""
    if not rule.kinds or any(entry["kinds"] is None for entry in entries):
        return []
    seen = set()
    for entry in entries:
        seen |= entry["kinds"]
    if any(name.casefold() in seen for name in rule.kinds):
        return []
    if len(rule.kinds) == 1:
        return ["a %s event" % rule.kinds[0]]
    return ["%s or %s events" % (", ".join(rule.kinds[:-1]), rule.kinds[-1])]


def rule_rows(ruleset, hits, stats):
    """One row per reported rule: status, reason, blind fields and hit count."""
    counts = {}
    for hit in hits:
        counts[hit["rule"]] = counts.get(hit["rule"], 0) + 1
    rows = []
    for rule in ruleset.reported():
        status, reason, blind = rule.status, rule.reason, []
        if status == "ready":
            with_logs = [name for name in rule.sources if stats.sources.get(name, {}).get("events")]
            if not with_logs:
                status = "no_logs"
                reason = "no logs from %s" % " or ".join(logsources.get(name).label for name in rule.sources)
            else:
                seen, sparse = set(), set()
                for name in with_logs:
                    seen |= stats.sources[name]["fields"]
                    sparse |= set(logsources.get(name).sparse)
                blind = sorted(field for field in rule.needs if field not in seen and field not in sparse)
                if not blind and not counts.get(rule.key):
                    blind = _never_logged(rule, [stats.sources[name] for name in with_logs])
                status = "ran"
                if blind:
                    reason = "these logs never had %s" % ", ".join(blind)
        rows.append({
            "id": rule.key,
            "uuid": rule.uuid,
            "title": rule.title,
            "level": rule.level or "medium",
            "origin": rule.origin,
            "check_id": rule.check_id,
            "type": rule.type,
            "sources": list(rule.sources),
            "status": status,
            "reason": reason,
            "blind_fields": blind,
            "hits": counts.get(rule.key, 0),
            "tags": [tag for tag in rule.doc.get("tags", []) if isinstance(tag, str)]
            if isinstance(rule.doc.get("tags"), list) else [],
            "plain": rule.plain,
            "description": rule.doc.get("description") if isinstance(rule.doc.get("description"), str) else "",
            "falsepositives": [str(item) for item in rule.doc.get("falsepositives", [])
                               if isinstance(item, (str, int))] if isinstance(rule.doc.get("falsepositives"), list)
            else [],
        })
    return rows


def hits_for_records(ruleset, source_name, records):
    """Hits from raw records in memory, for rule tests."""
    hits, _stats, _matched = run(ruleset, logsources.events_from_records(source_name, records))
    return hits
