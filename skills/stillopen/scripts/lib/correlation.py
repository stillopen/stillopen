"""Sigma correlation rules (specification 2.1): event_count, value_count, temporal, temporal_ordered.

Items are matches of the rules a correlation refers to:
    {"t": epoch seconds, "ref": evidence reference, "rule": rule key, "fields": {...}}
For each group, the window ending at an item holds the group's items in (t - timespan, t].
A window qualifies when its measure meets the condition: the number of items
(event_count), distinct values of `field` (value_count), distinct rules present
(temporal), or how many of the rules appear in order (temporal_ordered).
Windows qualify on the condition's lower bounds (gt, gte, and eq read as gte);
overlapping qualifying windows merge into one hit, and a hit is kept only when its
peak meets the whole condition. So `gt: 2, lte: 4` means a burst that peaked at
three or four, not every burst on its way up. A hit lists the end of every qualifying
window (`ends`), because a correlation that uses this one must see it as true at each of
those moments, not only at the first. Items missing a group-by field
are left out, so an unknown address never forms a group of its own.
"""
import collections
import re

from lib.fieldpath import MISSING
from lib.sigma import RuleError, level_of, lookup, text_of

TYPES = ("event_count", "value_count", "temporal", "temporal_ordered")
UNSUPPORTED_TYPES = ("value_sum", "value_avg", "value_percentile")
OPERATORS = ("gt", "gte", "lt", "lte", "eq", "neq")
_SPAN = re.compile(r"^([1-9][0-9]*)([smhd])$")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def timespan_seconds(text):
    match = _SPAN.match(str(text))
    if not match:
        raise RuleError("timespan must look like 30s, 10m, 1h or 2d, not %r" % (text,))
    return int(match.group(1)) * _UNIT[match.group(2)]


def _as_list(value, what):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    raise RuleError("%s must be a name or a list of names" % what)


def check_correlation_rule(doc):
    """Validate a correlation rule; return its normalised spec."""
    if not isinstance(doc.get("title"), str) or not doc["title"].strip():
        raise RuleError("a rule needs a title")
    body = doc.get("correlation")
    if not isinstance(body, dict):
        raise RuleError("a correlation rule needs a correlation section")
    kind = body.get("type")
    if kind in UNSUPPORTED_TYPES:
        raise RuleError("unsupported: correlation type %s" % kind)
    if kind not in TYPES:
        raise RuleError("unknown correlation type %r" % (kind,))
    if "aliases" in body:
        raise RuleError("unsupported: correlation aliases")
    rules = _as_list(body.get("rules"), "correlation rules")
    if not rules:
        raise RuleError("a correlation needs rules")
    condition = body.get("condition")
    field = None
    if condition is None:
        if kind in ("event_count", "value_count"):
            raise RuleError("%s needs a condition" % kind)
        condition = {"gte": len(rules)}
    if not isinstance(condition, dict):
        raise RuleError("the condition must be a mapping such as gte: 10")
    condition = dict(condition)
    if kind == "value_count":
        field = condition.pop("field", None)
        if not isinstance(field, str) or not field:
            raise RuleError("value_count needs condition.field")
    if not condition:
        raise RuleError("the condition needs an operator")
    for op, limit in condition.items():
        if op not in OPERATORS:
            raise RuleError("unknown condition operator %s" % op)
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise RuleError("condition %s needs a whole number" % op)
    if kind in ("temporal", "temporal_ordered") and len(rules) < 2:
        raise RuleError("%s needs two or more rules" % kind)
    level_of(doc)
    generate = body.get("generate", doc.get("generate", False))
    return {
        "type": kind,
        "rules": rules,
        "group_by": _as_list(body.get("group-by"), "group-by"),
        "timespan": timespan_seconds(body.get("timespan")),
        "condition": condition,
        "field": field,
        "generate": generate is True,
    }


def apply_threshold(condition, value):
    """The condition with its first operator's number replaced."""
    out = dict(condition)
    first = next(iter(out))
    out[first] = int(value)
    return out


def meets(condition, count):
    checks = {"gt": count.__gt__, "gte": count.__ge__, "lt": count.__lt__, "lte": count.__le__,
              "eq": count.__eq__, "neq": count.__ne__}
    return all(checks[op](limit) for op, limit in condition.items())


def _field_text(item, name):
    """An item's value of a field as text, read as a detection reads it (a flat key, else a dotted path into nested
    objects, as app logs keep them), or None when it is missing, empty, a list or an object."""
    value = lookup(item["fields"], name)
    if value is MISSING or value is None or value == "" or isinstance(value, (dict, list)):
        return None
    return text_of(value)


def _group_key(item, group_by):
    values = []
    for name in group_by:
        value = _field_text(item, name)
        if value is None:
            return None
        values.append(value)
    return tuple(values)


def _in_order(window, rules):
    step = 0
    for item in window:
        if item["rule"] == rules[step]:
            step += 1
            if step == len(rules):
                break
    return step


class _Window:
    """Incremental distinct counts for value_count and temporal."""

    def __init__(self, key):
        self.key = key
        self.counts = collections.Counter()

    def add(self, item):
        value = self.key(item)
        if value is not None:
            self.counts[value] += 1

    def drop(self, item):
        value = self.key(item)
        if value is not None:
            self.counts[value] -= 1
            if not self.counts[value]:
                del self.counts[value]

    def size(self):
        return len(self.counts)


def _value_key(field):
    def key(item):
        return _field_text(item, field)
    return key


def _lower_bounds(condition):
    out = {}
    for op, limit in condition.items():
        if op in ("gt", "gte"):
            out[op] = limit
        elif op == "eq":
            out["gte"] = max(limit, out.get("gte", limit))
    return out


def _scan(spec, members, group):
    kind, span = spec["type"], spec["timespan"]
    condition = _lower_bounds(spec["condition"])
    tracker = None
    if kind == "value_count":
        tracker = _Window(_value_key(spec["field"]))
    elif kind == "temporal":
        tracker = _Window(lambda item: item["rule"])
    hits = []
    current = None
    start = 0
    for end, item in enumerate(members):
        if tracker:
            tracker.add(item)
        while item["t"] - members[start]["t"] >= span:
            if tracker:
                tracker.drop(members[start])
            start += 1
        if kind == "event_count":
            measure = end - start + 1
        elif kind == "temporal_ordered":
            measure = _in_order(members[start:end + 1], spec["rules"])
        else:
            measure = tracker.size()
        if not meets(condition, measure):
            continue
        if current is not None and start <= current["end"]:
            current["end"] = end
            current["peak"] = max(current["peak"], measure)
            current["ends"].append(item["t"])
        else:
            if current is not None:
                hits.append(_hit(spec, members, current, group))
            current = {"start": start, "end": end, "trigger": item["t"], "peak": measure, "ends": [item["t"]]}
    if current is not None:
        hits.append(_hit(spec, members, current, group))
    return [hit for hit in hits if meets(spec["condition"], hit["peak"])]


def _hit(spec, members, run, group):
    chosen = members[run["start"]:run["end"] + 1]
    distinct = None
    if spec["type"] == "value_count":
        distinct = len({_value_key(spec["field"])(item) for item in chosen} - {None})
    elif spec["type"] in ("temporal", "temporal_ordered"):
        distinct = len({item["rule"] for item in chosen})
    return {
        "time": run["trigger"],
        "first": chosen[0]["t"],
        "last": chosen[-1]["t"],
        "group": dict(zip(spec["group_by"], group)),
        "count": len(chosen),
        "peak": run["peak"],
        "distinct": distinct,
        "items": chosen,
        "ends": run["ends"],
    }


def evaluate(spec, items):
    """Hits for one correlation over the matches of its rules, sorted by trigger time.

    Each hit: time (trigger), first, last, group, count, peak, distinct, items and ends.
    """
    groups = collections.OrderedDict()
    for item in items:
        key = _group_key(item, spec["group_by"])
        if key is not None:
            groups.setdefault(key, []).append(item)
    hits = []
    for key, members in groups.items():
        members.sort(key=lambda item: (item["t"], item["ref"]))
        hits += _scan(spec, members, key)
    return sorted(hits, key=lambda hit: (hit["time"], hit["items"][0]["ref"]))
