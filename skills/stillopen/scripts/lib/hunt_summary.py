"""The hunt's results summary: where to look first, as Hayabusa's results summary says it.

summary_blocks(result, flagged) gives, from a hunt result's sources, rules and hits:
- read: events, the first and last, files and unreadable lines per source;
- reduction: events behind at least one hit, against events read;
- levels: hits and rules that hit, per level, most severe first;
- top_rules: per level, the rules with the most hits;
- busiest_days: per level, the day (UTC) with the most hits;
- entities: the addresses, accounts, user agents, hosts and Stripe customers in the most
  hits, with the highest level each reached and its first and last hit;
- attack: hits and rules per ATT&CK tactic and technique, from the rules' tags.
Values are as the logs hold them (secrets already redacted); the report pseudonymises
people when it is built.
"""
import re

from lib import logsources, sigma

TOP_RULES = 5
TOP_ENTITIES = 10
ENTITY_FIELDS = (
    ("address", ("client_ip", "c-ip", "ip", "remote_addr", "client_ip_address")),
    ("account", ("actor_id", "actor_username", "cs-username", "user_id", "user", "email", "user_email",
                 "user_name", "principal", "principal_email", "actor_email", "actor", "member",
                 "triggering_actor")),
    ("agent", ("user_agent", "cs-user-agent")),
    ("host", ("host", "cs-host", "redirect_host")),
    ("customer", ("customer",)),
)
ENTITY_KINDS = tuple(kind for kind, _fields in ENTITY_FIELDS)
# MITRE ATT&CK Enterprise tactics, as Sigma tags name them, in the matrix's order as of ATT&CK 20, which split
# Defense Evasion into Stealth and Defense Impairment.
TACTICS = ("reconnaissance", "resource-development", "initial-access", "execution", "persistence",
           "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
           "lateral-movement", "collection", "command-and-control", "exfiltration", "impact")
_TECHNIQUE = re.compile(r"^attack\.(t[0-9]{4})(?:\.([0-9]{3}))?$", re.I)
_RANK = {level: rank for rank, level in enumerate(sigma.LEVELS)}
_SEVERE_FIRST = tuple(reversed(sigma.LEVELS))


def tactic_name(tag):
    """'Credential Access' for credential-access: each word capitalised, 'and' left as it is."""
    return " ".join(word if word == "and" else word.capitalize() for word in tag.split("-"))


def technique(tag):
    """(id, link) for attack.t1110 or attack.t1110.003, else None."""
    match = _TECHNIQUE.match(tag)
    if not match:
        return None
    base = match.group(1).upper()
    if match.group(2):
        return "%s.%s" % (base, match.group(2)), "https://attack.mitre.org/techniques/%s/%s/" % (base, match.group(2))
    return base, "https://attack.mitre.org/techniques/%s/" % base


def entity_values(hit):
    """{kind: set of values} in a hit's group and its evidence events."""
    found = {kind: set() for kind in ENTITY_KINDS}
    events = hit.get("events") if isinstance(hit.get("events"), list) else []
    places = [place for place in [hit.get("group")] + [event.get("fields") for event in events
                                                      if isinstance(event, dict)] if isinstance(place, dict)]
    for kind, fields in ENTITY_FIELDS:
        for place in places:
            for field in fields:
                value = place.get(field)
                for item in (value if isinstance(value, list) else [value]):
                    if item is None or isinstance(item, (dict, list)) or item == "" or isinstance(item, bool):
                        continue
                    found[kind].add(str(item))
    return found


def _read(result, flagged):
    sources = [s for s in result["sources"] if s["events"]]
    events = sum(s["events"] for s in sources)
    return {
        "sources": [{"source": s["source"], "label": s["label"], "events": s["events"], "first": s["first"],
                     "last": s["last"], "files": len(s["files"]),
                     "unreadable": sum(f["skipped"] for f in s["files"])} for s in result["sources"]],
        "first": min((s["first"] for s in sources), default=None),
        "last": max((s["last"] for s in sources), default=None),
    }, {"events_with_hits": flagged, "events": events,
        "percent": round(100.0 * flagged / events, 2) if events else 0.0}


def chart_bounds(sources):
    """The times (as the hunt writes them) that bound a chart of hits over time: each source's first and last event,
    but only the last of a source that reads settings as they stand (GitHub), whose first is a setting's last change,
    often months back. The hits that are not standing bound it too (the caller adds them)."""
    bounds = []
    for source in sources:
        if not source.get("events"):
            continue
        name = source.get("source")
        settings = name in logsources.SOURCES and logsources.get(name).settings
        bounds += ([] if settings else [source.get("first")]) + [source.get("last")]
    return [value for value in bounds if value]


def summary_blocks(result, flagged):
    """The summary's blocks (see the module docstring) for a hunt result."""
    hits = result["hits"]
    titles = {row["id"]: row["title"] for row in result["rules"]}
    tags = {row["id"]: row.get("tags") or [] for row in result["rules"]}
    read, reduction = _read(result, flagged)
    per_rule = {}
    per_day = {}
    entities = {kind: {} for kind in ENTITY_KINDS}
    for hit in hits:
        per_rule[(hit["level"], hit["rule"])] = per_rule.get((hit["level"], hit["rule"]), 0) + 1
        if not hit.get("standing"):   # a setting as it stands did not happen on the day it last changed
            day = hit["time"][:10]
            per_day[(hit["level"], day)] = per_day.get((hit["level"], day), 0) + 1
        for kind, values in entity_values(hit).items():
            for value in values:
                entry = entities[kind].setdefault(value, {"value": value, "hits": 0, "level": hit["level"],
                                                           "first": hit["first"], "last": hit["last"]})
                entry["hits"] += 1
                if _RANK[hit["level"]] > _RANK[entry["level"]]:
                    entry["level"] = hit["level"]
                entry["first"] = min(entry["first"], hit["first"])
                entry["last"] = max(entry["last"], hit["last"])
    levels, top_rules, busiest = [], {}, {}
    for level in _SEVERE_FIRST:
        rules = sorted(((count, key) for (lvl, key), count in per_rule.items() if lvl == level),
                       key=lambda item: (-item[0], item[1]))
        levels.append({"level": level, "hits": sum(count for count, _key in rules), "rules": len(rules)})
        if rules:
            top_rules[level] = [{"rule": key, "title": titles.get(key, key), "hits": count}
                                for count, key in rules[:TOP_RULES]]
        days = sorted(((count, day) for (lvl, day), count in per_day.items() if lvl == level),
                      key=lambda item: (-item[0], item[1]))
        if days:
            busiest[level] = {"day": days[0][1], "hits": days[0][0]}
    top_entities = {}
    for kind in ENTITY_KINDS:
        ranked = sorted(entities[kind].values(), key=lambda e: (-e["hits"], -_RANK[e["level"]], e["value"]))
        top_entities[kind] = ranked[:TOP_ENTITIES]
    return {"read": read, "reduction": reduction, "levels": levels, "top_rules": top_rules,
            "busiest_days": busiest, "entities": top_entities, "attack": _attack(per_rule, tags)}


def _attack(per_rule, tags):
    hits_by_rule = {}
    for (_level, key), count in per_rule.items():
        hits_by_rule[key] = hits_by_rule.get(key, 0) + count
    tactics, techniques = {}, {}
    for key, count in hits_by_rule.items():
        rule_tags = [str(tag).lower() for tag in tags.get(key, [])]
        for tag in dict.fromkeys(rule_tags):
            name = tag[len("attack."):] if tag.startswith("attack.") else None
            if name in TACTICS:
                entry = tactics.setdefault(name, {"tactic": name, "name": tactic_name(name), "hits": 0, "rules": 0})
                entry["hits"] += count
                entry["rules"] += 1
                continue
            found = technique(tag)
            if found:
                entry = techniques.setdefault(found[0], {"id": found[0], "url": found[1], "hits": 0, "rules": 0})
                entry["hits"] += count
                entry["rules"] += 1
    order = {name: index for index, name in enumerate(TACTICS)}
    return {"tactics": sorted(tactics.values(), key=lambda e: order[e["tactic"]]),
            "techniques": sorted(techniques.values(), key=lambda e: (-e["hits"], e["id"]))}
