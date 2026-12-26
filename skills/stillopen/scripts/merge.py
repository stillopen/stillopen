"""Merge fragments into findings.json: validate, combine outcomes, de-duplicate, sort.

With --hunt, the hunt result joins the report: each problem whose check rule took
part says whether the logs show signs of it, the hits get their own section, and
emails and names become person-1, person-2 (unless --raw-report).

--out is never written through a link: a symbolic link or a junction there, or a file with more than one name
(a hard link), is refused with a sentence saying why, and so is any path the writer refuses.

Usage: merge.py --fragments a.json b.json ... --out findings.json --app-name NAME [--date ISO] [--all]
                [--hunt hunt.json [--raw-report]]
"""
import argparse
import copy
import datetime
import hashlib
import posixpath
import re
import sys

from lib import activity, finding, jsonio, logsources, outfile, paths, redact, schema_check, trace, version
from lib import spec as speclib

PARTLY = "Part of it could not be checked: "
_ORDER = ("failed", "passed", "could_not_check", "not_applicable")
HITS_PER_RULE = 50
EVENTS_PER_HIT = 5
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}", re.I)
_STATUS = {"not_run": "not_run", "not_loaded": "not_run", "no_logs": "no_logs"}
_REDACTED = re.compile(r"[A-Za-z0-9_]+\u2026[A-Za-z0-9_\-+/=]{4}")


def combine(results, spec):
    """One outcome per check from every fragment that reported it. A pass beside a run that could not check says so in
    its reason (PARTLY)."""
    if not results:
        if spec["kinds"] == ["reasoning"] or set(spec["kinds"]) == {"reasoning", "probe"}:
            return "could_not_check", "The reasoning checks were not run."
        if spec["kinds"] == ["probe"]:
            return "could_not_check", "The live scan was not run (it asks the running site, with your consent)."
        return "could_not_check", "This check did not run."
    for outcome in _ORDER:
        matching = [r for r in results if r["outcome"] == outcome]
        if matching:
            reasons = []
            for result in matching:
                if result["reason"] and result["reason"] not in reasons \
                        and result["reason"] != spec["passed_note"]:
                    reasons.append(result["reason"])
            missed = [r["reason"] for r in results if r["outcome"] == "could_not_check" and r["reason"]]
            if outcome == "passed" and missed:
                reasons.append(PARTLY + " ".join(dict.fromkeys(missed)))
            return outcome, " ".join(reasons)
    raise ValueError("no known outcome")


def _code_files(item):
    return {loc["path"] for loc in item["files"] if loc["source"] == "file"}


_CONFIDENCE = ("high", "medium", "low")


def _confirm(target, requests, evidence, probe=None):
    """Add request steps before the impact step and evidence to `files`; the finding is confirmed live, or with a
    probe finding that only saw it (observed_live, not confirmed_live), seen live and no more. With the probe
    finding, the finding keeps the worse severity of the two, and its confidence is high when the probe's is, else
    the better of the two."""
    at = next((i for i, step in enumerate(target["trace"]) if step["kind"] == "impact"), len(target["trace"]))
    target["trace"] = target["trace"][:at] + requests + target["trace"][at:]
    target["files"] = target["files"] + [loc for loc in evidence if loc not in target["files"]]
    target["confirmed_live"] = target.get("confirmed_live", False) or probe is None or probe["confirmed_live"]
    target["observed_live"] = True
    if probe is None:
        target["confidence"] = "high"
        return
    target["severity"] = min(target["severity"], probe["severity"], key=finding.SEVERITY_ORDER.get)
    target["confidence"] = min(target["confidence"], probe["confidence"], key=_CONFIDENCE.index)
    if probe["check_id"] in LIVE_FIX:
        target["fix_prompt"], target["fix"] = probe["fix_prompt"], copy.deepcopy(probe["fix"])
    if probe["check_id"] in LIVE_READING:
        for key in ("title", "actually", "files", "trace"):
            target[key] = copy.deepcopy(probe[key])


def _redacted(texts):
    return set(_REDACTED.findall(" ".join(texts)))


def _same_secret(item, others):
    """The finding whose lit lines hold a redacted secret the probe's evidence holds, or None."""
    mine = _redacted(loc["snippet"] for loc in item["files"])
    found = [other for other in others if mine & _redacted(_lit_lines(other))] if mine else []
    found.sort(key=lambda other: any(posixpath.basename(path).startswith(".env") for path in _code_files(other)))
    return found[0] if found else None


# A probe finding with no code of its own joins the finding of its check whose code is about the same
# thing: (check, how the probe finding's title starts, a pattern for that code's snippet).
LIVE_TOPICS = (
    ("CFG-003", "Source maps", re.compile(r"(?i)source.?maps?")),
    ("AUTH-001", "", re.compile(r"createClient|createBrowserClient|flowType|detectSessionInUrl")),
    ("CFG-001", "", re.compile(r"(?i)origin|cors")),
)


# Checks whose live finding knows the fix better than the settings do: P-08 read the certificate, so MAIL-004's fix
# names the authority it came from.
LIVE_FIX = ("MAIL-004",)
# Checks whose live finding reads, live, the same settings the snapshot holds: the live reading is the newer, so it
# replaces its settings twin's title, explanation, evidence and trace, and a name it finds nothing wrong with drops
# the settings finding about it (the fragment's meta dns_passed), with a note that the snapshot was out of date.
LIVE_READING = ("MAIL-001", "MAIL-002", "MAIL-004")


def _dns_names(item):
    """The DNS names a finding is about: the paths of its "dns: <name>" settings."""
    return {loc["path"] for loc in item["files"] if loc["source"] == "config" and loc["path"].startswith("dns: ")}


def _live_passes(fragments):
    """{check id: {"dns: <name>"}} for the names a probe fragment's live DNS answers found nothing wrong with."""
    found = {}
    for fragment in fragments:
        if fragment["producer"] != "probe":
            continue
        for check_id, names in (fragment["meta"].get("dns_passed") or {}).items():
            if check_id in LIVE_READING and isinstance(names, list):
                found.setdefault(check_id, set()).update("dns: " + name for name in names if isinstance(name, str))
    return found


def drop_out_of_date(results, passes):
    """(the results without the settings findings about names the live reading passed, a note naming them or "").
    A result left with no finding is passed, or could not check when it said what it could not tell."""
    stale = {item["id"]: sorted(_dns_names(item)) for result in results for item in result["findings"]
             if item["kind"] != "probe" and _dns_names(item) and _dns_names(item) <= passes}
    if not stale:
        return results, ""
    kept = []
    for result in results:
        findings = [item for item in result["findings"] if item["id"] not in stale]
        if result["findings"] and not findings:
            result = dict(result, outcome="could_not_check" if result["reason"] else "passed", findings=[])
        elif len(findings) != len(result["findings"]):
            result = dict(result, findings=findings)
        kept.append(result)
    names = sorted({path[len("dns: "):] for paths in stale.values() for path in paths})
    return kept, "The DNS snapshot was out of date: P-08 read %s live and found nothing wrong." % (
        names[0] if len(names) == 1 else "%s and %s" % (", ".join(names[:-1]), names[-1]))


def _in_span(other, path, first, last):
    return any(loc["source"] == "file" and loc["path"] == path and first <= loc["line"] <= last
               for loc in other["files"])


def _served(item):
    """The paths a probe finding's requests asked for: 'GET /.env signed out' -> '/.env'."""
    return [loc["path"].split(" ")[1] for loc in item["files"]
            if loc["source"] == "http" and loc["path"].count(" ") >= 1 and loc["path"].split(" ")[1] != "/"]


def _partner(item, others, spans):
    """The finding a probe finding confirms, or None.

    A probe finding that names a route's code joins the finding of its check inside that route: from the
    route's line to the line before the next route in the file (the scan's spans), or the finding at the code it
    names; of several there, the one with the same headline. One with no code joins,
    in this order: the finding whose lit line holds the same redacted secret (a code file before an env
    file); the finding about the file it was served (`public/.env` for `/.env`); the finding whose code
    is about the same thing (LIVE_TOPICS); and the check's only finding with no code (a provider setting). A finding
    about a DNS name (P-08's) joins only the finding about the same name, or stays alone.
    """
    code = next((loc for loc in item["files"] if loc["source"] == "file"), None)
    if code is not None:
        last = spans.get((code["path"], code["line"]), code["line"])
        inside = [other for other in others if _in_span(other, code["path"], code["line"], last)]
        same = [other for other in inside if other.get("headline") == item.get("headline")]
        return (same or inside or [None])[0]       # findings on one line: the one about the same thing
    names = _dns_names(item)
    if names:
        return next((other for other in others if names & _dns_names(other)), None)
    target = _same_secret(item, others)
    if target is not None:
        return target
    for path in _served(item):
        name = path.lstrip("/")
        target = next((other for other in others if any(rel == name or rel.endswith("/" + name)
                                                        for rel in _code_files(other))), None)
        if target is not None:
            return target
    for check_id, title, lit in LIVE_TOPICS:
        if item["check_id"] == check_id and item["title"].startswith(title):
            target = next((other for other in others if any(lit.search(loc["snippet"]) for loc in other["files"]
                                                             if loc["source"] == "file")), None)
            if target is not None:
                return target
    bare = [other for other in others if not _code_files(other)]
    return bare[0] if len(bare) == 1 else None


def attach_live(found, spans=None):
    """Fold each probe finding into the finding of the same check it confirms (see _partner).

    Its request steps join the trace before the impact step, its live evidence joins `files` (the code is
    already there), and the finding becomes confirmed live, with the worse severity of the two. A probe
    finding with no partner stays a finding of its own.
    """
    probes = [item for item in found if item["kind"] == "probe"]
    others = [copy.deepcopy(item) for item in finding.sort_findings(
        [item for item in found if item["kind"] != "probe"])]
    if not probes or not others:
        return found
    alone = []
    for item in probes:
        target = _partner(item, others, spans or {})
        if target is None:
            alone.append(item)
            continue
        _confirm(target, [step for step in item["trace"] if step["kind"] == "request"],
                 [loc for loc in item["files"] if loc["source"] != "file"], item)
    return others + alone


def _field_name(path):
    return [part for part in re.split(r"[.\[\]]+", path) if part][-1] if path.strip(".[]") else ""


def _lit_lines(item):
    out = []
    for loc in item["files"]:
        lines = loc["snippet"].split("\n")
        at = loc["line"] - loc["snippet_start"]
        if 0 <= at < len(lines):
            out.append(lines[at])
    return out


def _lit(item):
    """(file, line, text) for each line a finding lights in its code."""
    out = []
    for loc in item["files"]:
        lines = loc["snippet"].split("\n")
        at = loc["line"] - loc["snippet_start"]
        if loc["source"] == "file" and 0 <= at < len(lines):
            out.append((loc["path"], loc["line"], lines[at]))
    return out


def confirm_by_leads(found, leads):
    """Mark a finding confirmed live when a P-11 lead covers the code it lights and names its field.

    A lead is a route where the free and paid accounts got the same values. A finding is
    confirmed by it when a line the finding lights sits in the lead's route (its file, from
    the route's line to the line before the next route: `line` to `end`) and names one of the
    lead's fields as a whole word of three letters or more. So a lead confirms only the field
    it saw, where it served it. A lead that confirms a finding is marked with the finding's id
    (lead["finding"]).
    """
    out = []
    for item in found:
        lit = _lit(item)
        if item["kind"] == "probe" or not lit:
            out.append(item)
            continue
        for lead in leads:
            last = lead.get("end", lead["line"])
            words = " ".join(text for path, line, text in lit if path == lead["file"] and lead["line"] <= line <= last)
            named = sorted({name for name in map(_field_name, lead["same"]) if len(name) >= 3
                            and re.search(r"(?<![\w$])%s(?![\w$])" % re.escape(name), words)}) if words else []
            if not named:
                continue
            item = copy.deepcopy(item)
            step = trace.step("request", "As the free account, %s answered with %s, the same as the paid account "
                                         "got" % (lead["path"], ", ".join(named)), lead["evidence"],
                              verdict="unsafe", event=lead["event"])
            _confirm(item, [step], [lead["evidence"]])
            lead["finding"] = item["id"]
            break
        out.append(item)
    return out


def namespaced(fragments):
    """The fragments with their activity ids kept apart. Each producer numbers its events from 1 (scan:1), so two
    fragments from separate runs of one producer (two live scans given to audit.py) share ids: a later fragment that
    uses an id an earlier one used has every event renamed with a number after its producer (scan2:1, scan3:1 ...),
    and every reference to them in that fragment (a trace step's or a lead's `event`) renamed with them. A fragment
    whose ids are all new is kept as it is."""
    used, out = set(), []
    for fragment in fragments:
        ids = [event.get("id") for event in fragment["meta"].get("activity", []) if isinstance(event, dict)]
        if not used.intersection(ids):
            used.update(ids)
            out.append(fragment)
            continue
        number = 2
        mapping = {old: _numbered(old, number) for old in ids}
        while used.intersection(mapping.values()):
            number += 1
            mapping = {old: _numbered(old, number) for old in ids}
        fragment = _renamed(fragment, mapping)
        for event in fragment["meta"].get("activity", []):
            if isinstance(event, dict) and event.get("id") in mapping:
                event["id"] = mapping[event["id"]]
        used.update(mapping.values())
        out.append(fragment)
    return out


def per_target(fragments):
    """The fragments with each probe finding known by its target too. A probe's finding id says what and where on a
    site (CFG-002 at `GET / signed out`), not which site, so scans of two targets give their findings one id: a
    later probe fragment for other targets has each such finding's id made from the id and its targets, so both
    stay. The first is kept as it is."""
    first, out = {}, []
    for fragment in fragments:
        targets = tuple(sorted(fragment["meta"].get("targets", []))) if fragment["producer"] == "probe" else None
        clash = {item["id"] for result in fragment["checks"] for item in result["findings"]
                 if targets is not None and first.get(item["id"], targets) != targets}
        for result in fragment["checks"]:
            for item in result["findings"]:
                first.setdefault(item["id"], targets)
        if clash:
            fragment = copy.deepcopy(fragment)
            for result in fragment["checks"]:
                for item in result["findings"]:
                    if item["id"] in clash:
                        basis = "%s|%s" % (item["id"], " ".join(targets))
                        item["id"] = "%s-%s" % (item["check_id"], hashlib.sha1(basis.encode("utf-8")).hexdigest()[:8])
        out.append(fragment)
    return out


def _numbered(event_id, number):
    """scan:3 numbered 2 is scan2:3."""
    producer, colon, count = str(event_id).rpartition(":")
    return "%s%d:%s" % (producer, number, count) if colon else "%s%d" % (event_id, number)


def _renamed(value, mapping):
    """A copy of value with every `event` that names an id in mapping renamed."""
    if isinstance(value, dict):
        return {key: mapping[item] if key == "event" and isinstance(item, str) and item in mapping
                else _renamed(item, mapping) for key, item in value.items()}
    if isinstance(value, list):
        return [_renamed(item, mapping) for item in value]
    return value


def gather_activity(fragments, extra=()):
    """Every fragment's activity events plus any extra ones, sorted by time. Ids must be unique."""
    events = []
    seen = set()
    for event in [e for fragment in fragments for e in fragment["meta"].get("activity", [])] + list(extra):
        if event["id"] in seen:
            raise ValueError("duplicate activity event id %s" % event["id"])
        seen.add(event["id"])
        events.append(event)
    return sorted(events, key=lambda event: (event["at"], event["id"]))


def check_event_links(findings, events):
    known = {event["id"] for event in events}
    for item in findings:
        for step in item["trace"]:
            if step["event"] is not None and step["event"] not in known:
                raise ValueError("%s points at a missing activity event %s" % (item["id"], step["event"]))


class Pseudonyms:
    """person-1, person-2 ... in order of first appearance; the same value always gets the same name."""

    def __init__(self):
        self.names = {}

    def name(self, value):
        key = value.strip().lower().replace("%40", "@")
        if key not in self.names:
            self.names[key] = "person-%d" % (len(self.names) + 1)
        return self.names[key]

    def text(self, value):
        return _EMAIL.sub(lambda match: self.name(match.group(0)), value)


def _personal_fields():
    fields = set()
    for source in logsources.SOURCES.values():
        fields |= set(source.personal)
    return fields


def _scrub(value, names, personal, key=None):
    if isinstance(value, str):
        return names.name(value) if key in personal and value.strip() else names.text(value)
    if isinstance(value, list):
        return [_scrub(item, names, personal, key) for item in value]
    if isinstance(value, dict):
        return {k: _scrub(value[k], names, personal, k) for k in sorted(value)}
    return value


def _personal_values(value, personal, key=None, found=None, shortest=3):
    """The text values held in personal fields. A hit's summary is scrubbed of those three
    characters or longer (a shorter one would scrub ordinary words); the summary's entities,
    whole values, take every one, as _scrub does in the hits."""
    found = set() if found is None else found
    if isinstance(value, dict):
        for k, item in value.items():
            _personal_values(item, personal, k, found, shortest)
    elif isinstance(value, list):
        for item in value:
            _personal_values(item, personal, key, found, shortest)
    elif isinstance(value, str) and key in personal and len(value.strip()) >= shortest:
        found.add(value)
    return found


def _source_fields(attribute):
    """One of the sources' field lists (identifiers, owned) over every source."""
    fields = set()
    for source in logsources.SOURCES.values():
        fields |= set(getattr(source, attribute))
    return fields


def _people_in(value, patterns, skip, owners, owned, key=None):
    """Every string with each person's value, as a whole word, replaced; not in a personal field or one that names a
    thing (skip). An owner/name value (owned) whose owner is a person's value (owners) gets that person's name."""
    if isinstance(value, str):
        if key in owned:
            owner, sep, rest = value.partition("/")
            found = owners.get(owner.strip().lower()) if sep else None
            return found + sep + rest if found else value
        if key in skip:
            return value
        for pattern, name in patterns:
            value = pattern.sub(name, value)
        return value
    if isinstance(value, list):
        return [_people_in(item, patterns, skip, owners, owned, key) for item in value]
    if isinstance(value, dict):
        return {k: _people_in(item, patterns, skip, owners, owned, k) for k, item in value.items()}
    return value


def _summary_again(hit, clean):
    """A one-event detection hit's summary written again from its pseudonymised fields, so a value that is both a
    person's and a thing's name (a login and a branch called main) changes only where it is the person's; None
    unless the hit's summary is that event's own summary."""
    events = hit.get("events")
    if not isinstance(events, list) or len(events) != 1 or not isinstance(events[0], dict) or hit.get("count") != 1:
        return None
    source = logsources.SOURCES.get(events[0].get("source"))
    fields, scrubbed = events[0].get("fields"), clean["events"][0].get("fields")
    if source is None or not isinstance(fields, dict) or not isinstance(scrubbed, dict):
        return None
    try:
        if redact.redact_text(source.summary(fields)) != hit.get("summary"):
            return None
        return redact.redact_text(source.summary(scrubbed))
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def _scrub_hit(hit, names, personal, identifiers=None, owned=None):
    """A hit with emails and personal fields replaced, including where they appear in its summary and, as whole
    words, in the text of its other fields (Vercel's activity text names the person who acted). A name matches in
    any case, as Pseudonyms counts it, and as a whole word it may end a sentence: dev-2. but not dev-2.example.
    Fields that name things (identifiers: a branch, a tag) keep their words, the owner of an owner/name field (owned)
    becomes its person's name, and a one-event hit's summary is written again from the scrubbed fields."""
    raw = _personal_values(hit, personal)
    clean = _scrub(hit, names, personal)
    ordered = sorted(raw, key=len, reverse=True)
    for value in ordered:
        clean["summary"] = re.sub(re.escape(value), lambda match, value=value: names.name(value), clean["summary"],
                                  flags=re.I)
    patterns = [(re.compile(r"(?<![\w@.%%+/-])%s(?![\w@%%+/-]|\.\w)" % re.escape(value), re.I), names.name(value))
                for value in ordered]
    identifiers = _source_fields("identifiers") if identifiers is None else set(identifiers)
    owned = _source_fields("owned") if owned is None else set(owned)
    owners = {value.strip().lower(): names.name(value) for value in _personal_values(hit, personal, shortest=1)}
    for key in ("events", "group"):
        if (patterns or owners) and key in clean:
            clean[key] = _people_in(clean[key], patterns, set(personal) | identifiers, owners, owned)
    again = _summary_again(hit, clean)
    if again is not None:
        clean["summary"] = again
    return clean


def hunt_for_report(hunt, raw=False):
    """The hunt result as the report carries it: no run block, capped, with pseudonyms unless raw."""
    data = copy.deepcopy({key: value for key, value in hunt.items()
                          if key not in ("run", "schema_version", "tool", "version")})
    kept, truncated, per_rule = [], {}, {}
    for hit in data["hits"]:
        count = per_rule.get(hit["rule"], 0)
        if count >= HITS_PER_RULE:
            truncated[hit["rule"]] = truncated.get(hit["rule"], 0) + 1
            continue
        per_rule[hit["rule"]] = count + 1
        if len(hit["events"]) > EVENTS_PER_HIT:
            hit["more_events"] += len(hit["events"]) - EVENTS_PER_HIT
            hit["events"] = hit["events"][:EVENTS_PER_HIT]
        kept.append(hit)
    data["hits"] = redact.redact_deep(kept)
    data["truncated"] = truncated
    data["pseudonyms"] = not raw
    if not raw:
        names, personal = Pseudonyms(), _personal_fields()
        data["hits"] = [_scrub_hit(hit, names, personal) for hit in data["hits"]]
        _scrub_entities(data.get("summary", {}).get("entities"), hunt["hits"], names, personal)
    return data


def _scrub_entities(entities, hits, names, personal):
    """The summary's top entities with the hits' pseudonyms: a value any hit held in a
    personal field becomes its person-N, and an email inside any value is replaced."""
    if not entities:
        return
    held = set()
    for hit in hits:
        held |= _personal_values(hit, personal, shortest=1)
    for items in entities.values():
        for item in items:
            value = item["value"]
            item["value"] = names.name(value) if value in held else names.text(value)


def link_hunt(findings, hunt):
    """Give each finding whose check rule took part in the hunt a status; signs sort first."""
    rows = {row["id"]: row for row in hunt["rules"] if row["origin"] == "check"}
    spans = {s["source"]: (s["first"], s["last"]) for s in hunt["sources"] if s["events"]}
    for item in findings:
        row = rows.get(item["check_id"])
        if row is None:
            continue
        hits = [hit for hit in hunt["hits"] if hit["rule"] == row["id"]]
        if row["status"] == "ran":
            status = "signs" if hits else "blind" if row["blind_fields"] else "none_seen"
        else:
            status = _STATUS[row["status"]]
        windows = [spans[name] for name in row["sources"] if name in spans]
        item["hunt"] = {
            "status": status,
            "rule": row["id"],
            "hits": len(hits),
            "first": min(hit["first"] for hit in hits) if hits else None,
            "last": max(hit["last"] for hit in hits) if hits else None,
            "window": {"from": min(w[0] for w in windows) if windows else None,
                       "to": max(w[1] for w in windows) if windows else None},
            "reason": row["reason"],
            "sources": [logsources.get(name).label for name in row["sources"]],
        }
    signs = lambda item: 0 if item.get("hunt", {}).get("status") == "signs" else 1  # noqa: E731
    return sorted(findings, key=lambda item: (finding.SEVERITY_ORDER[item["severity"]], signs(item)))


def _leads(leads):
    """The live scan's leads for the report: where free and paid accounts got the same values."""
    keys = ("route", "path", "file", "line", "same", "paid_only", "finding")
    return sorted(({key: lead[key] for key in keys} for lead in leads), key=lambda lead: (lead["route"], lead["path"]))


def _scan_routes(fragments):
    """The live scan's routes by state, from each probe fragment's meta `routes` (lib.scan.Scan.route_report), for the
    report's run.scan.routes: counts added up, routes listed once, by path; None when no scan said."""
    found = [fragment["meta"]["routes"] for fragment in fragments
             if fragment["producer"] == "probe" and isinstance(fragment["meta"].get("routes"), dict)]
    if not found:
        return None
    out = {"reads": 0, "asked": 0, "writes": [], "unresolved": [], "app_wide": []}
    refused, shadowed = [], []
    for routes in found:
        out["reads"] += int(routes.get("reads") or 0)
        out["asked"] += int(routes.get("asked") or 0)
        for item in routes.get("app_wide") or []:
            kept = {key: item[key] for key in ("what", "file", "line", "state", "reason") if key in item}
            if kept not in out["app_wide"]:
                out["app_wide"].append(kept)
        for state in ("writes", "unresolved", "refused", "shadowed"):
            for item in routes.get(state) or []:
                kept = {key: item[key] for key in ("path", "file", "line", "reason") if key in item}
                if state == "unresolved":
                    kept["asked"] = bool(item.get("asked"))
                listed = {"refused": refused, "shadowed": shadowed}.get(state, out.get(state))
                if kept not in listed:
                    listed.append(kept)
    if refused:     # routes a probe was refused when it asked them (stage 5e, decision 1)
        out["refused"] = refused
    if shadowed:    # routes another route may answer, as its pattern also fits (stage 5e, decision 2)
        out["shadowed"] = shadowed
    for state in ("writes", "unresolved", "refused", "shadowed"):
        out.get(state, []).sort(key=lambda item: (item.get("path", ""), item.get("file", ""), item.get("line", 0)))
    return out


def _run_meta(fragments, app_name, generated_at, events, leads=()):
    recon = {}
    providers = {}
    probes, targets = set(), set()
    reasoning = False
    for fragment in fragments:
        meta = fragment["meta"]
        if fragment["producer"] == "run_checks":
            recon = meta.get("recon", {})
            for item in meta.get("providers", []):
                providers[item["name"]] = item["source"]
        elif fragment["producer"] == "probe":
            probes.update(meta.get("probes", []))
            targets.update(meta.get("targets", []))
        elif fragment["producer"] == "reasoned":
            reasoning = True
    run = {
        "app_name": app_name,
        "generated_at": generated_at,
        "stack": list(recon.get("frameworks", [])) + list(recon.get("providers", [])),
        "languages": list(recon.get("languages", [])),
        "providers_read": [{"name": name, "source": source} for name, source in sorted(providers.items())],
        "probes": sorted(probes),
        "probe_targets": sorted(targets),
        "reasoning": reasoning,
        "files_scanned": int(recon.get("files_scanned", 0)),
        "activity": events,
    }
    if leads:
        run["leads"] = _leads(leads)
    routes = _scan_routes(fragments)
    if routes is not None:
        run["scan"] = {"routes": routes}
    return run


def merge(fragments, specs, app_name, generated_at, show_all=False, hunt=None, raw_report=False):
    schema = jsonio.load(paths.SCHEMA_PATH)
    problems = []
    for index, fragment in enumerate(fragments):
        problems += ["fragment %d %s" % (index + 1, e) for e in schema_check.validate_def(fragment, schema, "fragment")]
    if problems:
        raise ValueError("; ".join(problems))
    fragments = per_target(namespaced(fragments))
    by_check = {}
    leads = [dict(lead, finding=None) for fragment in fragments if fragment["producer"] == "probe"
             for lead in fragment["meta"].get("leads", [])]
    for fragment in fragments:
        for result in fragment["checks"]:
            if result["id"] not in specs:
                raise ValueError("unknown check %s" % result["id"])
            by_check.setdefault(result["id"], []).append(result)
    spans = {(span["file"], span["start"]): span["end"] for fragment in fragments if fragment["producer"] == "probe"
             for span in fragment["meta"].get("spans", [])}
    findings, seen, coverage = [], set(), []
    counts = {outcome: 0 for outcome in _ORDER}
    passes = _live_passes(fragments)
    for check_id, spec in specs.items():
        results, stale = drop_out_of_date(by_check.get(check_id, []), passes.get(check_id, set()))
        outcome, reason = combine(results, spec)
        reason = ("%s %s" % (reason, stale)).strip()
        own, place = [], {}
        for result in results:
            for item in result["findings"]:
                if item["id"] not in seen:
                    seen.add(item["id"])
                    place[item["id"]] = len(own)
                    own.append(item)
                elif item["id"] in place and finding.SEVERITY_ORDER[item["severity"]] < \
                        finding.SEVERITY_ORDER[own[place[item["id"]]]["severity"]]:
                    own[place[item["id"]]] = item     # the same finding reported twice: the worse one stays
        own = confirm_by_leads(attach_live(own, spans), [lead for lead in leads if lead["check_id"] == check_id])
        findings += own
        worst = min((item["severity"] for item in own), key=finding.SEVERITY_ORDER.get, default=None)
        counts[outcome] += 1
        coverage.append({
            "id": check_id, "title": spec["title"], "category": spec["category"],
            "kinds": list(spec["kinds"]), "severity": spec["severity"], "worst": worst,
            "outcome": outcome, "reason": reason, "passed_note": spec["passed_note"],
            "findings": len(own),
        })
    findings = finding.sort_findings(findings)
    recorder = activity.Recorder("merge")
    live = sum(1 for item in findings if item["confirmed_live"])
    text = "Merged %d fragments: %d problem%s, %d confirmed live" % (
        len(fragments), len(findings), "" if len(findings) == 1 else "s", live)
    if hunt is not None:
        text += "; the log hunt found %d hit%s" % (len(hunt["hits"]), "" if len(hunt["hits"]) == 1 else "s")
    recorder.add("scan", "merge", text)
    extra = recorder.events + (list(hunt["run"]["activity"]) if hunt is not None else [])
    events = gather_activity(fragments, extra)
    check_event_links(findings, events)
    hidden = 0 if show_all else sum(1 for item in findings if item["confidence"] == "low")
    if not show_all:
        findings = [item for item in findings if item["confidence"] != "low"]
    if hunt is not None:
        findings = link_hunt(findings, hunt)
    report = {
        "tool": version.TOOL_NAME,
        "version": version.TOOL_VERSION,
        "schema_version": version.SCHEMA_VERSION,
        "run": _run_meta(fragments, app_name, generated_at, events, leads),
        "coverage": {"total": len(coverage), "counts": counts, "checks": coverage},
        "findings": findings,
        "hidden_low_confidence": hidden,
    }
    if hunt is not None:
        report["hunt"] = hunt_for_report(hunt, raw_report)
    report = redact.redact_deep(report)     # findings.json is shared too: nothing in it escapes redaction
    errors = schema_check.validate(report, schema)
    if errors:
        raise ValueError("; ".join(errors))
    return report


def output_refusal(path):
    """Why findings.json may not be written at `path`, as a sentence, or None, from the shared writer's checks
    (lib.outfile): a link at the file or its folder, a file with more than one name, a real path outside the folder.
    The write itself goes through the same writer: a new file renamed into place, checked where it landed."""
    try:
        outfile.check_file(path)
    except outfile.LinkedOutput as exc:
        return str(exc)
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description="Merge stillopen fragments into findings.json.")
    parser.add_argument("--fragments", nargs="+", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--app-name", required=True)
    parser.add_argument("--date", help="ISO time for the report (defaults to now, UTC)")
    parser.add_argument("--all", action="store_true", help="keep low-confidence findings")
    parser.add_argument("--hunt", help="hunt.json from hunt.py, to add what the logs show")
    parser.add_argument("--raw-report", action="store_true", help="keep emails and names from the logs as they are")
    args = parser.parse_args(argv)
    refused = output_refusal(args.out)
    if refused:
        print("Merge failed: %s" % refused, file=sys.stderr)
        return 2
    generated = args.date or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        hunt = jsonio.load(args.hunt) if args.hunt else None
        report = merge([jsonio.load(path) for path in args.fragments], speclib.load_all(paths.CHECKS_DIR),
                       args.app_name, generated, show_all=args.all, hunt=hunt, raw_report=args.raw_report)
    except (ValueError, OSError) as exc:
        print("Merge failed: %s" % exc, file=sys.stderr)
        return 2
    try:
        jsonio.dump(report, args.out)
    except (ValueError, OSError) as exc:      # a path the writer refuses says why, never with a traceback
        print("Merge failed: %s" % exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
