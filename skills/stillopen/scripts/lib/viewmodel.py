"""The view model: every number, list and plain sentence the report shows, prepared from the merged report.

Pure and deterministic: the same report gives the same view model, byte for byte. The page only draws what is
here. Findings, checks and rules are referred to by id and their own text is read from the report, so nothing is
held twice. Every sentence comes from the fixed templates below; nothing is written freely.
"""
import math
import re

from lib import hunt_summary, timeparse

VIEW_VERSION = 1
SEVERITIES = ("critical", "high", "medium", "low", "info")
URGENCY = {"critical": "Fix now", "high": "Fix soon", "medium": "Worth fixing", "low": "Minor", "info": "Good to know"}
AREAS = {
    "auth": "Logins and sessions", "payments": "Payments and checkout", "webhooks": "Messages from other services",
    "paywall": "Paid features", "database": "Your database", "secrets": "Secret keys", "config": "Website settings",
    "ci": "Build and deploy", "mail": "Email and domain", "native": "Mobile apps", "app": "How the app behaves",
    "abuse": "Abuse and limits", "privacy": "Personal data and consent",
}
# What someone could do, one phrase per area, for the plain lede.
PHRASES = {
    "auth": "take over accounts", "database": "read or change private data",
    "paywall": "get paid features for free", "payments": "get paid features for free",
    "secrets": "use your secret keys", "webhooks": "fake messages from your payment provider",
    "abuse": "run up your bills or flood your app", "ci": "change your code without review",
    "config": "use your site from other sites", "app": "repeat what should happen once",
    "mail": "send email that looks like it came from you", "native": "read sessions off people's phones",
    "privacy": "see or misuse people's personal data",
}
# How sure a finding is, in words: what its evidence supports, never more.
SURE = {"high": "Strong evidence", "medium": "Likely", "low": "Possible"}
# Each kind of evidence a finding can rest on, a label of its own, in the order shown.
EVIDENCE = (("code", "Found in the code"), ("settings", "Found in your settings"),
            ("reasoning", "Claude's reading of the code"), ("seen_live", "Seen live"),
            ("confirmed_live", "Confirmed live"), ("logs", "In your logs"))
FOUND_IN = {"code": "code", "config": "settings", "reasoning": "reasoning"}
# Providers whose settings snapshot.py reads, by the name recon gives them in the stack.
SETTINGS = ("Supabase", "Stripe")
ROUTES_SHOWN = 3     # routes the live scan left out, named on Home with their reasons
# The button under the first few cards, by headline case.
MORE = {"now": "%d more to fix now", "soon": "%d more to fix soon", "worth": "%d more worth a look"}
# Where a setting lives, in words: the first prefix that matches a location's path.
PLACES = (
    ("supabase: auth", "your Supabase sign-in settings"),
    ("supabase: database", "your live Supabase database"),
    ("supabase:", "your Supabase settings"),
    ("stripe: webhook", "your Stripe webhook settings"),
    ("stripe:", "your Stripe settings"),
    ("vercel:", "your Vercel project settings"),
    ("github:", "your GitHub repository settings"),
    ("dns:", "your domain's DNS records"),
    ("firebase:", "your Firebase settings"),
)
FOUND_BY = ("code", "config", "reasoning", "probe")
OUTCOMES = ("failed", "could_not_check", "passed", "not_applicable")
# Each outcome in words: the label over its count, and the tag on each check.
OUTCOME_LABELS = {"failed": "Found a problem", "could_not_check": "Couldn't check", "passed": "Fine",
                  "not_applicable": "Doesn't apply"}
OUTCOME_TAGS = {"failed": "Problem", "could_not_check": "Couldn't check", "passed": "Fine",
                "not_applicable": "Doesn't apply"}
# What this audit can't tell you. The reasoning and log lines are added when they apply.
LIMITS = (
    "A check that found nothing only means its own test passed. It does not prove that the app is safe.",
    "Code checks read JavaScript, TypeScript, Python and SQL. Code in other languages is not checked.",
    "Settings from your providers are as they were when this audit read them.",
)
REASONING_LIMIT = "Some checks are Claude reading your code. Treat what they find as leads for a person to confirm."
LOGS_LIMIT = "A sign in your logs is a lead to look into, not proof of an attack. Only logs still kept were searched."
NO_LOGS_LIMIT = "Your logs were not searched, so this audit can't say whether anyone has tried these."
# The security path.
TOP = 8
CONFIDENCE = tuple((key, SURE[key]) for key in ("high", "medium", "low"))
NO_HUNT = ("No logs were hunted for this report. Export your logs, run hunt.py on them, then merge.py with --hunt "
           "to look for signs of use.")
QUIET_HUNT = "No rule matched in these logs. That covers only the window shown and the rules that ran."
# The id line of a Sigma rule.
RULE_ID = re.compile(r"^id:\s*(\S+)\s*$", re.M)
# Where a rule's YAML lives when no finding in the report carries it.
RULE_FILES = {"check": "checks/%s.md in the skill", "pack": "the skill's hunt/rules folder",
              "user": "your own rules folder"}
FIRST = 5
BUCKETS = 36
LINE_MAX = 160
APP_MAX = 40
ELLIPSIS = chr(0x2026)
# Log bucket sizes in seconds, so buckets start on round minutes and hours; past a day, whole days.
SPANS = (60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400)
# What a card says about the logs, by the hunt status of its rule. A search that was skipped says nothing.
LOG_WORDS = {"none_seen": "No signs in your logs", "blind": "Your logs can't show this"}


def build(report):
    """The view model for a merged report (findings schema 1.2)."""
    findings = report["findings"]
    checks = report["coverage"]["checks"]
    by_check = {}
    for finding in findings:
        by_check.setdefault(finding["check_id"], []).append(finding)
    return {
        "view_version": VIEW_VERSION,
        "door": _door(len(findings), (report.get("run") or {}).get("app_name", ""), report["coverage"]),
        "counts": _counts(findings, report["coverage"]),
        "plain": dict(_plain(findings, report["coverage"]), not_covered=_not_covered(report)),
        "signs": _signs(findings),
        "logs": _logs(report.get("hunt")),
        "rules": _rules(report.get("hunt"), findings),
        "coverage": _coverage(checks, by_check),
        "checked": _checked(report),
        "security": _security(findings, report["coverage"], report.get("hidden_low_confidence") or 0,
                              report.get("set_aside") or []),
        "hunt": _hunt(report.get("hunt")),
        "leads": _leads((report.get("run") or {}).get("leads") or []),
    }


def _ran(coverage):
    """(checks that ran, checks that could not run): a check ran when it passed or failed."""
    counts = coverage["counts"]
    return counts.get("passed", 0) + counts.get("failed", 0), counts.get("could_not_check", 0)


def _door(count, app, coverage):
    """The question the report opens with: how many problems, in which app, and how to show them. With no problem
    found it never says "no problems" when no check ran, and names the checks that could not run. An app name too
    long for the headline is kept apart in `app`, for the door to show on its own."""
    fits = bool(app) and len(app) <= APP_MAX
    where = " in %s" % app if fits else ""
    apart = "" if fits else (app or "")
    if count:
        return {"headline": "We found %s%s." % (_plural(count, "problem", "problems"), where),
                "sub": "How should we show %s to you?" % ("it" if count == 1 else "them"), "app": apart}
    ran, could_not = _ran(coverage)
    if not ran:
        return {"headline": "Nothing could be checked%s." % where, "sub": "How should we show what happened?",
                "app": apart}
    gap = "%s could not run. " % _plural(could_not, "check", "checks") if could_not else ""
    return {"headline": "We found no problems%s." % where, "sub": gap + "How should we show the results?",
            "app": apart}


def _sev(finding):
    return finding["severity"] if finding["severity"] in SEVERITIES else "info"


def _counts(findings, coverage):
    severity = [{"severity": s, "label": URGENCY[s], "count": sum(1 for f in findings if _sev(f) == s)}
                for s in SEVERITIES]
    areas = {}
    for finding in findings:
        areas[finding["category"]] = areas.get(finding["category"], 0) + 1
    by_area = [{"area": area, "name": AREAS.get(area, area), "count": count}
               for area, count in sorted(areas.items(), key=lambda item: (-item[1], AREAS.get(item[0], item[0])))]
    found_by = {kind: sum(1 for f in findings if f["kind"] == kind) for kind in FOUND_BY}
    checks_by = {kind: sum(1 for c in coverage["checks"] if c["kinds"] and c["kinds"][0] == kind) for kind in FOUND_BY}
    outcomes = {outcome: coverage["counts"].get(outcome, 0) for outcome in OUTCOMES}
    return {"severity": severity, "areas": by_area, "found_by": found_by, "checks_by": checks_by,
            "outcomes": outcomes, "findings": len(findings), "checks": coverage["total"]}


def _plural(n, one, many):
    return "%d %s" % (n, one if n == 1 else many)


def _join(parts):
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def _signs_of(finding):
    hunt = finding.get("hunt")
    return hunt.get("hits", 0) if isinstance(hunt, dict) and hunt.get("status") == "signs" else 0


def _plain(findings, coverage):
    present = [s for s in SEVERITIES if any(_sev(f) == s for f in findings)]
    worst = present[0] if present else None
    urgent = [f for f in findings if worst is not None and _sev(f) == worst]
    n = len(urgent)
    if worst == "critical":
        case = "now"
        headline = "%s fixing now." % ("1 problem needs" if n == 1 else "%d problems need" % n)
    elif worst == "high":
        # Never "Nothing urgent" while a critical or high finding exists: a high one is urgent enough.
        case = "soon"
        headline = "%s fixing soon." % ("1 problem needs" if n == 1 else "%d problems need" % n)
    elif worst is not None:
        # Never "Nothing urgent" while any finding has signs in the logs.
        case = "worth"
        headline = "%s%s worth a look." % ("" if any(_signs_of(f) for f in findings) else "Nothing urgent. ",
                                           "1 smaller problem is" if n == 1 else "%d smaller problems are" % n)
    elif not _ran(coverage)[0]:
        case = "unchecked"
        headline = "Nothing could be checked."
    elif _ran(coverage)[1]:
        case = "none"
        headline = "No problems found, but %s could not run." % _plural(_ran(coverage)[1], "check", "checks")
    else:
        case = "none"
        headline = "These checks found no problems."
    if urgent:
        phrases = []
        # Notes that are only good to know name no threat.
        for finding in urgent if worst != "info" else []:
            phrase = PHRASES.get(finding["category"])
            if phrase and phrase not in phrases:
                phrases.append(phrase)
        lede = [_part("People could %s." % _join(phrases[:3]))] if phrases else []
        seen = sum(1 for f in urgent if _signs_of(f))
        if seen:
            lede.append(_part("Your logs show signs that someone may have tried %s." %
                              ("this" if n == 1 else "one of these" if seen == 1 else "%d of these" % seen),
                              hot=True))
        lede.append(_part("It has a fix you can paste to Claude." if n == 1 else
                          "Start at the top: each one has a fix you can paste to Claude."))
        copy = "Copy the fix for Claude" if n == 1 else (
            "Copy all %d urgent fixes" % n if case == "now" else "Copy all %d fixes" % n)
    else:
        # Only checks that passed ran and found nothing; checks that do not apply are not counted as run. Those
        # that could not run are listed beside the headline (not_covered).
        ran = coverage["counts"].get("passed", 0)
        could_not = coverage["counts"].get("could_not_check", 0)
        lede = []
        if ran:
            lede.append(_part("%s ran and found nothing to fix." % _plural(ran, "check", "checks")))
        elif could_not:
            lede.append(_part("No check that applies could run."))
        if not ran and not could_not:
            lede.append(_part("No check applied to this app." if coverage["total"] else "No checks ran."))
        if ran:
            lede.append(_part("A clean result is not proof that the app is safe."))
        copy = ""
    counts = [{"severity": s, "label": URGENCY[s], "count": sum(1 for f in findings if _sev(f) == s)}
              for s in SEVERITIES if s != "info" or any(_sev(f) == "info" for f in findings)]
    return {
        "case": case, "headline": headline, "lede": lede, "counts": counts,
        "urgent": [f["id"] for f in urgent], "first": [f["id"] for f in urgent[:FIRST]],
        "more": MORE[case] % (n - FIRST) if n > FIRST else "", "copy_label": copy,
        "cards": {f["id"]: _card(f) for f in findings},
    }


def _part(text, hot=False):
    """One sentence of the lede; a hot one (signs in the logs) is shown in red."""
    return {"text": text, "hot": hot}


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _not_covered(report):
    """What this run could not see, shown beside the Home headline: provider settings not read, the live scan not run
    or routes it left out, logs not searched or only partly read, checks that could not run, and findings with little
    evidence left out. The routes are read from run.scan.routes, {"reads", "asked", "writes": [{path, file, line,
    reason}], "unresolved": [{path, file, line, reason, asked}], "refused" and "shadowed": [{path, file, line, reason}]}:
    left out are the routes whose code writes, the unresolved ones not asked, those another route may answer as its
    pattern also fits, and those a probe was refused when it asked them (their path fits a route the scan may not ask),
    the first few named with their reasons. A report without it says nothing of routes."""
    run = report.get("run") or {}
    items = []
    read = {str(item.get("name", "")).lower() for item in run.get("providers_read", []) if isinstance(item, dict)}
    unread = [name for name in run.get("stack", []) if name in SETTINGS and name.lower() not in read]
    if unread:
        items.append(("settings", "Your %s settings were not read." % _join(unread)))
    if run and not any(probe != "P-01" for probe in run.get("probes", [])):
        items.append(("scan", "The live scan was not run, so nothing was tried on your running site."))
    writes, unresolved, shadowed, refused = _left_out(run)
    left = ["%s %s" % (_plural(len(found), "route", "routes"), why) for found, why in
            ((writes, "whose code changes data"), (unresolved, "whose code it could not follow to the end"),
             (shadowed, "whose path another route's pattern also fits"),
             (refused, "whose path fits a route it may not ask")) if found]
    if left:
        named = [_route(route) for route in (writes + unresolved + shadowed + refused)[:ROUTES_SHOWN]]
        more = len(writes) + len(unresolved) + len(shadowed) + len(refused) - len(named)
        items.append(("routes", "The live scan left out %s." % _join(left),
                      named + (["And %d more." % more] if more else [])))
    hunt = report.get("hunt")
    if not isinstance(hunt, dict):
        items.append(("logs", "Your logs were not searched."))
    else:
        partial = [source.get("label", source.get("source", "")) for source in hunt.get("sources", [])
                   if (source.get("collected") or {}).get("partial")]
        if partial:
            items.append(("logs", "Some logs were only partly read: %s." % _join(partial)))
        skipped = len(hunt.get("files_not_read", []))
        if skipped:
            items.append(("logs", "%s of logs could not be read." % _plural(skipped, "file", "files")))
    could_not = report["coverage"]["counts"].get("could_not_check", 0)
    if could_not:
        items.append(("checks", "%s could not run: Checked says why." % _plural(could_not, "check", "checks")))
    hidden = _count(report.get("hidden_low_confidence"))
    if hidden:
        items.append(("hidden", "%s with little evidence %s left out of this report." % (
            _plural(hidden, "finding", "findings"), "was" if hidden == 1 else "were")))
    aside = len(report.get("set_aside") or [])
    if aside:
        items.append(("set_aside", "%s %s set aside after a review of the code found %s safe: the Security view "
                                   "lists %s under Findings, with the reason." % (
                                       _plural(aside, "finding", "findings"), "was" if aside == 1 else "were",
                                       "it" if aside == 1 else "them", "it" if aside == 1 else "each")))
    return [dict({"kind": item[0], "text": item[1]}, **({"details": item[2]} if len(item) > 2 else {}))
            for item in items]


def _left_out(run):
    """(routes whose code writes, unresolved routes not asked, routes another route may answer, routes a probe was
    refused) from run.scan.routes; each empty when it is missing or not of that shape."""
    scan = run.get("scan") if isinstance(run.get("scan"), dict) else {}
    routes = scan.get("routes") if isinstance(scan.get("routes"), dict) else {}

    def listed(key):
        found = routes.get(key)
        return [route for route in found if isinstance(route, dict)] if isinstance(found, list) else []
    return (listed("writes"), [route for route in listed("unresolved") if not route.get("asked")], listed("shadowed"),
            listed("refused"))


def _route(route):
    """A route left out, in words: its path, where its code is, and why."""
    where = str(route.get("file") or "")
    if where and isinstance(route.get("line"), int) and not isinstance(route.get("line"), bool):
        where = "%s, line %d" % (where, route["line"])
    said = str(route.get("path") or "a route") + (" (%s)" % where if where else "")
    reason = str(route.get("reason") or "").strip().rstrip(".")
    return "%s: %s." % (said, reason) if reason else said + "."


def evidence(finding):
    """The kinds of evidence a finding rests on, each a label of its own: where it was found (the code, your
    settings, Claude's reading of the code), seen live (observed_live: the live scan saw something, which is not
    proof), confirmed live (confirmed_live: the live scan's own answer confirmed it, which for a probe may be one
    read), and signs in your logs. A live test's own finding that is neither was still seen live. observed_live is read
    with .get: reports made before it existed lack it."""
    kinds = [FOUND_IN[finding.get("kind")]] if finding.get("kind") in FOUND_IN else []
    if finding.get("confirmed_live"):
        kinds.append("confirmed_live")
    elif finding.get("observed_live", False) or finding.get("kind") == "probe":
        kinds.append("seen_live")
    if _signs_of(finding):
        kinds.append("logs")
    labels = dict(EVIDENCE)
    return [{"kind": kind, "label": labels[kind]} for kind in kinds]


def _card(finding):
    loc = finding["files"][0] if finding["files"] else None
    signs = _signs_of(finding)
    hunt = finding.get("hunt") if isinstance(finding.get("hunt"), dict) else {}
    if signs:
        logs = "%s in your logs" % _plural(signs, "sign", "signs")
    else:
        logs = LOG_WORDS.get(hunt.get("status"), "")
    return {"urgency": URGENCY[_sev(finding)], "area": AREAS.get(finding["category"], finding["category"]),
            "place": place(loc), "line": cited_line(loc), "signs": signs, "logs": logs,
            "sure": SURE.get(finding["confidence"], SURE["low"]), "evidence": evidence(finding)}


def place(loc):
    """Where a finding is, in words: a file's path and line, or the setting it lives in."""
    if loc is None:
        return "your project"
    if loc["source"] == "file":
        return "%s, line %d" % (loc["path"], loc["line"]) if loc.get("line") else loc["path"]
    if loc["source"] == "http":
        return "a live test of your site"
    path = loc["path"].lower()
    for prefix, words in PLACES:
        if path.startswith(prefix):
            return words
    return "your provider settings"


def cited_line(loc):
    """The one line a finding rests on: the cited line of its snippet, trimmed and kept short."""
    if loc is None or not loc.get("snippet"):
        return ""
    lines = loc["snippet"].split("\n")
    text = ""
    if loc.get("line") and loc.get("snippet_start"):
        index = loc["line"] - loc["snippet_start"]
        text = lines[index] if 0 <= index < len(lines) else ""
    if not text.strip():
        text = next((line for line in lines if line.strip()), "")
    text = text.strip()
    return text if len(text) <= LINE_MAX else text[:LINE_MAX - 1].rstrip() + ELLIPSIS


def _signs(findings):
    rows = []
    for finding in findings:
        hunt = finding.get("hunt")
        if isinstance(hunt, dict) and hunt.get("status") == "signs":
            rows.append({"id": finding["id"], "check_id": finding["check_id"], "severity": _sev(finding),
                         "hits": hunt.get("hits", 0), "first": hunt.get("first"), "last": hunt.get("last")})
    return sorted(rows, key=lambda row: (SEVERITIES.index(row["severity"]), -row["hits"], row["id"]))


def _event_times(hit):
    """(epoch seconds, level) for every event a hit holds: its listed events, and the rest at the hit's own time."""
    level = hit.get("level", "low")
    times = [timeparse.parse_time(event.get("time")) for event in hit.get("events", [])]
    times = [t for t in times if t is not None]
    rest = hit.get("more_events", 0) or 0
    stamp = timeparse.parse_time(hit.get("time"))
    if stamp is None:
        stamp = timeparse.parse_time(hit.get("first"))
    if stamp is not None:
        times += [stamp] * rest
    return [(t, level) for t in times]


def _bucket_size(span):
    """The smallest round bucket size that fits the span into the buckets."""
    need = int(math.ceil(span / float(BUCKETS)))
    for size in SPANS:
        if size >= need:
            return size
    return int(math.ceil(need / 86400.0)) * 86400


def _logs(hunt):
    if not isinstance(hunt, dict):
        return {"hunted": False, "buckets": []}
    # Hits on settings as they stand are not changes at the time they last changed, so the chart leaves them out.
    events = [pair for hit in hunt.get("hits", []) if not hit.get("standing") for pair in _event_times(hit)]
    # Hits merge.py dropped past its per-rule cap are counted here, as the timeline cannot draw them.
    not_drawn = sum((hunt.get("truncated") or {}).values())
    # The window is everything the hunt covered (the asked-for window and what each source held), so quiet
    # stretches show as quiet, not just the hits.
    moments = [t for t, _level in events]
    window = hunt.get("window") or {}
    bounds = [window.get("from"), window.get("to")] + hunt_summary.chart_bounds(hunt.get("sources", []))
    moments += [t for t in (timeparse.parse_time(value) for value in bounds if value) if t is not None]
    if not moments:
        return {"hunted": True, "buckets": [], "not_drawn": not_drawn}
    first, last = min(moments), max(moments)
    start = math.floor(first / 3600.0) * 3600
    size = _bucket_size(max(last - start + 1, 3600))
    buckets = [{"start": timeparse.iso(start + i * size), "total": 0, "levels": {}} for i in range(BUCKETS)]
    for moment, level in events:
        index = min(BUCKETS - 1, int((moment - start) // size))
        buckets[index]["total"] += 1
        buckets[index]["levels"][level] = buckets[index]["levels"].get(level, 0) + 1
    return {"hunted": True, "start": timeparse.iso(start), "end": timeparse.iso(start + size * BUCKETS),
            "bucket_seconds": size, "buckets": buckets, "not_drawn": not_drawn}


def _rules(hunt, findings):
    if not isinstance(hunt, dict):
        return []
    labels = {source["source"]: source.get("label", source["source"]) for source in hunt.get("sources", [])}
    # A rule's YAML is in the report when a finding's detection carries the same rule id.
    yaml_of = {}
    for finding in findings:
        # A Sigma text can hold several documents (a helper rule, then the reported one): map every id in it.
        for uuid in RULE_ID.findall((finding.get("detection") or {}).get("sigma_rule") or ""):
            yaml_of.setdefault(uuid, finding["id"])
    spans = {}

    def widen(rule, first, last):
        span = spans.setdefault(rule, [None, None])
        if first is not None and (span[0] is None or first < span[0]):
            span[0] = first
        if last is not None and (span[1] is None or last > span[1]):
            span[1] = last

    for hit in hunt.get("hits", []):
        widen(hit.get("rule"), timeparse.parse_time(hit.get("first")), timeparse.parse_time(hit.get("last")))
    owners = {}
    for finding in findings:
        link = finding.get("hunt")
        if isinstance(link, dict) and link.get("rule"):
            owners.setdefault(link["rule"], []).append(finding["id"])
            # A finding's link was made from every hit, before merge.py capped the hits it keeps per rule.
            if link.get("status") == "signs":
                widen(link["rule"], timeparse.parse_time(link.get("first")), timeparse.parse_time(link.get("last")))
    rows = []
    for rule in hunt.get("rules", []):
        if rule.get("status") != "ran":
            continue
        first, last = spans.get(rule["id"], [None, None])
        yaml = yaml_of.get(rule.get("uuid"), "")
        origin = rule.get("origin", "")
        where = RULE_FILES.get(origin, RULE_FILES["user"])
        rows.append({"id": rule["id"], "title": rule.get("title", rule["id"]), "level": rule.get("level", "low"),
                     "origin": origin, "hits": rule.get("hits", 0),
                     "first": timeparse.iso(first) if first is not None else None,
                     "last": timeparse.iso(last) if last is not None else None,
                     "findings": sorted(owners.get(rule["id"], [])),
                     "sources": [labels.get(source, source) for source in rule.get("sources", [])],
                     "yaml": yaml,
                     "file": "" if yaml else (where % (rule.get("check_id") or rule["id"]) if "%s" in where else where)})
    return sorted(rows, key=lambda row: (-row["hits"], row["id"]))


def _security(findings, coverage, hidden, aside=()):
    """The security Overview's headline and sub, the most severe findings, the confidence counts, a note when
    merge.py left low-confidence findings out, and the title and note of the findings a review set aside."""
    checks = _plural(coverage["total"], "check", "checks")
    signs = sum(1 for finding in findings if _signs_of(finding))
    if findings:
        headline = "%s across %s." % (_plural(len(findings), "finding", "findings"), checks)
        counts = [(s, sum(1 for f in findings if _sev(f) == s)) for s in SEVERITIES]
        sub = _join(["%d %s" % (count, s) for s, count in counts if count]) + "."
        if signs:
            sub += " %s signs in the logs." % ("1 has" if signs == 1 else "%d have" % signs)
    else:
        headline = "No findings across %s." % checks
        sub = "A clean result is not proof that the app is safe."
    left_out = ""
    if hidden:
        left_out = "%s left out. Run merge.py with --all to include %s." % (
            "1 low-confidence finding was" if hidden == 1 else "%d low-confidence findings were" % hidden,
            "it" if hidden == 1 else "them")
    if aside:
        left_out = (left_out + " " if left_out else "") + "%s set aside by a review of the code, below the list." % (
            "1 finding was" if len(aside) == 1 else "%d findings were" % len(aside))
    noted = sum(1 for finding in findings if finding.get("review"))
    return {"headline": headline, "sub": sub, "top": [f["id"] for f in findings[:TOP]], "signs": signs,
            "left_out": left_out,
            "aside": {"title": "Set aside by the review (%d)" % len(aside) if aside else "",
                      "note": ASIDE_NOTE if aside else "", "kept_note": KEPT_NOTE if noted else ""},
            "confidence": [{"confidence": key, "label": label,
                            "count": sum(1 for f in findings if f["confidence"] == key)} for key, label in CONFIDENCE]}


def _hunt(hunt):
    """The Log hunt page's strip: what was searched, when, with which rules, and what could not be."""
    if not isinstance(hunt, dict):
        return {"hunted": False, "note": NO_HUNT}
    summary = hunt.get("summary") or {}
    rules = hunt.get("rules", [])
    sources = hunt.get("sources", [])
    times = sorted(t for source in sources if source.get("events")
                   for t in (timeparse.parse_time(source.get("first")), timeparse.parse_time(source.get("last")))
                   if t is not None)
    # The summary has the totals; without one, count the hits kept and those merge.py dropped, and the events read.
    hits = summary.get("hits")
    if hits is None:
        hits = len(hunt.get("hits", [])) + sum((hunt.get("truncated") or {}).values())
    events = summary.get("events")
    if events is None:
        events = sum(source.get("events", 0) for source in sources)
    matched = sum(1 for rule in rules if rule.get("status") == "ran" and rule.get("hits"))
    if hits:
        note = "%s from %s. A hit is a sign to look into, not proof of an attack." % (
            _plural(hits, "hit", "hits"), _plural(matched, "rule", "rules"))
    else:
        note = QUIET_HUNT
    return {
        "hunted": True, "note": note, "hits": hits, "events": events, "matched": matched,
        "rules_ran": sum(1 for rule in rules if rule.get("status") == "ran"),
        "rules_not_run": sum(1 for rule in rules if rule.get("status") != "ran"),
        "start": timeparse.iso(times[0]) if times else None, "end": timeparse.iso(times[-1]) if times else None,
        "sources": [{"source": s["source"], "label": s.get("label", s["source"]), "events": s.get("events", 0),
                     "first": s.get("first"), "last": s.get("last"), "files": len(s.get("files", [])),
                     "skipped": sum(f.get("skipped", 0) for f in s.get("files", [])),
                     "partial": ((s.get("collected") or {}).get("reason") or "")
                     if (s.get("collected") or {}).get("partial") else ""} for s in sources],
        "not_run": [{"id": r["id"], "title": r.get("title", r["id"]), "reason": r.get("reason") or "It did not run."}
                    for r in rules if r.get("status") != "ran"],
        "blind": [{"id": r["id"], "title": r.get("title", r["id"]), "fields": list(r.get("blind_fields", []))}
                  for r in rules if r.get("status") == "ran" and r.get("blind_fields")],
        "files_not_read": [{"path": item.get("path", ""), "reason": item.get("reason", "")}
                           for item in hunt.get("files_not_read", [])],
        "warnings": [str(text) for text in hunt.get("warnings", [])],
        "pseudonyms": bool(hunt.get("pseudonyms")),
        "detail": _hunt_detail(summary),
    }


HUNT_ENTITIES = (("address", "Addresses"), ("account", "Accounts"), ("agent", "User agents"), ("host", "Hosts"),
                 ("customer", "Stripe customers"))
HUNT_ENTITIES_SHOWN = 5


def _hunt_detail(summary):
    """The Log hunt page's 'where to look first' blocks, from the hunt's results summary; None
    for a hunt.json written before it had one."""
    if "levels" not in summary:
        return None
    levels = [{"level": e["level"], "hits": e["hits"], "rules": e["rules"]} for e in summary["levels"] if e["hits"]]
    days = summary.get("busiest_days") or {}
    entities = summary.get("entities") or {}
    return {
        "reduction": dict(summary["reduction"]),
        "levels": levels,
        "busiest": [{"level": e["level"], "day": days[e["level"]]["day"], "hits": days[e["level"]]["hits"]}
                    for e in levels if e["level"] in days],
        "entities": [{"kind": kind, "label": label,
                      "items": [{"value": item["value"], "hits": item["hits"], "level": item["level"]}
                                for item in entities[kind][:HUNT_ENTITIES_SHOWN]]}
                     for kind, label in HUNT_ENTITIES if entities.get(kind)],
        "tactics": [{"name": item["name"], "hits": item["hits"], "rules": item["rules"]}
                    for item in (summary.get("attack") or {}).get("tactics", [])],
    }


def _coverage(checks, by_check):
    areas = {}
    for check in checks:
        area = areas.setdefault(check["category"], {"area": check["category"],
                                                     "name": AREAS.get(check["category"], check["category"]),
                                                     "counts": {outcome: 0 for outcome in OUTCOMES}, "checks": []})
        outcome = check["outcome"] if check["outcome"] in OUTCOMES else "could_not_check"
        area["counts"][outcome] += 1
        area["checks"].append({"id": check["id"], "outcome": outcome, "text": _check_text(check, outcome, by_check)})
    for area in areas.values():
        area["checks"].sort(key=lambda row: (OUTCOMES.index(row["outcome"]), row["id"]))
    return sorted(areas.values(), key=lambda area: (-area["counts"]["failed"], area["name"]))


def _checked(report):
    """The Checked page: how many checks found a problem, the rest in words, and what the audit can't tell you."""
    coverage = report["coverage"]
    counts = {outcome: coverage["counts"].get(outcome, 0) for outcome in OUTCOMES}
    total, failed = coverage["total"], counts["failed"]
    if not total:
        headline = "No checks ran."
    elif failed:
        headline = "%d of %s found a problem." % (failed, _plural(total, "check", "checks"))
    else:
        headline = "No check found a problem."
    lede = []
    if counts["passed"]:
        lede.append(_part("1 was fine." if counts["passed"] == 1 else "%d were fine." % counts["passed"]))
    if counts["could_not_check"]:
        lede.append(_part("1 could not run, and it says why." if counts["could_not_check"] == 1 else
                          "%d could not run, and each says why." % counts["could_not_check"]))
    if counts["not_applicable"]:
        lede.append(_part("%s not apply to this app." % ("1 did" if counts["not_applicable"] == 1 else
                                                         "%d did" % counts["not_applicable"])))
    limits = list(LIMITS)
    if (report.get("run") or {}).get("reasoning"):
        limits.append(REASONING_LIMIT)
    limits.append(LOGS_LIMIT if isinstance(report.get("hunt"), dict) else NO_LOGS_LIMIT)
    return {"headline": headline, "lede": lede,
            "counts": [{"outcome": o, "label": OUTCOME_LABELS[o], "count": counts[o]} for o in OUTCOMES],
            "tags": dict(OUTCOME_TAGS), "limits": limits}


ASIDE_NOTE = ("A review of the code found these safe and cited the lines that show it. They are kept here, not "
              "deleted: read the reason, and if you disagree, treat the finding as open.")
KEPT_NOTE = "A review of the code thought this may be safe, for the reason below."


LEADS_HEADLINE = "Free and paid accounts got the same answer"
LEADS_LEDE = ("The live scan asked these routes as a free account and as a paid one, and both got the fields below "
              "with the same values. If any of them is sold as a paid feature, the server gives it away. A row that "
              "names a finding confirmed it.")


def _leads(leads):
    """The Checks page's leads: routes where the free and paid test accounts got the same values."""
    rows = [{"route": lead["route"], "path": lead["path"], "place": "%s:%d" % (lead["file"], lead["line"]),
             "same": ", ".join(lead["same"]), "paid_only": ", ".join(lead["paid_only"]), "finding": lead["finding"]}
            for lead in leads]
    return {"headline": LEADS_HEADLINE, "lede": LEADS_LEDE, "rows": rows}


def _check_text(check, outcome, by_check):
    """What a check found, in plain words: the problem's headline, why it could not run, or that all was fine. A
    finding a review set aside is named as such, so a check that found something never reads as fine."""
    if outcome == "failed":
        found = by_check.get(check["id"], [])
        aside = check.get("set_aside") or 0
        if found:
            more = len(found) - 1
            text = found[0]["headline"] + (" (and %s)" % _plural(more, "more", "more") if more else "")
            return text + (" %s set aside by the review." % ("Another was" if aside == 1 else "%d others were" % aside)
                           if aside else "")
        if aside:
            return "%s set aside by the review: the Security view lists %s under Findings, with the reason." % (
                "Its finding was" if aside == 1 else "Its %d findings were" % aside, "it" if aside == 1 else "them")
        return check.get("title", check["id"])
    if outcome == "could_not_check":
        return check.get("reason") or "It could not run."
    if outcome == "not_applicable":
        return "Does not apply to this app."
    note = check.get("passed_note") or "No problem found."
    reason = check.get("reason") or ""
    at = reason.find("Part of it could not be checked: ")       # merge.PARTLY
    return note + (" " + reason[at:] if at >= 0 else "")
