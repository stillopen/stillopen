"""P-07, rate-limiter trust: does a rate limit start a fresh count when the visitor writes a forwarding header?

The routes asked are those the user names (--limit-route), else the GET routes the code shows
under a rate limit (lib.handlers.limited), up to MAX_ROUTES, as the free test account when
there is one (limits often sit behind sign-in) and else signed out. P-07 reads the count a
limiter reports on every answer it limits (counts(), each header family on its own), and
stays clear of the limit: a route with fewer than ROOM requests left is not asked further,
and a 429 stops the route.

Each route gets two plain requests: a header family whose count dropped by exactly one is
judged. Then one request with each FORGED header, each naming a different address from the
range kept for documentation (198.51.100.0/24). A forged header whose count rises above the
visitor's own is checked again before it counts: a plain request, then the same forged value
again. Only when the plain count kept going down from the visitor's own and the forged one
kept going down from its fresh number, apart from each other, is it a finding of AB-002,
confirmed live: the limiter keeps a separate count for whatever address the header names. A
window that rolled over, another worker's count or a refilled token bucket moves both counts
together and is not a finding. A forged header whose answer carried no count is reported as
not tested, and a route passes only when every forged header was tested. A platform that
rewrites the header before the app sees it (Vercel, Railway) leaves the count alone, and so
passes for that header. CF-Connecting-IP is never sent: Cloudflare answers a client that
sends it with an error.

A finding carries the AB-002 code finding about a forwarding header (the one nearest the
route's file), so merge folds it there and nowhere else.
"""
import os
import re

from checks import ab_002
from lib import finding, handlers, probing, trace

MAX_ROUTES = 3
FORGED = (("X-Forwarded-For", "198.51.100.7"), ("X-Real-IP", "198.51.100.8"), ("X-Client-IP", "198.51.100.9"),
          ("True-Client-IP", "198.51.100.10"), ("Forwarded", "for=198.51.100.11"),
          ("X_Forwarded_For", "198.51.100.12"))       # slowapi's get_ipaddr reads the underscore spelling
ROOM = 2 + 3 * len(FORGED) + 2      # requests a route may need, with room to spare, before its limit
_NUMBER = re.compile(r"^\s*(\d+)")
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
_DRAFT7 = re.compile(r"(?i)\bremaining\s*=\s*(\d+)")
_DRAFT8 = re.compile(r"(?i);\s*(?:r|a)\s*=\s*(\d+)")


def counts(headers):
    """{header family: count left in the window} for each rate-limit header the answer carries: X-RateLimit-Remaining
    (legacy), RateLimit-Remaining (IETF draft 6), RateLimit: limit=, remaining= (draft 7), RateLimit: "name";r=
    (draft 8) and RateLimit: name;a= (draft 12). Quoted policy names are left out before parameters are read."""
    found = {}
    for name in ("x-ratelimit-remaining", "ratelimit-remaining", "x-rate-limit-remaining"):
        match = _NUMBER.match(headers.get(name, ""))
        if match:
            found[name] = int(match.group(1))
    combined = _QUOTED.sub('""', headers.get("ratelimit", ""))
    match = _DRAFT7.search(combined) or _DRAFT8.search(combined)
    if match:
        found["ratelimit"] = int(match.group(1))
    return found


def remaining(headers):
    """The first count counts() finds, or None."""
    return next(iter(counts(headers).values()), None)


def _covered(scan):
    """The (file, line) of each GET handler a rate limit covers, worked out once per scan (kept as
    scan.limit_covered): would_ask asks it for every route the plan lists."""
    if getattr(scan, "limit_covered", None) is None:
        scan.limit_covered = {(handler.file, handler.line) for handler in handlers.handlers(scan.ctx)
                              if handler.method == "GET" and handlers.limited(scan.ctx, handler)}
    return scan.limit_covered


def would_ask(scan, route):
    """True when the route is one P-07 picks: named with --limit-route, else under a rate limit."""
    if scan.limit_routes:
        return route.path in scan.limit_routes
    return (route.file, route.line) in _covered(scan)


def candidates(scan):
    """[(route, path)]: the routes the user named, else the GET routes a rate limit covers, that can be filled."""
    if scan.limit_routes:
        chosen = [route for route in scan.routes if route.path in scan.limit_routes]
    else:
        covered = _covered(scan)
        chosen = [route for route in scan.routes if (route.file, route.line) in covered]
    out = []
    for route in chosen:
        path = route.fill(scan.params)
        if path is not None:
            out.append((route, path))
    return out[:MAX_ROUTES]


def plan(scan):
    found = candidates(scan)
    return len(found) * (2 + 3 * len(FORGED)), ["%d route%s under a rate limit, two plain requests and one or three "
                                                 "per forged header" % (len(found), "" if len(found) == 1 else "s")]


def run(scan):
    """P-07: each route under a rate limit, asked whether a forged forwarding header starts a fresh count."""
    found = candidates(scan)
    unmatched = sorted(scan.limit_routes - {route.path for route in scan.routes + scan.unasked})
    notes = ["no route in the code matches --limit-route %s" % ", ".join(unmatched)] if unmatched else []
    if not found:
        return [finding.result("AB-002", "could_not_check", "P-07 found no GET route under a rate limit to ask "
                                                            "(--limit-route names one)." + _tail(notes))]
    member = scan.account("free", "paid", "second") or probing.NOBODY
    partners = _spoof_findings(scan)
    findings, passed, stopped = [], [], None
    try:
        for route, path in found:
            try:
                outcome = _route(scan, route, path, member, partners, notes)
            except probing.Refused as refused:
                scan.skip("p07", refused, route)
                continue
            if isinstance(outcome, dict):
                findings.append(outcome)
            elif outcome:
                passed.append(route.label)
    except probing.ProbeStop as stop:
        stopped = stop
    if findings:
        return [finding.result("AB-002", "failed", _tail(notes).strip(), findings)]
    if stopped is not None:
        return [finding.result("AB-002", "could_not_check", "P-07 stopped: %s.%s" % (stopped, _tail(notes)))]
    if not passed or len(passed) < len(found):
        return [finding.result("AB-002", "could_not_check", ("P-07 judged %s fully." % (_and(passed) if passed else
                                                             "no route")) + _tail(notes))]
    return [finding.result("AB-002", "passed", "P-07: the rate limit on %s kept counting the same visitor when %s "
                                               "were forged.%s" % (_and(passed), _and([name for name, _v in FORGED]),
                                                                   _tail(notes)))]


def _route(scan, route, path, member, partners, notes):
    """A finding, True when every forged header was tested and none started a fresh count, or False (noted why)."""
    client = scan.client_for(route)

    def ask(headers=None):
        return client.fetch("GET", path, account=member, headers=headers, check_id="AB-002")

    first = ask()
    before = counts(first.headers)
    if not before:
        notes.append("%s sends no rate-limit header" % route.label)
        return False
    if first.status == 429 or min(before.values()) < ROOM:
        notes.append("%s has too few requests left in its window (%d) to ask without running into the limit"
                     % (route.label, min(before.values())))
        return False
    second = ask()
    now = counts(second.headers)
    families = [name for name in before if now.get(name) == before[name] - 1]
    if not families:
        notes.append("%s did not count the two plain requests one by one" % route.label)
        return False
    last = {name: now[name] for name in families}
    untested = []
    for header, value in FORGED:
        forged = ask({header: value})
        if forged.status == 429:
            notes.append("%s answered 429, so P-07 stopped asking it" % route.label)
            return False
        got = counts(forged.headers)
        seen = [name for name in families if name in got]
        if not seen:
            untested.append(header)
            continue
        rose = [name for name in seen if got[name] > last[name]]
        if not rose:
            last.update((name, got[name]) for name in seen)
            continue
        plain, again = ask(), ask({header: value})
        mine, theirs = counts(plain.headers), counts(again.headers)
        apart = [name for name in rose if mine.get(name) == last[name] - 1 and theirs.get(name) == got[name] - 1
                 and theirs[name] > mine[name]]
        if apart:
            name = apart[0]
            return _finding(scan, route, path, header, value, member, partners,
                            (before[name], now[name], got[name], mine[name], theirs[name]), (second, forged, again))
        untested.append(header)
        notes.append("%s: one count rose with %s, but the two counts did not keep apart (a new window or another "
                     "worker), so it was not judged" % (route.label, header))
        last.update((name, mine[name]) for name in seen if name in mine)
    if untested:
        notes.append("%s was not tested with %s (no count came back)" % (route.label, _and(untested)))
        return False
    return True


def _spoof_findings(scan):
    """The AB-002 code findings about a key a visitor can write, which a P-07 finding confirms."""
    result = ab_002.run(scan.ctx, scan.spec("AB-002"))
    return [item for item in result.get("findings", []) if item.get("headline") == ab_002.SPOOF_HEADLINE]


def nearest(partners, path):
    """Of the code findings, the one whose file shares the longest leading path with the route's file, or None."""
    if not partners:
        return None
    return min(partners, key=lambda item: -len(os.path.commonprefix([item["files"][0]["path"], path])))


def _finding(scan, route, path, header, value, member, partners, numbers, answers):
    first, second, forged, mine, theirs = numbers
    plain_answer, forged_answer, again = answers
    who = probing.describe(member)
    live = finding.location("http", "GET %s %s, then with %s: %s" % (path, who, header, value), 2,
                            "Plain: %d, then %d\nForged: %d\nPlain: %d\nForged again: %d"
                            % (first, second, forged, mine, theirs), 1)
    steps = [trace.step("request", "Asked twice, the rate limit on %s counted down from %d to %d" % (
                 route.label, first, second), live, event=plain_answer.event),
             trace.step("request", "Asked with %s: %s, it started a fresh count (%d left), and kept the two apart: "
                                   "%d left for the visitor, %d for the forged address" % (
                                       header, value, forged, mine, theirs), live, verdict="unsafe",
                        event=forged_answer.event),
             trace.step("impact", "A script that writes a new address into %s with every request is never limited"
                        % header)]
    locations = [live]
    near = nearest(partners, route.file)
    if near is not None:
        code = near["files"][0]
        locations.insert(0, scan.ctx.location(code["path"], code["line"]))
    return finding.make_finding(
        scan.spec("AB-002"), locations, "probe", key="P-07 %s %s" % (route.path, header), trace_steps=steps,
        confidence="high", confirmed_live=True, **ab_002.SPOOF,
        title="The rate limit on %s counts visitors by the %s header they write (confirmed live)" % (
            route.label, header),
        actually="%s kept a separate count for the address %s named (%s)." % (route.label, header, value))


def _tail(notes):
    text = "; ".join(notes)
    return (" " + text[0].upper() + text[1:] + ".") if text else ""


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]
