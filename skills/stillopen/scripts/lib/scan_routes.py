"""The routes a live scan asks, from the project's own code.

Every GET route lib.handlers finds (Next.js, FastAPI, Express), with what lib.routedata
says of it: whether it serves a signed-in user, whether it is for admins only, the data
changes its code makes (`writes`), and its state for the live scan (`state`, lib.routedata.safety):
"reads" when its code was followed to the end and only reads, "writes" when it changes data, and
"unresolved" when the analysis could not follow it to the end (`why` says what stopped it). Only a
route that reads is asked, see lib.scan. A path parameter is written [id] or [...slug] (Next.js),
{id} or {id:int} (FastAPI) or :id or :id(\\d+) (Express). A value fills a parameter
percent-encoded, so an id from the target cannot add a segment or climb out of the route. A
route whose last segment is a parameter has a list route when the code has a GET route at the
path without it, on the same target. A route's code runs from its line to the line before the
next route in the same file (`end`). Python routes are asked at the API's address when the scan
has one, since a FastAPI service usually runs apart from the site: a route is its target (the
site, or the API for a Python route), its method (GET) and its path (`key`), so a Next.js route and
a FastAPI route at the same path are two routes (`apart`, the default). When both targets are one
address, a route is its path: two handlers on it are one route, its worse state kept.

A route that reads may be answered by another (stage 5e, decision 2): a refused route whose
pattern also fits its path. shadow() asks the framework's own precedence (handlers.answers_first);
when the route's own handler answers first it is asked, and the client asks its paths (the
refused route's `winners`); when that is not known, the route is not asked and names the route
that may answer it (`sibling`). A FastAPI route's pattern is the one Starlette compiles, each
{name:type} by its converter's regex (handlers.converters).
"""
import re
from urllib.parse import quote

from lib import handlers, probing, routedata

_PARAM = re.compile(r"^(?:\[\[?(?:\.\.\.)?([A-Za-z_][\w-]*)\]?\]|\{([A-Za-z_]\w*)(?::[^}]*)?\}|"
                    r":([A-Za-z_]\w*)(?:\([^)]*\))?\??)$")


def segment_param(segment):
    """The parameter a path segment names, or None for a plain segment."""
    match = _PARAM.match(segment)
    return next((group for group in match.groups() if group), None) if match else None


RANK = {routedata.READS: 0, routedata.UNRESOLVED: 1, routedata.WRITES: 2}
NOT_ASKED = {routedata.WRITES: "not asked: its code changes data on a GET",
             routedata.UNRESOLVED: "not asked: its code could not be followed to the end to show it only reads"}
SIBLING = "not asked: it may be answered by %s, whose pattern also fits"
SENTINEL = "~stillopen~"    # fills a route's parameters when the plan asks whether another route's pattern fits it
# Starlette's PARAM_REGEX: a {name} or {name:type} anywhere in a path.
_STARLETTE_PARAM = re.compile(r"{([a-zA-Z_][a-zA-Z0-9_]*)(:[a-zA-Z_][a-zA-Z0-9_]*)?}")
_EXPRESS_SPECIAL = re.compile(r"[:*?+()]")


class Route:
    def __init__(self, path, file, line, language, serves_user, admin, source=None, writes=(), state=None, why=None):
        self.path = path
        self.writes = list(writes)
        self.state = state or (routedata.WRITES if self.writes else routedata.READS)
        self.why = why
        self.allowed = False        # unresolved, and named by the user to be asked anyway (--allow-unresolved)
        self.sibling = None         # the refused route that may answer its path, when the precedence is not known
        self.handlers = []          # its handlers (two on one route when both targets are one address)
        self.file = file
        self.line = line
        self.source = source or file
        self.language = language
        self.serves_user = serves_user
        self.admin = admin
        self.segments = [part for part in path.split("/") if part]
        self.params = [name for name in (segment_param(part) for part in self.segments) if name]
        self.parent = None
        self.end = line

    @property
    def label(self):
        return "GET " + self.path

    @property
    def target(self):
        """Where the route is asked: "api" for a Python route (the API's address when the scan has one), else
        "site" (target_of)."""
        return "api" if self.language == "py" else "site"

    @property
    def key(self):
        """What the route is: its target, its method and its path."""
        return self.target, "GET", self.path

    @property
    def not_asked(self):
        """Why the scan does not ask it ("not asked: ...", with what stopped the analysis, or the route that may answer
        it), or None when it may."""
        if self.sibling is not None:
            return SIBLING % self.sibling
        if self.state == routedata.READS or (self.state == routedata.UNRESOLVED and self.allowed):
            return None
        return NOT_ASKED[self.state] + (" (%s)" % self.why if self.state == routedata.UNRESOLVED and self.why else "")

    @property
    def last_param(self):
        return segment_param(self.segments[-1]) if self.segments else None

    def fill(self, values):
        """The path with each parameter filled from values, percent-encoded, or None when one is missing
        (or is "." or "..")."""
        out = []
        for part in self.segments:
            name = segment_param(part)
            if name is None:
                out.append(part)
            elif values.get(name) in (None, "") or str(values[name]) in (".", ".."):
                return None
            else:
                out.append(quote(str(values[name]), safe=""))
        return "/" + "/".join(out)

    def __repr__(self):
        return "<route %s>" % self.path


def next_apps(ctx):
    """The folders of the Next.js apps that have handlers ("" for the project's root), sorted."""
    return sorted({handler.app for handler in handlers.handlers(ctx) if handler.framework == "nextjs"})


def _other_app(handler, app):
    """True for a Next.js handler of another app than the one the site serves (app None: every app)."""
    return app is not None and handler.framework == "nextjs" and handler.app != app


def routes(ctx, apart=True, app=None):
    """Every GET route, sorted by path (then target), with list routes linked and the line its code ends at. Apart,
    a route is its target and path; otherwise its path alone. Two handlers on one route make one that changes data
    if either does, and keeps the worse state. app: the Next.js app the site serves, whose routes alone are its."""
    found = {}
    starts = {}
    for handler in handlers.handlers(ctx):
        starts.setdefault(handler.file, set()).add(handler.line)
    for handler in handlers.handlers(ctx):
        if handler.method != "GET" or _other_app(handler, app):
            continue
        safety = routedata.safety(ctx, handler)
        route = Route(handler.path, handler.file, handler.line, handler.language,
                      bool(routedata.serves_user(ctx, handler)), bool(routedata.admin_only(ctx, handler)),
                      handler.source, routedata.writes(ctx, handler), safety.state, safety.why)
        kept = found.setdefault((route.target, route.path) if apart else route.path, route)
        kept.handlers.append(handler)
        if kept is not route:
            kept.writes += route.writes     # two handlers on one path: it changes data if either does
            if RANK[route.state] > RANK[kept.state]:
                kept.state, kept.why = route.state, route.why
    for route in found.values():
        later = [line for line in starts.get(route.file, ()) if line > route.line]
        route.end = min(later) - 1 if later else max(route.line, len(ctx.read(route.file).splitlines()))
        if route.last_param:
            parent = "/" + "/".join(route.segments[:-1])
            route.parent = found.get((route.target, parent) if apart else parent)
    return sorted(found.values(), key=lambda route: (route.path, route.target))


def target_of(handler):
    """Where a handler is asked: "api" for a Python handler, else "site" (Route.target)."""
    return "api" if handler.language == "py" else "site"


def refusals(ctx, allowed=(), target=None, app=None):
    """[(path, label, note, methods)] for every route the scan never asks, by any probe and on any host, by method
    (routedata.scanned_methods): a GET handler (and HEAD with it), a HEAD or an OPTIONS handler (P-06 sends OPTIONS) or
    a handler of every method whose code changes data, or could not be followed to the end (unless its path is in
    `allowed`, the unresolved routes the user named); a handler of every method is judged by the code outside its
    branches for other methods. note says why ("not asked: ..."); one label two handlers share keeps the worse.
    target: only the handlers asked there ("site" or "api", target_of). app: the Next.js app the site serves."""
    return [item[:4] for item in refused_handlers(ctx, allowed, target, app)]


def refused_handlers(ctx, allowed=(), target=None, app=None):
    """refusals(), each with the handlers it refuses: [(path, label, note, methods, handlers)]."""
    found = {}
    for handler in handlers.handlers(ctx):
        methods = routedata.scanned_methods(handler)
        if not methods or (target is not None and target_of(handler) != target) or _other_app(handler, app):
            continue
        safety = routedata.safety(ctx, handler)
        if safety.state == routedata.READS or (safety.state == routedata.UNRESOLVED and handler.path in allowed):
            continue
        note = NOT_ASKED[safety.state] + (" (%s)" % safety.why if safety.state == routedata.UNRESOLVED else "")
        key = (handler.path, methods)
        kept = found.setdefault(key, [-1, None, None, []])
        kept[3].append(handler)
        if RANK[safety.state] > kept[0]:
            kept[:3] = [RANK[safety.state], "%s %s" % (methods[0], handler.path), note]
    return [(path, label, note, methods, tuple(listed))
            for (path, methods), (_rank, label, note, listed) in sorted(found.items(), key=lambda item: item[0])]


def pattern(path, framework=None, converters=None):
    """A regular expression for the request paths a route's path stands for (pattern_text), compared as
    probing.fits compares them."""
    return re.compile(pattern_text(path, framework, converters))


def pattern_text(path, framework=None, converters=None):
    """The regular expression of the request paths a route's path stands for, compared case-folded and without a
    trailing slash: [id], {id} and :id stand for one segment, [...slug] for one or more, [[...slug]] for any. A FastAPI
    route's (framework "fastapi") is the one Starlette compiles, with or without regard to case: {id} anywhere in a
    segment, {id:type} by its converter's regex (converters, handlers.converters), and one the analysis cannot read
    stands for anything, slashes included. An Express segment with a parameter or a pattern character inside it
    (/files/:name.:ext, /ab?cd) stands for the rest of the path, whatever it holds."""
    if framework == "fastapi":
        return "(?i:%s)" % _starlette(path, converters, exact=False)
    out = []
    for part in [segment for segment in path.split("/") if segment]:
        if part.startswith("[[...") and part.endswith("]]"):
            out.append("(?:/[^?#]*)?")
        elif part.startswith("[...") and part.endswith("]"):
            out.append("/[^?#]+")
        elif part == "*":
            out.append("(?:/[^?#]*)?")
        elif segment_param(part):
            out.append("(?:/[^/?#]+)?" if part.endswith("?") else "/[^/?#]+")
        elif framework == "express" and _EXPRESS_SPECIAL.search(part):
            out.append("(?:/[^?#]*)?")
            break
        else:
            out.append("/" + re.escape(part.casefold()))
    return ("".join(out) or "/") if out else "/"


def _starlette(path, converters, exact):
    """The regular expression Starlette's compile_path makes of a route's path, without its anchors: each {name:type}
    by its converter's regex. Not exact (a refused route's pattern): a converter the analysis cannot read stands for
    anything, and a static tail holding ":" both as written and cut there, as Starlette cuts it. Exact (the pattern of
    a route that answers first): None for either."""
    known = handlers.STARLETTE_CONVERTERS if converters is None else converters
    out, index = "", 0
    for match in _STARLETTE_PARAM.finditer(path):
        regex = known.get((match.group(2) or ":str")[1:])
        if regex is None:
            if exact:
                return None
            regex = "[\\s\\S]*"
        out += re.escape(path[index:match.start()]) + "(?:%s)" % regex
        index = match.end()
    tail = path[index:]
    if ":" in tail:
        if exact:
            return None
        return out + "(?:%s|%s)" % (re.escape(tail), re.escape(tail.split(":")[0]))
    return out + re.escape(tail)


def exact(path, framework, converters=None):
    """A regular expression for the request paths the route's own handler matches, compared with the path as it is
    sent (case and all): never wider than the framework's, or None when the analysis cannot say. Next.js: [id] one
    segment, [...slug] one or more, [[...slug]] any; Express: :id one segment, any other pattern None; FastAPI: as
    Starlette compiles it (_starlette)."""
    if framework == "fastapi":
        found = _starlette(path, converters, exact=True)
        return re.compile(found) if found is not None else None
    out = []
    for part in [segment for segment in path.split("/") if segment]:
        if framework == "nextjs" and part.startswith("[[...") and part.endswith("]]"):
            out.append("(?:/[^/]+)*")
        elif framework == "nextjs" and part.startswith("[...") and part.endswith("]"):
            out.append("(?:/[^/]+)+")
        elif framework == "nextjs" and part.startswith("[") and part.endswith("]"):
            out.append("/[^/]+")
        elif framework == "express" and re.fullmatch(r":[A-Za-z_]\w*", part):
            out.append("/[^/]+")
        elif framework in ("nextjs", "express") and not _EXPRESS_SPECIAL.search(part) and "[" not in part:
            out.append("/" + re.escape(part))
        else:
            return None
    return re.compile("".join(out) or "/")


class Refusal:
    """A route the scan never asks, as the HTTP client refuses it: its pattern (pattern_text of each of its handlers),
    label, note, methods and handlers, and the exact patterns of the routes that answer first wherever both patterns
    fit (`winners`, which the client asks: shadow)."""

    def __init__(self, path, label, note, methods, handlers_, converters=None):
        self.path, self.label, self.note, self.methods, self.handlers = path, label, note, methods, handlers_
        texts = sorted({pattern_text(path, handler.framework, converters) for handler in handlers_}) or [
            pattern_text(path)]
        self.pattern = re.compile("|".join("(?:%s)" % text for text in texts))
        self.winners = []

    def entry(self):
        """What probing.Client.refuse takes: (pattern, label, note, methods, winners)."""
        return self.pattern, self.label, self.note, self.methods, tuple(self.winners)


def shadow(ctx, route, refused, converters=None):
    """Decision 2, for a route the scan may ask, against the routes the same client refuses for a GET: a refused route
    whose handlers the route's own handlers answer first (handlers.answers_first) gets the route's exact pattern among
    its winners, so the client asks the route's paths; otherwise, the first refused route whose pattern fits the
    route's path (its parameters filled with SENTINEL) is its `sibling`, and the route is not asked."""
    frameworks = {handler.framework for handler in route.handlers}
    mine = exact(route.path, frameworks.pop(), converters) if len(frameworks) == 1 else None
    path = route.fill({name: SENTINEL for name in route.params})
    for refusal in refused:
        if "GET" not in refusal.methods:
            continue        # it refuses another method only (an OPTIONS handler): the route's GET is its own
        if mine is not None and all(handlers.answers_first(ctx, first, other) for first in route.handlers
                                    for other in refusal.handlers):
            refusal.winners.append(mine)
        elif route.sibling is None and path is not None and probing.fits(refusal.pattern, path):
            route.sibling = refusal.label



def singular(segment):
    """subscriptions -> subscription, reports -> report, categories -> category."""
    if segment.endswith("ies") and len(segment) > 3:
        return segment[:-3] + "y"
    if segment.endswith("s") and not segment.endswith("ss"):
        return segment[:-1]
    return segment
