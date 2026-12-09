"""APP-003: a GET route whose code changes data.

GET is a safe method in HTTP, so browsers prefetch links, chat apps fetch them for a preview,
crawlers follow them and another site can make a visitor's browser send one: a change made
behind GET happens without the user meaning it. Every route the app serves that answers GET
(lib.handlers: Next.js, FastAPI, Express; a handler of every method too, such as a pages-router
handler, app.all or api_route, unless the change sits under a branch for another method) is read
for the changes lib.routedata.writes_on_get finds in its code and through the functions of the
project it calls: database writes (Supabase, Prisma, Drizzle, Kysely, Knex, Mongoose and MongoDB,
SQLAlchemy and raw SQL, Firestore), Stripe calls that create, update, refund, cancel or delete,
emails, outbound requests with a writing method, and imported helpers whose name says they change
data. Logging calls do not count. One finding per route, at its first change: high confidence when
the change is in the route's own code, medium when it is in a function it calls. The live scan
never asks such a route (lib.scan).
"""
from lib import finding, handlers, routedata, trace

CHECK_ID = "APP-003"


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def run(ctx, spec):
    findings = []
    for handler in handlers.handlers(ctx):
        found = routedata.writes_on_get(ctx, handler)
        if found:
            findings.append(_finding(ctx, spec, handler, found))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, handler, found):
    route = "GET %s" % handler.path
    first = found[0]
    here = ctx.location(first.file, first.line)
    changes = list(dict.fromkeys(item.what for item in found))
    every = "" if handler.method == "GET" else " (its handler answers every method)"
    steps = [trace.step("entry", "%s%s answers the request that every link, preview and prefetch sends"
                        % (route, every), ctx.location(handler.file, handler.line))]
    if first.via and first.what.startswith("a call to "):
        steps.append(trace.step("flaw", "It calls %s, which the project does not define and whose name says it "
                                        "changes data" % first.via, here))
    elif first.via:
        steps.append(trace.step("flaw", "It calls %s, which makes %s" % (first.via, first.what), here))
    else:
        steps.append(trace.step("flaw", "Its code makes %s" % first.what, here))
    steps.append(trace.step("impact", "Anything that opens the link makes the change, without the user "
                                      "meaning it to happen"))
    return finding.make_finding(
        spec, [here], "code", key="%s:%s:%d" % (route, first.file, first.line), trace_steps=steps,
        confidence="medium" if first.via else "high",
        actually="%s (%s) changes data when it is opened: %s." % (route, handler.source, _and(changes[:3])))
