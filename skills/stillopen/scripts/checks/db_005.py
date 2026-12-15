"""DB-005: privileged database functions callable by anonymous or signed-in users.

A SECURITY DEFINER function runs with its owner's rights; in Supabase that is `postgres`,
which bypasses row-level security. PostgreSQL grants EXECUTE on every new function to
PUBLIC, and Supabase grants it on functions in `public` to `anon` and `authenticated`, so
they can be called at /rest/v1/rpc/<name> with the public key.

Code: the migrations, replayed in order. A SECURITY DEFINER function in `public` (trigger
functions aside) is reported while `anon` or `authenticated` can still run it, by its own
grant or by public's: each overload apart, as PostgreSQL keeps its privileges. A revoke
(on the function, a list of functions or all functions in the schema) closes it only when
it names those roles and `public` too, as Supabase documents, and a later grant opens it
again; so do default privileges (a global revoke from public, a per-schema one from the
roles). A function dropped, moved out of `public` or made security invoker is not
reported. A definer function without a pinned search_path gets a note.
Snapshot: live functions with security_definer and anon or authenticated in executable_by.
A function the code already reports is not reported twice.
"""
from lib import finding, migrations, trace

CHECK_ID = "DB-005"
_NOT_CALLABLE = frozenset(("trigger", "event_trigger"))
_PLAIN = {
    "anon": dict(
        headline="Anyone can run a database function that skips your access rules",
        risk="A database function that runs with full rights can be called by anyone with your public key, so its own "
             "checks are all that stands between strangers and your data."),
    "authenticated": dict(
        headline="Any signed-in user can run a database function that skips your access rules",
        risk="A database function that runs with full rights can be called by any signed-in user, so its own checks "
             "are all that stands between them and everyone's data."),
}


def run(ctx, spec):
    findings = []
    reported = set()
    state = migrations.read(ctx)
    for key, overloads in sorted(state.definitions.items()):
        if key[0] != "public":
            continue
        for function in overloads.values():         # each overload holds its own privileges
            callers = function.callers()
            if not function.definer or function.returns in _NOT_CALLABLE or not callers:
                continue
            reported.add(key)
            findings.append(_code_finding(ctx, spec, key, function, callers))
            break
    unknown = None
    snapshot = ctx.snapshot("supabase")
    items = snapshot.get("items") if isinstance(snapshot, dict) and isinstance(snapshot.get("items"), dict) else {}
    database = items.get("database")
    if isinstance(database, dict) and isinstance(database.get("functions"), list):
        findings.extend(_live(spec, database["functions"], reported))
    elif snapshot is not None:
        unknown = "The Supabase snapshot does not record the live database functions."
    if not findings and unknown:
        return finding.result(CHECK_ID, "could_not_check", unknown)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _shape(callers):
    return "anon" if "anon" in callers else "authenticated"


def _code_finding(ctx, spec, key, function, callers):
    here = ctx.location(function.file, function.line)
    who = " and ".join(callers)
    if any(function.executable.get(role) for role in callers):
        missing = trace.step("missing", "EXECUTE is never revoked from %s" % who,
                             searched=["revoke execute on function %s.%s(...) from anon, authenticated" % key])
    else:
        missing = trace.step("missing", "EXECUTE is revoked from %s but not from public, which every role belongs to"
                             % who, searched=["revoke execute on function %s.%s(...) from public" % key])
    steps = [
        trace.step("flaw", "%s.%s runs with its owner's rights (SECURITY DEFINER), which skip row-level security"
                   % key, here),
        missing,
    ]
    if not function.search_path:
        steps.append(trace.step("note", "Its search_path is not pinned either; Supabase advises set search_path = ''"))
    steps.append(trace.step("impact", "%s can call it at /rest/v1/rpc/%s with the public key" % (
        "Anyone" if "anon" in callers else "Any signed-in user", key[1])))
    return finding.make_finding(
        spec, [here], "code", key="code:%s.%s" % key,
        severity="high" if "anon" in callers else "medium",
        actually="%s.%s(%s) is SECURITY DEFINER and %s can still run it." % (key[0], key[1], function.arguments, who),
        trace_steps=steps, **_PLAIN[_shape(callers)])


def _live(spec, functions, reported):
    found = []
    for row in functions:
        if not isinstance(row, dict) or not row.get("security_definer"):
            continue
        key = (row.get("schema") or "public", row.get("name"))
        if key[0] != "public" or key in reported or str(row.get("returns") or "").lower() in _NOT_CALLABLE:
            continue
        callers = [role for role in migrations.DIRECT_ROLES if role in (row.get("executable_by") or [])]
        if not callers:
            continue
        reported.add(key)
        where = finding.location("config", "supabase: database.functions.%s.%s" % key, 1,
                                 "security_definer: true\nexecutable_by: %s" % ", ".join(row.get("executable_by")), 1)
        found.append(finding.make_finding(
            spec, [where], "config", key="live:%s.%s" % key,
            severity="high" if "anon" in callers else "medium",
            actually="In the live database, %s.%s(%s) is SECURITY DEFINER and %s can run it." % (
                key[0], key[1], row.get("arguments") or "", " and ".join(callers)),
            trace_steps=[trace.step("setting", "The live function runs with its owner's rights and %s may execute it"
                                    % " and ".join(callers), where),
                         trace.step("impact", "It can be called at /rest/v1/rpc/%s with the public key" % key[1])],
            **_PLAIN[_shape(callers)]))
    return found
