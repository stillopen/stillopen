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

A helper of the access rules (policy_helper) is reported low: a function that answers yes or no
(returns boolean), whose body only reads (lib.routedata.definition_writes, the reading APP-003
uses), and that a policy calls (on a table or on storage.objects). Called over the API it tells
only whether some row exists, and EXECUTE cannot simply be revoked, since a policy's conditions
run with the privileges of the role that queries (PostgreSQL's manual, Row Security Policies): its
fix is to move it to a schema the Data API does not expose, as Supabase advises. A definer
function that may write, answers anything else, or that no policy calls, keeps its severity.
Snapshot: live functions with security_definer and anon or authenticated in executable_by.
A function the code already reports is not reported twice.
"""
import re

from lib import finding, migrations, routedata, trace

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
    "helper": dict(
        headline="A helper your access rules use can be called directly from the browser",
        risk="A yes or no helper that your access rules call runs with full rights and can be called directly with "
             "your public key. It only reads, so it reveals little, but it should not be reachable that way.",
        fix_prompt="Fix {check_id}: in {path} line {line}, move the function to a schema the Data API does not "
                   "expose (Supabase uses private), grant usage on that schema and execute on the function to the "
                   "roles its policies serve, point those policies at the new name, and pin its search_path with set "
                   "search_path = ''. Do not just revoke execute: the policies run with the caller's rights and "
                   "would stop working."),
}
_BOOLEAN = frozenset(("boolean", "bool", "pg_catalog.bool", "pg_catalog.boolean"))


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
            findings.append(_code_finding(ctx, spec, key, function, callers, policy_helper(state, key, function)))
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


def _calls(key):
    """A pattern for a call of the function in a policy's condition: public.name(...) or name(...), quoted or not, not
    a function of the same name in another schema."""
    name = re.escape(key[1])
    schema = re.escape(key[0])
    return re.compile(r'(?<![\w$."])(?:(?:%s|"%s")\s*\.\s*)?(?:%s|"%s")\s*\(' % (schema, schema, name, name), re.I)


def policy_helper(state, key, function):
    """The policies that call a definer function which answers yes or no (returns boolean) and whose body only reads
    (lib.routedata.definition_writes), or [] when it is no such helper."""
    returns = (function.returns or "").strip().lower()
    if returns not in _BOOLEAN or routedata.definition_writes(function) is not None:
        return []
    pattern = _calls(key)
    return [policy for policy in state.policies
            if any(pattern.search(migrations.blank_sql(text)) for text in (policy.using, policy.with_check) if text)]


def _code_finding(ctx, spec, key, function, callers, policies=()):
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
    actually = "%s.%s(%s) is SECURITY DEFINER and %s can still run it." % (key[0], key[1], function.arguments, who)
    if policies:
        named = policies[0]
        actually += (" It only reads and answers yes or no, and the policy \"%s\" on %s.%s calls it, so it reveals "
                     "only whether a row exists; move it to a schema the API does not expose rather than revoke it, "
                     "which would break the policy." % (named.name, named.schema, named.table))
        steps.append(trace.step("note", "The policy \"%s\" on %s.%s calls it, and a policy runs with the rights of "
                                        "the role that queries, so that role must keep EXECUTE"
                                % (named.name, named.schema, named.table), ctx.location(named.file, named.line)))
    if not function.search_path:
        steps.append(trace.step("note", "Its search_path is not pinned either; Supabase advises set search_path = ''"))
    steps.append(trace.step("impact", "%s can call it at /rest/v1/rpc/%s with the public key" % (
        "Anyone" if "anon" in callers else "Any signed-in user", key[1])))
    return finding.make_finding(
        spec, [here], "code", key="code:%s.%s" % key,
        severity="low" if policies else "high" if "anon" in callers else "medium",
        actually=actually, trace_steps=steps, **_PLAIN["helper" if policies else _shape(callers)])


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
