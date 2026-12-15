"""DB-001: public tables without row-level security, or always-true policies for anon.

It judges the final state the migrations leave (lib.migrations, the model every database check shares):
after every create, alter, drop, rename, move to another schema, table replacement, grant, revoke and
default privilege, in migration order. So a policy dropped or replaced later is not reported, a table
dropped and made again starts over, a table moved out of public is not public, and a table whose
commands anon and authenticated may no longer run (REVOKE) is not open. A policy's conditions are read
with comments left out, so `-- was: using (true)` never counts. A permissive policy
counts for the commands its always-true condition opens to anon (directly or through public), less
those anon may not run and those a restrictive policy narrows for anon with a condition of its own.
Each finding says it describes the state the migrations leave.
"""
import re

from lib import finding, migrations, trace
from lib.migrations import blank_sql  # noqa: F401 - shared with the tests and other checks

CHECK_ID = "DB-001"
FINAL = "the final state the migrations leave"


def run(ctx, spec):
    files = migrations.files(ctx)   # one source: a migrations folder, else supabase/migrations.sql or schema.sql
    if not files:
        return finding.result(CHECK_ID, "not_applicable", "No SQL migrations were found.")
    state = migrations.read(ctx)
    findings = []
    for policy in state.policies:
        commands = open_commands(state, policy)
        if commands:
            findings.append(_policy_finding(ctx, spec, policy, commands))
    for (schema, name), table in sorted(state.tables.items()):
        if schema == "public" and not table.rls and reachable(table):
            findings.append(_no_rls_finding(ctx, spec, name, table, files))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def always_true(condition):
    """True for a policy condition that holds for every row: true, written with any number of parentheses."""
    text = (condition or "").strip()
    while text.startswith("(") and text.endswith(")") and migrations._paren_end(text, 0) == len(text) - 1:
        text = text[1:-1].strip()
    return text.lower() == "true"


def reachable(table):
    """True when anon or authenticated may still run a command on the table."""
    return any(table.allowed(role) for role in migrations.DIRECT_ROLES)


def _scope(policy):
    return set(migrations.COMMANDS) if policy.command == "all" else {policy.command}


def _for_anon(policy):
    return bool({"anon", "public"} & set(policy.roles))


def _opened(policy, only_true=True):
    """The commands a policy's conditions let through: USING for select, update and delete, WITH CHECK (else USING)
    for insert. only_true: the commands whose condition is always true; else those whose condition is not."""
    using = always_true(policy.using) if policy.using is not None else None
    check = always_true(policy.with_check) if policy.with_check is not None else using
    found = set()
    for command in _scope(policy):
        value = check if command == "insert" else using
        if value is None:
            continue
        if value == only_true:
            found.add(command)
    return found


def open_commands(state, policy):
    """The commands an always-true permissive policy on a public table opens to anon in the final state: its scope,
    where its condition is always true, that anon may run on the table, less those a restrictive policy for anon
    narrows with a condition that is not always true."""
    if policy.schema != "public" or not policy.permissive or not _for_anon(policy):
        return set()
    commands = _opened(policy)
    table = state.tables.get((policy.schema, policy.table))
    if table is not None:
        commands &= table.allowed("anon")
    for other in state.policies:
        if (other.schema, other.table) == (policy.schema, policy.table) and not other.permissive and _for_anon(other):
            commands -= _opened(other, only_true=False)
    return commands


def _no_rls_finding(ctx, spec, name, table, files):
    loc = ctx.location(table.file, table.line)
    pattern = re.compile(r"(?i)\b%s\b.*enable\s+row\s+level\s+security" % re.escape(name))
    mentions = []
    for rel in files:
        if rel == table.file:
            mentions = trace.find_mentions(ctx.read(rel), blank_sql(ctx.read(rel)), [pattern])
    return finding.make_finding(
        spec, [loc], "code", key="no-rls",
        title="Public table without row-level security",
        actually="In %s, public.%s, created in %s, has row-level security off." % (FINAL, name, table.file),
        headline="Your %s table is open to anyone on the internet" % name,
        risk="Anyone can read or change every row in %s without signing in." % name,
        fix_prompt="Fix {check_id}: add a migration that runs alter table public.%s enable row level "
                   "security, then add policies for who may read it." % name,
        trace_steps=[
            trace.step("flaw", "public.%s is created in the public schema" % name, loc),
            trace.step("missing", "In %s, row-level security is off for it" % FINAL,
                       ctx.location(table.file, mentions[0]) if mentions else None,
                       searched=["alter table public.%s enable row level security" % name], mentions=mentions),
            trace.step("impact", "Every row can be read or changed through the public API"),
        ],
    )


def _policy_finding(ctx, spec, policy, commands):
    writes = bool(commands & {"insert", "update", "delete"})
    loc = ctx.location(policy.file, policy.line)
    who = " and ".join(policy.roles)
    named = ", ".join(command.upper() for command in migrations.COMMANDS if command in commands)
    return finding.make_finding(
        spec, [loc], "code", key="policy-true",
        title="Policy lets anyone %s every row" % ("change" if writes else "read"),
        severity="critical" if writes else "high",
        confidence="high" if writes else "medium",
        actually="In %s, a policy on public.%s gives %s an always-true condition for %s." % (
            FINAL, policy.table, who, named),
        headline=("Anyone can change your %s table" if writes else "Anyone can read every row of your %s table")
        % policy.table,
        risk=("A rule on %s lets anyone, signed in or not, change or delete any row." if writes
              else "A rule on %s lets anyone read every row, even without signing in.") % policy.table,
        fix_prompt="Fix {check_id}: replace the always-true policy on public.%s in {path} at line {line} "
                   "with a condition that limits who it applies to." % policy.table,
        trace_steps=[
            trace.step("flaw", "This policy lets %s %s every row" % (who, "change" if writes else "read"), loc),
            trace.step("impact", "Strangers can %s rows through the public API" % ("rewrite or delete" if writes
                                                                                  else "read")),
        ],
    )
