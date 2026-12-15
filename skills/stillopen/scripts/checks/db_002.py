"""DB-002: the live database differs from the migrations.

Reads the Supabase snapshot's live tables and migration history against the migration
files. Reported:

- disabled: a table whose applied migrations enable row-level security but whose live copy
  has it off;
- outside: a public table with row-level security off that no migration creates (renames,
  `create table ... as`, partitions and extension tables such as PostGIS's spatial_ref_sys
  count as created), so it was made in the dashboard and DB-001 cannot see it;
- unapplied: a migration missing from the live history that would close something open in
  the live database: row-level security on a live table that has it off; a revoke from the
  API roles on a live table (named, in a list, or all tables in its schema); or a revoke
  on, a drop of, a move out of its schema of, or security invoker for a live function the
  API roles can run (named, in a list, or all functions in its schema). A pending migration
  that only adds new things is the normal state of a branch and is not reported.

A table with row-level security off in both places is DB-001's finding and is left to it.
"""
import re

from lib import finding, migrations, trace

CHECK_ID = "DB-002"
_PLAIN = {
    "disabled": dict(
        headline="A table's access rules are switched off in your live database",
        risk="Your code turns on access rules for this table, but the live database has them off, so anyone can read "
             "or change it through the public API."),
    "outside": dict(
        headline="A table made outside your code is open to anyone",
        risk="Someone created this table in the dashboard without access rules, so anyone can read or change it, and "
             "no code review ever saw it."),
    "unapplied": dict(
        headline="A security fix in your code is not live yet",
        risk="A migration that tightens access has never been applied to the live database, so the old, open setting "
             "still applies."),
}


def run(ctx, spec):
    snapshot = ctx.snapshot("supabase")
    if snapshot is None:
        return finding.result(CHECK_ID, "could_not_check",
                              "No Supabase snapshot was collected, so the live database was not compared with the "
                              "migrations.")
    items = snapshot.get("items") if isinstance(snapshot.get("items"), dict) else {}
    database = items.get("database")
    if not isinstance(database, dict) or not isinstance(database.get("tables"), list):
        return finding.result(CHECK_ID, "could_not_check", "The Supabase snapshot does not record the live tables.")
    state = migrations.read(ctx)
    remote = database.get("remote_migrations")
    applied = {str(version) for version in remote} if isinstance(remote, list) else None
    live = _live_tables(database)
    findings = []
    for key, rls in sorted(live.items()):
        if rls is not False or key[0] != "public" or key in state.extension_tables():
            continue
        where = finding.location("config", "supabase: database.tables.%s.%s" % key, 1, "rls_enabled: false", 1)
        made = state.tables.get(key)
        if made is not None and made.rls:
            if applied is not None and migrations.version(made.rls_place.file) not in applied:
                continue
            code = ctx.location(made.rls_place.file, made.rls_place.line)
            findings.append(finding.make_finding(
                spec, [where, code], "config", key="disabled:%s.%s" % key,
                actually="%s.%s has row-level security off in the live database, but %s enables it." % (
                    key[0], key[1], made.rls_place.file),
                trace_steps=[trace.step("flaw", "The migration enables row-level security on %s" % key[1], code),
                             trace.step("setting", "The live table has it switched off", where),
                             trace.step("impact", "Every row can be read or changed through the public API")],
                **_PLAIN["disabled"]))
        elif made is None:
            findings.append(finding.make_finding(
                spec, [where], "config", key="outside:%s.%s" % key,
                actually="%s.%s exists in the live database with row-level security off, and no migration creates "
                         "it." % key,
                trace_steps=[trace.step("setting", "The live table has row-level security off", where),
                             trace.step("missing", "No migration creates it, so it was made outside the code",
                                        searched=migrations.files(ctx)),
                             trace.step("impact", "Every row can be read or changed through the public API")],
                **_PLAIN["outside"]))
    if applied is not None:
        functions = _live_functions(database)
        for rel in migrations.files(ctx):
            version = migrations.version(rel)
            if not version or version in applied:
                continue
            blank = migrations.blank_sql(ctx.read(rel))
            tightened = _tightened(blank, live, functions)
            if tightened is None:
                continue
            offset, what = tightened
            here = ctx.location(rel, blank.count("\n", 0, offset) + 1)
            findings.append(finding.make_finding(
                spec, [here], "config", key="unapplied:%s" % rel, severity="high",
                actually="%s %s, but it is not in the live migration history." % (rel, what),
                trace_steps=[trace.step("flaw", "This migration %s" % what, here),
                             trace.step("missing", "The live database's migration history does not list %s" % version),
                             trace.step("impact", "The live database still has the access this migration removes")],
                **_PLAIN["unapplied"]))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _live_tables(database):
    found = {}
    for table in database.get("tables") or []:
        if isinstance(table, dict) and table.get("name"):
            found[(table.get("schema") or "public", table["name"])] = table.get("rls_enabled")
    return found


def _live_functions(database):
    """{(schema, name): roles that may execute it} for the live functions, or None when not recorded."""
    rows = database.get("functions")
    if not isinstance(rows, list):
        return None
    return {(row.get("schema") or "public", row.get("name")): set(row.get("executable_by") or [])
            for row in rows if isinstance(row, dict)}


_ENABLE = re.compile(r"^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?" + migrations.QUALIFIED
                     + r"(?:\s*\*)?\s+(?:[^;]*?,\s*)?(?:enable|force)\s+row\s+level\s+security\b", re.I)


def _tightened(blank, live, functions):
    """(offset, what) for the first statement in a pending migration that closes something open in the live
    database: row-level security on a live table that has it off; a revoke from the API roles on a live table (named,
    or all in its schema); a revoke on, a drop of, a move of or security invoker for a live function the API roles
    can run. Statements are read as the migrations model reads them, so a list of tables or functions counts for each.
    None when it only touches things that are not live yet."""
    callable_live = {key for key, roles in (functions or {}).items() if roles & set(migrations.DIRECT_ROLES)}
    for start, end in migrations.statements(blank):
        text = blank[start:end]
        offset = start + len(text) - len(text.lstrip())
        match = _ENABLE.match(text)
        if match:
            key = migrations.qualified(match.group(1), match.group(2))
            if live.get(key) is False:
                return offset, "enables row-level security on %s.%s, which is off live" % key
        for what, kind, target in migrations.closing(text):
            if kind == "table" and target in live:
                return offset, what % ("%s.%s" % target) + ", which exists live"
            if kind == "tables" and any(key[0] == target for key in live):
                return offset, what % ("every table in schema %s" % target) + ", which has tables live"
            if kind == "function" and target in callable_live:
                return offset, what % ("%s.%s" % target) + ", which the API roles can run live"
            if kind == "functions" and any(key[0] == target for key in callable_live):
                return offset, what % ("every function in schema %s" % target) + (
                    ", which has functions the API roles can run live")
    return None
