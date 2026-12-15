"""DB-001: public tables without row-level security, or always-true policies for anon.

It judges the final state the migrations leave (lib.migrations, the model every database check shares):
after every create, alter, drop, rename, move to another schema, table replacement, grant, revoke and
default privilege, in migration order. So a policy dropped or replaced later is not reported, a table
dropped and made again starts over, a table moved out of public is not public, and a table whose
commands anon and authenticated may no longer run (REVOKE) is not open. A policy's conditions are read
with comments left out, so `-- was: using (true)` never counts. A permissive policy
counts for the commands its always-true condition opens to anon (directly or through public), less
those anon may not run and those a restrictive policy narrows for anon with a condition of its own.
A policy that opens only reading, on a table that looks like a public catalogue (public_catalogue:
a price list, a product list), is not reported when its name says the table is public on purpose
("Allow public read-only access."), and is reported low, as one to confirm, when it does not. Such
a table's columns are known, none of them ties its rows to a person or an account (user_id,
owner_id, author_id, team_id, created_by, a reference to auth.users or to a table that is tied so)
or has a name that says it is private (email, phone, token, password, key, code), and its own name
says neither. Each finding says it describes the state the migrations leave.
"""
import re

from lib import events, finding, migrations, trace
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
        if not commands:
            continue
        catalogue = commands == {"select"} and public_catalogue(ctx, state, (policy.schema, policy.table))
        if catalogue and public_on_purpose(policy):
            continue
        findings.append(_policy_finding(ctx, spec, policy, commands, catalogue))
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


# Words of a column's or a table's name that tie its rows to a person or an account (user_id, owner_id, created_by,
# team_id), and words that say what it holds is private (email, password, api_key, coupon code).
_TIED = frozenset(("user", "users", "owner", "owners", "author", "authors", "creator", "creators", "member", "members",
                   "membership", "memberships", "account", "accounts", "customer", "customers", "client", "clients",
                   "profile", "profiles", "tenant", "tenants", "team", "teams", "org", "orgs", "organization",
                   "organizations", "organisation", "organisations", "workspace", "workspaces", "uid", "person",
                   "people", "employee", "employees", "patient", "patients", "student", "students", "contact",
                   "contacts", "sender", "recipient", "recipients", "buyer", "seller"))
_PRIVATE = frozenset(("email", "emails", "mail", "phone", "phones", "mobile", "address", "addresses", "token",
                      "tokens", "secret", "secrets", "password", "passwords", "passwd", "pwd", "hash", "salt", "key",
                      "keys", "apikey", "ip", "ssn", "birth", "birthday", "birthdate", "dob", "salary", "iban",
                      "card", "cvc", "cvv", "session", "sessions", "otp", "totp", "credential", "credentials",
                      "private", "internal", "audit", "admin", "admins", "passport", "tax", "code", "codes",
                      "coupon", "coupons", "promo", "license", "licence", "invite", "invites", "invitation",
                      "invitations"))
_REFERENCES = re.compile(r"\breferences\s+" + migrations.QUALIFIED, re.I)


# What a column's name made of run-together words (PostgreSQL folds userId, written without quotes, to userid) starts
# or ends with when it says the same: userid, ownerid, createdby, apikey, useremail.
_BY = frozenset(("created", "updated", "owned", "modified", "edited", "posted", "submitted", "requested", "approved",
                 "invited", "assigned", "deleted", "uploaded", "added"))
_PRIVATE_ENDS = ("email", "password", "token", "secret", "apikey", "phone")


def _says_tied_or_private(name):
    """True when a column's or a table's name says its rows belong to someone or hold something private."""
    words = events.words(name)
    if set(words) & (_TIED | _PRIVATE) or (len(words) > 1 and words[-1] == "by"):
        return True
    for word in words:
        if any(word.endswith(end) and word[:-len(end)] in _TIED for end in ("id", "ids", "uuid")) \
                or (word.endswith("by") and word[:-2] in _BY) \
                or word.startswith(_PRIVATE_ENDS) or word.endswith(_PRIVATE_ENDS):
            return True
    return False


def _references(ctx):
    """{table: the tables its create table and alter table statements reference (foreign keys)}, read from the
    migrations with comments and strings blanked."""
    found = {}
    for rel in migrations.files(ctx):
        blank = blank_sql(ctx.read(rel))
        for start, end in migrations.statements(blank):
            text = blank[start:end]
            head = migrations._CREATE_TABLE.match(text) or migrations._ALTER_TABLE.match(text)
            if head:
                key = migrations.qualified(head.group(1), head.group(2))
                found.setdefault(key, set()).update(migrations.qualified(ref.group(1), ref.group(2))
                                                    for ref in _REFERENCES.finditer(text))
    return found


def _tied(state, references, key, seen):
    """True when a table's rows are tied to a person or an account, or may hold something private: by its name or a
    column's, by a reference to auth's tables (auth.users) or to a table that is tied so, or when its columns are not
    known."""
    if key in seen:
        return False
    seen.add(key)
    table = state.tables.get(key)
    if key[0] == "auth" or table is None or not table.columns or _says_tied_or_private(key[1]) \
            or any(_says_tied_or_private(column) for column in table.columns):
        return True
    return any(_tied(state, references, target, seen) for target in references.get(key, ()))


def public_catalogue(ctx, state, key):
    """True when a table looks meant to be read by everyone, as a price or product list is: its columns are known,
    and neither its name, nor a column's, nor a table it references (transitively) ties its rows to a person or an
    account or says they hold something private. A policy that only opens reading on one is not reported."""
    return not _tied(state, _references(ctx), key, set())


# Words of a policy's name that say the rows are meant for everyone: "Allow public read-only access.", "Products are
# viewable by everyone", "Enable read access for all users".
_ON_PURPOSE = frozenset(("public", "everyone", "everybody", "anyone", "anybody", "anonymous", "anon", "unauthenticated",
                         "guest", "guests", "visitor", "visitors", "world"))


def public_on_purpose(policy):
    """True when a policy's name says the rows it opens are meant for everyone."""
    words = events.words(policy.name or "")
    return bool(set(words) & _ON_PURPOSE) or any(words[k:k + 2] == ["all", "users"] for k in range(len(words)))


def deliberately_public(ctx, state, policy):
    """True when DB-001 leaves a policy out on purpose: it opens only reading (open_commands), on a table that looks
    like a public catalogue, and its name says so."""
    return open_commands(state, policy) == {"select"} and public_on_purpose(policy) \
        and public_catalogue(ctx, state, (policy.schema, policy.table))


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


def _policy_finding(ctx, spec, policy, commands, catalogue=False):
    writes = bool(commands & {"insert", "update", "delete"})
    loc = ctx.location(policy.file, policy.line)
    who = " and ".join(policy.roles)
    named = ", ".join(command.upper() for command in migrations.COMMANDS if command in commands)
    actually = "In %s, a policy on public.%s gives %s an always-true condition for %s." % (
        FINAL, policy.table, who, named)
    steps = [trace.step("flaw", "This policy lets %s %s every row" % (who, "change" if writes else "read"), loc)]
    if catalogue:
        actually += (" No column of the table ties its rows to a user or holds anything that sounds private, so it "
                     "may be meant to be public, like a price list: confirm that it is.")
        steps.append(trace.step("note", "Nothing in public.%s ties a row to a user or sounds private (no user, owner "
                                        "or team column, no email, token or key), so it may be public on purpose"
                                % policy.table))
    steps.append(trace.step("impact", "Strangers can %s rows through the public API" % ("rewrite or delete" if writes
                                                                                       else "read")))
    return finding.make_finding(
        spec, [loc], "code", key="policy-true",
        title="Policy lets anyone %s every row" % ("change" if writes else "read"),
        severity="critical" if writes else "low" if catalogue else "high",
        confidence="high" if writes else "low" if catalogue else "medium",
        actually=actually,
        headline=("Anyone can change your %s table" if writes else "Anyone can read every row of your %s table")
        % policy.table,
        risk=("A rule on %s lets anyone, signed in or not, change or delete any row." if writes
              else "A rule on %s lets anyone read every row, even without signing in. Nothing in it looks private, "
                   "so check that it is meant to be public." if catalogue
              else "A rule on %s lets anyone read every row, even without signing in.") % policy.table,
        fix_prompt=("Fix {check_id}: check that public.%s is meant to be read by everyone; if it is not, replace "
                    "the always-true policy in {path} at line {line} with a condition that limits who it applies "
                    "to." if catalogue else
                    "Fix {check_id}: replace the always-true policy on public.%s in {path} at line {line} "
                    "with a condition that limits who it applies to.") % policy.table,
        trace_steps=steps,
    )
