"""DB-003: users can change their own plan, role or credits.

Row-level security decides which rows a role may update, never which columns. A table
with an entitlement column (plan, tier, role, is_admin, staff, pro, premium, subscription
status or tier, credits, quota, entitlements, permissions, trial or plan end dates) that
has an UPDATE or ALL policy for signed-in users (or for everyone) lets them rewrite that
column on any row the policy admits, usually their own.

A bare role (or roles) on a table of chat or message content (messages, chat_turns,
conversation_messages) says who spoke, user, assistant or system, and is no entitlement: it counts
there only when the table's name also says its rows are people or memberships (chat_members,
conversation_participants, chat_users).

Code: the migrations, replayed in order. Not reported when table-level UPDATE is revoked
from the role (or default privileges left it out when the table was made) and the column
grants that follow leave the entitlement columns out, when an enabled BEFORE UPDATE
trigger runs a function whose body names the column, when the policy's
WITH CHECK pins the column (compares it with `=`), or when the policy only admits admins
or other staff roles. Snapshot: the live policies and the columns each role may UPDATE,
for tables the migrations do not already decide.
"""
import re

from lib import events, finding, migrations, trace

CHECK_ID = "DB-003"
_ENTITLEMENT = re.compile(
    r"^(?:is_)?(?:admin|staff|superuser|super_admin|superadmin|moderator|pro|premium|paid|vip)$"
    r"|^(?:plan|plans|tier|role|roles|credits|quota|quotas|entitlements?|permissions?|subscription)$"
    r"|^(?:subscription|plan|account|user|app|member|membership|billing)_(?:tier|plan|role|status|level|type)$"
    r"|^(?:plan|subscription|entitlement|trial|pro|premium)_(?:expires_at|ends_at|end|end_at|until|id|name|tier)$"
    r"|^(?:credits?|token)_(?:balance|remaining|left|limit)$|^credit_balance$|^(?:usage|request|monthly)_(?:limit|quota)$"
    r"|^current_period_end$")
_UPDATING = frozenset(("update", "all"))
_ROLES = ("authenticated", "public", "anon")
_ADMIN_ONLY = re.compile(r"'(?:admin|admins|owner|owners|staff|superadmin|super_admin|moderator)'"
                         r"|\bis_(?:admin|staff|owner|super_?admin|moderator)\s*\(|\bhas_role\s*\(|\bauthorize\s*\(",
                         re.I)
# A condition only the service role meets: auth.role() = 'service_role', also as (select auth.role()). The service role
# bypasses row-level security anyway, so such a policy lets no anon or signed-in request update anything.
_SERVICE_ONLY = re.compile(r"^\(*\s*(?:\(\s*select\s+)?auth\s*\.\s*role\s*\(\s*\)\s*\)?\s*=\s*'service_role'\s*\)*$",
                           re.I)


def _service_only(using, with_check):
    """True when every condition a policy has is the service role's own: a policy written for the server."""
    present = [text for text in (using, with_check) if text and text.strip()]
    return bool(present) and all(_SERVICE_ONLY.match(text.strip()) for text in present)


_PLAIN = dict(
    headline="Users can give themselves a paid plan or admin rights",
    risk="Your database lets signed-in users update their own row, including the columns that decide their plan or "
         "role, so anyone can upgrade themselves for free from the browser.")


# A table of chat or message content, whose role column names the speaker (user, assistant, system), unless its name
# also says its rows are people or memberships.
_SPOKEN = frozenset(("message", "messages", "chat", "chats", "conversation", "conversations", "turn", "turns", "prompt",
                     "prompts", "completion", "completions", "transcript", "transcripts", "reply", "replies",
                     "utterance", "utterances", "dialog", "dialogs", "dialogue", "dialogues"))
_PEOPLE = frozenset(("member", "members", "membership", "memberships", "participant", "participants", "user", "users",
                     "admin", "admins", "owner", "owners", "collaborator", "collaborators", "access", "permission",
                     "permissions", "seat", "seats", "role", "roles", "account", "accounts", "profile", "profiles"))


def _names(words, vocabulary, prefixes=()):
    """True when a word is in the vocabulary, or (PostgreSQL folds chatMessages, unquoted, to chatmessages) starts or
    ends with one of its longer words or starts with one of the prefixes."""
    return any(word in vocabulary or word.startswith(prefixes) or any(
        len(known) >= 7 and (word.startswith(known) or word.endswith(known)) for known in vocabulary)
        for word in words)


def spoken_content(table):
    """True for a table of chat or message content (messages, chat_turns), whose role column is the speaker's."""
    words = events.words(table or "")
    return _names(words, _SPOKEN, ("chat",)) and not _names(words, _PEOPLE) \
        and not any(word.endswith(("users", "members", "admins", "owners", "seats", "roles")) for word in words)


def entitlement_columns(columns, table=None):
    """The columns whose whole name says plan, role, credits and the like (job_role and meal_plan do not). On a table
    of chat or message content (spoken_content), a bare role or roles is the speaker's and does not count."""
    speaker = spoken_content(table)
    return [column for column in columns if _ENTITLEMENT.match(column.lower())
            and not (speaker and column.lower() in ("role", "roles"))]


def pins(column, condition):
    """True when a condition compares the column with `=` (not as part of auth.role() or a longer name)."""
    name = re.escape(column)
    return bool(re.search(r"(?<![\w.])%s\b(?!\s*\()\s*(?:=(?!=)|is\s+not\s+distinct\s+from)" % name, condition or "",
                          re.I) or re.search(r"(?:=|is\s+not\s+distinct\s+from)\s*\(?\s*(?<![\w.])%s\b(?!\s*\()"
                                             % name, condition or "", re.I))


def run(ctx, spec):
    findings = []
    decided = set()
    reported = set()
    state = migrations.read(ctx)
    for policy in state.policies:
        key = (policy.schema, policy.table)
        table = state.tables.get(key)
        # a restrictive policy only narrows what a permissive one allows, and lets nobody update by itself
        if table is None or not policy.permissive or policy.command not in _UPDATING \
                or not set(policy.roles) & set(_ROLES):
            continue
        decided.add(key)
        if _ADMIN_ONLY.search((policy.using or "") + " " + (policy.with_check or "")) \
                or _service_only(policy.using, policy.with_check):
            continue
        open_columns, triggers = _open_columns(state, key, table, policy)
        if open_columns and key not in reported:
            reported.add(key)
            findings.append(_code_finding(ctx, spec, key, table, policy, open_columns, triggers))
    unknown = None
    snapshot = ctx.snapshot("supabase")
    items = snapshot.get("items") if isinstance(snapshot, dict) and isinstance(snapshot.get("items"), dict) else {}
    database = items.get("database")
    if isinstance(database, dict) and isinstance(database.get("policies"), list) \
            and isinstance(database.get("update_columns"), list):
        findings.extend(_live(spec, database, decided))
    elif snapshot is not None:
        unknown = "The Supabase snapshot does not record the live policies and column privileges."
    elif not migrations.files(ctx):
        unknown = "No usable SQL migrations and no Supabase snapshot were found, so the column privileges and policies were not read."
    if not findings and unknown:
        return finding.result(CHECK_ID, "could_not_check", unknown)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _guarding(state, key, columns):
    """(the enabled BEFORE UPDATE triggers on the table, the columns one of their functions names)."""
    triggers = [trigger for trigger in state.triggers.get(key, []) if trigger.enabled]
    guarded = set()
    for trigger in triggers:
        function = state.functions.get(trigger.function) if trigger.function else None
        body = function.body if function is not None else ""
        guarded.update(c for c in columns if re.search(r"\b%s\b" % re.escape(c), body or "", re.I))
    return triggers, guarded


def _open_columns(state, key, table, policy):
    """(the entitlement columns the policy's roles can still update, the triggers that ran but do not guard them)."""
    columns = [c for c in entitlement_columns(table.columns, key[1]) if not pins(c, policy.with_check)]
    triggers, guarded = _guarding(state, key, columns)
    columns = [c for c in columns if c not in guarded]
    if not columns:
        return [], triggers
    open_columns = set()
    granted = state.update_columns.get(key, {})
    for role in policy.roles:
        for one in (("authenticated", "anon") if role == "public" else (role,)):
            if one not in _ROLES:
                continue
            # UPDATE on the whole table, its own or public's (default privileges included), opens every column; else
            # only the columns granted to it or to public
            if "update" in table.privileges.get(one, set()) | table.privileges.get("public", set()):
                open_columns.update(columns)
            else:
                open_columns.update(c for c in columns if c in granted.get(one, set()) | granted.get("public", set()))
    return [c for c in columns if c in open_columns], triggers


def _code_finding(ctx, spec, key, table, policy, columns, triggers):
    here = ctx.location(policy.file, policy.line)
    made = ctx.location(table.file, table.line)
    shown = ", ".join(columns)
    steps = [
        trace.step("flaw", "This policy lets %s update rows of %s" % (" and ".join(policy.roles), key[1]), here),
        trace.step("setting", "%s.%s holds %s" % (key[0], key[1], shown), made),
        trace.step("missing", "Nothing limits which columns they may update",
                   searched=["revoke update on %s.%s from authenticated, then grant update (columns)" % key,
                             "a BEFORE UPDATE trigger whose function checks %s" % shown,
                             "a WITH CHECK that pins %s" % shown]),
    ]
    if triggers:
        steps.append(trace.step("note", "The BEFORE UPDATE trigger %s runs, but its function does not mention %s; "
                                        "check that it really keeps %s unchanged" % (
                                            ", ".join(t.name for t in triggers), shown,
                                            "it" if len(columns) == 1 else "them")))
    steps.append(trace.step("impact", "A user can set their own %s from the browser with the public key" % shown))
    return finding.make_finding(
        spec, [here, made], "code", key="code:%s.%s" % key,
        actually="%s.%s has %s, and the policy \"%s\" lets %s update rows with nothing keeping %s unchanged." % (
            key[0], key[1], shown, policy.name, " and ".join(policy.roles), "it" if len(columns) == 1 else "them"),
        trace_steps=steps, **_PLAIN)


def _live(spec, database, decided):
    found = []
    grants = {}
    for row in database["update_columns"]:
        if isinstance(row, dict) and isinstance(row.get("columns"), list):
            grants[((row.get("schema") or "public"), row.get("table"), (row.get("role") or "").lower())] = row["columns"]
    for policy in database["policies"]:
        if not isinstance(policy, dict):
            continue
        key = (policy.get("schema") or "public", policy.get("table"))
        roles = [str(role).lower() for role in policy.get("roles") or []]
        command = str(policy.get("command") or "").lower()
        if key in decided or command not in _UPDATING or not set(roles) & set(_ROLES) \
                or str(policy.get("permissive") or "").upper() == "RESTRICTIVE":
            continue
        if _ADMIN_ONLY.search(str(policy.get("using") or "") + " " + str(policy.get("with_check") or "")) \
                or _service_only(str(policy.get("using") or ""), str(policy.get("with_check") or "")):
            continue
        targets = ("authenticated", "anon") if "public" in roles else [r for r in roles if r in _ROLES]
        columns = []
        for role in targets:
            columns.extend(c for c in entitlement_columns(grants.get((key[0], key[1], role), []), key[1])
                           if c not in columns and not pins(c, str(policy.get("with_check") or "")))
        if not columns:
            continue
        decided.add(key)
        where = finding.location("config", "supabase: database.policies.%s.%s" % key, 1,
                                 "policy: %s\ncommand: %s\nroles: %s\nupdatable: %s" % (
                                     policy.get("name"), command.upper(), ", ".join(roles), ", ".join(columns)), 1)
        found.append(finding.make_finding(
            spec, [where], "config", key="live:%s.%s" % key,
            actually="In the live database, %s may update %s on %s.%s through the policy \"%s\"." % (
                " and ".join(targets), ", ".join(columns), key[0], key[1], policy.get("name")),
            trace_steps=[trace.step("setting", "The live policy and column privileges let %s update %s"
                                    % (" and ".join(targets), ", ".join(columns)), where),
                         trace.step("impact", "A user can set their own %s from the browser with the public key"
                                    % ", ".join(columns))],
            **_PLAIN))
    return found
