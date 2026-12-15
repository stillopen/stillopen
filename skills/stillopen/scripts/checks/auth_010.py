"""AUTH-010: anonymous sign-ins on, and row-level security policies that admit every signed-in user.

Supabase anonymous sign-ins give a visitor who never gives an email a session with the
`authenticated` role (its token says is_anonymous: true), so a policy that admits every
signed-in user admits them too.

A permissive policy admits every signed-in user when its roles include `authenticated` (or it
has no role, or `public`, and its condition asks that someone is signed in) and the clause
that decides its command lets every signed-in user through: USING for select and delete
(and update), WITH CHECK for insert, either for all. A clause lets every signed-in user through
when it is empty or true, or when, after the checks that only ask that someone is signed in
(`auth.uid() is not null`, `auth.role() = 'authenticated'`, `auth.jwt() ->> 'role' =
'authenticated'`), nothing in it refers to the user: no other `auth.` call (`auth.uid()`
compared with a column, a claim of `auth.jwt()`) and no function (a membership helper; string,
null and time functions and Storage's name helpers do not count). A condition on the row alone
(`bucket_id = 'avatars'`, `storage.extension(name) = 'jpg'`) still lets every signed-in user
through. With OR, one such branch is enough. Postgres's stored forms
(`( SELECT auth.uid() AS uid)`, casts) are read like the written ones. A clause that reads
`is_anonymous` is a guard. Restrictive policies grant nothing and are never reported, and a
restrictive policy that reads `is_anonymous` for the same table and command covers the
permissive ones it narrows. Policies for anon or public that need no sign-in are DB-001's.

The policies come from the migrations (with ALTER POLICY applied), or from the Supabase
snapshot when there are none. With neither, the check could not decide. Whether anonymous
sign-ins are on comes from the snapshot (external_anonymous_users_enabled), or else the CLI's
project config (auth.enable_anonymous_sign_ins in supabase/config.json, .jsonc or .toml;
lib.supabase_config), which describes the local stack: on there is reported at medium
confidence, and off (its default) leaves the check undecided. Reported, as one finding listing
up to MAX_SHOWN policies, when they are on; when it is not known, the check could not decide
(the live scan's P-02 reads the setting); when the snapshot says they are off, it passes and
says how many policies would admit anonymous users if they were turned on.
"""
import re

from lib import finding, migrations, supabase_config, trace

CHECK_ID = "AUTH-010"
SNAPSHOT_KEY = "external_anonymous_users_enabled"
MAX_SHOWN = 10
_SELECTED = re.compile(r"\(\s*select\s+(auth\s*\.\s*\w+\s*\(\s*\))\s*(?:as\s+\w+\s*)?\)", re.I)
_CAST = re.compile(r"::\s*[a-z_]+(?:\[\])?", re.I)
_SIGNED_IN = re.compile(r"auth\.(?:uid|jwt)\(\)\s*is\s+not\s+null|auth\.role\(\)\s*=\s*'authenticated'"
                        r"|'authenticated'\s*=\s*auth\.role\(\)"
                        r"|\(\s*auth\.jwt\(\)\s*->>\s*'role'\s*\)\s*=\s*'authenticated'"
                        r"|auth\.jwt\(\)\s*->>\s*'role'\s*=\s*'authenticated'", re.I)
_STRING = re.compile(r"'(?:[^']|'')*'")
# A call can stand for a membership helper that reads the user; Postgres's string, null and time functions and
# Supabase Storage's name helpers (storage.foldername, extension, filename) and operation checks cannot.
_NOT_ABOUT_THE_USER = (r"lower|upper|coalesce|nullif|length|char_length|trim|btrim|ltrim|rtrim|now|date_trunc"
                       r"|cardinality|array_length|storage\.(?:foldername|extension|filename|allow_only_operation"
                       r"|allow_any_operation)")
_CALL = re.compile(r"(?<![\w.])(?!(?:and|or|not|in|is|exists|any|all)\b)(?!(?:%s)\s*\()[a-z_][\w.]*\s*\("
                   % _NOT_ABOUT_THE_USER, re.I)
_ANONYMOUS = re.compile(r"is_anonymous", re.I)


class Rule:
    """A row-level security policy, from the migrations or the snapshot."""

    def __init__(self, schema, table, name, command, roles, using, with_check, place, permissive=True):
        self.schema, self.table, self.name, self.command = schema, table, name, command
        self.roles = [str(role).lower() for role in roles or ["public"]]
        self.using, self.with_check = using, with_check
        self.condition = " ".join(part for part in (using, with_check) if part)
        self.place = place      # ("file", rel, line) or ("config", label)
        self.permissive = permissive


def _normal(text):
    """The clause as written: (select auth.uid()) and Postgres's ( SELECT auth.uid() AS uid) read as auth.uid(),
    casts and spacing inside auth calls dropped, and the sign-in-only checks marked."""
    text = re.sub(r"auth\s*\.\s*(\w+)\s*\(\s*\)", r"auth.\1()", text or "")
    text = _SELECTED.sub(lambda match: re.sub(r"\s+", "", match.group(1)), text)
    text = _CAST.sub("", text)
    return _SIGNED_IN.sub(" signed_in ", text)


def _branches(text):
    """The top-level OR branches of a condition, with wrapping brackets taken off."""
    text = text.strip()
    while text.startswith("(") and _closing(text, 0) == len(text) - 1:
        text = text[1:-1].strip()
    parts, depth, start = [], 0, 0
    for match in re.finditer(r"[()]|\bor\b", text, re.I):
        if match.group() == "(":
            depth += 1
        elif match.group() == ")":
            depth -= 1
        elif depth == 0:
            parts.append(text[start:match.start()])
            start = match.end()
    parts.append(text[start:])
    return [part.strip() for part in parts]


def _closing(text, at):
    depth = 0
    for index in range(at, len(text)):
        depth += {"(": 1, ")": -1}.get(text[index], 0)
        if depth == 0:
            return index
    return -1


def lets_every_signed_in_user(clause):
    """True when a USING or WITH CHECK clause lets every signed-in user through (see the module's notes)."""
    if clause is None or not clause.strip():
        return True
    if _ANONYMOUS.search(clause):
        return False
    text = _STRING.sub("''", _normal(clause))
    branches = _branches(text)
    if len(branches) > 1:
        return any(lets_every_signed_in_user_branch(branch) for branch in branches)
    return lets_every_signed_in_user_branch(text)


def lets_every_signed_in_user_branch(text):
    return "auth." not in text.lower() and not _CALL.search(text)


def _deciding(rule):
    """The clauses that decide who the policy admits, for its command."""
    if rule.command in ("select", "delete"):
        return [rule.using if rule.using is not None else rule.with_check]
    if rule.command == "insert":
        return [rule.with_check if rule.with_check is not None else rule.using]
    if rule.command == "update":
        return [rule.using if rule.using is not None else rule.with_check]
    return [rule.using, rule.with_check if rule.with_check is not None else rule.using]


def admits_everyone_signed_in(rule):
    """True when a permissive policy lets any signed-in user through, anonymous ones included."""
    if not rule.permissive or "anon" in rule.roles:
        return False
    if "authenticated" not in rule.roles:
        if "public" not in rule.roles or "signed_in" not in _normal(rule.condition):
            return False
    return any(lets_every_signed_in_user(clause) for clause in _deciding(rule))


def _covered(rule, guards):
    """True when a restrictive policy that reads is_anonymous narrows this policy's table and command."""
    return any((guard.schema, guard.table) == (rule.schema, rule.table) and guard.command in ("all", rule.command)
               for guard in guards)


def policy_source(ctx):
    """"migrations", "snapshot" or None: where the policies were read."""
    if migrations.files(ctx):
        return "migrations"
    snapshot = ctx.snapshot("supabase")
    database = ((snapshot or {}).get("items") or {}).get("database") or {}
    return "snapshot" if isinstance(database.get("policies"), list) else None


def rules(ctx):
    """Every policy: the migrations' when there are any, else the snapshot's."""
    if migrations.files(ctx):
        return [Rule(p.schema, p.table, p.name, p.command, p.roles, p.using, p.with_check, ("file", p.file, p.line),
                     permissive=getattr(p, "permissive", True)) for p in migrations.read(ctx).policies]
    snapshot = ctx.snapshot("supabase")
    rows = (((snapshot or {}).get("items") or {}).get("database") or {}).get("policies") or []
    return [Rule(row.get("schema", "public"), row.get("table"), row.get("name"), str(row.get("command", "all")).lower(),
                 row.get("roles"), row.get("using"), row.get("with_check"),
                 ("config", "supabase: policy %s on %s.%s" % (row.get("name"), row.get("schema", "public"),
                                                             row.get("table"))),
                 permissive=str(row.get("permissive") or "PERMISSIVE").upper() != "RESTRICTIVE")
            for row in rows if isinstance(row, dict)]


def risky(ctx):
    found = rules(ctx)
    guards = [rule for rule in found if not rule.permissive and _ANONYMOUS.search(rule.condition)
              and {"authenticated", "public"} & set(rule.roles)]
    return [rule for rule in found if admits_everyone_signed_in(rule) and not _covered(rule, guards)]


def anonymous_setting(ctx):
    """(True, False or None, location or None, "snapshot" or "config" or None): whether anonymous sign-ins are on,
    where that was read, and from what."""
    snapshot = ctx.snapshot("supabase")
    auth = ((snapshot or {}).get("items") or {}).get("auth") or {}
    if isinstance(auth.get(SNAPSHOT_KEY), bool):
        value = auth[SNAPSHOT_KEY]
        return value, finding.location("config", "supabase: auth." + SNAPSHOT_KEY, 1,
                                       "%s: %s" % (SNAPSHOT_KEY, str(value).lower()), 1), "snapshot"
    value, place = supabase_config.flag(ctx, "auth", "enable_anonymous_sign_ins")     # config.json, .jsonc or .toml
    if value is not None:
        return value, ctx.location(*place), "config"
    return None, None, None


def location(ctx, rule):
    if rule.place[0] == "file":
        return ctx.location(rule.place[1], rule.place[2])
    return finding.location("config", rule.place[1], 1, "%s for %s to %s using (%s)" % (
        rule.name, rule.command, ", ".join(rule.roles), rule.condition or "true"), 1)


def describe(rule):
    return '"%s" on %s.%s (for %s, to %s)' % (rule.name, rule.schema, rule.table, rule.command, ", ".join(rule.roles))


def run(ctx, spec):
    if policy_source(ctx) is None:
        return finding.result(CHECK_ID, "could_not_check", "No row-level security policy was read: the project has "
                                                           "no migrations and no Supabase snapshot of its policies.")
    found = risky(ctx)
    on, setting, source = anonymous_setting(ctx)
    if not found:
        note = spec["passed_note"]
        if on:
            note += " Anonymous sign-ins are on, and every policy for signed-in users checks the user or is_anonymous."
        return finding.result(CHECK_ID, "passed", note)
    if on is False and source == "config":
        return finding.result(CHECK_ID, "could_not_check", "%s every signed-in user (first: %s). The CLI's project "
                                                           "config says anonymous sign-ins are off, which is its "
                                                           "default for the local stack; the hosted project's setting "
                                                           "was not read (a Supabase snapshot or the live scan's P-02 "
                                                           "tells)." % (_count(found), describe(found[0])))
    if on is False:
        return finding.result(CHECK_ID, "passed", "Anonymous sign-ins are off. %s every signed-in user, which would "
                                                  "admit anonymous users if sign-ins were turned on (first: %s)."
                              % (_count(found), describe(found[0])))
    if on is None:
        return finding.result(CHECK_ID, "could_not_check", "%s every signed-in user (first: %s), but whether "
                                                           "anonymous sign-ins are on was not read: a Supabase "
                                                           "snapshot, the CLI's supabase/config file or the live "
                                                           "scan's P-02 tells." % (_count(found), describe(found[0])))
    made = make(ctx, spec, found, setting, live=None)
    if source == "config":       # the local stack's setting: the hosted project may differ
        made["confidence"] = "medium"
    return finding.from_findings(CHECK_ID, [made], spec["passed_note"])


def make(ctx, spec, found, setting, live=None):
    """The finding: the policies (first as the main location), then where the setting was read, then live
    evidence when P-02 read it."""
    places = [location(ctx, rule) for rule in found[:MAX_SHOWN]]
    steps = [trace.step("flaw", "%s admits every signed-in user" % describe(found[0]), places[0])]
    if setting is not None:
        steps.append(trace.step("flaw", "Anonymous sign-ins are on", setting))
    locations = places + ([setting] if setting is not None else [])
    if live is not None:
        locations.append(live["location"])
        steps.append(live["step"])
    steps.append(trace.step("impact", "A visitor who never gives an email signs in anonymously and passes these "
                                      "policies as if they were a real user"))
    shown = "; ".join(describe(rule) for rule in found[:3])
    rest = " and %d more" % (len(found) - 3) if len(found) > 3 else ""
    return finding.make_finding(
        spec, locations, "probe" if live is not None else "code", key="P-02 anonymous" if live is not None else
        "anonymous", trace_steps=steps,
        confidence="high", confirmed_live=live is not None,
        title=spec["title"] + (" (confirmed live)" if live is not None else ""),
        actually="Anonymous sign-ins are on, and %s every signed-in user: %s%s." % (_count(found), shown, rest))


def _count(found):
    return "%d policy admits" % len(found) if len(found) == 1 else "%d policies admit" % len(found)
