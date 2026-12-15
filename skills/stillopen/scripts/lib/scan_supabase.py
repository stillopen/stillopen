"""The live scan's Supabase probes: what the project's public endpoints allow, asked with the
key the site hands to every browser.

The project is a target of its own (`probe.py scan --supabase-url https://<ref>.supabase.co`,
whose host --confirm must repeat). The key is STILLOPEN_SUPABASE_KEY from the environment, or else
the one the site's own scripts hold for that project, which P-04 reads in the same scan
(bundle_keys) by its shape: a build inlines the key as a plain string, often kilobytes from the
project's URL, in a call whose name the minifier changed. Only a public key is sent: the publishable key
(sb_publishable_...) or the legacy anon key (a JWT whose role is anon). A secret key is refused
before anything is sent, since these probes ask what an outsider can do. The key is sent in the
apikey header, is never recorded or written, and requests name it "with the site's public key".

- P-02, the auth settings: one GET of /auth/v1/settings. AUTH-009 fails when sign-up is open
  and email (or phone) accounts work unconfirmed (mailer_autoconfirm, phone_autoconfirm);
  AUTH-010 reads external.anonymous_users and, when anonymous sign-ins are on, reports the
  policies the code shows admitting every signed-in user (checks.auth_010), confirmed live.
  The endpoint does not show captcha (AUTH-007 stays a check of the provider snapshot).
- P-03, the tables anyone can read: the migrations' tables in the public schema, then the
  names the code passes to .from() or .table() (not storage buckets), up to MAX_TABLES, each
  asked once with HEAD /rest/v1/<table>?select=*&limit=0 and Prefer: count=exact. No row is
  ever returned; Content-Range gives the count. Rows that a table the migrations leave open
  (row-level security off, or an always-true policy for anon or public) shows are a DB-001
  finding, confirmed live, at the line DB-001 reports, so it folds into the code finding.
  Rows anyone can read under a policy that allows it, or in a table only the code names, are
  listed in the note for a person to judge (a product list is meant to be public). P-03 passes
  only when every table it asked was refused, not exposed, or showed rows a policy in the
  migrations allows: zero rows prove nothing (an empty table and one row-level security hides
  answer the same), and they, rows in a table only the code names, other answers and a stopped
  run leave DB-001 to the code check (could not check). The API's
  table list is not asked: since April 2026 it answers only secret keys. No function is
  called, since a GET on /rest/v1/rpc runs it.
"""
import base64
import json
import re
from urllib.parse import quote

from checks import auth_009, auth_010, db_001
from lib import finding, migrations, probing, trace

PHRASE = "with the site's public key"
MAX_TABLES = 40
_FROM = re.compile(r"""(?<!storage)\.(?:from|table)\(\s*["'`]([A-Za-z_][A-Za-z0-9_]*)["'`]\s*\)""")
_TOTAL = re.compile(r"/\s*(\d+)\s*$")
_CLIENT = re.compile(r"""["'`](https://([a-z0-9-]+)\.supabase\.co)/?["'`]\s*,\s*["'`]([A-Za-z0-9._-]{20,})["'`]""")
_PROJECT_URL = re.compile(r"https://([a-z0-9-]{1,63})\.supabase\.co(?![A-Za-z0-9.-])")
_JWT = re.compile(r"""["'`](eyJ[A-Za-z0-9_-]{1,2048}\.eyJ[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{0,1024})["'`]""")
_PUBLISHABLE = re.compile(r"""["'`](sb_publishable_[A-Za-z0-9_-]{8,200})["'`]""")
_REF = re.compile(r"^[a-z0-9-]{1,63}$")
_SHOWN = ("disable_signup", "mailer_autoconfirm", "phone_autoconfirm")


def _claims(key):
    """A JWT's payload as a dict, or None."""
    parts = key.split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, TypeError):
        return None
    return claims if isinstance(claims, dict) else None


def key_kind(key):
    """"publishable", "anon", "secret" (a secret or service-role key) or None (not a Supabase key)."""
    key = (key or "").strip()
    if key.startswith("sb_publishable_"):
        return "publishable"
    if key.startswith("sb_secret_"):
        return "secret"
    claims = _claims(key)
    role = claims.get("role") if claims else None
    return {"anon": "anon", "service_role": "secret"}.get(role)


def bundle_keys(text):
    """{project host: key} for each public Supabase key a script holds that is tied to its project, found by its
    shape whatever the call that takes it is named (a build inlines the key as a string, often kilobytes from the
    URL, and renames the call):
    - a JWT whose role is anon, for the project its ref claim names: one beside another project's URL, or without a
      ref (the local development key), is never used;
    - a publishable key (sb_publishable_...), for the Supabase URL nearest to it in the same script (beside it in
      a client's call first).
    A secret or service-role key is never taken."""
    found = {}
    for match in _JWT.finditer(text):
        claims = _claims(match.group(1))
        ref = claims.get("ref") if claims and claims.get("role") == "anon" else None
        if isinstance(ref, str) and _REF.match(ref):
            found.setdefault("%s.supabase.co" % ref, match.group(1))
    for _url, ref, key in _CLIENT.findall(text):
        if key_kind(key) == "publishable":
            found.setdefault("%s.supabase.co" % ref, key)
    urls = [(match.start(), match.group(1)) for match in _PROJECT_URL.finditer(text)]
    for match in _PUBLISHABLE.finditer(text):
        if urls:
            ref = min(urls, key=lambda item: abs(item[0] - match.start()))[1]
            found.setdefault("%s.supabase.co" % ref, match.group(1))
    return found


def target(scan):
    """(client, account, None), or (None, None, why the Supabase probes cannot run)."""
    if scan.supabase is None:
        return None, None, "no Supabase project was given (--supabase-url)"
    key = scan.supabase_key or scan.bundle_keys.get(scan.supabase.host)
    if not key:
        return None, None, ("no public key: set STILLOPEN_SUPABASE_KEY, or include P-04, which reads the key the site's "
                            "scripts use")
    if key_kind(key) not in ("publishable", "anon"):
        return None, None, "the key is not a public Supabase key"
    return scan.supabase, probing.Account("public key", {"apikey": key}, phrase=PHRASE), None


def _not_run(check_ids, probe, why):
    return [finding.result(check_id, "could_not_check", "%s was not run: %s." % (probe, why)) for check_id in check_ids]


def plan_p02(scan):
    if scan.supabase is None:
        return 0, ["not run: no --supabase-url"]
    return 1, ["the public auth settings of %s" % scan.supabase.host]


def p02(scan):
    """P-02: the project's public auth settings."""
    client, account, why = target(scan)
    if client is None:
        return _not_run(("AUTH-009", "AUTH-010"), "P-02", why)
    try:
        answer = client.fetch("GET", "/auth/v1/settings", account=account, check_id="AUTH-009")
    except probing.ProbeStop as stop:
        return _not_run(("AUTH-009", "AUTH-010"), "P-02", "it stopped: %s" % stop)
    body = answer.json()
    if not 200 <= answer.status < 300 or not isinstance(body, dict):
        return _not_run(("AUTH-009", "AUTH-010"), "P-02", "the auth settings answered %d" % answer.status)
    external = body.get("external") if isinstance(body.get("external"), dict) else {}
    shown = ["%s: %s" % (name, json.dumps(body.get(name))) for name in _SHOWN] + [
        "external.%s: %s" % (name, json.dumps(external.get(name))) for name in ("email", "phone", "anonymous_users")]
    live = finding.location("http", "GET /auth/v1/settings %s" % PHRASE, 2,
                            "HTTP %d\n%s" % (answer.status, "\n".join(shown)), 1)
    return [_auth009(scan, body, external, live, answer), _auth010(scan, external, live, answer)]


def _auth009(scan, body, external, live, answer):
    open_ = body.get("disable_signup") is not True
    channels = auth_009.unconfirmed(open_, external.get("email") is True, body.get("mailer_autoconfirm"),
                                    external.get("phone") is True, body.get("phone_autoconfirm"))
    if not channels:
        return finding.result("AUTH-009", "passed", "P-02: sign-up is closed." if not open_ else
                              "P-02: the project confirms new accounts before they work.")
    step = trace.step("request", "Asked %s, the auth settings say sign-up is open and %s" % (
        PHRASE, " and ".join("%s confirmation is off" % name for name in channels)), live, verdict="unsafe",
        event=answer.event)
    return finding.result("AUTH-009", "failed", "", [auth_009.make(scan.spec("AUTH-009"), channels, None,
                                                                   live={"location": live, "step": step})])


def _auth010(scan, external, live, answer):
    if external.get("anonymous_users") is not True:
        return finding.result("AUTH-010", "passed", "P-02: anonymous sign-ins are off.")
    if auth_010.policy_source(scan.ctx) is None:
        return finding.result("AUTH-010", "could_not_check", "P-02: anonymous sign-ins are on, but no row-level "
                                                             "security policy was read (no migrations, and no "
                                                             "Supabase snapshot of the policies: give --snapshots).")
    found = auth_010.risky(scan.ctx)
    if not found:
        return finding.result("AUTH-010", "passed", "P-02: anonymous sign-ins are on, and no policy in the code "
                                                    "admits every signed-in user.")
    step = trace.step("request", "Asked %s, the auth settings say anonymous sign-ins are on" % PHRASE, live,
                      verdict="unsafe", event=answer.event)
    made = auth_010.make(scan.ctx, scan.spec("AUTH-010"), found, None, live={"location": live, "step": step})
    return finding.result("AUTH-010", "failed", "", [made])


def tables(ctx):
    """[(name, migrations Table or None)]: the public schema's tables in the migrations, in the order they were
    made, then the other names the code reads, up to MAX_TABLES."""
    found = []
    if migrations.files(ctx):
        made = sorted(migrations.read(ctx).tables.items(), key=lambda item: (item[1].file, item[1].line))
        found = [(name, table) for (schema, name), table in made if schema == "public"]
    known = {name for name, _table in found}
    for rel in sorted(ctx.js_files() + ctx.py_files()):
        for name in _FROM.findall(ctx.read(rel)):
            if name not in known:
                known.add(name)
                found.append((name, None))
    return found[:MAX_TABLES]


def left_open(ctx, name):
    """(file, line, why) when the final state the migrations leave has public.<name> readable by everyone, as DB-001
    judges it, or None: row-level security off while anon may select from it, or an always-true policy that opens
    reading to anon (db_001.open_commands)."""
    if not migrations.files(ctx):
        return None
    state = migrations.read(ctx)
    table = state.tables.get(("public", name))
    if table is None:
        return None
    if not table.rls:
        if "select" not in table.allowed("anon"):
            return None
        return table.file, table.line, "its row-level security is off"
    for policy in state.policies:
        if (policy.schema, policy.table) == ("public", name) and "select" in db_001.open_commands(state, policy) \
                and not db_001.deliberately_public(ctx, state, policy):     # a catalogue DB-001 leaves out
            return policy.file, policy.line, "a policy lets everyone read it"
    return None


def plan_p03(scan):
    if scan.supabase is None:
        return 0, ["not run: no --supabase-url"]
    count = len(tables(scan.ctx))
    return count, ["row counts only, of %d table%s at %s" % (count, "" if count == 1 else "s", scan.supabase.host)]


def p03(scan):
    """P-03: which tables anyone can read with the key every browser gets."""
    client, account, why = target(scan)
    if client is None:
        return _not_run(("DB-001",), "P-03", why)
    listed = tables(scan.ctx)
    if not listed:
        return [finding.result("DB-001", "could_not_check", "P-03 found no table in the migrations or the code to ask "
                                                            "about.")]
    seen = {"open": [], "allowed": [], "unknown": [], "zero": [], "refused": [], "missing": [], "other": []}
    findings, stopped = [], None
    try:
        for name, table in listed:
            # A table's name is one path segment, whatever the migrations call it: "rpc/purge" must never become the
            # RPC route, which runs a database function.
            answer = client.fetch("HEAD", "/rest/v1/%s?select=*&limit=0" % quote(name, safe=""), account=account,
                                  headers={"Prefer": "count=exact"}, check_id="DB-001")
            total = _TOTAL.search(answer.headers.get("content-range", ""))
            if 200 <= answer.status < 300 and total:
                rows = int(total.group(1))
                if rows == 0:
                    seen["zero"].append(name)
                    continue
                opened = left_open(scan.ctx, name)
                if opened:
                    seen["open"].append(name)
                    findings.append(_p03_finding(scan, name, rows, opened, answer))
                else:
                    counted = "%s (%d row%s)" % (name, rows, "" if rows == 1 else "s")
                    seen["allowed" if table is not None else "unknown"].append(counted)
            elif answer.status in (401, 403):
                seen["refused"].append(name)
            elif answer.status == 404:
                seen["missing"].append(name)
            else:
                seen["other"].append("%s (%d)" % (name, answer.status))
    except probing.ProbeStop as stop:
        stopped = stop
    note = _p03_note(seen, stopped)
    if findings:
        return [finding.result("DB-001", "failed", note, findings)]
    # A pass needs evidence for every table asked: refused, not exposed, or rows a policy in the migrations
    # allows. Zero rows, rows in a table only the code names, other answers and a stopped run prove nothing.
    if stopped is not None or seen["zero"] or seen["unknown"] or seen["other"]:
        return [finding.result("DB-001", "could_not_check", note)]
    return [finding.result("DB-001", "passed", note)]


def _p03_finding(scan, name, rows, opened, answer):
    rel, line, why = opened
    code = scan.ctx.location(rel, line)
    live = finding.location("http", "HEAD /rest/v1/%s %s" % (name, PHRASE), 2,
                            "HTTP %d\nContent-Range: %s" % (answer.status, answer.headers.get("content-range", "")), 1)
    steps = [trace.step("flaw", "The migrations leave public.%s readable by everyone: %s" % (name, why), code),
             trace.step("request", "Asked %s, the API counted %d row%s anyone can read" % (
                 PHRASE, rows, "" if rows == 1 else "s"), live, verdict="unsafe", event=answer.event),
             trace.step("impact", "Anyone who opens the site can copy the key from its scripts and download the table")]
    return finding.make_finding(
        scan.spec("DB-001"), [code, live], "probe", key="P-03 " + name, trace_steps=steps, confidence="high",
        confirmed_live=True, title="Anyone can read the %s table with the site's public key (confirmed live)" % name,
        actually="With the key every browser gets, the API counts %d row%s of public.%s, where %s." % (
            rows, "" if rows == 1 else "s", name, why))


def _p03_note(seen, stopped):
    parts = []
    if seen["open"]:
        parts.append("readable by anyone and left open by the migrations: %s" % ", ".join(seen["open"]))
    if seen["allowed"]:
        parts.append("readable by anyone under a policy that allows it: %s (check these are meant to be public)"
                     % ", ".join(seen["allowed"]))
    if seen["unknown"]:
        parts.append("readable by anyone, though no migration says whether that is meant: %s"
                     % ", ".join(seen["unknown"]))
    if seen["zero"]:
        parts.append("no rows shown: %s (empty, or row-level security hides them; zero proves nothing)"
                     % ", ".join(seen["zero"]))
    if seen["refused"]:
        parts.append("refused: %s" % ", ".join(seen["refused"]))
    if seen["missing"]:
        parts.append("not exposed: %s" % ", ".join(seen["missing"]))
    if seen["other"]:
        parts.append("other answers: %s" % ", ".join(seen["other"]))
    asked = sum(len(names) for names in seen.values())
    text = "P-03 asked %d table%s %s" % (asked, "" if asked == 1 else "s", PHRASE)
    if parts:
        text += ". " + "; ".join(parts)
    text += "."
    if stopped is not None:
        text += (" It stopped early: %s. An exact count of a large table can run past the database's statement "
                 "timeout." % stopped)
    return text
