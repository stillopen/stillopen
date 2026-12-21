"""PRIV-002: a person's data left out of their export, or left behind when their account is deleted.

- missing: a table that holds rows about a person (a user id column, or a foreign key to the users table) that the data
  export never reads, in a project whose export reads at least two tables about a person. The tables are the ones the project's
  own SQL migrations leave;
- kept: such a table that account deletion does not clear: the code that deletes never names it, no SQL function deletes
  from it, and its user column has no foreign key, so the database does not clear it either;
- hidden: an export that answers a read that failed with an empty list: a catch that gives [] or None and goes on, or
  a Supabase result whose error is never looked at (supabase-js hands errors back). "Nothing held" and "could not read"
  look the same to the person who asked.

An export is code named for one person's data (exportUserData, build_account_export, /api/account/export); account
deletion is code named for it that runs on the server (deleteAccount, delete_user). Both are followed HOPS functions deep.

Not reported: a table the code names anywhere near the export or the deletion, in a comment too (left out on purpose); a
table of tokens, sessions, locks or counters; money and audit records after a deletion, which laws and disputes need; and
a failed read the export records (a list of failed sections) or passes on.
"""
import ast
import re

from lib import events, finding, handlers, jslex, migrations, trace

CHECK_ID = "PRIV-002"
HOPS = 2
_WHO = frozenset(("user", "account", "my", "me", "personal", "gdpr", "profile", "privacy"))
_NOT_PERSON = frozenset(("users", "csv", "analytics", "links", "report", "reports", "pdf", "config", "settings", "template",
                         "team", "workspace", "leads", "emails", "email", "type", "entry", "files", "url", "status", "request",
                         "button", "modal", "dialog", "section", "card", "page", "form", "service", "bank", "inbox", "payout",
                         "schema", "info", "can", "handle", "use", "on", "oauth", "credential", "media", "from", "token",
                         "access", "by", "event", "events", "job", "jobs", "history", "list"))
_DELETES = frozenset(("delete", "erase", "purge", "close"))
_EXPORT_PATH = re.compile(r"(?:^|/)(?:(?:user|account|me|profile|privacy|gdpr)/(?:data[-_])?export(?:[-_]data)?|(?:data[-_]export|"
                          r"export[-_](?:my[-_])?data|gdpr[-_]export|takeout))(?:/|$)", re.I)
_DELETE_PATH = re.compile(r"(?:^|/)(?:(?:user|account|me)/delete(?:[-_]account)?|delete[-_](?:my[-_])?account)(?:/|$)", re.I)
# A delete of the users table, a SQL function named for it, or the auth provider's own call.
_DELETES_USER = re.compile(
    r"admin\s*\.\s*(?:deleteUser|delete_user)|\buser\s*\.\s*delete\s*\(|delete\s+from\s+\W*(?:\w+\W+)?(?:users?|profiles)\b|"
    r"\bdelete\(\s*(?:schema\.)?(?:users?|profiles)\b|"
    r"(?:from_?|table)\(\s*[\"'`](?:users?|profiles)[\"'`]\s*\)\s*\.\s*delete\(|rpc\(\s*[\"'`]delete_\w*(?:user|account)", re.I)
_READS_USER = re.compile(r"(?:from_?|table)\(\s*[\"'`](?:users?|profiles)[\"'`]|\buser\s*\.\s*find|"
                         r"from\s+[\"`]?(?:users?|profiles)\b", re.I)
_BODY = re.compile(r"\$(\w*)\$(.*?)\$\1\$", re.S)
_ACCOUNT_PATH = re.compile(r"(?:^|/)(?:user|account|me)(?:/(?:data|data-export))?/?$", re.I)
_USERS = frozenset(("users", "user", "profiles", "profile", "accounts", "account"))
_USER_COLUMN = frozenset(("userid", "profileid"))
_PASSING = frozenset(("token", "tokens", "session", "sessions", "otp", "nonce", "nonces", "secret", "secrets", "cache", "queue",
                      "lock", "locks", "verification", "reset", "rate", "limit", "limits", "idempotency", "job", "jobs", "lease",
                      "leases", "counter", "counters", "throttle", "state", "states", "challenge", "code", "codes", "role",
                      "roles"))
_KEPT_BY_LAW = frozenset(("invoice", "invoices", "payment", "payments", "transaction", "transactions", "order", "orders", "billing",
                          "subscription", "subscriptions", "purchase", "purchases", "ledger", "audit", "log", "logs", "consent",
                          "consents", "deletion", "deletions", "refund", "refunds", "payout", "payouts", "ban", "bans", "abuse"))
_RECORDS = frozenset(("failed", "failure", "failures", "errors", "warnings", "partial", "incomplete", "missing", "unavailable"))
_REFERENCES = re.compile(r"references\s+%s(?:\s*\([^)]*\))?([^,]*)" % migrations.QUALIFIED, re.I)
_FOREIGN = re.compile(r"foreign\s+key\s*\(\s*(%s)\s*\)\s*references\s+%s(?:\s*\([^)]*\))?([^,;]*)"
                      % (migrations.NAME, migrations.QUALIFIED), re.I)
_CREATE = re.compile(r"\s*create\s+table\s+(?:if\s+not\s+exists\s+)?%s\s*\(" % migrations.QUALIFIED, re.I)
_ALTER = re.compile(r"\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?%s\s" % migrations.QUALIFIED, re.I)
_ADDED = re.compile(r"add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?(%s)\s+[^,;]*?references\s+%s(?:\s*\([^)]*\))?([^,;]*)"
                    % (migrations.NAME, migrations.QUALIFIED), re.I)
_RENAMED = re.compile(r"rename\s+to\s+(%s)" % migrations.NAME, re.I)
_SHOWN = 6
_PLAIN = {
    "kept": dict(
        headline="Deleting an account leaves some of the person's data behind",
        risk="When someone deletes their account, your app keeps rows about them in tables the deletion never touches, so "
             "you still hold data you told them was gone.",
        should="Deleting an account clears every table that holds the person's data, or says which records are kept and why.",
        fix_prompt="Fix {check_id}: the account deletion in {path} line {line} leaves rows in the tables named in the finding. "
                   "Add a foreign key to the users table with on delete cascade, or delete the rows in the same transaction. "
                   "If a table is kept on purpose, say so in a comment there and in the privacy policy."),
    "hidden": dict(
        headline="A failed read in a data export looks like having no data",
        risk="When part of a person's data cannot be read, your export gives them an empty list and calls itself complete, "
             "so they are told you hold nothing.",
        should="An export names the sections it could not read, and is not recorded as complete.",
        fix_prompt="Fix {check_id}: in {path} line {line}, stop turning a failed read into an empty list. Check the error of "
                   "every query, list the sections that failed in the export, and answer with an error or a partial status."),
}


def run(ctx, spec):
    findings, held = [], None
    for kind, chosen in (("export", _exports(ctx)), ("delete", _deletions(ctx))):
        for name, rel, language, body in chosen:
            reached = _reached(ctx, rel, language, body)
            if kind == "export":
                findings += _hidden(ctx, spec, name, reached)
            held = held if held is not None else _tables(ctx)
            findings += _left_out(ctx, spec, kind, rel, language, body, reached, held)
    unique = {}
    for item in findings:
        unique.setdefault(item["id"], item)
    if not unique:
        missed = events.unparsed(ctx, r"(?i)export_\w*data|delete_account|delete_user")
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, list(unique.values()), spec["passed_note"])


# Which code exports or deletes

def _exports(ctx):
    return _chosen(ctx, lambda words: "export" in words and words & (_WHO | {"data"}), _EXPORT_PATH, ("GET", "POST"))


def _deletions(ctx):
    return _chosen(ctx, lambda words: words & _DELETES and words & {"user", "account"}, _DELETE_PATH, ("POST", "DELETE"))


def _chosen(ctx, named, path, methods):
    found, seen = [], set()
    for name, places in events.definitions(ctx).items():
        words = events.words(name)
        if named(set(words)) and not set(words) & _NOT_PERSON and len(words) <= 5:
            for rel, language, body in places:
                if not _browser(ctx, rel):
                    found.append((name, rel, language, body))
    for handler in handlers.handlers(ctx):
        if handler.path and (path.search(handler.path) and handler.method in methods + (None, "ANY", "ALL")
                             or path is _DELETE_PATH and handler.method == "DELETE" and _ACCOUNT_PATH.search(handler.path)):
            found.append((handler.path, handler.source, handler.language, handler.body))
    out = []
    for name, rel, language, body in found:
        mark = (rel, id(body) if language == "py" else tuple(body))
        if mark not in seen:
            seen.add(mark)
            out.append((name, rel, language, body))
    return out


def _browser(ctx, rel):
    return rel.endswith((".tsx", ".jsx")) or rel.endswith((".ts", ".js")) and jslex.has_directive(ctx.tokens(rel), "use client") \
        or bool(re.search(r"(?:^|/)(?:scripts?|frontend|mobile|hooks|client|seeds?|migrations)/", rel))


def _reached(ctx, rel, language, body):
    """[(file, language, body)] of the code and what it calls, HOPS functions deep, itself first."""
    found, layer, seen = [(rel, language, body)], [(rel, language, body)], {(rel, id(body) if language == "py" else tuple(body))}
    for _hop in range(HOPS):
        following = []
        for where, _language, inside in layer:
            for _name, bodies in events.reached(ctx, where, inside):
                for item in bodies:
                    mark = (item[0], id(item[2]) if item[1] == "py" else tuple(item[2]))
                    if mark not in seen and len(bodies) <= 3:
                        seen.add(mark)
                        following.append(item)
        found += following
        layer = following
    return found


# Tables

def _tables(ctx):
    """{plain name: (name, file, line, has a foreign key to the users)} for each table with rows about a person."""
    keys = _foreign_keys(ctx)
    found = {}
    state = migrations.read(ctx)
    for (_schema, name), table in state.tables.items():
        words = set(events.words(name))
        if _schema not in ("public", None, "") or words & _PASSING or _plain(name) in {_plain(item) for item in _USERS}:
            continue
        linked = any(target.lower() in _USERS for target in keys.get(name, {}).values())
        columns = [column for column in table.columns if _plain(column) in _USER_COLUMN]
        if columns or linked:
            found[_plain(name)] = (name, table.file, table.line, linked)
    return found


def _foreign_keys(ctx):
    """{table: {column: the table it refers to}}, as the migrations leave them."""
    found = {}
    for rel in migrations.files(ctx):
        blank = migrations.blank_sql(migrations._text(ctx, rel))
        for start, end in migrations.statements(blank):
            text = blank[start:end]
            made = _CREATE.match(text)
            if made:
                keys = found.setdefault(migrations.ident(made.group(2)), {})
                for part in migrations.split_top(text[made.end():text.rfind(")")]):
                    foreign, own = _FOREIGN.search(part), _REFERENCES.search(part)
                    column = re.match(r"\s*(%s)" % migrations.NAME, part)
                    if foreign:
                        keys[migrations.ident(foreign.group(1))] = migrations.ident(foreign.group(3))
                    elif own and column:
                        keys[migrations.ident(column.group(1))] = migrations.ident(own.group(2))
                continue
            changed = _ALTER.match(text)
            if changed:
                table = migrations.ident(changed.group(2))
                keys = found.setdefault(table, {})
                for item in _FOREIGN.finditer(text):
                    keys[migrations.ident(item.group(1))] = migrations.ident(item.group(3))
                for item in _ADDED.finditer(text):
                    if item.group(1).lower() != "constraint":
                        keys[migrations.ident(item.group(1))] = migrations.ident(item.group(3))
                renamed = _RENAMED.search(text)
                if renamed:
                    found[migrations.ident(renamed.group(1))] = found.pop(table)
    return found


def _plain(name):
    """A name without case, separators and plural: poll_activities and PollActivity are the same."""
    plain = re.sub(r"[^a-z0-9]", "", name.lower())
    return plain[:-3] + "y" if plain.endswith("ies") else plain.rstrip("s")


def _named(text):
    """The plain names of every word of a text, for a table to be looked up in: userFiles, user_files, "UserFile"."""
    return {_plain(word) for word in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text)}


def _left_out(ctx, spec, kind, rel, language, body, reached, held):
    if not held:
        return []
    texts = [_source(ctx, where, language_, span) for where, language_, span in reached]
    inside = {word for text in texts for word in _named(text)}
    near = set()
    for where in {item[0] for item in reached}:
        near |= _named(ctx.read(where))
    read = [plain for plain in held if plain in inside]
    if kind == "export" and len(read) + any(_READS_USER.search(text) for text in texts) < 2:
        return []           # an export of one list, not of all that is held
    if kind == "delete" and not _DELETES_USER.search("\n".join(texts)):
        return []
    left = []
    for plain, (name, _rel, _line, linked) in held.items():
        if plain in near or kind == "delete" and (linked or set(events.words(name)) & _KEPT_BY_LAW or _cleared_in_sql(ctx, name)):
            continue
        left.append(name)
    if not left:
        return []
    left.sort()
    line = body.lineno if language == "py" else ctx.tokens(rel)[max(0, body[0] - 1)].line
    here = ctx.location(rel, line)
    shown = ", ".join(left[:_SHOWN]) + (" and %d more" % (len(left) - _SHOWN) if len(left) > _SHOWN else "")
    first = held[_plain(left[0])]
    if kind == "export":
        steps = [trace.step("entry", "The export reads part of what the app holds about a person", here),
                 trace.step("missing", "It never reads %s" % shown, ctx.location(first[1], first[2])),
                 trace.step("impact", "The person is given part of their data as if it were all of it")]
        return [finding.make_finding(spec, [here, ctx.location(first[1], first[2])], "code", key="missing", trace_steps=steps,
                                     actually="The data export in %s leaves out %s." % (rel, shown))]
    steps = [trace.step("entry", "The account is deleted here", here),
             trace.step("missing", "Nothing clears %s, and no foreign key does" % shown, ctx.location(first[1], first[2])),
             trace.step("impact", "Rows about the person stay after they were told their account is gone")]
    return [finding.make_finding(spec, [here, ctx.location(first[1], first[2])], "code", key="kept", trace_steps=steps,
                                 actually="Deleting an account in %s leaves rows in %s." % (rel, shown), **_PLAIN["kept"])]


def _cleared_in_sql(ctx, name):
    """True when SQL deletes from the table, or a block of code names it beside a foreign key it adds or a delete it runs
    (a loop over a list of tables)."""
    pattern = r"delete\s+from\s+(?:only\s+)?(?:\"?\w+\"?\s*\.\s*)?\"?%s\"?\b" % re.escape(name)
    for rel in migrations.files(ctx):
        text = migrations._text(ctx, rel)
        if name in text and (re.search(pattern, text, re.I) or any(
                re.search(r"\b%s\b" % re.escape(name), body) and re.search(r"cascade|foreign\s+key|delete\s+from", body, re.I)
                for _tag, body in _BODY.findall(text))):
            return True
    return False


def _source(ctx, rel, language, body):
    lines = ctx.read(rel).splitlines()
    if language == "py":
        return "\n".join(lines[body.lineno - 1:body.end_lineno])
    tokens = ctx.tokens(rel)
    last = tokens[min(body[1], len(tokens) - 1)].line
    return "\n".join(lines[tokens[max(0, min(body[0], len(tokens) - 1))].line - 1:last])


# Failed reads that look like nothing

def _hidden(ctx, spec, name, reached):
    for rel, language, body in reached:
        if rel != reached[0][0]:
            continue            # a helper of its own file only: elsewhere it is how the user is looked up, and the like
        places = _py_hidden(ctx, rel, body) if language == "py" else _js_hidden(ctx, rel, body)
        for line, what in places:
            here = ctx.location(rel, line)
            steps = [trace.step("entry", "A section of the export could not be read"),
                     trace.step("flaw", what, here),
                     trace.step("impact", "The person is told there is nothing, and nobody learns that a read failed")]
            return [finding.make_finding(spec, [ctx.location(rel, at) for at, _what in places[:_SHOWN]], "code", key="hidden",
                                         trace_steps=steps, actually="The data export in %s gives an empty section when a read "
                                                                     "fails%s." % (rel, " (%d places)" % len(places)
                                                                                   if len(places) > 1 else ""), **_PLAIN["hidden"])]
    return []


def _js_hidden(ctx, rel, body):
    tokens = ctx.tokens(rel)
    match = events.pairs(tokens)
    a, b = body[0], min(body[1], len(tokens))
    if any(tokens[k].kind == "name" and set(events.words(tokens[k].value)) & _RECORDS for k in range(a, b)):
        return []
    found = []
    for k in range(a, b - 2):
        token = tokens[k]
        if token.kind != "name":
            continue
        if token.value == "catch":
            opener = k + 1
            if jslex.is_punct(tokens[k - 1], "."):              # .catch(() => [])
                span = (opener + 1, match.get(opener, opener))
            else:
                opener = match.get(opener, opener) + 1 if jslex.is_punct(tokens[opener], "(") else opener
                span = (opener + 1, match.get(opener, opener))
            inside = tokens[span[0]:span[1]]
            if any(item.kind == "name" and item.value in ("throw", "status", "reject") for item in inside):
                continue
            if any(jslex.is_punct(one, "[") and jslex.is_punct(two, "]") for one, two in zip(inside, inside[1:])) \
                    or any(item.value == "null" for item in inside):
                found.append((token.line, "The error is dropped, and an empty value takes the section's place"))
        elif token.value in ("const", "let") and jslex.is_punct(tokens[k + 1], "{") and k + 1 in match:
            close = match[k + 1]
            keys = [key for key, _local in jslex.destructured(tokens, k + 1)]
            if "data" not in keys or "error" in keys or not jslex.is_punct(tokens[close + 1], "="):
                continue
            end = events.statement_end(tokens, match, close + 2)
            names = [tokens[j].value for j in range(close + 2, min(end, close + 60)) if tokens[j].kind == "name"]
            start = close + 3 if tokens[close + 2].value == "await" else close + 2
            if "from" in names and "select" in names and "throwOnError" not in names and not jslex.is_punct(tokens[start + 1], "("):
                found.append((token.line, "The query's error is not looked at, so a failed read gives no rows"))
    return found


def _py_hidden(ctx, rel, body):
    names = {getattr(node, "id", None) or getattr(node, "attr", None) or getattr(node, "arg", None) for node in ast.walk(body)}
    texts = {node.value for node in ast.walk(body) if isinstance(node, ast.Constant) and isinstance(node.value, str)
             and len(node.value) < 40}
    if any(isinstance(name, str) and set(events.words(name)) & _RECORDS for name in names | texts):
        return []
    found = []
    for node in ast.walk(body):
        if isinstance(node, ast.ExceptHandler) and not any(isinstance(part, ast.Raise) for part in ast.walk(node)):
            for part in ast.walk(node):
                value = part.value if isinstance(part, (ast.Assign, ast.Return)) else None
                if isinstance(value, (ast.List, ast.Tuple)) and not value.elts or isinstance(value, ast.Dict) and not value.keys \
                        or isinstance(value, ast.Constant) and value.value is None and isinstance(part, ast.Assign):
                    found.append((node.lineno, "The error is dropped, and an empty value takes the section's place"))
                    break
    return found
