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

A function signed-in users are meant to call is not reported (meant_for_signed_in): anon cannot run it, a statement
naming it grants EXECUTE to authenticated, and its body compares who calls with something (checks_caller), in its own
code or in a function of the project it calls. Testing auth.uid() for null says only that someone signed in, so it is
no such comparison, and neither is writing the id into a row.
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
    reported, meant = set(), set()
    state = migrations.read(ctx)
    known = {}
    for key, overloads in sorted(state.definitions.items()):
        if key[0] != "public":
            continue
        for function in overloads.values():         # each overload holds its own privileges
            callers = function.callers()
            if not function.definer or function.returns in _NOT_CALLABLE or not callers:
                continue
            if meant_for_signed_in(state, function, known):
                meant.add(key)
                continue
            reported.add(key)
            findings.append(_code_finding(ctx, spec, key, function, callers, policy_helper(state, key, function)))
            break
    unknown = None
    snapshot = ctx.snapshot("supabase")
    items = snapshot.get("items") if isinstance(snapshot, dict) and isinstance(snapshot.get("items"), dict) else {}
    database = items.get("database")
    if isinstance(database, dict) and isinstance(database.get("functions"), list):
        findings.extend(_live(spec, database["functions"], reported, meant))
    elif snapshot is not None:
        unknown = "The Supabase snapshot does not record the live database functions."
    elif not migrations.files(ctx):
        unknown = "No usable SQL migrations and no Supabase snapshot were found, so the database functions were not read."
    if not findings and unknown:
        return finding.result(CHECK_ID, "could_not_check", unknown)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def meant_for_signed_in(state, function, known=None):
    """True for a definer function granted to signed-in users on purpose: anon cannot run it, a statement naming it
    grants EXECUTE to authenticated, and it compares who calls with something (checks_caller)."""
    return function.callers() == ["authenticated"] and "authenticated" in function.granted \
        and checks_caller(state, function, known)


def checks_caller(state, function, known=None):
    """True when the body of a database function (a migrations.Function) compares who calls with something, or a
    function of the project it calls does: auth.uid() or auth.jwt() (a claim of it, a cast, (select auth.uid()), or a
    variable that holds one) on one side of =, <>, !=, IS [NOT] DISTINCT FROM or IN, or in an IN (...) list. Testing
    it for null, writing it into a row (set owner = auth.uid()) or handing it to another function is none. A body in
    another language than SQL or PL/pgSQL is not read. known keeps the answers for the functions it reads on the way,
    by name, so a helper many functions call is read once."""
    return _function_checks(state, function, {} if known is None else known, ())[0]


def _function_checks(state, function, known, reading):
    """(checks, settled): checks_caller's answer, and whether it holds wherever the function is read from (no function
    being read on the way there was met again)."""
    body = routedata._function_source(function.body)
    language = routedata._language(function.body)
    if body is None or language not in ("sql", "plpgsql"):
        return False, True
    tokens = routedata._sql_tokens(migrations.blank_sql(body))
    if _compares_caller(tokens, language == "plpgsql"):
        return True, True
    reading = reading + ((function.schema, function.name),)
    settled = True
    for key in _project_calls(state, tokens):
        if key in known:
            if known[key]:
                return True, True
            continue
        if key in reading:
            settled = False
            continue
        answers = [_function_checks(state, other, known, reading) for other in state.definitions[key].values()]
        found = all(answer[0] for answer in answers)       # whichever overload it calls, as it cannot be told here
        if found or all(answer[0] or answer[1] for answer in answers):
            known[key] = found
        else:
            settled = False
        if found:
            return True, True
    return False, settled


def _project_calls(state, tokens):
    """The keys of the functions of the project (defined in the migrations) a body's tokens call, in order."""
    out = []
    for j, token in enumerate(tokens):
        if token != ("mark", "(") or j == 0 or tokens[j - 1][0] not in ("word", "name"):
            continue
        k = j - 1
        while k >= 2 and tokens[k - 1] == ("mark", ".") and tokens[k - 2][0] in ("word", "name"):
            k -= 2
        if k > 0 and tokens[k - 1] in (("mark", "::"), ("word", "as")):
            continue            # a type with a size, or an alias's columns
        parts = [text for _kind, text in tokens[k:j] if text != "."]
        key = migrations.qualified(parts[-2] if len(parts) > 1 else None, parts[-1])
        if key in state.definitions and key not in out:
            out.append(key)
    return out


_STATEMENT_STARTS = frozenset(("begin", "then", "else", "loop", "declare"))
# The words that open a clause: the nearest one before `x = auth.uid()` says whether it compares (where, and, on)
# or assigns (set).
_CLAUSE_WORDS = frozenset(("set", "where", "and", "or", "not", "on", "when", "having", "if", "elsif", "while", "then",
                           "else", "select", "returning", "values", "case", "using", "check", "by", "return",
                           "exists", "join", "from"))
# The words a PL/pgSQL statement may begin with that make it no assignment.
_STATEMENT_HEADS = frozenset(("select", "update", "insert", "delete", "with", "return", "if", "elsif", "perform",
                              "raise", "case", "when", "while", "for", "foreach", "exit", "continue", "call",
                              "execute", "open", "fetch", "close", "get", "assert", "merge", "values", "not"))


def _compares_caller(tokens, plpgsql):
    """True when tokens compare the caller's id with something (checks_caller). A variable assigned from the id
    (v := auth.uid(), v uuid = auth.uid(), select auth.uid() into v) is the id too."""
    names = set()
    while True:
        spans = _caller_spans(tokens, names)
        found = set()
        for start, end in spans:
            if _compared(tokens, start, end, plpgsql):
                return True
            target = _assigned_to(tokens, start, end, plpgsql)
            if target and target not in names:
                found.add(target)
        if not found:
            return False
        names |= found


def _caller_spans(tokens, names):
    """[(start, end)] of each mention of the caller's id in tokens: auth.uid() or auth.jwt(), or a name of names,
    widened over (select ...) or (...) around it, casts and JSON claims after it (auth.jwt() ->> 'sub')."""
    out = []
    for j, (kind, text) in enumerate(tokens):
        if kind not in ("word", "name"):
            continue
        if text.lower() == "auth" and [t[1].lower() for t in tokens[j + 1:j + 5]] in (
                [".", "uid", "(", ")"], [".", "jwt", "(", ")"]):
            start, end = j, j + 5
        elif kind == "word" and text in names and (j == 0 or tokens[j - 1] != ("mark", ".")) \
                and tokens[j + 1:j + 2] not in ([("mark", "(")], [("mark", ".")]):
            start, end = j, j + 1
        else:
            continue
        while True:
            if tokens[end:end + 1] == [("mark", "::")] and end + 1 < len(tokens) and tokens[end + 1][0] == "word":
                end += 2
                while tokens[end:end + 2] == [("mark", "["), ("mark", "]")]:
                    end += 2
            elif tokens[end:end + 1] in ([("mark", "-")], [("mark", "#")]) \
                    and tokens[end + 1:end + 2] in ([("mark", ">")], [("mark", ">>")]):
                end += 2
                if tokens[end:end + 1] == [("mark", "'")]:
                    close = next((m for m in range(end + 1, len(tokens)) if tokens[m] == ("mark", "'")), end)
                    end = close + 1
                elif end < len(tokens):
                    end += 1
            elif start >= 2 and tokens[start - 1] == ("word", "select") and tokens[start - 2] == ("mark", "(") \
                    and tokens[end:end + 1] == [("mark", ")")]:
                start, end = start - 2, end + 1
            elif start >= 1 and tokens[start - 1] == ("mark", "(") and tokens[end:end + 1] == [("mark", ")")] \
                    and (start == 1 or tokens[start - 2][0] == "mark"
                         or tokens[start - 2][1] in _CLAUSE_WORDS or tokens[start - 2] == ("word", "in")):
                start, end = start - 1, end + 1
            else:
                break
        out.append((start, end))
    return out


def _compared(tokens, start, end, plpgsql):
    """True when the mention at tokens[start:end] is one side of a comparison, or an item of an IN (...) list."""
    after = [text for _kind, text in tokens[end:end + 3]]
    if after[:1] == ["="] and after[1:2] != [">"]:
        return end - start != 1 or not (plpgsql and _plpgsql_target(tokens, end))     # v = ... assigns v
    if after[:2] in (["<", ">"], ["!", "="]) or after[:1] == ["in"] or after[:2] == ["not", "in"]:
        return True
    if after[:2] == ["is", "distinct"] or after[:3] == ["is", "not", "distinct"]:
        return True
    before = [text for _kind, text in tokens[max(0, start - 2):start]]
    if before[-2:] in (["distinct", "from"], ["<", ">"], ["!", "="]) or before[-1:] == ["in"]:
        return True
    if before[-1:] == ["="]:
        return not _set_assignment(tokens, start - 1, plpgsql)
    if before[-1:] in (["("], [","]):
        opener = _opener(tokens, start)
        return opener is not None and opener > 0 and tokens[opener - 1] in (("word", "in"),)
    return False


def _opener(tokens, at):
    """The index of the parenthesis that holds tokens[at], or None."""
    depth = 0
    for m in range(at - 1, -1, -1):
        if tokens[m] == ("mark", ")"):
            depth += 1
        elif tokens[m] == ("mark", "("):
            if depth == 0:
                return m
            depth -= 1
        elif tokens[m] == ("mark", ";") and depth == 0:
            return None
    return None


def _statement_begin(tokens, at):
    """The index of the first token of the statement holding tokens[at], at its own depth of parentheses."""
    depth = 0
    for m in range(at - 1, -1, -1):
        token = tokens[m]
        if token == ("mark", ")"):
            depth += 1
        elif token == ("mark", "("):
            if depth == 0:
                return m + 1
            depth -= 1
        elif depth == 0 and (token == ("mark", ";") or token[0] == "word" and token[1] in _STATEMENT_STARTS):
            return m + 1
    return 0


def _plpgsql_target(tokens, at):
    """The variable a PL/pgSQL assignment or declaration whose operator (=, := or DEFAULT) is at tokens[at] assigns:
    the statement's first word, when only names come before the operator (v = ..., v uuid := ...) and no word that
    makes it a query or a test. None for anything else, a named argument (f(p_user := ...)) among them."""
    begin = _statement_begin(tokens, at)
    if begin and tokens[begin - 1] == ("mark", "("):
        return None
    head = tokens[begin:at]
    if head and head[0][0] == "word" and head[0][1] not in _STATEMENT_HEADS \
            and all(kind in ("word", "name") or text in (".", "[", "]", "%") for kind, text in head):
        return head[0][1]
    return None


# The words that open a clause of a query or statement: before a comma, the nearest one says what list it is in.
_LIST_WORDS = frozenset(("set", "where", "select", "returning", "values", "using", "join", "having", "on", "by", "into"))


def _set_assignment(tokens, eq, plpgsql):
    """True when the `=` at tokens[eq] assigns: to a column in an UPDATE's SET list (its name follows SET, or a comma of
    that list, whatever the values before it hold: a CASE, an AND), or as a PL/pgSQL assignment or declaration
    (_plpgsql_target)."""
    if plpgsql and _plpgsql_target(tokens, eq):
        return True
    m = eq - 1
    if m < 0 or tokens[m][0] not in ("word", "name"):
        return False
    while m >= 2 and tokens[m - 1] == ("mark", ".") and tokens[m - 2][0] in ("word", "name"):
        m -= 2
    before = tokens[m - 1] if m else None
    if before == ("word", "set"):
        return True
    if before != ("mark", ","):
        return False
    depth, cases = 0, 0
    for m in range(m - 1, -1, -1):
        token = tokens[m]
        if token == ("mark", ")"):
            depth += 1
        elif token == ("mark", "("):
            if depth == 0:
                return False
            depth -= 1
        elif depth == 0 and token == ("mark", ";"):
            return False
        elif depth == 0 and token == ("word", "end"):
            cases += 1
        elif depth == 0 and token == ("word", "case"):
            cases = max(0, cases - 1)
        elif depth == 0 and not cases and token[0] == "word" and token[1] in _LIST_WORDS:
            return token[1] == "set"
    return False


def _assigned_to(tokens, start, end, plpgsql):
    """The PL/pgSQL variable the mention at tokens[start:end] is assigned to (v := auth.uid(), v uuid = auth.uid(),
    v uuid default auth.uid(), select auth.uid() into v), or None."""
    if not plpgsql:
        return None
    if tokens[end:end + 1] == [("word", "into")]:
        rest = tokens[end + 1:end + 3]
        if rest[:1] == [("word", "strict")]:
            rest = rest[1:]
        return rest[0][1] if rest and rest[0][0] == "word" else None
    if tokens[start - 1:start] not in ([("mark", ":=")], [("mark", "=")], [("word", "default")]):
        return None
    return _plpgsql_target(tokens, start - 1)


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


def _live(spec, functions, reported, meant=frozenset()):
    found = []
    for row in functions:
        if not isinstance(row, dict) or not row.get("security_definer"):
            continue
        key = (row.get("schema") or "public", row.get("name"))
        if key[0] != "public" or key in reported or str(row.get("returns") or "").lower() in _NOT_CALLABLE:
            continue
        callers = [role for role in migrations.DIRECT_ROLES if role in (row.get("executable_by") or [])]
        if not callers or key in meant and callers == ["authenticated"]:
            continue        # the code shows it is meant for signed-in users (meant_for_signed_in)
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
