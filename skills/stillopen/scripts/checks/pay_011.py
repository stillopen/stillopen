"""PAY-011: account deletion that leaves the user's Stripe subscription billing.

A file deletes an account when it calls deleteUser or delete_user (Supabase, Firebase and
the like) or a database function so named (`supabase.rpc("delete_user")`), or deletes a
user or account record: `prisma.user.delete`, Drizzle's `db.delete(users)`, Django's
`request.user.delete()`, `current_user.delete()`, SQLAlchemy's `db.delete(current_user)`.
A membership row named for its container and the user (`prisma.teamUser.delete`) is not the
user. An Auth.js or Better Auth account is a sign-in method linked to the user, not the user, so
deleting one (unlinking a provider) does not count: an Account model of the Prisma schema
with a provider field, or a delete keyed by provider. The Prisma schema is every .prisma file,
so a schema split across files counts. Seed and fixture folders are left out, as tests are.

A call that asks the app's own server to delete is not the deletion: a tRPC or React Query
mutation the file names deleteUser (`{ mutateAsync: deleteUser }`), and Better Auth's
`authClient.deleteUser`. For Better Auth the deletion is the server's `user.deleteUser` setting:
it counts when `enabled` is set and not false, at its line, and it passes when its hooks cancel
the subscription, or when beforeDelete (or a function it calls) throws after reading a
subscription, which Better Auth documents as the way to refuse a deletion. With no such setting
found, the client call is reported as before.

When the Prisma schema shows where Stripe billing lives (a stripe, customer id, subscription id
or billing id column), a delete only counts when the deleted model holds it, or a model that
goes with it (onDelete: Cascade) or that points at it holds it; billing kept on a team or
workspace the user only belongs to is not lost with the user. With no schema, or no such
column, or a model not in it, the delete counts.

It passes when the file, or a file defining a function it calls, cancels the Stripe subscription
or deletes the Stripe customer, or when a function reached from the file through a few more calls
does, or the handler of a job it enqueues by name (`jobs.triggerJob({ name: "..." })`) does.
"""
import ast
import posixpath
import re

from lib import events, finding, jslex, trace

CHECK_ID = "PAY-011"
_DELETE = ("deleteUser", "delete_user")
_RECORDS = ("user", "users", "account", "accounts")
_JS_CANCEL = (("subscriptions", "cancel"), ("subscriptions", "del"), ("subscriptions", "update"),
              ("customers", "del"))
_PY_CANCEL = {("Subscription", "delete"), ("Subscription", "cancel"), ("Subscription", "modify"),
              ("Customer", "delete"), ("subscriptions", "cancel"), ("subscriptions", "update"),
              ("subscriptions", "delete"), ("customers", "delete")}
_SEARCHED = ["stripe.subscriptions.cancel", "stripe.subscriptions.update", "stripe.customers.del",
             "stripe.Subscription.delete"]
_LOOK_FOR = r"delete_user|deleteUser|\.delete\("
_ACCOUNTS = ("account", "accounts")
_PRISMA_MODEL = re.compile(r"^\s*model\s+(\w+)\s*\{(.*?)^\s*\}", re.S | re.M)
_PRISMA_MAP = re.compile(r"@@map\(\s*(?:name\s*:\s*)?\"([^\"]+)\"")
_PRISMA_FIELDS = re.compile(r"fields\s*:\s*\[")
_PRISMA_CASCADE = re.compile(r"onDelete\s*:\s*Cascade\b")
_PROVIDER_WORDS = frozenset(("provider", "oauth", "social", "linked"))
_CONTAINERS = frozenset(("team", "teams", "project", "projects", "workspace", "workspaces", "org", "orgs",
                         "organization", "organizations", "organisation", "organisations", "group", "groups",
                         "folder", "folders", "tenant", "tenants", "channel", "channels", "room", "rooms", "space",
                         "spaces", "company", "companies", "member", "members", "membership", "board", "boards"))
_SEED_PATH = re.compile(r"(?:^|/)(?:seeds?|seeders?|seeding|fixtures)/"
                        r"|(?:^|/)seed(?:[-_.][^/]*)?\.(?:[cm]?[jt]sx?|py)$")
_HOPS = 4
_MAX_BODIES = 3000
_AMBIGUOUS = 3
_JOB_NAME = re.compile(r"^[A-Za-z][\w]*(?:[.\-/:][\w]+)+$")
_ENQUEUE = frozenset(("triggerJob", "enqueue", "enqueueJob", "trigger", "batchTrigger", "triggerAndWait", "sendEvent",
                      "dispatch", "publish", "addJob", "scheduleJob"))
_QUEUE_OWNERS = frozenset(("inngest", "queue", "queues", "jobs", "job", "worker", "tasks", "events", "bus"))
_JOB_KEYS = ("name", "id", "event", "task", "job", "type")
_JS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")


def _names_user(name):
    """True for a name that holds the user's own record: current_user, dbUser, account (not user_session, oauth_account,
    or a collection such as activeUsers)."""
    found = events.words(name)
    return bool(found) and found[-1] in ("user", "account") and not _PROVIDER_WORDS & set(found)


def _join_row(name):
    """True for a membership row named for its container and the user: teamUser, project_users, OrgUser."""
    found = events.words(name)
    return len(found) > 1 and found[-2] in _CONTAINERS


def _deletes_user_rpc(value):
    """True for a database function's name that says it deletes the user: delete_user, delete_my_account."""
    found = set(events.words(value))
    return bool(found & {"delete", "remove"}) and bool(found & {"user", "account", "me"})


def _is_seed(rel):
    """True for seed and fixture code (prisma/seed/users.ts, seeds/, seed.py), which fills or clears a database."""
    return bool(_SEED_PATH.search(rel))


class _Schema:
    """The Prisma models of every .prisma file: their fields, relations and which hold Stripe billing."""

    def __init__(self, ctx):
        self.models = {}
        for rel in ctx.files:
            if rel.endswith(".prisma") and not events.is_test(rel) and not _is_seed(rel):
                for model in _PRISMA_MODEL.finditer(_prisma_code(ctx.read(rel))):
                    self.models.setdefault(model.group(1), _prisma_fields(model.group(2)))
        self.billing = {name for name, (fields, _table) in self.models.items()
                        if any(_billing_field(field) for field, _type, _rest in fields)}

    def sign_in_accounts(self):
        """True when the Account model is the sign-in method table of Auth.js or Better Auth: it has a provider field
        (provider, providerAccountId, providerId)."""
        return any(name.lower() in _ACCOUNTS
                   and any("provider" in events.words(field) for field, _type, _rest in fields)
                   for name, (fields, _table) in self.models.items())

    def model(self, record):
        """The model a deleted record names (teamUser is TeamUser, users is User), or None."""
        names = [record] + ([events.words(record)[-1]] if events.words(record) else [])
        for wanted in names:
            for candidate in (wanted, wanted[:-1] if wanted.endswith("s") else wanted + "s"):
                for name, (_fields, table) in self.models.items():
                    if candidate.lower() in (name.lower(), (table or "").lower()):
                        return name
        return None

    def holds_billing(self, record):
        """False only when the schema shows Stripe billing on models that do not go with the deleted record."""
        if not self.billing:
            return True
        start = self.model(record)
        if start is None:
            return True
        owned = {start}
        grew = True
        while grew:
            grew = False
            for name, (fields, _table) in self.models.items():
                if name in owned:
                    continue
                for _field, kind, rest in fields:
                    if kind in owned and _PRISMA_FIELDS.search(rest) and (
                            _PRISMA_CASCADE.search(rest) or name in self.billing):
                        owned.add(name)
                        grew = True
                        break
        return bool(owned & self.billing)


def _prisma_code(text):
    """The schema with // and /// comments removed (a // inside a quoted string stays)."""
    lines = []
    for line in text.split("\n"):
        quoted, cut = False, len(line)
        for i, ch in enumerate(line):
            if ch == '"':
                quoted = not quoted
            elif ch == "/" and not quoted and line[i:i + 2] == "//":
                cut = i
                break
        lines.append(line[:cut])
    return "\n".join(lines)


def _prisma_fields(body):
    """([(field, type without ? or [], the rest of the line)], the @@map table name or None)."""
    fields, table = [], None
    for line in body.split("\n"):
        parts = line.split(None, 2)
        if not parts:
            continue
        if parts[0].startswith("@@"):
            mapped = _PRISMA_MAP.search(line)
            table = mapped.group(1) if mapped else table
            continue
        if len(parts) >= 2 and re.match(r"^\w+$", parts[0]):
            fields.append((parts[0], re.sub(r"[?\[\]]", "", parts[1]), parts[2] if len(parts) > 2 else ""))
    return fields, table


def _billing_field(name):
    """True for a column that keeps Stripe billing: stripeCustomerId, stripeId, customer_id, subscriptionId,
    billingId."""
    found = events.words(name)
    return "stripe" in found or "id" in found and bool({"customer", "subscription", "billing"} & set(found))


def run(ctx, spec):
    schema = _Schema(ctx)
    reach = _Reach(ctx)
    findings = []
    sign_in = schema.sign_in_accounts()
    clients = _auth_clients(ctx)
    configs = _better_auth_configs(ctx)
    client_calls = []
    for rel in events.js_files(ctx):
        if _is_seed(rel):
            continue
        tokens = ctx.tokens(rel)
        deletes, clients_here = _js_deletes(tokens, sign_in, clients)
        client_calls += [(rel, line) for line in clients_here]
        deletes = [line for line, record in deletes if schema.holds_billing(record)]
        if deletes and not reach.file_cancels(rel, _js_sites(rel, tokens), _js_jobs(tokens, 0, len(tokens))):
            findings.append(_finding(ctx, spec, rel, deletes[0], trace.js_code_text))
    for rel in events.py_files(ctx):
        if _is_seed(rel):
            continue
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        deletes = [line for line, record in _py_deletes(tree) if schema.holds_billing(record)]
        if deletes and not reach.file_cancels(rel, _py_sites(rel, [tree]), []):
            findings.append(_finding(ctx, spec, rel, deletes[0], trace.python_code_text))
    if schema.holds_billing("user"):
        known = [config for config in configs if config[3] is not None]
        for rel, line, where, span, before in known:
            if _enabled(ctx.tokens(where), span) and not (
                    reach.range_cancels(where, span) or (before is not None and reach.refuses(where, before))):
                findings.append(_finding(ctx, spec, rel, line, trace.js_code_text))
        if not known:
            reported = {item["files"][0]["path"] for item in findings}
            for rel, line in client_calls:
                tokens = ctx.tokens(rel)
                if rel not in reported and not reach.file_cancels(rel, _js_sites(rel, tokens),
                                                                  _js_jobs(tokens, 0, len(tokens))):
                    findings.append(_finding(ctx, spec, rel, line, trace.js_code_text))
                    reported.add(rel)
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _js_deletes(tokens, sign_in=False, clients=frozenset()):
    """([(line, deleted record)], [line of a Better Auth client's deleteUser]) for the calls that delete an account.

    Calls only, never declarations such as `deleteUser(id: string): Promise<void>`. A record's delete counts on user
    or account (prisma.user.delete, db.delete(users), currentUser.delete()), but not on a membership row (teamUser),
    nor on an account that is a sign-in method (sign_in, or a delete keyed by provider: unlinking Google). A call
    of a mutation the file names deleteUser asks the server to delete, so it is not one."""
    match = events.pairs(tokens)
    aliases = _mutation_aliases(tokens, match)
    lines, client_lines = [], []
    for i in range(len(tokens) - 1):
        token = tokens[i]
        if token.kind != "name" or not jslex.is_punct(tokens[i + 1], "("):
            continue
        before = tokens[i - 1] if i else None
        member = jslex.is_punct(before, ".", "?.")
        close = match.get(i + 1)
        if token.value in _DELETE:
            if before is not None and before.kind == "name" and before.value == "function":
                continue
            after = tokens[close + 1] if close is not None and close + 1 < len(tokens) else None
            if not member and jslex.is_punct(after, "{", ":"):
                continue
            if not member and token.value in aliases:
                continue
            if member and i > 1 and tokens[i - 2].kind == "name" and tokens[i - 2].value in clients:
                client_lines.append(token.line)
                continue
            lines.append((token.line, "user"))
        elif token.value == "rpc" and member and i + 2 < len(tokens) and tokens[i + 2].kind == "str" \
                and _deletes_user_rpc(tokens[i + 2].value):
            lines.append((token.line, "user"))
        elif token.value == "delete" and member and i > 1 and close is not None:
            owner = tokens[i - 2]
            args = jslex.split_args(tokens, i + 1)
            table = tokens[args[0][0]] if len(args) == 1 and args[0][1] - args[0][0] == 1 else None
            drizzle = owner.value in ("db", "tx", "trx", "database") or close + 3 < len(tokens) \
                and jslex.is_punct(tokens[close + 1], ".") and tokens[close + 2].value == "where"
            record = owner.value if owner.kind == "name" and (owner.value in _RECORDS or _names_user(owner.value)) \
                else table.value if drizzle and table is not None and table.kind == "name" \
                and table.value in _RECORDS else None
            if record is None or _join_row(record):
                continue
            if record.lower() in _ACCOUNTS and (sign_in or _keyed_by_provider(tokens, match, i + 1)):
                continue
            lines.append((token.line, record))
    return lines, client_lines


def _mutation_aliases(tokens, match):
    """Names a destructuring binds to a mutation's trigger: `const { mutateAsync: deleteUser } = ...useMutation()`."""
    found = set()
    for i in range(len(tokens) - 3):
        if tokens[i].kind == "name" and tokens[i].value in ("mutate", "mutateAsync") \
                and jslex.is_punct(tokens[i + 1], ":") and tokens[i + 2].kind == "name":
            open_index = events.enclosing(tokens, match, i)
            close = match.get(open_index) if open_index is not None else None
            if close is not None and tokens[open_index].value == "{" and close + 1 < len(tokens) \
                    and jslex.is_punct(tokens[close + 1], "="):
                found.add(tokens[i + 2].value)
    return found


def _keyed_by_provider(tokens, match, paren):
    """True when the delete call at tokens[paren], with what is chained after it (Drizzle's .where), names a provider:
    provider_providerAccountId, providerAccountId, accounts.provider."""
    end = match.get(paren, paren)
    while end + 2 < len(tokens) and jslex.is_punct(tokens[end + 1], ".", "?.") and jslex.is_punct(tokens[end + 3], "(") \
            and (end + 3) in match:
        end = match[end + 3]
    return any(token.kind == "name" and "provider" in events.words(token.value) for token in tokens[paren:end + 1])


def _py_deletes(tree):
    """(line, deleted record) for the calls that delete an account."""
    lines = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in _DELETE:
            lines.append((node.lineno, "user"))
        elif isinstance(func, ast.Attribute):
            owner = func.value
            owner_name = owner.attr if isinstance(owner, ast.Attribute) else getattr(owner, "id", "")
            if func.attr in _DELETE:
                lines.append((node.lineno, "user"))
            elif func.attr == "delete" and (owner_name in _RECORDS or _names_user(owner_name)) \
                    and not _join_row(owner_name):
                lines.append((node.lineno, owner_name))
            elif func.attr == "delete" and len(node.args) == 1 and _names_user(_py_name(node.args[0])) \
                    and not _join_row(_py_name(node.args[0])):
                lines.append((node.lineno, _py_name(node.args[0])))     # SQLAlchemy: await db.delete(current_user)
            elif func.attr == "rpc" and node.args and isinstance(node.args[0], ast.Constant) \
                    and isinstance(node.args[0].value, str) and _deletes_user_rpc(node.args[0].value):
                lines.append((node.lineno, "user"))
    return sorted(lines)


def _py_name(node):
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _js_jobs(tokens, start, end):
    """Job names enqueued in tokens[start:end]: `jobs.triggerJob({ name: "x" })`, `tasks.trigger("x")`,
    `inngest.send({ name: "x" })`, `queue.add("x", data)`."""
    names = []
    for k in range(max(start, 1), min(end, len(tokens)) - 1):
        token = tokens[k]
        if token.kind != "name" or not jslex.is_punct(tokens[k + 1], "("):
            continue
        owner = tokens[k - 2] if k > 1 and jslex.is_punct(tokens[k - 1], ".", "?.") else None
        if token.value not in _ENQUEUE and not (token.value in ("send", "add") and owner is not None
                                                and set(events.words(owner.value)) & _QUEUE_OWNERS):
            continue
        args = jslex.split_args(tokens, k + 1)
        if not args:
            continue
        first, stop = args[0]
        if stop - first == 1 and tokens[first].kind == "str":
            names.append(tokens[first].value)
        elif jslex.is_punct(tokens[first], "{"):
            entries = jslex.object_entries(tokens, first, stop) or {}
            for key in _JOB_KEYS:
                value = entries.get(key)
                if value and value[1] - value[0] == 1 and tokens[value[0]].kind == "str":
                    names.append(tokens[value[0]].value)
    return [name for name in names if name.strip() and " " not in name]


class _Reach:
    """Whether code cancels Stripe billing: itself, a file defining a function it calls, or a few calls further."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.known = frozenset(ctx.files)
        self.files = {}
        self.points = {}
        self.strings = None
        self.typed = {}

    def _typed_in(self, rel):
        """{name: [(rel, "js", body)]} for the typed arrow constants of a file, which events does not list."""
        if rel not in self.typed:
            self.typed[rel] = {}
            if rel.endswith(_JS_EXTS) and not _is_seed(rel):
                for typed, body in _typed_arrows(self.ctx.tokens(rel)):
                    self.typed[rel].setdefault(typed, []).append((rel, "js", body))
        return self.typed[rel]

    def found(self, site):
        """Where the function a call site (rel, name, receiver, at) reaches is defined, bound as the language binds
        names (events.resolve), never by name alone across the project. A typed arrow constant events does not list
        (`export const prepare: Hook = async (user) => {...}`) is looked for in the same file, then in the files it
        imports by a relative path."""
        rel, name, receiver, at = site
        found = events.resolve(self.ctx, rel, name, receiver, at)
        if found or receiver or rel.endswith(".py"):
            return found
        for path in [rel] + self._imports(rel):
            typed = self._typed_in(path).get(name)
            if typed:
                return typed
        return []

    def cancels(self, rel):
        """True when the file cancels a subscription or deletes the customer anywhere."""
        if rel not in self.files:
            if rel.endswith(".py"):
                tree = self.ctx.py_ast(rel)
                self.files[rel] = tree is not None and _py_cancels(tree)
            else:
                self.files[rel] = bool(self._points(rel))
        return self.files[rel]

    def _points(self, rel):
        if rel not in self.points:
            tokens = self.ctx.tokens(rel)
            self.points[rel] = sorted(i for chain in _JS_CANCEL for i in jslex.find_member_calls(tokens, chain))
        return self.points[rel]

    def _body_cancels(self, rel, language, body):
        if language == "py":
            return _py_cancels(body)
        return any(body[0] <= i < body[1] for i in self._points(rel))

    def file_cancels(self, rel, sites, jobs):
        """The file, or a file defining a function it calls (sites: _js_sites, _py_sites), cancels; or a function some
        calls further does, or the handler of a job the file enqueues."""
        files = {rel}
        for site in sites:
            files.update(other for other, _language, _body in self.found(site))
        if any(self.cancels(path) for path in files):
            return True
        return self._deeper(sites, [(rel, job) for job in jobs])

    def range_cancels(self, rel, span):
        """Code in tokens[span] cancels, or a function it calls or names as a hook does (its whole file counts), or
        one further on."""
        if any(span[0] <= i < span[1] for i in self._points(rel)):
            return True
        tokens = self.ctx.tokens(rel)
        sites = _js_sites(rel, tokens, *span) + [(rel, name, (), None) for name in _hook_names(tokens, span)]
        if any(self.cancels(other) for site in sites for other, _language, _body in self.found(site)):
            return True
        return self._deeper(sites, [(rel, job) for job in _js_jobs(tokens, *span)])

    def _deeper(self, sites, jobs):
        """Follow function bodies, not whole files, up to _HOPS calls on from the given call sites. A call that may
        reach many functions (a method of an instance the analysis cannot place) says nothing about which one runs, so
        it is not followed."""
        seen, seen_jobs, count = set(), set(), 0
        frontier = list(dict.fromkeys(sites))
        for _hop in range(_HOPS):
            following = []
            for site in frontier:
                found = self.found(site)
                if len(found) > _AMBIGUOUS:
                    continue
                for other, language, body in found:
                    key = (other, id(body) if language == "py" else body)
                    if key in seen:
                        continue
                    seen.add(key)
                    count += 1
                    if count > _MAX_BODIES:
                        return False
                    if self._body_cancels(other, language, body):
                        return True
                    if language == "py":
                        following += _py_sites(other, [body])
                    else:
                        tokens = self.ctx.tokens(other)
                        following += _js_sites(other, tokens, *body)
                        jobs += [(other, job) for job in _js_jobs(tokens, *body)]
            for source, job in jobs:
                if (source, job) in seen_jobs:
                    continue
                seen_jobs.add((source, job))
                for path in self._job_files(job, source):
                    if self.cancels(path) or any(self.cancels(imported) for imported in self._imports(path)):
                        return True
                    tokens = self.ctx.tokens(path)
                    following += [(path, name, (), None) for name in _bare_calls(tokens, 0, len(tokens))]
            jobs = []
            frontier = [site for site in dict.fromkeys(following) if site[1]]
        return False

    def _job_files(self, job, source):
        """The files other than the one enqueueing it that name the job, its definition: only for a name with a
        separator (internal.cancel-subscription, app/user.deleted) found in at most _AMBIGUOUS files."""
        if not _JOB_NAME.match(job):
            return []
        if self.strings is None:
            self.strings = {}
            for rel in events.js_files(self.ctx):
                if _is_seed(rel):
                    continue
                for token in self.ctx.tokens(rel):
                    if token.kind == "str" and _JOB_NAME.match(token.value):
                        self.strings.setdefault(token.value, set()).add(rel)
        found = sorted(path for path in self.strings.get(job, ()) if path != source)
        return found if len(found) <= _AMBIGUOUS else []

    def _imports(self, rel):
        """Project files a JavaScript file imports by a relative path, statically or with import()."""
        tokens = self.ctx.tokens(rel)
        found = []
        for k, token in enumerate(tokens):
            if token.kind != "str" or not token.value.startswith("."):
                continue
            before = tokens[k - 1] if k else None
            dynamic = jslex.is_punct(before, "(") and k > 1 and tokens[k - 2].value in ("import", "require")
            if dynamic or (before is not None and before.kind == "name" and before.value in ("from", "import")):
                found += self._resolve(rel, token.value)
        return found

    def _resolve(self, rel, spec):
        base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), spec))
        stem = base[:base.rindex(".")] if base.endswith(_JS_EXTS) else base
        for candidate in [base] + [stem + ext for ext in _JS_EXTS] + [base + "/index" + ext for ext in _JS_EXTS]:
            if candidate in self.known:
                return [candidate]
        return []

    def refuses(self, rel, span):
        """True when Better Auth's beforeDelete at tokens[span], or a function it calls some calls on, throws after
        reading a subscription: Better Auth stops the deletion on a throw there."""
        tokens = self.ctx.tokens(rel)
        if _throws_on_subscription(tokens, *span):
            return True
        seen = set()
        frontier = list(dict.fromkeys(_js_sites(rel, tokens, *span)
                                      + [(rel, name, (), None) for name in _names_only(tokens, span)]))
        for _hop in range(_HOPS):
            following = []
            for site in frontier:
                found = self.found(site)
                if len(found) > _AMBIGUOUS:
                    continue
                for other, language, body in found:
                    if language != "js" or (other, body) in seen:
                        continue
                    seen.add((other, body))
                    other_tokens = self.ctx.tokens(other)
                    if _throws_on_subscription(other_tokens, *body):
                        return True
                    following += _js_sites(other, other_tokens, *body)
            frontier = list(dict.fromkeys(following))
        return False


def _typed_arrows(tokens):
    """(name, body span) of each `const NAME: Type = async (...) => {...}` (or `= function (...) {...}`), which
    events.js_functions leaves out because of the type."""
    found, match = [], None
    for i in range(1, len(tokens) - 3):
        if tokens[i].kind != "name" or tokens[i - 1].value not in ("const", "let", "var") \
                or not jslex.is_punct(tokens[i + 1], ":"):
            continue
        k, depth = i + 2, 0
        while k < len(tokens) and not (depth == 0 and jslex.is_punct(tokens[k], "=", ";")):
            if tokens[k].kind == "punct" and tokens[k].value in ("(", "[", "{", "<"):
                depth += 1
            elif tokens[k].kind == "punct" and tokens[k].value in (")", "]", "}", ">"):
                depth -= 1
            k += 1
        if k >= len(tokens) or not jslex.is_punct(tokens[k], "="):
            continue
        k += 1
        if k < len(tokens) and tokens[k].value == "async":
            k += 1
        if k < len(tokens) and tokens[k].value == "function":
            k += 2 if k + 1 < len(tokens) and tokens[k + 1].kind == "name" else 1
        if k >= len(tokens) or not jslex.is_punct(tokens[k], "("):
            continue
        k = jslex.matching(tokens, k) + 1
        while k < len(tokens) and not jslex.is_punct(tokens[k], "=>", "{", ";"):
            k += 1
        if k < len(tokens) and jslex.is_punct(tokens[k], "=>"):
            k += 1
        if k < len(tokens) and jslex.is_punct(tokens[k], "{"):
            found.append((tokens[i].value, (k + 1, jslex.matching(tokens, k))))
        elif k < len(tokens):
            match = events.pairs(tokens) if match is None else match
            found.append((tokens[i].value, (k, events.statement_end(tokens, match, k))))
    return found


def _js_sites(rel, tokens, start=0, end=None):
    """(rel, name, receiver, index) for each call in tokens[start:end] (events.js_call_sites), for events.resolve."""
    return [(rel, name, chain, k) for name, chain, k in events.js_call_sites(tokens, start, end)]


def _py_sites(rel, nodes):
    """(rel, name, receiver, None) for each call inside the nodes (events.py_call_sites), for events.resolve."""
    return [(rel, name, chain, None) for name, chain, _node in events.py_call_sites(nodes)]


def _bare_calls(tokens, start, end):
    """Names called in tokens[start:end] that are not methods (cancelSubscription(), not handler.run())."""
    return [tokens[k - 1].value for k in range(max(start, 2), min(end, len(tokens)))
            if jslex.is_punct(tokens[k], "(") and tokens[k - 1].kind == "name"
            and not jslex.is_punct(tokens[k - 2], ".", "?.") and tokens[k - 2].value != "function"]


def _names_only(tokens, span):
    """The name a span holds when it is one name: a hook given as a function name."""
    return [tokens[span[0]].value] if span[1] - span[0] == 1 and tokens[span[0]].kind == "name" else []


def _hook_names(tokens, span):
    """Functions the deleteUser setting names as its hooks: `beforeDelete: prepareDeletion`."""
    entries = jslex.object_entries(tokens, span[0], span[1]) or {}
    return [name for key in ("beforeDelete", "afterDelete") if key in entries
            for name in _names_only(tokens, entries[key])]


def _throws_on_subscription(tokens, start, end):
    """True when tokens[start:end] throws after naming a subscription (`.from(subscription)`, subscriptions.list)."""
    named = False
    for token in tokens[start:end]:
        if token.kind == "name" and {"subscription", "subscriptions"} & set(events.words(token.value)):
            named = True
        elif named and token.kind == "name" and token.value == "throw":
            return True
    return False


def _auth_clients(ctx):
    """Names given a Better Auth client: `const authClient = createAuthClient(...)`."""
    names = set()
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        for k in range(2, len(tokens) - 1):
            if tokens[k].value == "createAuthClient" and tokens[k].kind == "name" \
                    and jslex.is_punct(tokens[k + 1], "(", "<") and jslex.is_punct(tokens[k - 1], "=") \
                    and tokens[k - 2].kind == "name":
                names.add(tokens[k - 2].value)
    return frozenset(names)


def _better_auth_configs(ctx):
    """(file, line, file of the setting, its object span or None, beforeDelete span or None) for Better Auth's
    `deleteUser` setting in a file that calls betterAuth(). A setting given by name is looked up as `const NAME = {`."""
    found = []
    for rel in events.js_files(ctx):
        if _is_seed(rel):
            continue
        tokens = ctx.tokens(rel)
        if not any(token.kind == "name" and token.value == "betterAuth" and k + 1 < len(tokens)
                   and jslex.is_punct(tokens[k + 1], "(") for k, token in enumerate(tokens)):
            continue
        for k in range(1, len(tokens) - 2):
            token = tokens[k]
            if token.kind != "name" or token.value != "deleteUser" or not jslex.is_punct(tokens[k + 1], ":") \
                    or not jslex.is_punct(tokens[k - 1], "{", ","):
                continue
            where, span = rel, None
            value = tokens[k + 2]
            if jslex.is_punct(value, "{"):
                span = (k + 2, jslex.matching(tokens, k + 2) + 1)
            elif value.kind == "name":
                where, span = _const_object(ctx, value.value) or (rel, None)
            before = _hook(ctx.tokens(where), span, "beforeDelete") if span else None
            found.append((rel, token.line, where, span, before))
    return found


def _const_object(ctx, name):
    """(file, span) of `const NAME = {...}` in the project, or None."""
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        for k in range(1, len(tokens) - 2):
            if tokens[k].kind == "name" and tokens[k].value == name and tokens[k - 1].value in ("const", "let", "var") \
                    and jslex.is_punct(tokens[k + 1], "=") and jslex.is_punct(tokens[k + 2], "{"):
                return rel, (k + 2, jslex.matching(tokens, k + 2) + 1)
    return None


def _hook(tokens, span, key):
    """Span of a hook's value in the setting (an inline function, or the name of one), or of a method's body."""
    entries = jslex.object_entries(tokens, span[0], span[1]) or {}
    if key in entries:
        return entries[key]
    for k in range(span[0], span[1] - 1):
        if tokens[k].kind == "name" and tokens[k].value == key and jslex.is_punct(tokens[k + 1], "("):
            j = jslex.matching(tokens, k + 1) + 1
            while j < span[1] and not jslex.is_punct(tokens[j], "{"):
                j += 1
            if j < span[1]:
                return j, jslex.matching(tokens, j) + 1
    return None


def _enabled(tokens, span):
    """True unless the setting is off: Better Auth's deletion is off by default and on with `enabled: true`."""
    entries = jslex.object_entries(tokens, span[0], span[1]) or {}
    value = entries.get("enabled")
    if value is None:
        return any(jslex.is_punct(token, "...") for token in tokens[span[0]:span[1]])
    return not (value[1] - value[0] == 1 and tokens[value[0]].value == "false")


def _py_cancels(tree):
    names_subscription = False
    instance_calls = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "Subscription":
            names_subscription = True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            owner = node.func.value
            owner_name = owner.attr if isinstance(owner, ast.Attribute) else getattr(owner, "id", "")
            if (owner_name, node.func.attr) in _PY_CANCEL:
                return True
            if node.func.attr in ("delete", "cancel") and isinstance(owner, ast.Name) and owner.id not in _RECORDS \
                    and not _names_user(owner.id) and not any(_names_user(_py_name(arg)) for arg in node.args):
                instance_calls = True
    return names_subscription and instance_calls


def _finding(ctx, spec, rel, line, code_text):
    raw = ctx.read(rel)
    mentions = trace.find_mentions(raw, code_text(raw), ["subscriptions.cancel", "Subscription.delete", "cancel"])
    here = ctx.location(rel, line)
    steps = [
        trace.step("flaw", "The account is deleted here", here),
        trace.step("missing", "Nothing cancels the user's Stripe subscription first",
                   ctx.location(rel, mentions[0]) if mentions else None, searched=_SEARCHED, mentions=mentions),
        trace.step("impact", "Stripe keeps charging someone who no longer has an account to cancel from"),
    ]
    return finding.make_finding(
        spec, [here], "code", key="delete", trace_steps=steps,
        actually="%s deletes the user without cancelling their Stripe subscription." % rel,
    )
