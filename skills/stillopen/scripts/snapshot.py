"""Turn the output of a read-only provider command into a snapshot the checks can read.

Pipe the command straight in, so its raw output never reaches the screen or the disk.
That output can hold secrets, such as an SMTP password in the Supabase auth settings.

    <read-only command> | snapshot.py --out DIR PROVIDER OPERATION

Each operation keeps a fixed list of fields, the ones the checks read, and drops the
rest. URLs lose their user information, query and fragment, and any value that still
looks like a secret is redacted. The result goes into DIR/PROVIDER.json and replaces
whatever that operation wrote before. Runs that overlap wait for each other.

Some answers would make a check pass when it should not, and these stop the run
instead:
- a row without a required field, or with a value of the wrong type;
- null, or NaN, where the checks need a value;
- a list that may have more pages than were read;
- rows that row-level security may have hidden from the role that ran the query;
- rows that belong to another operation.

A setting an object reports as null is left out, so the check says it could not tell
rather than reading null as off. references/snapshots.md gives the command for each
operation.

A provider's error stops the run too, with two exceptions that are answers: GitHub
refusing a branch's rules because the plan has none for a private repository ("Upgrade to
GitHub Pro or make this repository public ..."), where no rule can apply, recorded as
items.branch_rules_unavailable: "plan" in place of the rules; and GitHub saying Dependabot
alerts are disabled for the repository, recorded as items.dependabot_alerts_unavailable: "off".

A list read one page at a time is refused when the page is full, since there may be more;
gh api --paginate --slurp gives every page, and is read whole.

DNS answers come one JSON object a line, as dnslookup.py prints them, and each is kept as its
name, type, status and records (lib.doh.answer), whichever resolver gave it.

Usage: snapshot.py --out DIR PROVIDER OPERATION [--input FILE] [--source cli|mcp] [--date ISO]
Exit codes: 0 written, 2 bad input (nothing is written).
"""
import argparse
import collections
import contextlib
import datetime
import json
import os
import re
import sys
import tempfile
import time
from urllib.parse import urlsplit, urlunsplit

from lib import context, doh, jsonio, outfile, redact

# path: where the value goes under items. shape: "object", "rows" or "versions".
# fields: {field: the types it may hold} for every field kept; None among the types allows null.
# required: the fields every row must have.
# partition: (field, value) when the operation owns only the rows with that value, so two operations share one list.
# defaults: values set when an object leaves a field out (the provider omits it when it is off).
# expect: {field: value} every row must carry, read but not kept, so one query's rows cannot pass for another's.
# complete: the answer must say that row-level security hid nothing from the role that read it.
# lines: the input is one JSON object a line. convert: a function that turns each row into the shape kept.
# page: the most rows one call returns; a full page may not be the last, so it is refused.
Operation = collections.namedtuple("Operation", "path shape fields required partition defaults expect complete "
                                                "lines convert page")


def _op(path, shape, fields=None, required=(), partition=None, defaults=None, expect=None, complete=False,
        lines=False, convert=None, page=None):
    return Operation(path, shape, fields or {}, required, partition, defaults or {}, expect or {}, complete, lines,
                     convert, page)


def _alert_row(row):
    """A Dependabot alert, kept as the package, where it is declared, its scope, how severe it is, the advisory and the
    first version that fixes it."""
    def at(*keys):
        value = row
        for key in keys:
            value = value.get(key) if isinstance(value, dict) else None
        return value
    return {"state": row.get("state"), "package": at("dependency", "package", "name"),
            "ecosystem": at("dependency", "package", "ecosystem"), "manifest": at("dependency", "manifest_path"),
            "scope": at("dependency", "scope"), "severity": at("security_advisory", "severity"),
            "ghsa": at("security_advisory", "ghsa_id"), "cve": at("security_advisory", "cve_id"),
            "fixed": at("security_vulnerability", "first_patched_version", "identifier")}


def _dns_row(row):
    try:
        return doh.answer(row)
    except doh.Failed as exc:
        raise BadInput("A line is not a DNS answer: %s. Pipe dnslookup.py into this command." % exc)


STR, BOOL, LIST, DICT, INT = (str,), (bool,), (list,), (dict,), (int,)
OR_NULL = (type(None),)
_ENDPOINT = {"url": STR, "enabled_events": LIST, "livemode": BOOL, "status": STR}
_AUTH_FLAGS = ("disable_signup", "external_email_enabled", "external_phone_enabled", "security_captcha_enabled",
               "security_update_password_require_reauthentication",
               "security_update_password_require_current_password",
               # mailer_autoconfirm and sms_autoconfirm true mean confirmation is OFF (AUTH-009)
               "mailer_autoconfirm", "sms_autoconfirm", "external_anonymous_users_enabled")
OPERATIONS = {
    ("supabase", "auth"): _op(
        ("auth",), "object",
        dict({"site_url": STR + OR_NULL, "uri_allow_list": STR + LIST + OR_NULL},
             **{flag: BOOL + OR_NULL for flag in _AUTH_FLAGS}),
        ("site_url", "external_email_enabled")),
    ("supabase", "tables"): _op(
        ("database", "tables"), "rows", {"schema": STR, "name": STR, "rls_enabled": BOOL},
        ("schema", "name", "rls_enabled")),
    ("supabase", "policies"): _op(
        ("database", "policies"), "rows",
        {"schema": STR, "table": STR, "name": STR, "command": STR, "roles": LIST, "using": STR + OR_NULL,
         "with_check": STR + OR_NULL, "permissive": STR + OR_NULL},
        ("schema", "table", "name", "command", "roles", "using", "with_check")),
    ("supabase", "update_columns"): _op(
        ("database", "update_columns"), "rows", {"schema": STR, "table": STR, "role": STR, "columns": LIST},
        ("schema", "table", "role", "columns")),
    ("supabase", "functions"): _op(
        ("database", "functions"), "rows",
        {"schema": STR, "name": STR, "arguments": STR + OR_NULL, "returns": STR + OR_NULL, "security_definer": BOOL,
         "executable_by": LIST, "search_path": STR + OR_NULL},
        ("schema", "name", "arguments", "returns", "security_definer", "executable_by", "search_path")),
    ("supabase", "buckets"): _op(
        ("database", "buckets"), "rows", {"id": STR, "public": BOOL}, ("id", "public"), complete=True),
    ("supabase", "storage_policies"): _op(
        ("database", "storage_policies"), "rows",
        {"name": STR, "command": STR, "roles": LIST, "using": STR + OR_NULL, "permissive": STR + OR_NULL},
        ("name", "command", "roles", "using"),
        expect={"schema": "storage", "table": "objects"}),
    ("supabase", "migrations"): _op(("database", "remote_migrations"), "versions"),
    ("stripe", "webhook_endpoints_live"): _op(
        ("webhook_endpoints",), "rows", _ENDPOINT, tuple(_ENDPOINT), ("livemode", True)),
    ("stripe", "webhook_endpoints_test"): _op(
        ("webhook_endpoints",), "rows", _ENDPOINT, tuple(_ENDPOINT), ("livemode", False)),
    ("vercel", "project"): _op(
        ("project",), "object",
        {"name": STR, "framework": STR + OR_NULL, "ssoProtection": DICT + OR_NULL,
         "passwordProtection": DICT + OR_NULL},
        ("name",), defaults={"ssoProtection": None, "passwordProtection": None}),
    ("github", "repository"): _op(
        ("repository",), "object",
        {"full_name": STR, "private": BOOL, "default_branch": STR, "security_and_analysis": DICT + OR_NULL},
        ("full_name", "default_branch")),
    ("github", "default_branch"): _op(("default_branch",), "object", {"name": STR, "protected": BOOL},
                                      ("name", "protected")),
    ("github", "branch_rules"): _op(
        ("branch_rules",), "rows", {"type": STR, "ruleset_source_type": STR + OR_NULL, "ruleset_id": (int,) + OR_NULL},
        ("type",)),
    ("github", "dependabot_alerts"): _op(
        ("dependabot_alerts",), "rows",
        {"package": STR, "ecosystem": STR + OR_NULL, "manifest": STR + OR_NULL, "scope": STR + OR_NULL, "severity": STR,
         "ghsa": STR + OR_NULL, "cve": STR + OR_NULL, "fixed": STR + OR_NULL},
        ("package", "severity"), expect={"state": "open"}, convert=_alert_row, page=100),
    ("dns", "answers"): _op(
        ("answers",), "rows", {"name": STR, "type": STR, "status": INT, "answer": LIST},
        ("name", "type", "status", "answer"), lines=True, convert=_dns_row),
}
# Nested settings kept inside a kept field: everything else under it is dropped.
NESTED = {
    "security_and_analysis": ("secret_scanning", "secret_scanning_push_protection"),
    "ssoProtection": ("deploymentType",),
    "passwordProtection": ("deploymentType",),
}
# Fields that hold URLs, or comma-separated lists of them.
URL_FIELDS = frozenset(("site_url", "uri_allow_list", "url"))
# Errors that answer the question an operation asks, instead of failing to: {(provider, operation): (the whole
# message, the field under items that records it, its value, what the command prints)}. The message is matched
# narrowly: a permission error, a missing repository or any other wording stays an error. Rulesets and protected
# branches on a private repository need GitHub Pro, Team or Enterprise Cloud (docs.github.com, "About rulesets" and
# "About protected branches").
REFUSALS = {
    ("github", "branch_rules"): (
        re.compile(r"Upgrade to GitHub (?:Pro|Team|Enterprise)(?: Cloud)? or make this repository public"
                   r"(?: to enable this feature)?\.?", re.I),
        "branch_rules_unavailable", "plan", "the provider says this plan does not offer them"),
    # Alerts that are off are an answer too: nothing tells the owner about a vulnerable dependency.
    ("github", "dependabot_alerts"): (
        re.compile(r"Dependabot alerts are disabled for this repository\.?", re.I), "dependabot_alerts_unavailable", "off",
        "GitHub says Dependabot alerts are off for this repository"),
}
PROVIDERS = sorted({provider for provider, _operation in OPERATIONS})
_ENVELOPES = ("data", "rows", "result")
LOCK_WAIT = 30.0
LOCK_STALE = 120.0


class BadInput(ValueError):
    pass


def _no_constant(name):
    raise BadInput("The input holds %s, which is not valid JSON." % name)


MAX_DEPTH = 64       # far deeper than any provider's answer; deeper input is refused before it is parsed


def depth(text):
    """How deeply the arrays and objects in some JSON text nest, brackets inside strings not counted. Measured before
    parsing, because whether a deep document makes the parser fail depends on the Python version and the platform."""
    deepest = level = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            level += 1
            deepest = max(deepest, level)
        elif char in "]}":
            level -= 1
    return deepest


def parse(text):
    """The command's output as JSON. Accepts one JSON document, after any lines a CLI prints before it."""
    text = text.strip()
    if not text:
        raise BadInput("The input is empty: the command printed nothing. If it failed, its own error is printed "
                       "above.")
    if depth(text) > MAX_DEPTH:
        raise BadInput("The input is nested too deeply to be a provider's answer.")
    try:
        try:
            return json.loads(text, parse_constant=_no_constant)
        except BadInput:
            raise
        except ValueError:
            pass
        starts = [index for index in (text.find("["), text.find("{")) if index >= 0]
        if starts:
            try:
                return json.loads(text[min(starts):], parse_constant=_no_constant)
            except BadInput:
                raise
            except ValueError:
                pass
    except RecursionError:
        raise BadInput("The input is nested too deeply to be a provider's answer.")
    raise BadInput("The input is not JSON. Use the command in references/snapshots.md, which prints JSON.")


def parse_lines(text):
    """One JSON object a line, as a list. A whole JSON document (a list, or one object over several lines) is read
    as it is."""
    stripped = text.strip()
    if not stripped or stripped.startswith("[") or len(stripped.splitlines()) == 1:
        return parse(text)
    try:
        return parse(text)
    except BadInput:
        pass
    rows = []
    for number, line in enumerate(stripped.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line, parse_constant=_no_constant))
        except BadInput:
            raise
        except (ValueError, RecursionError):
            raise BadInput("Line %d is not JSON. Pipe dnslookup.py into this command." % number)
    return rows


def rows_of(data, seen=None):
    """The rows a command printed, unwrapped from the common envelopes and from a one-cell query result.

    `seen` collects "complete" when the answer says row-level security hid nothing."""
    if isinstance(data, str) and data.lstrip().startswith(("[", "{")):
        data = parse(data)
    if data is None:
        raise BadInput("The answer is null, not a list. The queries in queries/supabase/ return [] for no rows.")
    if isinstance(data, dict):
        if "has_more" in data and data["has_more"] is not False:
            raise BadInput("The list may have more pages than were read. Raise the limit in the command and run it "
                           "again.")
        if "complete" in data:
            if data["complete"] is not True:
                raise BadInput("Row-level security may have hidden rows from the role that ran the query. Run it "
                               "as a role that bypasses row-level security, such as postgres.")
            if seen is not None:
                seen.add("complete")
        for key in _ENVELOPES:
            if key in data and isinstance(data[key], (list, dict, str, type(None))):
                return rows_of(data[key], seen)
        return [data]
    if not isinstance(data, list):
        raise BadInput("Expected a list of rows, got %s." % type(data).__name__)
    if len(data) == 1 and isinstance(data[0], dict) and len(data[0]) == 1:
        # One cell from a json_agg query, as SQL clients print it: [{"result": [...]}].
        only = next(iter(data[0].values()))
        if only is None or isinstance(only, (list, dict)) or (
                isinstance(only, str) and only.lstrip().startswith(("[", "{"))):
            return rows_of(only, seen)
    return data


def clean_url(value):
    """A URL without its user information, query or fragment. Text that is not a URL is returned as it is."""
    parts = urlsplit(value.strip())
    if not parts.scheme or not parts.netloc:
        return value
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))


def _clean_urls(key, value):
    if key not in URL_FIELDS:
        return value
    if isinstance(value, list):
        return [clean_url(item) if isinstance(item, str) else item for item in value]
    if isinstance(value, str):
        return ",".join(clean_url(item) for item in value.split(",")) if "," in value else clean_url(value)
    return value


def _pick(row, fields):
    picked = {}
    for key in fields:
        if key not in row:
            continue
        value = row[key]
        if key in NESTED and isinstance(value, dict):
            value = {inner: _pick_nested(value[inner]) for inner in NESTED[key] if inner in value}
        picked[key] = _clean_urls(key, value)
    return picked


def _pick_nested(value):
    return {"status": value.get("status")} if isinstance(value, dict) and "status" in value else value


def _checked(row, spec, label):
    """Refuse a row that lacks a required field, holds a value of the wrong type, or belongs elsewhere."""
    missing = [key for key in spec.required if key not in row]
    if missing:
        raise BadInput("%s has no %s. Was this the command from references/snapshots.md?" % (
            label, ", ".join(missing)))
    for key, types in spec.fields.items():
        if key in row and not _is(row[key], types):
            raise BadInput("%s has %s %s, where the checks need %s." % (
                label, key, _show(row[key]), " or ".join(_type_name(kind) for kind in types)))
    for key, value in spec.expect.items():
        if row.get(key) != value:
            raise BadInput("%s has %s %s rather than %s, so it is another query's answer." % (
                label, key, _show(row.get(key)), json.dumps(value)))
    if spec.partition and row.get(spec.partition[0]) != spec.partition[1]:
        raise BadInput("%s has %s %s, so it belongs to another operation." % (
            label, spec.partition[0], _show(row.get(spec.partition[0]))))


def _is(value, types):
    if isinstance(value, bool):
        return bool in types
    return isinstance(value, tuple(kind for kind in types if kind is not bool))


def _type_name(kind):
    return {str: "text", bool: "true or false", list: "a list", dict: "an object", int: "a number",
            type(None): "null"}[kind]


def _show(value):
    """A value named in a message: its type only, so a secret in the wrong field is never printed."""
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    return "of type " + type(value).__name__


_ERROR_KEYS = frozenset(("message", "msg", "error", "error_description", "documentation_url", "status", "statusCode",
                         "code", "hint", "details", "request_id", "errors", "block"))
_PROVIDER_NAMES = {"supabase": "Supabase", "stripe": "Stripe", "vercel": "Vercel", "github": "GitHub",
                   "dns": "The resolver"}


def provider_error(data):
    """The provider's own message when its answer is an error rather than settings, else None ("" when the error
    carries no message).

    GitHub: {"message", "documentation_url", "status"}, with "errors" or "block" at times. Stripe and Vercel:
    {"error": {"message", ...}}. Supabase: {"message"}, {"error", "error_description"}, or supabase-js's
    {"data": null, "error": {...}}. Each may come as the only item of a list."""
    if isinstance(data, list) and len(data) == 1:
        data = data[0]
    if not isinstance(data, dict) or not data:
        return None
    keys = set(data) - ({"data"} if "data" in data and data["data"] is None else set())
    if not keys or not keys <= _ERROR_KEYS:
        return None
    error = data.get("error")
    if isinstance(error, dict):
        message = error.get("message") or error.get("msg")
        return message.strip() if isinstance(message, str) else ""
    for key in ("message", "msg", "error_description", "error"):
        if isinstance(data.get(key), str) and data[key].strip():
            return data[key].strip()
    return None


def refusal(provider, operation, data):
    """True when the provider's error is itself the answer to this operation (REFUSALS)."""
    known = REFUSALS.get((provider, operation))
    message = provider_error(data) if known else None
    return bool(message) and known[0].fullmatch(" ".join(message.split())) is not None


def extract(provider, operation, data):
    """The value this operation stores, holding only its kept fields."""
    spec = OPERATIONS[(provider, operation)]
    label = "%s %s" % (provider, operation)
    message = provider_error(data)
    if message is not None:
        said = redact.redact_text(" ".join(message.split()))[:200] if message else "(it gave no message)"
        raise BadInput("%s answered with an error, not settings: %s" % (_PROVIDER_NAMES[provider], said))
    if spec.shape == "versions":
        versions = []
        for index, row in enumerate(rows_of(data)):
            value = row.get("version") if isinstance(row, dict) else row
            if not isinstance(value, (str, int)) or isinstance(value, bool):
                raise BadInput("Row %d has no migration version." % (index + 1))
            versions.append(str(value))
        return sorted(set(versions))
    if spec.shape == "object":
        row = data[0] if isinstance(data, list) and len(data) == 1 else data
        if not isinstance(row, dict):
            raise BadInput("Expected one object for %s." % label)
        _checked(row, spec, "The %s output" % label)
        picked = {key: value for key, value in _pick(row, spec.fields).items() if value is not None}
        for key, value in spec.defaults.items():
            picked.setdefault(key, value)
        return picked
    seen = set()
    rows = rows_of(data, seen)
    if spec.complete and "complete" not in seen:
        raise BadInput("The %s answer does not say whether row-level security hid rows. Use the query in "
                       "queries/supabase/%s.sql." % (label, operation))
    slurped = spec.page is not None and isinstance(data, list) and bool(data) and all(isinstance(item, list) for item in data)
    if slurped:             # gh api --paginate --slurp: every page, each a list
        rows = [row for page in data for row in page]
    if spec.page is not None and not slurped and len(rows) >= spec.page:
        raise BadInput("The answer holds %d rows, a full page, so there may be more. Read them with --paginate and "
                       "--slurp, as references/snapshots.md shows." % len(rows))
    kept = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise BadInput("Row %d of %s is not an object." % (index + 1, label))
        if spec.convert is not None:
            row = spec.convert(row)
        _checked(row, spec, "Row %d of %s" % (index + 1, label))
        kept.append(_pick(row, spec.fields))
    return kept


def problem(snapshot, provider, operation):
    """Why an existing snapshot file cannot take this operation, or None."""
    if not isinstance(snapshot, dict):
        return "is not a JSON object"
    if snapshot.get("provider") != provider:
        return "holds settings for %s, not %s" % (json.dumps(snapshot.get("provider")), provider)
    operations = snapshot.get("operations", [])
    if not isinstance(operations, list) or not all(isinstance(item, str) for item in operations):
        return "has an operations entry that is not a list of names"
    node = snapshot.get("items", {})
    spec = OPERATIONS[(provider, operation)]
    for key in spec.path[:-1]:
        if not isinstance(node, dict):
            return "has items that are not an object"
        node = node.get(key, {})
    if not isinstance(node, dict):
        return "has items that are not an object"
    current = node.get(spec.path[-1])
    if current is None:
        return None
    if spec.shape == "object" and not isinstance(current, dict):
        return "holds a %s that is not an object" % spec.path[-1]
    if spec.shape != "object" and not isinstance(current, list):
        return "holds a %s that is not a list" % spec.path[-1]
    if spec.partition and not all(isinstance(row, dict) for row in current):
        return "holds %s rows that are not objects" % spec.path[-1]
    return None


def apply(snapshot, provider, operation, value, source, collected_at):
    """Put the value in the snapshot, replacing what this operation stored before. value None: the provider refused
    in a way that answers the question (REFUSALS), recorded in place of the value; a value read later replaces it."""
    if snapshot is None:
        snapshot = {"provider": provider, "operations": [], "items": {}}
    snapshot["source"] = source
    snapshot["collected_at"] = collected_at
    operations = [name for name in snapshot.get("operations") or [] if name != operation]
    snapshot["operations"] = sorted(operations + [operation])
    if not isinstance(snapshot.get("items"), dict):
        snapshot["items"] = {}
    items = snapshot["items"]
    spec = OPERATIONS[(provider, operation)]
    for key in spec.path[:-1]:
        if not isinstance(items.get(key), dict):
            items[key] = {}
        items = items[key]
    if (provider, operation) in REFUSALS:
        _message, field, mark, _said = REFUSALS[(provider, operation)]
        if value is None:
            items.pop(spec.path[-1], None)
            items[field] = mark
            return snapshot
        items.pop(field, None)
    value = redact.redact_deep(value)
    if spec.partition:
        field, mine = spec.partition
        others = [row for row in items.get(spec.path[-1]) or [] if row.get(field) != mine]
        value = others + value
    items[spec.path[-1]] = value
    return snapshot


@contextlib.contextmanager
def locked(path):
    """Hold PATH.lock while reading and replacing PATH, so overlapping runs cannot lose each other's work."""
    lock = path + ".lock"
    deadline = time.monotonic() + LOCK_WAIT
    while True:
        try:
            handle = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except (FileExistsError, PermissionError):
            try:
                if time.time() - os.path.getmtime(lock) > LOCK_STALE:
                    os.remove(lock)
                    continue
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise BadInput("Another snapshot.py run has held %s for %d seconds. Run the commands one at a "
                               "time, or delete the lock file if no run is going." % (lock, LOCK_WAIT))
            time.sleep(0.05)
    os.close(handle)
    try:
        yield
    finally:
        try:
            os.remove(lock)
        except OSError:
            pass


def write(snapshot, path):
    """Replace the file in one step, so a failed write never leaves half a snapshot or a stray temporary file. The
    folder is checked first: no link where the file goes (lib.outfile); the replace itself never follows one."""
    folder, name = os.path.split(os.path.abspath(path))
    outfile.check(path, folder)
    handle, temporary = tempfile.mkstemp(dir=folder, prefix=name + ".", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(jsonio.dumps(snapshot))
        for attempt in range(20):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                if attempt == 19:
                    raise
                time.sleep(0.05)
    except BaseException:
        if os.path.exists(temporary):
            os.remove(temporary)
        raise


def read_input(path):
    """The command's output as text: the file, or standard input, decoded as UTF-8 whatever the console uses."""
    if path:
        with open(path, "rb") as handle:
            data = handle.read()
    else:
        stream = getattr(sys.stdin, "buffer", None)
        data = stream.read() if stream is not None else sys.stdin.read().encode("utf-8")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise BadInput("The input is not UTF-8 text.")


def safe_output():
    """Never crash on a console that cannot show a character: escape it instead."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")


def main(argv=None):
    safe_output()
    parser = argparse.ArgumentParser(description="Keep the fields the checks read from a provider command's output.")
    parser.add_argument("--out", required=True, help="the snapshots folder, usually .stillopen/snapshots")
    parser.add_argument("provider", choices=PROVIDERS)
    parser.add_argument("operation")
    parser.add_argument("--input", help="read this file instead of standard input")
    parser.add_argument("--source", choices=("cli", "mcp"), default="cli", help="how the settings were read")
    parser.add_argument("--date", help="ISO time of the reading (default now, UTC)")
    args = parser.parse_args(argv)
    if (args.provider, args.operation) not in OPERATIONS:
        known = ", ".join(op for provider, op in sorted(OPERATIONS) if provider == args.provider)
        print("Unknown operation %s for %s. Known: %s." % (args.operation, args.provider, known), file=sys.stderr)
        return 2
    path = os.path.join(args.out, args.provider + ".json")
    try:
        if os.path.exists(args.out) and not os.path.isdir(args.out):
            raise BadInput("%s is not a folder." % args.out)
        if os.path.exists(path) and not os.path.isfile(path):
            raise BadInput("%s is not a file." % path)
        spec = OPERATIONS[(args.provider, args.operation)]
        try:
            # A file named inside the project whose real path is outside it is never opened (lib.context.guarded).
            text = read_input(context.guarded(args.input) if args.input else None)
        except ValueError as exc:
            raise BadInput(str(exc))
        data = parse_lines(text) if spec.lines else parse(text)
        refused = refusal(args.provider, args.operation, data)
        value = None if refused else extract(args.provider, args.operation, data)
        outfile.prepare(args.out)
        # Before the snapshot already there is read: one that is a link (or a junction, or a hard link) is neither read
        # nor written, so its target's content never reaches this run.
        outfile.check(path, args.out)
        collected_at = args.date or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with locked(path):
            existing = None
            if os.path.isfile(path):
                try:
                    existing = jsonio.load(path)
                except ValueError:
                    raise BadInput("%s is not valid JSON. Move it away and run again." % path)
                reason = problem(existing, args.provider, args.operation)
                if reason:
                    raise BadInput("%s %s. Move it away and run again." % (path, reason))
            write(apply(existing, args.provider, args.operation, value, args.source, collected_at), path)
    except (BadInput, outfile.LinkedOutput, OSError) as exc:
        print("Nothing written: %s" % exc, file=sys.stderr)
        return 2
    except RecursionError:
        print("Nothing written: the input is nested too deeply to be a provider's answer.", file=sys.stderr)
        return 2
    if refused:
        print("%s %s: %s, recorded in %s" % (args.provider, args.operation, REFUSALS[(args.provider, args.operation)][3],
                                             path))
        return 0
    count = len(value) if isinstance(value, list) else len(value.keys())
    print("%s %s: kept %d %s in %s" % (args.provider, args.operation, count,
                                       "rows" if isinstance(value, list) else "settings", path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
