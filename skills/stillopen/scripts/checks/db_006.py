"""DB-006: storage buckets that anyone can list, or public buckets for private files.

Supabase Storage serves files in a public bucket to anyone with the URL, with no policy
check. Listing a bucket, in a public bucket or not, needs a SELECT policy on
storage.objects, and one that matches the whole bucket lets clients list every object;
in a private bucket it also lets them download every file. Reported:

- listable: a permissive SELECT or ALL policy on storage.objects for everyone (or for any
  signed-in user) whose condition checks only the bucket (no owner, user id or folder).
  Each part of a condition joined by OR is judged alone, so `bucket_id = 'a' or owner =
  auth.uid()` opens bucket a; a restrictive policy opens nothing;
- public: a public bucket whose name says it holds private files (invoices, receipts,
  exports, reports, backups, documents, private, attachments, statements, contracts,
  identity documents).

Code: the migrations, replayed in order. Snapshot: the live buckets and storage policies.
A bucket the code already reports for the same reason is not reported twice.
"""
import re

from lib import finding, migrations, trace

CHECK_ID = "DB-006"
PRIVATE_WORDS = frozenset(("invoice", "invoices", "receipt", "receipts", "export", "exports", "report", "reports",
                           "backup", "backups", "document", "documents", "docs", "private", "attachment",
                           "attachments", "statement", "statements", "contract", "contracts", "kyc", "identity",
                           "passport", "passports", "payslip", "payslips", "tax", "medical", "records"))
_UID = r"auth\s*\.\s*uid\s*\(\s*\)"
_SCOPED = re.compile(
    r"\bowner(?:_id)?\b\s*(?:::\s*\w+\s*)?=(?!=)"
    r"|=\s*\(*\s*(?:select\s+)?\(*\s*(?:" + _UID + r"|\bowner(?:_id)?\b)"
    r"|" + _UID + r"\s*\)*\s*(?:::\s*\w+\s*)?\)*\s*=(?!=)"
    r"|foldername\s*\(\s*name\s*\)\s*\)?\s*\[\s*\d+\s*\]\s*=|=\s*\(*\s*storage\s*\.\s*foldername"
    r"|auth\s*\.\s*jwt\s*\(\s*\)"
    r"|\bname\s+(?:i?like|~)"
    r"|\b(?!foldername\b|filename\b|extension\b|lower\b|upper\b|coalesce\b|length\b)\w+\s*\(\s*name\b",
    re.I)
_SIGNED_IN_ONLY = re.compile(_UID + r"\s*\)*\s*is\s+not\s+null|auth\s*\.\s*role\s*\(\s*\)\s*=\s*'authenticated'",
                             re.I)
_BUCKET = re.compile(r"bucket_id\s*=\s*'([^']+)'", re.I)
_BUCKET_IN = re.compile(r"bucket_id\s+in\s*\(([^)]*)\)", re.I)
_EVERYONE = frozenset(("anon", "public"))
_PLAIN = {
    "listable": dict(
        headline="Anyone can list the files in one of your storage buckets",
        risk="A storage rule lets anyone see every file name in a bucket, and in a private bucket download every file, "
             "without signing in."),
    "listable_signed_in": dict(
        headline="Any signed-in user can list other people's stored files",
        risk="A storage rule lets any signed-in user list every file in a bucket, other users' files included, and "
             "in a private bucket download them."),
    "public": dict(
        headline="Private files are stored in a public bucket",
        risk="A bucket whose name says it holds private files is public, so anyone with a file's link can download "
             "it without signing in."),
}


def private_name(bucket_id):
    return bool(set(re.split(r"[-_.\s]+", (bucket_id or "").lower())) & PRIVATE_WORDS)


def buckets_in(condition):
    """The bucket ids a policy condition names, [] for none, or None when it does not check the bucket at all."""
    names = _BUCKET.findall(condition or "")
    for group in _BUCKET_IN.findall(condition or ""):
        names.extend(re.findall(r"'([^']+)'", group))
    return names if names else (None if "bucket_id" not in (condition or "").lower() else [])


def whole_bucket(condition):
    """True when a storage policy's condition only checks which bucket, not whose file: no owner, user id or folder
    compared, no claim read and no helper function given the file name. `auth.uid() is not null` only says someone
    is signed in."""
    return not _SCOPED.search(condition or "")


def _unwrap(text):
    text = (text or "").strip()
    while text.startswith("(") and migrations._paren_end(text, 0) == len(text) - 1:
        text = text[1:-1].strip()
    return text


def disjuncts(condition):
    """The parts of a condition joined by OR at its top level, outer parentheses taken off and the ORs inside each
    part opened too: `bucket_id = 'a' or owner = auth.uid()` lets every file of bucket a through, whatever the other
    part says. AND binds tighter, so `bucket_id = 'a' and owner = auth.uid() or bucket_id = 'b'` has two parts."""
    text = _unwrap(condition)
    parts, depth, quote, start, k = [], 0, False, 0, 0
    while k < len(text):
        ch = text[k]
        if quote or ch == "'":
            quote = not quote if ch == "'" else quote
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and re.match(r"or\b", text[k:k + 3], re.I) and (k == 0 or not (text[k - 1].isalnum()
                                                                                        or text[k - 1] in "_.")):
            parts.append(text[start:k])
            start = k = k + 2
            continue
        k += 1
    parts.append(text[start:])
    if len(parts) == 1:
        return [text]
    return [inner for part in parts for inner in disjuncts(part)]


def run(ctx, spec):
    findings = []
    reported = set()
    state = migrations.read(ctx)
    for policy in state.policies:
        # a restrictive policy only narrows the permissive ones and lets nobody list anything by itself
        if (policy.schema, policy.table) != ("storage", "objects") or policy.command not in ("select", "all") \
                or not policy.permissive:
            continue
        result = _judge(policy.roles, policy.using, state.buckets)
        for bucket_id, shape, text in result:
            if (bucket_id, "listable") in reported:
                continue
            reported.add((bucket_id, "listable"))
            here = ctx.location(policy.file, policy.line)
            findings.append(_finding(spec, [here], "code", bucket_id, shape, text % ("the policy \"%s\"" % policy.name),
                                     trace.step("flaw", "This policy on storage.objects checks only the bucket",
                                                here)))
    for bucket in sorted(state.buckets.values(), key=lambda b: b.id):
        if bucket.public and private_name(bucket.id):
            reported.add((bucket.id, "public"))
            here = ctx.location(bucket.file, bucket.line)
            findings.append(_finding(spec, [here], "code", bucket.id, "public",
                                     "The bucket %s is public, and its name says it holds private files." % bucket.id,
                                     trace.step("flaw", "The bucket %s is created public" % bucket.id, here)))
    unknown = None
    snapshot = ctx.snapshot("supabase")
    items = snapshot.get("items") if isinstance(snapshot, dict) and isinstance(snapshot.get("items"), dict) else {}
    database = items.get("database")
    if isinstance(database, dict) and isinstance(database.get("buckets"), list) \
            and isinstance(database.get("storage_policies"), list):
        findings.extend(_live(spec, database, reported))
    elif snapshot is not None:
        unknown = "The Supabase snapshot does not record the live storage buckets and policies."
    elif not migrations.files(ctx):
        unknown = "No usable SQL migrations and no Supabase snapshot were found, so the storage buckets and policies were not read."
    if not findings and unknown:
        return finding.result(CHECK_ID, "could_not_check", unknown)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


class _Bucket:
    def __init__(self, bucket_id, public):
        self.id, self.public = bucket_id, public


def _judge(roles, condition, buckets):
    """[(bucket id, shape, actually text with a %s for the rule)] for a storage SELECT policy that lists a whole bucket.
    Each part of a condition joined by OR is judged alone; when there are several, a part counts only when it names
    its buckets or is plainly true, so a part such as `is_admin()` beside a scoped one is not read as opening all."""
    roles = {str(role).lower() for role in roles}
    parts = disjuncts(condition) if condition is not None else [condition]
    found = {}
    for part in parts:
        if len(parts) > 1 and not (buckets_in(part) or _unwrap(part).lower() == "true"):
            continue
        for bucket_id, everyone in _judge_part(roles, part, buckets):
            if bucket_id not in found or everyone:
                found[bucket_id] = everyone
    result = []
    for bucket_id, everyone in found.items():
        bucket = buckets.get(bucket_id)
        public = bool(bucket and bucket.public)
        who = "anyone" if everyone else "any signed-in user"
        what = "list every file in %s" % bucket_id if public else "list and download every file in %s" % bucket_id
        result.append((bucket_id, "listable" if everyone else "listable_signed_in", "%%s lets %s %s." % (who, what)))
    return result


def _judge_part(roles, condition, buckets):
    """[(bucket id, open to everyone)] for one part of a condition that lets a whole bucket through."""
    everyone = bool(roles & _EVERYONE) and not _SIGNED_IN_ONLY.search(condition or "")
    if not everyone and roles & _EVERYONE:
        roles = roles | {"authenticated"}
    if not (everyone or "authenticated" in roles) or not whole_bucket(condition):
        return []
    names = buckets_in(condition)
    if names is None:
        names = sorted(buckets) or ["every bucket"]
    return [(bucket_id, everyone) for bucket_id in names]


def _finding(spec, locations, kind, bucket_id, shape, actually, flaw):
    severity = "high" if shape == "listable" and "download" in actually else None
    overrides = {"severity": severity} if severity else {}
    impact = {"listable": "Anyone can read the bucket's file names, and fetch every file it lets them read",
              "listable_signed_in": "Any account, including one an attacker makes, can read other users' files",
              "public": "Anyone who gets or guesses a file's link downloads it without signing in"}[shape]
    return finding.make_finding(spec, locations, kind, key="%s:%s:%s" % (kind, shape, bucket_id),
                                actually=actually[0].upper() + actually[1:],
                                trace_steps=[flaw, trace.step("impact", impact)], **dict(_PLAIN[shape], **overrides))


def _live(spec, database, reported):
    found = []
    buckets = {}
    for row in database["buckets"]:
        if isinstance(row, dict) and row.get("id"):
            buckets[row["id"]] = _Bucket(row["id"], bool(row.get("public")))
    for policy in database["storage_policies"]:
        if not isinstance(policy, dict) or str(policy.get("command") or "").lower() not in ("select", "all") \
                or str(policy.get("permissive") or "").upper() == "RESTRICTIVE":
            continue
        for bucket_id, shape, text in _judge(policy.get("roles") or ["public"], policy.get("using"), buckets):
            if (bucket_id, "listable") in reported:
                continue
            reported.add((bucket_id, "listable"))
            where = finding.location("config", "supabase: database.storage_policies.%s" % policy.get("name"), 1,
                                     "command: %s\nroles: %s\nusing: %s" % (policy.get("command"), ", ".join(
                                         policy.get("roles") or ["public"]), policy.get("using")), 1)
            found.append(_finding(spec, [where], "config", bucket_id, shape,
                                  text % ("the live policy \"%s\"" % policy.get("name")),
                                  trace.step("setting", "The live policy checks only the bucket", where)))
    for bucket in sorted(buckets.values(), key=lambda b: b.id):
        if bucket.public and private_name(bucket.id) and (bucket.id, "public") not in reported:
            reported.add((bucket.id, "public"))
            where = finding.location("config", "supabase: database.buckets.%s" % bucket.id, 1, "public: true", 1)
            found.append(_finding(spec, [where], "config", bucket.id, "public",
                                  "The live bucket %s is public, and its name says it holds private files." % bucket.id,
                                  trace.step("setting", "The live bucket %s is public" % bucket.id, where)))
    return found
