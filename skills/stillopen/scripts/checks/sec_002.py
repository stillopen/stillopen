"""SEC-002: privileged keys spread outside the server's secret store.

- literal: a privileged key in a real format (a Supabase service-role JWT or sb_secret_
  key, a Stripe live secret or restricted key) written into code, scripts or config
  files. Env files and client code are SEC-001's and are skipped. A committed key is
  leaked wherever it sits, so comments count here;
- ci: a GitHub workflow that sets a privileged secret (service role, secret key, private
  key, admin, master, database URL) in workflow-level or job-level env, so every step
  gets it, when one of those steps runs a third-party action.
"""
import base64
import binascii
import json
import re

from checks import sec_001
from lib import events, finding, redact, trace, workflows

CHECK_ID = "SEC-002"
PRIVILEGED_KINDS = frozenset(("Supabase service-role key", "Supabase secret key", "Stripe live secret key",
                              "Stripe restricted key"))
_CANDIDATE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
                        r"|sb_secret_[0-9A-Za-z_\-]{10,}|[sr]k_live_[0-9A-Za-z]{10,}")
_TEXT_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".json", ".yml", ".yaml", ".toml", ".sh", ".bash",
              ".zsh", ".ps1", ".ini", ".cfg", ".conf", ".tf", ".tfvars", ".rb", ".go", ".php", ".java", ".kt", ".cs",
              ".sql", ".xml", ".properties", ".txt")
_LOCKFILES = frozenset(("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock"))
_PRIVILEGED_WORDS = frozenset(("service", "secret", "private", "admin", "master", "root"))
_PLACEHOLDER = re.compile(r"(?i)x{6,}|0{8,}|your|example|dummy|fake|placeholder|redacted|changeme|replace")
_FIRST_PARTY = frozenset(("actions", "github"))
_PLAIN = {
    "ci": dict(
        headline="A CI job hands a secret key to tools that do not need it",
        risk="One of your CI workflows gives a secret key to every step, including outside tools, so any of them "
             "could leak or misuse it."),
}


def privileged(name):
    """True for secret names like SUPABASE_SERVICE_ROLE_KEY, STRIPE_SECRET_KEY or DATABASE_URL."""
    found = set(events.words(name))
    return bool(found & _PRIVILEGED_WORDS) or bool(found & {"database", "db"} and found & {"url", "uri", "password"})


def _third_party(uses):
    owner = workflows.action_owner(uses)
    return owner is not None and owner not in _FIRST_PARTY


def run(ctx, spec):
    findings = []
    vite = any(sec_001._VITE_CONFIG.match(rel) for rel in ctx.files)
    for rel in ctx.files:
        base = rel.rsplit("/", 1)[-1]
        if not rel.endswith(_TEXT_EXTS) or base in _LOCKFILES or events.is_test(rel):
            continue
        if sec_001._ENV_FILE.match(base):
            continue
        if rel.endswith(sec_001.JS_EXTS) and sec_001._client_line(rel, ctx.tokens(rel), vite) is not None:
            continue
        found = _literal(ctx, spec, rel)
        if found:
            findings.append(found)
    unread = []
    for rel in ctx.files:
        if rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
            try:
                doc = workflows.load(ctx.read(rel))
            except workflows.WorkflowError as exc:
                unread.append("%s (%s)" % (rel, exc))
                continue
            findings += _broad_env(ctx, spec, rel, doc)
    if not findings and unread:
        return finding.result(CHECK_ID, "could_not_check", "Could not read %s." % ", ".join(unread))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _jwt_claims(value):
    parts = value.split(".")
    if len(parts) != 3:
        return {}
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, binascii.Error):
        return {}
    return claims if isinstance(claims, dict) else {}


def placeholder(value):
    """True for keys that are not real: sk_live_XXXX..., sk_live_0000..., or Supabase's published local-dev key."""
    if value.startswith("eyJ"):
        return _jwt_claims(value).get("iss") == "supabase-demo"
    tail = value.split("_", 2)[-1]
    return len(set(tail)) <= 3 or bool(_PLACEHOLDER.search(tail))


def _literal(ctx, spec, rel):
    raw = ctx.read(rel)
    for match in _CANDIDATE.finditer(raw):
        value = match.group(0)
        kind = redact.secret_kind(value)
        if kind not in PRIVILEGED_KINDS or value.startswith("rk_test_") or placeholder(value):
            continue
        line = raw.count("\n", 0, match.start()) + 1
        here = ctx.location(rel, line)
        plain = sec_001._plain(kind)
        return finding.make_finding(
            spec, [here], "code", key="literal",
            actually="A %s is written into %s." % (kind, rel),
            trace_steps=[trace.step("flaw", "A %s is written into the file" % plain, here),
                         trace.step("impact", "Anyone who can read the repository, or a copy of it, can use the key "
                                              "with full rights")],
            headline="Your %s is saved in your code" % plain,
            risk="Anyone who can read your code, or any tool you share it with, can copy the key and use it.")
    return None


def _broad_env(ctx, spec, rel, doc):
    jobs = workflows.jobs(doc)
    found = []
    scopes = [("the workflow", workflows.env_entries(doc), [step for _id, job in jobs for step in workflows.steps(job)])]
    scopes += [("job %s" % job_id, workflows.env_entries(job), workflows.steps(job)) for job_id, job in jobs]
    for scope, entries, steps in scopes:
        outside = [step.get("uses").text() for step in steps
                   if step.get("uses") is not None and _third_party(step.get("uses").text())]
        if not outside:
            continue
        for name, value, line in entries:
            secrets = [secret for secret in workflows.secret_names(value) if privileged(secret)]
            if not secrets:
                continue
            vendors = {events.words(item)[0] for item in secrets + [name] if events.words(item)}
            strangers = [uses for uses in outside if workflows.action_owner(uses) not in vendors]
            if not strangers:
                continue
            here = ctx.location(rel, line)
            found.append(finding.make_finding(
                spec, [here], "code", key="ci:%d" % line,
                actually="%s sets %s for every step of %s, including %s, which does not need it." % (
                    rel, name, scope, strangers[0]),
                trace_steps=[trace.step("flaw", "%s is set for every step of %s" % (name, scope), here),
                             trace.step("impact", "Third-party actions such as %s can read it" % strangers[0])],
                **_PLAIN["ci"]))
    return found
