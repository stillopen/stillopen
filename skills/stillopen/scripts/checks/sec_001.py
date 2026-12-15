"""SEC-001: secrets in client bundles, public-prefixed env vars or committed env files.

An example env file (.env.example and the like) is committed on purpose: only a value in it
that is a real key, and no Stripe test-mode key, is reported (_env_template).

A value that is not a real key (sk_test_XXXX..., a run of zeros, "your-key-here", Supabase's
published local-dev key) is no secret anywhere (placeholder).

A public-prefixed name counts when it holds SECRET, SERVICE_ROLE, PRIVATE_KEY or PASSWORD,
unless it names a switch (_secret_name): it starts with DISABLE_ or ENABLE_, or ends in
_SIGNUP, _SIGNIN, _ENABLED or _DISABLED (NEXT_PUBLIC_DISABLE_EMAIL_PASSWORD_SIGNUP, where
EMAIL_PASSWORD names a way to log in), and does not end in SECRET, PASSWORD or KEY. Names in
a TypeScript declaration file (.d.ts) are left out: a declaration holds no value.
"""
import base64
import binascii
import json
import re

from lib import finding, gitignore, jslex, redact, trace
from lib.context import JS_EXTS

CHECK_ID = "SEC-001"
_ENV_FILE = re.compile(r"^\.env(?:\.[A-Za-z0-9_.-]+)?$")
_ENV_TEMPLATE = re.compile(r"\.(?:example|sample|template|dist|defaults?)$")
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
_PUBLIC_PREFIXES = ("NEXT_PUBLIC_", "VITE_", "REACT_APP_", "EXPO_PUBLIC_", "NUXT_PUBLIC_",
                    "GATSBY_", "PUBLIC_")
_SECRET_NAME = re.compile(r"SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD")
_SWITCH_FIRST = frozenset(("DISABLE", "ENABLE"))
_SWITCH_LAST = frozenset(("SIGNUP", "SIGNIN", "ENABLED", "DISABLED"))
_SECRET_LAST = frozenset(("SECRET", "PASSWORD", "KEY"))
_DECLARATIONS = (".d.ts", ".d.mts", ".d.cts")
_VITE_CONFIG = re.compile(r"^vite\.config\.[cm]?[jt]s$")
_PLAIN_KIND = {
    "Supabase service-role key": "database master key",
    "Stripe live secret key": "Stripe secret key",
    "Stripe test secret key": "Stripe test key",
    "Stripe restricted key": "Stripe key",
    "Stripe webhook signing secret": "Stripe signing secret",
    "Supabase secret key": "Supabase secret key",
    "AWS access key id": "AWS key",
    "GitHub token": "GitHub key",
}


def _plain(kind):
    return _PLAIN_KIND.get(kind, "secret key")


_PLACEHOLDER = re.compile(r"(?i)x{6,}|0{8,}|your|example|dummy|fake|placeholder|redacted|changeme|replace")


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


def _real_kind(value):
    """The kind of secret a value is (lib.redact.secret_kind), or None for one that is not real (placeholder)."""
    kind = redact.secret_kind(value) if value else None
    return None if kind is None or placeholder(value) else kind


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _public_prefix(name):
    for prefix in _PUBLIC_PREFIXES:
        if name.startswith(prefix):
            return prefix
    return None


def _secret_name(name):
    """True for a public-prefixed name that holds a secret's word and is no switch (DISABLE_..._SIGNUP)."""
    prefix = _public_prefix(name)
    if not prefix or not _SECRET_NAME.search(name[len(prefix):]):
        return False
    words = [word for word in name[len(prefix):].upper().split("_") if word]
    switch = bool(words) and (words[0] in _SWITCH_FIRST or words[-1] in _SWITCH_LAST)
    return not switch or words[-1] in _SECRET_LAST


def _env_value(raw):
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value.split(" #", 1)[0].rstrip()


def _client_line(rel, tokens, vite):
    """The line that makes a file client code, or None when it is not client code."""
    if jslex.has_directive(tokens, "use client"):
        return tokens[0].line
    parts = rel.split("/")
    if parts[0] == "public":
        return 1
    pages = parts[1:] if parts[0] == "src" else parts
    if pages and pages[0] == "pages" and (len(pages) < 2 or pages[1] != "api"):
        return 1
    return 1 if vite and parts[0] == "src" else None


def run(ctx, spec):
    rules = gitignore.load(ctx)
    vite = any(_VITE_CONFIG.match(rel) for rel in ctx.files)
    findings = []
    public = {}
    for rel in ctx.files:
        base = rel.rsplit("/", 1)[-1]
        if _ENV_FILE.match(base) and _ENV_TEMPLATE.search(base):
            findings += _env_template(ctx, spec, rel, rules)
        elif _ENV_FILE.match(base):
            findings += _env_file(ctx, spec, rel, rules, public)
        elif rel.endswith(JS_EXTS):
            findings += _code_file(ctx, spec, rel, vite, public)
    for name, (rel, line, kind) in sorted(public.items(), key=lambda item: (item[1][0], item[1][1], item[0])):
        findings.append(_public_name(ctx, spec, name, rel, line, kind))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _public_name(ctx, spec, name, rel, line, kind):
    prefix = _public_prefix(name)
    tail = ", and it holds a %s" % kind if kind else ""
    loc = ctx.location(rel, line)
    return finding.make_finding(
        spec, [loc], "code", key="public-name:" + name,
        title="Secret exposed through a public-prefixed variable",
        should="Only publishable values use a public prefix; server secrets are read on the server under a plain name.",
        actually="%s is public-prefixed, so the build copies it into the browser bundle%s." % (name, tail),
        confidence="high" if kind else "medium",
        headline=("Your %s is sent to every visitor" % _plain(kind)) if kind
        else "A secret setting is sent to every visitor",
        risk="Anything named with %s is copied into your website, where anyone can read it." % prefix,
        fix_prompt="Fix {check_id}: rename %s so it has no public prefix, read it only on the server, "
                   "and rotate the key." % name,
        trace_steps=[
            trace.step("flaw", "%s has a public prefix" % name, loc),
            trace.step("impact", "The build copies it into the JavaScript every visitor downloads"),
        ],
    )


def _env_file(ctx, spec, rel, rules, public):
    secrets = []
    for number, line in enumerate(ctx.read(rel).split("\n"), start=1):
        match = _ENV_LINE.match(line)
        if not match:
            continue
        name, value = match.group(1), _env_value(match.group(2))
        kind = _real_kind(value)
        if _secret_name(name) or (kind and _public_prefix(name)):
            public.setdefault(name, (rel, number, kind))
        if kind:
            secrets.append((number, kind))
    if not secrets or gitignore.ignored(rules, rel):
        return []
    kinds = sorted({kind for _, kind in secrets})
    count = len(secrets)
    loc = ctx.location(rel, secrets[0][0])
    ignore_loc = ctx.location(".gitignore", 1) if ".gitignore" in ctx.files else None
    return [finding.make_finding(
        spec, [loc], "code", key="env-file",
        title="Secrets committed in an env file",
        should="Env files with real values stay out of the repository; only an example file with empty values is committed.",
        actually="%s holds %d secret value%s (%s) and no .gitignore rule covers it."
        % (rel, count, "" if count == 1 else "s", ", ".join(kinds)),
        headline="Secret keys are saved in your code repository",
        risk="Anyone who can see your code can copy your %s." % _and(sorted({_plain(k) for k in kinds})),
        fix_prompt="Fix {check_id}: remove {path} from git, add it to .gitignore, commit an example "
                   "file with empty values, and rotate the keys it held.",
        trace_steps=[
            trace.step("flaw", "%d secret value%s saved in %s" % (count, "s are" if count != 1 else " is", rel), loc),
            trace.step("missing", "No .gitignore rule keeps %s out of the repository" % rel, ignore_loc,
                       searched=[rel, ".env*"]),
            trace.step("impact", "Anyone who can read the repository can copy the keys"),
        ],
    )]


def _env_template(ctx, spec, rel, rules):
    """An example env file (.env.example and the like) is committed on purpose, with empty values or placeholders: a
    value in a real key's format that is no placeholder is a key leaked through it. Stripe test-mode keys are left
    alone, as examples carry them on purpose, and so is a file .gitignore keeps out."""
    secrets = []
    for number, line in enumerate(ctx.read(rel).split("\n"), start=1):
        match = _ENV_LINE.match(line)
        if not match:
            continue
        value = _env_value(match.group(2))
        kind = _real_kind(value)
        if kind and not value.startswith(("sk_test_", "rk_test_")):
            secrets.append((number, kind))
    if not secrets or gitignore.ignored(rules, rel):
        return []
    kinds = sorted({kind for _, kind in secrets})
    count = len(secrets)
    loc = ctx.location(rel, secrets[0][0])
    return [finding.make_finding(
        spec, [loc], "code", key="env-template",
        title="Real secret in an example env file",
        should="An example env file holds only empty values or placeholders; real keys stay out of the repository.",
        actually="%s, an example file meant to be committed, holds %d real secret value%s (%s)."
        % (rel, count, "" if count == 1 else "s", ", ".join(kinds)),
        headline="A real secret key is saved in your example settings file",
        risk="Anyone who can see your code can copy your %s from the example file." % _and(
            sorted({_plain(k) for k in kinds})),
        fix_prompt="Fix {check_id}: in {path} line {line}, replace the real key with an empty value or a "
                   "placeholder, and rotate the key it held.",
        trace_steps=[
            trace.step("flaw", "%d real secret value%s saved in %s" % (count, "s are" if count != 1 else " is", rel),
                       loc),
            trace.step("impact", "Anyone who can read the repository can copy the keys"),
        ],
    )]


def _code_file(ctx, spec, rel, vite, public):
    tokens = ctx.tokens(rel)
    for token in tokens if not rel.endswith(_DECLARATIONS) else ():
        if token.kind == "name" and _secret_name(token.value):
            public.setdefault(token.value, (rel, token.line, None))
    client_line = _client_line(rel, tokens, vite)
    if client_line is None:
        return []
    out = []
    seen = set()
    for token in tokens:
        if token.kind != "str" or token.line in seen:
            continue
        kind = _real_kind(token.value)
        if not kind:
            continue
        seen.add(token.line)
        loc = ctx.location(rel, token.line)
        out.append(finding.make_finding(
            spec, [loc], "code", key="client-literal",
            title="Secret hardcoded in client code",
            should="Client code holds only publishable keys; calls that need a secret go through the server.",
            actually="A %s is hardcoded in %s, which ships to every visitor's browser." % (kind, rel),
            headline="Your %s is visible to every visitor" % _plain(kind),
            risk="It is written into code that every visitor downloads, so anyone can copy it and use it.",
            fix_prompt="Fix {check_id}: remove the secret from {path} at line {line}, move the call that "
                       "needs it to your server, and rotate the key.",
            trace_steps=[
                trace.step("entry", "This file runs in the visitor's browser", ctx.location(rel, client_line)),
                trace.step("flaw", "A %s is written into the code" % _plain(kind), loc),
                trace.step("impact", "Anyone who opens the site can read it in the browser"),
            ],
        ))
    return out
