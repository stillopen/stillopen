"""Secret redaction and secret-shape classification.

redact_text makes two passes over a piece of text.

- By shape: a value with a known prefix (sk_live_, whsec_, eyJ and so on), a PEM block, the
  password in a URL, a Slack or Discord webhook address, or a long mix of letters and digits
  assigned to a secret-looking name. It keeps its prefix and last four characters; one too
  short to keep a tail loses everything after the prefix. Publishable keys (pk_live_,
  sb_publishable_) are public by design and left alone.
- By where it sits, whatever it looks like: a literal assigned or mapped to a name that holds
  a secret (`name = "value"`, `name: "value"`, `"name": "value"`, `NAME=value`, `NAME = value`,
  `name="value"`, `--name value`, `--name=value`, `config['NAME'] = "value"`, a YAML block, a
  triple-quoted or wrapped string), a header that carries a credential (Authorization,
  X-Api-Key, X-Auth-Token, Cookie, Set-Cookie: anywhere on a line, in a setter such as
  headers.set(...), or as a key), a bare `Bearer <value>`, and a query, fragment or form
  parameter with a secret name. It becomes [redacted], with no characters kept, because a short
  secret's last four characters are most of it.

A name holds a secret when one of its parts (split at `_`, `-`, `.` and camel case) is
password, passwd, pwd, pw, pass, passphrase, passcode, secret, token, credential(s), creds,
auth or dsn, or two parts make api key, access key, private key, signing key, encryption key,
session key, service key, master key, jwt key, hmac key, app key, service role or connection
string; pin counts only as the whole name. Names that describe a secret rather than hold one
are left alone: those ending in a word such as length, max, policy, pattern, label,
placeholder, hint, field, input, url, path, file, header, type, name, expires, ttl,
requirements, algorithm, strategy or refresh, those ending in id (an identifier such as
api_key_id or AWS_ACCESS_KEY_ID, whose value is still redacted by its shape) or by (who:
managed_by), the user's typing (confirm_password, show_password, reset_password_*), and counts
of model tokens (max_tokens, prompt_tokens).
Values that are not literals are left alone too: identifiers, calls, environment lookups,
template placeholders, empty strings, the obvious stand-ins (<...>, xxx, ***), words such as
true, include or bcrypt, a working directory under PWD, a version under PIN, and a value the
shape pass has already redacted whole.

redact_deep also redacts by key: a string under a key that names a secret becomes [redacted],
the credential under an Authorization key is redacted after its scheme, a cookie keeps only its
names, a {name, value} pair and a flat list of header names and values are read the same way.

Every pattern here runs in linear time: a run that must be followed by something is taken whole
with a lookahead and a backreference, so the engine never backtracks into it; a value is read
at most MAX_VALUE characters at a time before it is judged; and the checks on a value are
linear.
"""
import base64
import functools
import json
import re
from urllib.parse import unquote

ELLIPSIS = "\u2026"
REDACTED = "[redacted]"
MAX_VALUE = 4096        # characters of a value read before it is judged

# Each known shape: `pre` is kept, `val` keeps only its last four characters.
_KNOWN = (
    re.compile(r"\b(?P<pre>(?:sk|rk|ek|sk_org)_(?:live|test)_)(?P<val>[0-9A-Za-z]{10,})"),
    re.compile(r"\b(?P<pre>whsec_)(?P<val>[0-9A-Za-z+/=]{10,})"),
    re.compile(r"\b(?P<pre>sb_secret_)(?P<val>[0-9A-Za-z_\-]{10,})"),
    re.compile(r"\b(?P<pre>sbp_)(?P<val>[0-9A-Za-z_]{20,})"),
    re.compile(r"\b(?P<pre>github_pat_)(?P<val>[0-9A-Za-z_]{20,})"),
    re.compile(r"\b(?P<pre>gh[pousr]_)(?P<val>[0-9A-Za-z]{20,})"),
    re.compile(r"\b(?P<pre>AKIA|ASIA)(?P<val>[0-9A-Z]{16})(?![0-9A-Z])"),
    # A JWT. It starts where a run of its characters starts, and a part never holds a dot, so each is taken whole.
    re.compile(r"(?<![0-9A-Za-z_\-])(?P<pre>eyJ)(?P<val>(?=(?P<a>[0-9A-Za-z_\-]{6,}))(?P=a)\.eyJ"
               r"(?=(?P<b>[0-9A-Za-z_\-]{6,}))(?P=b)\.[0-9A-Za-z_\-]{6,})"),
    # Webhook addresses that work for anyone who holds them.
    re.compile(r"(?i)(?<![\w.\-])(?P<pre>https://hooks\.slack\.com/(?:services|workflows|triggers)/)"
               r"(?P<val>[0-9A-Za-z_/\-]{10,})"),
    re.compile(r"(?i)(?<![\w.\-])(?P<pre>https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/)"
               r"(?P<val>[0-9A-Za-z_/\-]{10,})"),
    # Other services' keys, known by their prefixes: Anthropic, OpenAI, Slack, GitLab, npm, SendGrid and Resend.
    re.compile(r"(?<![\w\-])(?P<pre>sk-ant-[a-z]{3,8}[0-9]{2}-)(?P<val>[0-9A-Za-z_\-]{20,})"),
    re.compile(r"(?<![\w\-])(?P<pre>sk-(?:proj|svcacct|admin)-)(?P<val>[0-9A-Za-z_\-]{20,})"),
    re.compile(r"(?<![\w\-])(?P<pre>sk-)(?P<val>[0-9A-Za-z]{32,})(?![\w\-])"),
    re.compile(r"(?<![\w\-])(?P<pre>xox[abposr]-)(?P<val>[0-9A-Za-z\-]{10,})"),
    re.compile(r"(?<![\w\-])(?P<pre>glpat-)(?P<val>[0-9A-Za-z_\-]{20,})"),
    re.compile(r"(?<![\w\-])(?P<pre>npm_)(?P<val>[0-9A-Za-z]{36})(?![0-9A-Za-z])"),
    re.compile(r"(?<![\w\-.])(?P<pre>SG\.)(?P<val>[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43})"),
    re.compile(r"(?<![\w\-])(?P<pre>re_)(?P<val>[0-9A-Za-z]{8}_[0-9A-Za-z]{16,})"),
) + tuple(re.compile(r"(?<![\w\-])(?P<pre>%s)(?P<val>%s)" % shape) for shape in (
    # Google: an API key, an OAuth client's secret, an access token and a refresh token.
    (r"AIza", r"[0-9A-Za-z_\-]{35}"), (r"GOCSPX-", r"[0-9A-Za-z_\-]{20,}"), (r"ya29\.", r"[0-9A-Za-z_\-]{20,}"),
    (r"1//0", r"[0-9A-Za-z_\-]{30,}"),
    # AI services: Hugging Face, Groq, xAI, OpenRouter, Replicate, Perplexity.
    (r"hf_", r"[0-9A-Za-z]{30,}"), (r"gsk_", r"[0-9A-Za-z]{40,}"), (r"xai-", r"[0-9A-Za-z]{40,}"),
    (r"sk-or-(?:v[0-9]-)?", r"[0-9A-Za-z]{32,}"), (r"r8_", r"[0-9A-Za-z]{30,}"), (r"pplx-", r"[0-9A-Za-z]{32,}"),
    # Hosting, data and deploys: DigitalOcean, Vercel, Doppler, PlanetScale, Databricks, Docker Hub, npm's sibling PyPI,
    # Tailscale, Grafana.
    (r"do[oprt]_v1_", r"[0-9a-f]{40,}"), (r"vercel_blob_rw_", r"[0-9A-Za-z_]{20,}"), (r"vc[a-z]_", r"[0-9A-Za-z]{24,}"),
    (r"dp\.(?:pt|st|ct|sa|scim|audit)\.", r"[0-9A-Za-z_.\-]{30,}"), (r"pscale_(?:tkn|pw|oauth)_", r"[0-9A-Za-z_.\-]{30,}"),
    (r"dapi", r"[0-9a-f]{32}(?:-[0-9])?(?![0-9A-Za-z])"), (r"dckr_(?:pat|oat)_", r"[0-9A-Za-z_\-]{20,}"),
    (r"pypi-", r"[0-9A-Za-z_\-]{50,}"), (r"tskey-[a-z]{3,10}-", r"[0-9A-Za-z\-]{20,}"),
    (r"gl(?:sa|c)_", r"[0-9A-Za-z_+/=]{30,}"),
    # Payments, shops, mail and messages: Polar, Square, Shopify, Mailgun, Brevo, Twilio, Slack's app token, Telegram.
    (r"polar_[a-z]{2,6}_", r"[0-9A-Za-z_\-]{20,}"), (r"EAAA", r"[0-9A-Za-z_\-]{50,}"), (r"sq0[a-z]{3}-", r"[0-9A-Za-z_\-]{22,}"),
    (r"shp(?:at|ca|pa|ss|ua)_", r"[0-9A-Fa-f]{32}"), (r"key-", r"[0-9a-f]{32}(?![0-9A-Za-z])"), (r"xkeysib-", r"[0-9A-Za-z\-]{40,}"),
    (r"SK", r"[0-9a-f]{32}(?![0-9A-Za-z])"), (r"xapp-", r"[0-9A-Za-z\-]{30,}"), (r"[0-9]{8,10}:AA", r"[0-9A-Za-z_\-]{33}"),
    # Tools: Linear, Notion, Sentry, PostHog's personal key, Airtable, Figma.
    (r"lin_(?:api|oauth)_", r"[0-9A-Za-z]{32,}"), (r"ntn_", r"[0-9A-Za-z]{40,}"), (r"sntry[su]_", r"[0-9A-Za-z_+/=\-]{40,}"),
    (r"phx_", r"[0-9A-Za-z]{40,}"), (r"pat[0-9A-Za-z]{14}\.", r"[0-9a-f]{64}"), (r"fig[dour]_", r"[0-9A-Za-z_\-]{40,}"),
))
# The start of a URL, the user information and host after it read ahead (never taken, so a URL inside it is read too):
# scheme://user:password@host, or scheme:\/\/ as JSON can escape it. The password runs from the user's first colon
# to the authority's last @, as a URL parser reads it (a user named by an email address, a password holding @).
_USERINFO = re.compile(r"(?i)(?<![a-z0-9+.\-])[a-z](?=(?P<s>[a-z0-9+.\-]*))(?P=s):(?:\\?/){2}"
                       r"(?=(?P<auth>[^\s/\\'\"<>]*))")
_PEM = re.compile(r"-----BEGIN ([A-Z ]*)PRIVATE KEY( BLOCK|)-----.*?(?:-----END \1PRIVATE KEY\2-----|$)", re.S)
# A JWT a line break cut (wrapped by a terminal or a log viewer): its pieces, each at the end of its line, joined.
_JWT_PIECE = re.compile(r"(?<![0-9A-Za-z_\-.])eyJ(?=(?P<a>[0-9A-Za-z_\-.]*))(?P=a)(?=\r?\n)")
_JWT_NEXT = re.compile(r"\r?\n[ \t]*(?=(?P<r>[0-9A-Za-z_\-.]+))(?P=r)")
_JWT_WHOLE = re.compile(r"(?<![0-9A-Za-z_\-])eyJ(?=(?P<a>[0-9A-Za-z_\-]{6,}))(?P=a)\.eyJ"
                        r"(?=(?P<b>[0-9A-Za-z_\-]{6,}))(?P=b)\.[0-9A-Za-z_\-]{6,}")
_PUBLISHABLE = re.compile(r"(?:pk_(?:live|test)_|sb_publishable_)[0-9A-Za-z_\-]{10,}")
_B64_LINE = re.compile(r"^[A-Za-z0-9+/]{48,}={0,2}$", re.M)
_GENERIC = re.compile(
    r"(?i)(?P<head>\b(?=[A-Za-z0-9_]*?(?:secret|token|passw(?:or)?d|api_?key|private_?key|service_?role"
    r"|signing_?key))(?=(?P<word>[A-Za-z0-9_]+))(?P=word)[\"']?\s*[:=]\s*[\"']?)(?P<value>[A-Za-z0-9_\-+/=]{12,})"
)
_JWT = re.compile(r"^eyJ[0-9A-Za-z_\-]+\.(eyJ[0-9A-Za-z_\-]+)\.[0-9A-Za-z_\-]+$")
_SHAPES = (
    (re.compile(r"sk_live_[0-9A-Za-z]{10,}"), "Stripe live secret key"),
    (re.compile(r"sk_test_[0-9A-Za-z]{10,}"), "Stripe test secret key"),
    (re.compile(r"rk_(?:live|test)_[0-9A-Za-z]{10,}"), "Stripe restricted key"),
    (re.compile(r"whsec_[0-9A-Za-z+/=]{10,}"), "Stripe webhook signing secret"),
    (re.compile(r"sb_secret_[0-9A-Za-z_\-]{10,}"), "Supabase secret key"),
    (re.compile(r"sbp_[0-9A-Za-z_]{20,}"), "Supabase access token"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    (re.compile(r"gh[pousr]_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}"), "GitHub token"),
)

# By where a value sits. A name, then what joins it to its value: `name = `, `name: `, `"name": `, `NAME=`,
# `--name `, `--name=`, `['name'] = `.
_KEYED = re.compile(
    r"(?<![\w$.\-])(?P<dash>--)?(?P<open>\\?[\"'`])?(?=(?P<name>[A-Za-z_$][\w$.\-]*))(?P=name)(?P<close>\\?[\"'`])?"
    r"(?P<sub>\])?(?P<sep>(?(dash)(?:=|[ \t]+)|[ \t]*(?:===?|!==?|:=|=>|=|:(?![:/]))[ \t]*))"
)
_HEADER = re.compile(r"(?i)(?<![\w\-])(?P<name>(?:proxy-)?authorization|x-api-key|x-auth-token|x-access-token|api-key"
                     r"|set-cookie|cookies?)(?:\\?[\"'`])?\]?[ \t]*(?:=>|[:=])[ \t]*")
_LABELLED = re.compile(r"(?i)[\"']?\b(?:name|key|header)[\"']?[ \t]*[:=][ \t]*(?P<q>[\"'])(?P<label>[A-Za-z][\w\-.]{0,63})"
                       r"(?P=q)[ \t]*,?[ \t]*[\"']?value[\"']?[ \t]*[:=][ \t]*")
_FLAT = re.compile(r"(?i)(?P<q>[\"'])(?P<label>(?:proxy-)?authorization|x-api-key|x-auth-token|x-access-token|api-key"
                   r"|set-cookie|cookie)(?P=q)[ \t]*,[ \t]*")
_KEY_AFTER = re.compile(r"[ \t]{0,64}[:=]")
# A password on a command line: curl -u user:pass, --user user:pass, mysql -pPASS (attached, as the client takes it).
_USER_FLAG = re.compile(r"(?<![\w\-])(?:-u|--user)(?:[ \t]+|=)[\"']?(?P<user>[^\s:\"'@/]{1,256}):"
                        r"(?P<pw>[^\s\"']{1,4096})")
_MYSQL_FLAG = re.compile(r"(?<![\w\-])(?i:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n]{0,512}?"
                         r"(?<![\w\-])-p(?:(?P<q>[\"'])(?P<quoted>[^\"'\n]{1,4096})(?P=q)"
                         r"|(?P<pw>[^\s\"'\-][^\s\"']{0,4095}))")
_SETTER = re.compile(r"\.(?:set|append|setHeader|header|setRequestHeader)\([ \t]*(?P<q>[\"'`])"
                     r"(?P<name>[A-Za-z][\w\-]{0,63})(?P=q)[ \t]*,[ \t]*")
_BEARER = re.compile(r"(?i)(?<![\w\-])bearer[ \t]+(?P<cred>[A-Za-z0-9\-._~+/]{1,4096}=*)")
_MAYBE = re.compile(r"(?i)pass|pwd|pw\b|secret|token|key|auth|cred|dsn|pin|bearer|conn|role|phrase|cookie|sig|sess|\.sid|-u\b|--user|mysql|mariadb")
_PARTS = re.compile(r"[_\-.\s:$]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_STRING_PREFIX = re.compile(r"[rRbBuUfF]{0,2}(?=\\?[\"'`])")
_QUOTE_BODY = {quote: re.compile(r"(?:[^%s\\\n]|\\.){0,%d}" % (quote, MAX_VALUE)) for quote in ("\"", "'", "`")}
_ESCAPED_BODY = {quote: re.compile(r"(?:[^\\\n]|\\[^%s\n]){0,%d}" % (quote, MAX_VALUE)) for quote in ("\"", "'", "`")}
_TRIPLE_BODY = {quote: re.compile(r"(?:[^%s\\]|\\.|%s(?!%s%s)){0,16384}" % (quote, quote, quote, quote), re.S)
                for quote in ("\"", "'")}
_NUMBER = re.compile(r"(?<![\w.])[0-9](?=(?P<d>[0-9_]{0,%d}))(?P=d)(?![\w.])" % MAX_VALUE)
_LINE_REST = re.compile(r"[^\n]{0,%d}" % MAX_VALUE)
_RUN_TO_EOL = re.compile(r"[^\n]*")
_FLOW_VALUE = re.compile(r"[^,}\]\n]{0,%d}" % MAX_VALUE)
_HEADER_VALUE = re.compile(r"[^\n\"'`]{0,%d}" % MAX_VALUE)
_SHELL_WORD = re.compile(r"[^\s\"'`;&|<>]{0,%d}" % MAX_VALUE)
_QUERY_VALUE = re.compile(r"[^&\s\"'`<>]{0,%d}" % MAX_VALUE)
_PAIR_VALUE = re.compile(r"[^&;\s\"'`<>]{0,%d}" % MAX_VALUE)
_LOGFMT_VALUE = re.compile(r"[^\s,;)&\"'`<>]{0,%d}" % MAX_VALUE)
_RUNS = {}      # each bounded reader's unbounded twin, to carry a redaction to the end of a long value
_PLUS = re.compile(r"(?<![ \t])[ \t]*\+[ \t]*")
_WRAP = re.compile(r"[ \t]*(?:\r?\n[ \t]*){0,2}\(?[ \t]*(?:\r?\n[ \t]*){0,2}")
_LINE_END = re.compile(r"(?<! ) +(?:[A-Z][A-Z0-9_]*=|--(?: |$))|(?<![ \t])[ \t]+#")
_COOKIE_PAIR = re.compile(r"(?<![^=;,\s\"'`])(?P<name>[^=;,\s\"'`]{1,256})[ \t]*=[ \t]*(?P<value>[^;\"'`\n]{0,%d})" % MAX_VALUE)
_SCHEME = re.compile(r"(?<![\w\-.])[A-Za-z](?=(?P<w>[\w\-.]*))(?P=w)[ \t]+(?=\S)")
_ANNOTATION = re.compile(r"\A[A-Za-z_](?=(?P<rest>[\w.\[\], |]*[ \t]))(?P=rest)=(?![=>])[ \t]*")
_CALL = re.compile(r"\A[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*(?:\(|\[)")
_MEMBER = re.compile(r"\A[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+\Z")
_IDENTIFIER = re.compile(r"\A[A-Za-z_$][\w$]*\Z")
_CAMEL = re.compile(r"\A[a-z][a-z0-9]*[A-Z][A-Za-z0-9]*\Z")
_ENV_NAME = re.compile(r"\A[A-Z][A-Z0-9_]*\Z")
_INI_SECTION = re.compile(r"^\[[A-Za-z0-9_.\- ]{1,64}\][ \t]*$", re.M)
_BLOCK_SCALAR = re.compile(r"\A[|>][+-]?[0-9]?[+-]?\Z")
_VERSION = re.compile(r"\Av?[0-9]{1,6}(?:\.[0-9A-Za-z\-]{1,16}){1,4}\Z")
_DIRECTORY = re.compile(r"\A(?:[/~.$]|[A-Za-z]:[\\/])")
_TYPE = re.compile(r"\A[A-Za-z_][\w.]*(?:<[^<>\n]*>|\[[^\[\]\n]*\])*(?:[ \t]*\|[ \t]*[A-Za-z_][\w.]*"
                   r"(?:<[^<>\n]*>|\[[^\[\]\n]*\])*)*\Z")
_LOOKUP = re.compile(r"\A(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|getenv|Deno\.env|env)(?=[.(\[])")
_STAND_IN = re.compile(r"\A(?:<[^<>]*>|__[A-Z][A-Z0-9_]*__|%[sd]|%\(\w+\)[sd]|\{\w*\}|\$[A-Z_][A-Z0-9_]*|\$\{[^}]*\}"
                       r"|\$\([^\n]*\)|:\w+|\[redacted\])\Z")
_MARKS = re.compile(r"\A[xX*.\-_ ]+\Z")
_SHAPED = re.compile(r"\A(?:[A-Za-z0-9_\-+/=.:@]{0,64}\u2026[A-Za-z0-9_\-+/=]{0,4}"
                     r"|-----BEGIN [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----\u2026-----END [A-Z ]{0,40}PRIVATE KEY"
                     r"(?: BLOCK)?-----)\Z")

_WHOLE = frozenset(("pass", "pwd", "pw", "auth", "dsn", "passcode", "creds", "cred"))
_JOINED = ("password", "passwd", "passphrase", "secret", "token", "credential", "apikey", "accesskey", "privatekey",
           "signingkey", "encryptionkey", "sessionkey", "connectionstring", "servicerole", "servicekey")
_NOT_JOINED = ("tokeniz", "secretar")
_PAIRS = frozenset((("api", "key"), ("access", "key"), ("private", "key"), ("signing", "key"), ("encryption", "key"),
                    ("session", "key"), ("service", "key"), ("master", "key"), ("jwt", "key"), ("hmac", "key"),
                    ("app", "key"), ("service", "role"), ("connection", "string"), ("conn", "string"),
                    ("connection", "str"), ("conn", "str")))
_DESCRIBES = frozenset((
    "length", "len", "min", "max", "policy", "policies", "regex", "pattern", "label", "placeholder", "hint", "field",
    "input", "url", "uri", "path", "file", "header", "type", "name", "expires", "expiry", "expiration", "ttl",
    "lifetime", "count", "limit", "size", "prefix", "mode", "method", "provider", "endpoint", "domain", "host",
    "scheme", "format", "version", "stdin", "env", "var", "error", "errors", "message", "msg", "text", "title",
    "description", "help", "tooltip", "class", "classname", "icon", "strength", "rules", "required", "enabled",
    "reset", "changed", "updated", "visible", "requirements", "algorithm", "algorithms", "hasher", "hashers",
    "strategy", "source", "age", "cache", "refresh", "reuse", "rotation", "level", "permissions", "verification",
    "verifications", "cookie", "attempt", "attempts", "tries", "retries", "failures", "digits", "score",
    "id", "by"))   # a name ending in id names an identifier (api_key_id), one ending in by names who (managed_by)
# A role's name (service_role, authenticated): a short identifier. A name ending in role (apikey_role) names one only
# when its value looks like this, without the mix of capitals, small letters and digits a key has.
_ROLE_VALUE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
_UNITS = frozenset(("at", "in", "ms", "sec", "secs", "seconds", "mins", "minutes", "hours", "days", "interval"))
_LEADING = frozenset(("max", "min", "num"))
_TYPING = frozenset(("confirm", "confirmation", "confirmed", "show", "hide", "reset", "forgot", "toggle", "visible",
                     "visibility", "repeat", "retype"))
_TYPED = frozenset(("password", "passwd", "pass", "pwd", "new", "old", "current"))
_COUNTING = frozenset(("prompt", "completion", "total", "input", "output", "max", "min", "num", "used", "usage",
                       "remaining", "count", "limit", "cached", "reasoning", "per", "budget", "spent", "estimated"))
_PLAIN_WORDS = frozenset((
    "true", "false", "null", "none", "nil", "undefined", "yes", "no", "on", "off", "include", "omit", "same-origin",
    "required", "optional", "disabled", "enabled", "inherit", "read", "write",
    # a lone algorithm or strategy names how a secret is made or carried, not the secret
    "md5", "sha1", "sha256", "sha512", "bcrypt", "scrypt", "argon2", "argon2i", "argon2id", "pbkdf2", "hs256",
    "hs384", "hs512", "rs256", "rs384", "rs512", "es256", "es384", "es512", "ps256", "eddsa", "local", "public",
    "header", "cookie", "session", "jwt", "basic", "bearer", "anonymous", "anon", "csrf", "through"))
_TYPES = frozenset(("string", "number", "boolean", "bigint", "symbol", "any", "unknown", "never", "object", "void",
                    "str", "int", "float", "bool", "bytes", "dict", "list"))
_KEYWORDS = frozenset(("await", "new", "typeof", "function", "async", "lambda", "yield", "not", "return"))
_SCHEMES = frozenset(("bearer", "basic", "token", "digest", "negotiate", "ntlm", "hoba", "mutual", "dpop", "apikey"))
_HEADS = frozenset(("", "-", "export", "ENV", "ARG", "set", "SET", "declare", "local", "readonly"))
_COOKIE_ATTRIBUTES = frozenset(("path", "domain", "expires", "max-age", "samesite", "secure", "httponly",
                                "partitioned", "priority", "version", "comment"))
_AUTHORIZATIONS = frozenset(("authorization", "proxy-authorization"))
# Parameters that hold a secret only as the whole name of a query or form parameter.
_PARAMETERS = frozenset(("key", "sig", "signature", "x-amz-signature", "x-goog-signature"))
_COOKIES = frozenset(("cookie", "cookies", "set-cookie"))
# A bare `Bearer word` in prose: words that follow "bearer" without being a credential.
_PROSE = frozenset(("token", "tokens", "authentication", "authorization", "auth", "scheme", "schemes", "header",
                    "headers", "credential", "credentials", "value", "string", "prefix", "type", "format", "realm",
                    "and", "or", "the", "is", "in", "with", "access", "only", "flow", "jwt", "jwts", "key", "keys"))


def redact_value(value, prefix=""):
    """Keep `prefix` and the last four characters of the rest."""
    tail = value[len(prefix):] if prefix and value.startswith(prefix) else value
    if len(tail) < 12:
        return prefix + ELLIPSIS
    return prefix + ELLIPSIS + tail[-4:]


def _generic(match):
    value = match.group("value")
    if not (re.search(r"[0-9]", value) and re.search(r"[A-Za-z]", value)) or _PUBLISHABLE.match(value):
        return match.group(0)
    return match.group("head") + redact_value(value)


# A known shape written percent-encoded (sk%5Flive%5F..., as a web address can carry it, encoded twice too): the run
# is read decoded and redacted as that shape, so the encoding hides nothing. A run is at most 4096 characters, and a
# longer one is read in pieces, so the work grows with the length of the text.
_ENCODED_RUN = re.compile(r"(?:[A-Za-z0-9_.~+/=-]|%[0-9A-Fa-f]{2}){12,4096}")


def _known_shapes(text):
    for pattern in _KNOWN:
        text = pattern.sub(lambda m: redact_value(m.group("pre") + m.group("val"), m.group("pre")), text)
    return _url_passwords(text)


def _url_passwords(text):
    """The password in each URL's user information, as a URL parser reads it: from the first colon of what comes
    before the authority's last @. One of fewer than three characters is left (https://a:b@host)."""
    if "@" not in text:
        return text
    out, last = [], 0
    for match in _USERINFO.finditer(text):
        auth = match.group("auth")
        at = auth.rfind("@")
        colon = auth.find(":", 0, at) if at > 0 else -1
        if colon < 0 or at - colon - 1 < 3:
            continue
        start, end = match.end() + colon + 1, match.end() + at
        if start < last:
            continue
        out += [text[last:start], redact_value(text[start:end])]
        last = end
    return "".join(out) + text[last:] if out else text


def _split_jwts(text):
    """A JWT a line break cut into pieces, each piece at the end of its line: the pieces are joined while they do not
    yet make a whole JWT, and when they do, the first keeps eyJ, the last its last four characters, and the rest go."""
    if "eyJ" not in text or "\n" not in text:
        return text
    spans, last = [], 0
    for match in _JWT_PIECE.finditer(text):
        if match.start() < last or _JWT_WHOLE.fullmatch(match.group(0)):
            continue
        pieces, joined, at = [match.span()], match.group(0), match.end()
        while not _JWT_WHOLE.match(joined) and len(pieces) < 16:
            following = _JWT_NEXT.match(text, at)
            if following is None:
                break
            pieces.append(following.span("r"))
            joined, at = joined + following.group("r"), following.end()
        if len(pieces) > 1 and _JWT_WHOLE.match(joined):
            spans.append((pieces, joined))
            last = at
    if not spans:
        return text
    out, last = [], 0
    for pieces, joined in spans:
        for index, (start, end) in enumerate(pieces):
            shown = ELLIPSIS + joined[-4:] if index == len(pieces) - 1 else ("eyJ" if index == 0 else "") + ELLIPSIS
            out += [text[last:start], shown]
            last = end
    return "".join(out) + text[last:]


def _encoded_shape(match):
    run = match.group(0)
    if "%" not in run:
        return run
    plain = unquote(unquote(run))
    found = _known_shapes(plain)
    return found if found != plain else run


def _by_shape(text):
    if "%" in text:
        text = _ENCODED_RUN.sub(_encoded_shape, text)
    text = _PEM.sub(
        lambda m: "-----BEGIN %sPRIVATE KEY%s-----%s-----END %sPRIVATE KEY%s-----"
        % (m.group(1), m.group(2), ELLIPSIS, m.group(1), m.group(2)),
        text,
    )
    text = _known_shapes(_split_jwts(text))
    text = _GENERIC.sub(_generic, text)
    return _B64_LINE.sub(ELLIPSIS, text)


# Secrets written into SQL, which Postgres logs as written:
# - PASSWORD and a literal (CREATE or ALTER ROLE, a user mapping's OPTIONS (password '...') or ("password" '...')),
#   with white space, comments or nothing between them;
# - a setting whose name holds secret, key, password or token, given a literal: SET name TO '...' or = '...',
#   ALTER DATABASE or ROLE ... SET "app.settings.jwt_secret" TO '...', set_config('name', '...', ...);
# - password=... in a connection string (dblink, postgres_fdw), bare or in single or double quotes, and the
#   password in a connection URI (postgresql://user:password@host);
# - the key given to pgcrypto (pgp_sym_encrypt(data, '...'), pgp_sym_decrypt);
# - every literal of a statement that touches Supabase Vault: one that names a table called secrets (vault.secrets,
#   or secrets with vault on the search path, quoted or not: INSERT, UPDATE, ON CONFLICT, WITH, a SELECT feeding it)
#   or calls create_secret or update_secret (with vault. or without). Where the secret sits in such a statement
#   (a column, a nested call, a CAST, a || join, a CTE) is not worked out: everything quoted in it is hidden.
# A literal is '...', N'...', U&'...', E'...' (where a backslash escapes) or $tag$...$tag$. One with no closing
# quote, as in a log line cut short, is hidden to the end. Ambiguous escapes hide more, not less, and so does a
# word straight after a closing quote ('abc'def', a quote in the password left undoubled). Each pattern can
# match a piece of text one way only, so the work grows with the length of the text and no faster.
_SQL_KEYWORD = re.compile(r"(?i)\bpassword\b")
_SQL_SET = re.compile(r"(?i)\bset\s+(?:(?:session|local)\s+)?"
                      r"(?:\"([^\"\n]{1,200})\"\s*(?:to\b|=)|([A-Za-z_][\w.$]{0,200})(?:\s+to\b|\s*=))")
_SQL_SET_CONFIG = re.compile(r"(?i)\bset_config\s*\(\s*'([^'\n]{1,200})'\s*,")
_SECRET_NAME = re.compile(r"(?i)secret|key|passw(?:or)?d|token")
_SQL_SPACE = re.compile(r"\s*")
_SQL_COMMENT_MARK = re.compile(r"/\*|\*/")
_SQL_DOLLAR = re.compile(r"\$(?:[A-Za-z_][A-Za-z_0-9]{0,62})?\$")
_SQL_PLAIN_BODY = re.compile(r"[^']*(?:''[^']*)*")
_SQL_ESCAPE_BODY = re.compile(r"[^'\\]*(?:(?:''|\\[\s\S]|\\\Z)[^'\\]*)*")
_SQL_WORD_RUN = re.compile(r"[^\s,;()]*")
_CONNINFO_PASSWORD = re.compile(r"(?i)(\bpassword\s*=\s*)(?!'" + ELLIPSIS + r"')"   # not one SET already hid
                                r"(?:'{1,2}(?:[^'\\]|\\[\s\S])*(?:'{1,2}|\Z)"
                                r"|\"{1,2}(?:[^\"\\]|\\[\s\S])*(?:\"{1,2}|\Z)|[^\s'\"]+)")
_URI_PASSWORD = re.compile(r"(://[^\s/:@'\"<>]*:)([^\s/@'\"<>]+)(?=@)")


def _sql_gap(text, i):
    """The index after the white space and comments at i (Postgres's /* */ comments nest)."""
    while True:
        i = _SQL_SPACE.match(text, i).end()
        if text.startswith("--", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end + 1
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while depth:
                mark = _SQL_COMMENT_MARK.search(text, i)
                if mark is None:
                    return len(text)
                depth += 1 if mark.group(0) == "/*" else -1
                i = mark.end()
        else:
            return i


def _sql_literal(text, i):
    """The end of the SQL string literal that starts at i (after its closing quote, or the end of the text when it
    has none), or None when none starts there."""
    lead = text[i:i + 3].lower()
    body = _SQL_PLAIN_BODY
    if lead[:2] == "e'":
        body, i = _SQL_ESCAPE_BODY, i + 1
    elif lead[:2] == "n'":
        i += 1
    elif lead == "u&'":
        i += 2
    if text.startswith("'", i):
        end = min(body.match(text, i + 1).end() + 1, len(text))
        if end < len(text) and (text[end].isalnum() or text[end] == "_"):
            end = _SQL_WORD_RUN.match(text, end).end()   # 'abc'def': a quote in the password, not doubled
        return end
    tag = _SQL_DOLLAR.match(text, i)
    if tag:
        close = text.find(tag.group(0), tag.end())
        return len(text) if close < 0 else close + len(tag.group(0))
    return None


def _sql_secret_spans(text):
    """(start, end) of every secret literal: after PASSWORD, and in a secret setting's value."""
    spans = []
    pos = 0
    while True:
        found = _SQL_KEYWORD.search(text, pos)
        if found is None:
            break
        start, at = found.start(), found.end()
        quoted = start > 0 and text[start - 1] == '"'
        while quoted and at < len(text) and text[at] == '"' and at - found.end() < 2:
            at += 1   # the closing quote of "password", doubled inside a CSV field (pgAudit)
        gap = _sql_gap(text, at)
        # Nothing between PASSWORD and a quote: only where PASSWORD starts a word of SQL, not inside 'password'.
        tight = gap == at and not quoted and start > 0 and not (text[start - 1].isspace() or text[start - 1] in "(,")
        end = None if tight else _sql_literal(text, gap)
        if end is not None:
            spans.append((gap, end))
        pos = max(end or gap, found.end())
    for pattern in (_SQL_SET, _SQL_SET_CONFIG):
        for found in pattern.finditer(text):
            name = next(group for group in found.groups() if group is not None)
            if _SECRET_NAME.search(name):
                at = _sql_gap(text, found.end())
                end = _sql_literal(text, at)
                if end is not None:
                    spans.append((at, end))
    return spans + _sql_call_spans(text) + _sql_vault_spans(text)


# Functions given a secret as an argument: pgcrypto's symmetric functions (the key, the second argument, named psw).
_SQL_SECRET_CALLS = {"pgp_sym_encrypt": (1, ("psw",)), "pgp_sym_decrypt": (1, ("psw",)),
                     "pgp_sym_encrypt_bytea": (1, ("psw",)), "pgp_sym_decrypt_bytea": (1, ("psw",))}
_SQL_CALL_SCAN = re.compile(r'(?i)"?\b(pgp_sym_(?:en|de)crypt(?:_bytea)?)"?\s*\('
                            r"""|[(),'"$]|/\*|--|\b[enu]&?'""")
_SQL_NAMED = re.compile(r'(?i)"?([a-z_][a-z0-9_$]{0,62})"?\s*(?:=>|:=)')


def _sql_argument(text, at, frame, spans):
    """At the start of a call's argument: note its literal when it is the secret. Returns where reading goes on."""
    position, names, index = frame
    at = _sql_gap(text, at)
    named = _SQL_NAMED.match(text, at)
    wanted = index == position
    if named:
        wanted = named.group(1).lower() in names
        at = _sql_gap(text, named.end())
    end = _sql_literal(text, at) if wanted else None
    if end is None:
        return at
    spans.append((at, end))
    return end


def _sql_call_spans(text):
    """(start, end) of every literal given as the key of a pgcrypto function. One pass from left to right with a stack
    of the open parentheses, so every character is read once."""
    spans, stack, at = [], [], 0
    while True:
        found = _SQL_CALL_SCAN.search(text, at)
        if found is None:
            return spans
        mark, at = found.group(0), found.end()
        if found.group(1):
            position, names = _SQL_SECRET_CALLS[found.group(1).lower()]
            frame = [position, names, 0]
            stack.append(frame)
            at = _sql_argument(text, at, frame, spans)
        elif mark == "(":
            stack.append(None)
        elif mark == ")":
            if stack:
                stack.pop()
        elif mark == ",":
            if stack and stack[-1] is not None:
                stack[-1][2] += 1
                at = _sql_argument(text, at, stack[-1], spans)
        elif mark in ("/*", "--"):
            at = max(_sql_gap(text, found.start()), at)
        elif mark == '"':
            close = text.find('"', at)
            at = len(text) if close < 0 else close + 1
        else:   # a string literal, or a $ that starts none
            end = _sql_literal(text, found.start())
            at = at if end is None else max(end, at)


# Supabase Vault: a statement that names a table called secrets or calls create_secret or update_secret has every
# literal hidden. One pass from left to right: each statement's literals are noted as they are read, and kept when its
# end (a ; outside literals, quoted names and comments, or the end of the text) finds the statement touched Vault.
_SQL_VAULT_NAMES = frozenset(("secrets", "create_secret", "update_secret"))
_SQL_STATEMENT_SCAN = re.compile(r"""(?i)\b[enu]&?'|['";$]|/\*|--|[a-z_][a-z0-9_$]*""")
_SQL_QUOTED_NAME = re.compile(r'(?:[^"]|"")*"?')


def _sql_vault_spans(text):
    """(start, end) of every literal of each statement that touches Vault."""
    spans, statement, touched, at = [], [], False, 0
    while True:
        found = _SQL_STATEMENT_SCAN.search(text, at)
        if found is None:
            break
        mark, at = found.group(0), found.end()
        if mark == ";":
            if touched:
                spans += statement
            statement, touched = [], False
        elif mark in ("/*", "--"):
            at = max(_sql_gap(text, found.start()), at)
        elif mark == '"':
            name = _SQL_QUOTED_NAME.match(text, at)
            at = name.end()
            touched = touched or name.group(0).rstrip('"').replace('""', '"').lower() in _SQL_VAULT_NAMES
        elif mark == "$" or mark.endswith("'"):   # a string literal, or a $ or a quote that starts none
            end = _sql_literal(text, found.start())
            if end is None:
                at = found.start() + 1
            else:
                statement.append((found.start(), end))
                at = max(end, at)
        else:   # a name
            touched = touched or mark.lower() in _SQL_VAULT_NAMES
    return spans + statement if touched else spans


def sql_secret_possible(text):
    """False only when the text cannot hold anything sql_passwords hides (a quick test before the work)."""
    lower = text.lower()
    return "password" in lower or "set" in lower or "://" in lower or "secret" in lower or "pgp_sym_" in lower


def sql_passwords(text):
    """(text with every secret written into SQL hidden, how many were hidden). A literal becomes '…'; a
    connection string's or URI's password becomes …."""
    if not text or not sql_secret_possible(text):
        return text, 0
    spans = sorted(_sql_secret_spans(text))
    pieces, last, count = [], 0, 0
    for start, end in spans:
        if start < last:
            last = max(last, end)   # inside a literal already hidden
            continue
        pieces += [text[last:start], "'" + ELLIPSIS + "'"]
        last, count = end, count + 1
    if count:
        text = "".join(pieces) + text[last:]
    text, conninfo = _CONNINFO_PASSWORD.subn(lambda m: m.group(1) + ELLIPSIS, text)
    text, uri = _URI_PASSWORD.subn(lambda m: m.group(1) + ELLIPSIS, text)
    return text, count + conninfo + uri


# Names

@functools.lru_cache(maxsize=4096)
def _parts(name):
    return tuple(part.lower() for part in _PARTS.split(name) if part)


def _secret_part(part):
    return part in _WHOLE or (any(word in part for word in _JOINED) and not any(no in part for no in _NOT_JOINED))


def _secret_words(parts):
    words = [part for part in parts if _secret_part(part)]
    if parts == ("pin",):
        words.append("pin")
    return words + [a + " " + b for a, b in zip(parts, parts[1:]) if (a, b) in _PAIRS]


# Session cookies whose value signs its holder in, by the names frameworks give them (Express, PHP, Java servlets,
# Django, ASP.NET). A plain session_id is left alone: Supabase's logs use it for a session's row, not a credential.
_SESSION_COOKIES = frozenset(("connect.sid", "phpsessid", "jsessionid", "sessionid", "asp.net_sessionid",
                              "aspsessionid"))


@functools.lru_cache(maxsize=4096)
def secret_name(name):
    """True when a name (a variable, a key, an environment variable, a header, a flag) holds a secret."""
    if isinstance(name, str) and name.strip().lower() in _SESSION_COOKIES:
        return True
    parts = _parts(name)
    words = _secret_words(parts)
    if not words:
        return False
    last = list(parts)
    while len(last) > 1 and last[-1] in _UNITS:
        last.pop()
    if last[-1] in _DESCRIBES or parts[0] in _LEADING:
        return False
    if set(parts) & _TYPING and not _secret_words(tuple(part for part in parts if part not in _TYPING | _TYPED)):
        return False
    if set(parts) & _COUNTING and all(word in ("token", "tokens") for word in words):
        return False
    return True


# Values

def _stand_in(value):
    if _STAND_IN.match(value):
        return True
    return bool(_MARKS.match(value)) and value.count("x") + value.count("X") + value.count("*") >= 2


def literal(value, formatted=False):
    """True for a value that could be a secret: not empty, not redacted whole already, not a template placeholder,
    an environment lookup or a stand-in, and not a word such as true, include or bcrypt."""
    value = value.strip()
    if not value or value.lower() in _PLAIN_WORDS or _SHAPED.match(value) or _PUBLISHABLE.fullmatch(value):
        return False
    if "${" in value or "{{" in value or "#{" in value or (formatted and "{" in value):
        return False
    return not (_stand_in(value) or _LOOKUP.match(value))


def names_role(name, value):
    """True when a name ending in role (apikey_role, jwtRole) holds a role (service_role, authenticated): a value
    that looks like a role's name, without a key's mixed look. Such a name says what the value is, as one ending in
    id does; any other value under it is read as under any name, so token_role: 'Zx9!qQ' stays hidden. A name ending
    in service_role holds a key."""
    last = list(_parts(name))
    while len(last) > 1 and last[-1] in _UNITS:
        last.pop()
    if last[-1:] != ["role"] or last[-2:] == ["service", "role"] or not isinstance(value, str):
        return False
    text = value.strip()
    mixed = any(c.isupper() for c in text) and any(c.islower() for c in text) and any(c.isdigit() for c in text)
    return bool(_ROLE_VALUE.fullmatch(text)) and not mixed


def _named_literal(name, value, formatted=False):
    """literal(), and not a working directory under PWD, a version under PIN or a role under a role's name."""
    if not literal(value, formatted) or names_role(name, value):
        return False
    parts = _parts(name)
    stripped = value.strip()
    if parts == ("pwd",) and _DIRECTORY.match(stripped):
        return False
    if parts == ("pin",) and _VERSION.match(stripped):
        return False
    return True


def _run_end(reader, text, at, end):
    """The end of a value a bounded reader stopped short of: read on without a bound, once it is being redacted."""
    if end - at < MAX_VALUE:
        return end
    run = _RUNS.get(reader.pattern)
    if run is None:
        run = _RUNS.setdefault(reader.pattern, re.compile(reader.pattern.replace("{0,%d}" % MAX_VALUE, "*")))
    return run.match(text, at).end()


def _quoted(text, at):
    """(inner start, inner end, formatted) for a string literal at `at` (a triple-quoted one included), else None.
    An unclosed string runs to the end of its line."""
    prefix = _STRING_PREFIX.match(text, at)
    if prefix is None:
        return None
    i = prefix.end()
    escaped = text[i] == "\\"
    i += 1 if escaped else 0
    quote = text[i]
    formatted = "f" in prefix.group(0).lower()
    if not escaped and quote in "\"'" and text.startswith(quote * 3, i):
        body = _TRIPLE_BODY[quote].match(text, i + 3)
        return i + 3, body.end(), formatted
    reader = (_ESCAPED_BODY if escaped else _QUOTE_BODY)[quote]
    body = reader.match(text, i + 1)
    return i + 1, _run_end(reader, text, i + 1, body.end()), formatted


def _number(text, at):
    """(start, end) of a number of four digits or more at `at`, else None."""
    match = _NUMBER.match(text, at)
    if match is None or sum(1 for char in match.group(0) if char.isdigit()) < 4:
        return None
    return match.span()


def _code(value):
    """True for an unquoted value that reads as code: an expression, a call, a member, a type, an object."""
    value = value.strip()
    if not value or value[0] in "{[(!&*|>?@%=" or value.endswith((",", ";")):
        return True
    if value.endswith((")", "}", "]")) and " " not in value:
        return True
    if value.split(None, 1)[0] in _KEYWORDS or _CALL.match(value) or _MEMBER.match(value):
        return True
    if any(operator in value for operator in (" ? ", "||", "&&", "??", "=>", " + ")):
        return True
    return value in _TYPES or (not _IDENTIFIER.match(value) and bool(_TYPE.match(value)))


def _before(text, at):
    """(the last character before `at` on its line that is not a space or a tab, or "\n" at the line's start; the
    line's text before `at` when that is short, else None). It reads back a few characters, never a whole line."""
    i = at - 1
    while i >= 0 and text[i] in " \t" and at - i < 256:
        i -= 1
    char = "\n" if i < 0 or text[i] in "\r\n" else text[i]
    start = max(0, at - 16)
    line = text.rfind("\n", start, at)
    head = text[line + 1:at].strip() if line >= 0 or start == 0 else None
    return char, head


def _line_value(text, at):
    """The span of a value read to the end of its line: before a ` # comment`, a following ` NAME=` or ` -- `."""
    rest = _LINE_REST.match(text, at)
    cut = _LINE_END.search(text, at, rest.end())
    return at, cut.start() if cut else _run_end(_LINE_REST, text, at, rest.end())


def _span(start, end, text):
    """The span without its surrounding whitespace, or None when nothing is left."""
    while start < end and text[start] in " \t\r":
        start += 1
    while end > start and text[end - 1] in " \t\r":
        end -= 1
    return (start, end) if end > start else None


def _form(text, match):
    """How the value after a name is written: "flag" (--name), "query" (?name=, #name=), "pair" (;name=), "line"
    (NAME= at the start of a line), "spaced" (NAME = at the start of a line), "shell" (NAME= in a command), "logfmt"
    ( name=), "block" (name: at the start of a line), "flow" ({name: or , name:), "header" ('Name: in a string),
    "colon" (name: within a line) or "code" (name = , name == and the like)."""
    if match.group("dash"):
        return "flag"
    sep = match.group("sep")
    joiner = sep.strip()
    before = text[match.start() - 1] if match.start() else "\n"
    char, head = _before(text, match.start())
    if joiner == ":":
        if match.group("open") and not match.group("close") and not match.group("sub"):
            return "header"
        if char in "\n-":
            return "block"
        opened = max(text.rfind("{", max(0, match.start() - 256), match.start()),
                     text.rfind("[", max(0, match.start() - 256), match.start()))
        return "flow" if char in "{[" or (char == "," and opened >= 0) else "colon"
    if joiner != "=":
        return "code"
    if sep != joiner:
        return "spaced" if head in _HEADS and not match.group("open") and not match.group("sub") else "code"
    if match.group("open") and not match.group("close"):
        return "query"
    if before in "?&#":
        return "query"
    if before == ";":
        return "pair"
    if head in _HEADS:
        return "line"
    if _ENV_NAME.match(match.group("name")):
        return "shell"
    return "logfmt" if before in " \t" else "code"


def _plain_config(text, name):
    """True when a `name = value` line reads as configuration rather than code: an environment-style NAME, a
    properties key with two dots or more, or a text that holds an INI [section]."""
    return bool(_ENV_NAME.match(name)) or name.count(".") >= 2 or bool(_INI_SECTION.search(text))


def _block_scalar(text, match, at, end):
    """The span of a YAML block or folded scalar's lines (`password: |`), else None."""
    line_start = text.rfind("\n", 0, match.start()) + 1
    indent = len(text[line_start:match.start()]) - len(text[line_start:match.start()].lstrip(" \t-"))
    first = text.find("\n", end)
    if first < 0:
        return None
    start = last = first + 1
    position = start
    while position < len(text) and position - start < 16384:
        newline = text.find("\n", position)
        line = text[position:newline if newline >= 0 else len(text)]
        if line.strip() and len(line) - len(line.lstrip(" \t")) <= indent:
            break
        if line.strip():
            last = position + len(line.rstrip())
        if newline < 0:
            break
        position = newline + 1
    return _span(start, last, text) if last > start else None


def _unquoted(text, at, form, name, match):
    """(start, end) of an unquoted secret value in the given form, else None."""
    if text[at:at + 1] in ("{", "[", "(", "!", "&", "*", "?", "@", "%", "="):
        return None     # an object, a list, an expression or a YAML tag or alias: code, read no further
    if form == "block":
        start, end = _line_value(text, at)
        value = text[start:end]
        if _BLOCK_SCALAR.match(value.strip()):
            return _block_scalar(text, match, at, end)
        annotated = _ANNOTATION.match(value)
        if annotated is not None:
            return _code_value(text, at + annotated.end(), name)
        if _code(value) or _CAMEL.match(value.strip()) or not _named_literal(name, value):
            return None
        return _span(start, end, text)
    if form == "flow":      # an object or a flow mapping: the value ends at the next comma or brace
        found = _FLOW_VALUE.match(text, at)
        value = found.group(0)
        if _code(value) or _IDENTIFIER.match(value.strip()) or not _named_literal(name, value):
            return None
        return _span(at, _run_end(_FLOW_VALUE, text, at, found.end()), text)
    if form == "header":    # 'X-Api-Key: value' inside a string: the value ends at the string's quote
        found = _HEADER_VALUE.match(text, at)
        if not _named_literal(name, found.group(0)):
            return None
        return _span(at, _run_end(_HEADER_VALUE, text, at, found.end()), text)
    if form in ("line", "spaced"):
        start, end = _line_value(text, at)
        value = text[start:end]
        if not _named_literal(name, value):
            return None
        if form == "spaced" and (_code(value) or (_IDENTIFIER.match(value.strip())
                                                  and not _plain_config(text, name))):
            return None
        if not _ENV_NAME.match(name) and (_CALL.match(value) or _MEMBER.match(value.strip())
                                          or (value.rstrip().endswith(",") and _code(value))):
            return None
        return _span(start, end, text)
    reader = {"query": _QUERY_VALUE, "pair": _PAIR_VALUE, "shell": _SHELL_WORD, "logfmt": _LOGFMT_VALUE,
              "flag": _SHELL_WORD}.get(form)
    if reader is None or (form == "flag" and text[at:at + 1] == "-"):
        return None
    word = reader.match(text, at)
    value = word.group(0)
    if not _named_literal(name, value):
        return None
    if form == "logfmt" and ((word.end() < len(text) and text[word.end()] in ",)") or _CALL.match(value)
                             or _MEMBER.match(value)):
        return None
    return word.start(), _run_end(reader, text, at, word.end())


def _code_value(text, at, name):
    """(start, end) of the string literal (on the next line or in parentheses too) or the number of four digits or
    more at `at`, else None."""
    if at >= len(text):
        return None
    found = _quoted(text, at)
    if found is None:
        wrapped = _WRAP.match(text, at).end()
        found = _quoted(text, wrapped) if wrapped < len(text) and wrapped != at else None
    if found is not None:
        if not _named_literal(name, text[found[0]:found[1]], found[2]):
            return None
        return found[0], _joined_end(text, found)
    return _number(text, at)


def _joined_end(text, found):
    """The end of a string literal joined to the next ones with + ('a' + 'b'), at most a few of them."""
    end = found[1]
    for _ in range(8):
        close = end + 1
        plus = _PLUS.match(text, close)
        following = _quoted(text, plus.end()) if plus else None
        if following is None:
            return end
        end = following[1]
    return end


def _keyed_value(text, match):
    """(start, end) of the secret a name match leads to, else None."""
    at = match.end()
    if at >= len(text):
        return None
    form = _form(text, match)
    name = match.group("name")
    if not (secret_name(name) or (form in ("query", "pair") and name.lower() in _PARAMETERS)):
        return None
    if form not in ("query", "header"):     # a quote after `"name=` or `'Name: ` closes the string it sits in
        found = _quoted(text, at)
        if found is not None:
            if not _named_literal(name, text[found[0]:found[1]], found[2]):
                return None
            return found[0], _joined_end(text, found)
    if form == "colon":     # an annotated parameter or declaration: `password: str = "..."`
        annotated = _ANNOTATION.match(text[at:at + 256])
        return _code_value(text, at + annotated.end(), name) if annotated is not None else _number(text, at)
    if form in ("code", "spaced"):
        found = _code_value(text, at, name)
        if found is not None or form == "code":
            return found
    if form in ("block", "flow", "line", "spaced"):
        number = _number(text, at)
        if number is not None:
            return number
    return _unquoted(text, at, form, name, match)


def _replace(text, spans):
    if not spans:
        return text
    out, last = [], 0
    for start, end in sorted(spans):
        if start < last:
            continue
        out.append(text[last:start])
        out.append(REDACTED)
        last = end
    out.append(text[last:])
    return "".join(out)


def _cookie_spans(text, start, end):
    """The spans of the values in a Cookie or Set-Cookie value (name=value; name=value), attributes aside."""
    spans = []
    position = start
    while position < end:
        while position < end and text[position] in " \t":
            position += 1
        pair = _COOKIE_PAIR.match(text, position, end)
        if pair is None:
            following = text.find(";", position, end)
            if following < 0:
                break
            position = following + 1
            continue
        if pair.group("name").lower() not in _COOKIE_ATTRIBUTES and literal(pair.group("value")):
            span = _span(pair.start("value"), pair.end("value"), text)
            if span is not None:
                spans.append(span)
        position = pair.end() + 1
    return spans


def _header_spans(text, kind, start, end, formatted=False):
    """The spans to redact in a header's value: every cookie value, the credential after an Authorization scheme, or
    the whole value of another header."""
    if kind in _COOKIES:
        return _cookie_spans(text, start, end)
    if kind in _AUTHORIZATIONS:
        scheme = _SCHEME.match(text, start, end)
        if scheme is not None:
            start = scheme.end()
        elif text[start:end].strip().lower() in _SCHEMES:
            return []
    span = _span(start, end, text)
    if span is None or not literal(text[span[0]:span[1]], formatted) or "://" in text[span[0]:span[1]]:
        return []
    return [span]


def _headers(text):
    spans, last = [], 0
    for match in _HEADER.finditer(text):
        at = match.end()
        if match.start() < last or at >= len(text):
            continue
        kind = match.group("name").lower()
        if text[at] == "[":
            made = _list_spans(text, kind, at)
            if made:
                spans += made
                last = made[-1][1]
            continue
        found = _quoted(text, at)
        if found is not None:
            start, end, formatted = found
        else:
            end = _HEADER_VALUE.match(text, at).end()
            if _code(text[at:end]):
                continue
            start, formatted = at, False
            end = _run_end(_HEADER_VALUE, text, at, end)
        made = _header_spans(text, kind, start, end, formatted)
        if made:
            spans += made
            last = made[-1][1]
    return _replace(text, spans)


def _list_spans(text, kind, at):
    """The spans to redact in a list of strings after a header name: "set-cookie": ["a=1; Path=/", "b=2"]."""
    spans, position = [], at + 1
    for _ in range(32):
        while position < len(text) and text[position] in " \t\r\n,":
            position += 1
        found = _quoted(text, position) if position < len(text) else None
        if found is None or found[0] - at > MAX_VALUE:
            break
        spans += _header_spans(text, kind, found[0], found[1], found[2])
        position = found[1] + 1
    return spans


def _labelled_text(text):
    """A label and its value written apart: {"name": "x-api-key", "value": "..."}, <add key="Password"
    value="..."/>, and a flat list of header names and values: ["cookie", "sid=..."]."""
    spans = []
    for pattern in (_LABELLED, _FLAT):
        for match in pattern.finditer(text):
            label = match.group("label")
            kind = label.lower()
            if not (kind in _AUTHORIZATIONS or kind in _COOKIES or secret_name(label)):
                continue
            found = _quoted(text, match.end())
            if found is None or (pattern is _FLAT and _KEY_AFTER.match(text, found[1] + 1)):
                continue        # in a flat list the next string is a value, not a key such as "value":
            spans += _header_spans(text, kind if kind in _AUTHORIZATIONS | _COOKIES else "", found[0], found[1],
                                   found[2])
    return _replace(text, spans)


def _setters(text):
    """headers.set('X-Api-Key', '...'), res.setHeader('Authorization', '...') and the like."""
    spans = []
    for match in _SETTER.finditer(text):
        name = match.group("name")
        kind = name.lower()
        if not (kind in _AUTHORIZATIONS or kind in _COOKIES or secret_name(name)):
            continue
        found = _quoted(text, match.end())
        if found is not None:
            spans += _header_spans(text, kind if kind in _AUTHORIZATIONS | _COOKIES else "", found[0], found[1],
                                   found[2])
    return _replace(text, spans)


def _bearer_credential(value):
    return len(value) >= 3 and value.lower().rstrip(".,;:") not in _PROSE and not value.startswith(("<", "$", "{"))


def _command_lines(text):
    """The password in curl -u user:pass (or --user) and in mysql -pPASS; a user and group of ids (-u 1000:1000)
    are not a password."""
    spans = []
    for match in _USER_FLAG.finditer(text):
        user, password = match.group("user"), match.group("pw")
        if not (user.isdigit() and password.isdigit()) and literal(password):
            spans.append(match.span("pw"))
    for match in _MYSQL_FLAG.finditer(text):
        group = "quoted" if match.group("quoted") is not None else "pw"
        if literal(match.group(group)):
            spans.append(match.span(group))
    return _replace(text, spans)


def _bearer(text):
    return _replace(text, [match.span("cred") for match in _BEARER.finditer(text)
                           if _bearer_credential(match.group("cred"))])


def _keyed(text):
    spans, last = [], 0
    for match in _KEYED.finditer(text):
        if match.start() < last:
            continue
        span = _keyed_value(text, match)
        if span is not None and span[0] >= last:
            spans.append(span)
            last = span[1]
    return _replace(text, spans)


def _by_context(text):
    if not _MAYBE.search(text):
        return text
    return _context_passes(_encoded_context(text))


def _context_passes(text):
    return _keyed(_bearer(_command_lines(_setters(_labelled_text(_headers(text))))))


# What sits behind an escaped = or : (%3D, %3A, encoded twice too), as a link carried inside another link's parameter
# writes it (?next=%2Freset%3Ftoken%3D...): such a run is read decoded and, when a secret sits in it, given decoded
# with the secret hidden, so the encoding hides nothing.
_ENCODED_JOIN = re.compile(r"%(?:25)?3[DdAa]")


def _encoded_context(text):
    if "%" not in text:
        return text

    def one(match):
        run = match.group(0)
        if not _ENCODED_JOIN.search(run):
            return run
        plain = unquote(unquote(run))
        found = _context_passes(plain)
        return found if found != plain else run
    return _ENCODED_RUN.sub(one, text)


def redact_text(text):
    """Redact every secret in a piece of text: by its shape, then by where it sits."""
    if not text:
        return text
    return _by_context(_by_shape(text))


def _labelled(label, value):
    """The value redacted for what its label (a key, a header name) says it holds, or None when the label says
    nothing."""
    kind = label.lower()
    if kind in _COOKIES or kind in _AUTHORIZATIONS:
        return _replace(value, _header_spans(value, kind, 0, len(value))) if value else value
    if secret_name(label) and _named_literal(label, value):
        return REDACTED
    return None


def _pairs(items):
    """A flat list of header names and values: each value that follows a name that says it holds a secret."""
    out = list(items)
    for index in range(0, len(out) - 1, 2):
        made = _labelled(out[index], out[index + 1])
        out[index] = redact_text(out[index])
        out[index + 1] = made if made is not None else redact_text(out[index + 1])
    return out


def redact_deep(value, key=None):
    """Redact every string inside nested dicts and lists. A string under a key that names a secret is redacted
    whole, and so is a number of four digits or more; under an Authorization key the credential after its scheme is
    redacted, and under a cookie key every cookie's value. A {name, value} (or {key, value}) pair is read as the key
    it names, and a flat list of header names and values as those headers."""
    if isinstance(value, str):
        if isinstance(key, str):
            made = _labelled(key, value)
            if made is not None:
                return made
        return redact_text(value)
    if isinstance(value, list):
        if isinstance(key, str) and "header" in key.lower() and value and len(value) % 2 == 0 \
                and all(isinstance(item, str) for item in value):
            return _pairs(value)        # rawHeaders: name, value, name, value
        return [redact_deep(item, key) for item in value]
    if isinstance(value, dict):
        label = value.get("name", value.get("key"))
        out = {}
        for name, item in value.items():
            # A key is data too ({"sk_live_...": ...}): one with a secret's shape keeps its prefix and last four
            # characters, as a value would.
            shown = _known_shapes(_split_jwts(name)) if isinstance(name, str) else name
            if name == "value" and isinstance(label, str) and isinstance(item, str):
                made = _labelled(label, item)
                if made is not None:
                    out[shown] = made
                    continue
            out[shown] = redact_deep(item, name)
        return out
    if isinstance(value, int) and not isinstance(value, bool) and isinstance(key, str) and secret_name(key):
        return REDACTED     # a short PIN or code is most of its secret: none of it is shown
    return value


# Every pattern this module runs, for the test that each one stays linear on hostile input.
PATTERNS = _KNOWN + (_USERINFO, _JWT_PIECE, _JWT_NEXT, _JWT_WHOLE, _PUBLISHABLE, _ENCODED_RUN, _ENCODED_JOIN,
                     _PEM, _B64_LINE, _GENERIC, _KEYED, _HEADER, _LABELLED, _FLAT, _SETTER, _USER_FLAG, _MYSQL_FLAG, _BEARER, _MAYBE, _PARTS, _STRING_PREFIX,
                     _NUMBER, _LINE_REST, _FLOW_VALUE, _HEADER_VALUE, _SHELL_WORD, _QUERY_VALUE, _PAIR_VALUE,
                     _LOGFMT_VALUE, _PLUS, _KEY_AFTER, _WRAP, _LINE_END, _COOKIE_PAIR, _SCHEME, _ANNOTATION, _CALL, _MEMBER,
                     _IDENTIFIER, _CAMEL, _ENV_NAME, _INI_SECTION, _BLOCK_SCALAR, _VERSION, _DIRECTORY, _TYPE,
                     _LOOKUP, _STAND_IN, _MARKS, _SHAPED, _ROLE_VALUE) \
    + tuple(_QUOTE_BODY.values()) + tuple(_ESCAPED_BODY.values()) + tuple(_TRIPLE_BODY.values())


def jwt_role(token):
    """The `role` claim of a JWT, without verifying it, or None."""
    match = _JWT.match(token.strip())
    if not match:
        return None
    payload = match.group(1)
    payload += "=" * (-len(payload) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    role = data.get("role") if isinstance(data, dict) else None
    return role if isinstance(role, str) else None


def secret_kind(value):
    """A human label when the whole value has the shape of a known secret, else None."""
    value = value.strip()
    for pattern, label in _SHAPES:
        if pattern.fullmatch(value):
            return label
    if jwt_role(value) == "service_role":
        return "Supabase service-role key"
    return None
