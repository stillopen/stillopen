"""The app's own hostnames and mail domains, read from its code and settings, for the DNS questions.

Nothing is guessed, brute-forced or read from certificate logs. A name is asked about only when the project names
it as its own, or the user does:
- own domains: the registrable domain (lib.doh.registrable) of
  - each site address: a URL given as SITE_URL, APP_URL, BASE_URL, PUBLIC_URL, NEXTAUTH_URL, ORIGIN, DOMAIN and the
    like (in the code, env files, vercel.json and netlify.toml), a page's canonical address (<link rel="canonical">,
    og:url, twitter:url), a sitemap's <loc>, a CNAME file, and a CORS or redirect allow list (allow_origins,
    CORS_ALLOWED_ORIGINS, CSRF_TRUSTED_ORIGINS, ALLOWED_HOSTS, additional_redirect_urls and the like, a list or one
    text; the Supabase snapshot's site URL and redirect allow list);
  - each sender address: an address given as `from`, `sender`, MAIL_FROM, DEFAULT_FROM_EMAIL and the like;
  - each name given (dnslookup.py --name, or a host the live scan's --confirm names).
- hosts: every host of a URL in those files that sits under an own domain, each own domain and its www name, and
  each name given;
- mail domains: each own domain, whether or not the code sends from it (DMARC and SPF guard a domain from spoofing
  even when nothing sends from it, and apps often send through their provider's settings), each sender address's
  domain, and the names given to dnslookup.py; a host the app only calls is never one.
What the app only calls is not its own:
- a site key counts only on its own or after a framework's prefix (NEXT_PUBLIC_SITE_URL, VITE_APP_URL):
  OPENAI_BASE_URL names another company's address;
- a value given to a call (Client(base_url=...), new Client({ baseURL })), one inside a settings object named for
  another service (stripe: { appUrl }) and one in a request's headers (a dict or object named `headers`, such as
  an Origin header a job sends) are not site addresses;
- a call target is not a site address: a constant every use of which feeds an HTTP call, directly or through a
  name assigned from it. In Python (a module that imports requests, httpx, aiohttp, urllib3, http.client or
  urllib.request): the address of .get(), .post(), .request(), urlopen(), Request() and the like, and url=,
  base_url= and headers=. In JavaScript and TypeScript server code (a file under server/, api/, functions/, jobs/,
  workers/, cron/, scripts/ or backend/, or named *.server.*): the arguments of fetch(), axios, got and ky (a new
  URL() given to them included) and a baseURL or prefixUrl option. A site key used anywhere else (a redirect, a
  link, an allow list) stays the app's own, and so does one that is never used;
- build output and minified bundles are not read: a file in a build folder (dist, build, out, .next and the
  like, android/app/src/main/assets, ios/App/App/public), or a script named like a bundle (a build hash: 8 or more
  letters, digits, _ or - after a - or ., holding a digit or both letter cases; or .min.js) whose content is
  minified (a line over 1,000 characters). A bundle holds every library's addresses;
- shared hosting domains such as vercel.app (anyone can publish there), the hosts of well-known services
  (api.openai.com, dashboard.stripe.com), mail providers' shared and sandbox sender domains (resend.dev,
  sendgrid.net), mailbox providers and the reserved example and local domains are never own.
Code is read as the checks read it: string literals in JavaScript, TypeScript and Python (tests and editor tooling
left out), and the values in env files.
"""
import ast
import collections
import json
import re

from lib import doh, events, hosts as hostlib, jslex

Names = collections.namedtuple("Names", "hosts mail origins")
_ENV_FILE = re.compile(r"(?:^|/)\.env(?:\.[A-Za-z0-9_.-]+)?$")
_URL = re.compile(r"(?i)\b(?:https?|wss?)://(?:[^\s/@\"'`<>]*@)?(\*\.)?"
                  r"([a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)\.?(?![a-z0-9.-])")
_EMAIL = re.compile(r"(?i)[a-z0-9._%+-]+@([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)")
_BARE_HOST = re.compile(r"(?i)^\.?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)\.?$")
_SENDER = re.compile(r"(?:^|_)(?:from|sender)(?:_|$)|(?:^|_)server_email$")
# The prefixes frameworks put on the settings they hand to the browser: a site key counts with one of these or none.
_FRAMEWORK = r"(?:next_public_|nuxt_public_|expo_public_|public_|vite_|react_app_|vue_app_|gatsby_)?"
_SITE = re.compile(r"^%s(?:site|app|base|public|canonical|frontend|web|home|homepage)_(?:url|uri|origin|domain|host|"
                   r"hostname)(?:_|$)|^%s(?:origin|domain|hostname)$|^nextauth_url$|^uri_allow_list$"
                   % (_FRAMEWORK, _FRAMEWORK))
# CORS and redirect allow lists: the origins and hosts the app answers or sends people back to are its own.
_ALLOW = re.compile(r"^%s(?:cors_)?(?:allow|allowed|trusted)_(?:origins|origin_list|hosts|redirect_urls|redirect_uris|"
                    r"redirect_hosts|redirects)$|^cors_(?:allowed_)?origins$|^cors_origin_whitelist$|"
                    r"^csrf_trusted_origins$|^additional_redirect_urls$|^uri_allow_list$|^redirect_allow_list$"
                    % _FRAMEWORK)
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# Build output: folders a build writes (the project walk skips most of them already) and the web assets copied into
# a mobile app's native project.
BUILT_DIRS = frozenset(("dist", "build", "out", ".next", ".nuxt", ".output", ".svelte-kit", ".vercel",
                        "storybook-static"))
_BUILT_PATH = re.compile(r"(?:^|/)(?:android/app/src/main/assets|ios/App/App/public)/")
JS_ENDINGS = (".js", ".mjs", ".cjs")
# Python modules that send requests: a site key in one names what it calls.
HTTP_CLIENTS = frozenset(("requests", "httpx", "aiohttp", "urllib3", "http.client", "urllib.request", "pycurl",
                          "httplib2", "treq"))
# The calls whose arguments name what a Python module calls, and the keywords that do in any call.
HTTP_CALLS = frozenset(("get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "urlopen",
                        "Request", "fetch", "ws_connect"))
# JavaScript and TypeScript server code, and the calls and options in it that name what it calls.
_SERVER_FILE = re.compile(r"(?:^|/)(?:server|api|functions|jobs|workers?|cron|scripts|backend)/|\.server\.[cm]?[jt]sx?$")
JS_CALLERS = frozenset(("fetch", "axios", "got", "ky", "ofetch", "$fetch"))
JS_CLIENTS = frozenset(("axios", "got", "ky"))
JS_BASE_OPTIONS = frozenset(("baseURL", "baseUrl", "prefixUrl"))
_STATEMENT_WORDS = frozenset(("const", "let", "var", "export", "function", "class", "return", "import", "if", "for",
                              "while"))
MINIFIED_LINE = 1000
_CANONICAL_TAG = re.compile(r"(?i)<(link|meta)\b([^<>]{0,2000})>")
_ATTRIBUTE = re.compile(r"""([A-Za-z:_-]{1,40})\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_LOC = re.compile(r"(?i)<loc>\s*([^<\s]{1,2000})\s*</loc>")
_SITEMAP = re.compile(r"(?i)^sitemap[A-Za-z0-9_.-]*\.xml$")
# Never the app's own: mailbox providers anyone signs up to, the reserved example domains (RFC 2606) and names that
# do not resolve in public DNS. The .example names of the demo and the tests stay, as no real code holds them.
MAILBOXES = frozenset(("gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
                       "yahoo.com", "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com",
                       "zoho.com", "yandex.com", "mail.com", "fastmail.com"))
RESERVED = frozenset(("example.com", "example.net", "example.org"))
LOCAL_TLDS = doh.LOCAL_TLDS
PROVIDERS = frozenset(hostlib.SHARED_SUFFIXES | {"supabase.co", "supabase.in"})
# Never the app's own either: the domains of well-known services an app calls, links to or signs in with, and the
# shared and sandbox sender domains of mail providers (onboarding@resend.dev, a sandbox at mailgun.org, the
# amazonses.com return path), by registrable domain.
THIRD_PARTY = frozenset((
    "openai.com", "anthropic.com", "stripe.com", "stripe.network", "supabase.com", "vercel.com", "netlify.com",
    "github.com", "githubusercontent.com", "gitlab.com", "google.com", "googleapis.com", "gstatic.com",
    "googleusercontent.com", "firebaseio.com", "amazonaws.com", "amazon.com", "azureedge.net", "windows.net",
    "cloudflare.com", "fastly.net", "akamaized.net", "sentry.io", "posthog.com", "segment.com", "segment.io",
    "mixpanel.com", "amplitude.com", "algolia.net", "algolia.com", "cloudinary.com", "paypal.com", "shopify.com",
    "myshopify.com", "auth0.com", "clerk.com", "clerk.dev", "okta.com", "twilio.com", "slack.com", "discord.com",
    "discordapp.com", "intercom.io", "hubspot.com", "mailchimp.com", "upstash.io", "pusher.com", "lemonsqueezy.com",
    "paddle.com", "replicate.com", "huggingface.co", "cohere.ai", "mistral.ai", "groq.com",
    "resend.com", "resend.dev", "sendgrid.com", "sendgrid.net", "mailgun.com", "mailgun.org", "mailgun.net",
    "amazonses.com", "postmarkapp.com", "mtasv.net", "sparkpostmail.com", "mandrillapp.com", "mailjet.com",
    "mailchannels.net", "mailersend.net", "sendinblue.com", "brevo.com",
))
# The services a settings object may be named for: a site key inside one (stripe: { appUrl }) is the service's own.
SERVICES = frozenset((
    "openai", "anthropic", "claude", "stripe", "supabase", "firebase", "vercel", "netlify", "resend", "sendgrid",
    "mailgun", "postmark", "twilio", "sentry", "posthog", "segment", "mixpanel", "amplitude", "algolia", "cloudinary",
    "github", "gitlab", "slack", "discord", "google", "aws", "s3", "azure", "paypal", "shopify", "auth0", "clerk",
    "okta", "intercom", "hubspot", "mailchimp", "cloudflare", "pusher", "upstash", "replicate", "huggingface",
    "cohere", "mistral", "groq", "gemini", "lemonsqueezy", "paddle",
))


def _snake(key):
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key or "").lower()


def is_sender(key):
    return bool(key) and bool(_SENDER.search(_snake(key)))


def is_site(key):
    return bool(key) and bool(_SITE.search(_snake(key)))


def is_allow_list(key):
    """True for a CORS or redirect allow list's key (allow_origins, CORS_ALLOWED_ORIGINS, allowedOrigins)."""
    return bool(key) and bool(_ALLOW.search(_snake(key)))


def _is_headers(name):
    """True for a name that holds a request's headers: headers or hdrs as a word of it (HEADERS, defaultHeaders,
    request_headers, HEADERS_VENDOR)."""
    return isinstance(name, str) and bool({"headers", "hdrs"} & set(_snake(name).split("_")))


def _hash_like(part):
    """True for 8 to 32 letters, digits, _ or - that could be a build hash: a digit, or both letter cases."""
    if not 8 <= len(part) <= 32 or not all(ch.isascii() and (ch.isalnum() or ch in "_-") for ch in part):
        return False
    return any(ch.isdigit() for ch in part) or (any(ch.isupper() for ch in part) and any(ch.islower() for ch in part))


def bundle_name(rel):
    """True for a script named like a bundle: .min.js, or a build hash after a - or . (index-Cq9VF0ta.js,
    main.3f2a1b9c.js, 812.4f5e6d7c.chunk.js). Source files can be named so too (auth-verify2FA.js): built() also
    needs minified content."""
    name = rel.rsplit("/", 1)[-1]
    ending = next((end for end in JS_ENDINGS if name.lower().endswith(end)), None)
    if ending is None:
        return False
    stem = name[:-len(ending)]
    if stem.lower().endswith(".min"):
        return True
    if stem.lower().endswith(".chunk"):
        stem = stem[:-len(".chunk")]
    parts = [stem[-8:]] if len(stem) > 8 and stem[-9] in "-." else []
    cut = max(stem.rfind("-"), stem.rfind("."))
    if cut > 0:
        parts.append(stem[cut + 1:])
    return any(_hash_like(part) for part in parts)


def minified(text):
    """True for text with a line over MINIFIED_LINE characters, as a minifier writes."""
    return any(len(line) > MINIFIED_LINE for line in (text or "").split("\n"))


def built(rel, read=None):
    """True for build output and minified bundles, which are not the app's source: a file in a build folder or a
    mobile app's copied web assets, or a script named like a bundle (bundle_name) whose text, from read(), is
    minified."""
    if _BUILT_PATH.search(rel) or any(part in BUILT_DIRS for part in rel.split("/")[:-1]):
        return True
    return bundle_name(rel) and read is not None and minified(read())


def sends_requests(tree):
    """True for a Python module that imports an HTTP client (HTTP_CLIENTS): it calls other services."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names = [node.module] + ["%s.%s" % (node.module, alias.name) for alias in node.names]
        else:
            continue
        for name in names:
            if name in HTTP_CLIENTS or name.split(".", 1)[0] in HTTP_CLIENTS:
                return True
    return False


class _Scopes:
    """Where each name of a module lives: a function's own (its parameters and what it assigns), a class's
    attribute (self.NAME, cls.NAME, or a name assigned in the class body), or the module's."""

    def __init__(self, tree):
        self.scope_of, self.local, self.defs = {}, {}, {}
        self._visit(tree, 0, False)

    def _visit(self, node, scope, in_class):
        for child in ast.iter_child_nodes(node):
            self.scope_of[id(child)] = scope
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                arguments = child.args
                params = [a.arg for a in getattr(arguments, "posonlyargs", []) + arguments.args + arguments.kwonlyargs]
                self.local[id(child)] = set(params)
                self.defs.setdefault(child.name, []).append((id(child), params, in_class))
                self._visit(child, id(child), False)
            elif isinstance(child, ast.ClassDef):
                self._visit(child, ("class", id(child)), True)
            else:
                if isinstance(scope, int) and scope and isinstance(child, (ast.Assign, ast.AnnAssign, ast.For,
                                                                           ast.AsyncFor, ast.With, ast.AugAssign)):
                    for target in _store_targets(child):
                        if isinstance(target, ast.Name):
                            self.local[scope].add(target.id)
                self._visit(child, scope, in_class)

    def stored(self, target, node):
        """The key of a name an assignment (node) gives a value, or None."""
        scope = self.scope_of.get(id(node), 0)
        if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            return ("attr", target.attr)
        if isinstance(target, ast.Name):
            return ("attr", target.id) if isinstance(scope, tuple) else (scope, target.id)
        return None

    def read(self, node):
        """The key of the name a node reads, or None."""
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load) and isinstance(node.value, ast.Name):
            return ("attr", node.attr)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            scope = self.scope_of.get(id(node), 0)
            while isinstance(scope, int) and scope and node.id not in self.local.get(scope, ()):
                scope = self.scope_of.get(scope, 0)    # an enclosing function's name, else the module's
            return (scope if isinstance(scope, int) else 0, node.id)
        return None


def _store_targets(node):
    if isinstance(node, ast.Assign):
        return [item for target in node.targets for item in ast.walk(target)]
    if isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.For, ast.AsyncFor)):
        return list(ast.walk(node.target))
    if isinstance(node, ast.With):
        return [item for with_item in node.items if with_item.optional_vars is not None
                for item in ast.walk(with_item.optional_vars)]
    return []


def _py_targets(tree):
    """The ids of the string constants of a module that sends requests (sends_requests) that only name what it
    calls: each in the value given to a name (the module's, a class's or a function's own) every use of which feeds
    an HTTP call (the address of .get(), .post(), .request(), urlopen(), Request() and the like, or url=, base_url=
    or headers=), directly, through a name assigned from it (url = BASE + path), a loop over it, or a function of
    the module that passes its parameter to one (fetch(url) where fetch calls requests.get(url)). A site key used
    anywhere else (a redirect, a link), or never used, stays the app's own."""
    if not sends_requests(tree):
        return set()
    scopes = _Scopes(tree)
    functions = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and not node.level and (
                node.module in HTTP_CLIENTS or node.module.split(".", 1)[0] in HTTP_CLIENTS):
            functions.update(alias.asname or alias.name for alias in node.names)
    inside, links, loads, owned = set(), [], {}, []
    for node in ast.walk(tree):
        key = scopes.read(node)
        if key:
            loads.setdefault(key, []).append(id(node))
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else None
            http = name in HTTP_CALLS if isinstance(func, ast.Attribute) else name in functions
            parts = (node.args[1:2] if name == "request" else node.args[:1]) if http else []
            parts += [kw.value for kw in node.keywords if kw.arg == "base_url" or (http and kw.arg in ("url", "headers"))]
            for part in parts:
                inside.update(id(item) for item in ast.walk(part))
            for def_id, params, method in scopes.defs.get(name, ()):     # a function of this module
                skip = 1 if method and isinstance(func, ast.Attribute) and params[:1] in (["self"], ["cls"]) else 0
                for position, argument in enumerate(node.args):
                    if position + skip < len(params):
                        links.append(((def_id, params[position + skip]), argument))
                for keyword in node.keywords:
                    if keyword.arg in params:
                        links.append(((def_id, keyword.arg), keyword.value))
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                key = scopes.stored(target, node)
                if key:
                    links.append((key, node.value))
                    owned.append((key, node.value))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            key = scopes.stored(node.target, node)
            if key:
                links.append((key, node.iter))
    grew = True
    while grew:     # a name read where a call is told what to ask passes that on to what it was given
        grew = False
        for key, value in links:
            if id(value) not in inside and any(use in inside for use in loads.get(key, ())):
                inside.update(id(item) for item in ast.walk(value))
                grew = True
    found = set()
    for key, value in owned:
        reads = loads.get(key, ())
        if reads and all(use in inside for use in reads):
            found.update(id(item) for item in ast.walk(value) if isinstance(item, ast.Constant))
    return found


def _js_close(tokens, opener):
    """The index of the bracket that closes the one at `opener`, or the end."""
    depth = 0
    for index in range(opener, len(tokens)):
        token = tokens[index]
        if token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            depth -= 1
            if depth == 0:
                return index
    return len(tokens)


def _js_value_end(tokens, start):
    """The index after the expression that starts at `start`: a ; or , at its own depth, a bracket that closes an
    enclosing one, or a word that starts a statement."""
    depth = 0
    for index in range(start, len(tokens)):
        token = tokens[index]
        if token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            if depth == 0:
                return index
            depth -= 1
        elif depth == 0 and index > start and ((token.kind == "punct" and token.value in (";", ","))
                                               or (token.kind == "name" and token.value in _STATEMENT_WORDS)):
            return index
    return len(tokens)


def _js_targets(tokens):
    """The indexes of the string literals of server code that only name what it calls: each in the value given to
    a name every use of which feeds fetch(), axios, got or ky (their arguments, a new URL() given to them included)
    or a baseURL or prefixUrl option, directly or through a name assigned from it."""
    inside = set()
    assigned, uses = [], {}
    for index, token in enumerate(tokens):
        if token.kind != "name":
            continue
        after = tokens[index + 1] if index + 1 < len(tokens) else None
        before = tokens[index - 1] if index else None
        if jslex.is_punct(before, "."):
            continue
        if token.value in JS_CALLERS and jslex.is_punct(after, "("):
            inside.update(range(index + 2, _js_close(tokens, index + 1)))
        elif token.value in JS_CLIENTS and jslex.is_punct(after, ".") and index + 3 < len(tokens) \
                and tokens[index + 2].kind == "name" and jslex.is_punct(tokens[index + 3], "("):
            inside.update(range(index + 4, _js_close(tokens, index + 3)))
        elif token.value in JS_BASE_OPTIONS and jslex.is_punct(after, ":"):
            inside.update(range(index + 2, _js_value_end(tokens, index + 2)))
        if jslex.is_punct(after, "="):
            assigned.append((token.value, index + 2, _js_value_end(tokens, index + 2)))
        else:
            uses.setdefault(token.value, []).append(index)
    grew = True
    while grew:
        grew = False
        for name, start, end in assigned:
            if start not in inside and any(use in inside for use in uses.get(name, ())):
                inside.update(range(start, end))
                grew = True
    found = set()
    for name, start, end in assigned:
        reads = uses.get(name, ())
        if reads and all(use in inside for use in reads):
            found.update(index for index in range(start, end) if tokens[index].kind == "str")
    return found


def names_service(name):
    """True when a name (stripeConfig, OPENAI, open_ai) names a service in SERVICES."""
    words = [word.lower() for word in _WORD.findall(name or "")]
    return any(word in SERVICES for word in words) or any(a + b in SERVICES for a, b in zip(words, words[1:]))


def usable(name):
    """True for a name of the public DNS that may belong to the app: not an address, a local name, a reserved
    example domain or a name on a shared hosting domain."""
    name = doh.normal_name(name)
    if not doh.valid_name(name) or name.rsplit(".", 1)[-1] in LOCAL_TLDS:
        return False
    if all(label.isdigit() for label in name.split(".")):
        return False
    base = doh.registrable(name)
    return base not in RESERVED and base not in THIRD_PARTY and not any(doh.under(name, suffix) for suffix in PROVIDERS)


def _parents(tokens):
    """For each token, the index of the innermost bracket that holds it, or None."""
    stack, parents = [], []
    for index, token in enumerate(tokens):
        closing = token.kind == "punct" and token.value in jslex.CLOSE
        if closing and stack:
            stack.pop()
        parents.append(stack[-1] if stack else None)
        if token.kind == "punct" and token.value in jslex.OPEN:
            stack.append(index)
    return parents


def _js_foreign(tokens, parents, index):
    """True when the string at index sits in an object given straight to a call (new Client({ baseURL })) or in a
    settings object named for another service (stripe: { appUrl }, const openaiConfig = { baseURL })."""
    opener = parents[index]
    if opener is None or tokens[opener].value != "{":
        return False
    outer = parents[opener]
    if outer is not None and tokens[outer].value == "(":
        return True
    for _depth in range(8):
        if opener is None or tokens[opener].value != "{":
            return False
        before = tokens[opener - 1] if opener else None
        name = tokens[opener - 2] if opener >= 2 else None
        if jslex.is_punct(before, "=", ":") and name is not None and name.kind in ("name", "str") \
                and (names_service(name.value) or _is_headers(name.value)):
            return True
        opener = parents[opener]
        while opener is not None and tokens[opener].value == "[":
            opener = parents[opener]
    return False


def _js_strings(tokens, targets=frozenset()):
    """(key, text, foreign) for each string literal: the key is the name or property it is given to, or None (an
    item of an array given to a name, `allowedOrigins: ["..."]`, has the array's); foreign is True when its key
    cannot make it a site address (_js_foreign) or the string only names what server code calls (targets)."""
    parents = None
    for index, token in enumerate(tokens):
        if token.kind != "str":
            continue
        key, foreign = None, False
        before = tokens[index - 1] if index else None
        if before is not None and before.kind == "punct" and before.value in ("=", ":", "??", "||", "??=", "||="):
            name = tokens[index - 2] if index >= 2 else None
            if name is not None and name.kind in ("name", "str"):
                key = name.value
                parents = parents if parents is not None else _parents(tokens)
                foreign = _js_foreign(tokens, parents, index)
        elif before is not None and before.kind == "punct" and before.value in ("[", ","):
            parents = parents if parents is not None else _parents(tokens)
            opener = parents[index]
            if opener is not None and opener >= 2 and tokens[opener].value == "[" \
                    and jslex.is_punct(tokens[opener - 1], "=", ":") and tokens[opener - 2].kind in ("name", "str"):
                key = tokens[opener - 2].value
                foreign = _js_foreign(tokens, parents, opener)
        yield key, token.value, foreign or index in targets


def _py_strings(tree):
    """(key, text, foreign) for each string constant of a module, keyed as _js_strings keys them (an item of a list,
    tuple or set has its container's key), and by the variable name os.getenv("NAME", "default") and
    os.environ.get("NAME", "default") read. Foreign: anything given to a call as a keyword (Client(base_url=...)), a
    value in a dict given to a call, one in a dict named for another service or holding a request's headers, and
    every string that only names what a module that sends requests calls (_py_targets)."""
    keyed, foreign = {}, set()
    called = _py_targets(tree)

    def key_of(value, name):
        if isinstance(value, ast.Constant):
            keyed[id(value)] = name
        elif isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            for item in value.elts:
                if isinstance(item, ast.Constant):
                    keyed[id(item)] = name

    def service_dict(name, value):
        if isinstance(value, ast.Dict) and (names_service(name) or _is_headers(name)):
            foreign.update(id(node) for node in ast.walk(value))

    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                name = target.id if isinstance(target, ast.Name) else target.attr \
                    if isinstance(target, ast.Attribute) else None
                if name:
                    key_of(node.value, name)
                    service_dict(name, node.value)
        elif isinstance(node, ast.keyword) and node.arg:
            key_of(node.value, node.arg)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    key_of(value, key.value)
                    service_dict(key.value, value)
        if isinstance(node, ast.Call):
            for keyword in node.keywords:
                foreign.update(id(item) for item in ast.walk(keyword.value))
            for arg in node.args:
                if isinstance(arg, ast.Dict):
                    foreign.update(id(value) for value in arg.values)
            if len(node.args) == 2 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                func = node.func
                if isinstance(func, ast.Attribute) and func.attr in ("getenv", "get"):
                    keyed[id(node.args[1])] = node.args[0].value
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield keyed.get(id(node)), node.value, id(node) in foreign or id(node) in called


def _env_strings(text):
    for line in text.split("\n"):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        yield key, value.strip().strip("'\"")


def _json_strings(value, key=None):
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, list):
        for item in value:
            for found in _json_strings(item, key):
                yield found
    elif isinstance(value, dict):
        for name, item in value.items():
            for found in _json_strings(item, name):
                yield found


def _canonical_strings(text):
    """("canonical_url", address) for each <link rel="canonical"> and og:url or twitter:url <meta> of a page."""
    for tag in _CANONICAL_TAG.finditer(text):
        attributes = {}
        for found in _ATTRIBUTE.finditer(tag.group(2)):
            attributes.setdefault(found.group(1).lower(), found.group(2) if found.group(2) is not None
                                  else found.group(3))
        if tag.group(1).lower() == "link":
            if "canonical" in (attributes.get("rel") or "").lower().split():
                yield "canonical_url", attributes.get("href") or ""
        elif (attributes.get("property") or attributes.get("name") or "").lower() in ("og:url", "twitter:url"):
            yield "canonical_url", attributes.get("content") or ""


def _cname_strings(text):
    """The custom domain a CNAME file (GitHub Pages) names, as a site address."""
    for line in text.split("\n"):
        line = line.strip()
        if line:
            if _BARE_HOST.match(line):
                yield "canonical_url", "https://" + line.strip(".")
            return


def strings(ctx):
    """(where, key, text, foreign) for every string the names are read from: foreign when its key cannot make it a
    site address (a value given to a call, one in a settings object named for another service or in a request's
    headers, or one that only names what server code calls). Build output and minified bundles are left out."""
    for rel in events.js_files(ctx):
        if not built(rel, lambda rel=rel: ctx.read(rel)):
            tokens = ctx.tokens(rel)
            targets = _js_targets(tokens) if _SERVER_FILE.search(rel) else frozenset()
            for key, text, foreign in _js_strings(tokens, targets):
                yield rel, key, text, foreign
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None and not built(rel):
            for key, text, foreign in _py_strings(tree):
                yield rel, key, text, foreign
    for rel in ctx.files:
        if events.is_test(rel) or events.is_tooling(rel) or built(rel, lambda rel=rel: ctx.read(rel)):
            continue
        name = rel.rsplit("/", 1)[-1]
        if _ENV_FILE.search(rel) or name == "netlify.toml":
            for key, text in _env_strings(ctx.read(rel)):
                yield rel, key, text, False
        elif name == "vercel.json":
            try:
                data = json.loads(ctx.read(rel))
            except (ValueError, RecursionError):
                continue
            for key, text in _json_strings(data):
                yield rel, key, text, False
        elif name.lower().endswith((".html", ".htm")):
            for key, text in _canonical_strings(ctx.read(rel)):
                yield rel, key, text, False
        elif _SITEMAP.match(name):
            for found in _LOC.finditer(ctx.read(rel)):
                yield rel, "canonical_url", found.group(1), False
        elif name == "CNAME":
            for key, text in _cname_strings(ctx.read(rel)):
                yield rel, key, text, False
    snapshot = ctx.snapshot("supabase")
    auth = ((snapshot or {}).get("items") or {}).get("auth") or {}
    for key in ("site_url", "uri_allow_list"):
        value = auth.get(key)
        for text in (value if isinstance(value, list) else str(value or "").split(",")):
            if isinstance(text, str) and text.strip():
                yield "the Supabase settings", key, text.strip(), False


def collect(ctx, extra=(), mail_extra=()):
    """Names(hosts, mail domains, origins {name: where it was first read}) for the project and the names given:
    extra as hosts, mail_extra as mail domains (dnslookup.py's --name is both; the scan's own hosts are hosts)."""
    urls, own, senders, origins = [], set(), set(), {}

    def note(name, where):
        origins.setdefault(name, where)

    for where, key, text, foreign in strings(ctx):
        allowed = is_allow_list(key)
        site = (is_site(key) and not foreign) or allowed
        for match in _URL.finditer(text):
            name = doh.normal_name(match.group(2))
            if not usable(name):
                continue
            if site:
                own.add(doh.registrable(name))
                note(doh.registrable(name), where)
            if not match.group(1):
                urls.append((name, where))
        bare = _BARE_HOST.match(text.strip()) if allowed and "://" not in text else None
        if bare and usable(doh.normal_name(bare.group(1))):
            name = doh.normal_name(bare.group(1))
            own.add(doh.registrable(name))
            note(doh.registrable(name), where)
            urls.append((name, where))
        if is_sender(key):
            for match in _EMAIL.finditer(text):
                domain = doh.normal_name(match.group(1))
                if usable(domain) and doh.registrable(domain) not in MAILBOXES:
                    senders.add(domain)
                    own.add(doh.registrable(domain))
                    note(domain, where)
                    note(doh.registrable(domain), where)
    given = []
    for name in extra:
        name = doh.normal_name(name)
        if usable(name):
            given.append(name)
            own.add(doh.registrable(name))
            note(name, "given")
            note(doh.registrable(name), "given")
    found = set(given) | own | {"www." + domain for domain in own}
    for name, where in urls:
        if doh.registrable(name) in own:
            found.add(name)
            note(name, where)
    for domain in own:
        note("www." + domain, "the www name of " + domain)
    mail = own | senders     # every own domain, sender or not: DMARC and SPF guard a domain nothing sends from
    for name in mail_extra:
        name = doh.normal_name(name)
        if usable(name):
            mail.add(name)
            note(name, "given")
    return Names(sorted(found, key=_order), sorted(mail, key=_order), {name: origins[name] for name in
                                                                         sorted(origins) if name in found
                                                                         or name in mail})


def _order(name):
    """Apex first, then its names by depth and alphabet: a plan that reads from the top down."""
    return doh.registrable(name), name.count("."), name
