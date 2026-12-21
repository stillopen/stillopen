"""SEC-004: secrets in URLs or in log lines.

- url: a URL whose query string carries a secret: an API-key parameter (api_key, apikey,
  access_token, client_secret, secret, password, key) given a secret-named variable or an
  env value with a secret name, in a template, a concatenation or a Python f-string; in the
  query parameters of an HTTP call (Python: `params=` of requests, httpx or aiohttp calls
  and of an httpx client, a session's `params`, the dict requests.get takes second;
  JavaScript: axios `params`, ky and got `searchParams`, ofetch `query`, and
  `url.searchParams.set` or `append`); or in a URLSearchParams (its object, or `.set` and
  `.append` on it) or Python's `urlencode({...})` whose result goes into an address (after
  `?` or `&`, in `.format` or `%` too, or as `url.search`). A dict built first and passed by
  name counts as it stands at that line (`params = {"apiKey": KEY}`, `params["apiKey"] =
  KEY`, a module-level dict). The same parameters sent as a request body (`data=`, a
  `body:` or `form:`, a URLSearchParams passed as axios's body, anything inside
  JSON.stringify) stay out of addresses and do not count: that is how OAuth token requests
  send a client secret. A one-time `token=` in a link (email verification, password reset)
  is how those links work and only counts when it carries an env secret;
  A secret given to a function of the project that puts its argument in a query string counts
  where it is given (lib.querysinks): `_get(http, "me", access_token=token)` when _get ends in
  urlencode(params), or `get("/me", { access_token: token })` when get makes a URLSearchParams
  of it, one or two functions deep;
- log: a log call (console, logger, logging, print) given a secret: an env value with a
  secret name, an Authorization or Cookie header, all request headers (not a response's:
  resp.headers), the whole
  environment, or a variable whose name ends in token, password, secret or api key. Its
  length or other properties do not count. Not counted: a name for a pagination cursor or a
  checkout's id (nextPageToken, NextToken, continuationToken, checkoutToken); a log only
  written outside production (the environment gates CFG-004 reads: an if on NODE_ENV,
  isDev, settings.DEBUG); a name the file binds once, to a string literal (const
  ADMIN_PASSWORD = "password"), which the log shows no more of than the source does; and
  in JavaScript, the body of a fetch response that failed, logged only under `if (!res.ok)`
  (const token = await res.json()), which holds the error the server sent.
"""
import ast
import re

from checks import cfg_004
from lib import events, finding, jslex, querysinks, routedata, trace

CHECK_ID = "SEC-004"
_URL_PARAM = re.compile(r"[?&](api[_-]?key|apikey|access[_-]?token|client[_-]?secret|secret|password|passwd|key"
                        r"|token)=$", re.I)
_LOG_METHODS = frozenset(("log", "info", "warn", "warning", "error", "debug", "trace", "fatal", "critical",
                          "exception"))
_LOG_OWNERS = frozenset(("console", "logger", "log", "logging", "_log", "_logger", "LOGGER", "LOG"))
_SECRET_LAST = frozenset(("token", "password", "passwd", "secret", "jwt", "apikey", "credential", "credentials"))
# Words before "token" that make it no credential: a pagination cursor (nextPageToken, pageToken, NextToken,
# continuationToken) or Shopify's checkout id, which its web pixels receive (checkoutToken)
_NOT_A_CREDENTIAL = frozenset(("page", "next", "continuation", "checkout"))
_KEY_FIRST = frozenset(("api", "secret", "private", "access", "service", "master", "admin", "signing"))
_SENSITIVE_HEADERS = frozenset(("authorization", "cookie", "x-api-key", "proxy-authorization"))
_PUBLIC_ENV = re.compile(r"^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_|GATSBY_)")
_KEEPS_VALUE = frozenset(("stringify", "String", "inspect", "format", "toString", "JSON"))
_RESPONSES = frozenset(("response", "resp", "res"))     # a response's headers are what a server sent back
_PLAIN = {
    "url": dict(
        headline="A secret key is sent in a web address",
        risk="Your app puts a secret key in a web address, where it ends up in server logs, proxies and browser "
             "history."),
    "log": dict(
        headline="Secrets are written to your logs",
        risk="Your app writes a password, key or token into its logs, where anyone who can read the logs can use "
             "it."),
}
_LOOK_FOR = r"(?i)token|secret|password|api_?key"


def secret_name(name):
    """True for names like accessToken, password, STRIPE_SECRET_KEY or SERVICE_KEY; not tokenCount, nor a cursor or
    checkout id such as nextPageToken or checkoutToken."""
    found = events.words(name)
    if not found:
        return False
    if found[-1] in _SECRET_LAST:
        return not (found[-1] == "token" and len(found) > 1 and found[-2] in _NOT_A_CREDENTIAL)
    return found[-1] == "key" and len(found) > 1 and found[-2] in _KEY_FIRST


def run(ctx, spec):
    findings = []
    helpers = _given_to_helpers(ctx)
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        for line, shape, what in _one_per_line(_js_shapes(tokens) + _shapes_of(helpers, rel)):
            findings.append(_finding(ctx, spec, rel, line, shape, what, helpers.get((rel, line))))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            for line, shape, what in _one_per_line(_py_shapes(tree) + _shapes_of(helpers, rel)):
                findings.append(_finding(ctx, spec, rel, line, shape, what, helpers.get((rel, line))))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _one_per_line(found):
    """One (line, shape, what) for each line and shape, naming every secret there: a finding's id comes from its
    file, line and shape, so two secrets in one address are one finding ("the secrets a and b"), not two with one
    id."""
    grouped = {}
    for line, shape, what in found:
        grouped.setdefault((line, shape), []).append(what)
    out = []
    for (line, shape), whats in sorted(grouped.items()):
        whats = sorted(set(whats))
        if len(whats) > 1 and all(what.startswith("the secret ") for what in whats):
            names = [what[len("the secret "):] for what in whats]
            whats = ["the secrets %s and %s" % (", ".join(names[:-1]), names[-1])]
        out.append((line, shape, " and ".join(whats)))
    return out


def _shapes_of(helpers, rel):
    return [(line, "url", what) for (path, line), (_sink, whats) in helpers.items() if path == rel for what in whats]


def _given_to_helpers(ctx):
    """{(file, line): (Sink, [what])}: the secrets given to a function of the project that puts them in an address."""
    found = {}

    def add(rel, sink, shapes):
        for line, _shape, what in shapes:
            found.setdefault((rel, line), (sink, []))[1].append(what)
    sinks = querysinks.py_sinks(ctx, _py_query_values)
    names = {sink.name for sink in sinks.values()}
    for rel in events.py_files(ctx) if sinks else ():
        tree = ctx.py_ast(rel)
        scopes = _py_scopes(tree) if tree is not None else []
        module = _built(scopes[-1]) if scopes else {}
        for nodes in scopes:
            built = _built(nodes)
            for node in nodes:
                if not (isinstance(node, ast.Call) and routedata._name(node.func) in names):
                    continue
                for sink, pairs, whole in querysinks.py_given(ctx, rel, node, sinks):
                    for value, dropped in whole:
                        pairs = pairs + [(key, held) for key, held in _pairs_at(value, node.lineno, built, module)
                                         if key not in dropped]
                    add(rel, sink, _py_param_secrets(pairs))
    sinks = querysinks.js_sinks(ctx, _js_in_address, _in_body)
    names = {sink.name for sink in sinks.values()}
    for rel in events.js_files(ctx) if sinks else ():
        tokens = ctx.tokens(rel)
        match = events.pairs(tokens)
        for k, token in enumerate(tokens):
            if token.kind != "name" or token.value not in names:
                continue
            for sink, given in querysinks.js_given(ctx, rel, k, sinks):
                for a, b, dropped in given:
                    a, b = routedata._js_strip(tokens, match, a, b)
                    if b - a == 1 and tokens[a].kind == "name":
                        held = cfg_004.js_const_value(tokens, match, tokens[a].value, a)
                        a, b = routedata._js_strip(tokens, match, *held[1:]) if held is not None else (a, a)
                    for key, (start, _stop) in (jslex.object_entries(tokens, a, b) or {}).items():
                        if key not in dropped:
                            add(rel, sink, _js_param_secret(tokens, key, start, tokens[start].line))
    return found


def _finding(ctx, spec, rel, line, shape, what, helper=None):
    here = ctx.location(rel, line)
    verb = "are" if what.startswith("the secrets ") or " and " in what else "is"
    if shape == "url" and helper is not None:
        sink = helper[0]
        actually = "%s gives %s to %s, which puts what it is given in a URL query string." % (rel, what, sink.name)
        steps = [trace.step("flaw", "%s %s given to %s" % (what, verb, sink.name), here),
                 trace.step("flaw", "%s puts it in a web address" % sink.name, ctx.location(sink.rel, sink.line)),
                 trace.step("impact", "Web servers, proxies and browsers record full addresses, so the key ends up in "
                                      "their logs")]
        return finding.make_finding(spec, [here], "code", key="%s:%d" % (shape, line), trace_steps=steps,
                                    actually=actually, **_PLAIN[shape])
    if shape == "url":
        text, impact = ("%s %s put in a web address" % (what, verb),
                        "Web servers, proxies and browsers record full addresses, so the key ends up in their logs")
        actually = "%s puts %s in a URL query string." % (rel, what)
    else:
        text, impact = ("%s %s written to the logs" % (what, verb), "Anyone who can read the logs can use it")
        actually = "%s writes %s to the logs." % (rel, what)
    return finding.make_finding(spec, [here], "code", key="%s:%d" % (shape, line),
                                trace_steps=[trace.step("flaw", text, here), trace.step("impact", impact)],
                                actually=actually, **_PLAIN[shape])


# JavaScript and TypeScript

def _js_value(tokens, k):
    """(description, is a secret, reads env) of the expression starting at tokens[k]."""
    chain = []
    while k < len(tokens) and (tokens[k].kind == "name" or jslex.is_punct(tokens[k], ".", "?.", "!")):
        if tokens[k].kind == "name":
            chain.append(tokens[k].value)
        k += 1
    if not chain:
        return None, False, False
    env = "env" in chain[:-1]
    return ".".join(chain), secret_name(chain[-1]), env


def _js_shapes(tokens):
    found = []
    match = events.pairs(tokens)
    for i, token in enumerate(tokens):
        if token.kind == "str" and _URL_PARAM.search(token.value) and i + 1 < len(tokens):
            param = _URL_PARAM.search(token.value).group(1).lower()
            k = i + 1
            if jslex.is_punct(tokens[k], "+"):
                k += 1
            text, secret, env = _js_value(tokens, k)
            if text and secret and (param != "token" or env) and not _public(text.rsplit(".", 1)[-1]) \
                    and not _js_public_alias(tokens, text, k):
                found.append((token.line, "url", "the secret %s" % text))
        if token.kind == "name" and token.value in _QUERY_KEYS and i + 2 < len(tokens) \
                and jslex.is_punct(tokens[i + 1], ":") and jslex.is_punct(tokens[i + 2], "{") \
                and not (i and jslex.is_punct(tokens[i - 1], ".", "?.")) and not _in_body(tokens, i):
            found += _js_object_secrets(tokens, i + 2)
        if token.kind == "name" and token.value in ("set", "append") and i > 1 and jslex.is_punct(tokens[i - 1], ".") \
                and tokens[i - 2].value == "searchParams" and i + 4 < len(tokens) \
                and jslex.is_punct(tokens[i + 1], "(") and tokens[i + 2].kind == "str" \
                and jslex.is_punct(tokens[i + 3], ","):
            found += _js_param_secret(tokens, tokens[i + 2].value, i + 4, tokens[i + 2].line)
        if token.kind == "name" and token.value in _LOG_METHODS and i > 1 and jslex.is_punct(tokens[i - 1], ".") \
                and tokens[i - 2].kind == "name" and (tokens[i - 2].value in _LOG_OWNERS
                                                       or "logger" in events.words(tokens[i - 2].value)) \
                and i + 1 < len(tokens) and jslex.is_punct(tokens[i + 1], "("):
            if cfg_004.js_branch_gated(tokens, match, i):
                continue
            what = _js_logged_secret(tokens, i + 1, lambda name, at: _js_literal(tokens, match, name, at)
                                     or _js_failed_body(tokens, match, name, at))
            if what:
                found.append((token.line, "log", what))
    found += _js_search_params(tokens)
    return sorted(set(found))


def _public(name):
    """True for env names that are public by design: NEXT_PUBLIC_MAPS_KEY, VITE_..., EXPO_PUBLIC_..."""
    return bool(_PUBLIC_ENV.match(name))


def _js_param_secret(tokens, param, k, line):
    """[(line, "url", what)] when query parameter `param` is given the secret at tokens[k]."""
    match = _URL_PARAM.search("?%s=" % param)
    if not match:
        return []
    text, secret, env = _js_value(tokens, k)
    if text and secret and (match.group(1).lower() != "token" or env) and not _public(text.rsplit(".", 1)[-1]) \
            and not _js_public_alias(tokens, text, k):
        return [(line, "url", "the secret %s" % text)]
    return []


def _js_public_alias(tokens, name, at):
    """True when the plain name at tokens[at] is a const holding a public build-time variable, which the bundler
    puts in the browser's code anyway (const apiKey = process.env.NEXT_PUBLIC_MAPS_KEY, or import.meta.env.VITE_X,
    with a `|| ''` or `?? ''` fallback or none), and the file binds the name nowhere else."""
    if "." in name or not (0 <= at < len(tokens)) or tokens[at].value != name:
        return False
    match = events.pairs(tokens)
    value = cfg_004.js_const_value(tokens, match, name, at)
    if value is None:
        return False
    words = [token.value for token in tokens[value[1]:value[2]]]
    if words[:4] == ["process", ".", "env", "."]:
        variable, rest = words[4:5], value[1] + 5
    elif words[:6] == ["import", ".", "meta", ".", "env", "."]:
        variable, rest = words[6:7], value[1] + 7
    else:
        return False
    tail = tokens[rest:value[2]]
    fallback = not tail or (len(tail) == 2 and jslex.is_punct(tail[0], "||", "??") and tail[1].kind == "str")
    return bool(variable) and fallback and _public(variable[0]) \
        and not _js_bound_elsewhere(tokens, match, name, value[0])


def _js_object_secrets(tokens, open_index):
    """The query parameters of the object literal at tokens[open_index] that are given a secret."""
    entries = jslex.object_entries(tokens, open_index, jslex.matching(tokens, open_index) + 1) or {}
    found = []
    for key, (start, _stop) in entries.items():
        found += _js_param_secret(tokens, key, start, tokens[start].line)
    return found


_QUERY_KEYS = frozenset(("params", "searchParams", "query"))      # axios; ky and got; ofetch and Nuxt
_BODY_KEYS = frozenset(("body", "data", "form", "json"))
_WALK_BACK = 400     # tokens looked back from a query key for what encloses it


def _in_body(tokens, i):
    """True when tokens[i] sits inside a request body: the value of a body, data, form or json key, or an
    argument of JSON.stringify (a JSON-RPC `params` sent as the body is not in the address)."""
    depth = 0
    for k in range(i - 1, max(-1, i - _WALK_BACK), -1):
        token = tokens[k]
        if token.kind != "punct":
            continue
        if token.value in jslex.CLOSE:
            depth += 1
        elif token.value in jslex.OPEN:
            if depth:
                depth -= 1
                continue
            if token.value == "(" and k and tokens[k - 1].value == "stringify":
                return True
            if token.value == "{" and k > 1 and jslex.is_punct(tokens[k - 1], ":") \
                    and tokens[k - 2].value in _BODY_KEYS:
                return True
    return False


def _js_in_address(tokens, k):
    """True when the expression starting at tokens[k] goes into an address: right after text ending in ? or &
    (a template's text, or a string and +), assigned to `.search`, or the value of a query key."""
    before = tokens[k - 1] if k else None
    if before is not None and before.kind == "str" and before.value.endswith(("?", "&")):
        return True
    if jslex.is_punct(before, "+") and k > 1 and tokens[k - 2].kind == "str" \
            and tokens[k - 2].value.endswith(("?", "&")):
        return True
    if jslex.is_punct(before, "=") and k > 2 and tokens[k - 2].value == "search" and jslex.is_punct(tokens[k - 3], "."):
        return True
    return jslex.is_punct(before, ":") and k > 1 and tokens[k - 2].value in _QUERY_KEYS and not _in_body(tokens, k - 2)


def _js_search_params(tokens):
    """Secrets put in a URLSearchParams (its object, or .set and .append on its variable) that goes into an
    address. One sent as a body (axios.post(url, params), body: form, form: ...) stays out of it."""
    found = []
    made = {}      # variable -> [secrets]
    for i, token in enumerate(tokens):
        if not (token.kind == "name" and token.value == "URLSearchParams" and i and tokens[i - 1].value == "new"
                and i + 1 < len(tokens) and jslex.is_punct(tokens[i + 1], "(")):
            continue
        secrets = _js_object_secrets(tokens, i + 2) if i + 2 < len(tokens) and jslex.is_punct(tokens[i + 2], "{") \
            else []
        new_at = i - 1
        if new_at > 1 and jslex.is_punct(tokens[new_at - 1], "=") and tokens[new_at - 2].kind == "name" \
                and not (new_at > 2 and jslex.is_punct(tokens[new_at - 3], ".", "?.")):
            made.setdefault(tokens[new_at - 2].value, []).extend(secrets)
        elif _js_in_address(tokens, new_at):
            found += secrets
    for name in made:
        for k, token in enumerate(tokens):
            if token.kind == "name" and token.value == name and k + 4 < len(tokens) \
                    and jslex.is_punct(tokens[k + 1], ".") and tokens[k + 2].value in ("set", "append") \
                    and jslex.is_punct(tokens[k + 3], "(") and tokens[k + 4].kind == "str" \
                    and k + 6 < len(tokens) and jslex.is_punct(tokens[k + 5], ","):
                made[name] += _js_param_secret(tokens, tokens[k + 4].value, k + 6, tokens[k + 4].line)
        used = any(token.kind == "name" and token.value == name and not jslex.is_punct(tokens[k - 1], ".")
                   and _js_in_address(tokens, k) for k, token in enumerate(tokens) if k)
        if used:
            found += made[name]
    return found


def _hidden(tokens, start, open_index):
    """True when the value at start is negated or passed through a wrapper that hides it (Boolean, mask, hash)."""
    before = tokens[start - 1] if start else None
    if jslex.is_punct(before, "!"):
        return True
    if jslex.is_punct(before, "(") and start - 1 != open_index and start > 1 and tokens[start - 2].kind == "name":
        return tokens[start - 2].value not in _KEEPS_VALUE
    return False


def _js_logged_secret(tokens, open_index, harmless=lambda name, at: False):
    """What secret the log call whose arguments open at tokens[open_index] writes, or None. A variable that
    harmless(name, index) clears does not count."""
    close = jslex.matching(tokens, open_index)
    k = open_index + 1
    while k < close:
        token = tokens[k]
        if token.kind == "name":
            start = k
            chain = []
            while k < close and (tokens[k].kind == "name" or jslex.is_punct(tokens[k], ".", "?.")):
                if tokens[k].kind == "name":
                    chain.append(tokens[k].value)
                k += 1
            following = tokens[k] if k < close else None
            if _hidden(tokens, start, open_index) or _public(chain[-1]):
                continue
            if chain[-1] in ("get",) and jslex.is_punct(following, "(") and k + 1 < close \
                    and tokens[k + 1].kind == "str" and tokens[k + 1].value.lower() in _SENSITIVE_HEADERS:
                return "the %s header" % tokens[k + 1].value
            if jslex.is_punct(following, "[") and k + 1 < close and tokens[k + 1].kind == "str" \
                    and chain[-1] == "headers" and tokens[k + 1].value.lower() in _SENSITIVE_HEADERS:
                return "the %s header" % tokens[k + 1].value
            if len(chain) > 1 and chain[-2] == "headers" and chain[-1].lower() in ("authorization", "cookie"):
                return "the %s header" % chain[-1]
            ends = following is None or following.kind == "str" or jslex.is_punct(following, ",", ")", "}", "]", "+")
            if ends and chain[-2:] in (["req", "headers"], ["request", "headers"]):
                return "every request header"
            if ends and chain[-2:] == ["process", "env"]:
                return "the whole environment"
            if ends and secret_name(chain[-1]) and not jslex.is_punct(tokens[start - 1], ".") \
                    and not (len(chain) == 1 and harmless(chain[0], start)):
                return "the secret %s" % ".".join(chain)
            continue
        k += 1
    return None


_DECLARES = frozenset(("const", "let", "var", "function", "class", "import", "as"))
_ASSIGNS = frozenset(("=", "+=", "-=", "*=", "/=", "%=", "||=", "&&=", "??=", "=>", "++", "--"))
_NOT_PARAMETERS = frozenset(("if", "while", "for", "switch", "with"))     # catch (e) { binds e


def _js_literal(tokens, match, name, at):
    """True when the name at tokens[at] is a const holding a string literal (const ADMIN_PASSWORD = "password") and the
    file binds the name nowhere else, so the log shows only what the source already does."""
    value = cfg_004.js_const_value(tokens, match, name, at)
    if value is None or value[2] - value[1] != 1 or tokens[value[1]].kind != "str":
        return False
    return not _js_bound_elsewhere(tokens, match, name, value[0])


def _js_bound_elsewhere(tokens, match, name, declared):
    """True when name is bound anywhere but at tokens[declared]: declared, assigned, imported, or a parameter (also
    inside a destructuring), so a use of it may not be the literal."""
    for k, token in enumerate(tokens):
        if k == declared or token.kind != "name" or token.value != name \
                or (k and jslex.is_punct(tokens[k - 1], ".", "?.")):
            continue
        before = tokens[k - 1] if k else None
        after = tokens[k + 1] if k + 1 < len(tokens) else None
        if (before is not None and before.kind == "name" and before.value in _DECLARES) \
                or jslex.is_punct(after, *_ASSIGNS) or jslex.is_punct(before, "++", "--"):
            return True
        opener = events.enclosing(tokens, match, k)
        while opener is not None:
            head = tokens[opener - 1] if opener else None
            close = match.get(opener, len(tokens) - 1)
            following = tokens[close + 1] if close + 1 < len(tokens) else None
            if tokens[opener].value == "(":
                if jslex.is_punct(following, "=>", "{", ":") and not (
                        head is not None and head.kind == "name" and head.value in _NOT_PARAMETERS):
                    return True
                break
            if (head is not None and head.kind == "name" and head.value in ("const", "let", "var", "import")) \
                    or jslex.is_punct(following, "="):
                return True
            opener = events.enclosing(tokens, match, opener)
    return False


def _js_failed_body(tokens, match, name, at):
    """True when the name at tokens[at] holds a fetch response's body (const token = await res.json()) and is only
    logged under `if (!res.ok)`, so it holds the error the server answered with, not a token."""
    value = cfg_004.js_const_value(tokens, match, name, at)
    if value is None:
        return False
    a, b = value[1], value[2]
    if a < b and tokens[a].kind == "name" and tokens[a].value == "await":
        a += 1
    if not (b - a == 5 and tokens[a].kind == "name" and jslex.is_punct(tokens[a + 1], ".")
            and tokens[a + 2].value in ("json", "text") and jslex.is_punct(tokens[a + 3], "(")
            and jslex.is_punct(tokens[a + 4], ")")):
        return False
    response = tokens[a].value
    return any(y - x == 4 and jslex.is_punct(tokens[x], "!") and tokens[x + 1].value == response
               and jslex.is_punct(tokens[x + 2], ".") and tokens[x + 3].value == "ok"
               for x, y in cfg_004.js_if_terms(tokens, match, at))


# Python

def _py_chain(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return list(reversed(parts))


def _py_env_secret(node):
    """The env name when node reads os.environ["X"], os.environ.get("X") or os.getenv("X") with a secret name."""
    if isinstance(node, ast.Subscript) and _py_chain(node.value)[-1:] == ["environ"] \
            and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str) and secret_name(node.slice.value):
        return node.slice.value
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "getenv") \
            and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) \
            and secret_name(node.args[0].value) and _py_chain(node.func.value)[-1:] in (["environ"], ["os"]):
        return node.args[0].value
    return None


def _py_secret(node):
    """A description when node is a secret value, else None."""
    env = _py_env_secret(node)
    if env:
        return "the secret %s" % env
    if isinstance(node, ast.Name) and secret_name(node.id):
        return "the secret %s" % node.id
    if isinstance(node, ast.Attribute) and secret_name(node.attr) and not isinstance(node.value, ast.Call):
        return "the secret %s" % ".".join(_py_chain(node))
    return None


def _py_stored_secret(node):
    """A description when node reads a secret-named key of an object: row["access_token"], account.get("api_key")."""
    if isinstance(node, ast.Subscript):
        owner, key = _py_chain(node.value), node.slice
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
        owner, key = _py_chain(node.func.value), node.args[0]
    else:
        return None
    if owner and isinstance(key, ast.Constant) and isinstance(key.value, str) and secret_name(key.value):
        return "the secret %s[%s]" % (".".join(owner), key.value)
    return None


def _py_logged(node, literals=frozenset()):
    for arg in list(node.args) + [kw.value for kw in node.keywords]:
        for child in ([arg] + [v.value for v in arg.values if isinstance(v, ast.FormattedValue)]
                      if isinstance(arg, ast.JoinedStr) else [arg]):
            if isinstance(child, ast.Name) and child.id in literals:
                continue
            secret = _py_secret(child)
            if secret:
                return secret
            chain = _py_chain(child)
            if chain[-1:] == ["headers"] and not (len(chain) > 1 and set(events.words(chain[-2])) & _RESPONSES):
                return "every request header"
            if chain[-2:] == ["os", "environ"]:
                return "the whole environment"
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.func.attr == "get" \
                    and _py_chain(child.func.value)[-1:] == ["headers"] and child.args \
                    and isinstance(child.args[0], ast.Constant) and str(child.args[0].value).lower() in _SENSITIVE_HEADERS:
                return "the %s header" % child.args[0].value
            if isinstance(child, ast.Subscript) and _py_chain(child.value)[-1:] == ["headers"] \
                    and isinstance(child.slice, ast.Constant) and str(child.slice.value).lower() in _SENSITIVE_HEADERS:
                return "the %s header" % child.slice.value
    return None


_HTTP_VERBS = frozenset(("get", "post", "put", "patch", "delete", "request", "head", "options", "stream"))


def _py_pairs(node):
    """[(key, value node)] of a dict literal or a dict(...) call; [] for anything else."""
    if isinstance(node, ast.Dict):
        return [(key.value, value) for key, value in zip(node.keys, node.values)
                if isinstance(key, ast.Constant) and isinstance(key.value, str)]
    if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "dict":
        return [(keyword.arg, keyword.value) for keyword in node.keywords if keyword.arg]
    return []


def _py_param_secrets(pairs):
    """[(line, "url", what)] for each query parameter in pairs that is given a secret."""
    found = []
    for key, value in pairs:
        match = _URL_PARAM.search("?%s=" % key)
        secret = (_py_secret(value) or _py_stored_secret(value)) if match else None
        if secret and (match.group(1).lower() != "token" or _py_env_secret(value)):
            found.append((value.lineno, "url", secret))
    return found


def _py_scopes(tree):
    """The module and each function, each as the list of its own nodes (a nested function's are its own)."""
    scopes = []

    def collect(root):
        nodes, stack = [], list(ast.iter_child_nodes(root))
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                collect(node)
                continue
            nodes.append(node)
            stack.extend(ast.iter_child_nodes(node))
        scopes.append(nodes)

    collect(tree)
    return scopes


def _str_end(node):
    """The text a string expression ends with, when it is known: "?" for f"{base}/v1?"."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr) and node.values:
        return _str_end(node.values[-1])
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _str_end(node.right)
    return ""


def _in_address(nodes):
    """Ids of the expressions that go into an address right after its "?" or an "&": f"...?{x}", "...?" + x,
    "{}?{}".format(base, x) and "%s?%s" % (base, x)."""
    ids = set()
    for node in nodes:
        if isinstance(node, ast.JoinedStr):
            for left, right in zip(node.values, node.values[1:]):
                if isinstance(right, ast.FormattedValue) and _str_end(left).endswith(("?", "&")):
                    ids.add(id(right.value))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and _str_end(node.left).endswith(("?", "&")):
            ids.add(id(node.right))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant) \
                and isinstance(node.left.value, str) and re.search(r"[?&]%", node.left.value):
            ids.update(id(part) for part in (node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format" \
                and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str) \
                and re.search(r"[?&]\{", node.func.value.value):
            ids.update(id(part) for part in list(node.args) + [keyword.value for keyword in node.keywords])
    return ids


def _built(nodes):
    """{name: [(line, "assign" or "item", [(key, value)])]}: dicts given to a name in these nodes, by
    `name = {...}` (or dict(...)) and `name["key"] = value`, in line order."""
    built = {}
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            for target in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                if isinstance(target, ast.Name):
                    built.setdefault(target.id, []).append((node.lineno, "assign", _py_pairs(node.value)))
                elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) \
                        and isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
                    built.setdefault(target.value.id, []).append((node.lineno, "item",
                                                                  [(target.slice.value, node.value)]))
    for entries in built.values():
        entries.sort(key=lambda entry: entry[0])
    return built


def _latest(entries, line):
    """The pairs a name holds at `line`: its last assignment before it, and the items set after that."""
    held = []
    for at, kind, pairs in entries:
        if at >= line:
            break
        held = list(pairs) if kind == "assign" else held + pairs
    return held


def _py_query_secrets(nodes, module=None):
    """Secrets in query parameters within one scope: `params=` of an HTTP call or an httpx client,
    `session.params` (set, updated or given an item), the dict requests.get takes second, and urlencode(...)
    whose result goes into an address. Each is given a dict literal, dict(...) or the name of a dict: the one
    the name holds at that line in this scope, or else a module-level one (`module`)."""
    built = _built(nodes)
    found = []
    for value, line in _py_query_values(nodes):
        found += _py_param_secrets(_pairs_at(value, line, built, module or {}))
    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Attribute) \
                        and target.value.attr == "params" and isinstance(target.slice, ast.Constant) \
                        and isinstance(target.slice.value, str):
                    found += _py_param_secrets([(target.slice.value, node.value)])
    return found


def _pairs_at(value, line, built, module):
    """The (key, value) pairs of a dict written in place, or of the one a name holds at that line."""
    if isinstance(value, ast.Name):
        if value.id in built:
            return _latest(built[value.id], line)
        return _latest(module.get(value.id, []), float("inf"))
    return _py_pairs(value)


def _py_query_values(nodes):
    """[(value node, line)] of what the nodes of one scope put in a query string whole (see _py_query_secrets)."""
    address = _in_address(nodes)
    loads = {node.id for node in nodes if isinstance(node, ast.Name) and id(node) in address}
    found = []
    for node in nodes:
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Attribute) and target.attr == "params"
                                                for target in node.targets):
            found.append((node.value, node.lineno))
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in _HTTP_VERBS or name in ("Client", "AsyncClient"):
            for keyword in node.keywords:
                if keyword.arg == "params":
                    found.append((keyword.value, node.lineno))
        if name == "get" and isinstance(func, ast.Attribute) and _py_chain(func.value)[-1:] == ["requests"] \
                and len(node.args) > 1:
            found.append((node.args[1], node.lineno))
        if name == "update" and isinstance(func, ast.Attribute) and isinstance(func.value, ast.Attribute) \
                and func.value.attr == "params" and node.args:
            found.append((node.args[0], node.lineno))
        if name == "urlencode" and node.args and (id(node) in address or _assigned_to(nodes, node) & loads):
            found.append((node.args[0], node.lineno))
    return found


def _assigned_to(nodes, call):
    """The names `call`'s result is assigned to in this scope."""
    return {target.id for node in nodes if isinstance(node, ast.Assign) and node.value is call
            for target in node.targets if isinstance(target, ast.Name)}


def _py_literals(tree):
    """Names the module binds once, at its top level, to a string literal (ADMIN_PASSWORD = "password")."""
    bound = {}
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names = [node.id]
        elif isinstance(node, ast.arg):
            names = [node.arg]
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = [node.name]
        elif isinstance(node, ast.alias):
            names = [(node.asname or node.name).split(".")[0]]
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names = [node.name]
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            names = list(node.names)
        for name in names:
            bound[name] = bound.get(name, 0) + 1
    return {target.id for node in getattr(tree, "body", []) if isinstance(node, (ast.Assign, ast.AnnAssign))
            for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
            if isinstance(target, ast.Name) and bound.get(target.id) == 1 and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)}


def _py_shapes(tree):
    found = []
    scopes = _py_scopes(tree)
    parents = events.py_parents(tree)
    literals = _py_literals(tree)
    module = _built(scopes[-1])       # collect() lists the module last
    for nodes in scopes:
        found += _py_query_secrets(nodes, module)
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            values = node.values
            for left, right in zip(values, values[1:]):
                if isinstance(left, ast.Constant) and isinstance(left.value, str) and isinstance(right, ast.FormattedValue):
                    match = _URL_PARAM.search(left.value)
                    secret = _py_secret(right.value)
                    if match and secret and (match.group(1).lower() != "token" or _py_env_secret(right.value)):
                        found.append((node.lineno, "url", secret))
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            owner = _py_chain(func.value)[-1:] if isinstance(func, ast.Attribute) else []
            logging_call = (name in _LOG_METHODS and owner and (owner[0] in _LOG_OWNERS
                                                                 or "logger" in events.words(owner[0]))) or name == "print"
            if logging_call and not cfg_004.py_gated(parents, node, None):
                what = _py_logged(node, literals)
                if what:
                    found.append((node.lineno, "log", what))
    return sorted(set(found))
