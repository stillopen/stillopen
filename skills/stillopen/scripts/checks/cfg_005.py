"""CFG-005: preview deployments without protection, and allowlists that admit a whole shared hosting domain.

- config: the Vercel snapshot's project (GET /v9/projects/{idOrName}) has neither
  ssoProtection (Vercel Authentication) nor passwordProtection set. Every deploymentType
  value covers previews; an unknown value means could not check;
- code: an origin or redirect allowlist that admits every site on a shared hosting domain
  (vercel.app, netlify.app, pages.dev and the like), where anyone can publish: a glob where
  a glob matcher, Next.js serverActions.allowedOrigins, Django's CSRF_TRUSTED_ORIGINS or
  better-auth's trustedOrigins reads it, a regular expression with a wildcard before the
  domain (or, in JavaScript, no `^` at the start), or a suffix test such as
  `origin.endsWith(".vercel.app")` that grants access. Globs and patterns must sit where a
  name says origin, cors, redirect, callback or allow. A test that is the condition of an if
  that refuses (throws, returns false, a 4xx, a redirect elsewhere than the value tested)
  keeps previews out and is left alone; negated, it lets only that domain through.
"""
import ast
import re

from lib import events, finding, jslex, trace

CHECK_ID = "CFG-005"
SHARED = ("vercel.app", "netlify.app", "pages.dev", "workers.dev", "herokuapp.com", "onrender.com", "github.io",
          "fly.dev", "up.railway.app", "web.app", "firebaseapp.com", "azurewebsites.net", "amplifyapp.com")
DEPLOYMENT_TYPES = frozenset(("all", "preview", "prod_deployment_urls_and_all_previews", "all_except_custom_domains"))
_CONTEXT = re.compile(r"(?i)origin|cors|redirect|callback|allow")
_SUFFIX_CALLS = frozenset(("endsWith", "endswith"))
_PLAIN = {
    "config": dict(
        headline="Your preview deployments are open to anyone",
        risk="Preview builds of your site have no login or password in front of them, so anyone with a link can use "
             "unreleased features and whatever data they reach."),
    "code": dict(
        headline="Your app trusts sites that anyone can publish",
        risk="Your app trusts every site on a shared hosting domain such as vercel.app, where anyone can publish, so a "
             "stranger's site gets the same access as yours."),
}


def run(ctx, spec):
    findings = []
    unknown = None
    snapshot = ctx.snapshot("vercel")
    if snapshot is not None:
        found, unknown = _config(spec, snapshot)
        findings.extend(found)
    elif _uses_vercel(ctx):
        unknown = "The app deploys on Vercel, but no Vercel snapshot was collected, so preview protection was not read."
    for rel in events.js_files(ctx):
        for line, text in _javascript(ctx.tokens(rel), rel):
            findings.append(_code(ctx, spec, rel, line, text))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            for line, text in _python(tree):
                findings.append(_code(ctx, spec, rel, line, text))
    if not findings and unknown:
        return finding.result(CHECK_ID, "could_not_check", unknown)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _uses_vercel(ctx):
    """True when the code shows the app deploys on Vercel: a vercel.json, the CLI in package.json or a workflow."""
    for rel in ctx.files:
        name = rel.rsplit("/", 1)[-1]
        if name in ("vercel.json", "vercel.ts"):
            return True
        if name == "package.json" or (rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml"))):
            if re.search(r"\bvercel\b", ctx.read(rel)):
                return True
    return False


def _config(spec, snapshot):
    """([finding], reason it could not decide or None)."""
    project = (snapshot.get("items") or {}).get("project")
    if not isinstance(project, dict) or "ssoProtection" not in project or "passwordProtection" not in project:
        return [], "The Vercel snapshot does not record the project's deployment protection."
    settings = [project.get("ssoProtection"), project.get("passwordProtection")]
    if any(settings):
        kinds = [item.get("deploymentType") if isinstance(item, dict) else None for item in settings if item]
        if all(kind in DEPLOYMENT_TYPES for kind in kinds):
            return [], None
        return [], "The Vercel snapshot records a deployment protection scope this check does not know (%s)." % (
            ", ".join(str(kind) for kind in kinds))
    name = project.get("name") or "the project"
    where = finding.location("config", "vercel: project.ssoProtection", 1,
                             "ssoProtection: null\npasswordProtection: null", 1)
    return [finding.make_finding(
        spec, [where], "config", key="previews",
        actually="Neither Vercel Authentication nor Password Protection is set for %s, so its preview deployments are "
                 "public." % name,
        trace_steps=[trace.step("setting", "ssoProtection and passwordProtection are both empty", where),
                     trace.step("impact", "Every preview URL opens for anyone who has or guesses it, with the "
                                          "preview's own keys and data")],
        **_PLAIN["config"])], None


def _code(ctx, spec, rel, line, text):
    here = ctx.location(rel, line)
    return finding.make_finding(
        spec, [here], "code", key="code:%s:%d" % (rel, line),
        actually="%s: %s." % (rel, text),
        trace_steps=[trace.step("flaw", text, here),
                     trace.step("impact", "Anyone can publish a site on that domain whose address fits, and the app "
                                          "trusts it as its own")],
        **_PLAIN["code"])


_SEP = r"(?:\\\.|\[\.\]|\.)"
GLOB_MATCHERS = frozenset(("minimatch", "micromatch", "picomatch", "isMatch", "wildcardMatch", "matchesGlob",
                           "fnmatch", "fnmatchcase"))
_NEXT_CONFIG = re.compile(r"(?:^|/)next\.config\.(?:js|mjs|cjs|ts|mts)$")
_ORIGIN_WORDS = re.compile(r"(?i)origin|redirect|callback|return_?to|^next$")
_REFUSING = re.compile(r"(?i)disallow|deny|block|reject|forbid|preview|noindex")


def shared_wildcard(text, regex=False, anchored_start=True):
    """(shared domain, "glob", "regex" or "suffix") when a value admits a whole shared domain, else None.

    glob: a `*` in the host before the domain (it only works where a glob matcher reads it);
    regex (regex=True): a wildcard (`.`, `*`, `+`, `?`, a class or a group) in the host
    before the domain, or no `^` at the start where the matcher does not anchor it
    (anchored_start=False, as for JavaScript's test()); suffix: the value is the domain, with
    or without a leading dot (it only matters when a suffix test reads it)."""
    for domain in SHARED:
        if text.strip() in (domain, "." + domain):
            return domain, "suffix"
        if not regex:
            if re.search(r"\*[\w*.-]*\.%s(?::\d+)?(?:/|$)" % re.escape(domain), text):
                return domain, "glob"
            continue
        match = re.search(_SEP + _SEP.join(re.escape(label) for label in domain.split(".")), text)
        if not match:
            continue
        if not anchored_start and not text.lstrip().startswith(("^", "\\A")):
            return domain, "regex"
        prefix = re.sub(r"\\[/.:-]", "", text[:match.start()]).replace("^", "")
        host = prefix.rsplit("//", 1)[-1]
        if re.search(r"[.*+?\[\](){}|]|\\[wWsSdD]", host):
            return domain, "regex"
    return None


def _js_context(tokens, match, index):
    """Names around a literal: the variable, key, callee and receiver of its enclosing brackets."""
    names = []
    k = index
    for _level in range(4):
        open_index = events.enclosing(tokens, match, k)
        if open_index is None or open_index == 0:
            break
        before = tokens[open_index - 1]
        if tokens[open_index].value == "(":
            names.append(before.value)
            if open_index > 2 and jslex.is_punct(tokens[open_index - 2], "."):
                names.append(tokens[open_index - 3].value)
        elif jslex.is_punct(before, "=", ":") and open_index > 1:
            j = open_index - 2
            while j >= 0 and tokens[j].line == before.line and not jslex.is_punct(tokens[j], ";", "{", ","):
                if tokens[j].kind == "name":
                    names.append(tokens[j].value)
                j -= 1
        k = open_index
    if index > 1 and jslex.is_punct(tokens[index - 1], ":", "="):
        names.append(tokens[index - 2].value)
    return names


def _admits(kind, names, globbing):
    """Whether a matched glob or regex is really used as an allowlist entry."""
    if kind == "glob" and not globbing:
        return False
    return any(_CONTEXT.search(str(name)) for name in names)


def _js_suffix_trusts(tokens, match, k, functions):
    """True when `X.endsWith(".vercel.app")` grants access: X is an origin or redirect target, the test is not
    negated, the function around it is not one that refuses or flags previews, and it is not the condition of an if
    that refuses (if (origin.endsWith(".vercel.app")) return res.sendStatus(403)). A negated test whose if refuses
    (if (!origin.endsWith(...)) return 403) lets only that domain through, and grants."""
    open_index = events.enclosing(tokens, match, k)
    if open_index is None or open_index < 3 or tokens[open_index - 1].value not in _SUFFIX_CALLS \
            or not jslex.is_punct(tokens[open_index - 2], ".", "?."):
        return False
    names = []
    j = open_index - 3
    while j >= 0:
        token = tokens[j]
        if token.kind == "name":
            names.append(token.value)
        elif jslex.is_punct(token, ")") and j in match:
            names.extend(t.value for t in tokens[match[j]:j] if t.kind == "name")
            j = match[j]
        elif not jslex.is_punct(token, ".", "?."):
            break
        j -= 1
    refused = _js_if_refuses(tokens, match, j + 1, names)
    if j >= 0 and jslex.is_punct(tokens[j], "!"):
        if refused is not True:
            return False
    elif refused:
        return False
    owners = [name for name, spans in functions.items() if any(start <= k < end for start, end in spans)]
    if any(_REFUSING.search(name) for name in owners):
        return False
    return any(_ORIGIN_WORDS.search(name) for name in names)


_JS_REFUSALS = frozenset(("throw", "Error"))


_GENERIC = frozenset(("req", "request", "headers", "get", "nextUrl", "url", "String", "URL", "new"))


def _js_if_refuses(tokens, match, start, tested=()):
    """For a test starting at tokens[start]: True when it is (a part of) the condition of an if whose statement
    refuses, False when it is the condition of one that does not, None when it is no if's condition. A statement
    refuses when it throws, makes an Error, returns false or null, sets a 4xx status, or redirects elsewhere than
    the value tested (the names in tested, the request's own aside): sending the visitor to the tested address
    grants it. A leading ! is the caller's to read."""
    at = start - 1 if start and jslex.is_punct(tokens[start - 1], "!") else start
    opener = events.enclosing(tokens, match, at)
    while opener is not None and opener > 0 and jslex.is_punct(tokens[opener], "(") \
            and tokens[opener - 1].kind == "punct" and not jslex.is_punct(tokens[opener - 1], ")", "]"):
        opener = events.enclosing(tokens, match, opener)        # a grouping parenthesis: (a && b)
    if opener is None or opener == 0 or not jslex.is_punct(tokens[opener], "(") or tokens[opener - 1].value != "if" \
            or opener not in match:
        return None
    close = match[opener]
    end = events.statement_end(tokens, match, close + 1)
    tested = set(tested) - _GENERIC
    for k in range(close + 1, end):
        token = tokens[k]
        if (token.kind == "name" and token.value in _JS_REFUSALS) or (token.kind == "num" and _CLIENT_ERROR.match(
                token.value)) or (token.value == "return" and k + 1 < end and tokens[k + 1].value in ("false", "null")):
            return True
        if token.kind == "name" and token.value == "redirect" and k + 1 < end and jslex.is_punct(tokens[k + 1], "(") \
                and (k + 1) in match and not any(t.kind == "name" and t.value in tested
                                                 for t in tokens[k + 2:match[k + 1]]):
            return True     # NextResponse.redirect(new URL("https://app.example.com")): away from the preview
    return False


_CLIENT_ERROR = re.compile(r"^4\d\d$")


def _javascript(tokens, rel=""):
    match = events.pairs(tokens)
    globbing = any(t.kind == "name" and t.value in GLOB_MATCHERS for t in tokens)
    next_config = bool(_NEXT_CONFIG.search(rel))
    better_auth = any(t.kind == "str" and (t.value == "better-auth" or t.value.startswith("better-auth/"))
                      for t in tokens)      # its trustedOrigins take wildcards (better-auth.com/docs/reference/options)
    functions = None
    on_line = {}
    for token in tokens:
        if token.kind == "name":
            on_line.setdefault(token.line, []).append(token.value)
    found = []
    for k, token in enumerate(tokens):
        if token.kind not in ("str", "regex"):
            continue
        matched = shared_wildcard(token.value, regex=token.kind == "regex", anchored_start=False)
        if matched is None:
            continue
        domain, kind = matched
        if kind == "suffix":
            if functions is None:
                functions = events.js_functions(tokens)
            if not _js_suffix_trusts(tokens, match, k, functions):
                continue
        else:
            names = _js_context(tokens, match, k) + on_line.get(token.line, [])
            if not _admits(kind, names, globbing or (next_config and "allowedOrigins" in names)
                           or (better_auth and "trustedOrigins" in names)):
                continue
            if token.kind == "regex" and _js_regex_refuses(tokens, match, k):
                continue
        found.append((token.line, "the allowlist accepts every %s address that fits %s, and anyone can publish "
                                  "there" % (domain, _shown(token))))
    return sorted(set(found))


def _js_regex_refuses(tokens, match, k):
    """True when the regular expression at tokens[k] is tested (/re/.test(x), /re/.exec(x), x.match(/re/)), not
    negated, as the condition of an if that refuses: if (/\\.vercel\\.app$/.test(origin)) return 403."""
    if k + 3 < len(tokens) and jslex.is_punct(tokens[k + 1], ".") and tokens[k + 2].value in ("test", "exec") \
            and jslex.is_punct(tokens[k + 3], "("):
        start = k
    else:
        opener = events.enclosing(tokens, match, k)
        if opener is None or opener < 2 or tokens[opener - 1].value != "match" \
                or not jslex.is_punct(tokens[opener - 2], ".", "?."):
            return False
        start = opener - 3
        while start > 0 and (tokens[start - 1].kind == "name" or jslex.is_punct(tokens[start - 1], ".", "?.")):
            start -= 1
    negated = start and jslex.is_punct(tokens[start - 1], "!")
    tested = [t.value for t in tokens[k + 4:match.get(k + 3, k + 4)] if t.kind == "name"] if start == k else \
        [tokens[j].value for j in range(start, k) if tokens[j].kind == "name"]
    return not negated and _js_if_refuses(tokens, match, start, tested) is True


def _shown(token):
    return "/%s/" % token.value if token.kind == "regex" else '"%s"' % token.value


def _py_if_refuses(test, parents, tested=()):
    """For a test (a call): (negated, True when it is (a part of) the condition of an if whose body refuses, False
    when of one that does not, None when of none). A body refuses when it raises, returns False or None, calls
    abort, names a 4xx status, or redirects elsewhere than the value tested (the names in tested)."""
    node, negated = test, False
    parent = parents.get(id(node))
    while isinstance(parent, (ast.UnaryOp, ast.BoolOp)):
        if isinstance(parent, ast.UnaryOp):
            if not isinstance(parent.op, ast.Not):
                return negated, None
            negated = not negated
        node, parent = parent, parents.get(id(parent))
    if not isinstance(parent, ast.If) or parent.test is not node:
        return negated, None
    for item in parent.body:
        for child in ast.walk(item):
            if isinstance(child, ast.Raise) or (isinstance(child, ast.Return) and (
                    child.value is None or isinstance(child.value, ast.Constant) and child.value.value in (False, None))):
                return negated, True
            if isinstance(child, ast.Call) and _name(child.func) in ("abort", "HttpResponseForbidden",
                                                                      "PermissionDenied"):
                return negated, True
            if isinstance(child, ast.Constant) and type(child.value) is int and 400 <= child.value < 500:
                return negated, True
            if isinstance(child, (ast.Name, ast.Attribute)) and re.match(r"^HTTP_4\d\d_", _name(child)):
                return negated, True
            if isinstance(child, ast.Call) and _name(child.func) in ("redirect", "RedirectResponse",
                                                                      "HttpResponseRedirect") and not any(
                    _name(part) in set(tested) - {"request", "req", "headers", "get", "url"}
                    for argument in child.args + [k.value for k in child.keywords] for part in ast.walk(argument)):
                return negated, True
    return negated, False


def _name(node):
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""


def _py_suffix_trusts(call, parents):
    """The Python twin of _js_suffix_trusts, for `origin.endswith(".vercel.app")`."""
    names = [n.id if isinstance(n, ast.Name) else n.attr for n in ast.walk(call.func.value)
             if isinstance(n, (ast.Name, ast.Attribute))]
    negated, refused = _py_if_refuses(call, parents, names)
    if (negated and refused is not True) or (not negated and refused):
        return False
    parent = parents.get(id(call))
    node = parent
    while node is not None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _REFUSING.search(node.name):
            return False
        node = parents.get(id(node))
    return any(_ORIGIN_WORDS.search(name) for name in names)


def _python(tree):
    parents = events.py_parents(tree)
    globbing = any((isinstance(n, ast.Name) and n.id in GLOB_MATCHERS) or (
        isinstance(n, ast.Attribute) and n.attr in GLOB_MATCHERS) for n in ast.walk(tree))
    found = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
            continue
        names, regex, suffix_call, anchored = [], False, None, True
        parent = parents.get(id(node))
        child = node
        for _level in range(4):
            if parent is None:
                break
            if isinstance(parent, ast.keyword):
                names.append(parent.arg or "")
                regex = regex or "regex" in (parent.arg or "").lower()
            elif isinstance(parent, ast.Call):
                func = parent.func
                names.append(func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", ""))
                if isinstance(func, ast.Attribute):
                    names.append(getattr(func.value, "id", getattr(func.value, "attr", "")))
                    if func.attr in _SUFFIX_CALLS and suffix_call is None:
                        suffix_call = parent
                    if func.attr in ("compile", "match", "fullmatch", "search"):
                        regex = True
                        anchored = anchored and func.attr != "search"
            elif isinstance(parent, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
                target_names = [getattr(t, "id", getattr(t, "attr", "")) for t in targets]
                names.extend(target_names)
                regex = regex or any("regex" in name.lower() for name in target_names)
            elif isinstance(parent, ast.Dict) and child in parent.values:
                key = parent.keys[parent.values.index(child)]
                names.append(key.value if isinstance(key, ast.Constant) else "")
            child, parent = parent, parents.get(id(parent))
        matched = shared_wildcard(node.value, regex=regex, anchored_start=anchored)
        if matched is None:
            continue
        domain, kind = matched
        if kind == "suffix":
            if suffix_call is None or not _py_suffix_trusts(suffix_call, parents):
                continue
        elif not _admits(kind, names, globbing or "CSRF_TRUSTED_ORIGINS" in names):
            continue      # Django's CSRF_TRUSTED_ORIGINS takes "https://*.example.com" for every subdomain
        elif regex and isinstance(parents.get(id(node)), ast.Call) and _py_if_refuses(
                parents[id(node)], parents) == (False, True):
            continue      # if re.search(r"\.vercel\.app$", origin): raise ...
        found.append((node.lineno, "the allowlist accepts every %s address that fits \"%s\", and anyone can "
                                   "publish there" % (domain, node.value)))
    return sorted(set(found))
