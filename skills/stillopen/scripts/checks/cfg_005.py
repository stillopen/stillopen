"""CFG-005: preview deployments without protection, and allowlists that admit a whole shared hosting domain.

- config: the Vercel snapshot's project (GET /v9/projects/{idOrName}) has neither
  ssoProtection (Vercel Authentication) nor passwordProtection set. Every deploymentType
  value covers previews; an unknown value means could not check;
- code: an origin or redirect allowlist that admits every site on a shared hosting domain
  (vercel.app, netlify.app, pages.dev and the like), where anyone can publish: a glob where
  a glob matcher or Next.js serverActions.allowedOrigins reads it, a regular expression with
  a wildcard before the domain (or, in JavaScript, no `^` at the start), or a suffix test
  such as `origin.endsWith(".vercel.app")` that grants access. Globs and patterns must sit
  where a name says origin, cors, redirect, callback or allow.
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
    negated, and the function around it is not one that refuses or flags previews."""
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
    if j >= 0 and jslex.is_punct(tokens[j], "!"):
        return False
    owners = [name for name, spans in functions.items() if any(start <= k < end for start, end in spans)]
    if any(_REFUSING.search(name) for name in owners):
        return False
    return any(_ORIGIN_WORDS.search(name) for name in names)


def _javascript(tokens, rel=""):
    match = events.pairs(tokens)
    globbing = any(t.kind == "name" and t.value in GLOB_MATCHERS for t in tokens)
    next_config = bool(_NEXT_CONFIG.search(rel))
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
            if not _admits(kind, names, globbing or (next_config and "allowedOrigins" in names)):
                continue
        found.append((token.line, "the allowlist accepts every %s address that fits %s, and anyone can publish "
                                  "there" % (domain, _shown(token))))
    return sorted(set(found))


def _shown(token):
    return "/%s/" % token.value if token.kind == "regex" else '"%s"' % token.value


def _py_suffix_trusts(call, parents):
    """The Python twin of _js_suffix_trusts, for `origin.endswith(".vercel.app")`."""
    names = [n.id if isinstance(n, ast.Name) else n.attr for n in ast.walk(call.func.value)
             if isinstance(n, (ast.Name, ast.Attribute))]
    parent = parents.get(id(call))
    if isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not):
        return False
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
            elif isinstance(parent, (ast.Assign, ast.AnnAssign)):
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
        elif not _admits(kind, names, globbing):
            continue
        found.append((node.lineno, "the allowlist accepts every %s address that fits \"%s\", and anyone can "
                                   "publish there" % (domain, node.value)))
    return sorted(set(found))
