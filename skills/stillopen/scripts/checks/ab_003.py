"""AB-003: costly routes (AI models, texts, emails, headless browsers) with no rate limit.

A route the app serves (lib.handlers) is costly when it calls a paid or heavy service,
directly or one step into the functions it calls (each followed to the function it is
bound to, lib.events.resolve). A call counts only when the object it
is made on comes from the service's SDK: a name imported from it (type-only imports left
out), or a variable built from one (`const openai = new OpenAI()`, `client =
genai.Client()`, `this.client = new Anthropic()`), in the file or in a file of the
project it is imported from (`import { openai } from "@/lib/openai"`, its export resolved
as the module system does; `from app.llm import client`; a whole module, `llm.client`),
or a client a function returns whole (a factory: `return new OpenAI()`, a lazy singleton's
`return client`) and a FastAPI parameter filled with one (`Depends(get_client)`) or typed
as one (`client: OpenAI`). The shapes:
- AI models: chat.completions.create (and .parse, .stream), responses.create (and
  .stream), messages.create (and .stream), embeddings.create, images.generate,
  completions.create, generate_content, generateContent, generateText, streamText,
  generateObject, streamObject, and OpenAIApi's createChatCompletion, createCompletion,
  createEmbedding and createImage (openai-edge);
- texts: Twilio messages.create;
- emails: Resend emails.send (Emails.send in Python), SendGrid's send, Nodemailer's sendMail;
- headless browsers: puppeteer's launch, playwright's chromium, firefox or webkit launch.
It is reported when no rate limit covers the route (a limiter that skips successful
requests does not). Sign-in, sign-up and reset routes (AB-001's) and webhook, callback,
cron and OAuth paths are left alone.
"""
import ast
import weakref

from checks import ab_001
from lib import events, finding, handlers, jslex, routedata, trace

CHECK_ID = "AB-003"
_AI_MODULES = ("openai", "@anthropic-ai/sdk", "anthropic", "@google/generative-ai", "@google/genai",
               "google.generativeai", "google.genai", "ai", "groq-sdk", "groq", "@mistralai/mistralai", "mistralai",
               "cohere-ai", "cohere", "together-ai", "together", "openai-edge")
# OpenAIApi (openai-edge, and the openai package before version 4) asks a model through methods of its own:
# createChatCompletion, createCompletion, createEmbedding, createImage (openai-edge's README).
_AI_CHAINS = (("chat", "completions", "create"), ("completions", "parse"), ("completions", "stream"),
              ("responses", "create"), ("responses", "stream"), ("messages", "create"), ("messages", "stream"),
              ("embeddings", "create"), ("images", "generate"), ("completions", "create"), ("generate_content",),
              ("generateContent",), ("generateText",), ("streamText",), ("generateObject",), ("streamObject",),
              ("createChatCompletion",), ("createCompletion",), ("createEmbedding",), ("createImage",))
_KINDS = (
    ("ai", _AI_MODULES, _AI_CHAINS),
    ("text", ("twilio",), (("messages", "create"),)),
    ("email", ("resend",), (("emails", "send"), ("Emails", "send"))),
    ("email", ("nodemailer",), (("sendMail",),)),
    ("email", ("@sendgrid/mail",), (("send",),)),
    ("browser", ("puppeteer", "puppeteer-core"), (("launch",),)),
    ("browser", ("playwright", "playwright-core", "playwright.sync_api", "playwright.async_api"),
     (("chromium", "launch"), ("firefox", "launch"), ("webkit", "launch"))),
)
_WANTED = frozenset(module for _kind, modules, _shapes in _KINDS for module in modules)
_SELF = ("this", "self", "cls")
_WHAT = {"ai": "an AI model", "text": "a text message service", "email": "an email service",
         "browser": "a headless browser"}
_PLAIN = {
    "ai": dict(headline="Anyone can run up your AI bill on this route with no limit",
               risk="This route calls a paid AI model with no limit on how often it runs, so a script can call it "
                    "nonstop and you pay for every call."),
    "text": dict(headline="Anyone can make your app send paid text messages nonstop",
                 risk="This route sends text messages with no limit on how often it runs, so a script can send "
                      "them nonstop and you pay for every one."),
    "email": dict(headline="Anyone can make your app send emails nonstop",
                  risk="This route sends email with no limit on how often it runs, so a script can use up your "
                       "sending quota and hurt the reputation your emails depend on to arrive."),
    "browser": dict(headline="Anyone can make your server start browsers nonstop",
                    risk="This route starts a headless browser, which takes a lot of memory and time, with no limit, "
                         "so a few scripted calls can slow your server down or crash it."),
}
_IMPACT = {
    "ai": "A script calls the route in a loop and every call is billed to you",
    "text": "A script calls the route in a loop and every text is billed to you",
    "email": "A script calls the route in a loop until your sending quota runs out",
    "browser": "A few calls at once use up the server's memory, so it slows down or stops",
}
_CACHE = weakref.WeakKeyDictionary()


def run(ctx, spec):
    findings = []
    limits = handlers.global_limits(ctx)
    for handler in handlers.handlers(ctx):
        if ab_001._SKIP.search(handler.path):
            continue
        costly = _costly(ctx, handler)
        if costly is None or handlers.limited(ctx, handler, limits, successes=True):
            continue
        if ab_001._auth_kind(ctx, None, handler)[0] is not None:
            continue        # AB-001's
        kind, call, rel, line = costly
        here = ctx.location(handler.file, handler.line)
        text = "%s %s calls %s (%s)" % (handler.method, handler.path, _WHAT[kind], call)
        steps = [trace.step("entry", text, here)]
        if (rel, line) != (handler.file, handler.line):
            steps.append(trace.step("flaw", "%s is called here" % call, ctx.location(rel, line)))
        steps += [trace.step("missing", "No rate limit covers this route",
                             searched=["a limiter decorator or dependency", "rate-limit middleware",
                                       "a limiter call in the handler or one step into it"]),
                  trace.step("impact", _IMPACT[kind])]
        findings.append(finding.make_finding(
            spec, [here], "code", key="%s:%s" % (handler.method, handler.path),
            actually="%s %s (%s) calls %s (%s) and no rate limit covers it." % (
                handler.method, handler.path, handler.file, _WHAT[kind], call),
            trace_steps=steps, **_PLAIN[kind]))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _costly(ctx, handler):
    """(kind, call text, file, line) for the first costly call in the handler or one step into the functions it
    calls, each resolved where it is called (events.resolve), not by its name alone across the project."""
    if handler.language == "py":
        hit = _py_costly(ctx, handler.file, handler.body)
    else:
        hit = _js_costly(ctx, handler.source, *handler.body)
    if hit is not None:
        return hit
    if handler.language == "py":
        for _name, bodies in events.reached(ctx, handler.source, handler.body):
            for other, language, body in bodies:
                hit = _py_costly(ctx, other, body) if language == "py" else _js_costly(ctx, other, *body)
                if hit is not None:
                    return hit
        return None
    tokens = ctx.tokens(handler.source)
    for name, chain, k in events.js_call_sites(tokens, *handler.body):
        for other, language, body in events.resolve(ctx, handler.source, name, chain, k):
            if language != "js":
                continue
            # a branch the call can never reach: checkAuth(callback) leaves isGetMethod at its default of true, so
            # the emails under `if (... && !isGetMethod)` never go out (routedata.js_dead_branch)
            hit = _js_costly(ctx, other, *body, skip=lambda site, other=other, body=body, k=k: routedata.js_dead_branch(
                ctx, handler.source, k, other, body, site))
            if hit is not None:
                return hit
    return None


def _bound(ctx, rel):
    """{module: names bound to it} in a file: names imported from the SDK, names imported from the project's own
    files that are bound there (`import { openai } from "@/lib/openai"`, `from app.llm import client`), a project
    module's bound names under its namespace ("llm.client" for `from app import llm`), and variables built from any of
    them. Cached per file; a file met again while its imports are followed (a cycle) gives its own names only."""
    store = _CACHE.setdefault(ctx, {})
    key = ("bound", rel)
    if key not in store:
        python = rel.endswith(".py")
        store[key] = _py_bound(ctx.py_ast(rel)) if python else _js_bound(ctx.tokens(rel))
        seeds = _py_imported(ctx, rel) if python else _js_imported(ctx, rel)
        if seeds:
            store[key] = _py_bound(ctx.py_ast(rel), seeds) if python else _js_bound(ctx.tokens(rel), seeds)
    return store[key]


def _seed(found, modules, local):
    for module in modules:
        found.setdefault(module, set()).add(local)


def _namespace(ctx, found, local, target):
    """Bind local.name for each name a project module binds (a namespace import of it)."""
    for module, names in _bound(ctx, target).items():
        for name in names:
            if "." not in name:
                found.setdefault(module, set()).add(local + "." + name)


def _js_imported(ctx, rel):
    """{module: names} a JavaScript file imports from the project's own files that are bound to an SDK there, each
    export resolved as the module system does (a default export, a rename, a barrel's re-export)."""
    found = {}
    for local, (module, original) in routedata._js_imports(ctx, rel).items():
        target = routedata._js_project_file(ctx, rel, module)
        if target is None or target == rel or not target.endswith(handlers._JS_EXTS):
            continue
        if original == "*":
            _namespace(ctx, found, local, target)
            continue
        _seed(found, _js_export_modules(ctx, routedata._js_resolve_export(ctx, target, original)), local)
    return found


def _js_export_modules(ctx, resolved):
    """The SDK modules a resolved export (routedata._js_resolve_export) is bound to."""
    if resolved is None:
        return []
    if resolved[0] == "local" and resolved[1].endswith(handlers._JS_EXTS):
        return [module for module, names in _bound(ctx, resolved[1]).items() if resolved[2] in names]
    if resolved[0] == "package":
        key = "ai" if resolved[1].startswith("@ai-sdk/") else resolved[1]
        return [key] if key in _WANTED else []
    if resolved[0] == "span":       # export default new OpenAI(), written in place
        tokens = ctx.tokens(resolved[1])
        k, end = resolved[2]
        while k < end and tokens[k].value in ("new", "await"):
            k += 1
        if k < end and tokens[k].kind == "name":
            return [module for module, names in _bound(ctx, resolved[1]).items() if tokens[k].value in names]
    return []


def _py_imported(ctx, rel):
    """{module: names} a Python file imports from the project's own modules that are bound to an SDK there, and the
    names of project modules it imports whole (import app.llm as llm, from app import llm), under their namespace."""
    found = {}
    for local, (module, original, level) in routedata._py_imports(ctx, rel).items():
        if any((module or "") == wanted or (module or "").startswith(wanted + ".") for wanted in _WANTED):
            continue            # the SDK itself, which _py_bound reads
        if original is None:
            target = routedata._py_project_module(ctx, rel, module, level)
            if target is not None and target != rel and "." not in local:
                _namespace(ctx, found, local, target)
            continue
        target = routedata._py_project_module(ctx, rel, module, level)
        modules = [key for key, names in _bound(ctx, target).items() if original in names] \
            if target is not None and target != rel else []
        if modules:
            _seed(found, modules, local)
            continue
        whole = routedata._py_project_module(ctx, rel, ((module + ".") if module else "") + original, level)
        if whole is not None and whole != rel:
            _namespace(ctx, found, local, whole)
    return found


def _rooted(chain, names):
    """The chain with a namespace and its name joined when names hold them together (llm.client), else the chain."""
    if len(chain) > 1 and chain[0] + "." + chain[1] in names:
        return [chain[0] + "." + chain[1]] + chain[2:]
    return chain


def _matches(chain, bound):
    """The kind of a costly call chain whose root comes from that service's SDK, else None."""
    root = chain[1:] if len(chain) > 1 and chain[0] in _SELF else chain
    for kind, modules, shapes in _KINDS:
        names = set()
        for module in modules:
            names |= bound.get(module, set())
        here = _rooted(root, names)
        if not names or here[0] not in names:
            continue
        for shape in shapes:
            if tuple(here[-len(shape):]) == shape and (len(here) > 1 or here[0] == shape[0]):
                return kind
    return None


# JavaScript

def _js_bound(tokens, seeds=None):
    found = {module: set(names) for module, names in (seeds or {}).items()}
    for module in handlers.js_modules(tokens):
        key = "ai" if module.startswith("@ai-sdk/") else module
        if key in _WANTED:
            found.setdefault(key, set()).update(jslex.imports_from(tokens, module))
    if not found:
        return found
    functions = None
    for _ in range(3):
        for i in range(len(tokens) - 3):
            if tokens[i].kind != "name" or not jslex.is_punct(tokens[i + 1], "=", "??=", "||="):
                continue
            k = i + 2
            while k < len(tokens) and tokens[k].value in ("new", "await"):
                k += 1
            if k < len(tokens) and tokens[k].kind == "name":
                joined = tokens[k].value + "." + tokens[k + 2].value if k + 2 < len(tokens) and jslex.is_punct(
                    tokens[k + 1], ".", "?.") and tokens[k + 2].kind == "name" else None
                for names in found.values():
                    if tokens[k].value in names or joined in names:
                        names.add(tokens[i].value)
        functions = functions if functions is not None else events.js_functions(tokens)
        _js_factories(tokens, functions, found)
    return found


def _js_factories(tokens, functions, found):
    """Bind the functions of a file that return a client whole: `return new OpenAI()`, `return client` (a lazy
    singleton), `const getClient = () => new OpenAI()`. One that returns a call made on the client
    (`return openai.chat.completions.create(...)`) is no factory."""
    for name, bodies in functions.items():
        for start, end in bodies:
            starts = [k + 1 for k in range(start, end) if tokens[k].kind == "name" and tokens[k].value == "return"]
            if start and jslex.is_punct(tokens[start - 1], "=>"):
                starts.append(start)
            for k in starts:
                while k < end and tokens[k].value in ("new", "await"):
                    k += 1
                if k >= end or tokens[k].kind != "name":
                    continue
                j = k + 1
                if j < end and jslex.is_punct(tokens[j], "("):
                    j = jslex.matching(tokens, j) + 1
                while j < end and jslex.is_punct(tokens[j], "!"):
                    j += 1
                if j < end and not jslex.is_punct(tokens[j], ";", "}"):
                    continue
                for names in found.values():
                    if tokens[k].value in names:
                        names.add(name)


def _js_chain(tokens, match, paren):
    """Names along a call's receiver, through calls: new OpenAI().chat.completions.create -> [OpenAI, chat, ...]."""
    end = jslex._callee_end(tokens, paren)
    if end < 0 or tokens[end].kind != "name":
        return []
    chain = [tokens[end].value]
    j = end
    while j >= 2 and jslex.is_punct(tokens[j - 1], ".", "?."):
        before = tokens[j - 2]
        if before.kind == "name":
            chain.insert(0, before.value)
            j -= 2
        elif jslex.is_punct(before, ")") and (j - 2) in match and match[j - 2] >= 1 \
                and tokens[match[j - 2] - 1].kind == "name":
            j = match[j - 2] - 1
            chain.insert(0, tokens[j].value)
        else:
            break
    return chain


def _js_costly(ctx, rel, start, end, skip=None):
    bound = _bound(ctx, rel)
    if not bound:
        return None
    tokens = ctx.tokens(rel)
    store = _CACHE.setdefault(ctx, {})
    match = store.get(("pairs", rel))
    if match is None:
        match = store[("pairs", rel)] = events.pairs(tokens)
    for k in range(start, min(end, len(tokens))):
        if not jslex.is_punct(tokens[k], "("):
            continue
        chain = _js_chain(tokens, match, k)
        if not chain or (k > 1 and tokens[k - 2].kind == "name" and tokens[k - 2].value == "function"):
            continue
        kind = _matches(chain, bound)
        if kind is not None and not (skip and skip(k)):
            return kind, ".".join(chain), rel, tokens[k].line
    return None


# Python

def _py_bound(tree, seeds=None):
    found = {module: set(names) for module, names in (seeds or {}).items()}
    if tree is None:
        return found

    def bind(full, local):
        for wanted in _WANTED:
            if full == wanted or full.startswith(wanted + "."):
                found.setdefault(wanted, set()).add(local)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bind(alias.name, alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                bind(node.module, local)
                bind(node.module + "." + alias.name, local)
    if not found:
        return found
    for _ in range(3):
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                root = _py_chain(node.value)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for names in found.values():
                    if root and _rooted(root, names)[0] in names:
                        names.update(t.id if isinstance(t, ast.Name) else t.attr for t in targets
                                     if isinstance(t, (ast.Name, ast.Attribute)))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _py_function_bound(node, found)
    return found


def _py_made(value, names):
    """True when an expression is a client whole: a bound name, or a call of one (OpenAI(), openai.OpenAI(),
    get_client()); not a call made on a client (client.chat.completions.create(...))."""
    if isinstance(value, ast.Await):
        value = value.value
    if isinstance(value, ast.Call):
        value = value.func
        if isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name) and value.value.id in names \
                and value.attr[:1].isupper():
            return True         # openai.OpenAI(), genai.Client()
    return isinstance(value, ast.Name) and value.id in names


def _py_function_bound(function, found):
    """Bind a function that returns a client whole (a factory: `def get_client(): return OpenAI()`), and the
    parameters FastAPI fills with one: `client = Depends(get_client)`, `client: OpenAI`, `Annotated[OpenAI, ...]`."""
    returns = [node.value for node in ast.walk(function) if isinstance(node, ast.Return) and node.value is not None]
    args = function.args.args + function.args.kwonlyargs
    defaults = dict(zip([a.arg for a in function.args.args[len(function.args.args) - len(function.args.defaults):]],
                        function.args.defaults))
    defaults.update({a.arg: d for a, d in zip(function.args.kwonlyargs, function.args.kw_defaults) if d is not None})
    for names in found.values():
        if any(_py_made(value, names) for value in returns):
            names.add(function.name)
        for arg in args:
            given = [defaults.get(arg.arg)] + ([arg.annotation] if arg.annotation is not None else [])
            for root in given:
                for node in ast.walk(root) if root is not None else ():
                    depends = isinstance(node, ast.Call) and handlers._name(node) == "Depends" and node.args \
                        and isinstance(node.args[0], ast.Name) and node.args[0].id in names
                    typed = node is arg.annotation and isinstance(node, ast.Name) and node.id in names \
                        and node.id[:1].isupper()
                    if depends or typed:
                        names.add(arg.arg)
            if isinstance(arg.annotation, ast.Subscript) and handlers._name(arg.annotation.value) == "Annotated":
                first = arg.annotation.slice.elts[0] if isinstance(arg.annotation.slice, ast.Tuple) else None
                if isinstance(first, ast.Name) and first.id in names and first.id[:1].isupper():
                    names.add(arg.arg)


def _py_chain(node):
    """Names along an expression's receiver, through calls and awaits: genai.Client().models.generate_content."""
    chain = []
    while True:
        if isinstance(node, ast.Await):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Attribute):
            chain.insert(0, node.attr)
            node = node.value
        elif isinstance(node, ast.Name):
            chain.insert(0, node.id)
            return chain
        else:
            return chain


def _py_costly(ctx, rel, node):
    bound = _bound(ctx, rel)
    if not bound:
        return None
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            chain = _py_chain(child.func)
            kind = _matches(chain, bound) if chain else None
            if kind is not None:
                return kind, ".".join(chain), rel, child.lineno
    return None
