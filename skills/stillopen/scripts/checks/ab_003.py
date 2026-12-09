"""AB-003: costly routes (AI models, texts, emails, headless browsers) with no rate limit.

A route the app serves (lib.handlers) is costly when it calls a paid or heavy service,
directly or one step into the functions it calls. A call counts only when the object it
is made on comes from the service's SDK: a name imported from it (type-only imports left
out), or a variable built from one (`const openai = new OpenAI()`, `client =
genai.Client()`, `this.client = new Anthropic()`). The shapes:
- AI models: chat.completions.create (and .parse, .stream), responses.create (and
  .stream), messages.create (and .stream), embeddings.create, images.generate,
  completions.create, generate_content, generateContent, generateText, streamText,
  generateObject, streamObject;
- texts: Twilio messages.create;
- emails: Resend emails.send (Emails.send in Python), SendGrid's send, Nodemailer's sendMail;
- headless browsers: puppeteer's launch, playwright's chromium, firefox or webkit launch.
It is reported when no rate limit covers the route. Sign-in, sign-up and reset routes
(AB-001's) and webhook, callback, cron and OAuth paths are left alone.
"""
import ast
import weakref

from checks import ab_001
from lib import events, finding, handlers, jslex, trace

CHECK_ID = "AB-003"
_AI_MODULES = ("openai", "@anthropic-ai/sdk", "anthropic", "@google/generative-ai", "@google/genai",
               "google.generativeai", "google.genai", "ai", "groq-sdk", "groq", "@mistralai/mistralai", "mistralai",
               "cohere-ai", "cohere", "together-ai", "together")
_AI_CHAINS = (("chat", "completions", "create"), ("completions", "parse"), ("completions", "stream"),
              ("responses", "create"), ("responses", "stream"), ("messages", "create"), ("messages", "stream"),
              ("embeddings", "create"), ("images", "generate"), ("completions", "create"), ("generate_content",),
              ("generateContent",), ("generateText",), ("streamText",), ("generateObject",), ("streamObject",))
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
    defs = events.definitions(ctx)
    for handler in handlers.handlers(ctx):
        if ab_001._SKIP.search(handler.path):
            continue
        costly = _costly(ctx, defs, handler)
        if costly is None or handlers.limited(ctx, handler, limits):
            continue
        if ab_001._auth_kind(ctx, defs, handler)[0] is not None:
            continue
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


def _costly(ctx, defs, handler):
    """(kind, call text, file, line) for the first costly call in the handler or one step in, else None."""
    if handler.language == "py":
        hit = _py_costly(ctx, handler.file, handler.body)
    else:
        hit = _js_costly(ctx, handler.source, *handler.body)
    if hit is not None:
        return hit
    for name in handlers._calls(ctx, handler):
        for other, language, body in defs.get(name, ()):
            hit = _py_costly(ctx, other, body) if language == "py" else _js_costly(ctx, other, *body)
            if hit is not None:
                return hit
    return None


def _bound(ctx, rel):
    """{module: names bound to it} in a file: imported names, and variables built from them. Cached per file."""
    store = _CACHE.setdefault(ctx, {})
    if rel not in store:
        store[rel] = _py_bound(ctx.py_ast(rel)) if rel.endswith(".py") else _js_bound(ctx.tokens(rel))
    return store[rel]


def _matches(chain, bound):
    """The kind of a costly call chain whose root comes from that service's SDK, else None."""
    root = chain[1:] if len(chain) > 1 and chain[0] in _SELF else chain
    for kind, modules, shapes in _KINDS:
        names = set()
        for module in modules:
            names |= bound.get(module, set())
        if not names or root[0] not in names:
            continue
        for shape in shapes:
            if tuple(root[-len(shape):]) == shape and (len(root) > 1 or root[0] == shape[0]):
                return kind
    return None


# JavaScript

def _js_bound(tokens):
    found = {}
    for module in handlers.js_modules(tokens):
        key = "ai" if module.startswith("@ai-sdk/") else module
        if key in _WANTED:
            found.setdefault(key, set()).update(jslex.imports_from(tokens, module))
    if not found:
        return found
    for _ in range(2):
        for i in range(len(tokens) - 3):
            if tokens[i].kind != "name" or not jslex.is_punct(tokens[i + 1], "="):
                continue
            k = i + 2
            while k < len(tokens) and tokens[k].value in ("new", "await"):
                k += 1
            if k < len(tokens) and tokens[k].kind == "name":
                for names in found.values():
                    if tokens[k].value in names:
                        names.add(tokens[i].value)
    return found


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


def _js_costly(ctx, rel, start, end):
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
        if kind is not None:
            return kind, ".".join(chain), rel, tokens[k].line
    return None


# Python

def _py_bound(tree):
    found = {}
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
    for _ in range(2):
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                root = _py_chain(node.value)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for names in found.values():
                    if root and root[0] in names:
                        names.update(t.id if isinstance(t, ast.Name) else t.attr for t in targets
                                     if isinstance(t, (ast.Name, ast.Attribute)))
    return found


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
