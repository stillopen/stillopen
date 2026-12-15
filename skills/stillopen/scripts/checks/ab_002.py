"""AB-002: rate limits keyed on an address anyone can fake, or counted separately by each worker.

A key anyone can fake:
- a slowapi key_func or fastapi-limiter identifier that reads X-Forwarded-For and keeps
  the first entry or the whole value (keeping the last entry, which the proxy adds, is fine;
  a docstring or other lone string that names the header is no read of it);
- slowapi's get_ipaddr, which returns a header spelled X_FORWARDED_FOR that no standard
  proxy sets, so the client wrote it;
- fastapi-limiter's RateLimiter with no identifier here or in FastAPILimiter.init, whose
  default keeps the first X-Forwarded-For entry;
- an express-rate-limit or express-slow-down keyGenerator that reads x-forwarded-for the
  same way, or an Express app with such a limiter that sets "trust proxy" to true.
Next.js routes are left out: Vercel overwrites X-Forwarded-For.

Counts kept per worker: a slowapi Limiter with no storage_uri (or memory://), or an
express-rate-limit or express-slow-down limiter with no store, while a server setting in
the limiter's folder or above runs several workers: gunicorn `workers`, `-w` or
`--workers` for gunicorn, uvicorn or hypercorn, pm2 `instances` or `-i`, or cluster.fork().
"""
import ast
import posixpath
import re

from lib import events, finding, jslex, trace

CHECK_ID = "AB-002"
_FORWARDED = re.compile(r"(?i)x[-_]forwarded[-_]for")
_JS_LIMITERS = ("express-rate-limit", "express-slow-down")
_WORKER_FLAG = re.compile(r"\b(gunicorn|uvicorn|hypercorn)\b[^\n]*?\s(?:-w|--workers)(?:\s*=\s*|\s*)(\d+)")
_APP_MODULE = re.compile(r"\s([A-Za-z_][\w.]*):[A-Za-z_]\w*")
_PM2_FLAG = re.compile(r"\bpm2(?:-runtime)?\s+start\b[^\n]*?\s(?:-i|--instances)\s+(max|-?\d+)")
_COMMAND_FILE = re.compile(r"(?:^|/)(?:Procfile|Dockerfile[^/]*|Makefile|[^/]+\.(?:sh|toml|json|ya?ml|cfg|ini))$")
_GUNICORN_CONF = re.compile(r"(?:^|/)gunicorn[^/]*\.py$")
_PM2_CONF = re.compile(r"(?:^|/)(?:ecosystem|pm2)\.config\.(?:[cm]?js|json)$")
_SPOOF = dict(
    headline="Anyone can dodge your rate limits by faking their address",
    risk="Your rate limit counts visitors by an address they can write themselves, so a script sends a new one "
         "with every request and is never limited.",
    fix_prompt="Fix {check_id}: in {path} line {line}, count requests by an address the client cannot write: the "
               "X-Forwarded-For entry your own proxy adds (the last one when exactly one proxy appends to it), or "
               "the connecting address with the server's proxy setting limited to your proxy (Express trust proxy "
               "set to the number of proxies, uvicorn --forwarded-allow-ips set to the proxy's address).")
_MEMORY = dict(
    headline="Your rate limits are several times looser than you set",
    risk="Each of your server's workers keeps its own count, so the real limit is the one you set times the "
         "number of workers, and it starts again whenever a worker restarts.",
    fix_prompt="Fix {check_id}: in {path} line {line}, keep the limiter's counts in a shared store such as Redis "
               "(slowapi storage_uri=\"redis://...\", express-rate-limit store: new RedisStore(...)), so every "
               "worker counts together.")
SPOOF = _SPOOF          # the plain words of a key anyone can fake, which P-07 confirms live
SPOOF_HEADLINE = _SPOOF["headline"]
_GET_IPADDR = "the X_FORWARDED_FOR header that slowapi's get_ipaddr reads"
_FASTAPI_DEFAULT = "fastapi-limiter's default identifier, the first X-Forwarded-For entry"
_WHY = {_GET_IPADDR: "which no proxy sets, so only the client can"}
_SPOOF_IMPACT = "A script sends a different address with every request, so each one starts a fresh count"
_MEMORY_IMPACT = "The real limit is the one set times the number of workers, and a restart clears it"


def run(ctx, spec):
    findings = []
    workers = _worker_settings(ctx)
    py_limiters, identifiers = _py_limiters(ctx)
    js_limiters = _js_limiters(ctx)
    seen = set()

    def add(key, locations, kind, actually, steps, **plain):
        if key in seen:
            return
        seen.add(key)
        findings.append(finding.make_finding(spec, locations, kind, key=key, actually=actually,
                                             trace_steps=steps, **plain))

    defaults = {}
    for limiter in py_limiters + js_limiters:
        here = ctx.location(limiter["file"], limiter["line"])
        spoof = _spoofed_key(ctx, limiter, identifiers)
        if spoof is not None and spoof[0] == _FASTAPI_DEFAULT:
            defaults.setdefault(limiter["file"], []).append(limiter["line"])
        elif spoof is not None:
            what, rel, line = spoof
            why = _WHY.get(what, "which the client can set")
            flaw = ctx.location(rel, line)
            add("key:%s:%d" % (rel, line), [flaw], "code",
                "The rate limiter in %s counts requests by %s, %s." % (limiter["file"], what, why),
                [trace.step("entry", "%s counts requests per visitor" % limiter["call"], here),
                 trace.step("flaw", "The key is %s, %s" % (what, why), flaw),
                 trace.step("impact", _SPOOF_IMPACT)], **_SPOOF)
        if limiter["memory"]:
            setting = _workers_for(workers, limiter)
            if setting is not None:
                line = limiter.get("memory_line") or limiter["line"]
                here = ctx.location(limiter["file"], line)
                add("memory:%s:%d" % (limiter["file"], line), [here], "config",
                    "The rate limiter in %s keeps its counts in memory while %s." % (limiter["file"], setting["text"]),
                    [trace.step("flaw", "%s keeps its counts in this process's memory" % limiter["call"], here),
                     trace.step("setting", "%s (%s)" % (setting["text"], setting["file"]),
                                ctx.location(setting["file"], setting["line"])),
                     trace.step("impact", _MEMORY_IMPACT)], **_MEMORY)
    for rel, lines in defaults.items():
        lines = sorted(set(lines))
        here = [ctx.location(rel, line) for line in lines]
        steps = [trace.step("entry", "fastapi-limiter's RateLimiter counts requests per visitor", here[0]),
                 trace.step("flaw", "No identifier is given, so the key is %s, which the client can set"
                            % _FASTAPI_DEFAULT, here[0])]
        if len(lines) > 1:
            steps.append(trace.step("note", "The same limiter setup is used on lines %s" % _and(lines[1:])))
        add("key-default:%s" % rel, here, "code",
            "The rate limiter in %s counts requests by %s, which the client can set." % (rel, _FASTAPI_DEFAULT),
            steps + [trace.step("impact", _SPOOF_IMPACT)], **_SPOOF)
    for rel, line in _trust_proxy_true(ctx):
        limiter = _trusting_limiter(js_limiters, rel)
        if limiter is None:
            continue
        here = ctx.location(rel, line)
        add("key:%s:%d" % (rel, line), [here], "code",
            "%s sets trust proxy to true, so req.ip, which the rate limiter counts by, is the first "
            "X-Forwarded-For entry, which the client can set." % rel,
            [trace.step("flaw", "trust proxy is true, so req.ip is the leftmost X-Forwarded-For entry", here),
             trace.step("entry", "%s counts requests by req.ip" % limiter["call"],
                        ctx.location(limiter["file"], limiter["line"])),
             trace.step("impact", _SPOOF_IMPACT)], **_SPOOF)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _and(numbers):
    words = [str(n) for n in numbers]
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def _trusting_limiter(limiters, rel):
    """A limiter in the same app as rel that counts by req.ip: no keyGenerator, or one that reads ip."""
    folder = posixpath.dirname(rel)
    for limiter in limiters:
        if not (folder == "" or limiter["file"] == rel or limiter["file"].startswith(folder + "/")):
            continue
        key = limiter["key"]
        if key is None or any(t.kind == "name" and t.value == "ip" for t in limiter["tokens"][key[0]:key[1]]):
            return limiter
    return None


def _code_files(files):
    return [rel for rel in files if not events.is_test(rel) and not events.is_tooling(rel)]


# Python limiters

def _imports(tree, prefix):
    return any(isinstance(node, ast.ImportFrom) and (node.module or "").startswith(prefix)
               or isinstance(node, ast.Import) and any(a.name.startswith(prefix) for a in node.names)
               for node in ast.walk(tree))


def _call_name(node):
    func = node.func
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")


def _keyword(node, name):
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _py_limiters(ctx):
    """slowapi Limiters and fastapi-limiter RateLimiters, and identifiers set in FastAPILimiter.init."""
    found, identifiers = [], []
    for rel in _code_files(events.py_files(ctx)):
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        slowapi, fastapi_limiter = _imports(tree, "slowapi"), _imports(tree, "fastapi_limiter")
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            if name == "Limiter" and slowapi:
                key = _keyword(node, "key_func") or (node.args[0] if node.args else None)
                storage = _keyword(node, "storage_uri")
                memory = storage is None or isinstance(storage, ast.Constant) and (
                    storage.value is None or str(storage.value).startswith("memory://"))
                found.append(dict(file=rel, line=node.lineno, call="slowapi's Limiter", language="py",
                                  key=key, default=None, memory=memory))
            elif name == "RateLimiter" and fastapi_limiter:
                bucket = _pyrate_memory(tree, _keyword(node, "limiter"))
                found.append(dict(file=rel, line=node.lineno, call="fastapi-limiter's RateLimiter", language="py",
                                  key=_keyword(node, "identifier"), default="fastapi-limiter",
                                  memory=bucket is not None, memory_line=bucket))
            elif name == "init" and fastapi_limiter and _keyword(node, "identifier") is not None:
                identifiers.append((rel, _keyword(node, "identifier")))
    return found, identifiers


def _pyrate_memory(tree, value):
    """The line of a pyrate-limiter Limiter given only rates (its in-memory bucket), else None.

    fastapi-limiter 0.2 takes `limiter=Limiter(Rate(...))`; 0.1 kept its counts in Redis and has no `limiter`.
    """
    if isinstance(value, ast.Name):
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == value.id for t in node.targets):
                value = node.value
                break
    if not isinstance(value, ast.Call) or _call_name(value) != "Limiter" or not value.args:
        return None
    first = value.args[0]
    rates = first.elts if isinstance(first, (ast.List, ast.Tuple)) else [first]
    if all(isinstance(rate, ast.Call) and _call_name(rate) in ("Rate", "InMemoryBucket") for rate in rates):
        return value.lineno
    return None


def _py_receiver(node):
    """The chain of names before an attribute (limits.get_ip gives ("limits",)), None first when a call or an index
    makes it."""
    chain = []
    while isinstance(node, ast.Attribute):
        chain.insert(0, node.attr)
        node = node.value
    chain.insert(0, node.id if isinstance(node, ast.Name) else None)
    return tuple(chain)


def _py_spoof(ctx, rel, key):
    """(what, file, line) when the Python key function (bound as the language binds names, events.resolve) keeps an
    address the client writes."""
    if key is None:
        return None
    name = key.attr if isinstance(key, ast.Attribute) else getattr(key, "id", None)
    if name == "get_ipaddr":
        return _GET_IPADDR, rel, key.lineno
    receiver = _py_receiver(key.value) if isinstance(key, ast.Attribute) else ()
    bodies = [(rel, key)] if isinstance(key, ast.Lambda) else [
        (other, body) for other, language, body in (events.resolve(ctx, rel, name, receiver) if name else ())
        if language == "py"]
    for other, body in bodies:
        prose = {id(n.value) for n in ast.walk(body) if isinstance(n, ast.Expr)}     # a docstring or a lone string
        reads = [n for n in ast.walk(body) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                 and _FORWARDED.search(n.value) and id(n) not in prose]
        if reads and not _py_takes_last(body):
            first = any(isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) and n.slice.value == 0
                        for n in ast.walk(body))
            return _entry(first), other, reads[0].lineno
    return None


def _entry(first):
    return "the first X-Forwarded-For entry" if first else "the whole X-Forwarded-For header"


def _py_takes_last(node):
    for child in ast.walk(node):
        if isinstance(child, ast.Subscript):
            index = child.slice
            if isinstance(index, ast.UnaryOp) and isinstance(index.op, ast.USub):
                return True
        if isinstance(child, ast.Call) and _call_name(child) == "pop" and not child.args:
            return True
    return False


# JavaScript limiters

def _js_limiters(ctx):
    """express-rate-limit and express-slow-down limiters, with their options."""
    found = []
    for rel in _code_files(events.js_files(ctx)):
        tokens = ctx.tokens(rel)
        local = {}
        for module in _JS_LIMITERS:
            for name, imported in jslex.imports_from(tokens, module).items():
                if imported in ("default", "*", "rateLimit", "slowDown"):
                    local[name] = module
        if not local:
            continue
        for i in range(len(tokens) - 1):
            if tokens[i].kind != "name" or tokens[i].value not in local or not jslex.is_punct(tokens[i + 1], "("):
                continue
            if i > 0 and tokens[i - 1].kind == "name" and tokens[i - 1].value in ("function", "import"):
                continue
            args = jslex.split_args(tokens, i + 1)
            options = jslex.object_entries(tokens, *args[0]) if args else {}
            if options is None:
                continue
            found.append(dict(file=rel, line=tokens[i].line, call="%s's %s" % (local[tokens[i].value],
                                                                              tokens[i].value),
                              language="js", key=options.get("keyGenerator"), default=None,
                              memory="store" not in options, tokens=tokens))
    return found


def _js_spoof(ctx, limiter):
    key = limiter["key"]
    if key is None:
        return None
    tokens, rel = limiter["tokens"], limiter["file"]
    start, stop = key
    ranges = [(rel, tokens, start, stop)]
    if stop - start == 1 and tokens[start].kind == "name":
        ranges = [(other, ctx.tokens(other), body[0], body[1])
                  for other, language, body in events.resolve(ctx, rel, tokens[start].value) if language == "js"]
    for other, toks, a, b in ranges:
        reads = [t for t in toks[a:b] if t.kind == "str" and _FORWARDED.search(t.value)]
        if reads and not _js_takes_last(toks, a, b):
            first = any(jslex.is_punct(toks[k], "[") and (toks[k + 1].kind == "num" and toks[k + 1].value == "0"
                                                          or toks[k - 1].value in ("const", "let", "var"))
                        for k in range(max(a, 1), min(b, len(toks) - 1)))
            return _entry(first), other, reads[0].line
    return None


def _js_takes_last(tokens, start, end):
    for k in range(start, min(end, len(tokens) - 2)):
        if jslex.is_punct(tokens[k], "[", "(") and jslex.is_punct(tokens[k + 1], "-") \
                and tokens[k + 2].kind == "num":
            return True
        if tokens[k].kind == "name" and tokens[k].value == "pop" and jslex.is_punct(tokens[k + 1], "(") \
                and jslex.is_punct(tokens[k + 2], ")"):
            return True
    return False


def _trust_proxy_true(ctx):
    found = []
    for rel in _code_files(events.js_files(ctx)):
        tokens = ctx.tokens(rel)
        for i in range(len(tokens) - 6):
            if not (jslex.is_punct(tokens[i + 1], "(") and tokens[i + 2].kind == "str"
                    and tokens[i + 2].value == "trust proxy"):
                continue
            if tokens[i].value == "set" and jslex.is_punct(tokens[i + 3], ",") and tokens[i + 4].kind == "name" \
                    and tokens[i + 4].value == "true" and jslex.is_punct(tokens[i + 5], ")"):
                found.append((rel, tokens[i].line))
            elif tokens[i].value == "enable" and jslex.is_punct(tokens[i + 3], ")"):
                found.append((rel, tokens[i].line))
    return found


def _spoofed_key(ctx, limiter, identifiers):
    if limiter["language"] == "js":
        return _js_spoof(ctx, limiter)
    if limiter["default"] == "fastapi-limiter" and limiter["key"] is None:
        if not identifiers:
            return _FASTAPI_DEFAULT, limiter["file"], limiter["line"]
        for rel, key in identifiers:
            spoof = _py_spoof(ctx, rel, key)
            if spoof is not None:
                return spoof
        return None
    return _py_spoof(ctx, limiter["file"], limiter["key"])


# Worker settings

def _worker_settings(ctx):
    """Settings that run several workers: {file, line, language, text}."""
    found = []
    scripts = set(events.js_files(ctx))
    for rel in _code_files(ctx.files):
        if _GUNICORN_CONF.search(rel):
            tree = ctx.py_ast(rel)
            for node in tree.body if tree is not None else ():
                if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "workers" for t in node.targets):
                    text = _gunicorn_workers(node.value)
                    if text:
                        found.append(dict(file=rel, line=node.lineno, language="py", text=text,
                                          folder=posixpath.dirname(rel)))
        elif _PM2_CONF.search(rel):
            found.extend(_pm2_instances(rel, ctx.tokens(rel)))
        if _COMMAND_FILE.search(rel):
            for number, line in enumerate(ctx.read(rel).split("\n"), start=1):
                if line.strip().startswith(("#", "//")):
                    continue
                flat = re.sub(r"[\"'\[\],]", " ", line)
                match = _WORKER_FLAG.search(flat)
                if match and int(match.group(2)) > 1:
                    found.append(dict(file=rel, line=number, language="py",
                                      text="%s runs %s workers" % (match.group(1), match.group(2)),
                                      folder=_app_folder(rel, flat[match.start(1):])))
                match = _PM2_FLAG.search(flat)
                if match and match.group(1) != "1":
                    found.append(dict(file=rel, line=number, language="js", text=_pm2_text(match.group(1)),
                                      folder=posixpath.dirname(rel)))
        if rel in scripts:
            tokens = ctx.tokens(rel)
            for index in jslex.find_member_calls(tokens, ("cluster", "fork")):
                found.append(dict(file=rel, line=tokens[index].line, language="js",
                                  text="the server forks workers with cluster.fork()", folder=posixpath.dirname(rel)))
    return found


def _app_folder(rel, command):
    """The folder of the app a server command runs: `gunicorn api.main:app` in the root runs api/."""
    folder = posixpath.dirname(rel)
    match = _APP_MODULE.search(command)
    if match and "." in match.group(1):
        package = match.group(1).rsplit(".", 1)[0].replace(".", "/")
        folder = posixpath.join(folder, package) if folder else package
    return folder


def _gunicorn_workers(value):
    if isinstance(value, ast.Constant) and isinstance(value.value, int) and not isinstance(value.value, bool):
        return "gunicorn runs %d workers" % value.value if value.value > 1 else None
    names = [_call_name(n) for n in ast.walk(value) if isinstance(n, ast.Call)]
    if "cpu_count" in names:
        return "gunicorn runs a worker count worked out from the CPU count"
    numbers = [int(n.value) for n in ast.walk(value) if isinstance(n, ast.Constant)
               and (isinstance(n.value, int) and not isinstance(n.value, bool)
                    or isinstance(n.value, str) and n.value.isdigit())]
    if any(number > 1 for number in numbers):
        return "gunicorn runs up to %d workers" % max(numbers)
    return None


def _pm2_text(value):
    if value in ("max", "0", "-1"):
        return "pm2 runs one instance per CPU"
    return "pm2 runs %s instances" % value


def _pm2_instances(rel, tokens):
    found = []
    for i in range(len(tokens) - 2):
        if tokens[i].kind in ("name", "str") and tokens[i].value == "instances" and jslex.is_punct(tokens[i + 1], ":"):
            value = tokens[i + 2]
            if jslex.is_punct(value, "-") and i + 3 < len(tokens):
                text = "-" + tokens[i + 3].value
            elif value.kind in ("num", "str"):
                text = value.value
            else:
                continue
            if text != "1":
                found.append(dict(file=rel, line=tokens[i].line, language="js", text=_pm2_text(text),
                                  folder=posixpath.dirname(rel)))
    return found


def _workers_for(workers, limiter):
    """The first worker setting for the app the limiter is in: its folder or above, in its language."""
    folder = posixpath.dirname(limiter["file"])
    for setting in workers:
        where = setting["folder"]
        if setting["language"] == limiter["language"] and (
                where == "" or folder == where or folder.startswith(where + "/")):
            return setting
    return None
