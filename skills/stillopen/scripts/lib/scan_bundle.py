"""P-04, the bundle: what the site hands to every browser, asked with nobody signed in.

- The entry page, the scripts it loads (script tags, module preloads) and the chunks those
  scripts name, followed until none is left: Next.js static paths, relative imports, the
  build's own file names ("assets/Page-1a2b.js" in Vite's list of lazy chunks,
  "static/chunks/..." in a Next.js build manifest), and the names webpack's runtime builds
  from its chunk map ("static/js/" + id + "." + hash + ".chunk.js"). Up to the scan's
  max_scripts requests (MAX_SCRIPTS unless --max-scripts says otherwise) to the site's own
  host, under the base URL's path; a crawl that stops with scripts left unread says how many
  it read, and does not pass. Third-party scripts are not fetched.
- Each script's string literals with the shape of a secret (lib.redact): a finding of
  SEC-001, its value redacted as everywhere.
- sourceMappingURL comments (and SourceMap headers): the maps they name are fetched, up
  to MAX_MAPS; one that is served is a finding of CFG-003. An inline map is one too.
- The Supabase client options where the code calls it with the project's URL (the first
  MAX_CALLS calls in a script): the implicit flow named is a finding of AUTH-001, and so is an
  auth block that leaves flowType out, unless the scripts carry @supabase/ssr, which always
  uses PKCE.
- Fixed paths: env files, the git folder, .DS_Store and the server's status page are
  findings of CFG-003 when the answer looks like what the path names; public API docs are
  noted. A control path that cannot exist tells a site that answers every path with its
  own page apart.
"""
import html.parser
import json
import posixpath
import re
from urllib.parse import urljoin, urlsplit

from lib import finding, probing, redact, scan_supabase, trace

MAX_SCRIPTS = 250   # a large single-page app names 200 or more chunks
MAX_MAPS = 3
MAX_CALLS = 20
CONTROL_PATH = "/stillopen-control-0e1f.txt"
_STRING = re.compile(r"""(["'`])([A-Za-z0-9_\-+/=.]{16,})\1""")
_NEXT_CHUNK = re.compile(r"""["'](/?_next/static/[\w./-]+?\.js)["']""")
_RELATIVE = re.compile(r"""(?:import\s*\(|\bfrom\s*|\bimport\s*)["'](\.{1,2}/[\w./-]+?\.m?js)["']""")
_BUILD_FILE = re.compile(r"""["'`]((?:assets|static)/[\w./-]+?\.m?js)["'`]""")
_WEBPACK_NAMES = re.compile(
    r"""["'](static/[\w/.-]*?)["']\s*\+\s*(?P<id>[^"'{}]{0,40}(?:\{[^{}]*\}[^"'{}]{0,40})?)\+\s*["'](?P<sep>[.-])["']"""
    r"""\s*\+\s*\{(?P<hashes>[^{}]*)\}\s*\[\s*\w+\s*\]\s*\+\s*["'](?P<ext>(?:\.chunk)?\.m?js)["']""")
_NAMED = re.compile(r"""\{([^{}]*)\}\s*\)?\s*\[\s*\w+\s*\]\s*\|\|""")
_PAIR = re.compile(r"""(?:"([^"]*)"|'([^']*)'|([\w$]+))\s*:\s*["']([\w./-]+)["']""")
_MAP = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")
_SUPABASE_CALL = re.compile(r"""["']https://[a-z0-9-]+\.supabase\.co["']\s*,\s*(?:["'][^"']*["']|[\w$.]+)\s*,\s*\{""")
_FLOW = re.compile(r"""flowType\s*:\s*["'](\w+)["']""")
_NO_URL_SESSION = re.compile(r"detectSessionInUrl\s*:\s*(?:false|!1)\b")
_SSR = "supabase-ssr/"
_ENV_NAME = re.compile(r"(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=")
FIXED = (
    ("/.env", "env"), ("/.env.local", "env"), ("/.git/HEAD", "git_head"), ("/.git/config", "git_config"),
    ("/.DS_Store", "ds_store"), ("/server-status", "status"),
    ("/openapi.json", "docs"), ("/swagger.json", "docs"), ("/docs", "docs_page"), ("/api-docs", "docs_page"),
)
_FIXED_TEXT = {
    "env": ("an env file", "high", "Anyone can download the settings file, and the keys and passwords in it"),
    "git_head": ("the git folder", "high", "Anyone can download the source code and its whole history"),
    "git_config": ("the git folder", "high", "Anyone can download the source code and its whole history"),
    "ds_store": ("a .DS_Store file", "low", "Anyone can list the names of the files in the folder"),
    "status": ("the server's status page", "medium", "Anyone can watch the server's live requests and its version"),
}


class _Assets(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.found = []

    def handle_starttag(self, tag, attrs):
        attrs = {name.lower(): value or "" for name, value in attrs}
        if tag == "script" and attrs.get("src"):
            self.found.append(attrs["src"])
        elif tag == "link" and attrs.get("href"):
            rel = attrs.get("rel", "").lower().split()
            if "modulepreload" in rel or ("preload" in rel and attrs.get("as", "").lower() == "script"):
                self.found.append(attrs["href"])


def page_scripts(text):
    parser = _Assets()
    try:
        parser.feed(text)
        parser.close()
    except (AssertionError, ValueError):
        pass
    return parser.found


def same_site(client, base_path, ref):
    """The path (and query) of `ref` on the client's own host and under its base path, resolved against
    base_path (a path under the base, as the scan writes them), or None."""
    url = urljoin("%s://%s%s%s" % (client.scheme, netloc(client), client.prefix, base_path), ref.strip())
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or (parts.hostname or "").lower() != client.host.lower() \
            or _port(parts.scheme, port) != _port(client.scheme, client.port):
        return None
    path = parts.path or "/"
    if client.prefix:
        if path != client.prefix and not path.startswith(client.prefix + "/"):
            return None     # outside the base path: the client always asks under it
        path = path[len(client.prefix):] or "/"
    return path + ("?" + parts.query if parts.query else "")


def _port(scheme, port):
    return port or (443 if scheme == "https" else 80)


def netloc(client):
    host = "[%s]" % client.host if ":" in client.host else client.host
    return host + (":%d" % client.port if client.port else "")


def build_root(path):
    """The site path a build's own file names start from: what comes before the script's assets/ or static/
    folder ("/" for /assets/index-1a2b.js, "/_next/" for /_next/static/chunks/main.js, "/" otherwise)."""
    path = path.split("?")[0]
    found = [at for at in (path.find("/assets/"), path.find("/static/")) if at >= 0]
    return path[:min(found) + 1] if found else "/"


def _pairs(text):
    return [(a or b or c, value) for a, b, c, value in _PAIR.findall(text)]


def webpack_chunks(text):
    """The file names webpack's runtime builds from its chunk map, such as
    "static/js/"+e+"."+{218:"6f4a6c39"}[e]+".chunk.js", with the names map of
    "static/chunks/"+(({209:"framework"})[e]||e)+"."+{...}[e]+".js" applied."""
    out = []
    for match in _WEBPACK_NAMES.finditer(text):
        named = _NAMED.search(match.group("id"))
        names = dict(_pairs(named.group(1))) if named else {}
        for key, digest in _pairs(match.group("hashes")):
            out.append("%s%s%s%s%s" % (match.group(1), names.get(key, key), match.group("sep"), digest,
                                       match.group("ext")))
    return out


def chunk_refs(text, script_path="/"):
    """The scripts a script names, as paths to resolve against script_path: Next.js static paths and relative
    imports as written, and the build's own file names (Vite's lazy chunks, a Next.js build manifest, webpack's
    chunk map), which start from the build's root, given relative to the script's folder so they resolve under
    a base path too ("./Page-1a2b.js" from /assets/index-9f.js)."""
    root = build_root(script_path)
    folder = posixpath.dirname(script_path.split("?")[0]) or "/"
    refs = ["/" + ref.lstrip("/") for ref in _NEXT_CHUNK.findall(text)] + _RELATIVE.findall(text)
    for ref in _BUILD_FILE.findall(text) + webpack_chunks(text):
        relative = posixpath.relpath(root + ref, folder)
        refs.append(relative if relative.startswith("../") else "./" + relative)
    return list(dict.fromkeys(refs))


def secrets(text):
    """[(kind, the text around it)] for each distinct secret-shaped string literal. The text around it
    is the code next to the literal up to the nearest quote on either side, so nothing of another string
    can show, and the literal itself redacted."""
    out, seen = [], set()
    for match in _STRING.finditer(text):
        value = match.group(2)
        kind = redact.secret_kind(value)
        if not kind or value in seen:
            continue
        seen.add(value)
        begin = max(0, match.start() - 60)
        before = re.split(r"[\"'`]", text[begin:match.start()])
        lead = before[-1]
        if len(before) == 1 and begin:
            cut = re.search(r"[;,{}()\s]", lead)
            lead = lead[cut.end():] if cut else ""
        after = re.split(r"[\"'`]", text[match.end():match.end() + 20])[0]
        shown = redact.redact_text(value)
        if shown == value:
            shown = redact.redact_value(value)
        quote_ = match.group(1)
        out.append((kind, (lead + quote_ + shown + quote_ + after).replace("\n", " ")))
    return out


def braces(text, start):
    """The balanced {...} that opens at text[start], or the rest of the text."""
    depth = 0
    for index in range(start, min(len(text), start + 4000)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    return text[start:start + 4000]


def auth_options(text):
    """[(verdict, the options)] for each Supabase client call with the project's URL: 'pkce', 'implicit'
    (named), 'default' (an auth block without flowType) or 'off' (detectSessionInUrl false)."""
    out = []
    for number, match in enumerate(_SUPABASE_CALL.finditer(text)):
        if number == MAX_CALLS:
            break
        options = braces(text, match.end() - 1)
        auth = re.search(r"\bauth\s*:\s*\{", options)
        block = braces(options, auth.end() - 1) if auth else ""
        flow = _FLOW.search(block)
        if _NO_URL_SESSION.search(block):
            out.append(("off", options))
        elif flow:
            out.append(("pkce" if flow.group(1) == "pkce" else "implicit", options))
        elif auth:
            out.append(("default", options))
    return out


def looks_like(kind, answer):
    text = answer.text()
    is_html = "html" in answer.headers.get("content-type", "") or text.lstrip()[:1] == "<"
    if kind == "env":
        return not is_html and bool(_ENV_NAME.search(text))
    if kind == "git_head":
        return bool(re.match(r"ref: refs/|[0-9a-f]{40}\s*$", text))
    if kind == "git_config":
        return "[core]" in text and not is_html
    if kind == "ds_store":
        return answer.body[:8] == b"\x00\x00\x00\x01Bud1"
    if kind == "status":
        return "Apache Server Status" in text or "Server Version:" in text
    if kind == "docs":
        body = answer.json()
        return isinstance(body, dict) and ("openapi" in body or "swagger" in body)
    if kind == "docs_page":
        return bool(re.search(r"swagger-ui|redoc", text, re.I))
    return False


def max_scripts(scan):
    return getattr(scan, "max_scripts", None) or MAX_SCRIPTS


def plan(scan):
    most = max_scripts(scan)
    return 1 + most + MAX_MAPS + 1 + len(FIXED), ["up to %d scripts from the site's own host, then %d fixed paths"
                                                  % (most, len(FIXED))]


def run(scan):
    """P-04: the entry page, its scripts and fixed paths, signed out."""
    site = scan.site
    state = {"scripts": [], "secrets": [], "maps": [], "auth": [], "fixed": [], "docs": [], "ssr": False,
             "entry": None, "named": 0, "unread": 0}
    stopped = None
    try:
        try:
            _crawl(scan, site, state)
        except probing.Refused as refused:      # the entry page, which the crawl needs: the fixed paths are still asked
            stopped = refused
        _fixed(scan, site, state)
    except probing.ProbeStop as stop:
        stopped = stop
    return [_sec001(scan, state, stopped), _cfg003(scan, state, stopped), _auth001(scan, state, stopped)]


def _get(scan, site, path, check_id):
    return site.fetch("GET", path, account=probing.NOBODY, check_id=check_id)


def _crawl(scan, site, state):
    entry = _get(scan, site, "/", "SEC-001")
    state["entry"] = entry.status
    if not 200 <= entry.status < 300:
        return
    queue, seen = [], set()     # seen: every script path ever queued, so none is asked twice

    def add(path):
        if path and path not in seen:
            seen.add(path)
            queue.append(path)

    for ref in page_scripts(entry.text()):
        add(same_site(site, "/", ref))
    maps = fetched = 0
    most = max_scripts(scan)
    while queue and fetched < most:      # requests, not scripts read: a 404 counts too
        path = queue.pop(0)
        fetched += 1
        try:
            answer = _get(scan, site, path, "SEC-001")
        except probing.Refused as refused:      # a path the app routes to code the scan may not ask: skipped
            fetched -= 1
            scan.skip("p04", refused, key=path)
            continue
        if not 200 <= answer.status < 300 or answer.text().lstrip()[:1] == "<":
            continue
        text = answer.text()
        state["scripts"].append(path)
        state["ssr"] = state["ssr"] or _SSR in text
        keys = getattr(scan, "bundle_keys", None)
        if keys is not None:        # the public Supabase key the site hands out, for P-02 and P-03 (memory only)
            for host, key in scan_supabase.bundle_keys(text).items():
                keys.setdefault(host, key)
        for kind, around in secrets(text):
            state["secrets"].append((path, kind, around, answer))
        for verdict, options in auth_options(text):
            state["auth"].append((path, verdict, options, answer))
        refs = _MAP.findall(text)[-1:] + [value for name, value in answer.headers.items()
                                          if name in ("sourcemap", "x-sourcemap")]
        for ref in refs:
            if ref.startswith("data:"):
                state["maps"].append((path, "inline", answer))
            elif maps < MAX_MAPS:
                target = same_site(site, path.split("?")[0], ref)
                if target:
                    try:
                        served = _get(scan, site, target, "CFG-003")
                    except probing.Refused as refused:
                        scan.skip("p04", refused, key=target)
                        continue
                    maps += 1
                    body = served.json()
                    if 200 <= served.status < 300 and isinstance(body, dict) and ("mappings" in body
                                                                                  or "sources" in body):
                        state["maps"].append((path, target, served))
        for ref in chunk_refs(text, path):
            add(same_site(site, path.split("?")[0], ref))
    state["named"], state["unread"] = len(seen), len(queue)


def _fixed(scan, site, state):
    control = _get(scan, site, CONTROL_PATH, "CFG-003")
    catch_all = control.body if 200 <= control.status < 300 else None
    for path, kind in FIXED:
        try:
            answer = _get(scan, site, path, "CFG-003")
        except probing.Refused as refused:      # a route of the app's not shown to only read
            scan.skip("p04", refused, key=path)
            continue
        if not 200 <= answer.status < 300 or (catch_all is not None and answer.body == catch_all):
            continue
        if looks_like(kind, answer):
            state["docs" if kind.startswith("docs") else "fixed"].append((path, kind, answer))


def _where(path):
    return "GET %s %s" % (path.split("?")[0], probing.describe(probing.NOBODY))


def _stopped(stopped):
    return " P-04 stopped early: %s." % stopped if stopped is not None else ""


def _sec001(scan, state, stopped):
    spec = scan.spec("SEC-001")
    findings = []
    for path, kind, around, answer in state["secrets"]:
        live = finding.location("http", _where(path), 2, "HTTP %d\n%s" % (answer.status, around), 1)
        steps = [trace.step("request", "Asked with nobody signed in, the site served %s" % path.split("?")[0], live,
                            verdict="unsafe", event=answer.event),
                 trace.step("impact", "Anyone who opens the site can copy the key from the script")]
        findings.append(finding.make_finding(
            spec, [live], "probe", key="P-04 %s %s" % (path, kind), trace_steps=steps, confidence="high",
            confirmed_live=True, title="A %s is served in the site's JavaScript (confirmed live)" % kind,
            actually="The live site serves %s, which holds a %s that every visitor downloads." % (
                path.split("?")[0], kind)))
    if findings:
        return finding.result("SEC-001", "failed", _stopped(stopped).strip(), findings)
    read = "%d script%s" % (len(state["scripts"]), "" if len(state["scripts"]) == 1 else "s")
    if stopped is not None:
        return finding.result("SEC-001", "could_not_check", "P-04 stopped after reading %s: %s." % (read, stopped))
    if not state["scripts"]:
        return finding.result("SEC-001", "could_not_check", "P-04 read no script from the site.")
    if state["unread"]:
        return finding.result("SEC-001", "could_not_check", "P-04 read %s and none held a secret key, but the site "
                                                            "names %d more it did not read (the limit is %d; give "
                                                            "--max-scripts %d to read them all)."
                              % (read, state["unread"], max_scripts(scan), state["named"]))
    return finding.result("SEC-001", "passed", "P-04 read %s from the live site; none held a secret key." % read)


def _cfg003(scan, state, stopped):
    spec = scan.spec("CFG-003")
    findings = []
    if state["maps"]:
        script, target, answer = state["maps"][0]
        if target == "inline":
            shown, label = "an inline source map", _where(script)
        else:
            body = answer.json()
            sources = body.get("sources") if isinstance(body.get("sources"), list) else []
            names = [str(name) for name in sources[:5]]
            shown, label = "sources: " + (", ".join(names) or "(none listed)"), _where(target)
        live = finding.location("http", label, 2, "HTTP %d\n%s" % (answer.status, shown), 1)
        count = len(state["maps"])
        steps = [trace.step("request", "%s names its source map, and the site serves it" % script.split("?")[0],
                            live, verdict="unsafe", event=answer.event),
                 trace.step("impact", "Anyone can rebuild the front-end source, with its comments and names")]
        findings.append(finding.make_finding(
            spec, [live], "probe", key="P-04 maps", trace_steps=steps, confidence="high", confirmed_live=True,
            title="Source maps are served with the site (confirmed live)",
            actually="The live site serves the source map%s of %d script%s, so its front-end source can be "
                     "rebuilt." % ("" if count == 1 else "s", count, "" if count == 1 else "s")))
    for path, kind, answer in state["fixed"]:
        what, severity, impact = _FIXED_TEXT[kind]
        if kind == "env":
            names = _ENV_NAME.findall(answer.text())
            severity = "critical" if any(redact.secret_kind(value.split("=", 1)[-1].strip().strip("\"'"))
                                         for value in answer.text().splitlines() if "=" in value) else severity
            shown = "\n".join("%s=%s" % (name, redact.ELLIPSIS) for name in names[:8])
        elif kind == "ds_store":
            shown = "%d bytes of a .DS_Store index" % len(answer.body)
        elif kind == "git_config":
            shown = _config_outline(answer.text())
        elif kind == "git_head":
            shown = redact.redact_text((answer.text().splitlines() or [""])[0])[:100]
        else:
            shown = "a server status page (%d bytes)" % len(answer.body)
        live = finding.location("http", _where(path), 2, "HTTP %d\n%s" % (answer.status, shown), 1)
        steps = [trace.step("request", "Asked with nobody signed in, the site served %s" % path, live,
                            verdict="unsafe", event=answer.event),
                 trace.step("impact", impact)]
        findings.append(finding.make_finding(
            spec, [live], "probe", key="P-04 " + path, trace_steps=steps, confidence="high", confirmed_live=True,
            severity=severity, title="The site serves %s at %s (confirmed live)" % (what, path),
            actually="GET %s answered %d with %s, to anyone who asks." % (path, answer.status, what)))
    docs = ""
    if state["docs"]:
        docs = " Public API documentation is served at %s: a map of the API for anyone, not a flaw by itself." % (
            ", ".join(path for path, _kind, _answer in state["docs"]))
    if findings:
        return finding.result("CFG-003", "failed", (docs + _stopped(stopped)).strip(), findings)
    if stopped is not None:
        return finding.result("CFG-003", "could_not_check", "P-04 stopped: %s.%s" % (stopped, docs))
    if not state["scripts"]:
        return finding.result("CFG-003", "could_not_check", "P-04 read no script (the entry page answered %s), so "
                                                            "source maps were not checked; none of the %d private "
                                                            "paths was served.%s" % (state["entry"], len(FIXED), docs))
    if state["unread"]:
        return finding.result("CFG-003", "could_not_check", "P-04 found no source map in the %d scripts read and "
                                                            "none of %d private paths served, but %d more scripts "
                                                            "the site names were not read%s.%s"
                              % (len(state["scripts"]), len(FIXED), state["unread"], _more(scan, state), docs))
    return finding.result("CFG-003", "passed", ("P-04 found no source map and none of %d private paths served."
                                                % len(FIXED)) + docs)


def _more(scan, state):
    return " (the limit is %d; give --max-scripts %d to read them all)" % (max_scripts(scan), state["named"])


def _config_outline(text):
    """A git config shown by its sections and setting names, never their values (a remote's address can
    carry a password)."""
    lines = []
    for line in text.splitlines()[:60]:
        line = line.strip()
        if line.startswith("["):
            lines.append(redact.redact_text(line[:80]))
        elif "=" in line:
            lines.append("  %s = %s" % (line.split("=", 1)[0].strip()[:40], redact.ELLIPSIS))
    return "\n".join(lines[:12])


def _auth001(scan, state, stopped):
    spec = scan.spec("AUTH-001")
    # A client that names the implicit flow is a finding wherever it is; leaving flowType out is one only
    # without @supabase/ssr, whose browser client always uses PKCE.
    unsafe = [item for item in state["auth"] if item[1] == "implicit"]
    if not unsafe and state["ssr"] and not state["unread"]:
        return finding.result("AUTH-001", "passed", "P-04: the site's scripts carry @supabase/ssr, whose browser "
                                                    "client always uses PKCE.")
    unsafe += [item for item in state["auth"] if item[1] == "default"]
    if unsafe:
        path, verdict, options, answer = unsafe[0]
        live = finding.location("http", _where(path), 2, "HTTP %d\n%s" % (answer.status, options[:300]), 1)
        named = verdict == "implicit"
        steps = [trace.step("request", "The Supabase client in %s %s" % (
                     path.split("?")[0], "names the implicit flow" if named else
                     "sets auth options without flowType, so it keeps the implicit default"),
                     live, verdict="unsafe", event=answer.event),
                 trace.step("impact", "A session token in a link's address is adopted by whoever opens it")]
        return finding.result("AUTH-001", "failed", _stopped(stopped).strip(), [finding.make_finding(
            spec, [live], "probe", key="P-04 auth", trace_steps=steps, confidence="high" if named else "medium",
            confirmed_live=True, title="The live site's Supabase client uses the implicit flow (confirmed live)",
            actually="The script the site serves creates its Supabase client %s." % (
                "with flowType \"implicit\"" if named else "with auth options and no flowType, so it keeps "
                                                           "supabase-js's implicit default"))])
    if (state["auth"] or state["ssr"]) and stopped is None and state["unread"]:
        return finding.result("AUTH-001", "could_not_check", "P-04: the Supabase client in the %d script%s read uses "
                                                             "PKCE, but %d more the site names were not read%s."
                              % (len(state["scripts"]), "" if len(state["scripts"]) == 1 else "s", state["unread"],
                                 _more(scan, state)))
    if state["auth"] and stopped is None:
        return finding.result("AUTH-001", "passed", "P-04: the Supabase client in the site's scripts uses PKCE or "
                                                    "does not adopt sessions from the URL.")
    return finding.result("AUTH-001", "could_not_check", ("P-04 found no Supabase client options in the %d script%s "
                                                          "it read." % (len(state["scripts"]),
                                                                        "" if len(state["scripts"]) == 1 else "s")
                                                          + _stopped(stopped)).strip())
