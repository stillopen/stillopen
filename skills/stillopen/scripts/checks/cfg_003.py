"""CFG-003: source maps and private files served with the site.

- next: `productionBrowserSourceMaps: true` in next.config.*, which makes Next.js write
  the maps next to the JavaScript and serve them, unless Sentry's withSentryConfig is told to
  delete every client source map after the build (`sourcemaps: { delete: true }`, or the
  older `deleteSourcemapsAfterUpload: true`);
- vite: `build.sourcemap` set to `true` or `'inline'` in vite.config.* (`'hidden'` still
  writes the files but is usually paired with an upload-and-delete step, so the live
  probe decides it), unless sentryVitePlugin is told to delete them after the upload;
- served: files in a served static folder (public/ or static/) that should not be
  public: env files other than templates, source maps, SQL dumps and database files,
  private keys and backups.
"""
import os
import re

from lib import events, finding, jslex, trace

CHECK_ID = "CFG-003"
_NEXT_CONFIG = re.compile(r"(?:^|/)next\.config\.(?:js|mjs|cjs|ts|mts)$")
_VITE_CONFIG = re.compile(r"(?:^|/)vite\.config\.(?:js|mjs|cjs|ts|mts)$")
_SERVED = re.compile(r"(?:^|/)(?:public|static)/")
_TEMPLATE = re.compile(r"\.(?:example|sample|template|dist|defaults?)$")
_PRIVATE = (
    (re.compile(r"(?:^|/)\.env(?:\.[\w.-]+)?$"), "an env file"),
    (re.compile(r"\.(?:js|mjs|cjs|css)\.map$"), "a source map"),
    (re.compile(r"\.(?:sql|dump)$"), "a database dump"),
    (re.compile(r"\.(?:sqlite3?|db)$"), "a database file"),
    (re.compile(r"\.(?:pem|key|p12|pfx)$|(?:^|/)id_(?:rsa|ecdsa|ed25519)$"), "a private key"),
    (re.compile(r"\.(?:bak|backup|old)$"), "a backup file"),
)
_BINARY = re.compile(r"\.(?:sqlite3?|db|p12|pfx)$")
_PLAIN = {
    "maps": dict(
        headline="Your site's source code can be downloaded by anyone",
        risk="Your build publishes source maps, so anyone can rebuild your front-end code and read its comments, "
             "internal names and logic."),
    "served": dict(
        headline="Private files are published with your website",
        risk="A file that should stay private sits in the folder your site serves to everyone, so anyone who guesses "
             "its address can download it."),
}


def run(ctx, spec):
    findings = []
    for rel in events.js_files(ctx):
        if _NEXT_CONFIG.search(rel):
            for line in _next(ctx.tokens(rel)):
                findings.append(_maps(ctx, spec, rel, line, "productionBrowserSourceMaps: true",
                                      "Next.js writes source maps next to the JavaScript and serves them"))
        elif _VITE_CONFIG.search(rel):
            for line, value in _vite(ctx.tokens(rel)):
                findings.append(_maps(ctx, spec, rel, line, "build.sourcemap: %s" % value,
                                      "Vite writes the source maps into the build output, which is deployed"))
    for rel in ctx.files:
        if not _SERVED.search(rel) or events.is_test(rel) or _TEMPLATE.search(rel):
            continue
        kind = next((label for pattern, label in _PRIVATE if pattern.search(rel)), None)
        if kind == "a source map" and _vendored(rel):
            continue
        if kind == "a private key" and _PEM.search(rel) and "PRIVATE KEY" not in _first_line(ctx, rel):
            continue
        if kind is not None:
            findings.append(_served(ctx, spec, rel, kind))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


_VENDOR_DIRS = frozenset(("vendor", "vendors", "lib", "libs", "third_party", "third-party", "node_modules",
                          "bower_components", "external"))
_PEM = re.compile(r"\.(?:pem|key)$")


def _vendored(rel):
    """True for a library's map shipped with its files: a vendor folder, or a .min.js.map."""
    return any(part in _VENDOR_DIRS for part in rel.split("/")[:-1]) or ".min." in rel.rsplit("/", 1)[-1]


def _first_line(ctx, rel):
    for line in ctx.read(rel).replace("\r\n", "\n").split("\n"):
        if line.strip():
            return line
    return ""


def _maps(ctx, spec, rel, line, setting, why):
    here = ctx.location(rel, line)
    return finding.make_finding(
        spec, [here], "code", key="maps:%s:%d" % (rel, line),
        actually="%s sets %s, so the production site serves its source maps." % (rel, setting),
        trace_steps=[trace.step("setting", "%s: %s" % (setting, why), here),
                     trace.step("impact", "Anyone can rebuild the original source, with comments and internal names, "
                                          "from the .map files")],
        **_PLAIN["maps"])


def _served(ctx, spec, rel, kind):
    if _BINARY.search(rel):
        size = os.path.getsize(os.path.join(ctx.root, *rel.split("/")))
        snippet = "(binary file, %d bytes)" % size
    else:
        first = ctx.read(rel).replace("\r\n", "\n").split("\n", 1)[0]
        snippet = first[:120] + (" ..." if len(first) > 120 else "")
    here = finding.location("file", rel, 1, snippet, 1)
    folder = _SERVED.search(rel).group(0).strip("/")
    return finding.make_finding(
        spec, [here], "code", key="served:%s" % rel,
        actually="%s is %s in the %s/ folder, which the site serves as it is." % (rel, kind, folder),
        trace_steps=[trace.step("flaw", "%s sits in %s/, which is published at the site's root" % (kind.capitalize(),
                                                                                                   folder), here),
                     trace.step("impact", "Anyone who requests /%s downloads it" % rel.split(folder + "/", 1)[1])],
        **_PLAIN["served"])


def _next(tokens):
    """Lines that switch productionBrowserSourceMaps on, unless the config is wrapped in Sentry's withSentryConfig
    with options that delete every client source map after the build (_sentry_deletes)."""
    if _sentry_deletes(tokens, "withSentryConfig", legacy=True):
        return []
    found = []
    for k in range(len(tokens) - 2):
        if tokens[k].kind == "name" and tokens[k].value == "productionBrowserSourceMaps" \
                and jslex.is_punct(tokens[k + 1], ":", "=") and tokens[k + 2].value == "true":
            found.append(tokens[k].line)
    return found


def _vite(tokens):
    """(line, value) where build.sourcemap is true or 'inline', unless Sentry's Vite plugin is told to delete the
    maps after the upload (sentryVitePlugin({ sourcemaps: { delete: true } }))."""
    if _sentry_deletes(tokens, "sentryVitePlugin"):
        return []
    match = events.pairs(tokens)
    found = []
    for k in range(len(tokens) - 2):
        token = tokens[k]
        if token.kind != "name" or token.value != "sourcemap" or not jslex.is_punct(tokens[k + 1], ":", "="):
            continue
        value = tokens[k + 2]
        if not (value.value == "true" or (value.kind == "str" and value.value == "inline")):
            continue
        if jslex.is_punct(tokens[k + 1], "=") and k > 1 and tokens[k - 2].value == "build":
            found.append((token.line, value.value if value.kind != "str" else "'inline'"))
            continue
        brace = events.enclosing(tokens, match, k)
        if brace is not None and brace > 1 and jslex.is_punct(tokens[brace], "{") \
                and jslex.is_punct(tokens[brace - 1], ":") and tokens[brace - 2].value == "build":
            if "lib" in (jslex.object_entries(tokens, brace, len(tokens)) or {}):
                continue
            found.append((token.line, value.value if value.kind != "str" else "'inline'"))
    return found


def _sentry_deletes(tokens, call, legacy=False):
    """True when Sentry's call (withSentryConfig for Next.js, sentryVitePlugin for Vite) is given options (in place,
    or an object kept in a name of the file) with `sourcemaps: { delete: true }`, or for Next.js the older
    `sourcemaps: { deleteSourcemapsAfterUpload: true }` with the upload on, and source maps not disabled. Sentry then
    removes the client source maps from the build output after the upload, also the ones the build was told to write
    (docs.sentry.io: the Next.js build options, and Vite's source maps page)."""
    match = events.pairs(tokens)
    objects = {}
    for k in range(len(tokens) - 3):
        if tokens[k].value in ("const", "let", "var") and tokens[k + 1].kind == "name" \
                and jslex.is_punct(tokens[k + 2], "=") and jslex.is_punct(tokens[k + 3], "{"):
            objects[tokens[k + 1].value] = k + 3
    for k in range(len(tokens) - 1):
        if not (tokens[k].kind == "name" and tokens[k].value == call
                and jslex.is_punct(tokens[k + 1], "(") and (k + 1) in match):
            continue
        for a, b in jslex.split_args(tokens, k + 1):
            start = a if jslex.is_punct(tokens[a], "{") else (
                objects.get(tokens[a].value) if b - a == 1 and tokens[a].kind == "name" else None)
            options = jslex.object_entries(tokens, start, len(tokens)) if start is not None else None
            maps = options.get("sourcemaps") if options else None
            inner = jslex.object_entries(tokens, maps[0], maps[1]) if maps else None
            if not inner:
                continue
            values = {key: [t.value for t in tokens[x:y]] for key, (x, y) in inner.items()}
            older = legacy and values.get("deleteSourcemapsAfterUpload") == ["true"] \
                and values.get("upload") != ["false"]
            if (values.get("delete") == ["true"] or older) and values.get("disable", ["false"]) == ["false"]:
                return True
    return False
