"""CFG-003: source maps and private files served with the site.

- next: `productionBrowserSourceMaps: true` in next.config.*, which makes Next.js write
  the maps next to the JavaScript and serve them;
- vite: `build.sourcemap` set to `true` or `'inline'` in vite.config.* (`'hidden'` still
  writes the files but is usually paired with an upload-and-delete step, so the live
  probe decides it);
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
    """Lines that switch productionBrowserSourceMaps on."""
    found = []
    for k in range(len(tokens) - 2):
        if tokens[k].kind == "name" and tokens[k].value == "productionBrowserSourceMaps" \
                and jslex.is_punct(tokens[k + 1], ":", "=") and tokens[k + 2].value == "true":
            found.append(tokens[k].line)
    return found


def _vite(tokens):
    """(line, value) where build.sourcemap is true or 'inline'."""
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
