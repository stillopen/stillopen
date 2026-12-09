"""Route discovery for Next.js (app and pages routers) and FastAPI."""
import ast
import re

from . import jslex

HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_APP_ROUTE = re.compile(r"^(?:src/)?app/(?:(.*)/)?route\.(?:js|jsx|ts|tsx|mjs)$")
_PAGES_API = re.compile(r"^(?:src/)?pages/api/(.+)\.(?:js|jsx|ts|tsx|mjs)$")
_FASTAPI_VERBS = ("get", "post", "put", "patch", "delete", "head", "options", "api_route")


def exported_handlers(tokens):
    """(method, line) for `export [async] function GET(`, `export const GET =`, `export { handler as GET }`
    (the NextAuth pattern: export { handler as GET, handler as POST }) and a handler re-exported from another module
    (`export { GET } from "m"`, see reexported)."""
    found = []
    for i, token in enumerate(tokens):
        if token.kind != "name" or token.value != "export":
            continue
        j = i + 1
        if j < len(tokens) and tokens[j].value == "async":
            j += 1
        if j < len(tokens) and tokens[j].value in ("function", "const", "let"):
            j += 1
            if j < len(tokens) and tokens[j].kind == "name" and tokens[j].value in HTTP_METHODS:
                found.append((tokens[j].value, tokens[j].line))
        elif j < len(tokens) and jslex.is_punct(tokens[j], "{"):
            found += [(method, line) for method, (_local, line) in _export_list(tokens, j, reexport=True).items()]
    return found


def exported_aliases(tokens):
    """{METHOD: local name} for `export { handler as GET }`, a method exported under another name."""
    found = {}
    for i, token in enumerate(tokens):
        if token.kind == "name" and token.value == "export" and i + 1 < len(tokens) and jslex.is_punct(tokens[i + 1],
                                                                                                         "{"):
            found.update({method: local for method, (local, _line) in _export_list(tokens, i + 1).items()})
    return found


def reexported(tokens):
    """{METHOD: (module, name)} for a handler a route file exports from another module: `export { GET } from "m"`,
    `export { handler as GET } from "m"` and `export { default as GET } from "m"` (name "default")."""
    found = {}
    for i, token in enumerate(tokens):
        if token.kind == "name" and token.value == "export" and i + 1 < len(tokens) \
                and jslex.is_punct(tokens[i + 1], "{"):
            close = jslex.matching(tokens, i + 1)
            if close + 2 < len(tokens) and tokens[close + 1].value == "from" and tokens[close + 2].kind == "str":
                module = tokens[close + 2].value
                for method, (local, _line) in _export_list(tokens, i + 1, reexport=True).items():
                    found[method] = (module, local)
    return found


def _export_list(tokens, opener, reexport=False):
    """{METHOD: (local name, line)} in the list of `export { a as GET, b as POST }` (none when it re-exports from
    another module, unless reexport: then the name is the other module's)."""
    close = jslex.matching(tokens, opener)
    if close + 1 < len(tokens) and tokens[close + 1].value == "from" and not reexport:
        return {}
    found = {}
    k = opener + 1
    while k < close:
        if tokens[k].kind == "name":
            local, exported = tokens[k].value, tokens[k].value
            if k + 2 < close and tokens[k + 1].value == "as" and tokens[k + 2].kind == "name":
                exported = tokens[k + 2].value
                k += 2
            if exported in HTTP_METHODS:
                found[exported] = (local, tokens[k].line)
        k += 1
    return found


def handler_params(tokens):
    """First parameter names of exported functions (the request object in handlers)."""
    names = []
    for i, token in enumerate(tokens):
        if token.kind != "name" or token.value != "export":
            continue
        j = i + 1
        while j < len(tokens) and tokens[j].kind == "name" and tokens[j].value in ("async", "default"):
            j += 1
        if j + 2 < len(tokens) and tokens[j].value == "function":
            k = j + 1
            if tokens[k].kind == "name":
                k += 1
            if k + 1 < len(tokens) and jslex.is_punct(tokens[k], "(") and tokens[k + 1].kind == "name":
                names.append(tokens[k + 1].value)
    return names


def next_router(rel):
    """The router and root of a Next.js route file: "app" or "src/app" for an app-router route, "pages" or "src/pages"
    for a pages-router API file, else None. Next.js reads src/ only when the root has neither folder, so two routes
    under different roots are in no known order."""
    prefix = "src/" if rel.startswith("src/") else ""
    if _APP_ROUTE.match(rel):
        return prefix + "app"
    return prefix + "pages" if _PAGES_API.match(rel) else None


def next_routes(ctx):
    routes = []
    for rel in ctx.js_files():
        match = _APP_ROUTE.match(rel)
        if match:
            parts = [part for part in (match.group(1) or "").split("/") if part]
            if any(part.startswith("_") for part in parts):
                continue    # a private folder: nothing under it is a route
            segments = [part for part in parts if not (part.startswith("(") and part.endswith(")"))
                        and not part.startswith("@")]   # route groups and parallel-route slots add no segment
            handlers = exported_handlers(ctx.tokens(rel))
            routes.append({
                "framework": "nextjs", "router": "app", "file": rel,
                "path": "/" + "/".join(segments),
                "methods": [{"method": m, "line": line} for m, line in handlers],
            })
            continue
        match = _PAGES_API.match(rel)
        if match:
            parts = match.group(1).split("/")
            if parts[-1] == "index":
                parts = parts[:-1]
            routes.append({
                "framework": "nextjs", "router": "pages", "file": rel,
                "path": "/api" + "".join("/" + part for part in parts),
                "methods": [],
            })
    return routes


_ENTRY_PAGES = re.compile(r"^(?:src/)?(?:app/(?:\([^/]+\)/)*(?:page|layout)|pages/(?:index|_app))"
                          r"\.(?:js|jsx|ts|tsx|mjs)$")


def entry_pages(ctx):
    """The files whose server code runs for the site's own entry page, /: the app router's root page and layout
    (route groups add no segment), and the pages router's index and _app."""
    return sorted(rel for rel in ctx.js_files() if _ENTRY_PAGES.match(rel))


def fastapi_routes(ctx):
    routes = []
    for rel in ctx.py_files():
        tree = ctx.py_ast(rel)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
                    continue
                if dec.func.attr not in _FASTAPI_VERBS or not dec.args:
                    continue
                first = dec.args[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    routes.append({
                        "framework": "fastapi", "router": "fastapi", "file": rel,
                        "path": first.value,
                        "methods": [{"method": dec.func.attr.upper(), "line": node.lineno}],
                    })
    return sorted(routes, key=lambda r: (r["file"], r["methods"][0]["line"], r["path"]))
