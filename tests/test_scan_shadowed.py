"""A route whose path another route's pattern also fits.

A route that reads is asked beside a refused route whose pattern also fits its path only when the framework's own
precedence shows its handler answers: Next.js tries a static segment before a dynamic one and a dynamic one before a
catch-all (in one router); Starlette and FastAPI try routes in the order they are added (on one router, in one file),
and match a {name:type} parameter by its converter's regex (the built-in ones, and one the project registers whose
class sets a literal regex); Express tries routes in the order they are registered (on one router, in one file). When
the precedence is not known, the route is not asked, and the plan names the route that may answer it.
"""
import unittest

import _path  # noqa: F401
try:
    from starlette.routing import compile_path      # Starlette itself, where it is installed
except ImportError:
    compile_path = None
from fixtures import TempProject, specs
from lib import context, finding, handlers, probing, scan, scan_routes, viewmodel
import merge

READ = "export async function GET(req: Request) {\n  return Response.json({ items: [] });\n}\n"
SYNC = ('import { syncAccount } from "@acme/sdk";\n'
        "export async function GET(req: Request) {\n  await syncAccount(req);\n  return Response.json({ ok: true });\n}\n")
PAGES_SYNC = ('import { syncAccount } from "@acme/sdk";\nexport default async function handler(req, res) {\n'
              "  res.status(200).json(await syncAccount(req));\n}\n")
PY_HEAD = "from fastapi import APIRouter, FastAPI\nfrom acme_sdk import sync\n\napp = FastAPI()\nrouter = APIRouter()\n"
PY_READ = '\n\n@app.get("/docs/latest")\ndef latest():\n    return {"items": []}\n'
PY_PARAM = '\n\n@app.get("/docs/{doc_id%s}")\ndef doc(doc_id: str):\n    return sync(doc_id)\n'
CONVERTER = '''from starlette.convertors import Convertor, register_url_convertor


class DocId(Convertor):
    regex = %s

    def convert(self, value):
        return int(value)

    def to_string(self, value):
        return str(value)


register_url_convertor("docid", DocId())
'''
EXPRESS_HEAD = ('const express = require("express");\nconst { sync } = require("@acme/sdk");\nconst app = express();\n'
                "const router = express.Router();\n")
EXPRESS_READ = 'app.get("/docs/latest", (req, res) => { res.json({ items: [] }); });\n'
EXPRESS_PARAM = 'app.get("/docs/:id", async (req, res) => { res.json(await sync(req.params.id)); });\n'
SIBLING = "not asked: it may be answered by %s, whose pattern also fits"


def plan(files, **kwargs):
    with TempProject(files) as root:
        run = scan.Scan(context.Context(root), "http://127.0.0.1:9", specs=specs(), **kwargs)
        run.lines = run.route_lines()
        run.notes = run.plan(["p05", "p06"])[0]
    return run


def asked(run):
    return [route.path for route in run.routes]


class NextTest(unittest.TestCase):
    def test_a_static_route_beside_a_dynamic_one_is_asked(self):
        run = plan({"app/api/docs/latest/route.ts": READ, "app/api/docs/[id]/route.ts": SYNC})
        self.assertEqual(asked(run), ["/api/docs/latest"])
        self.assertIsNone(run.site.refusal("/api/docs/latest"))
        self.assertEqual(run.site.refusal("/api/docs/7"), "GET /api/docs/[id]")
        self.assertEqual(run.site.refusal("/api/docs/latest", "HEAD"), "GET /api/docs/[id]", "GET only")
        self.assertEqual(run.site.refusal("/api/docs/%6Catest"), "GET /api/docs/[id]", "only a path as it is")
        self.assertEqual(run.site.refusal("/api/docs/Latest"), "GET /api/docs/[id]", "only its own letters")
        self.assertFalse([line for line in run.lines + run.notes if "may be answered" in line])

    def test_a_dynamic_route_beside_a_catch_all_is_asked(self):
        run = plan({"app/api/docs/[id]/route.ts": READ, "app/api/docs/[...rest]/route.ts": SYNC})
        self.assertEqual(asked(run), ["/api/docs/[id]"])
        self.assertIsNone(run.site.refusal("/api/docs/7"))
        self.assertEqual(run.site.refusal("/api/docs/7/8"), "GET /api/docs/[...rest]")

    def test_a_catch_all_beside_a_dynamic_route_is_not_asked(self):
        run = plan({"app/api/docs/[id]/route.ts": SYNC, "app/api/docs/[...rest]/route.ts": READ})
        self.assertEqual(asked(run), [])
        (route,) = [route for route in run.unasked if route.path == "/api/docs/[...rest]"]
        self.assertEqual(route.not_asked, SIBLING % "GET /api/docs/[id]")
        self.assertEqual(run.site.refusal("/api/docs/7"), "GET /api/docs/[id]")

    def test_across_the_two_routers_the_order_is_not_known(self):
        run = plan({"app/api/docs/latest/route.ts": READ, "pages/api/docs/[id].ts": PAGES_SYNC})
        self.assertEqual(asked(run), [])
        self.assertEqual(run.site.refusal("/api/docs/latest"), "GET /api/docs/[id]")
        self.assertIn("    GET /api/docs/latest " + SIBLING % "GET /api/docs/[id]", run.lines)

    def test_src_app_beside_app_is_in_no_known_order(self):
        """Next.js reads src/app only when the root has no app folder."""
        for read, write in (("src/app/api/docs/latest/route.ts", "app/api/docs/[id]/route.ts"),
                            ("app/api/docs/latest/route.ts", "src/app/api/docs/[id]/route.ts")):
            with self.subTest(read):
                run = plan({read: READ, write: SYNC})
                self.assertEqual(run.site.refusal("/api/docs/latest"), "GET /api/docs/[id]")
        run = plan({"src/app/api/docs/latest/route.ts": READ, "src/app/api/docs/[id]/route.ts": SYNC})
        self.assertIsNone(run.site.refusal("/api/docs/latest"), "one root: the order is known")

    def test_page_extensions_leave_the_order_unknown(self):
        """The review's case: with pageExtensions ["tsx"], Next.js ignores route.ts, so the writer answers. Two route
        files are in a known order only when Next.js serves both or neither: the same extension, one of its own, and
        no pageExtensions."""
        cases = {"pageExtensions": ({"next.config.js": 'module.exports = { pageExtensions: ["tsx"] };\n'}, "ts", "tsx"),
                 "pageExtensions, one extension": ({"next.config.mjs": "export default { pageExtensions: EXT };\n"},
                                                   "ts", "ts"),
                 "two extensions": ({}, "ts", "tsx"),
                 "not one of Next.js's own": ({}, "mjs", "mjs")}
        for case, (extra, read, write) in cases.items():
            with self.subTest(case):
                files = dict(extra, **{"app/api/docs/latest/route." + read: READ,
                                       "app/api/docs/[id]/route." + write: SYNC})
                self.assertEqual(plan(files).site.refusal("/api/docs/latest"), "GET /api/docs/[id]")
        run = plan({"app/api/docs/latest/route.tsx": READ, "app/api/docs/[id]/route.tsx": SYNC})
        self.assertIsNone(run.site.refusal("/api/docs/latest"), "one extension of Next.js's own: known")

    def test_a_rewrite_leaves_the_order_unknown(self):
        files = {"app/api/docs/latest/route.ts": READ, "app/api/docs/[id]/route.ts": SYNC,
                 "next.config.js": "module.exports = { async rewrites() { return [] } };\n"}
        self.assertEqual(asked(plan(files)), [])
        files = {"app/api/docs/latest/route.ts": READ, "app/api/docs/[id]/route.ts": SYNC,
                 "middleware.ts": 'import { NextResponse } from "next/server";\nexport function middleware(req) {\n'
                                  '  return NextResponse.rewrite(new URL("/x", req.url));\n}\n'}
        self.assertEqual(asked(plan(files)), [])

    def test_more_specific(self):
        first = handlers.next_more_specific
        self.assertTrue(first("/a/b", "/a/[id]"))
        self.assertTrue(first("/a/[id]", "/a/[...rest]"))
        self.assertTrue(first("/a/[...rest]", "/a/[[...rest]]"))
        self.assertTrue(first("/a/[id]/b", "/a/[x]/[y]"))
        self.assertFalse(first("/a/[id]", "/a/b"))
        self.assertFalse(first("/a/[id]/b", "/a/b/[y]"))
        self.assertFalse(first("/a/b/c", "/a/d/[id]"), "two static segments that differ: no path fits both")
        self.assertFalse(first("/a/b", "/a/b/[[...rest]]"), "the same specificity: not known")
        self.assertFalse(first("/a/[id]", "/a/[id]"))
        self.assertFalse(first("/a/B", "/a/b"))


class FastApiTest(unittest.TestCase):
    def test_a_literal_route_added_first_is_asked(self):
        run = plan({"api/main.py": PY_HEAD + PY_READ + PY_PARAM % ""})
        self.assertEqual(asked(run), ["/docs/latest"])
        self.assertIsNone(run.site.refusal("/docs/latest"))
        self.assertEqual(run.site.refusal("/docs/7"), "GET /docs/{doc_id}")
        self.assertEqual(run.site.refusal("/DOCS/7"), "GET /docs/{doc_id}", "in any letters")

    def test_routes_in_two_files_are_in_no_known_order(self):
        helper = "\n\ndef helper():\n    return 1\n"
        files = {"api/a.py": PY_HEAD + PY_READ + "\n" * 3 + helper, "api/b.py": PY_HEAD + "\n" * 7 + PY_PARAM % ""}
        run = plan(files)
        self.assertEqual(asked(run), [])
        self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/{doc_id}")

    def test_a_literal_route_added_after_is_not_asked(self):
        run = plan({"api/main.py": PY_HEAD + PY_PARAM % "" + PY_READ})
        self.assertEqual(asked(run), [])
        self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/{doc_id}")
        self.assertEqual(run.lines[0], "  Safety    0 only read, 0 change data on a GET, 1 could not be followed to "
                                       "the end, 1 may be answered by another route whose pattern also fits; only 0 "
                                       "are asked")
        self.assertIn("    GET /docs/latest " + SIBLING % "GET /docs/{doc_id}", run.lines)
        self.assertIn("GET /docs/latest " + SIBLING % "GET /docs/{doc_id}", run.notes[1], "P-06 would have asked it")

    def test_the_order_is_known_only_on_one_router_at_the_top_level(self):
        on_router = PY_READ.replace("@app.get", "@router.get")
        self.assertEqual(asked(plan({"api/main.py": PY_HEAD + on_router + PY_PARAM % ""})), [])
        inside = '\n\nif True:\n    @app.get("/docs/latest")\n    def latest():\n        return {"items": []}\n'
        self.assertEqual(asked(plan({"api/main.py": PY_HEAD + inside + PY_PARAM % ""})), [])
        again = PY_HEAD + PY_READ + "\napp = FastAPI()\n" + PY_PARAM % ""
        self.assertEqual(asked(plan({"api/main.py": again})), [], "app is another app from there on")
        moved = PY_HEAD + PY_READ + PY_PARAM % "" + "\napp.router.routes.reverse()\n"
        self.assertEqual(asked(plan({"api/main.py": moved})), [], "a route list changed by hand")

    def test_a_function_on_two_routers_or_a_router_reached_by_attribute(self):
        """The review's cases: the owner was read from a function's first route decorator, and an attribute's last
        name; such routes are in no known order."""
        stacked = (PY_HEAD + 'v2 = APIRouter()\n\n\n@app.get("/health")\n@v2.get("/docs/latest")\ndef latest():\n'
                   '    return {"items": []}\n' + PY_PARAM % "" + "\napp.include_router(v2)\n")
        attribute = ('from acme_sdk import sync\nimport public\n\n\n@public.router.get("/docs/latest")\n'
                     'def latest():\n    return {"items": []}\n\n\n@public.router.get("/docs/{doc_id}")\n'
                     'def doc(doc_id: str):\n    return sync(doc_id)\n')
        for case, source in (("two route decorators", stacked), ("a router reached by attribute", attribute)):
            with self.subTest(case):
                run = plan({"api/main.py": source})
                self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/{doc_id}")
                self.assertNotIn("/docs/latest", asked(run))

    def test_routes_the_analysis_does_not_see_leave_the_order_unknown(self):
        cases = {"a mount": '\napp.mount("/static", other)\n',
                 "add_api_route": '\napp.add_api_route("/x", latest)\n',
                 "add_route": '\nrouter.add_route("/x", latest)\n',
                 "a Starlette Route": '\nfrom starlette.routing import Route\nroutes = [Route("/x", latest)]\n',
                 "a Mount by its module": '\nimport starlette.routing\nm = starlette.routing.Mount("/x", other)\n',
                 "api_route": '\n\n@router.api_route("/y", methods=["GET"])\ndef y():\n    return {}\n',
                 "head": '\n\n@router.head("/y")\ndef y():\n    return {}\n',
                 "options": '\n\n@router.options("/y")\ndef y():\n    return {}\n'}
        for case, extra in cases.items():
            with self.subTest(case):
                run = plan({"api/main.py": PY_HEAD + PY_READ + PY_PARAM % "", "api/other.py": "x = 1\n" + extra})
                self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/{doc_id}")
        self.assertEqual(asked(plan({"api/main.py": PY_HEAD + PY_READ + PY_PARAM % "", "api/other.py": "x = 1\n"})),
                         ["/docs/latest"], "the positive control")

    def test_a_built_in_converter(self):
        run = plan({"api/main.py": PY_HEAD + PY_PARAM % ":int" + PY_READ})
        self.assertEqual(asked(run), ["/docs/latest"], "[0-9]+ never fits latest")
        self.assertEqual(run.site.refusal("/docs/12"), "GET /docs/{doc_id:int}")
        run = plan({"api/main.py": PY_HEAD + (PY_PARAM % ":path").replace("/docs/", "/files/")})
        self.assertEqual(run.site.refusal("/files/a/b"), "GET /files/{doc_id:path}", "path fits slashes too")
        self.assertEqual(run.site.refusal("/files/"), "GET /files/{doc_id:path}")
        self.assertIsNone(run.site.refusal("/files"))

    def test_a_registered_converter_with_a_literal_regex(self):
        files = {"api/convert.py": CONVERTER % '"[0-9]{1,9}"', "api/main.py": PY_HEAD + PY_PARAM % ":docid" + PY_READ}
        run = plan(files)
        self.assertEqual(asked(run), ["/docs/latest"])
        self.assertIsNone(run.site.refusal("/docs/latest"))
        self.assertEqual(run.site.refusal("/docs/12"), "GET /docs/{doc_id:docid}")
        self.assertIsNone(run.site.refusal("/docs/12/x"))
        with TempProject(files) as root:
            self.assertEqual(handlers.converters(context.Context(root))["docid"], "[0-9]{1,9}")

    def test_a_converter_imported_under_other_names_or_registered_through_a_wrapper(self):
        aliased = (CONVERTER % '"[0-9]{1,9}"').replace(
            "import Convertor, register_url_convertor", "import Convertor as BaseConv, register_url_convertor as add_conv"
        ).replace("DocId(Convertor)", "DocId(BaseConv)").replace("\nregister_url_convertor(", "\nadd_conv(")
        wrapped = (CONVERTER % '"[0-9]{1,9}"').replace(
            '\nregister_url_convertor("docid", DocId())',
            '\ndef add_converter(name, made):\n    register_url_convertor(name, made)\n\n\n'
            'add_converter("docid", DocId())')
        for text in (aliased, wrapped):
            with self.subTest(text[:60]):
                files = {"api/convert.py": text, "api/main.py": PY_HEAD + PY_PARAM % ":docid" + PY_READ}
                self.assertEqual(asked(plan(files)), ["/docs/latest"])

    def test_a_converter_without_a_readable_regex_is_not_asked(self):
        cases = {"a name": CONVERTER % "DIGITS",
                 "an __init__": (CONVERTER % '"[0-9]+"').replace("    def convert", "    def __init__(self):\n"
                                                                 "        self.regex = '.*'\n\n    def convert"),
                 "two regexes": (CONVERTER % '"[0-9]+"') + '\n\nclass Other(Convertor):\n    regex = ".*"\n\n\n'
                                                           'register_url_convertor("docid", Other())\n',
                 "a name given at run time": (CONVERTER % '"[0-9]+"') + "\nregister_url_convertor(NAME, DocId())\n",
                 "the table changed": (CONVERTER % '"[0-9]+"') + '\nCONVERTOR_TYPES["str"] = DocId()\n',
                 "a decorator": (CONVERTER % '"[0-9]+"').replace("\nclass DocId", "\n@wrap\nclass DocId"),
                 "a base of its own": (CONVERTER % '"[0-9]+"').replace(
                     "\nclass DocId(Convertor):", "\nclass Base(Convertor):\n    def __init__(self):\n"
                                                   "        self.regex = '.*'\n\n\nclass DocId(Base):"),
                 "a back reference": CONVERTER % r'"([0-9])\\1"',
                 "its regex set elsewhere": (CONVERTER % '"[0-9]+"') + '\nDocId.regex = ".*"\n',
                 "a method that sets it": (CONVERTER % '"[0-9]+"').replace(
                     "    def convert", "    @classmethod\n    def widen(cls):\n        cls.regex = '.*'\n\n    def convert"),
                 "the table under another name": (CONVERTER % '"[0-9]+"').replace(
                     "register_url_convertor\n", "register_url_convertor\nfrom starlette.convertors import "
                                                  "CONVERTOR_TYPES as TABLE\n") + '\nTABLE["str"] = DocId()\n',
                 "a Starlette converter widened": (CONVERTER % '"[0-9]+"') + (
                     '\nfrom starlette import convertors\nconvertors.IntegerConvertor.regex = ".*"\n'),
                 "not registered": "x = 1\n"}
        for case, text in cases.items():
            with self.subTest(case):
                files = {"api/convert.py": text, "api/main.py": PY_HEAD + PY_PARAM % ":docid" + PY_READ}
                run = plan(files)
                self.assertEqual(asked(run), [])
                self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/{doc_id:docid}")
                self.assertEqual(run.site.refusal("/docs/1/2"), "GET /docs/{doc_id:docid}", "it may fit slashes")

    def test_a_built_in_converter_registered_again_is_not_known(self):
        files = {"api/convert.py": (CONVERTER % '"[0-9]+"').replace('("docid"', '("int"'),
                 "api/main.py": PY_HEAD + PY_PARAM % ":int" + PY_READ}
        run = plan(files)
        self.assertEqual(asked(run), [])
        with TempProject(files) as root:
            found = handlers.converters(context.Context(root))
        self.assertIsNone(found["int"])
        self.assertEqual(found["uuid"], handlers.STARLETTE_CONVERTERS["uuid"])

    def test_a_uuid_without_dashes_or_in_capitals(self):
        """The review's case: Starlette's uuid converter takes either letter case and dashes or none, so a record id
        P-11 or P-12 fills into the reading route may be the writer's."""
        files = {"api/main.py": PY_HEAD + (PY_PARAM % ":uuid") + '\n\n@app.get("/docs/{slug}")\ndef by_slug(slug: str):\n'
                                                                 '    return {"slug": slug}\n'}
        run = plan(files)
        self.assertEqual(asked(run), ["/docs/{slug}"])
        for value in ("0123abcd0123456789ab0123456789ab", "0123ABCD-0123-4567-89AB-0123456789AB",
                      "0123abcd-0123-4567-89ab-0123456789ab", "0123abcd-01234567-89ab0123456789ab"):
            self.assertEqual(run.site.refusal("/docs/" + value), "GET /docs/{doc_id:uuid}", value)
        self.assertIsNone(run.site.refusal("/docs/latest"))

    def test_starlettes_own_converters(self):
        """Each built-in converter's regex is Starlette's own, against values like real ones; where Starlette is
        installed, its compile_path agrees on every value."""
        self.assertEqual(handlers.STARLETTE_CONVERTERS, {
            "str": "[^/]+", "path": ".*", "int": "[0-9]+", "float": r"[0-9]+(\.[0-9]+)?",
            "uuid": "[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}"})
        values = {"str": (["abc", "a b", "r-1.json"], ["a/b", ""]),
                  "path": (["a/b/c", "", "x"], []),
                  "int": (["0", "123", "007"], ["12a", "-1", "1.5", ""]),
                  "float": (["1.5", "10", "0.25"], ["1.", ".5", "-1.0", "1e5"]),
                  "uuid": (["0123abcd-0123-4567-89ab-0123456789ab", "0123ABCD-0123-4567-89AB-0123456789AB",
                            "0123abcd0123456789ab0123456789ab", "0123abcd-01234567-89ab0123456789ab"],
                           ["0123abcd-0123-4567-89ab-0123456789a", "g123abcd-0123-4567-89ab-0123456789ab",
                            "0123abcd--0123-4567-89ab-0123456789ab"])}
        for name, (fit, unfit) in values.items():
            exact = scan_routes.exact("/x/{v:%s}" % name, "fastapi")
            refused = scan_routes.pattern("/x/{v:%s}" % name, "fastapi")
            for value in fit:
                self.assertTrue(exact.fullmatch("/x/" + value), (name, value))
                self.assertTrue(probing.fits(refused, "/x/" + value), (name, value))
            for value in unfit:
                self.assertFalse(exact.fullmatch("/x/" + value), (name, value))
            if compile_path is not None:
                compiled = compile_path("/x/{v:%s}" % name)[0]
                for value in fit + unfit:
                    self.assertEqual(bool(compiled.match("/x/" + value)), bool(exact.fullmatch("/x/" + value)),
                                     (name, value))

    def test_a_parameter_inside_a_segment(self):
        files = {"api/main.py": PY_HEAD + '\n\n@app.get("/export/{doc_id}.csv")\ndef export(doc_id: str):\n'
                                          '    return sync(doc_id)\n'}
        self.assertEqual(plan(files).site.refusal("/export/7.csv"), "GET /export/{doc_id}.csv")
        self.assertEqual(scan_routes.pattern_text("/a/{x}:b", "fastapi"), "(?i:/a/(?:[^/]+)(?::b|))",
                         "a tail holding a colon as written and as Starlette cuts it")


class ClientTest(unittest.TestCase):
    def test_a_final_line_break_and_a_trailing_slash_are_other_spellings(self):
        client = probing.Client("http://127.0.0.1:9")
        client.refuse([(scan_routes.pattern("/api/x"), "GET /api/x")])
        for path in ("/api/x%0A", "/API/X/", "/api/x/%0A"):
            self.assertEqual(client.refusal(path), "GET /api/x", path)
        self.assertIsNone(client.refusal("/api/xy"))

    def test_a_route_that_answers_first_is_asked_only_as_it_is_sent(self):
        client = probing.Client("http://127.0.0.1:9")
        client.refuse([(scan_routes.pattern("/api/[id]"), "GET /api/[id]", probing.NOT_ASKED, ("GET", "HEAD"),
                        (scan_routes.exact("/api/latest", "nextjs"),))])
        self.assertIsNone(client.refusal("/api/latest"))
        self.assertIsNone(client.refusal("/api/latest?x=1"))
        for path, method in (("/api/latest/", "GET"), ("/api/latest", "HEAD"), ("/api/Latest", "GET"),
                             ("/api/l%61test", "GET"), ("/api/7", "GET"), ("/api/lat est", "GET")):
            self.assertEqual(client.refusal(path, method), "GET /api/[id]", (path, method))

    def test_a_path_the_server_reads_otherwise_is_never_let_through(self):
        """A winner's pattern is matched with the path as sent; one with a percent sign, or one quote() changes, is
        read otherwise by the server (%2F may be a slash), so the refusal stands."""
        client = probing.Client("http://127.0.0.1:9")
        client.refuse([(scan_routes.pattern("/api/[...rest]"), "GET /api/[...rest]", probing.NOT_ASKED,
                        ("GET", "HEAD"), (scan_routes.exact("/api/[id]", "nextjs"),))])
        self.assertIsNone(client.refusal("/api/7"))
        for path in ("/api/a%2Fb", "/api/a b", "/api/7/8"):
            self.assertEqual(client.refusal(path), "GET /api/[...rest]", path)

    def test_exact(self):
        self.assertEqual(scan_routes.exact("/a/[id]/[...rest]", "nextjs").pattern, "/a/[^/]+(?:/[^/]+)+")
        self.assertEqual(scan_routes.exact("/a/[[...rest]]", "nextjs").pattern, "/a(?:/[^/]+)*")
        self.assertEqual(scan_routes.exact("/a/:id", "express").pattern, "/a/[^/]+")
        self.assertIsNone(scan_routes.exact("/a/:id(\\d+)", "express"))
        self.assertIsNone(scan_routes.exact("/a/{id:custom}", "fastapi", {"custom": None}))
        self.assertEqual(scan_routes.exact("/a/{id:int}", "fastapi").pattern, "/a/(?:[0-9]+)")
        self.assertIsNone(scan_routes.exact("/a/b", "django"))


class ExpressTest(unittest.TestCase):
    def test_the_order_of_registration_in_one_file(self):
        run = plan({"server.js": EXPRESS_HEAD + EXPRESS_READ + EXPRESS_PARAM})
        self.assertEqual(asked(run), ["/docs/latest"])
        self.assertEqual(run.site.refusal("/docs/7"), "GET /docs/:id")
        run = plan({"server.js": EXPRESS_HEAD + EXPRESS_PARAM + EXPRESS_READ})
        self.assertEqual(asked(run), [])
        self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/:id")

    def test_a_route_that_may_pass_the_request_on_is_not_asked(self):
        passes = 'app.get("/docs/latest", (req, res, next) => { next(); });\n'
        third = 'app.get("/docs/latest", (req, res, done) => { res.json({ items: [] }); });\n'
        middleware = 'app.get("/docs/latest", check, (req, res) => { res.json({ items: [] }); });\n' \
                     "function check(req, res, next) { next(); }\n"
        other = EXPRESS_READ.replace("app.get", "router.get")
        nested = "if (process.env.X) {\n  %s}\n" % EXPRESS_READ
        rest = 'app.get("/docs/latest", (...args) => { args[2](); });\n'
        named = 'app.get("/docs/latest", show);\nfunction show(req, res) { res.json({ items: [] }); }\n'
        param = EXPRESS_READ + 'app.param("id", (req, res, next, id) => { next("route"); });\n'
        for case, text in (("next", passes), ("a third parameter", third), ("middleware", middleware), ("another router", other),
                           ("in a block", nested), ("the rest of its arguments", rest), ("given by name", named),
                           ("app.param", param)):
            with self.subTest(case):
                run = plan({"server.js": EXPRESS_HEAD + text + EXPRESS_PARAM})
                self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/:id")

    def test_only_at_the_top_level_of_a_flat_file(self):
        """The review's case: a registration inside a function, even an arrow without braces, may run after the
        writer's; so may one after if (...), else or &&. Any such registration in the file leaves its order unknown."""
        later = ('const add = () => app.get("/docs/latest", (req, res) => { res.json({ items: [] }); });\n'
                 + EXPRESS_PARAM + "add();\n")
        cases = {"inside an arrow": later,
                 "after if": "if (process.env.X)\n  " + EXPRESS_READ + EXPRESS_PARAM,
                 "after &&": "process.env.X && " + EXPRESS_READ + EXPRESS_PARAM,
                 "another registration in a function": EXPRESS_READ + EXPRESS_PARAM
                 + "function more() {\n  const x = 1;\n  app.get(\"/other\", (req, res) => { res.json({}); });\n}\n"}
        for case, body in cases.items():
            with self.subTest(case):
                run = plan({"server.js": EXPRESS_HEAD + body})
                self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/:id")
        run = plan({"server.js": EXPRESS_HEAD + "app.use(express.json());\n" + EXPRESS_READ + EXPRESS_PARAM})
        self.assertIsNone(run.site.refusal("/docs/latest"), "a parser before it is plain middleware")

    def test_something_mounted_before_it_may_answer_first(self):
        cases = {"a sub-app on its path": 'app.use("/docs", require("./sub"));\n',
                 "a router by name": "const other = express.Router();\napp.use(other);\n",
                 "a middleware by name": "function log(req, res, next) { next(); }\napp.use(log);\n",
                 "static files": 'app.use(express.static("public"));\n'}
        for case, before in cases.items():
            with self.subTest(case):
                run = plan({"server.js": EXPRESS_HEAD + before + EXPRESS_READ + EXPRESS_PARAM})
                self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/:id")
        two = EXPRESS_READ + EXPRESS_PARAM.replace("app.get", "router.get") + "app.use(router);\n"
        run = plan({"server.js": EXPRESS_HEAD + two})
        self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/:id", "two routers: their order is not read")
        on_router = EXPRESS_READ.replace("app.get", "router.get") + EXPRESS_PARAM.replace("app.get", "router.get")
        run = plan({"server.js": EXPRESS_HEAD + on_router})
        self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/:id", "a router another file may mount")
        after = 'app.use("/docs", require("./sub"));\n'
        run = plan({"server.js": EXPRESS_HEAD + EXPRESS_READ + EXPRESS_PARAM + after})
        self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/:id", "a path that covers it, anywhere")
        run = plan({"server.js": EXPRESS_HEAD + EXPRESS_READ + EXPRESS_PARAM + "module.exports = app;\n",
                    "main.js": 'const express = require("express");\nconst sub = require("./server");\n'
                               "const root = express();\nroot.use(sub);\n"})
        self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/:id", "its app mounted in another")
        run = plan({"server.js": 'const express = require("express");\nconst cors = require("cors");\n'
                                 'const { sync } = require("@acme/sdk");\nconst app = express();\napp.use(cors());\n'
                                 "app.use((req, res, next) => next());\n" + EXPRESS_READ + EXPRESS_PARAM})
        self.assertIsNone(run.site.refusal("/docs/latest"), "plain middleware before it")

    def test_a_handler_that_may_pass_the_request_on_loses_its_place(self):
        """The review's case: req.next() passes the request on to the writer. So do next in any other form, a
        re-dispatch and a request handed to other code."""
        bodies = {"req.next": "req.next();", "res.req.next": "res.req.next();",
                  "a destructured next": "const { next: go } = req; go();",
                  "arguments": "arguments[2]();", "app.handle": 'req.url = "/docs/1"; app.handle(req, res);',
                  "a changed url": 'req.url = "/docs/1";', "a redirect": 'res.redirect("/docs/1");',
                  "the request handed on": "look(req);", "the response handed on": "look(res);",
                  "an indexed request": 'res.json({ v: req["query"] });',
                  "a request named again": "const r = req; res.json({ id: r.params.id });",
                  "call": "go.call(null, req);"}
        look = "function look(r) { return r.params; }\n"     # the project's own, and it only reads
        for case, body in bodies.items():
            with self.subTest(case):
                route = 'app.get("/docs/latest", (req, res) => { %s res.json({}); });\n' % body
                run = plan({"server.js": EXPRESS_HEAD + route + EXPRESS_PARAM + look})
                self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/:id")
        destructured = 'app.get("/docs/latest", ({ params }, res) => { res.json({}); });\n'
        run = plan({"server.js": EXPRESS_HEAD + destructured + EXPRESS_PARAM})
        self.assertEqual(run.site.refusal("/docs/latest"), "GET /docs/:id", "a parameter that is not a name")
        plain = 'app.get("/docs/latest", function (req, res) { res.status(200).json({ id: req.params.id }); });\n'
        run = plan({"server.js": EXPRESS_HEAD + plain + EXPRESS_PARAM})
        self.assertIsNone(run.site.refusal("/docs/latest"), "members by name only: known")

    def test_the_parameters_a_handler_takes(self):
        server = (EXPRESS_HEAD + 'app.get("/a", (req, res) => res.json({}));\n'
                  'app.get("/b", async function (req, res, next) { next(); });\n'
                  'app.get("/c", (...args) => args[1].json({}));\napp.get("/d", req => null);\n'
                  'app.get("/e", show);\nfunction show(req, res) { res.json({}); }\n')
        with TempProject({"server.js": server}) as root:
            found = {handler.path: handler.params for handler in handlers.handlers(context.Context(root))}
        self.assertEqual(found, {"/a": 2, "/b": 3, "/c": None, "/d": 1, "/e": None})

    def test_a_pattern_inside_a_segment(self):
        compiled = scan_routes.pattern("/files/:name.:ext", "express")
        for path in ("/files/a.b", "/files/a/b", "/files"):
            self.assertTrue(probing.fits(compiled, path), path)
        self.assertFalse(probing.fits(compiled, "/other"))


class PlanTest(unittest.TestCase):
    """The plan's counts add the state, and the report keeps it."""

    def test_the_fragment_and_the_report(self):
        with TempProject({"api/main.py": PY_HEAD + PY_PARAM % "" + PY_READ}) as root:
            run = scan.Scan(context.Context(root), "http://127.0.0.1:9", specs=specs())
            routes = run.route_report()
        self.assertEqual((routes["reads"], routes["asked"]), (0, 0))
        self.assertEqual(routes["shadowed"], [{"path": "/docs/latest", "file": "api/main.py", "line": 14,
                                               "reason": "it may be answered by GET /docs/{doc_id}, whose pattern "
                                                         "also fits"}])
        fragment = finding.fragment("probe", [], {"probes": ["P-05"], "targets": ["x.example"], "routes": routes})
        report = merge.merge([fragment], specs(), "Acme", "2026-12-09T00:00:00Z")
        self.assertEqual(report["run"]["scan"]["routes"]["shadowed"], routes["shadowed"])
        (left,) = [item for item in viewmodel.build(report)["plain"]["not_covered"] if item["kind"] == "routes"]
        self.assertEqual(left["text"], "The live scan left out 1 route whose code it could not follow to the end and 1 "
                                       "route whose path another route's pattern also fits.")


if __name__ == "__main__":
    unittest.main()
