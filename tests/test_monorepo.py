"""Next.js apps in a monorepo's own folders: found, their routes read from each app's folder, and each app's
middleware kept to its own routes, in the checks and in the live scan."""
import json
import unittest

import _path  # noqa: F401
from checks import auth_001, auth_008, pw_004
from fixtures import TempProject, run_check, specs, where
from lib import context, handlers, routes, scan, scan_routes
import recon

NEXT = json.dumps({"name": "web", "dependencies": {"next": "15.0.0", "react": "19.0.0"}})
LIBRARY = json.dumps({"name": "ui", "dependencies": {"react": "19.0.0"}})
READ = 'export async function GET() {\n  return Response.json(await db.from("notes").select("*"));\n}\n'
WRITE = ('export async function POST(req: Request) {\n  const body = await req.json();\n'
         '  await db.from("notes").insert({ text: body.text });\n  return Response.json({ ok: true });\n}\n')
GUARD = ('import { NextResponse } from "next/server";\nexport async function middleware(request) {\n'
         "  const user = await getUser(request);\n"
         '  if (!user) return NextResponse.redirect(new URL("/login", request.url));\n}\n'
         'export const config = {\n  matcher: ["/api/:path*"],\n};\n')
PAGES = 'export default async function handler(req, res) {\n  res.json(await db.from("users").select("*"));\n}\n'
LIMIT = ('import { NextResponse } from "next/server";\nexport async function middleware(req) {\n'
         "  await ratelimit.limit(req.ip);\n  return NextResponse.next();\n}\n"
         "export const config = { matcher: ['/api/:path*'] };\n")


def project(files):
    """A two-app monorepo: apps/web (a package.json that depends on next), apps/admin (a next.config) and
    packages/ui (a library, not an app), with the files given."""
    return dict({"package.json": json.dumps({"name": "repo", "private": True}), "apps/web/package.json": NEXT,
                 "apps/admin/next.config.mjs": "export default {};\n", "packages/ui/package.json": LIBRARY}, **files)


class AppsTest(unittest.TestCase):
    def test_apps_are_found_by_package_json_or_next_config(self):
        files = project({"tests/fixtures/site/next.config.js": "module.exports = {};\n",
                         "apps/broken/package.json": "{ not json"})
        with TempProject(files) as root:
            ctx = context.Context(root)
            self.assertEqual(routes.next_apps(ctx), ["", "apps/admin", "apps/web"])
            self.assertEqual(routes.app_of(ctx, "apps/web/src/app/api/x/route.ts"), ("apps/web", "src/app/api/x/route.ts"))
            self.assertEqual(routes.app_of(ctx, "apps/website/app/route.ts"), ("", "apps/website/app/route.ts"),
                             "a folder whose name only starts like an app's is not in it")
            self.assertEqual(routes.app_of(ctx, "app/api/x/route.ts"), ("", "app/api/x/route.ts"))

    def test_routes_are_read_from_each_app_s_folder(self):
        files = project({
            "apps/web/src/app/api/notes/route.ts": READ, "apps/web/src/app/(site)/api/health/route.ts": READ,
            "apps/admin/app/api/notes/route.ts": READ, "apps/admin/pages/api/users/index.ts": PAGES,
            "packages/ui/app/api/fake/route.ts": READ,          # in a library, not an app: no route
            "apps/web/app-store/route.ts": READ})               # not an app router folder
        with TempProject(files) as root:
            ctx = context.Context(root)
            found = sorted((route["app"], route["router"], route["path"], route["file"])
                           for route in routes.next_routes(ctx))
            self.assertEqual(found, [
                ("apps/admin", "app", "/api/notes", "apps/admin/app/api/notes/route.ts"),
                ("apps/admin", "pages", "/api/users", "apps/admin/pages/api/users/index.ts"),
                ("apps/web", "app", "/api/health", "apps/web/src/app/(site)/api/health/route.ts"),
                ("apps/web", "app", "/api/notes", "apps/web/src/app/api/notes/route.ts")])
            self.assertEqual(routes.next_router(ctx, "apps/web/src/app/api/notes/route.ts"), "apps/web/src/app")
            self.assertEqual(routes.next_router(ctx, "apps/admin/app/api/notes/route.ts"), "apps/admin/app")
            self.assertIsNone(routes.next_router(ctx, "packages/ui/app/api/fake/route.ts"))
            self.assertEqual({(h.app, h.path) for h in handlers.handlers(ctx)},
                             {("apps/admin", "/api/notes"), ("apps/admin", "/api/users"), ("apps/web", "/api/health"),
                              ("apps/web", "/api/notes")})

    def test_a_project_that_is_one_app_reads_as_before(self):
        with TempProject({"package.json": NEXT, "app/api/notes/route.ts": READ, "middleware.ts": GUARD,
                          "app/page.tsx": "export default function Page() { return null; }\n"}) as root:
            ctx = context.Context(root)
            self.assertEqual(routes.next_apps(ctx), [""])
            self.assertEqual([(r["app"], r["path"]) for r in routes.next_routes(ctx)], [("", "/api/notes")])
            self.assertEqual(routes.middleware_app(ctx, "middleware.ts"), "")
            self.assertEqual(routes.entry_pages(ctx), ["app/page.tsx"])

    def test_middleware_config_and_entry_pages_belong_to_their_app(self):
        files = project({"apps/web/src/middleware.ts": GUARD, "apps/admin/proxy.ts": GUARD,
                         "packages/ui/src/middleware.ts": GUARD, "apps/web/src/app/page.tsx": "export default 1;\n",
                         "apps/admin/app/(main)/layout.tsx": "export default 1;\n"})
        with TempProject(files) as root:
            ctx = context.Context(root)
            self.assertEqual(routes.middleware_app(ctx, "apps/web/src/middleware.ts"), "apps/web")
            self.assertEqual(routes.middleware_app(ctx, "apps/admin/proxy.ts"), "apps/admin")
            self.assertIsNone(routes.middleware_app(ctx, "packages/ui/src/middleware.ts"))
            self.assertEqual(routes.next_config_app(ctx, "apps/admin/next.config.mjs"), "apps/admin")
            self.assertEqual(routes.entry_pages(ctx), ["apps/admin/app/(main)/layout.tsx", "apps/web/src/app/page.tsx"])


class ChecksTest(unittest.TestCase):
    def test_an_app_s_middleware_covers_its_own_routes_only(self):
        files = project({"apps/web/middleware.ts": GUARD, "apps/web/app/api/notes/route.ts": WRITE,
                         "apps/admin/app/api/notes/route.ts": WRITE})
        with TempProject(files) as root:
            self.assertEqual(where(run_check(auth_008, root)), [("apps/admin/app/api/notes/route.ts", 1)])

    def test_an_app_s_rate_limit_covers_its_own_routes_only(self):
        files = project({"apps/web/middleware.ts": LIMIT, "apps/web/app/api/chat/route.ts": WRITE,
                         "apps/admin/app/api/chat/route.ts": WRITE})
        with TempProject(files) as root:
            ctx = context.Context(root)
            self.assertEqual({h.app: handlers.limited(ctx, h) for h in handlers.handlers(ctx)},
                             {"apps/web": True, "apps/admin": False})

    def test_a_list_and_its_detail_route_are_of_one_app(self):
        listing = "export async function GET(req) {\n  const denied = requirePro(await getUser(req));\n  return list();\n}\n"
        detail = "export async function GET(req, { params }) {\n  const user = await getUser(req);\n  return one(params.id);\n}\n"
        apart = project({"apps/web/app/api/reports/route.ts": listing, "apps/admin/app/api/reports/[id]/route.ts": detail})
        with TempProject(apart) as root:
            self.assertEqual(run_check(pw_004, root)["outcome"], "passed")
        together = project({"apps/web/app/api/reports/route.ts": listing,
                            "apps/web/app/api/reports/[id]/route.ts": detail})
        with TempProject(together) as root:
            self.assertEqual(where(run_check(pw_004, root)), [("apps/web/app/api/reports/[id]/route.ts", 1)])

    def test_server_files_are_known_in_each_app_s_folder(self):
        source = ('import { createClient } from "@supabase/supabase-js";\nexport async function GET() {\n'
                  "  const s = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);\n}\n")
        for rel, outcome in (("apps/web/src/app/api/me/route.ts", "passed"), ("apps/web/middleware.ts", "passed"),
                             ("apps/web/src/lib/proxy.ts", "failed"), ("packages/ui/app/x/route.ts", "failed")):
            with self.subTest(rel), TempProject(project({rel: source})) as root:
                self.assertEqual(run_check(auth_001, root)["outcome"], outcome)

    def test_recon_keeps_each_route_s_app(self):
        with TempProject(project({"apps/web/app/api/notes/route.ts": READ})) as root:
            found = recon.recon(context.Context(root))
        self.assertEqual([(r["app"], r["path"]) for r in found["routes"]], [("apps/web", "/api/notes")])


class ScanTest(unittest.TestCase):
    FILES = project({"apps/web/app/api/notes/route.ts": READ, "apps/web/app/api/web-only/route.ts": READ,
                     "apps/admin/app/api/notes/route.ts": READ})

    def test_a_project_with_several_apps_needs_the_site_s_named(self):
        with TempProject(self.FILES) as root:
            with self.assertRaisesRegex(ValueError, r"2 Next.js apps \(apps/admin, apps/web\): name the one "
                                                    r"--base-url serves with --app"):
                scan.Scan(context.Context(root), "https://site.example", specs=specs())
            with self.assertRaisesRegex(ValueError, r"--app apps/blog is not a Next.js app with routes"):
                scan.Scan(context.Context(root), "https://site.example", specs=specs(), app="apps/blog")
            run = scan.Scan(context.Context(root), "https://site.example", specs=specs(), app="apps/web/")
            self.assertEqual(run.app, "apps/web")
            self.assertEqual(sorted((r.path, r.file) for r in run.all_routes),
                             [("/api/notes", "apps/web/app/api/notes/route.ts"),
                              ("/api/web-only", "apps/web/app/api/web-only/route.ts")])

    def test_probe_asks_for_the_app_and_names_it_in_the_plan(self):
        import io
        import probe
        with TempProject(self.FILES) as root:
            argv = ["--root", root, "--base-url", "https://site.example", "--confirm", "site.example", "--dry-run"]
            said = io.StringIO()
            self.assertEqual(probe.scan_main(argv, stdout=said, env={}), 1)
            self.assertIn("Scan failed: the project has 2 Next.js apps (apps/admin, apps/web): name the one "
                          "--base-url serves with --app", said.getvalue())
            said = io.StringIO()
            self.assertEqual(probe.scan_main(argv + ["--app", "apps/admin"], stdout=said, env={}), 0)
            self.assertIn("  App       apps/admin (the Next.js app at the site: only its routes are asked)",
                          said.getvalue())
            self.assertIn("1 GET route in the code", said.getvalue())

    def test_a_project_with_one_app_needs_nothing_named(self):
        with TempProject(project({"apps/web/app/api/notes/route.ts": READ})) as root:
            ctx = context.Context(root)
            self.assertEqual(scan_routes.next_apps(ctx), ["apps/web"])
            self.assertEqual(scan.Scan(ctx, "https://site.example", specs=specs()).app, "apps/web")
        with TempProject({"app/api/notes/route.ts": READ}) as root:
            self.assertEqual(scan.Scan(context.Context(root), "https://site.example", specs=specs()).app, "")


if __name__ == "__main__":
    unittest.main()
