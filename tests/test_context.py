import os
import unittest
from unittest import mock

import _path  # noqa: F401
from fixtures import TempProject
from lib import context, gitignore, hosts, routes


class ContextTest(unittest.TestCase):
    def test_walk_skips_build_and_dependency_folders(self):
        files = {"b.ts": "x", "a/c.py": "x", "node_modules/m/i.js": "x", ".next/x.js": "x",
                 ".github/workflows/ci.yml": "x"}
        with TempProject(files) as root:
            ctx = context.Context(root)
            self.assertEqual(ctx.files, [".github/workflows/ci.yml", "a/c.py", "b.ts"])

    def test_read_normalises_crlf_and_parses(self):
        with TempProject({"a.py": "x = 1\n"}) as root:
            with open(os.path.join(root, "b.py"), "w", encoding="utf-8", newline="") as handle:
                handle.write("def f(:\r\n")
            ctx = context.Context(root)
            self.assertIsNotNone(ctx.py_ast("a.py"))
            self.assertIsNone(ctx.py_ast("b.py"))
            self.assertEqual(ctx.read("b.py"), "def f(:\n")

    def test_snapshot_is_recorded(self):
        with TempProject({"app/x.ts": "", "snaps/supabase.json": '{"source": "cli", "items": {}}'}) as root:
            ctx = context.Context(os.path.join(root, "app"), snapshots_dir=os.path.join(root, "snaps"))
            self.assertIsNone(ctx.snapshot("stripe"))
            self.assertEqual(ctx.snapshot("supabase")["source"], "cli")
            self.assertEqual(ctx.providers_read, {"supabase": "cli"})


class GitignoreTest(unittest.TestCase):
    def test_rules(self):
        rules = gitignore.parse("# c\nnode_modules/\n.env*\n!.env.example\n/build\nlogs/*.log\n")
        self.assertTrue(gitignore.ignored(rules, ".env"))
        self.assertTrue(gitignore.ignored(rules, "apps/web/.env.local"))
        self.assertFalse(gitignore.ignored(rules, ".env.example"))
        self.assertTrue(gitignore.ignored(rules, "node_modules/x/y.js"))
        self.assertTrue(gitignore.ignored(rules, "build/out.js"))
        self.assertTrue(gitignore.ignored(rules, "logs/a.log"))
        self.assertFalse(gitignore.ignored(rules, "src/build.ts"))


class HostsTest(unittest.TestCase):
    def test_shared_wildcards(self):
        self.assertEqual(hosts.shared_wildcard_suffix("https://*.vercel.app/**"), "vercel.app")
        self.assertEqual(hosts.shared_wildcard_suffix("https://acme-*-team.vercel.app"), "vercel.app")
        self.assertEqual(hosts.shared_wildcard_suffix("*.netlify.app"), "netlify.app")
        self.assertEqual(hosts.shared_wildcard_suffix("https://*"), "")
        self.assertIsNone(hosts.shared_wildcard_suffix("https://*.acme.com/**"))
        self.assertIsNone(hosts.shared_wildcard_suffix("https://*.acme.web.app"))
        self.assertIsNone(hosts.shared_wildcard_suffix("https://app.acme.com/**"))
        self.assertEqual(hosts.host_of("https://user@Host.Example:8443/x"), "host.example")


class RoutesTest(unittest.TestCase):
    def test_next_and_fastapi_routes(self):
        files = {
            "app/api/reports/route.ts": "export async function GET(req: Request) {}\n",
            "app/(site)/api/reports/[id]/route.ts": "export const POST = handler;\n",
            "pages/api/items/index.ts": "export default function handler(req, res) {}\n",
            "svc/main.py": "@router.post('/webhooks/stripe')\nasync def hook(request):\n    pass\n",
        }
        with TempProject(files) as root:
            ctx = context.Context(root)
            found = {r["path"]: r for r in routes.next_routes(ctx) + routes.fastapi_routes(ctx)}
            self.assertEqual(sorted(found), ["/api/items", "/api/reports", "/api/reports/[id]",
                                             "/webhooks/stripe"])
            self.assertEqual(found["/api/reports"]["methods"], [{"method": "GET", "line": 1}])
            self.assertEqual(found["/api/reports/[id]"]["methods"], [{"method": "POST", "line": 1}])
            self.assertEqual(found["/webhooks/stripe"]["methods"], [{"method": "POST", "line": 2}])
            tokens = ctx.tokens("pages/api/items/index.ts")
            self.assertEqual(routes.handler_params(tokens), ["req"])


class UnreadableTest(unittest.TestCase):
    def test_what_cannot_be_opened_is_listed_and_the_rest_read(self):
        """A link that leads nowhere, a file gone since it was listed: each stopped the audit."""
        with TempProject({"a.ts": "x", "b.ts": "y"}) as root:
            real = os.stat

            def gone(path, *args, **kwargs):
                if os.path.basename(str(path)) == "b.ts":
                    raise FileNotFoundError(2, "gone", str(path))
                return real(path, *args, **kwargs)
            with mock.patch.object(context.os, "stat", gone):
                ctx = context.Context(root)
        self.assertEqual(ctx.files, ["a.ts"])
        self.assertEqual(ctx.not_read(), [("b.ts", context.UNREADABLE)])

    def test_a_folder_that_cannot_be_listed(self):
        with TempProject({"a.ts": "x"}) as root:
            ctx = context.Context(root)
            ctx._unlisted(PermissionError(13, "no", os.path.join(ctx.root, "private")))
        self.assertEqual(ctx.not_read(), [("private/", context.UNREADABLE)])


if __name__ == "__main__":
    unittest.main()
