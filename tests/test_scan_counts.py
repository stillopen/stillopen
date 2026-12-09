"""Stage 5e, decision 5: the plan's counts and its speed.

The plan's "Routes" line names all the GET routes found in the code, then how many are asked and how many of those
serve a signed-in user. P-07's rate-limit coverage is worked out once per scan, not again for every route.
"""
import io
import unittest
from unittest import mock

import _path  # noqa: F401
from fixtures import TempProject, demo_app, specs
from lib import context, handlers, scan, scan_limits
from mock_site import MockSite, env_for
import probe

READ = "export async function GET(req: Request) {\n  return Response.json({ items: [] });\n}\n"
WRITE = "export async function GET(req: Request) {\n  await prisma.visit.create({ data: {} });\n" \
        "  return Response.json({});\n}\n"
LIMITED = ('import { Ratelimit } from "@upstash/ratelimit";\nconst limiter = new Ratelimit({});\n'
           "export async function GET(req: Request) {\n  await limiter.limit(\"x\");\n"
           "  return Response.json({ items: [] });\n}\n")


class RoutesLineTest(unittest.TestCase):
    def dry_run(self, *extra):
        stdout = io.StringIO()
        with MockSite("fixed") as site:
            code = probe.scan_main(["--root", demo_app("fixed"), "--base-url", site.base_url, "--confirm", "127.0.0.1",
                                    "--dry-run"] + list(extra), stdout=stdout, env=env_for("free"))
            self.assertEqual(site.requests, [])
        self.assertEqual(code, 0)
        return stdout.getvalue()

    def test_every_get_route_in_the_code_then_how_many_are_asked(self):
        said = self.dry_run()
        self.assertIn("  Routes    11 GET routes in the code; 10 asked, 9 of them for a signed-in user\n", said)
        said = self.dry_run("--route", "/api/dashboard")
        self.assertIn("  Routes    11 GET routes in the code; 1 asked, 1 of them for a signed-in user\n", said)


class LimitCoverageTest(unittest.TestCase):
    def test_the_rate_limit_coverage_is_worked_out_once_per_scan(self):
        files = {"package.json": '{"dependencies": {"next": "14.2.0", "@prisma/client": "5.0.0"}}\n',
                 "app/api/a/route.ts": LIMITED, "app/api/b/route.ts": WRITE, "app/api/c/route.ts": WRITE,
                 "app/api/d/route.ts": READ}
        with TempProject(files) as root:
            run = scan.Scan(context.Context(root), "http://127.0.0.1:9", specs=specs())
            with mock.patch.object(handlers, "limited", wraps=handlers.limited) as limited:
                lines, _total = run.plan(["p07"])
                self.assertTrue(scan_limits.would_ask(run, run.unasked[0]) is False)
            self.assertEqual(limited.call_count, 4, "once for each GET handler, whatever the number of routes")
        self.assertEqual([route.path for route in run.unasked], ["/api/b", "/api/c"])
        self.assertIn("1 route under a rate limit", lines[0])
        self.assertTrue(scan_limits.would_ask(run, run.routes[0]))
        self.assertFalse(scan_limits.would_ask(run, run.routes[1]))


if __name__ == "__main__":
    unittest.main()
