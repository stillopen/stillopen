import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from checks import cfg_005
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where
from lib import jsonio

SETTING = "vercel: project.ssoProtection"
BS = chr(92)


def snapshot(project):
    folder = tempfile.mkdtemp(prefix="stillopen-vercel-")
    if project is not None:
        jsonio.dump({"provider": "vercel", "source": "fixture", "collected_at": "2026-12-04T00:00:00Z",
                     "operations": ["project"], "items": {"project": project}}, os.path.join(folder, "vercel.json"))
    return folder


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(cfg_005, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("lib/embedOrigins.ts", 4), (SETTING, 1)])
        by_path = {f["files"][0]["path"]: f for f in result["findings"]}
        self.assertEqual(by_path[SETTING]["actually"],
                         "Neither Vercel Authentication nor Password Protection is set for acme-insights, so its "
                         "preview deployments are public.")
        self.assertIn("every vercel.app address", by_path["lib/embedOrigins.ts"]["actually"])

    def test_fixed_app(self):
        self.assertEqual(run_check(cfg_005, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class ConfigTest(unittest.TestCase):
    def check(self, project):
        folder = snapshot(project)
        try:
            with TempProject({"a.ts": ""}) as root:
                return run_check(cfg_005, root, folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_protection(self):
        self.assertEqual(where(self.check({"name": "p", "ssoProtection": None, "passwordProtection": None})),
                         [(SETTING, 1)])
        for kind in ("all", "preview", "prod_deployment_urls_and_all_previews", "all_except_custom_domains"):
            with self.subTest(kind):
                project = {"ssoProtection": {"deploymentType": kind}, "passwordProtection": None}
                self.assertEqual(self.check(project)["outcome"], "passed")
        password = {"ssoProtection": None, "passwordProtection": {"deploymentType": "preview"}}
        self.assertEqual(self.check(password)["outcome"], "passed")

    def test_what_it_cannot_tell(self):
        self.assertEqual(self.check({"ssoProtection": {"deploymentType": "new_scope"}, "passwordProtection": None})
                         ["outcome"], "could_not_check")
        self.assertEqual(self.check({"name": "p"})["outcome"], "could_not_check")
        self.assertEqual(self.check(None)["outcome"], "passed")

    def test_vercel_apps_without_a_snapshot(self):
        for rel, text in (("vercel.json", "{}"), ("package.json", "{\"scripts\": {\"deploy\": \"vercel --prod\"}}"),
                          (".github/workflows/d.yml", "jobs:\n  d:\n    steps:\n      - run: npx vercel deploy\n")):
            with self.subTest(rel), TempProject({rel: text}) as root:
                result = run_check(cfg_005, root)
                self.assertEqual(result["outcome"], "could_not_check")
                self.assertIn("no Vercel snapshot", result["reason"])


class CodeTest(unittest.TestCase):
    def outcome(self, rel, text):
        with TempProject({rel: text}) as root:
            return run_check(cfg_005, root)["outcome"]

    def test_values(self):
        self.assertEqual(cfg_005.shared_wildcard("https://*.vercel.app"), ("vercel.app", "glob"))
        self.assertEqual(cfg_005.shared_wildcard(".netlify.app"), ("netlify.app", "suffix"))
        self.assertEqual(cfg_005.shared_wildcard("^https://acme-[a-z]+" + BS + ".vercel" + BS + ".app$", True),
                         ("vercel.app", "regex"))
        self.assertEqual(cfg_005.shared_wildcard("https://.*[.]pages[.]dev", True), ("pages.dev", "regex"))
        self.assertIsNone(cfg_005.shared_wildcard("^https://acme" + BS + ".vercel" + BS + ".app$", True))
        self.assertIsNone(cfg_005.shared_wildcard("https://app.example.com"))
        self.assertIsNone(cfg_005.shared_wildcard("https://notvercel.app"))

    def test_allowlists_that_admit_a_shared_domain(self):
        cases = {
            "regex_list": ("lib/cors.ts", "export const allowedOrigins = [/^https:" + BS + "/" + BS + "/acme-.*"
                           + BS + ".vercel" + BS + ".app$/];\n"),
            "suffix": ("lib/cors.ts", "export function ok(origin: string) {\n  return origin.endsWith(\".vercel.app\");"
                                      "\n}\n"),
            "glob": ("lib/redirects.ts", "import { isMatch } from \"micromatch\";\nconst redirectHosts = "
                                         "[\"https://*.netlify.app\"];\nexport const ok = (u: string) => "
                                         "isMatch(u, redirectHosts);\n"),
            "starlette": ("main.py", "app.add_middleware(CORSMiddleware, allow_origin_regex=r'https://.*"
                                     + BS + ".vercel" + BS + ".app', allow_credentials=True)\n"),
            "python_suffix": ("cors.py", "def allowed(origin):\n    return origin.endswith('.onrender.com')\n"),
        }
        for name, (rel, text) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(rel, text), "failed")

    def test_review_shapes(self):
        cases = {
            "unanchored_js": ("server.ts", "app.use(cors({ origin: [/" + BS + ".vercel" + BS + ".app$/], "
                                           "credentials: true }));\n"),
            "unanchored_fixed_host": ("lib/cors.ts", "export const allowedOrigins = [/acme" + BS + ".vercel" + BS
                                      + ".app$/];\n"),
            "django_regexes": ("site/settings.py", "CORS_ALLOWED_ORIGIN_REGEXES = [r\"^https://" + BS + "w+" + BS
                                                   + ".vercel" + BS + ".app$\"]\n"),
            "next_server_actions": ("next.config.js", "module.exports = { experimental: { serverActions: "
                                                      "{ allowedOrigins: ['*.vercel.app'] } } };\n"),
            "hostname_of_origin": ("lib/cors.ts", "export function allowed(origin: string) {\n"
                                                  "  return new URL(origin).hostname.endsWith(\".vercel.app\");\n}\n"),
        }
        for name, (rel, text) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(rel, text), "failed")

    def test_tests_that_refuse_previews_pass(self):
        cases = {
            "redirect_away": ("middleware.ts", "export function middleware(req: NextRequest) {\n"
                                               "  const host = req.headers.get('host') ?? '';\n"
                                               "  if (host.endsWith('.vercel.app')) return NextResponse.redirect("
                                               "new URL('https://app.example.com'));\n}\n"),
            "noindex": ("app/robots.ts", "const allowIndexing = !host.endsWith('.vercel.app');\n"),
            "negated_origin": ("lib/cors.ts", "export const ok = (origin: string) => !origin.endsWith('.vercel.app');\n"),
            "python_refuser": ("cors.py", "def is_disallowed_origin(origin):\n"
                                          "    return origin.endswith('.vercel.app')\n"),
            "python_not": ("cors.py", "def allowed(origin):\n    return not origin.endswith('.vercel.app')\n"),
            "anchored_python_match": ("cors.py", "import re\nALLOWED_ORIGIN = re.compile(r'acme" + BS + ".vercel"
                                                 + BS + ".app')\n"),
        }
        for name, (rel, text) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(rel, text), "passed")

    def test_other_uses_pass(self):
        cases = {
            "fixed_host": ("lib/cors.ts", "export const allowedOrigins = [/^https:" + BS + "/" + BS + "/acme" + BS
                           + ".vercel" + BS + ".app$/];\n"),
            "glob_exact_compare": ("main.py", "app.add_middleware(CORSMiddleware, allow_origins=['https://*.vercel.app']"
                                              ", allow_credentials=True)\n"),
            "images": ("next.config.js", "module.exports = { images: { remotePatterns: [{ hostname: "
                                         "\"**.vercel.app\" }] } };\n"),
            "docs_link": ("lib/links.ts", "export const docs = \"https://acme.github.io/docs\";\n"),
            "no_context": ("lib/hosts.ts", "export const isPreview = (host: string) => host.endsWith(\".vercel.app\");\n"),
        }
        for name, (rel, text) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(rel, text), "passed")


if __name__ == "__main__":
    unittest.main()
