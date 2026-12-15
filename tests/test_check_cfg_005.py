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

    def test_tests_whose_if_refuses(self):
        """Reported: a .vercel.app regex or suffix test whose if refuses the preview."""
        regex = "/" + BS + ".vercel" + BS + ".app$/"
        express = "app.use((req, res, next) => {\n  const origin = req.headers.origin ?? '';\n%s\n  next();\n});\n"
        passing = {
            "a regex, 403": ("middleware.ts", "export function middleware(req) {\n  const origin = req.headers.get("
                                              "'origin') ?? '';\n  if (" + regex + ".test(origin)) return new Response("
                                              "'no', { status: 403 });\n}\n"),
            "a regex, a block": ("server.ts", express % ("  if (" + regex + ".test(origin)) {\n    return "
                                                         "res.status(403).end();\n  }")),
            "a suffix, 403": ("server.ts", express % "  if (origin.endsWith('.vercel.app')) return res.sendStatus(403);"),
            "a suffix, throw": ("lib/cors.ts", "export function check(origin: string) {\n  if (origin.endsWith("
                                               "'.vercel.app')) throw new Error('previews not allowed');\n}\n"),
            "a cors callback's error": ("server.ts", "app.use(cors({ origin: (origin, cb) => {\n  if (" + regex
                                        + ".test(origin)) return cb(new Error('no'));\n  cb(null, ALLOWED.includes("
                                          "origin));\n}, credentials: true }));\n"),
            "python, raise": ("cors.py", "def check(origin):\n    if origin.endswith('.vercel.app'):\n"
                                         "        raise HTTPException(status_code=403)\n    return True\n"),
            "python, return False": ("cors.py", "def allowed(origin):\n    if origin.endswith('.vercel.app'):\n"
                                                "        return False\n    return origin in ALLOWED\n"),
            "a redirect away": ("middleware.ts", "export function middleware(req) {\n  const redirectTo = '/';\n"
                                                 "  if (" + regex + ".test(req.headers.get('host') ?? '')) return "
                                                 "NextResponse.redirect(new URL('https://app.example.com'));\n}\n"),
            "python, a redirect away": ("views.py", "def view(request):\n    origin = request.headers.get('origin', '')"
                                                    "\n    if origin.endswith('.vercel.app'):\n        return redirect("
                                                    "'https://app.example.com')\n    return ok()\n"),
        }
        for name, (rel, text) in passing.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(rel, text), "passed")
        failing = {
            "a regex that grants": ("server.ts", express % ("  if (" + regex + ".test(origin)) {\n    res.setHeader("
                                                            "'Access-Control-Allow-Origin', origin);\n  }")),
            "a negated regex that refuses": ("server.ts", express % ("  if (!" + regex + ".test(origin)) return "
                                                                     "res.status(403).end();")),
            "a suffix that grants": ("server.ts", express % ("  if (origin.endsWith('.vercel.app')) res.setHeader("
                                                             "'Access-Control-Allow-Origin', origin);")),
            "a negated suffix that refuses": ("server.ts", express % "  if (!origin.endsWith('.vercel.app')) return "
                                                                     "res.sendStatus(403);"),
            "a redirect to it": ("server.ts", "app.get('/login', (req, res) => {\n  const next = String(req.query.next);"
                                              "\n  if (next.endsWith('.vercel.app')) return res.redirect(next);\n"
                                              "  res.redirect('/');\n});\n"),
            "a redirect to the tested address, a regex": ("server.ts", "app.get('/login', (req, res) => {\n"
                                                                       "  const redirectTo = String(req.query.next);\n"
                                                                       "  if (" + regex + ".test(redirectTo)) return "
                                                                       "res.redirect(redirectTo);\n  res.redirect('/');"
                                                                       "\n});\n"),
            "python, a redirect to the tested address": ("views.py", "def view(request):\n    redirect_to = request.GET."
                                                                     "get('next', '')\n    if redirect_to.endswith("
                                                                     "'.vercel.app'):\n        return redirect("
                                                                     "redirect_to)\n    return ok()\n"),
            "python, grants": ("cors.py", "def allowed(origin):\n    if origin.endswith('.vercel.app'):\n"
                                          "        return True\n    return False\n"),
            "python, a negated test that returns": ("cors.py", "def add_cors(response, origin):\n    if not origin."
                                                               "endswith('.vercel.app'):\n        return\n"
                                                               "    response.headers['Access-Control-Allow-Origin'] = "
                                                               "origin\n"),
        }
        for name, (rel, text) in failing.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(rel, text), "failed")

    def test_wildcards_the_framework_reads(self):
        """Django's CSRF_TRUSTED_ORIGINS and better-auth's trustedOrigins take "https://*.example.com" for every
        subdomain (Django settings reference; better-auth options reference)."""
        failing = {
            "django": ("site/settings.py", "CSRF_TRUSTED_ORIGINS = ['https://*.vercel.app']\n"),
            "django, added": ("site/settings.py", "CSRF_TRUSTED_ORIGINS = []\n"
                                                  "CSRF_TRUSTED_ORIGINS += ['https://*.vercel.app']\n"),
            "better-auth": ("lib/auth.ts", 'import { betterAuth } from "better-auth";\nexport const auth = betterAuth({'
                                           '\n  trustedOrigins: ["https://*.vercel.app"],\n});\n'),
        }
        for name, (rel, text) in failing.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(rel, text), "failed")
        passing = {
            "django, one host": ("site/settings.py", "CSRF_TRUSTED_ORIGINS = ['https://acme.vercel.app']\n"),
            "django-cors-headers, exact": ("site/settings.py", "CORS_ALLOWED_ORIGINS = ['https://*.vercel.app']\n"),
            "better-auth, one host": ("lib/auth.ts", 'import { betterAuth } from "better-auth";\nexport const auth = '
                                                     'betterAuth({\n  trustedOrigins: ["https://acme.vercel.app"],\n'
                                                     "});\n"),
            "trustedOrigins of something else": ("lib/x.ts", 'export const config = { trustedOrigins: '
                                                             '["https://*.vercel.app"] };\n'),
            "in a comment": ("site/settings.py", "# CSRF_TRUSTED_ORIGINS = ['https://*.vercel.app']\n"),
        }
        for name, (rel, text) in passing.items():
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
