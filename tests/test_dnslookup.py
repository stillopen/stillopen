"""dnslookup.py: the names come from the project, the questions go to one resolver, and snapshot.py keeps the
answers."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import threading
import unittest

import _path  # noqa: F401
from fixtures import TempProject
from checks import mail_001
from lib import context, dnsnames, doh, jsonio
import dnslookup
import mock_dns
import snapshot

SITE_TS = '''// Where the app lives and who its email comes from.
export const SITE_URL = "https://app.acme-insights.example";
export const MAIL_FROM = "Acme Insights <reports@mail.acme-insights.example>";
const help = "https://help.acme-insights.example/start";
const prices = "https://api.stripe.com/v1/prices";
const placeholder = "you@company.example";
// const OLD_SITE_URL = "https://old.acme-insights.example";
'''
SETTINGS_PY = '''import os
DEFAULT_FROM_EMAIL = "billing@acme-billing.example"
SERVER_EMAIL = "ops@gmail.com"
BASE_URL = os.getenv("BASE_URL", "https://api.acme-insights.example")
CALLBACK = "https://status.acme-insights.example/hooks"
'''
ENV = "NEXT_PUBLIC_SITE_URL=http://localhost:3000\nNEXT_PUBLIC_SUPABASE_URL=https://abc.supabase.co\n" \
      "EMAIL_FROM=hello@acme-insights.example\nAPP_URL='https://acme-insights.vercel.app'\n"
VERCEL = json.dumps({"redirects": [{"source": "/docs", "destination": "https://docs.acme-insights.example/"}]})
TEST_FILE = 'export const SITE_URL = "https://test-only.example.net";\nconst from = "qa@tests-only.example";\n'
ZONE = {
    "acme-insights.example": {"A": ["203.0.113.10"], "TXT": ["v=spf1 include:_spf.mailer.example -all"]},
    "_dmarc.acme-insights.example": {"TXT": ["v=DMARC1; p=reject"]},
    "_spf.mailer.example": {"TXT": ["v=spf1 ip4:198.51.100.0/24 -all"]},
    "app.acme-insights.example": {"A": ["203.0.113.10"]},
    "www.acme-insights.example": {"CNAME": "app.acme-insights.example"},
}


def project(files=None):
    base = {"lib/site.ts": SITE_TS, "services/settings.py": SETTINGS_PY, ".env": ENV, "vercel.json": VERCEL,
            "tests/site.test.ts": TEST_FILE, "package.json": "{}"}
    base.update(files or {})
    return TempProject(base)


class NamesTest(unittest.TestCase):
    def test_names_from_the_code(self):
        with project() as root:
            names = dnsnames.collect(context.Context(root))
        self.assertEqual(names.mail, ["acme-billing.example", "acme-insights.example", "mail.acme-insights.example"])
        self.assertEqual(names.hosts, ["acme-billing.example", "www.acme-billing.example", "acme-insights.example",
                                       "api.acme-insights.example", "app.acme-insights.example",
                                       "docs.acme-insights.example", "help.acme-insights.example",
                                       "status.acme-insights.example", "www.acme-insights.example"])
        self.assertEqual(names.origins["app.acme-insights.example"], "lib/site.ts")
        self.assertEqual(names.origins["mail.acme-insights.example"], "lib/site.ts")
        self.assertEqual(names.origins["docs.acme-insights.example"], "vercel.json")
        self.assertEqual(names.origins["acme-billing.example"], "services/settings.py")

    def test_what_is_never_asked(self):
        with project() as root:
            names = dnsnames.collect(context.Context(root))
        everything = " ".join(names.hosts + names.mail)
        for left_out in ("stripe.com", "supabase.co", "vercel.app", "localhost", "gmail.com", "company.example",
                         "old.acme-insights", "test-only", "tests-only"):
            self.assertNotIn(left_out, everything)

    def test_a_third_party_url_needs_an_own_domain(self):
        with TempProject({"lib/x.ts": 'const a = "https://cdn.vendor.example/x.js";\n'}) as root:
            self.assertEqual(dnsnames.collect(context.Context(root)), dnsnames.Names([], [], {}))
            names = dnsnames.collect(context.Context(root), extra=["shop.vendor.example"])
        self.assertEqual(names.hosts, ["vendor.example", "cdn.vendor.example", "shop.vendor.example",
                                       "www.vendor.example"])
        self.assertEqual(names.origins["shop.vendor.example"], "given")

    def test_the_supabase_settings(self):
        snapshots = tempfile.mkdtemp()
        try:
            with open(os.path.join(snapshots, "supabase.json"), "w", encoding="utf-8") as handle:
                json.dump({"provider": "supabase", "source": "fixture", "items": {"auth": {
                    "site_url": "https://app.acme.example", "uri_allow_list": [
                        "https://*.preview.acme.example/**", "https://*.vercel.app/**", "http://localhost:3000"]}}},
                          handle)
            with TempProject({"package.json": "{}"}) as root:
                names = dnsnames.collect(context.Context(root, snapshots_dir=snapshots))
        finally:
            shutil.rmtree(snapshots)
        self.assertEqual(names.hosts, ["acme.example", "app.acme.example", "www.acme.example"])
        self.assertEqual(names.origins["acme.example"], "the Supabase settings")

    def test_keys(self):
        for key in ("from", "from_", "fromEmail", "MAIL_FROM", "DEFAULT_FROM_EMAIL", "sender", "SERVER_EMAIL"):
            self.assertTrue(dnsnames.is_sender(key), key)
        for key in ("reply_to", "fromage", "subject", None):
            self.assertFalse(dnsnames.is_sender(key), key)
        for key in ("NEXT_PUBLIC_SITE_URL", "siteUrl", "APP_URL", "baseURL", "NEXTAUTH_URL", "origin", "site_url",
                    "VITE_APP_URL", "PUBLIC_SITE_URL", "REACT_APP_BASE_URL", "PUBLIC_URL", "NEXT_PUBLIC_DOMAIN"):
            self.assertTrue(dnsnames.is_site(key), key)
        for key in ("NEXT_PUBLIC_SUPABASE_URL", "STRIPE_API_URL", "url", "VERCEL_URL", None, "OPENAI_BASE_URL",
                    "STRIPE_SITE_URL", "NEXT_PUBLIC_POSTHOG_HOST", "LEGACY_APP_URL", "AUTH0_DOMAIN"):
            self.assertFalse(dnsnames.is_site(key), key)
        for name in ("stripe", "openaiConfig", "OPENAI", "open_ai", "stripeConfig", "s3Bucket"):
            self.assertTrue(dnsnames.names_service(name), name)
        for name in ("config", "site", "settings", None):
            self.assertFalse(dnsnames.names_service(name), name)

    def test_other_companies_domains_are_never_the_apps(self):
        """The project the review read: another company's address in a prefixed env key, as a call's base_url, in
        a settings object named for its service, and a mail provider's sandbox sender. None is the app's own."""
        files = {
            ".env": "OPENAI_BASE_URL=https://api.openai.com/v1\nPAYMENTS_BASE_URL=https://api.pay-vendor.example/v2\n"
                    "SITE_URL=https://app.acme-insights.example\n",
            "services/ai.py": 'from anthropic import Anthropic\n'
                              'client = Anthropic(base_url="https://api.anthropic.com")\n'
                              'other = Client(base_url="https://api.llm-vendor.example")\n'
                              'settings = Settings({"site_url": "https://dict.vendor-three.example"})\n'
                              'OPENAI = {"base_url": "https://api.vendor-five.example"}\n',
            "lib/billing.ts": 'export const stripe = { appUrl: "https://dashboard.stripe.com/test/payments" };\n'
                              'export const config = { stripe: { homeUrl: "https://dash.vendor-two.example" } };\n'
                              'const client = new Client({ baseURL: "https://api.vendor-four.example" });\n',
            "lib/mail.ts": 'await resend.emails.send({ from: "Acme <onboarding@resend.dev>", to, subject });\n'
                           'export const SANDBOX_FROM = "Mailer <hello@sandbox1.mailgun.org>";\n'
                           'await mailer.send({ from: "Acme <billing@acme-billing.example>" });\n',
            "package.json": "{}"}
        with TempProject(files) as root:
            names = dnsnames.collect(context.Context(root))
            with mock_dns.MockResolver(ZONE) as server:
                code, _out, _err = CommandTest.run_main(None, root, resolver=doh.Resolver(server.url()))
        self.assertEqual(names.mail, ["acme-billing.example", "acme-insights.example"],
                         "a sender in a call's settings still counts, and the site's own domain is a mail domain")
        self.assertEqual(names.hosts, ["acme-billing.example", "www.acme-billing.example", "acme-insights.example",
                                       "app.acme-insights.example", "www.acme-insights.example"])
        asked = " ".join(name for name, _kind in server.questions)
        self.assertIn("acme-insights.example", asked)
        for other in ("openai.com", "anthropic.com", "stripe.com", "resend.dev", "mailgun.org", "pay-vendor",
                      "llm-vendor", "vendor-two", "vendor-three", "vendor-four", "vendor-five"):
            with self.subTest(other):
                self.assertNotIn(other, asked)
                self.assertNotIn(other, " ".join(names.hosts + names.mail))
        self.assertIn(code, (0, 1))


class OwnNamesTest(unittest.TestCase):
    """Only the app's own names are asked about: not the hosts its jobs call or its built bundles hold."""

    CALLS = {
        # An integration module: a site key and an Origin header that name the provider it calls.
        "integrations/vendor.py": 'import requests\n\nBASE_URL = "https://api.data-provider.example/v1"\n'
                                  'HEADERS = {"Origin": "https://www.data-provider.example", "User-Agent": '
                                  '"Mozilla/5.0"}\n\n'
                                  'def fetch(path):\n'
                                  '    return requests.get(BASE_URL + path, headers=HEADERS).json()\n',
        # A job with urllib: the same, for another provider.
        "tasks/sync.py": 'import json\nfrom urllib import request\n\nORIGIN = "https://feed.other.example"\n'
                         'SITE_URL = "https://feed.other.example/api"\n\n'
                         'def pull():\n    url = SITE_URL + "/today"\n'
                         '    asked = request.Request(url, headers={"Origin": ORIGIN})\n'
                         '    with request.urlopen(asked) as answer:\n        return json.load(answer)\n',
        # A job that uses a session from elsewhere: only its headers name the provider.
        "jobs/nightly.py": 'from jobs.http import session\n\nDEFAULT_HEADERS = {"Origin": "https://feed.other.example"}\n\n'
                           'def run():\n    return session.get("/x", headers=DEFAULT_HEADERS)\n',
        # JavaScript outside server code: only the name of its headers object says what they are.
        "lib/pull.ts": 'export async function pull() {\n  const headers = { Origin: "https://feed.other.example" };\n'
                       '  return fetch("/x", { headers });\n}\n',
        # The app's mobile build: the web bundle copied into the native project, minified, naming both.
        "native/android/app/src/main/assets/public/assets/index-Ab3dE9fG.js":
            'const a={origin:"https://api.data-provider.example",siteUrl:"https://feed.other.example"};export{a};\n',
        "native/ios/App/App/public/index.html":
            '<link rel="canonical" href="https://feed.other.example/">\n',
        # A hashed bundle outside a build folder.
        "web/assets/main.3f2a1b9c.js": 'var c={baseURL:"https://feed.other.example"};' + "function q(e){return e+1}" * 50
                                       + "\n",
        # JavaScript server code whose site key only feeds what it calls.
        "server/provider.js": 'const BASE_URL = "https://api.data-provider.example/v4";\n'
                              'export const get = () => fetch(BASE_URL + "/items");\n',
        # The app itself: its site address in the frontend and its sender address.
        "src/config.ts": 'export const SITE_URL = "https://app.example";\n',
        "src/lib/mail.ts": 'export const MAIL_FROM = "App <hello@app.example>";\n',
        "package.json": "{}"}

    def test_only_the_apps_own_names(self):
        with TempProject(self.CALLS) as root:
            names = dnsnames.collect(context.Context(root))
            with mock_dns.MockResolver(ZONE) as server:
                code, _out, _err = CommandTest.run_main(None, root, resolver=doh.Resolver(server.url()))
        self.assertEqual(names.hosts, ["app.example", "www.app.example"])
        self.assertEqual(names.mail, ["app.example"])
        self.assertEqual(names.origins["app.example"], "src/config.ts")
        asked = " ".join(name for name, _kind in server.questions)
        self.assertIn("app.example", asked, "positive control: the app's own name was asked")
        for other in ("data-provider", "other.example"):
            self.assertNotIn(other, asked)
        self.assertIn(code, (0, 1))

    def test_each_cause_alone(self):
        """Each way another company's host got in, on its own beside the app's frontend."""
        for rel in ("integrations/vendor.py", "tasks/sync.py", "jobs/nightly.py", "lib/pull.ts", "server/provider.js",
                    "native/android/app/src/main/assets/public/assets/index-Ab3dE9fG.js",
                    "native/ios/App/App/public/index.html", "web/assets/main.3f2a1b9c.js"):
            files = {rel: self.CALLS[rel], "src/config.ts": self.CALLS["src/config.ts"], "package.json": "{}"}
            with self.subTest(rel):
                with TempProject(files) as root:
                    names = dnsnames.collect(context.Context(root))
                self.assertEqual(names.hosts, ["app.example", "www.app.example"])
        # The same strings as the app's own source would be read: the positive control.
        source = {"src/site.ts": 'const a={origin:"https://feed.other.example"};\n', "package.json": "{}"}
        with TempProject(source) as root:
            self.assertIn("feed.other.example", dnsnames.collect(context.Context(root)).hosts)

    def test_built_and_hashed_names(self):
        """A build folder is output; a script named like a bundle is one only when its content is minified."""
        minified = lambda: "var a=1;" * 200  # noqa: E731
        source = lambda: "export const a = 1;\nexport const b = 2;\n"  # noqa: E731
        for rel in ("dist/assets/index.js", "app/build/static/js/main.js", "out/x.js", "web/.next/static/a.js",
                    "android/app/src/main/assets/public/index.html", "ios/App/App/public/assets/app.js"):
            with self.subTest(folder=rel):
                self.assertTrue(dnsnames.built(rel, source))
        for rel in ("public/vendor.min.js", "assets/index-Cq9VF0ta.js", "assets/index-B-x9_Fa1.js",
                    "static/js/main.3f2a1b9c.js", "static/js/812.4f5e6d7c.chunk.js", "a/entry.8f3c2a1b9d0e4f5a.mjs"):
            with self.subTest(bundle=rel):
                self.assertTrue(dnsnames.bundle_name(rel))
                self.assertTrue(dnsnames.built(rel, minified))
                self.assertFalse(dnsnames.built(rel, source), "named like a bundle, but not minified")
        for rel in ("src/main.js", "src/user-profile-card.js", "src/index.ts", "lib/distance.js",
                    "src/output/x.js", "scripts/build.js", "android/notes.js", "src/UserCard.js", "src/callbacks.js"):
            with self.subTest(source=rel):
                self.assertFalse(dnsnames.built(rel, minified))
        for rel in ("lib/auth-verify2FA.js", "src/date-toISO8601.js", "src/auth-callback2.js", "src/v2-12345678.js"):
            with self.subTest(named_like_a_bundle=rel):
                self.assertTrue(dnsnames.bundle_name(rel))
                self.assertFalse(dnsnames.built(rel, source))
        self.assertTrue(dnsnames.minified("x" * 1001))
        self.assertFalse(dnsnames.minified("x" * 1000 + "\n" + "y" * 1000))

    def test_found_in_review(self):
        """The review's cases: a site address in a module that sends requests, source files named like bundles, and
        a vendor's base address in JavaScript server code."""
        for files in ({"app.py": "import requests\nfrom flask import Flask\nSITE_URL = 'https://app.acme-widgets.example'\n"},
                      {"main.py": "import os, httpx\nFRONTEND_URL = os.getenv('FRONTEND_URL', "
                                  "'https://app.acme-widgets.example')\n"},
                      {"lib/auth-verify2FA.js": "export const SITE_URL = 'https://app.acme-widgets.example';\n",
                       "package.json": "{}"},
                      {"src/date-toISO8601.js": "export const SITE_URL = 'https://app.acme-widgets.example';\n",
                       "package.json": "{}"}):
            with self.subTest(list(files)[0]):
                with TempProject(files) as root:
                    self.assertIn("app.acme-widgets.example", dnsnames.collect(context.Context(root)).hosts)
        with TempProject({"server/provider.js": self.CALLS["server/provider.js"], "package.json": "{}"}) as root:
            found = dnsnames.collect(context.Context(root))
        self.assertEqual(found, dnsnames.Names([], [], {}), "neither a host nor a mail domain")

    def test_call_targets(self):
        """A site key every use of which feeds what the code calls is not the app's; used anywhere else (a redirect,
        a link) or never used, it is."""
        python = {
            "jobs/pull.py": "import requests\nBASE_URL = 'https://api.data-provider.example'\n"
                            "def pull(path):\n    url = f'{BASE_URL}/v1/{path}'\n    return requests.get(url).json()\n",
            "jobs/client.py": "import httpx\nAPP_URL = 'https://feed.other.example'\n"
                              "client = httpx.Client(base_url=APP_URL)\n",
            "jobs/scraper.py": "import requests\nclass Scraper:\n    BASE_URL = 'https://feed.third.example'\n"
                               "    def get(self, path):\n        return requests.get(self.BASE_URL + path)\n",
            "server/app.py": "import requests\nfrom flask import redirect\nSITE_URL = 'https://app.example'\n"
                             "def ping():\n    return requests.post(SITE_URL + '/api/revalidate')\n"
                             "def home():\n    return redirect(SITE_URL + '/home')\n",
            "package.json": "{}"}
        with TempProject(python) as root:
            found = dnsnames.collect(context.Context(root))
        self.assertEqual(found.hosts, ["app.example", "www.app.example"], "only the key also used in a redirect")
        helpers = {
            "jobs/feed.py": "import logging\nimport urllib.request\n"
                            "HEADERS_FEED = {'Origin': 'https://www.partner-site.example'}\n"
                            "logging.debug('asking with %s', HEADERS_FEED)\n"
                            "def fetch_url(url, tries=3):\n"
                            "    asked = urllib.request.Request(url, headers=HEADERS_FEED)\n"
                            "    return urllib.request.urlopen(asked).read()\n"
                            "def pull(n):\n"
                            "    BASE_URL = 'https://feed.other.example/catalog'\n"
                            "    for url in [f'{BASE_URL}?page={n}', f'{BASE_URL}?page={n}&sort=new']:\n"
                            "        fetch_url(url)\n",
            "jobs/ping.py": "import requests\nORIGIN = 'https://www.ping-target.example'\n"
                            "def ping(url):\n    return requests.get(url, headers={'Origin': ORIGIN})\n",
            "server/options.ts": 'const BASE_URL = "https://api.data-provider.example";\n'
                                'const options = { baseURL: BASE_URL, timeout: 5000 };\n'
                                'export const client = makeClient(options);\n',
            "src/config.ts": 'export const SITE_URL = "https://app.example";\n',
            "package.json": "{}"}
        with TempProject(helpers) as root:
            found = dnsnames.collect(context.Context(root))
        self.assertEqual(found.hosts, ["app.example", "www.app.example"],
                         "a function's own constant, a loop, a helper of the module, a header dict and a baseURL "
                         "option all name what is called")
        javascript = {
            "api/sync.ts": 'const BASE_URL = "https://api.data-provider.example";\n'
                           'const client = axios.create({ baseURL: BASE_URL });\n'
                           'const SITE_URL = "https://feed.other.example";\n'
                           'const next = new URL("/v2/items", SITE_URL);\n'
                           'export const run = () => got(next).json();\n',
            "functions/hook/index.ts": 'const BASE_URL = "https://feed.third.example";\n'
                                       'export default async () => ky.get(`${BASE_URL}/x`).json();\n',
            "server/links.ts": 'const SITE_URL = "https://app.example";\n'
                               'export const link = (id) => `${SITE_URL}/items/${id}`;\n'
                               'export const warm = () => fetch(SITE_URL + "/api/warm");\n',
            "src/client.ts": 'const SITE_URL = "https://web.example";\n'
                             'export const load = () => fetch(SITE_URL + "/api/items");\n',
            "package.json": "{}"}
        with TempProject(javascript) as root:
            found = dnsnames.collect(context.Context(root))
        self.assertEqual(sorted({doh.registrable(name) for name in found.hosts}), ["app.example", "web.example"],
                         "server code's call targets are not the app's; the frontend's own API stays its own")

    def test_mail_domains(self):
        """The app's own domains are mail domains whether or not the code sends from them: DMARC and SPF guard a domain
        from spoofing even when nothing sends from it, and apps often send through their provider's settings (an
        SMTP setting, not code). A host the app only calls never is; a sender address adds its domain."""
        files = {"src/config.ts": 'export const SITE_URL = "https://app.example";\n',
                 "jobs/pull.py": "import requests\nBASE_URL = 'https://api.data-provider.example/v1'\n"
                                 "def pull():\n    return requests.get(BASE_URL + '/items')\n",
                 "package.json": "{}"}
        with TempProject(files) as root:
            self.assertEqual(dnsnames.collect(context.Context(root)).mail, ["app.example"])
            with mock_dns.MockResolver(ZONE) as server:
                code, _out, _err = CommandTest.run_main(None, root, resolver=doh.Resolver(server.url()))
            files["src/mail.ts"] = 'export const MAIL_FROM = "App <notices@mail.app.example>";\n'
        asked = [name for name, _kind in server.questions]
        self.assertIn("_dmarc.app.example", asked, "the own domain is asked as a mail domain, with no sender")
        self.assertEqual([name for name in asked if "data-provider" in name], [])
        self.assertIn(code, (0, 1))
        with TempProject(files) as root:
            names = dnsnames.collect(context.Context(root), extra=["status.app.example"])
            given = dnsnames.collect(context.Context(root), extra=["status.app.example"],
                                     mail_extra=["status.app.example"])
        self.assertEqual(names.mail, ["app.example", "mail.app.example"])
        self.assertIn("status.app.example", names.hosts)
        self.assertEqual(given.mail, ["app.example", "mail.app.example", "status.app.example"])

    def test_where_site_addresses_come_from(self):
        """A page's canonical address, a sitemap, a CNAME file, netlify.toml and CORS and redirect allow lists name
        the app's own; each is noted where it was read."""
        files = {
            "public/index.html": '<!doctype html><html><head>\n<link href="https://site-one.example/" rel="canonical">\n'
                                 '<meta property="og:url" content="https://www.site-two.example/home">\n'
                                 '<link rel="stylesheet" href="https://fonts.vendor.example/a.css">\n'
                                 '<meta name="description" content="https://not-a-site.example">\n</head></html>\n',
            "public/sitemap.xml": '<?xml version="1.0"?><urlset><url><loc> https://site-three.example/a </loc></url>'
                                  '</urlset>\n',
            "docs/CNAME": "docs.site-four.example\n",
            "netlify.toml": '[build.environment]\n  SITE_URL = "https://site-five.example"\n',
            "server/main.py": 'import httpx\nfrom fastapi.middleware.cors import CORSMiddleware\n'
                              'BASE_URL = "https://api.called-vendor.example"\n'
                              'def pull():\n    return httpx.get(BASE_URL + "/x")\n'
                              'app.add_middleware(CORSMiddleware, allow_origins=["https://site-six.example", '
                              '"http://localhost:3000"])\n',
            "server/settings.py": 'CSRF_TRUSTED_ORIGINS = ["https://site-seven.example"]\n'
                                  'ALLOWED_HOSTS = ["site-eight.example", ".site-eight.example", "localhost", "*"]\n',
            "src/cors.ts": 'export const allowedOrigins = ["https://site-nine.example", "https://www.site-nine.example"];\n',
            ".env": "CORS_ORIGINS=https://site-ten.example,https://admin.site-ten.example\n",
            "package.json": "{}"}
        with TempProject(files) as root:
            names = dnsnames.collect(context.Context(root))
        own = sorted({doh.registrable(name) for name in names.hosts})
        self.assertEqual(own, ["site-%s.example" % n for n in sorted(
            ("one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"))])
        for name, where in (("site-one.example", "public/index.html"), ("site-two.example", "public/index.html"),
                            ("site-three.example", "public/sitemap.xml"), ("docs.site-four.example", "docs/CNAME"),
                            ("site-five.example", "netlify.toml"), ("site-six.example", "server/main.py"),
                            ("site-seven.example", "server/settings.py"), ("site-eight.example", "server/settings.py"),
                            ("www.site-nine.example", "src/cors.ts"), ("admin.site-ten.example", ".env")):
            with self.subTest(name):
                self.assertIn(name, names.hosts)
                self.assertEqual(names.origins[name], where)
        for left_out in ("vendor.example", "not-a-site", "called-vendor", "localhost"):
            self.assertNotIn(left_out, " ".join(names.hosts + names.mail))

    def test_keys(self):
        for key in ("allow_origins", "CORS_ALLOWED_ORIGINS", "allowedOrigins", "CSRF_TRUSTED_ORIGINS", "ALLOWED_HOSTS",
                    "cors_origins", "additional_redirect_urls", "uri_allow_list", "NEXT_PUBLIC_ALLOWED_ORIGINS",
                    "trustedOrigins", "ALLOWED_REDIRECT_URLS"):
            self.assertTrue(dnsnames.is_allow_list(key), key)
        for key in ("origins", "allow", "STRIPE_ALLOWED_ORIGINS", "allow_list", "hosts", None, "allowed_headers"):
            self.assertFalse(dnsnames.is_allow_list(key), key)


class CommandTest(unittest.TestCase):
    def run_main(self, root, *extra, resolver=None):
        out, err = io.StringIO(), io.StringIO()
        code = dnslookup.main(["--root", root] + list(extra), stdout=out, stderr=err, resolver=resolver)
        return code, out.getvalue(), err.getvalue()

    def test_dry_run_sends_nothing(self):
        with project() as root, mock_dns.MockResolver(ZONE) as server:
            code, out, _err = self.run_main(root, "--dry-run", resolver=doh.Resolver(server.url()))
        self.assertEqual(code, 0)
        self.assertEqual(server.questions, [])
        self.assertIn("to 127.0.0.1 (at most 120 questions)", out)
        self.assertRegex(out, r"app\.acme-insights\.example +host +from lib/site\.ts")
        self.assertRegex(out, r"acme-insights\.example +host and mail +from")
        self.assertTrue(out.endswith("Nothing was sent.\n"))

    def test_answers_pipe_into_the_snapshot(self):
        work = tempfile.mkdtemp()
        try:
            with project() as root, mock_dns.MockResolver(ZONE) as server:
                code, out, err = self.run_main(root, resolver=doh.Resolver(server.url("google")))
            self.assertEqual(code, 0, err)
            lines = out.splitlines()
            self.assertEqual(len(lines), len(server.questions))
            self.assertEqual(json.loads(lines[0])["Question"], [{"name": "acme-billing.example.", "type": 16}])
            self.assertIn("Asked 127.0.0.1 %d questions and printed %d answers." % (len(lines), len(lines)), err)
            source = os.path.join(work, "answers.jsonl")
            with open(source, "w", encoding="utf-8") as handle:
                handle.write(out)
            with contextlib.redirect_stdout(io.StringIO()) as said:
                self.assertEqual(snapshot.main(["--out", work, "dns", "answers", "--input", source]), 0)
            self.assertIn("dns answers: kept %d rows" % len(lines), said.getvalue())
            stored = jsonio.load(os.path.join(work, "dns.json"))
            self.assertEqual((stored["provider"], stored["operations"]), ("dns", ["answers"]))
            first = stored["items"]["answers"][0]
            self.assertEqual(first, {"name": "acme-billing.example", "type": "TXT", "status": 3, "answer": []})
            table = doh.Table(stored["items"]["answers"])
            self.assertEqual(table.found("_spf.mailer.example", "TXT"), ["v=spf1 ip4:198.51.100.0/24 -all"])
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_nothing_to_ask_and_bad_names(self):
        with TempProject({"package.json": "{}"}) as root:
            code, _out, err = self.run_main(root, resolver=doh.Resolver("http://127.0.0.1:9/dns-query"))
            self.assertEqual(code, 2)
            self.assertIn("give one with --name", err)
            code, _out, err = self.run_main(root, "--name", "localhost", "--name", "192.0.2.4")
            self.assertEqual((code, err), (2, "Not a public hostname: localhost, 192.0.2.4\n"))

    def test_a_resolver_that_fails(self):
        with project() as root:
            code, out, err = self.run_main(root, resolver=doh.Resolver("http://127.0.0.1:9/dns-query", timeout=2))
        self.assertEqual((code, out), (1, ""))
        self.assertIn("Stopped early: 127.0.0.1 could not be reached", err)
        with project() as root, mock_dns.MockResolver(ZONE) as server:
            code, out, err = self.run_main(root, resolver=doh.Resolver(server.url().replace("dns-query", "x")))
        self.assertEqual((code, out), (1, ""))
        self.assertIn("Stopped early: 3 questions got no answer", err)
        self.assertEqual(len(server.questions), 3)

    def test_at_most_120_questions(self):
        names = ["--name=h%d.acme-insights.example" % number for number in range(70)]
        with project() as root, mock_dns.MockResolver(ZONE) as server:
            code, out, err = self.run_main(root, *names, resolver=doh.Resolver(server.url()))
        self.assertEqual(code, 1)
        self.assertEqual(len(server.questions), 120)
        self.assertIn("the limit of 120 questions was reached", err)

    def test_a_target_that_is_not_a_name_ends_the_reading(self):
        """An SPF include of an address (include:192.0.2.10), a common mistake, is never asked and the run ends."""
        zone = {"acme-shop.example": {"TXT": ["v=spf1 include:192.0.2.10 -all"]}}
        done = {}
        with TempProject({"package.json": "{}"}) as root, mock_dns.MockResolver(zone) as server:
            thread = threading.Thread(target=lambda: done.setdefault("got", self.run_main(
                root, "--name", "acme-shop.example", resolver=doh.Resolver(server.url()))), daemon=True)
            thread.start()
            thread.join(10)
            self.assertFalse(thread.is_alive(), "dnslookup.py did not end")
        code, out, _err = done["got"]
        self.assertEqual(code, 0)
        self.assertNotIn(("192.0.2.10", "TXT"), server.questions)
        rows = [doh.answer(json.loads(line)) for line in out.splitlines()]
        walk = doh.spf_walk("acme-shop.example", lambda name: doh.Table(rows).get(name, "TXT"))
        self.assertEqual(walk.invalid, ["include:192.0.2.10"])
        verdict = mail_001.judge(doh.Table(rows), "acme-shop.example")
        self.assertIn("SPF's include:192.0.2.10 is not a domain name, a syntax error, so checks end in an error "
                      "(permerror)", verdict.problems)

    def test_the_documented_resolvers(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            dnslookup.main(["--root", ".", "--resolver", "quad9"])


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def snap(self, text):
        source = os.path.join(self.work, "in.jsonl")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write(text)
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = snapshot.main(["--out", self.work, "dns", "answers", "--input", source, "--date",
                                  "2026-12-07T09:00:00Z"])
        return code, err.getvalue()

    def test_either_resolver_gives_the_same_snapshot(self):
        stored = []
        for shape in ("cloudflare", "google"):
            lines = [json.dumps(mock_dns.shaped(ZONE, name, kind, shape)) for name, kind in (
                ("acme-insights.example", "TXT"), ("www.acme-insights.example", "A"), ("gone.example", "A"))]
            self.assertEqual(self.snap("\n".join(lines) + "\n"), (0, ""))
            stored.append(jsonio.load(os.path.join(self.work, "dns.json"))["items"])
        self.assertEqual(stored[0], stored[1])
        self.assertNotIn("TTL", json.dumps(stored[0]))
        self.assertNotIn("Comment", json.dumps(stored[1]))
        self.assertEqual(len(stored[1]["answers"]), 3, "a second run replaces the first")

    def test_one_document_is_read_too(self):
        one = json.dumps(mock_dns.shaped(ZONE, "acme-insights.example", "TXT", "google"), indent=2)
        self.assertEqual(self.snap(one), (0, ""))
        self.assertEqual(self.snap("[%s]" % one), (0, ""))

    def test_what_is_refused(self):
        good = json.dumps(mock_dns.shaped(ZONE, "acme-insights.example", "TXT", "cloudflare"))
        code, err = self.snap(good + "\nnot json\n")
        self.assertEqual(code, 2)
        self.assertIn("Line 2 is not JSON", err)
        code, err = self.snap(good + '\n{"Status": 0}\n')
        self.assertEqual(code, 2)
        self.assertIn("A line is not a DNS answer: the answer does not say what was asked", err)
        code, err = self.snap("")
        self.assertEqual(code, 2)
        self.assertFalse(os.path.exists(os.path.join(self.work, "dns.json")))
        for odd in ("\u00b2", "TYPE\u0663", 16.0):
            with self.subTest(odd):
                code, err = self.snap(json.dumps({"Status": 0, "Question": [{"name": "a.example", "type": odd}]}))
                self.assertEqual(code, 2)
                self.assertIn("A line is not a DNS answer: a record type is missing", err)


if __name__ == "__main__":
    unittest.main()
