import unittest

import _path  # noqa: F401
from checks import sec_004
from fixtures import TempProject, demo_app, run_check, where

SCRIPT = "scripts/backfill-plans.ts"
AUTH = "services/billing/app/auth.py"


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(sec_004, demo_app("vulnerable"))
        self.assertEqual(where(result), [(SCRIPT, 6), (AUTH, 12)])
        by_path = {f["files"][0]["path"]: f for f in result["findings"]}
        self.assertEqual(by_path[SCRIPT]["actually"], "scripts/backfill-plans.ts puts the secret SERVICE_KEY in a URL "
                                                       "query string.")
        self.assertEqual(by_path[AUTH]["headline"], "Secrets are written to your logs")

    def test_fixed_app(self):
        self.assertEqual(run_check(sec_004, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(sec_004, root)

    def test_secrets_in_urls(self):
        cases = ('fetch(`https://api.example/v1?api_key=${process.env.API_KEY}`);\n',
                 'fetch("https://api.example/v1?client_secret=" + clientSecret);\n',
                 'fetch(`https://api.example/v1?token=${process.env.SERVICE_TOKEN}`);\n')
        for source in cases:
            with self.subTest(source):
                self.assertEqual(where(self.check({"a.ts": source})), [("a.ts", 1)])
        python = ("import requests\nrequests.get(URL, params={'api_key': os.environ['PARTNER_API_KEY']})\n"
                  "requests.get(f'https://api.example/v1?access_token={access_token}')\n")
        self.assertEqual(where(self.check({"a.py": python})), [("a.py", 2), ("a.py", 3)])

    def test_query_parameters_built_apart(self):
        python = ("import os, urllib.parse, requests\n"
                  "API_KEY = os.environ['DATA_API_KEY']\n"
                  "def records():\n"
                  "    query = urllib.parse.urlencode({\n"
                  "        'key': API_KEY,\n"
                  "        'format': 'json',\n"
                  "    })\n"
                  "    return fetch(f'{BASE}/v1/records?{query}')\n"
                  "def items():\n"
                  "    params = {'format': 'csv'}\n"
                  "    params['key'] = API_KEY\n"
                  "    return session.get(URL, params=params)\n"
                  "def archive():\n"
                  "    p = dict(api_key=API_KEY)\n"
                  "    return requests.get(URL + '?' + urllib.parse.urlencode(p))\n")
        self.assertEqual(where(self.check({"a.py": python})), [("a.py", 5), ("a.py", 11), ("a.py", 14)])
        js = ('const res = await axios.get(url, { params: { api_key: process.env.DATA_API_KEY } });\n'
              'const q = new URLSearchParams({ apiKey: process.env.PARTNER_API_KEY, page: "1" });\n'
              'u.searchParams.set("access_token", process.env.SERVICE_TOKEN);\n'
              'fetch(`${base}?${q}`);\n')
        self.assertEqual(where(self.check({"a.ts": js})), [("a.ts", 1), ("a.ts", 2), ("a.ts", 3)])

    def test_secrets_in_request_bodies_pass(self):
        python = ("import os, requests, urllib.parse\n"
                  "SECRET = os.environ['CLIENT_SECRET']\n"
                  "requests.post(TOKEN_URL, data={'client_secret': SECRET})\n"
                  "requests.post(TOKEN_URL, data=urllib.parse.urlencode({'client_secret': SECRET}))\n"
                  "form = urllib.parse.urlencode({'client_secret': SECRET})\n"
                  "requests.post(TOKEN_URL, data=form)\n"
                  "requests.get(URL, params={'page': 2})\n")
        self.assertEqual(self.check({"a.py": python})["outcome"], "passed")
        cases = ('await fetch(TOKEN_URL, { method: "POST", body: new URLSearchParams({ client_secret: '
                 'process.env.CLIENT_SECRET }) });\n',
                 'const form = new URLSearchParams({ client_secret: process.env.CLIENT_SECRET });\n'
                 'await fetch(TOKEN_URL, { method: "POST", body: form });\n',
                 'const body = new URLSearchParams({ client_secret: clientSecret });\n'
                 'await fetch(TOKEN_URL, { method: "POST", body });\n',
                 'axios.get(url, { params: { page: 2, key: process.env.NEXT_PUBLIC_MAPS_KEY } });\n',
                 'router.push({ query: { params: { token: sessionToken } } });\n')
        for source in cases:
            with self.subTest(source):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "passed")

    def test_more_query_shapes(self):
        """Found in review: ky and got `searchParams`, ofetch `query`, a URLSearchParams filled by append before
        it goes into the address, an httpx client's params, a session's params, the dict requests.get takes
        second, a module-level dict, and str.format."""
        js = ('const r = await ky.get(url, { searchParams: { api_key: process.env.DATA_API_KEY } });\n'
              'const d = await $fetch("/x", { query: { apiKey: process.env.PARTNER_API_KEY } });\n'
              'const q = new URLSearchParams();\n'
              'q.append("api_key", process.env.DATA_API_KEY);\n'
              'fetch(`${base}?${q}`);\n'
              'u.search = new URLSearchParams({ access_token: process.env.SERVICE_TOKEN }).toString();\n')
        self.assertEqual(where(self.check({"a.ts": js})), [("a.ts", 1), ("a.ts", 2), ("a.ts", 4), ("a.ts", 6)])
        python = ("import os, httpx, requests, urllib.parse\n"
                  "DATA_API_KEY = os.environ['DATA_API_KEY']\n"
                  "PARAMS = {'key': DATA_API_KEY}\n"
                  "def a():\n"
                  "    return requests.get(URL, PARAMS)\n"
                  "client = httpx.Client(params={'api_key': DATA_API_KEY})\n"
                  "s = requests.Session()\n"
                  "s.params.update({'key': DATA_API_KEY})\n"
                  "url = '{}?{}'.format(BASE, urllib.parse.urlencode({'key': DATA_API_KEY}))\n")
        self.assertEqual(where(self.check({"a.py": python})), [("a.py", 3), ("a.py", 6), ("a.py", 8), ("a.py", 9)])

    def test_bodies_and_reused_names_pass(self):
        """Found in review: axios posts a URLSearchParams as a form body, got's `form`, String(form) as a body,
        a JSON-RPC `params` inside JSON.stringify, and a name that held a secret body before it held a page."""
        cases = ('const params = new URLSearchParams({ client_secret: process.env.CLIENT_SECRET });\n'
                 'await axios.post(TOKEN_URL, params);\n',
                 'await got.post(url, { form: new URLSearchParams({ client_secret: process.env.CLIENT_SECRET }) });\n',
                 'const form = new URLSearchParams({ client_secret: clientSecret });\n'
                 'await fetch(TOKEN_URL, { method: "POST", body: String(form) });\n',
                 'await fetch(RPC, { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", '
                 'params: { apiKey: process.env.RPC_API_KEY } }) });\n')
        for source in cases:
            with self.subTest(source):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "passed")
        python = ("import os, requests\nCLIENT_SECRET = os.environ['CLIENT_SECRET']\ndef token():\n"
                  "    params = {'client_secret': CLIENT_SECRET}\n    requests.post(TOKEN, data=params)\n"
                  "    params = {'page': 1}\n    return requests.get(LIST, params=params)\n")
        self.assertEqual(self.check({"a.py": python})["outcome"], "passed")

    def test_links_and_public_keys_pass(self):
        cases = ('const link = `https://app.example/verify?token=${token}`;\n',
                 'const map = `https://maps.example/js?key=${process.env.NEXT_PUBLIC_MAPS_KEY}`;\n',
                 'fetch(`https://api.example/v1?page=${page}`);\n')
        for source in cases:
            with self.subTest(source):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "passed")

    def test_secrets_in_logs(self):
        cases = ("console.log(process.env.STRIPE_SECRET_KEY);\n",
                 'console.log("auth", req.headers.get("authorization"));\n',
                 "logger.info({ headers: req.headers });\n",
                 "console.log(process.env);\n",
                 "console.log(`refresh ${refreshToken}`);\n")
        for source in cases:
            with self.subTest(source):
                self.assertEqual(where(self.check({"a.ts": source})), [("a.ts", 1)])
        python = ("logger.info('token %s', token)\nprint(f'password={password}')\n"
                  "logging.debug(request.headers)\nlog.warning('key %s', os.getenv('SECRET_KEY'))\n")
        self.assertEqual(where(self.check({"a.py": python})), [("a.py", 1), ("a.py", 2), ("a.py", 3), ("a.py", 4)])

    def test_harmless_logs_pass(self):
        cases = ("console.log(token.length);\n", "console.log(tokenCount);\n",
                 'console.log("token refreshed");\n', "console.log(user.id);\n")
        for source in cases:
            with self.subTest(source):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "passed")
        self.assertEqual(self.check({"a.py": "logger.info('checked %d tokens', len(tokens))\n"})["outcome"], "passed")

    def test_booleans_masks_public_keys_and_responses_pass(self):
        cases = ('console.log("set:", !!process.env.STRIPE_SECRET_KEY);\n',
                 'console.log("has token", Boolean(accessToken));\n',
                 'logger.info("using key", mask(apiKey));\n',
                 "const s = `https://maps.example/api/js?key=${process.env.NEXT_PUBLIC_GOOGLE_MAPS_API_KEY}`;\n",
                 "const t = `https://api.mapbox.example/v1?access_token=${process.env.NEXT_PUBLIC_MAPBOX_TOKEN}`;\n",
                 'const res = await fetch(url);\nconsole.log("upstream", res.headers);\n')
        for source in cases:
            with self.subTest(source):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "passed")
        kept = 'console.log("headers", JSON.stringify(req.headers));\n'
        self.assertEqual(where(self.check({"a.ts": kept})), [("a.ts", 1)])

    def test_python_response_headers_are_not_the_requests(self):
        source = ("import logging\nlogger = logging.getLogger(__name__)\n\n\ndef call(request, session, client):\n"
                  "    resp = client.get('https://api.example/x')\n"
                  "    logger.debug('upstream answered %s', resp.headers)\n"
                  "    logger.debug('upstream answered %s', response.headers)\n"
                  "    logger.info('incoming %s', request.headers)\n"
                  "    logger.info('outgoing %s', session.headers)\n")
        self.assertEqual(where(self.check({"api/x.py": source})), [("api/x.py", 9), ("api/x.py", 10)])

    def test_secret_names(self):
        self.assertEqual([n for n in ("accessToken", "password", "STRIPE_SECRET_KEY", "SERVICE_KEY", "apiKey",
                                      "tokenCount", "cacheKey", "passwordLength") if sec_004.secret_name(n)],
                         ["accessToken", "password", "STRIPE_SECRET_KEY", "SERVICE_KEY", "apiKey"])


if __name__ == "__main__":
    unittest.main()
