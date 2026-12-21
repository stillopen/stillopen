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

    def test_two_secrets_in_one_address_are_one_finding(self):
        source = ("const url = `https://graph.example/oauth?client_secret=${clientSecret}"
                  "&access_token=${shortToken}`;\nfetch(url);\n")
        result = self.check({"a.ts": source})
        self.assertEqual(where(result), [("a.ts", 1)])
        self.assertEqual(result["findings"][0]["actually"],
                         "a.ts puts the secrets clientSecret and shortToken in a URL query string.")
        python = "requests.get(f'https://api.example/v1?client_secret={client_secret}&access_token={access_token}')\n"
        result = self.check({"a.py": python})
        self.assertEqual(where(result), [("a.py", 1)])
        self.assertEqual(len({f["id"] for f in result["findings"]}), 1)

    def test_a_const_holding_a_public_variable(self):
        public = {
            "next": "const apiKey = process.env.NEXT_PUBLIC_MAPS_API_KEY\n",
            "vite with a fallback": "const apiKey = import.meta.env.VITE_MAPS_API_KEY ?? '';\n",
        }
        for name, declared in public.items():
            with self.subTest(name):
                source = declared + "fetch(`https://maps.example/v1/geocode?lat=1&apiKey=${apiKey}`);\n"
                self.assertEqual(self.check({"a.ts": source})["outcome"], "passed")
        secret = {
            "a server variable": "const apiKey = process.env.MAPS_API_KEY;\n",
            "bound again": "let apiKey = process.env.NEXT_PUBLIC_MAPS_API_KEY;\napiKey = getKey();\n",
            "another fallback": "const apiKey = process.env.NEXT_PUBLIC_MAPS_API_KEY || process.env.MAPS_API_KEY;\n",
        }
        for name, declared in secret.items():
            with self.subTest(name):
                source = declared + "fetch(`https://maps.example/v1/geocode?lat=1&apiKey=${apiKey}`);\n"
                self.assertEqual(len(self.check({"a.ts": source})["findings"]), 1)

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

    def test_a_secret_given_to_a_python_helper(self):
        """The helper puts its argument in the address; the secret is written where the helper is called."""
        head = "from urllib.parse import urlencode\nimport requests\nBASE = 'https://social.example'\n\n\n"
        call = "\n\ndef me(http, access_token):\n    return _fetch(http, 'me', fields='id', access_token=access_token)\n"
        cases = {
            "keyword arguments": ("def _fetch(http, path, **query):\n"
                                  "    return http(f'{BASE}/{path}?{urlencode(query)}')\n", call, 11, 7),
            "added to first": ("def _fetch(http, path, **query):\n"
                               "    merged = {'v': '2', **{k: v for k, v in query.items() if v is not None}}\n"
                               "    return http(BASE + path + '?' + urlencode(merged))\n", call, 12, 8),
            "through another helper": ("def _send(http, url, query=None):\n    return http.get(url, params=query or {})\n\n\n"
                                       "def _fetch(http, path, **query):\n    return _send(http, BASE + path, query)\n",
                                       call, 15, 11),
            "a dict by position": ("def _fetch(http, path, query):\n    return http.get(BASE + path, params=query)\n",
                                   "\n\ndef me(http, access_token):\n"
                                   "    return _fetch(http, 'me', {'fields': 'id', 'access_token': access_token})\n", 11, 7),
            "a method, a stored token": ("class Client:\n    def _fetch(self, path, query):\n"
                                         "        return requests.get(BASE + path, query)\n",
                                         "\n    def me(self, account):\n"
                                         "        return self._fetch('me', {'access_token': account['access_token']})\n",
                                         11, 8),
        }
        for name, (helper, user, line, put) in cases.items():
            with self.subTest(name):
                result = self.check({"app/social.py": head + helper + user})
                self.assertEqual(where(result), [("app/social.py", line)])
                steps = [(s["kind"], s["location"]["line"]) for s in result["findings"][0]["trace"] if s["location"]]
                self.assertEqual(steps, [("flaw", line), ("flaw", put)])
        result = self.check({"app/http.py": head + cases["keyword arguments"][0],
                             "app/me.py": "from app.http import _fetch\n" + call})
        self.assertEqual(where(result), [("app/me.py", 5)])
        self.assertEqual(result["findings"][0]["actually"],
                         "app/me.py gives the secret access_token to _fetch, which puts what it is given in a URL query "
                         "string.")

    def test_python_helpers_that_keep_it_out_of_the_address(self):
        head = "from urllib.parse import urlencode\nimport json\nBASE = 'https://social.example'\n\n\n"
        call = "\n\ndef me(http, access_token):\n    return _fetch(http, %s'me', access_token=access_token)\n"
        cases = {
            "a body": ("def _fetch(http, path, **query):\n    return http.post(BASE + path, data=query)\n", call % ""),
            "a JSON body": ("def _fetch(http, path, **query):\n"
                            "    return http.post(BASE + path, content=json.dumps(query))\n", call % ""),
            "a header": ("def _fetch(http, path, **query):\n    token = query.pop('access_token')\n"
                         "    return http.get(BASE + path, params=query, headers={'Authorization': 'Bearer ' + token})\n",
                         call % ""),
            "a parameter of its own": ("def _fetch(http, path, access_token, **query):\n"
                                       "    return http.get(BASE + path, params=query, headers={'X-Key': access_token})\n",
                                       call % ""),
            "filtered by name": ("def _fetch(http, path, **query):\n"
                                 "    kept = {k: v for k, v in query.items() if k != 'access_token'}\n"
                                 "    return http.get(BASE + path, params=kept)\n", call % ""),
            "a POST of a helper that does both": (
                "def _fetch(http, method, path, **query):\n    if method == 'GET':\n"
                "        return http.get(BASE + path, params=query)\n    return http.post(BASE + path, data=query)\n",
                call % "'POST', "),
            "a value that is no secret": ("def _fetch(http, path, **query):\n    return http.get(BASE + path, params=query)\n",
                                          "\n\ndef me(http, cursor):\n    return _fetch(http, 'me', after=cursor)\n"),
        }
        for name, (helper, user) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({"app/social.py": head + helper + user})["outcome"], "passed")
        both = cases["a POST of a helper that does both"][0]
        self.assertEqual(where(self.check({"app/social.py": head + both + call % "'GET', "})), [("app/social.py", 13)])

    def test_a_secret_given_to_a_javascript_helper(self):
        call = "export const me = (accessToken) => %s;\n"
        in_object = call % 'get("/me", { fields: "id", access_token: accessToken })'
        cases = {
            "an arrow": ("const get = (path, params) => fetch(`${BASE}${path}?${new URLSearchParams(params)}`);\n",
                         in_object),
            "types and defaults": ("async function get<T>(path: string, params: Record<string, string> = {}): Promise<T> {\n"
                                   "  const query = new URLSearchParams({ v: '2', ...params });\n"
                                   "  return (await fetch(`${BASE}${path}?${query}`)).json();\n}\n",
                                   call % 'get<Me>("/me", { fields: "id", access_token: accessToken })'),
            "set one by one": ("async function get(path, params) {\n  const url = new URL(BASE + path);\n"
                               "  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);\n"
                               "  return fetch(url);\n}\n", in_object),
            "a client's params": ("function get(path, params) {\n  return axios.get(BASE + path, { params });\n}\n",
                                  in_object),
            "a member of an options object": (
                "async function get({ path, params }) {\n  return axios.get(BASE + path, { params: params ?? {} });\n}\n",
                call % 'get({ path: "/me", params: { access_token: accessToken } })'),
            "through another helper": (
                "const send = (url, query) => fetch(`${url}?${new URLSearchParams(query)}`);\n"
                "const get = (path, params) => send(BASE + path, { ...params, v: 2 });\n", in_object),
        }
        for name, (helper, user) in cases.items():
            with self.subTest(name):
                source = helper + user
                self.assertEqual(where(self.check({"lib/social.ts": source})), [("lib/social.ts", source.count("\n"))])
        result = self.check({"lib/http.ts": "export " + cases["an arrow"][0],
                             "lib/me.ts": 'import { get } from "./http";\n' + in_object})
        self.assertEqual(where(result), [("lib/me.ts", 2)])

    def test_javascript_helpers_that_keep_it_out_of_the_address(self):
        user = 'export const me = (accessToken) => get("/me", { access_token: accessToken }%s);\n'
        cases = {
            "a body": ("const get = (path, params) => fetch(BASE + path, { method: 'POST', "
                       "body: new URLSearchParams(params) });\n", user % ""),
            "a JSON body": ("const get = (path, params) => fetch(BASE + path, { method: 'POST', "
                            "body: JSON.stringify(params) });\n", user % ""),
            "a header": ("const get = (path, params) => {\n  const { access_token, ...query } = params;\n"
                         "  return fetch(`${BASE}${path}?${new URLSearchParams(query)}`, "
                         "{ headers: { Authorization: `Bearer ${access_token}` } });\n};\n", user % ""),
            "a POST of a helper that does both": (
                "const get = (path, params, method = 'GET') => method === 'GET'\n"
                "  ? fetch(`${BASE}${path}?${new URLSearchParams(params)}`)\n"
                "  : fetch(BASE + path, { method, body: JSON.stringify(params) });\n", user % ", 'POST'"),
            "another module's get": ("import { get } from 'some-client';\n", user % ""),
        }
        for name, (helper, source) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({"lib/social.ts": helper + source})["outcome"], "passed")
        both = cases["a POST of a helper that does both"][0]
        self.assertEqual(where(self.check({"lib/social.ts": both + user % ""})), [("lib/social.ts", 4)],
                         "its default method uses the address")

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

    def test_cursors_and_checkout_ids_are_no_secrets(self):
        """Reported: nextPageToken (a pagination cursor) and Shopify's checkoutToken logged as secrets."""
        names = ("nextPageToken", "pageToken", "NextToken", "next_page_token", "continuationToken", "checkoutToken",
                 "accessToken", "pageAccessToken", "checkoutSecret", "nextPassword", "refreshToken")
        self.assertEqual([n for n in names if sec_004.secret_name(n)],
                         ["accessToken", "pageAccessToken", "checkoutSecret", "nextPassword", "refreshToken"])
        cursor = "export async function page(nextPageToken: string, count: number) {\n" \
                 "  console.log({ count, nextPageToken });\n}\n"
        pixel = "export async function POST(req: Request) {\n  const { clickId, checkoutToken } = await req.json();\n" \
                "  console.info(\"pixel event\", { clickId, checkoutToken });\n}\n"
        for name, source in (("cursor", cursor), ("checkout", pixel)):
            with self.subTest(name):
                self.assertEqual(self.check({"a.ts": source})["outcome"], "passed")
        self.assertEqual(self.check({"a.py": "print('next page', next_page_token)\n"})["outcome"], "passed")
        self.assertEqual(where(self.check({"a.ts": "console.log({ count, pageAccessToken });\n"})), [("a.ts", 1)])

    def test_logs_written_only_outside_production(self):
        """Reported: a reset link with its token logged under if (process.env.NODE_ENV === "development")."""
        log = 'console.info("Password reset URL:", `${APP}/reset/${token}`);'
        passing = {
            "development": 'if (process.env.NODE_ENV === "development") {\n  %s\n}\n' % log,
            "not production": 'if (process.env.NODE_ENV !== "production") %s\n' % log,
            "a flag": "if (isDev) {\n  %s\n}\n" % log,
            "after a guard": 'if (process.env.NODE_ENV === "production") return;\n%s\n' % log,
        }
        for name, body in passing.items():
            with self.subTest(name):
                source = "export async function POST() {\n  const token = randomToken();\n%s}\n" % body
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")
        failing = {
            "production": 'if (process.env.NODE_ENV === "production") {\n  %s\n}\n' % log,
            "a request's flag": "if (req.query.debug) {\n  %s\n}\n" % log,
            "after the if": 'if (process.env.NODE_ENV === "development") {\n  notify();\n}\n%s\n' % log,
            "another condition": "if (verbose) {\n  %s\n}\n" % log,
        }
        for name, body in failing.items():
            with self.subTest(name):
                source = "export async function POST() {\n  const token = randomToken();\n%s}\n" % body
                self.assertEqual(self.check({"route.ts": source})["outcome"], "failed")
        python = "def reset(token):\n    if settings.DEBUG:\n        print('reset link', token)\n"
        self.assertEqual(self.check({"a.py": python})["outcome"], "passed")
        python = ("def reset(token):\n    if settings.ENVIRONMENT == 'production':\n"
                  "        print('reset link', token)\n")
        self.assertEqual(where(self.check({"a.py": python})), [("a.py", 3)])

    def test_failed_response_bodies(self):
        """Reported: const newToken = await response.json(), logged only under if (!response.ok), where it holds
        the error the server answered with."""
        body = ("export async function refresh(url: string) {\n"
                "  const response = await fetch(url, { method: \"POST\" });\n"
                "  const newToken = await response.json();\n%s\n  return newToken;\n}\n")
        cases = {
            "not ok": ('  if (!response.ok) {\n    console.error("refresh failed", newToken);\n'
                       '    throw new Error("failed");\n  }', "passed"),
            "not ok, and more": ('  if (!response.ok && attempt > 2) console.error("refresh failed", newToken);',
                                 "passed"),
            "ok": ('  if (response.ok) console.log("refreshed", newToken);', "failed"),
            "no test": ('  console.log("refreshed", newToken);', "failed"),
            "another response": ('  if (!other.ok) console.error("refresh failed", newToken);', "failed"),
            "or": ('  if (!response.ok || retry) console.error("refresh failed", newToken);', "failed"),
            "the else": ('  if (!response.ok) {\n    throw new Error("failed");\n  } else {\n'
                         '    console.log("refreshed", newToken);\n  }', "failed"),
        }
        for name, (test, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({"oauth.ts": body % test})["outcome"], expected)
        other = body.replace("await response.json()", "await getToken(response)") % (
            '  if (!response.ok) console.error("refresh failed", newToken);')
        self.assertEqual(self.check({"oauth.ts": other})["outcome"], "failed")

    def test_names_bound_to_a_literal(self):
        """Reported: const ADMIN_PASSWORD = "password" in a seed script, then logged."""
        log = "  console.log(`Admin password: ${ADMIN_PASSWORD}`);\n"
        seed = 'const ADMIN_PASSWORD = "password";\nexport async function seed() {\n%s}\n'
        self.assertEqual(self.check({"seed.ts": seed % (
            "  await create({ password: hashSync(ADMIN_PASSWORD) });\n" + log)})["outcome"], "passed")
        failing = {
            "a let": seed.replace("const ADMIN", "let ADMIN") % log,
            "assigned again": seed % ("  ADMIN_PASSWORD = await vault.read();\n" + log),
            "a parameter": seed.replace("seed()", "seed(ADMIN_PASSWORD: string)") % log,
            "an arrow's parameter": seed % "  run((ADMIN_PASSWORD) => console.log(ADMIN_PASSWORD));\n",
            "destructured": seed % ("  const { ADMIN_PASSWORD } = await load();\n" + log),
            "a caught error": seed % ("  try { await run(); } catch (ADMIN_PASSWORD) {\n  " + log + "  }\n"),
            "imported": "import { ADMIN_PASSWORD } from \"./config\";\n" + seed % log,
            "a template": seed.replace('"password"', "`${prefix}-password`") % log,
            "from the env": seed.replace('"password"', "process.env.ADMIN_PASSWORD") % log,
            "in another block": 'function a() {\n  const ADMIN_PASSWORD = "password";\n}\n'
                                "export async function seed() {\n%s}\n" % log,
        }
        for name, source in failing.items():
            with self.subTest(name):
                self.assertEqual(self.check({"seed.ts": source})["outcome"], "failed")
        python = "ADMIN_PASSWORD = 'password'\n\n\ndef seed():\n    print(f'Admin password: {ADMIN_PASSWORD}')\n"
        self.assertEqual(self.check({"seed.py": python})["outcome"], "passed")
        rebound = python + "\n\ndef other(ADMIN_PASSWORD):\n    print(ADMIN_PASSWORD)\n"
        self.assertEqual(where(self.check({"seed.py": rebound})), [("seed.py", 5), ("seed.py", 9)])
        from_env = python.replace("'password'", "os.environ['ADMIN_PASSWORD']")
        self.assertEqual(where(self.check({"seed.py": from_env})), [("seed.py", 5)])


if __name__ == "__main__":
    unittest.main()
