import unittest

import _path  # noqa: F401
from checks import auth_003
from fixtures import TempProject, demo_app, line_text, run_check, steps, where

CALLBACK = "app/auth/callback/route.ts"
BS = chr(92)
HEAD = ('export async function GET(request: Request) {\n  const { searchParams, origin } = new URL(request.url);\n'
        '  const next = searchParams.get("next") ?? "/dashboard";\n')


def route(body):
    return HEAD + body + "}\n"


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(auth_003, demo_app("vulnerable"))
        self.assertEqual(where(result), [(CALLBACK, 15)])
        self.assertIn("NextResponse.redirect(new URL(next, origin))", line_text(demo_app("vulnerable"), CALLBACK, 15))
        found = result["findings"][0]
        self.assertEqual(steps(found), [("flaw", CALLBACK, 15), ("impact", None, None)])
        self.assertEqual(found["trace"][0]["text"], "Only a leading / is checked, and //evil.example passes")

    def test_fixed_app(self):
        self.assertEqual(run_check(auth_003, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(auth_003, root)

    def shape(self, source, rel="route.ts"):
        result = self.check({rel: source})
        return [f["trace"][0]["text"] for f in result["findings"]], result["outcome"]

    def test_weak_checks_are_named(self):
        cases = {
            "none": route("  return NextResponse.redirect(new URL(next, origin));\n"),
            "slash": route('  if (next.startsWith("/")) return NextResponse.redirect(new URL(next, origin));\n'),
            "backslash": route('  if (next.startsWith("/") && !next.startsWith("//")) redirect(next);\n'),
            "substring": 'const to = req.query.returnTo;\nif (to.includes("acme.example")) res.redirect(to);\n',
            "prefix": 'const to = req.query.returnTo;\nif (to.startsWith("https://app.acme.example")) res.redirect(to);\n',
        }
        expected = {"none": "none", "slash": "slash", "backslash": "backslash", "substring": "substring",
                    "prefix": "substring"}
        for name, source in cases.items():
            with self.subTest(name):
                texts, outcome = self.shape(source)
                self.assertEqual(outcome, "failed")
                self.assertEqual(texts, [auth_003._SHAPES[expected[name]][0]])

    def test_proper_checks_pass(self):
        cases = {
            "origin": route("  const target = new URL(next, origin);\n"
                            "  if (target.origin !== origin) return NextResponse.redirect(new URL(\"/\", origin));\n"
                            "  return NextResponse.redirect(target);\n"),
            "both": route('  if (next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/' + BS + BS
                          + '")) redirect(next);\n'),
            "regex": route("  if (/^" + BS + "/(?![" + BS + "/" + BS + BS + "])/.test(next)) redirect(next);\n"),
            "allowlist": 'const to = req.query.returnTo;\nif (ALLOWED.includes(to)) res.redirect(to);\n',
            "helper": 'const to = req.query.returnTo;\nres.redirect(isSafeRedirect(to) ? to : "/");\n',
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")

    def test_helpers_named_for_the_check_in_any_inflection(self):
        """A real-world false positive: formbricks' getValidatedCallbackUrl compares the origin, but only valid and
        validate were known."""
        source = ('import { NextResponse } from "next/server";\n'
                  "export async function middleware(request) {\n"
                  '  const callbackUrl = request.nextUrl.searchParams.get("callbackUrl");\n'
                  "  const target = %s(callbackUrl, process.env.WEBAPP_URL);\n"
                  "  if (target) return NextResponse.redirect(target);\n  return NextResponse.next();\n}\n")
        for name in ("getValidatedCallbackUrl", "validatedUrl", "toSanitizedUrl", "urlValidator", "getValidCallbackUrl"):
            with self.subTest(name):
                self.assertEqual(self.check({"middleware.ts": source % name})["outcome"], "passed")
        for name in ("getInvalidatedUrl", "decodeCallbackUrl"):
            with self.subTest(name):
                self.assertEqual(self.check({"middleware.ts": source % name})["outcome"], "failed")

    def test_destructured_parameters(self):
        cases = {
            "next15": ("app/login/page.tsx", "export default async function Page({ searchParams }) {\n"
                                             "  const { next } = await searchParams;\n"
                                             '  if (await getUser()) redirect(next ?? "/");\n}\n', 3),
            "express": ("server.ts", 'app.get("/done", (req, res) => {\n  const { returnTo } = req.query;\n'
                                     '  res.redirect(returnTo || "/");\n});\n', 3),
            "renamed": ("server.ts", 'const { redirect_to: target = "/" } = req.query;\nres.redirect(target);\n', 2),
            "form": ("server.js", 'app.post("/login", (req, res) => {\n  res.redirect(req.body.next || "/");\n});\n', 2),
            "alias": ("app/login/page.tsx", "export default async function Page(props) {\n"
                                            "  const sp = await props.searchParams;\n"
                                            '  redirect(sp.callbackUrl ?? "/");\n}\n', 3),
        }
        for name, (rel, source, line) in cases.items():
            with self.subTest(name):
                self.assertEqual(where(self.check({rel: source})), [(rel, line)])
        others = ('const { code, next } = await searchParams;\nawait exchange(code);\nredirect(`/welcome?c=${code}`);\n',
                  'const { page } = req.query;\nres.redirect("/list?page=" + page);\n',
                  'const body = await res.json();\nrouter.push(body.next);\n')
        for source in others:
            with self.subTest(source):
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")
        optional = ("const { next } = await searchParams;\n"
                    'if (next?.startsWith("/")) redirect(next);\n')
        self.assertEqual(self.shape(optional)[0], [auth_003._SHAPES["slash"][0]])

    def test_checks_on_the_parameter_itself(self):
        helper = route('  const target = safeRedirect(searchParams.get("next"), "/dashboard");\n'
                       "  return NextResponse.redirect(new URL(target, origin));\n")
        self.assertEqual(self.check({"route.ts": helper})["outcome"], "passed")
        table = ('const DESTINATIONS = { billing: "/settings/billing", home: "/" };\n'
                 'const to = DESTINATIONS[searchParams.get("next") ?? ""] ?? "/";\n'
                 "return NextResponse.redirect(new URL(to, origin));\n")
        self.assertEqual(self.check({"route.ts": table})["outcome"], "passed")
        raw = table + 'const back = searchParams.get("back") ?? "/";\nredirect(back);\n'
        self.assertEqual(where(self.check({"route.ts": raw})), [("route.ts", 5)])
        both = route("  if (!/^" + BS + "/[^" + BS + "/" + BS + BS + "]/.test(next)) return NextResponse.redirect(origin);\n"
                     "  return NextResponse.redirect(new URL(next, origin));\n")
        self.assertEqual(self.check({"route.ts": both})["outcome"], "passed")
        slash_only = route("  if (!/^" + BS + "/[^" + BS + "/]/.test(next)) return NextResponse.redirect(origin);\n"
                           "  return NextResponse.redirect(new URL(next, origin));\n")
        self.assertEqual(self.shape(slash_only)[0], [auth_003._SHAPES["backslash"][0]])

    def test_other_parameters_constants_and_comments_are_ignored(self):
        cases = ('const page = searchParams.get("page");\nredirect("/list?page=" + page);\n',
                 'redirect("/login");\n',
                 '// const next = searchParams.get("next"); redirect(next);\n')
        for source in cases:
            with self.subTest(source):
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")

    def test_browser_redirects(self):
        for sink in ("window.location.href = next;", "router.push(next);", "window.location = next;",
                     "window.location.assign(next);"):
            with self.subTest(sink):
                source = 'const next = searchParams.get("redirect");\n' + sink + "\n"
                self.assertEqual(where(self.check({"page.tsx": source})), [("page.tsx", 2)])

    def test_python(self):
        flask = 'def login(request):\n    nxt = request.args.get("next", "/")\n    return redirect(nxt)\n'
        self.assertEqual(where(self.check({"views.py": flask})), [("views.py", 3)])
        django = ('def login(request):\n    nxt = request.GET.get("next")\n'
                  "    if not url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}):\n"
                  '        nxt = "/"\n    return HttpResponseRedirect(nxt)\n')
        self.assertEqual(self.check({"views.py": django})["outcome"], "passed")
        starlette = ('def login(request):\n    nxt = request.query_params.get("next", "/")\n'
                     '    if nxt.startswith("/"):\n        return RedirectResponse(nxt)\n')
        self.assertEqual(self.shape(starlette, "views.py")[0], [auth_003._SHAPES["slash"][0]])
        netloc = ('def login(request):\n    nxt = request.args.get("next", "/")\n'
                  '    if urlparse(nxt).netloc:\n        nxt = "/"\n    return redirect(nxt)\n')
        self.assertEqual(self.check({"views.py": netloc})["outcome"], "passed")
        helper = 'def login(request):\n    nxt = safe_next_url(request.args.get("next"))\n    return redirect(nxt)\n'
        self.assertEqual(self.check({"views.py": helper})["outcome"], "passed")
        for table in ('    nxt = DESTINATIONS.get(request.args.get("next"), "/")\n',
                      '    nxt = DESTINATIONS[request.args["next"]]\n'):
            with self.subTest(table):
                source = "def login(request):\n" + table + "    return redirect(nxt)\n"
                self.assertEqual(self.check({"views.py": source})["outcome"], "passed")
        built = 'def login(request):\n    nxt = (request.args.get("next") or "/").strip()\n    return redirect(nxt)\n'
        self.assertEqual(where(self.check({"views.py": built})), [("views.py", 3)])

    def test_fastapi_query_parameters(self):
        callback = ('@app.get("/auth/callback")\nasync def cb(code: str, next: str = "/"):\n'
                    "    await exchange(code)\n    return RedirectResponse(next)\n")
        self.assertEqual(where(self.check({"main.py": callback})), [("main.py", 4)])
        query = ('@router.get("/done")\ndef done(return_to: str = Query("/")):\n'
                 '    target = return_to or "/"\n    return RedirectResponse(url=target)\n')
        self.assertEqual(where(self.check({"main.py": query})), [("main.py", 4)])
        checked = callback.replace("    await exchange(code)\n", '    if urlparse(next).netloc:\n        next = "/"\n')
        self.assertEqual(self.check({"main.py": checked})["outcome"], "passed")
        helper = "def go(next):\n    return RedirectResponse(next)\n"
        self.assertEqual(self.check({"main.py": helper})["outcome"], "passed")

    def test_supabase_templates_without_semicolons(self):
        callback = ("export async function GET(request: Request) {\n"
                    "  const { searchParams, origin } = new URL(request.url)\n"
                    "  const code = searchParams.get('code')\n"
                    "  let next = searchParams.get('next') ?? '/'\n"
                    "  if (!next.startsWith('/')) {\n    next = '/'\n  }\n"
                    "  if (code) {\n    const supabase = await createClient()\n"
                    "    const { error } = await supabase.auth.exchangeCodeForSession(code)\n"
                    "    if (!error) {\n      return NextResponse.redirect(`${origin}${next}`)\n    }\n  }\n"
                    "  return NextResponse.redirect(`${origin}/auth/auth-code-error`)\n}\n")
        self.assertEqual(self.check({"app/auth/callback/route.ts": callback})["outcome"], "passed")
        confirm = ("export async function GET(request: NextRequest) {\n"
                   "  const { searchParams } = new URL(request.url)\n"
                   "  const token_hash = searchParams.get('token_hash')\n"
                   "  const type = searchParams.get('type') as EmailOtpType | null\n"
                   "  const next = searchParams.get('next') ?? '/'\n"
                   "  if (token_hash && type) {\n    const supabase = await createClient()\n"
                   "    const { error } = await supabase.auth.verifyOtp({ type, token_hash })\n"
                   "    if (!error) {\n      redirect(next)\n    }\n  }\n  redirect('/error')\n}\n")
        self.assertEqual(where(self.check({"app/auth/confirm/route.ts": confirm})), [("app/auth/confirm/route.ts", 10)])
        login = ('const callbackUrl = searchParams.get("callbackUrl") || "/"\n'
                 "async function onSubmit() {\n  await signIn()\n  router.push(callbackUrl)\n}\n")
        self.assertEqual(where(self.check({"app/login/page.tsx": login})), [("app/login/page.tsx", 4)])

    def test_value_right_after_the_origin(self):
        # `${origin}${next}` with next=@evil.example makes the origin a user name: the browser goes to evil.example.
        unchecked = ("export async function GET(request: Request) {\n"
                     "  const { searchParams, origin } = new URL(request.url)\n"
                     "  const next = searchParams.get('next') ?? '/'\n"
                     "  return NextResponse.redirect(`${origin}${next}`)\n}\n")
        self.assertEqual(where(self.check({CALLBACK: unchecked})), [(CALLBACK, 4)])
        for target in ("url.origin + next", "`${process.env.NEXT_PUBLIC_SITE_URL}${next}`",
                       '`${origin}${searchParams.get("next")}`'):
            with self.subTest(target):
                source = 'const next = searchParams.get("next") ?? "/";\nredirect(%s);\n' % target
                self.assertEqual(where(self.check({"route.ts": source})), [("route.ts", 2)])
        # A leading / is enough there, and fixed text between the two only names a path.
        guarded = unchecked.replace("  return", "  if (!next.startsWith('/')) return NextResponse.redirect(origin)\n"
                                               "  return")
        self.assertEqual(self.check({CALLBACK: guarded})["outcome"], "passed")
        for target in ("`${origin}/${next}`", "`${basePath}${next}`"):
            with self.subTest(target):
                source = 'const next = searchParams.get("next") ?? "";\nredirect(%s);\n' % target
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")

    def test_targets_that_start_with_fixed_text_pass(self):
        cases = ("const next = searchParams.get('next')\n"
                 "return NextResponse.redirect(new URL(`/login?next=${encodeURIComponent(next)}`, request.url))\n",
                 "const from = searchParams.get('from')\nconst to = searchParams.get('to')\n"
                 "router.push(`/reports?from=${from}&to=${to}`)\n")
        for source in cases:
            with self.subTest(source):
                self.assertEqual(self.check({"route.ts": source})["outcome"], "passed")
        flask = 'def login(request):\n    nxt = request.args.get("next")\n    return redirect(url_for("login", next=nxt))\n'
        self.assertEqual(self.check({"views.py": flask})["outcome"], "passed")

    def test_large_files_without_semicolons_stay_fast(self):
        import time
        body = "".join("const v%d = searchParams.get('page%d')\n" % (n, n) for n in range(8000))
        source = "const next = searchParams.get('next')\n" + body + "redirect(next)\n"
        started = time.monotonic()
        self.assertEqual(self.check({"route.ts": source})["outcome"], "failed")
        self.assertLess(time.monotonic() - started, 10)

    def test_test_files_are_left_out(self):
        source = route("  return NextResponse.redirect(new URL(next, origin));\n")
        self.assertEqual(self.check({"__tests__/callback.test.ts": source})["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
