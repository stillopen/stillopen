import json
import sys
import time
import unittest

import _path  # noqa: F401
from _path import DEMO
from fixtures import demo_app, specs
from lib import context, finding, probing, scan, scan_bundle, trace
from mock_site import CHUNK, LAZY_CHUNK, MockSite, env_for
from test_scan import RawServer
import merge
import plant

sys.path.insert(0, DEMO)
import render_demo  # noqa: E402

STRIPE = plant.PLANTS["__PLANT_STRIPE_SECRET__"]
SERVICE = plant.PLANTS["__PLANT_SUPABASE_SERVICE_JWT__"]
ANON = plant.PLANTS["__PLANT_SUPABASE_ANON_JWT__"]


def run_p04(mode, spa=False, routes=None, **kwargs):
    with MockSite(mode, spa=spa, routes=routes) as site:
        run = scan.Scan(context.Context(demo_app(mode)), site.base_url, specs=specs(), **kwargs)
        fragment = run.run(["p04"])
    return {result["id"]: result for result in fragment["checks"]}, fragment, site


class Answer:
    def __init__(self, body, content_type="text/plain"):
        self.body = body if isinstance(body, bytes) else body.encode()
        self.headers = {"content-type": content_type}

    def text(self):
        return self.body.decode("utf-8", errors="replace")

    def json(self):
        try:
            return json.loads(self.text())
        except ValueError:
            return None


class HelperTest(unittest.TestCase):
    def test_page_scripts(self):
        page = ('<script src="/a.js"></script><link rel="modulepreload" href="/b.js">'
                '<link rel="preload" as="script" href="/c.js"><link rel="stylesheet" href="/d.css">'
                '<link rel="preload" as="font" href="/e.woff2"><script>inline()</script>')
        self.assertEqual(scan_bundle.page_scripts(page), ["/a.js", "/b.js", "/c.js"])

    def test_same_site(self):
        client = probing.Client("https://app.example.com/base")
        self.assertEqual(scan_bundle.same_site(client, "/", "/base/x.js?v=2"), "/x.js?v=2")
        self.assertIsNone(scan_bundle.same_site(client, "/", "/x.js"))            # outside the base path
        self.assertIsNone(scan_bundle.same_site(client, "/", "/basement.js"))
        self.assertEqual(scan_bundle.same_site(client, "/chunks/a.js", "./b.js"), "/chunks/b.js")
        self.assertEqual(scan_bundle.same_site(client, "/", "https://app.example.com/base/y.js"), "/y.js")
        self.assertEqual(scan_bundle.same_site(client, "/", "https://app.example.com:443/base/y.js"), "/y.js")
        self.assertEqual(scan_bundle.same_site(probing.Client("http://[::1]:8080"), "/", "/a.js"), "/a.js")
        self.assertEqual(scan_bundle.same_site(probing.Client("https://app.example.com:443"), "/",
                                               "https://app.example.com/a.js"), "/a.js")
        self.assertIsNone(scan_bundle.same_site(client, "/", "https://app.example.com:99999/z.js"))
        self.assertIsNone(scan_bundle.same_site(client, "/", "https://cdn.example.com/z.js"))
        self.assertIsNone(scan_bundle.same_site(client, "/", "https://app.example.com:8443/z.js"))
        self.assertIsNone(scan_bundle.same_site(client, "/", "data:text/javascript,1"))

    def test_chunk_refs(self):
        text = 'a("/_next/static/chunks/1.js");b("_next/static/abc/_buildManifest.js");import("./lazy.js");' \
               'import x from"../up.mjs";c("static/chunks/2.js")'
        self.assertEqual(scan_bundle.chunk_refs(text, "/_next/static/chunks/main-1a.js"), [
            "/_next/static/chunks/1.js", "/_next/static/abc/_buildManifest.js", "./lazy.js", "../up.mjs", "./2.js"])

    def test_build_files_resolve_from_the_build_root(self):
        self.assertEqual(scan_bundle.build_root("/assets/index-1a2b.js"), "/")
        self.assertEqual(scan_bundle.build_root("/app/assets/index-1a2b.js?v=2"), "/app/")
        self.assertEqual(scan_bundle.build_root("/_next/static/chunks/webpack-9f.js"), "/_next/")
        self.assertEqual(scan_bundle.build_root("/main.js"), "/")
        vite = ('const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/Report-1a2b3c4d.js",'
                '"assets/vendor-9f8e7d6c.js","assets/Report-5e6f7a8b.css"])))=>i.map(i=>d[i]);'
                'const D=lazy(()=>__vitePreload(()=>import("./Report-1a2b3c4d.js"),__vite__mapDeps([0,1,2])));')
        self.assertEqual(scan_bundle.chunk_refs(vite, "/app/assets/index-1a2b.js"), [
            "./Report-1a2b3c4d.js", "./vendor-9f8e7d6c.js"])

    def test_webpack_chunk_maps(self):
        cra = 'o.u=e=>"static/js/"+e+"."+{218:"6f4a6c39",787:"28cf5e8d"}[e]+".chunk.js",o.miniCssF=e=>' \
              '"static/css/"+e+"."+{218:"aa11bb22"}[e]+".chunk.css"'
        self.assertEqual(scan_bundle.webpack_chunks(cra), ["static/js/218.6f4a6c39.chunk.js",
                                                           "static/js/787.28cf5e8d.chunk.js"])
        self.assertEqual(scan_bundle.chunk_refs(cra, "/static/js/main.4c1e.js"), [
            "./218.6f4a6c39.chunk.js", "./787.28cf5e8d.chunk.js"])
        nextjs = 'r.u=function(e){return"static/chunks/"+(({209:"framework",341:"pages/admin"})[e]||e)+"."+' \
                 '{12:"b1d6c0a2f4f8e2f1",209:"0a1b2c3d",341:"9e8d7c6b"}[e]+".js"}'
        self.assertEqual(scan_bundle.chunk_refs(nextjs, "/_next/static/chunks/webpack-3a.js"), [
            "./12.b1d6c0a2f4f8e2f1.js", "./framework.0a1b2c3d.js", "./pages/admin.9e8d7c6b.js"])
        self.assertEqual(scan_bundle.chunk_refs(nextjs, "/_next/static/chunks/pages/_app-1f.js")[0],
                         "../12.b1d6c0a2f4f8e2f1.js", "from a deeper script")
        self.assertEqual(scan_bundle.webpack_chunks('"static/js/"+e+".chunk.js"'), [])

    def test_secrets(self):
        text = 'const a="%s",b="%s",c="%s",d="pk_live_%s";' % (STRIPE, SERVICE, ANON, "x" * 24)
        found = scan_bundle.secrets(text)
        self.assertEqual([kind for kind, _around in found], ["Stripe live secret key", "Supabase service-role key"])
        self.assertTrue(found[0][1].startswith("const a="))
        self.assertEqual(scan_bundle.secrets(text + text), found)

    def test_auth_options(self):
        url = '"https://abcd.supabase.co"'
        cases = ((url + ',"k",{auth:{flowType:"pkce"}})', ["pkce"]),
                 (url + ',k,{auth:{flowType:"implicit",persistSession:!0}})', ["implicit"]),
                 (url + ',k,{auth:{persistSession:!0,storage:{getItem:a}}})', ["default"]),
                 (url + ',k,{auth:{detectSessionInUrl:!1}})', ["off"]),
                 (url + ',k,{global:{headers:{}}})', []),
                 (url + ',k)', []),
                 ('{flowType:"implicit",detectSessionInUrl:!0}', []))
        for text, verdicts in cases:
            self.assertEqual([verdict for verdict, _options in scan_bundle.auth_options(text)], verdicts, text)

    def test_looks_like(self):
        self.assertTrue(scan_bundle.looks_like("env", Answer("# settings\nSTRIPE_KEY=x\n")))
        self.assertFalse(scan_bundle.looks_like("env", Answer("<!doctype html><p>A=1</p>", "text/html")))
        self.assertTrue(scan_bundle.looks_like("git_head", Answer("ref: refs/heads/main\n")))
        self.assertTrue(scan_bundle.looks_like("git_config", Answer("[core]\n\tbare = false\n")))
        self.assertTrue(scan_bundle.looks_like("ds_store", Answer(b"\x00\x00\x00\x01Bud1\x00\x00")))
        self.assertFalse(scan_bundle.looks_like("ds_store", Answer("Bud1")))
        self.assertTrue(scan_bundle.looks_like("status", Answer("<h1>Apache Server Status for x</h1>")))
        self.assertTrue(scan_bundle.looks_like("docs", Answer('{"openapi": "3.1.0"}')))
        self.assertFalse(scan_bundle.looks_like("docs", Answer('{"title": "x"}')))
        self.assertTrue(scan_bundle.looks_like("docs_page", Answer("<div id=swagger-ui></div>", "text/html")))


class P04ChunkTest(unittest.TestCase):
    def test_a_secret_in_a_chunk_only_the_build_manifest_names(self):
        admin = "/_next/static/chunks/admin-9f.js"
        manifest = 'self.__BUILD_MANIFEST={"/admin":["static/chunks/admin-9f.js"]};'
        routes = {CHUNK: lambda user, query: (200, manifest),
                  admin: lambda user, query: (200, 'const k="%s";' % plant.PLANTS["__PLANT_STRIPE_SECRET__"])}
        found, _fragment, site = run_p04("fixed", routes=routes)
        self.assertEqual(found["SEC-001"]["outcome"], "failed")
        self.assertEqual([made["files"][0]["path"] for made in found["SEC-001"]["findings"]],
                         ["GET %s signed out" % admin])
        self.assertIn(admin, [path for _method, path, *_rest in site.requests])

    def test_a_crawl_cut_short_does_not_pass(self):
        found, _fragment, site = run_p04("fixed", max_scripts=2)
        self.assertEqual(found["SEC-001"]["outcome"], "could_not_check")
        self.assertEqual(found["SEC-001"]["reason"], "P-04 read 2 scripts and none held a secret key, but the site "
                                                     "names 1 more it did not read (the limit is 2; give "
                                                     "--max-scripts 3 to read them all).")
        self.assertEqual(found["CFG-003"]["outcome"], "could_not_check")
        self.assertIn("but 1 more scripts the site names were not read (the limit is 2; give --max-scripts 3",
                      found["CFG-003"]["reason"])
        self.assertNotIn(LAZY_CHUNK, [path for _method, path, *_rest in site.requests])
        self.assertEqual(found["AUTH-001"]["outcome"], "could_not_check", "the PKCE client was read, the lazy chunk not")
        whole, _fragment, _site = run_p04("fixed")
        self.assertEqual(whole["SEC-001"]["outcome"], "passed")

    def test_a_cut_short_crawl_passes_nothing(self):
        """Found in review: CFG-003 and AUTH-001 passed while scripts were left unread. Here the script that
        names the served source map and the Supabase client is the one not read."""
        found, _fragment, _site = run_p04("vulnerable", max_scripts=1)
        self.assertEqual({key: result["outcome"] for key, result in found.items()},
                         {"SEC-001": "could_not_check", "CFG-003": "could_not_check", "AUTH-001": "could_not_check"})

    def test_chunks_under_a_base_path(self):
        """Found in review: the build's own file names were made absolute from the host's root, so under a base
        path they fell outside it and were dropped without counting as unread."""
        client = probing.Client("https://h.example/app")
        refs = scan_bundle.chunk_refs('m.f=["assets/Page-1a2b.js"]', "/assets/index-9f.js")
        self.assertEqual([scan_bundle.same_site(client, "/assets/index-9f.js", ref) for ref in refs],
                         ["/assets/Page-1a2b.js"])

    def test_the_plan_counts_the_limit(self):
        run = scan.Scan(context.Context(demo_app("fixed")), "http://127.0.0.1:9", specs=specs(), max_scripts=7)
        count, notes = scan_bundle.plan(run)
        self.assertEqual(count, 1 + 7 + scan_bundle.MAX_MAPS + 1 + len(scan_bundle.FIXED))
        self.assertIn("up to 7 scripts", notes[0])


class P04Test(unittest.TestCase):
    def test_vulnerable_twin(self):
        found, fragment, site = run_p04("vulnerable")
        self.assertEqual({key: result["outcome"] for key, result in found.items()},
                         {"SEC-001": "failed", "CFG-003": "failed", "AUTH-001": "failed"})
        titles = sorted(made["title"] for made in found["SEC-001"]["findings"])
        self.assertEqual(titles, ["A Stripe live secret key is served in the site's JavaScript (confirmed live)",
                                  "A Supabase service-role key is served in the site's JavaScript (confirmed live)"])
        maps = found["CFG-003"]["findings"][0]
        self.assertEqual(maps["title"], "Source maps are served with the site (confirmed live)")
        self.assertIn("sources: webpack://app/lib/supabaseBrowser.ts", maps["files"][0]["snippet"])
        auth = found["AUTH-001"]["findings"][0]
        self.assertEqual((auth["confidence"], auth["severity"]), ("medium", "high"))
        self.assertIn("keeps supabase-js's implicit default", auth["actually"])
        asked = [path for _method, path, _signed, _origin in site.requests]
        self.assertEqual(asked[:3], ["/", "/_next/static/chunks/app-9d8e7b.js", CHUNK])
        self.assertIn(LAZY_CHUNK, asked)
        self.assertIn(CHUNK + ".map", asked)
        self.assertFalse(any("analytics" in path for path in asked))
        self.assertFalse(any(signed for _method, _path, signed, _origin in site.requests))
        dumped = json.dumps(fragment, ensure_ascii=False)
        for value in (STRIPE, SERVICE):
            self.assertFalse(value in dumped)
        self.assertIn("sk_live_\u2026" + STRIPE[-4:], dumped)

    def test_fixed_twin(self):
        found, _fragment, site = run_p04("fixed")
        self.assertEqual({key: result["outcome"] for key, result in found.items()},
                         {"SEC-001": "passed", "CFG-003": "passed", "AUTH-001": "passed"})
        self.assertEqual(found["SEC-001"]["reason"], "P-04 read 3 scripts from the live site; none held a secret key.")
        self.assertNotIn(CHUNK + ".map", [path for _method, path, _signed, _origin in site.requests])

    def test_private_paths(self):
        routes = {
            "/.env": lambda user, query: (200, "STRIPE_SECRET_KEY=%s\nSITE_URL=https://x.example\n" % STRIPE),
            "/.git/HEAD": lambda user, query: (200, "ref: refs/heads/main\n"),
            "/.DS_Store": lambda user, query: (200, b"\x00\x00\x00\x01Bud1" + b"\x00" * 40),
            "/server-status": lambda user, query: (200, "<h1>Apache Server Status for app</h1>"),
            "/openapi.json": lambda user, query: (200, {"openapi": "3.1.0", "paths": {}}),
        }
        found, fragment, _site = run_p04("fixed", routes=routes)
        result = found["CFG-003"]
        self.assertEqual(result["outcome"], "failed")
        by_title = {made["title"]: made for made in result["findings"]}
        self.assertEqual(sorted((made["severity"], title) for title, made in by_title.items()), [
            ("critical", "The site serves an env file at /.env (confirmed live)"),
            ("high", "The site serves the git folder at /.git/HEAD (confirmed live)"),
            ("low", "The site serves a .DS_Store file at /.DS_Store (confirmed live)"),
            ("medium", "The site serves the server's status page at /server-status (confirmed live)")])
        env = by_title["The site serves an env file at /.env (confirmed live)"]
        self.assertEqual(env["files"][0]["snippet"], "HTTP 200\nSTRIPE_SECRET_KEY=\u2026\nSITE_URL=\u2026")
        self.assertIn("Public API documentation is served at /openapi.json", result["reason"])
        self.assertFalse(STRIPE in json.dumps(fragment))

    def test_a_site_that_answers_every_path(self):
        found, _fragment, site = run_p04("vulnerable", spa=True)
        self.assertEqual([made["title"] for made in found["CFG-003"]["findings"]],
                         ["Source maps are served with the site (confirmed live)"])
        self.assertIn(scan_bundle.CONTROL_PATH, [path for _method, path, _signed, _origin in site.requests])

    def test_a_catch_all_that_answers_text(self):
        """A host that answers every path with the same text is told apart by the control path."""
        def same(user, query):
            return 200, "STATUS=ok\n"
        routes = {path: same for path, _kind in scan_bundle.FIXED}
        routes[scan_bundle.CONTROL_PATH] = same
        found, _fragment, _site = run_p04("fixed", routes=routes)
        self.assertEqual(found["CFG-003"]["outcome"], "passed")
        found, _fragment, _site = run_p04("fixed", routes={"/.env": same})
        self.assertEqual(found["CFG-003"]["outcome"], "failed")

    def test_supabase_ssr_uses_pkce(self):
        script = 'X-Client-Info:"supabase-ssr/0.5.2";(0,r.createBrowserClient)("https://abcd.supabase.co",' \
                 '"k",{auth:{persistSession:!0}});'
        found, _fragment, _site = run_p04("fixed", routes={CHUNK: lambda user, query: (200, script)})
        self.assertEqual(found["AUTH-001"]["outcome"], "passed")
        self.assertIn("@supabase/ssr", found["AUTH-001"]["reason"])

    def test_budget_stops_the_crawl(self):
        found, _fragment, site = run_p04("vulnerable", budget=2)
        self.assertEqual(len(site.requests), 2)
        self.assertEqual(found["AUTH-001"]["outcome"], "could_not_check")
        self.assertIn("stopped early: the request budget of 2 was reached", found["AUTH-001"]["reason"])
        self.assertEqual(found["SEC-001"]["reason"], "P-04 stopped after reading 1 script: the request budget of 2 "
                                                     "was reached.")
        self.assertEqual(found["CFG-003"]["outcome"], "could_not_check")


class P04HardeningTest(unittest.TestCase):
    def test_the_text_around_a_secret_shows_no_other_string(self):
        test_key = "sk_" + "test_" + "Tz9" * 12
        text = 'const k=isProd?"%s":"%s";const n=1;' % (STRIPE, test_key)
        found = scan_bundle.secrets(text)
        self.assertEqual([kind for kind, _around in found], ["Stripe live secret key", "Stripe test secret key"])
        for _kind, around in found:
            for value in (STRIPE, test_key):
                self.assertFalse(value in around)
                self.assertFalse(value[12:32] in around)
        self.assertEqual(found[1][1], ':"sk_test_\u2026' + test_key[-4:] + '";const n=1;')

    def test_a_served_git_config_shows_no_address(self):
        config = ('[core]\n\tbare = false\n[remote "origin"]\n'
                  '\turl = https://deploy:Gl4bD3pl0yP4ssw0rdV3ryL0ng2026@git.example.com/app.git\n')
        found, fragment, _site = run_p04("fixed", routes={"/.git/config": lambda user, query: (200, config)})
        made = found["CFG-003"]["findings"][0]
        self.assertEqual(made["files"][0]["snippet"], 'HTTP 200\n[core]\n  bare = \u2026\n[remote "origin"]\n'
                                                      '  url = \u2026')
        self.assertFalse("Gl4bD3pl0y" in json.dumps(fragment))

    def test_many_client_calls_stay_cheap(self):
        text = '"https://a.supabase.co",k,{auth:{' * 60000
        started = time.monotonic()
        found = scan_bundle.auth_options(text)
        self.assertLessEqual(len(found), scan_bundle.MAX_CALLS)
        self.assertLess(time.monotonic() - started, 5)

    def test_requests_stay_within_the_plan(self):
        script = ";".join('import("./c%d.js")' % n for n in range(200))
        with MockSite("fixed", routes={CHUNK: lambda user, query: (200, script)}) as site:
            run = scan.Scan(context.Context(demo_app("fixed")), site.base_url, specs=specs())
            _lines, planned = run.plan(["p04"])
            found = {result["id"]: result for result in run.run(["p04"])["checks"]}
        self.assertLessEqual(len(site.requests), planned)
        self.assertEqual(found["SEC-001"]["outcome"], "passed")

    def test_a_fragment_with_odd_text_from_the_target_can_be_written(self):
        source_map = {"version": 3, "sources": ["webpack://app/\ud800.ts"], "mappings": ""}
        with MockSite("vulnerable", routes={CHUNK + ".map": lambda user, query: (200, source_map)}) as site:
            fragment = scan.Scan(context.Context(demo_app("vulnerable")), site.base_url, specs=specs()).run(["p04"])
        json.dumps(fragment, ensure_ascii=False).encode("utf-8")
        maps = [made for result in fragment["checks"] if result["id"] == "CFG-003" for made in result["findings"]]
        self.assertIn("webpack://app/?.ts", maps[0]["files"][0]["snippet"])

    def test_ssr_does_not_hide_a_named_implicit_flow(self):
        script = 'X="supabase-ssr/0.5.2";(0,r.createClient)("https://abcd.supabase.co","k",' \
                 '{auth:{flowType:"implicit"}});'
        found, _fragment, _site = run_p04("fixed", routes={CHUNK: lambda user, query: (200, script)})
        self.assertEqual(found["AUTH-001"]["outcome"], "failed")
        self.assertEqual(found["AUTH-001"]["findings"][0]["confidence"], "high")

    def test_no_script_read_means_source_maps_were_not_checked(self):
        def moved(conn):
            conn.sendall(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /login\r\nContent-Length: 0\r\n\r\n")
        with RawServer(moved) as server:
            run = scan.Scan(context.Context(demo_app("fixed")), server.base_url, specs=specs())
            found = {result["id"]: result for result in run.run(["p04"])["checks"]}
        self.assertEqual(found["CFG-003"]["outcome"], "could_not_check")
        self.assertIn("P-04 read no script (the entry page answered 307)", found["CFG-003"]["reason"])


def cfg003(path, line, snippet):
    spec = specs()["CFG-003"]
    return finding.make_finding(spec, [finding.location("file", path, line, snippet, line)], "code", key=path)


def live_cfg003(title, served):
    spec = specs()["CFG-003"]
    live = finding.location("http", "GET %s signed out" % served, 2, "HTTP 200", 1)
    steps = [trace.step("request", "Served", live, verdict="unsafe", event="scan:1"), trace.step("impact", "Bad")]
    return finding.make_finding(spec, [live], "probe", key=served, confirmed_live=True, trace_steps=steps,
                                title=title)


class LiveFoldTest(unittest.TestCase):
    def test_each_live_finding_joins_the_code_it_is_about(self):
        maps = cfg003("next.config.js", 3, "  productionBrowserSourceMaps: true,")
        served = cfg003("public/.env", 1, "API_KEY=x")
        out = merge.attach_live([maps, served, live_cfg003("Source maps are served with the site (confirmed live)",
                                                           "/_next/static/chunks/main.js.map"),
                                 live_cfg003("The site serves an env file at /.env (confirmed live)", "/.env")])
        self.assertEqual(len(out), 2)
        for item in out:
            self.assertTrue(item["confirmed_live"], item["files"][0]["path"])
            self.assertEqual(len(item["files"]), 2)

    def test_a_live_finding_about_something_else_stays(self):
        maps = cfg003("next.config.js", 3, "  productionBrowserSourceMaps: true,")
        out = merge.attach_live([maps, live_cfg003("The site serves the git folder at /.git/HEAD (confirmed live)",
                                                   "/.git/HEAD")])
        self.assertEqual([(item["kind"], item["confirmed_live"]) for item in out], [("code", False), ("probe", True)])


def code_finding(path, line, snippet):
    spec = specs()["SEC-001"]
    return finding.make_finding(spec, [finding.location("file", path, line, snippet, line)], "code", key=path)


def live_secret(snippet):
    spec = specs()["SEC-001"]
    live = finding.location("http", "GET /main.js signed out", 2, snippet, 1)
    steps = [trace.step("request", "Served", live, verdict="unsafe", event="scan:1"), trace.step("impact", "Bad")]
    return finding.make_finding(spec, [live], "probe", key=snippet, confirmed_live=True, trace_steps=steps)


class SecretMatchTest(unittest.TestCase):
    def test_a_live_secret_joins_the_code_that_holds_it(self):
        env = code_finding(".env", 2, "STRIPE_SECRET_KEY=%s" % STRIPE)
        client = code_finding("components/PricingTable.tsx", 5, 'const STRIPE_KEY = "%s";' % STRIPE)
        other = code_finding("lib/other.ts", 3, 'const k = "%s";' % SERVICE)
        out = merge.attach_live([env, client, other, live_secret('HTTP 200\nconst a="%s";' % STRIPE)])
        self.assertEqual(len(out), 3)
        joined = [item for item in out if item["confirmed_live"]]
        self.assertEqual([item["files"][0]["path"] for item in joined], ["components/PricingTable.tsx"])

    def test_no_shared_secret_stays_alone(self):
        env = code_finding(".env", 2, "STRIPE_SECRET_KEY=%s" % STRIPE)
        client = code_finding("components/PricingTable.tsx", 5, 'const STRIPE_KEY = "%s";' % STRIPE)
        out = merge.attach_live([env, client, live_secret('HTTP 200\nconst b="%s";' % SERVICE)])
        self.assertEqual([item["kind"] for item in out], ["code", "code", "probe"])


class PipelineTest(unittest.TestCase):
    def report(self, mode):
        fragments = render_demo.fragments_for(mode, demo_app(mode), specs(), with_scan=False)
        with MockSite(mode) as site:
            fragments.append(scan.Scan(context.Context(demo_app(mode)), site.base_url, specs=specs(),
                                       accounts=probing.accounts_from_env(env_for("free", "paid", "second")),
                                       params={"id": "s-free"}).run(["p04", "p05", "p11", "p12"]))
        return merge.merge(fragments, specs(), "Acme Insights", "2026-12-06T09:00:00Z")

    def test_every_live_finding_joins_its_code(self):
        report = self.report("vulnerable")
        live = sorted((item["check_id"], item["files"][0]["path"]) for item in report["findings"]
                      if item["confirmed_live"])
        self.assertEqual(live, [("AUTH-001", "lib/supabaseBrowser.ts"), ("AUTH-002", "supabase: auth.uri_allow_list"),
                                ("CFG-003", "next.config.js"), ("PW-001", "app/api/dashboard/route.ts"),
                                ("PW-004", "app/api/reports/[id]/route.ts"),
                                ("PW-011", "app/api/billing/subscriptions/[id]/route.ts"), ("SEC-001", ".env"),
                                ("SEC-001", "components/PricingTable.tsx")])
        self.assertEqual([item for item in report["findings"] if item["kind"] == "probe"], [])
        dumped = json.dumps(report)
        for value in (STRIPE, SERVICE, "free-token", "paid-token", "second-token"):
            self.assertFalse(value in dumped)

    def test_the_fixed_twin_stays_clean(self):
        report = self.report("fixed")
        self.assertEqual(report["findings"], [])
        outcomes = {row["id"]: row["outcome"] for row in report["coverage"]["checks"]}
        for check_id in ("SEC-001", "CFG-003", "AUTH-001", "AUTH-008", "PW-004", "PW-011"):
            self.assertEqual(outcomes[check_id], "passed", check_id)


if __name__ == "__main__":
    unittest.main()
