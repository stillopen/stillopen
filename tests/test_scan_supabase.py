import base64
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

import _path  # noqa: F401
from _path import DEMO
from fixtures import TempProject, demo_app, demo_snapshots, specs
from lib import context, probing, scan, scan_supabase
from mock_site import CHUNK, LAZY_CHUNK, MockSite
import merge
import probe
import run_checks

sys.path.insert(0, DEMO)
import plant  # noqa: E402

ANON = plant.PLANTS["__PLANT_SUPABASE_ANON_JWT__"]
SERVICE = plant.PLANTS["__PLANT_SUPABASE_SERVICE_JWT__"]
# New-format keys, put together here so no secret-shaped text is committed (test_layout).
PUBLISHABLE = "sb_" + "publishable_" + "AbCdEfGhIjKlMnOpQrStUv" + "_12345678"
SECRET = "sb_" + "secret_" + "AbCdEfGhIjKlMnOpQrStUv" + "_12345678"
NOTES = "supabase/migrations/20260401090000_team_notes.sql"


def run_p02(mode, key=ANON, url=True, probes=("p02",), **kwargs):
    with MockSite(mode, **kwargs) as site:
        run = scan.Scan(context.Context(demo_app(mode)), site.base_url, specs=specs(),
                        supabase_url=site.base_url if url else None, supabase_key=key)
        fragment = run.run(list(probes))
    return {result["id"]: result for result in fragment["checks"]}, fragment, site, run


class KeyTest(unittest.TestCase):
    def test_key_kinds(self):
        self.assertEqual(scan_supabase.key_kind(ANON), "anon")
        self.assertEqual(scan_supabase.key_kind(SERVICE), "secret")
        self.assertEqual(scan_supabase.key_kind(PUBLISHABLE), "publishable")
        self.assertEqual(scan_supabase.key_kind(SECRET), "secret")
        for other in ("", "not-a-key", "a.b.c", "eyJhbGciOiJIUzI1NiJ9.e30.x"):
            self.assertIsNone(scan_supabase.key_kind(other), other)

    def test_keys_in_scripts(self):
        text = 'const a=(0,r.createClient)("https://demoproject.supabase.co","%s",{});' \
               'const b=createClient("https://xyz.supabase.co","%s");' % (ANON, SERVICE)
        self.assertEqual(scan_supabase.bundle_keys(text), {"demoproject.supabase.co": ANON})
        beside_another = 'createClient("https://abc123.supabase.co","%s");' % ANON
        self.assertEqual(scan_supabase.bundle_keys(beside_another), {"demoproject.supabase.co": ANON},
                         "a key is filed under the project its ref names, never under the URL beside it")

    @staticmethod
    def jwt(**claims):
        """A JWT with these claims, put together here so no key-shaped text is committed (test_layout)."""
        part = lambda value: base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")  # noqa: E731
        return ".".join((part({"alg": "HS256", "typ": "JWT"}), part(claims), "c2lnbmF0dXJlLW5vdC1yZWFs"))

    def test_a_minified_bundle(self):
        """Regression: Vite inlines the key as a plain string, kilobytes from the URL, and the call that takes both
        has a minified name."""
        filler = "function q(e){return e.map(t=>t*2)}" * 60
        self.assertGreater(len(filler), 2000)
        text = ('const Ue="https://demoproject.supabase.co";%sconst We="%s";const Xe=Qt(Ue,We,{auth:{persistSession:!0}});'
                'const Ye="%s";' % (filler, ANON, SERVICE))
        self.assertEqual(scan_supabase.bundle_keys(text), {"demoproject.supabase.co": ANON})
        self.assertEqual(scan_supabase.bundle_keys(text.replace(ANON, "x")), {}, "a service-role key is never taken")
        elsewhere = 'const k="%s";' % self.jwt(role="anon", ref="otherref", iss="supabase")
        self.assertEqual(scan_supabase.bundle_keys(elsewhere), {"otherref.supabase.co": elsewhere[9:-2]},
                         "the ref claim names the project, with no URL in the script")
        no_ref = self.jwt(role="anon", iss="supabase")
        two = 'a="https://first1.supabase.co";%sb="%s";%sc="https://second2.supabase.co";' % (filler, no_ref,
                                                                                           filler * 2)
        self.assertEqual(scan_supabase.bundle_keys(two), {}, "a key without a ref is tied to no project")
        for refused in (self.jwt(role="authenticated", ref="demoproject"), self.jwt(role="service_role", ref="x"),
                        SECRET, self.jwt(ref="demoproject")):
            with self.subTest(refused[:20]):
                self.assertEqual(scan_supabase.bundle_keys('u="https://demoproject.supabase.co";%sk="%s";'
                                                           % (filler, refused)), {})

    def test_the_projects_own_key_wins(self):
        """Found in review: the local development key (no ref) came first in a dev and prod config, was filed under
        the nearest URL and won over the project's own key. A key without a ref is never used."""
        demo = self.jwt(iss="supabase-demo", role="anon", exp=1983812996)
        real = self.jwt(iss="supabase", ref="prodref1", role="anon")
        text = ('const c={dev:{url:"http://127.0.0.1:54321",key:"%s"},prod:{url:"https://prodref1.supabase.co",'
                'key:"%s"}};' % (demo, real))
        self.assertEqual(scan_supabase.bundle_keys(text), {"prodref1.supabase.co": real})
        reversed_order = ('const c={prod:{url:"https://prodref1.supabase.co",key:"%s"},dev:{url:"http://127.0.0.1",'
                          'key:"%s"}};' % (real, demo))
        self.assertEqual(scan_supabase.bundle_keys(reversed_order), {"prodref1.supabase.co": real})

    def test_a_publishable_key(self):
        filler = "var n=Object.defineProperty;" * 90
        text = 'const r="https://abc123.supabase.co",%so="%s";export{Ze as c};' % (filler, PUBLISHABLE)
        self.assertEqual(scan_supabase.bundle_keys(text), {"abc123.supabase.co": PUBLISHABLE})
        two = 'a="https://near1.supabase.co";k="%s";%sb="https://far2.supabase.co";' % (PUBLISHABLE, filler)
        self.assertEqual(scan_supabase.bundle_keys(two), {"near1.supabase.co": PUBLISHABLE})
        self.assertEqual(scan_supabase.bundle_keys('k="%s";' % PUBLISHABLE), {}, "no project URL: no project")

    def test_a_lazily_loaded_chunk(self):
        """The client sits in a chunk the site loads later, minified: P-04 follows it and finds the key there."""
        filler = "function q(e){return e.map(t=>t*2)}" * 60
        lazy = 'const Ue="https://demoproject.supabase.co";%sconst Xe=Qt(Ue,"%s");export{Xe};' % (filler, ANON)
        routes = {CHUNK: lambda user, query: (200, "export const ready=1;\n"),
                  LAZY_CHUNK: lambda user, query: (200, lazy)}
        with MockSite("fixed", routes=routes) as site:
            run = scan.Scan(context.Context(demo_app("fixed")), site.base_url, specs=specs())
            run.run(["p04"])
        self.assertIn(LAZY_CHUNK, [path for _method, path, *_rest in site.requests])
        self.assertEqual(run.bundle_keys, {"demoproject.supabase.co": ANON})

    def test_p04_reads_the_key_the_site_hands_out(self):
        with MockSite("fixed") as site:
            run = scan.Scan(context.Context(demo_app("fixed")), site.base_url, specs=specs())
            run.run(["p04"])
        self.assertEqual(run.bundle_keys, {"demoproject.supabase.co": ANON})
        with MockSite("vulnerable") as site:
            run = scan.Scan(context.Context(demo_app("vulnerable")), site.base_url, specs=specs())
            run.run(["p04"])
        self.assertEqual(run.bundle_keys, {}, "the vulnerable script passes the service-role key: never taken")


class P02Test(unittest.TestCase):
    def test_vulnerable_twin(self):
        found, fragment, site, _run = run_p02("vulnerable")
        self.assertEqual(len(site.requests), 1)
        self.assertEqual(site.requests[0][:2], ("GET", "/auth/v1/settings"))
        unconfirmed = found["AUTH-009"]["findings"][0]
        self.assertTrue(unconfirmed["confirmed_live"])
        self.assertEqual(unconfirmed["title"], "Accounts are made without confirming the email address (confirmed live)")
        self.assertEqual(unconfirmed["files"][0]["path"], "GET /auth/v1/settings with the site's public key")
        self.assertIn("mailer_autoconfirm: true", unconfirmed["files"][0]["snippet"])
        anonymous = found["AUTH-010"]["findings"][0]
        self.assertEqual([loc["path"] for loc in anonymous["files"]],
                         [NOTES, "GET /auth/v1/settings with the site's public key"])
        self.assertTrue(anonymous["confirmed_live"])
        self.assertIn("anonymous sign-ins are on", [s for s in anonymous["trace"] if s["kind"] == "request"][0]["text"])
        self.assertNotIn(ANON, json.dumps(fragment))
        self.assertEqual(fragment["meta"]["probes"], ["P-02"])

    def test_fixed_twin(self):
        found, _fragment, _site, _run = run_p02("fixed")
        self.assertEqual((found["AUTH-009"]["outcome"], found["AUTH-009"]["reason"]),
                         ("passed", "P-02: the project confirms new accounts before they work."))
        self.assertEqual((found["AUTH-010"]["outcome"], found["AUTH-010"]["reason"]),
                         ("passed", "P-02: anonymous sign-ins are off."))

    def test_what_stops_it(self):
        found, _fragment, site, _run = run_p02("vulnerable", url=False)
        self.assertEqual(found["AUTH-009"]["outcome"], "could_not_check")
        self.assertEqual(found["AUTH-009"]["reason"], "P-02 was not run: no Supabase project was given (--supabase-url).")
        self.assertEqual(site.requests, [])
        found, _fragment, site, _run = run_p02("vulnerable", key=None)
        self.assertIn("no public key: set STILLOPEN_SUPABASE_KEY", found["AUTH-010"]["reason"])
        self.assertEqual(site.requests, [])
        found, _fragment, site, _run = run_p02("vulnerable", key=SERVICE)
        self.assertEqual(found["AUTH-010"]["reason"], "P-02 was not run: the key is not a public Supabase key.")
        self.assertEqual(site.requests, [])
        found, _fragment, _site, _run = run_p02("vulnerable", key=PUBLISHABLE)
        self.assertEqual(found["AUTH-009"]["reason"], "P-02 was not run: the auth settings answered 401.")

    def test_policies_from_a_snapshot_and_none_at_all(self):
        """Found in review: P-02 passed AUTH-010 when it had read no policy, and could not see a snapshot's."""
        folder = tempfile.mkdtemp(prefix="stillopen-snap-")
        try:
            with open(os.path.join(folder, "supabase.json"), "w", encoding="utf-8") as handle:
                json.dump({"provider": "supabase", "source": "fixture", "items": {"database": {"policies": [
                    {"schema": "public", "table": "notes", "name": "read", "command": "SELECT",
                     "roles": ["authenticated"], "using": "true", "with_check": None}]}}}, handle)
            root = tempfile.mkdtemp(prefix="stillopen-app-")
            with open(os.path.join(root, "package.json"), "w", encoding="utf-8") as handle:
                handle.write("{}")
            with MockSite("vulnerable") as site:
                found = {}
                for snapshots in (None, folder):
                    run = scan.Scan(context.Context(root, snapshots_dir=snapshots), site.base_url, specs=specs(),
                                    supabase_url=site.base_url, supabase_key=ANON)
                    found[snapshots] = {result["id"]: result for result in run.run(["p02"])["checks"]}["AUTH-010"]
        finally:
            shutil.rmtree(folder)
            shutil.rmtree(root, ignore_errors=True)
        self.assertEqual(found[None]["outcome"], "could_not_check")
        self.assertIn("anonymous sign-ins are on, but no row-level security policy was read", found[None]["reason"])
        self.assertIn("give --snapshots", found[None]["reason"])
        self.assertEqual(found[folder]["outcome"], "failed")
        self.assertEqual(found[folder]["findings"][0]["files"][0]["path"], "supabase: policy read on public.notes")

    def test_probes_run_in_their_own_order(self):
        """Found in review: --probes p02,p04 ran P-02 before P-04 had read the key the site hands out."""
        self.assertEqual(scan.in_order(["p02", "p04", "p02"]), ["p04", "p02"])
        _found, fragment, _site, _run = run_p02("fixed", probes=("p02", "p04"))
        self.assertEqual(fragment["meta"]["probes"], ["P-04", "P-02"])

    def test_the_activity_log_names_the_key_not_its_value(self):
        _found, fragment, _site, _run = run_p02("vulnerable")
        said = [event["text"] for event in fragment["meta"]["activity"]]
        self.assertTrue(any("with the site's public key" in text for text in said), said)
        self.assertFalse(any(ANON in text for text in said))

    def test_live_findings_fold_into_the_code(self):
        app = demo_app("vulnerable")
        code = run_checks.run(app, demo_snapshots("vulnerable"), specs=specs())
        _found, live, _site, _run = run_p02("vulnerable")
        report = merge.merge([code, live], specs(), "Demo", "2026-12-06")
        made = {item["check_id"]: item for item in report["findings"] if item["check_id"] in ("AUTH-009", "AUTH-010")}
        self.assertEqual(len([item for item in report["findings"] if item["check_id"] in made]), 2, "one each")
        self.assertTrue(made["AUTH-009"]["confirmed_live"] and made["AUTH-010"]["confirmed_live"])
        self.assertEqual([loc["path"] for loc in made["AUTH-010"]["files"]][:2],
                         [NOTES, "supabase: auth.external_anonymous_users_enabled"])



INIT = "supabase/migrations/20260105090000_init.sql"


class P03Test(unittest.TestCase):
    def test_vulnerable_twin(self):
        found, fragment, site, _run = run_p02("vulnerable", probes=("p03",))
        self.assertEqual([request[:2] for request in site.requests][:2],
                         [("HEAD", "/rest/v1/profiles?select=*&limit=0"), ("HEAD", "/rest/v1/reports?select=*&limit=0")])
        self.assertEqual(len(site.requests), 12, "9 tables from the migrations, 3 more the billing service reads")
        result = found["DB-001"]
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(sorted((made["files"][0]["path"], made["files"][0]["line"]) for made in result["findings"]),
                         [(INIT, 15), (INIT, 31)])
        reports = next(made for made in result["findings"] if made["files"][0]["line"] == 15)
        self.assertEqual(reports["title"], "Anyone can read the reports table with the site's public key (confirmed live)")
        self.assertEqual(reports["actually"], "With the key every browser gets, the API counts 3 rows of public.reports, "
                                              "where its row-level security is off.")
        self.assertEqual(reports["files"][1]["snippet"], "HTTP 206\nContent-Range: */3")
        self.assertIn("readable by anyone and left open by the migrations: reports, report_previews", result["reason"])
        self.assertIn("no rows shown: profiles, receipts, subscriptions, processed_events, support_notes, team_notes, "
                      "terms_acceptances (empty, or row-level security hides them; zero proves nothing)", result["reason"])
        self.assertIn("not exposed: coupons, credits, invoices", result["reason"])
        self.assertNotIn(ANON, json.dumps(fragment))

    def test_a_table_name_is_one_path_segment(self):
        """A name the migrations quote ("rpc/purge") must never reach PostgREST's RPC route, where a GET or a HEAD runs
        a database function, nor add a query of its own."""
        files = {"package.json": '{"dependencies": {"next": "14.2.0"}}\n',
                 "supabase/migrations/20260101000000_init.sql": 'create table public."rpc/purge" (id int);\n'
                                                               'create table public."a?b" (id int);\n'}
        with TempProject(files) as root, MockSite("fixed") as site:
            scan.Scan(context.Context(root), site.base_url, specs=specs(), supabase_url=site.base_url,
                      supabase_key=ANON).run(["p03"])
        self.assertEqual([request[:2] for request in site.requests],
                         [("HEAD", "/rest/v1/rpc%2Fpurge?select=*&limit=0"), ("HEAD", "/rest/v1/a%3Fb?select=*&limit=0")])

    def test_fixed_twin(self):
        found, _fragment, _site, _run = run_p02("fixed", probes=("p03",))
        self.assertEqual(found["DB-001"]["outcome"], "could_not_check", "zero rows prove nothing")
        self.assertIn("readable by anyone under a policy that allows it: report_previews (2 rows) (check these are "
                      "meant to be public)", found["DB-001"]["reason"])

    def test_live_findings_fold_into_the_code(self):
        code = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"), specs=specs())
        _found, live, _site, _run = run_p02("vulnerable", probes=("p03",))
        report = merge.merge([code, live], specs(), "Demo", "2026-12-06")
        rows = [item for item in report["findings"] if item["check_id"] == "DB-001"]
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(item["confirmed_live"] for item in rows))

    def test_other_answers(self):
        routes = {"/rest/v1/receipts": lambda user, query: (401, {"code": "42501"}),
                  "/rest/v1/team_notes": lambda user, query: (404, {"code": "PGRST205"})}
        found, _fragment, _site, _run = run_p02("fixed", probes=("p03",), routes=routes)
        self.assertIn("refused: receipts", found["DB-001"]["reason"])
        self.assertIn("not exposed: team_notes", found["DB-001"]["reason"])
        broken = {"/rest/v1/reports": lambda user, query: (500, {})}
        found, _fragment, site, _run = run_p02("fixed", probes=("p03",), routes=broken)
        self.assertEqual(len(site.requests), 2, "a 5xx stops the probe")
        self.assertEqual(found["DB-001"]["outcome"], "could_not_check", "found in review: a stopped run passed")
        self.assertIn("It stopped early", found["DB-001"]["reason"])
        self.assertIn("statement timeout", found["DB-001"]["reason"])
        broken = {"/rest/v1/reports": lambda user, query: (503, {})}
        found, _fragment, _site, _run = run_p02("vulnerable", probes=("p03",), routes=broken)
        self.assertEqual(found["DB-001"]["outcome"], "could_not_check", "reports, left open, was never asked")

    def test_a_pass_needs_evidence_for_every_table(self):
        """Found in review: rows in a table only the code names, and zero rows alone, passed."""
        files = {"lib/db.ts": "supabase.from('profiles').select();"}
        big = {"/rest/v1/profiles": lambda user, query: (206, [], {"Content-Range": "*/5000"})}
        refused = {"/rest/v1/profiles": lambda user, query: (401, {"code": "42501"})}
        outcomes = {}
        with TempProject(files) as root:
            for label, routes in (("rows", big), ("refused", refused)):
                with MockSite("fixed", routes=routes) as site:
                    run = scan.Scan(context.Context(root), site.base_url, specs=specs(), supabase_url=site.base_url,
                                    supabase_key=ANON)
                    outcomes[label] = run.run(["p03"])["checks"][0]
        self.assertEqual(outcomes["rows"]["outcome"], "could_not_check")
        self.assertIn("readable by anyone, though no migration says whether that is meant: profiles (5000 rows)",
                      outcomes["rows"]["reason"])
        self.assertEqual(outcomes["refused"]["outcome"], "passed")

    def test_tables(self):
        with TempProject({"supabase/migrations/1_init.sql": "create table public.a (id int);\n"
                                                            "create table private.b (id int);\n",
                          "lib/db.ts": "supabase.from('c').select(); supabase.storage.from('avatars').upload(x);"
                                       " supabase.from('a');",
                          "app/main.py": "client.table(\"d\").select(\"*\").execute()\n"}) as root:
            self.assertEqual([name for name, _table in scan_supabase.tables(context.Context(root))],
                             ["a", "d", "c"], "migrations first, then the code by file")
        sql = "".join("create table public.t%02d (id int);\n" % n for n in range(45))
        with TempProject({"supabase/migrations/1_init.sql": sql}) as root:
            self.assertEqual(len(scan_supabase.tables(context.Context(root))), scan_supabase.MAX_TABLES)

    def test_left_open(self):
        ctx = context.Context(demo_app("vulnerable"))
        self.assertEqual(scan_supabase.left_open(ctx, "reports"), (INIT, 15, "its row-level security is off"))
        self.assertEqual(scan_supabase.left_open(ctx, "report_previews"), (INIT, 31, "a policy lets everyone read it"))
        self.assertIsNone(scan_supabase.left_open(ctx, "profiles"))
        self.assertIsNone(scan_supabase.left_open(context.Context(demo_app("fixed")), "report_previews"))

class CommandTest(unittest.TestCase):
    def command(self, site, *extra, env=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = probe.scan_main(["--root", demo_app("vulnerable"), "--base-url", site.base_url,
                                    "--supabase-url", site.base_url, *extra], out, env=env or {})
        return code, out.getvalue()

    def test_the_plan_names_the_project_and_where_the_key_comes_from(self):
        with MockSite("vulnerable") as site:
            code, said = self.command(site, "--confirm", "127.0.0.1", "--dry-run", env={"STILLOPEN_SUPABASE_KEY": ANON})
            self.assertEqual(code, 0)
            self.assertIn("  Supabase  127.0.0.1, with the site's public key (from STILLOPEN_SUPABASE_KEY; never written "
                          "down)", said)
            self.assertIn("P-02  the Supabase auth settings: up to 1 request", said)
            self.assertNotIn(ANON, said)
            code, said = self.command(site, "--confirm", "127.0.0.1", "--dry-run")
            self.assertIn("the one P-04 reads from the site's scripts", said)
            self.assertEqual(site.requests, [])

    def test_a_secret_key_is_refused_before_anything_is_sent(self):
        with MockSite("vulnerable") as site:
            code, said = self.command(site, "--confirm", "127.0.0.1", "--dry-run", env={"STILLOPEN_SUPABASE_KEY": SERVICE})
            self.assertEqual(code, 2)
            self.assertIn("STILLOPEN_SUPABASE_KEY holds a secret key", said)
            self.assertNotIn(SERVICE, said)
            code, said = self.command(site, "--confirm", "127.0.0.1", "--dry-run", env={"STILLOPEN_SUPABASE_KEY": "hello"})
            self.assertEqual((code, said.strip()), (2, "Refusing to scan: STILLOPEN_SUPABASE_KEY is not a Supabase public key."))
            self.assertEqual(site.requests, [])

    def test_the_project_host_needs_its_own_consent(self):
        self.assertEqual(scan.target_hosts("https://app.example", None, "https://abc.supabase.co"),
                         ["abc.supabase.co", "app.example"])
        out = io.StringIO()
        code = probe.scan_main(["--root", demo_app("fixed"), "--base-url", "http://127.0.0.1:9",
                                "--supabase-url", "https://abc.supabase.co", "--confirm", "127.0.0.1", "--dry-run"],
                               out, env={})
        self.assertEqual(code, 2)
        self.assertIn("--confirm must repeat each target host exactly (abc.supabase.co)", out.getvalue())


class CatalogueTest(unittest.TestCase):
    """P-03 judges a table readable by everyone as DB-001 does: a public catalogue DB-001 leaves out is not
    confirmed as a leak."""

    def test_a_deliberately_public_catalogue(self):
        from fixtures import TempProject
        from lib import context, scan_supabase
        catalogue = ("create table products (id text primary key, name text);\n"
                     "alter table products enable row level security;\n"
                     "create policy \"Allow public read-only access.\" on products for select using (true);\n")
        private = ("create table notes (id uuid primary key, owner_id uuid references auth.users, body text);\n"
                   "alter table notes enable row level security;\n"
                   "create policy \"read\" on notes for select using (true);\n")
        for sql, table, open_ in ((catalogue, "products", False), (private, "notes", True)):
            with TempProject({"supabase/migrations/20240101000000_init.sql": sql}) as root:
                found = scan_supabase.left_open(context.Context(root), table)
            self.assertEqual(found is not None, open_, table)

if __name__ == "__main__":
    unittest.main()
