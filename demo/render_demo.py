"""Build the sample reports from the demo apps.

Writes demo/out/<variant>/findings.json and demo/out/<variant>/report.html for the
vulnerable and fixed apps. Each run uses the planted secrets, the recorded snapshot,
the reasoning notes in demo/reasoning/, the P-01 probe against a local mock auth server
and a live scan (every probe of probe.py scan, with three test accounts) against a local
mock of the app's site (tests/mock_site.py), both on 127.0.0.1. The mock also stands in for the
DNS resolver and for the platform's page of the preview host, and P-08 reads each twin's
certificate from tests/cert_fixtures.py, judged at the demo's day. The vulnerable report
also hunts three days of synthetic logs (demo/make_logs.py) with demo/hunt.config.json.
Nothing leaves this machine.

Usage: py -3 demo/render_demo.py [--date 2026-12-04T09:00:00Z]
"""
import argparse
import datetime
import os
import shutil
import sys
import tempfile

DEMO = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(DEMO)
for folder in (os.path.join(ROOT, "skills", "stillopen", "scripts"), os.path.join(ROOT, "tests"), DEMO):
    if folder not in sys.path:
        sys.path.insert(0, folder)

import hunt  # noqa: E402
import merge  # noqa: E402
import probe  # noqa: E402
import reasoned  # noqa: E402
import render  # noqa: E402
import run_checks  # noqa: E402
from checks import auth_002  # noqa: E402
from lib import context, hunt_rules, jsonio, paths, probing, scan  # noqa: E402
from lib import spec as speclib  # noqa: E402
from mock_site import PLATFORM_PAGE, PREVIEW, MockSite, env_for  # noqa: E402
from mock_target import MockTarget  # noqa: E402
import cert_fixtures  # noqa: E402
import make_logs  # noqa: E402
import plant  # noqa: E402

APP_NAME = "Acme Insights (demo)"
VARIANTS = ("vulnerable", "fixed")


SCAN_PARAMS = {"id": "s-free"}    # the free account's subscription, for P-12
# The sign-in callback calls Supabase's exchangeCodeForSession, which the scan cannot show only reads. Its code was
# read: without a code parameter, which P-09 never sends, it only redirects. So the demo names it, as a user would
# with --route /auth/callback --allow-unresolved.
SCAN_ALLOW = ("/auth/callback",)
APP_HOST, PREVIEW_HOST = "app.acme-insights.example", "preview.acme-insights.example"     # P-08's --host names


def fragments_for(variant, app, specs, with_probe=True, with_scan=None):
    """The demo's fragments: the code checks and the reasoning notes; with_probe, P-01; with_scan (the
    same as with_probe unless given), the live scan."""
    snapshots = os.path.join(DEMO, "snapshots", variant)
    notes = jsonio.load(os.path.join(DEMO, "reasoning", variant + ".notes.json"))
    fragments = [run_checks.run(app, snapshots, specs=specs, strict=True), reasoned.build(app, notes, specs)]
    if with_probe:
        allow = auth_002.allowlist(jsonio.load(os.path.join(snapshots, "supabase.json"))) or []
        candidates = probe.candidates_from_allowlist(allow) or probe.default_candidates()
        with MockTarget(variant) as target:
            fragment, _client = probe.run_p01(target.base_url, candidates, specs=specs)
        fragments.append(fragment)
    if with_probe if with_scan is None else with_scan:
        accounts = probing.accounts_from_env(env_for("free", "paid", "second"))
        with MockSite(variant) as site:
            run = scan.Scan(context.Context(app), site.base_url, accounts=accounts, specs=specs,
                            params=SCAN_PARAMS, supabase_url=site.base_url,
                            supabase_key=plant.PLANTS["__PLANT_SUPABASE_ANON_JWT__"],
                            preview_urls=[site.base_url + PREVIEW], resolver_url=site.base_url + "/dns-query",
                            extra_hosts=[APP_HOST, PREVIEW_HOST], tls_reader=cert_fixtures.demo_reader(variant),
                            clock=lambda: cert_fixtures.DEMO_NOW,
                            addresses={APP_HOST: site.base_url, PREVIEW_HOST: site.base_url + PLATFORM_PAGE},
                            allow_unresolved=SCAN_ALLOW)
            fragments.append(run.run(list(scan.PROBES)))
    return fragments


def demo_hunt(specs, folder):
    """Write the demo logs into folder and hunt them with the demo's config."""
    make_logs.write(folder)
    config = hunt_rules.load_config(os.path.join(DEMO, "hunt.config.json"))
    return hunt.hunt(folder, specs=specs, config=config)


def build(variant, out_dir, generated_at, specs=None):
    specs = specs if specs is not None else speclib.load_all(paths.CHECKS_DIR)
    work = tempfile.mkdtemp(prefix="stillopen-demo-")
    try:
        app = plant.materialize(os.path.join(DEMO, variant + "-app"), os.path.join(work, "app"))
        found = demo_hunt(specs, os.path.join(work, "logs")) if variant == "vulnerable" else None
        report = merge.merge(fragments_for(variant, app, specs), specs, APP_NAME, generated_at, hunt=found)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    target = os.path.join(out_dir, variant)
    os.makedirs(target, exist_ok=True)
    jsonio.dump(report, os.path.join(target, "findings.json"))
    with open(os.path.join(target, "report.html"), "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render.render(report))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Render the demo reports.")
    parser.add_argument("--date", help="ISO time shown in the reports (defaults to now, UTC)")
    parser.add_argument("--out", default=os.path.join(DEMO, "out"))
    args = parser.parse_args(argv)
    generated = args.date or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for variant in VARIANTS:
        report = build(variant, args.out, generated)
        hits = len(report["hunt"]["hits"]) + sum(report["hunt"]["truncated"].values()) if "hunt" in report else 0
        print("%s: %d findings, %d checks, %d log hits -> %s" % (
            variant, len(report["findings"]), report["coverage"]["total"], hits,
            os.path.join(args.out, variant, "report.html")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
