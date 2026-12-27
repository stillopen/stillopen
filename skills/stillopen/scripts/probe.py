"""Opt-in, read-only live probes: P-01 against the auth server, and a scan of the app.

Rules enforced here, not just documented:
- only GET, HEAD and OPTIONS are ever sent;
- the scan asks only routes whose code it followed to the end and found only reading; a route it
  could not follow is asked only when named with --route PATH and --allow-unresolved;
- a request budget (default 200) per run;
- one request a second unless the target is this machine;
- any 5xx answer stops the probe group;
- nothing runs unless --confirm repeats the target host exactly;
- redirects are never followed.
Every request is recorded as a timestamped activity event.

Usage: probe.py p01 --base-url https://<ref>.supabase.co --confirm <ref>.supabase.co
                    --out probe.json [--snapshots DIR] [--candidate URL ...] [--budget N]
       probe.py scan --root PROJECT --base-url URL [--api-base URL] [--supabase-url URL]
                     --confirm HOST [--confirm HOST ...] --out scan.json [--probes p05,...]
                     [--param NAME=VALUE] [--route PATH [--allow-unresolved]] [--budget N] [--rate N]
                     [--max-scripts N] [--preview-url URL ...] [--limit-route PATH ...]
                     [--resolver cloudflare|google] [--host HOST ...] [--dry-run]
The scan's test accounts come from STILLOPEN_FREE_TOKEN, STILLOPEN_PAID_TOKEN and STILLOPEN_SECOND_TOKEN (or
the _COOKIE forms) in the environment, never from the command line. The Supabase project's
public key comes from STILLOPEN_SUPABASE_KEY, or from the site's own scripts; a secret key is refused.
"""
import argparse
import os
import sys
from urllib.parse import quote, urlsplit

from lib import (activity, context, doh, finding, hosts, jsonio, outfile, paths, probing, redact, scan, scan_bundle,
                 scan_supabase, trace)
from lib import spec as speclib
from lib.probing import (ALLOWED_METHODS, DEFAULT_BUDGET, LOCAL_HOSTS, USER_AGENT, Client,  # noqa: F401
                         ProbeStop)

INVALID_TOKEN = "stillopen-invalid-token"
CONTROL_URL = "https://stillopen-control.invalid/"
PROBE_LABEL = "stillopen-probe"
MAX_SCRIPTS_LIMIT = 2000     # --max-scripts: the scan's request budget still applies
DEFAULT_SUFFIXES = ("vercel.app", "netlify.app", "pages.dev")


def verify_path(redirect_to):
    return "/auth/v1/verify?type=recovery&token=%s&redirect_to=%s" % (INVALID_TOKEN, quote(redirect_to, safe=""))


def honoured(headers, url):
    location = headers.get("location", "")
    if not location:
        return False
    return (urlsplit(location).hostname or "").lower() == (urlsplit(url).hostname or "").lower()


def candidates_from_allowlist(entries):
    urls = []
    for entry in entries:
        suffix = hosts.shared_wildcard_suffix(entry)
        if suffix:
            url = "https://%s.%s/" % (PROBE_LABEL, suffix)
            if url not in urls:
                urls.append(url)
    return urls


def default_candidates():
    return ["https://%s.%s/" % (PROBE_LABEL, suffix) for suffix in DEFAULT_SUFFIXES]


def _http_location(url, status, headers):
    display = "GET /auth/v1/verify?type=recovery&token=%s&redirect_to=%s" % (INVALID_TOKEN, url)
    snippet = "HTTP %d\nLocation: %s" % (status, headers.get("location", ""))
    return finding.location("http", display, 2, snippet, 1)


def _finding(spec, control, honoured_request):
    """A finding from the control request and, unless the control itself was honoured, a look-alike."""
    control_loc, control_event, control_honoured = control
    if control_honoured:
        host = urlsplit(CONTROL_URL).hostname
        steps = [trace.step("request", "A site that cannot exist is accepted", control_loc,
                            verdict="unsafe", event=control_event)]
        title = "Auth server redirects to any host (confirmed live)"
        actually = ("The verify endpoint redirected to %s, a control host that cannot exist, so "
                    "redirect_to is not checked at all." % host)
        primary, key = control_loc, CONTROL_URL
    else:
        url, loc, event = honoured_request
        host = urlsplit(url).hostname
        steps = [trace.step("request", "A site that cannot exist is refused", control_loc,
                            verdict="safe", event=control_event),
                 trace.step("request", "A site anyone can create is accepted", loc,
                            verdict="unsafe", event=event)]
        title = "Auth server redirects to a host anyone can register (confirmed live)"
        actually = ("The verify endpoint redirected to %s. Anyone can register that host, while a "
                    "control host was refused." % host)
        primary, key = loc, url
    steps.append(trace.step("impact", "A real password-reset or sign-in email can deliver a user's login "
                                      "to a site the attacker controls"))
    return finding.make_finding(spec, [primary], "probe", key=key, title=title, actually=actually,
                                confidence="high", confirmed_live=True, trace_steps=steps)


def p01(client, spec, candidates):
    """P-01: does the auth verify endpoint honour look-alike redirect targets?"""
    findings = []
    try:
        status, headers, event = client.request("GET", verify_path(CONTROL_URL))
        control = (_http_location(CONTROL_URL, status, headers), event, honoured(headers, CONTROL_URL))
        if control[2]:
            findings.append(_finding(spec, control, None))
            return finding.result(spec["id"], "failed", "", findings)
        for url in candidates:
            status, headers, event = client.request("GET", verify_path(url))
            if honoured(headers, url):
                findings.append(_finding(spec, control, (url, _http_location(url, status, headers), event)))
    except ProbeStop as stop:
        if findings:
            return finding.result(spec["id"], "failed", "P-01 stopped early: %s." % stop, findings)
        return finding.result(spec["id"], "could_not_check", "P-01 stopped: %s." % stop)
    if findings:
        return finding.result(spec["id"], "failed", "", findings)
    tested = ", ".join(urlsplit(url).hostname for url in candidates)
    return finding.result(spec["id"], "passed",
                          "P-01: the auth server refused every look-alike host it was offered (%s)." % tested)


def run_p01(base_url, candidates, specs=None, budget=DEFAULT_BUDGET):
    specs = specs if specs is not None else speclib.load_all(paths.CHECKS_DIR)
    recorder = activity.Recorder("probe")
    client = Client(base_url, budget=budget, recorder=recorder, check_id="AUTH-002")
    recorder.add("probe", "probe.approve", "Live test P-01 approved for %s, at most %d requests" % (client.host, budget),
                 check_id="AUTH-002")
    result = p01(client, specs["AUTH-002"], candidates)
    meta = {"probes": ["P-01"], "targets": [client.host], "requests": len(client.sent),
            "activity": recorder.events}
    return redact.redact_deep(finding.fragment("probe", [result], meta)), client


def _pairs(values):
    out = {}
    for value in values or ():
        if "=" not in value:
            raise ValueError("--param needs NAME=VALUE, such as id=42")
        name, _, given = value.partition("=")
        out[name.strip()] = given.strip()
    return out


def _supabase_key(env):
    """(the public key from STILLOPEN_SUPABASE_KEY or None, a refusal or None). A secret key is refused, naming the
    variable but never its value: the Supabase probes ask what an outsider can do."""
    value = ((os.environ if env is None else env).get("STILLOPEN_SUPABASE_KEY") or "").strip()
    if not value:
        return None, None
    kind = scan_supabase.key_kind(value)
    if kind == "secret":
        return None, ("Refusing to scan: STILLOPEN_SUPABASE_KEY holds a secret key. The live scan sends only the public "
                      "key every browser gets (sb_publishable_..., or the anon key).")
    if kind is None or any(ord(char) < 32 or ord(char) > 126 for char in value):
        return None, "Refusing to scan: STILLOPEN_SUPABASE_KEY is not a Supabase public key."
    return value, None


def scan_main(argv, stdout=None, env=None):
    stdout = stdout or sys.stdout
    parser = argparse.ArgumentParser(prog="probe.py scan", description="Ask the running app what the code says it "
                                                                       "allows, read-only.")
    parser.add_argument("--root", required=True, help="the project, whose code gives the routes")
    parser.add_argument("--base-url", required=True, help="the site, such as https://app.example.com")
    parser.add_argument("--api-base", help="the API, when it runs at another address (FastAPI routes go there)")
    parser.add_argument("--supabase-url", help="the Supabase project, such as https://<ref>.supabase.co (P-02, P-03); "
                                               "its public key comes from STILLOPEN_SUPABASE_KEY or the site's scripts")
    parser.add_argument("--snapshots", help="the provider snapshots folder (P-02 reads the Supabase policies there "
                                            "when the project has no migrations)")
    parser.add_argument("--confirm", action="append", default=[], help="each target host, typed out, as consent")
    parser.add_argument("--out", help="where to write the probe fragment")
    parser.add_argument("--probes", default=",".join(scan.PROBES), help="which probes (default: all of %s)"
                        % ", ".join(scan.PROBES))
    parser.add_argument("--param", action="append", default=[], help="NAME=VALUE for a path parameter")
    parser.add_argument("--route", action="append", default=[], help="only this route path (repeatable)")
    parser.add_argument("--app", help="in a project with several Next.js apps, the folder of the one --base-url "
                                      "serves, such as apps/web")
    parser.add_argument("--allow-unresolved", action="store_true",
                        help="also ask the routes named with --route whose code the scan could not follow to the end "
                             "(read their code first: the scan cannot show they only read)")
    parser.add_argument("--preview-url", action="append", default=[],
                        help="a preview deployment to ask for P-10 (repeatable; --confirm its host too)")
    parser.add_argument("--limit-route", action="append", default=[],
                        help="a GET route under a rate limit for P-07 (repeatable; default: the ones the code shows)")
    parser.add_argument("--resolver", choices=sorted(doh.RESOLVERS),
                        help="the DNS-over-HTTPS resolver P-08 asks (cloudflare: cloudflare-dns.com, google: dns.google; "
                             "--confirm its host too). Without it, P-08 asks no DNS")
    parser.add_argument("--host", action="append", default=[],
                        help="another hostname of the app for P-08: its certificate, and its page when its DNS points "
                             "at a platform (repeatable; --confirm it too)")
    parser.add_argument("--budget", type=int, default=probing.SCAN_BUDGET)
    parser.add_argument("--rate", type=float, default=1.0, help="requests a second (at most %d; a staging copy)"
                        % probing.MAX_RATE)
    parser.add_argument("--max-scripts", type=int, default=scan_bundle.MAX_SCRIPTS,
                        help="the most scripts P-04 reads from the site (default %d)" % scan_bundle.MAX_SCRIPTS)
    parser.add_argument("--dry-run", action="store_true", help="print the plan and send nothing")
    args = parser.parse_args(argv)
    names = [name.strip().lower() for name in args.probes.split(",") if name.strip()]
    unknown = [name for name in names if name not in scan.PROBES]
    if unknown:
        stdout.write("Unknown probe: %s (known: %s)\n" % (", ".join(unknown), ", ".join(scan.PROBES)))
        return 1
    key, refused = _supabase_key(env)
    if refused:
        stdout.write(refused + "\n")
        return 2
    bad = [name for name in args.host if not doh.valid_name(name)]
    if bad:
        stdout.write("--host needs a hostname, such as status.example.com (not %s).\n" % ", ".join(bad))
        return 1
    resolver_url = doh.RESOLVERS[args.resolver] if args.resolver else None
    hosts_ = scan.target_hosts(args.base_url, args.api_base, args.supabase_url, args.preview_url, resolver_url,
                               args.host)
    confirmed = {value.strip().lower() for value in args.confirm}
    missing = [host for host in hosts_ if host not in confirmed]
    if not hosts_ or "" in hosts_ or missing:
        stdout.write("Refusing to scan: --confirm must repeat each target host exactly (%s).\n"
                     % ", ".join(missing or hosts_))
        return 2
    unreadable = [host for host in hosts_ if not probing.host_name(host)]
    if unreadable:
        stdout.write("Refusing to scan: give each host in ASCII, a name in another script in its xn-- form (%s).\n"
                     % ", ".join(unreadable))
        return 2
    if not args.dry_run and not args.out:
        stdout.write("A scan needs --out, or --dry-run to print the plan only.\n")
        return 1
    try:
        if args.out:
            outfile.check_file(args.out)    # before any request: the result is never written through a link
    except outfile.LinkedOutput as exc:
        stdout.write("%s\n" % exc)
        return 2
    if args.budget < 1 or not 0 < args.rate <= probing.MAX_RATE:
        stdout.write("--budget needs 1 or more, and --rate a number above 0 and at most %d.\n"
                     % probing.MAX_RATE)
        return 1
    if args.allow_unresolved and not args.route:
        stdout.write("--allow-unresolved needs --route: name each route you read and want asked.\n")
        return 1
    if not 1 <= args.max_scripts <= MAX_SCRIPTS_LIMIT:
        stdout.write("--max-scripts needs a number from 1 to %d.\n" % MAX_SCRIPTS_LIMIT)
        return 1
    try:
        params = _pairs(args.param)
        ctx = context.Context(args.root, snapshots_dir=args.snapshots)
        accounts = probing.accounts_from_env(env)
        for url in (args.base_url, args.api_base) if accounts else ():
            parts = urlsplit(url or "")
            if parts.scheme == "http" and parts.hostname not in probing.LOCAL_HOSTS:
                raise ValueError("%s is plain http, where anyone on the way could read the test accounts' sessions: "
                                 "give its https address, or unset the STILLOPEN_..._TOKEN and _COOKIE variables"
                                 % parts.hostname)
        run = scan.Scan(ctx, args.base_url, args.api_base, accounts=accounts, budget=args.budget, rate=args.rate,
                        params=params, only=set(args.route), specs=speclib.load_all(paths.CHECKS_DIR),
                        max_scripts=args.max_scripts, supabase_url=args.supabase_url, supabase_key=key,
                        limit_routes=args.limit_route, preview_urls=args.preview_url, resolver_url=resolver_url,
                        extra_hosts=args.host, allow_unresolved=set(args.route) if args.allow_unresolved else (),
                        app=args.app)
    except (ValueError, OSError) as exc:
        stdout.write("Scan failed: %s\n" % exc)
        return 1
    lines, total = run.plan(names)
    given = ", ".join(sorted(accounts)) or "none"
    head = ["Live scan plan", "  Targets   %s" % ", ".join(run.hosts)]
    if run.app:
        head.append("  App       %s (the Next.js app at the site: only its routes are asked)" % run.app)
    head += [
            "  Accounts  %s (from the environment; never written down)" % given]
    if run.supabase is not None:
        head.append("  Supabase  %s, with the site's public key (%s; never written down)" % (
            run.supabase.host, "from STILLOPEN_SUPABASE_KEY" if key else "the one P-04 reads from the site's scripts"))
    if run.resolver is not None:
        head.append("  Resolver  %s, for P-08's DNS questions (it learns which names were asked)" % run.resolver.host)
    head += ["  Routes    %d GET route%s in the code; %d asked, %d of them for a signed-in user" % (
        run.in_code, "" if run.in_code == 1 else "s", len(run.routes), len(run.user_routes()))] + run.route_lines()
    pace = "no wait (this machine)" if run.site.interval == 0 else "%.1f a second" % (1 / run.site.interval)
    tail = ["  At most %d requests (budget %d), %s; GET, HEAD and OPTIONS only." % (min(total, args.budget),
                                                                                  args.budget, pace)]
    stdout.write(redact.redact_text("\n".join(head + lines + tail)) + "\n")     # it quotes what the code says
    if args.dry_run:
        return 0
    run.recorder.add("probe", "probe.approve", "Live scan approved for %s, at most %d requests" % (
        ", ".join(run.hosts), args.budget))
    try:
        fragment = run.run(names)
        jsonio.dump(fragment, args.out)
    except Exception as exc:  # noqa: BLE001 - only the kind is told: a message can hold what the target sent
        stdout.write("Scan failed: %s\n" % type(exc).__name__)
        return 1
    failed = sum(1 for result in fragment["checks"] for _f in result["findings"])
    states = fragment["meta"]["routes"]
    stdout.write("Sent %d requests; %d finding%s. Routes: %d only read, %d change data on a GET, %d could not be "
                 "followed; %d asked. Wrote %s\n" % (
                     fragment["meta"]["requests"], failed, "" if failed == 1 else "s", states["reads"],
                     len(states["writes"]), len(states["unresolved"]), states["asked"], args.out))
    return 0


SCAN_USAGE = """The live scan: probe.py scan --root PROJECT --base-url URL [--api-base URL] [--supabase-url URL]
    --confirm HOST [--confirm HOST] (--out FILE | --dry-run) [--probes p04,p02,p05,...] [--param NAME=VALUE]
    [--route PATH [--allow-unresolved]] [--app FOLDER] [--budget N] [--rate N] [--max-scripts N] [--preview-url URL]
    [--limit-route PATH] [--resolver cloudflare|google] [--host HOST].
    probe.py scan --help says more."""


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "scan":
        return scan_main(argv[1:])
    parser = argparse.ArgumentParser(description="Run a read-only stillopen probe.", epilog=SCAN_USAGE,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("probe", choices=["p01"])
    parser.add_argument("--base-url", required=True, help="the auth server, such as https://<ref>.supabase.co")
    parser.add_argument("--confirm", required=True, help="the target host, typed out, as consent")
    parser.add_argument("--out", required=True)
    parser.add_argument("--snapshots", help="folder with supabase.json, to derive candidates")
    parser.add_argument("--candidate", action="append", default=[], help="a redirect target to test")
    parser.add_argument("--budget", type=int, default=DEFAULT_BUDGET)
    args = parser.parse_args(argv)
    host = (urlsplit(args.base_url).hostname or "").lower()
    if not host or args.confirm.strip().lower() != host:
        print("Refusing to probe: --confirm must repeat the target host exactly (%s)." % host, file=sys.stderr)
        return 2
    if not probing.host_name(host):
        print("Refusing to probe: give the host in ASCII, a name in another script in its xn-- form (%s)." % host,
              file=sys.stderr)
        return 2
    try:
        outfile.check_file(args.out)
    except outfile.LinkedOutput as exc:
        print(str(exc), file=sys.stderr)
        return 2
    candidates = list(args.candidate)
    if not candidates:
        try:
            candidates = snapshot_candidates(args.snapshots)
        except ValueError as exc:
            print("Refusing to read the snapshot: %s." % exc, file=sys.stderr)
            return 2
    fragment, _client = run_p01(args.base_url, candidates or default_candidates(), budget=args.budget)
    jsonio.dump(fragment, args.out)
    return 0


def snapshot_candidates(snapshots, root=None):
    """P-01's candidates from the Supabase snapshot in a folder, or [] without one. A snapshot named inside the project
    (root, by default the working folder) whose real path is outside it raises ValueError and is never read."""
    path = os.path.join(snapshots, "supabase.json") if snapshots else ""
    if not path or not os.path.isfile(path):
        return []
    from checks import auth_002
    return candidates_from_allowlist(auth_002.allowlist(jsonio.load(context.guarded(path, root))) or [])


if __name__ == "__main__":
    sys.exit(main())
