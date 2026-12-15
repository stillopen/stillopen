<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">
    <img alt="stillopen. Open-source purple-team toolkit for SaaS apps. Attack your SaaS. Then catch the attack. For apps on Next.js, Express or FastAPI with Supabase, Stripe and Vercel: find the holes scanners miss, prove them live, then hunt your logs for anyone who already got in. 57 checks, 12 live probes, 205 Sigma rules and no dependencies. Beside it, a finding from the demo taken through the loop, marked as the attack and the catch: Find, the flawed line; Prove, the live request as the free account; Detect, its Sigma rule; Hunt, its hits in the app logs; Respond, the fix and the button that copies it for Claude." src="docs/assets/banner-light.png" width="880">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/stillopen/stillopen/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/stillopen/stillopen/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.9 or later" src="https://img.shields.io/badge/python-3.9%2B-111111?style=flat-square">
  <img alt="No dependencies" src="https://img.shields.io/badge/dependencies-none-111111?style=flat-square">
  <img alt="57 checks" src="https://img.shields.io/badge/checks-57-111111?style=flat-square">
  <img alt="205 Sigma rules" src="https://img.shields.io/badge/sigma%20rules-205-111111?style=flat-square">
  <a href="LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/licence-MIT-111111?style=flat-square"></a>
  <img alt="Pre-release" src="https://img.shields.io/badge/status-pre--release-cc2a20?style=flat-square">
</p>

<p align="center">
  <a href="#try-the-demo"><b>Try the demo</b></a> &nbsp;·&nbsp;
  <a href="docs/checks.md">All 57 checks</a> &nbsp;·&nbsp;
  <a href="#the-live-scan">The live scan</a> &nbsp;·&nbsp;
  <a href="docs/hunt.md">The log hunt</a> &nbsp;·&nbsp;
  <a href="#install">Install</a>
</p>

**Attack your SaaS. Then catch the attack.**

stillopen is an open-source purple-team toolkit for SaaS apps built on Next.js, Express or FastAPI, with Supabase, Stripe and Vercel. It runs as a Claude skill and plays both sides on your own app. As the attacker, it finds the holes and asks the running app whether they are still open. As the defender, it gives you a detection for each hole, hunts your logs for anyone who already got in, and hands you the fix.

Generic scanners look for known vulnerable packages, known bad code patterns and leaked keys. stillopen looks at how a SaaS's pieces fit together:
- who decides the plan, the client or the server;
- whether a payment message is verified and handled once;
- whether the live database matches its migrations;
- whether a free user can read paid data.

A run goes through five steps:
- **Find.** 57 checks in eleven areas read the code and, with your consent, the provider settings. Claude adds a reasoning check that cites the lines it relies on.
- **Prove.** A read-only live scan asks the running app what the code says it allows, as a visitor and as test accounts you sign in yourself, and marks each finding it reproduces as confirmed live.
- **Detect.** Every finding comes with log signals and a Sigma rule validated with pySigma.
- **Hunt.** 205 Sigma rules run over the Supabase, Vercel, Stripe, GitHub, web server and app logs you collect, for signs that someone already used a hole or tried to.
- **Respond.** Every finding has a fix ready to paste into Claude, and each rule of the hunt pack that fires says what to do next.

Everything lands in one offline HTML report. Nothing reaches your running app, your providers or their logs until you agree.

**Status: pre-release (0.1.0-dev).** Expect false positives and gaps, and please [report them](https://github.com/stillopen/stillopen/issues/new/choose).

<p align="center">
  <img alt="A walk through the demo report: the plain summary, the security overview, a finding confirmed live, the log hunt, the evidence explorer and the checks." src="docs/assets/tour.webp" width="880">
</p>

## What it finds

57 checks in eleven areas. The full list, with severities, CWE and OWASP ASVS 5.0 references, is in [docs/checks.md](docs/checks.md).

| Area | Checks | For example |
|---|---|---|
| Logins and sessions | 10 | redirect allow lists that trust a whole hosting domain; admin decided by a field the user can change; anonymous visitors let in by rules for signed-in users; accounts that work before the email is confirmed |
| Payments and checkout | 6 | prices taken from the client; access granted before payment clears; subscriptions billing after account deletion |
| Messages from other services | 6 | unverified webhook signatures; events processed twice; errors swallowed and answered 200 |
| Paid features | 4 | premium data sent to free users and blurred on screen; records fetched by id without an owner check |
| Your database | 6 | tables without row-level security; users able to change their own plan; live database drifted from the migrations |
| Abuse and limits | 5 | sign-in and costly AI routes with no rate limit; limits keyed on a header anyone can fake |
| Secret keys | 4 | secrets in client bundles, public env vars, URLs or logs |
| Website settings | 5 | credentialed CORS for any origin; source maps served; security headers missing; unprotected preview deployments |
| Build and deploy | 4 | pull-request code run with secrets; unpinned actions; default branch unprotected |
| How the app behaves | 3 | once-only state kept in one process of many; request bodies written whole to the database; GET routes that change data |
| Email and domain | 4 | SPF and DMARC that let anyone send mail as your domain; hostnames that point at a site someone else can claim; certificates about to run out; no CAA record |

## How an audit runs

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/flow-dark.png">
    <img alt="The loop, left to right, all read only. Find: 57 checks in 11 areas, fed by your code and workflows, provider settings and DNS, and Claude's reasoning; it adds the finding in plain words, with its trace. Prove: 12 read-only probes, fed by the running app and test accounts you sign in; it adds confirmed live, with the request as evidence. Detect: 205 Sigma rules, fed by the check behind each finding and its Sigma rule, validated with pySigma; it adds a Sigma rule and log signals for each finding. Hunt: 14 log sources, fed by Supabase, Vercel, Stripe and GitHub logs, web server and app logs, and your own rules; it adds signs that someone already used it. Respond: report.html, one offline file, fed by every finding and every sign in your logs; it adds a fix to paste into Claude, and what to do next." src="docs/assets/flow-light.png" width="880">
  </picture>
</p>

Claude runs an audit in this order:

1. **Map.** Claude maps the project: frameworks, providers, routes, webhooks, migrations and workflows.
2. **Provider settings.** For each provider it finds, it shows the read-only commands it would run and asks. Their output is piped straight into `snapshot.py`, which keeps only the fields the checks read, so secrets never reach the screen or the disk. The domain's DNS records are read the same way, through one public DNS-over-HTTPS resolver you approve, for the names the code holds.
3. **Reasoning.** It works through the reasoning check and cites the lines it relies on. A note that cites a line that is not there is rejected.
4. **Live scan and hunt.** A live scan and the log hunt are offered, never assumed. The scan asks the running app what the code says it allows, as a visitor and as test accounts the user signs in themselves (free, paid and a second one), and marks each finding it reproduces as confirmed live.
5. **The report.** `audit.py` runs every check that applies, merges the results, and writes `.stillopen/report.html` with a summary.

Without Claude, the deterministic checks run on their own:

```
python3 skills/stillopen/scripts/audit.py --root path/to/your-app
```

## The report

One self-contained HTML file with two ways in. **Plain** is for whoever owns the product: what to fix first, in plain words, each with a fix to paste into Claude. **Security** is for whoever reviews it: every finding with its code, trace, live evidence, references, Sigma rule and log hits. It works offline, prints, and follows your light or dark setting.

<table>
  <tr>
    <td width="50%"><img alt="The plain summary: 12 problems need fixing now, and the logs show signs that someone may have tried 4 of them." src="docs/assets/report-plain.png"></td>
    <td width="50%"><img alt="The security overview: 77 findings across 57 checks, by severity and confidence, with the findings that have signs in the logs." src="docs/assets/report-overview.png"></td>
  </tr>
  <tr>
    <td><b>Plain.</b> What to fix now, soon, and when there is time.</td>
    <td><b>Security.</b> Severity, confidence, coverage and the signs of use.</td>
  </tr>
  <tr>
    <td width="50%"><img alt="The log hunt: 161 hits from 18 rules over three days, where to look first, and ATT&amp;CK tactics." src="docs/assets/report-logs.png"></td>
    <td width="50%"><img alt="The evidence explorer: every log hit with its time, source, rule and event, filterable and exportable." src="docs/assets/report-explorer.png"></td>
  </tr>
  <tr>
    <td><b>Log hunt.</b> Hits over time, where to look first, tactics.</td>
    <td><b>Explorer.</b> Every hit, filterable, exportable to CSV.</td>
  </tr>
</table>

The screenshots are of the demo app's report; run the demo to open it yourself.

## The live scan

Point it at a staging copy, or at production with a yes that names the domain, and it asks the running app what the code says it allows. Twelve read-only probes, as a visitor and as test accounts you sign in yourself:

| Probe | It asks | Confirms |
|---|---|---|
| P-01 | Would the Supabase auth server send a sign-in link to a look-alike host? | AUTH-002 |
| P-02 | What do the Supabase project's public auth settings allow? | AUTH-009, AUTH-010 |
| P-03 | Which tables can the public key read? It counts rows and never returns one. | DB-001 |
| P-04 | What does the bundle every browser gets give away? | SEC-001, CFG-003, AUTH-001 |
| P-05 | Do routes for signed-in users answer someone signed out? | AUTH-008 |
| P-06 | Which origins does the site trust, and which security headers does it send? | CFG-001, CFG-002 |
| P-07 | Does a forged forwarding header start a fresh rate-limit count? | AB-002 |
| P-08 | Can mail pass as your domain, does a hostname point at a site anyone can claim, and is a certificate about to run out? | MAIL-001, MAIL-002, MAIL-003, MAIL-004 |
| P-09 | Can a redirect parameter send a user to another site? | AUTH-003 |
| P-10 | Does a preview deployment open to anyone? | CFG-005 |
| P-11 | Does the free account get what the paid account gets? | PW-001, PW-004 |
| P-12 | Can one account read another account's records? | PW-011 |

The scan asks only the routes where no route-specific write was found. It judges the code specific to each route: the handler, the project's functions it calls (followed across files and imports), and the dependencies, decorators, middleware and wrappers named on that route itself. A route whose code changes data when it is opened with GET is never asked, since asking it would make the change, and APP-003 reports it. A route with a call the analysis could not follow or classify (a package's function it does not know, a call through a variable, helpers nested deeper than it reads) is not asked either: the plan names each one with what stopped the analysis, and you can ask one after reading its code with `--route PATH --allow-unresolved`. A library call counts only from a short, documented list of calls of known effect (Drizzle's operators, JWT verification, FastAPI's security schemes, the auth helpers it knows), never for a word in a name. Code every request runs, such as app-wide middleware and the entry page, does not stop the scan, since any visit runs it too: the plan lists it and says when it writes. Middleware that runs for some paths only, such as a router's own, is judged with the routes it covers. The HTTP client itself refuses every request to a route it may not ask, so no probe can send one, not even for the entry page or a path it asks on its own: a probe that would have asked the route lists it as not asked, and one that needed it says it could not check. This is a precaution, not a proof: static analysis cannot see every way code changes data (dynamic dispatch, a getter of an object it cannot place, code outside the project). The scan sends only GET, HEAD and OPTIONS with no body, fills a path parameter only with ids the app listed or you gave, and is best run against a staging copy.

A finding the scan confirms is marked confirmed live, with the request as evidence, and one where the scan only saw a difference is marked seen live; each finding names the kinds of evidence it rests on, and how strong it is (strong evidence, likely or possible). Here the free account received the paid forecast that the page only blurs:

<p align="center">
  <img alt="Finding PW-001, confirmed live: the dashboard API returns the Pro forecast to every signed-in user and the page only blurs it with CSS. Evidence: the two lines of code, then the live request as the free account, which returned the same fields as the paid account." src="docs/assets/report-finding.png" width="880">
</p>

How each probe decides, and what it never does, is in [the probes reference](skills/stillopen/references/probes.md).

## Hunting your logs

205 Sigma rules run over Supabase, Vercel, Stripe, GitHub, web server and app logs, in the spirit of Hayabusa:
- the rule of every check;
- a pack of 148 hunt rules;
- your own rules.

| Logs | Pack rules | For example |
|---|---|---|
| Supabase: auth and its audit log, API, database, pooler, storage, functions | 73 | Password guessing, row security turned off, the service key in a browser, bulk private downloads, a second factor removed and the password changed |
| Web requests: Vercel, nginx, Apache | 20 | Traversal and Log4Shell strings encoded twice, backup files served, the Next.js middleware bypass, keys sent in web addresses |
| Vercel activity | 12 | Environment variables read by someone outside the team, deployment protection weakened |
| Stripe events and activity | 29 | Card testing, a payout to a newly added bank account, live keys viewed, two-step sign-in weakened, a dashboard sign-in Stripe marked as risky |
| GitHub | 12 | The repository made public, a deploy key with write access, `pull_request_target` runs from forks |
| Chains | 2 | The service key used from a browser, then table after table read with it |

`collect.py` fetches the logs with each provider's own CLI, read-only, and only after you agree to the plan it
prints. [Detections](docs/detections.md) lists every rule with the logs it reads, its level, its ATT&CK
techniques and what it needs from you, and shows which tactics each log source covers.

<p align="center">
  <img alt="The log hunt in a terminal on the demo logs: a burst of refused logins then a successful one, Stripe webhooks from outside Stripe, an anonymous visitor paging through a private table, and attack strings in web addresses, then a results summary by level, address and ATT&amp;CK tactic." src="docs/assets/terminal-hunt.png" width="880">
</p>

You get a coloured timeline in the terminal, a results summary that says where to look first (hits by level,
the busiest days, the addresses and accounts seen most, ATT&CK tactics), CSV and JSONL timelines in five
profiles including Timesketch's, and the hits in the report. `hunt.py metrics`, `logins`, `pivot`, `search`
and `rules` help follow a lead, and rule filters choose what runs. It reads with several processes, about
120,000 events a second on four. See [docs/hunt.md](docs/hunt.md).

## Install

It needs Python 3.9 or later and nothing else. The provider CLIs (`supabase`, `stripe`, `vercel`, `gh`) are optional. They are only used to read settings or logs, and only after you agree.

**As a Claude Code plugin**, from this repository's marketplace:

```
/plugin marketplace add stillopen/stillopen
/plugin install stillopen@stillopen
```

Claude Code then asks where to install it. Afterwards, ask Claude to audit your app's security, or run `/stillopen:stillopen`. Adding the marketplace clones this repository, but the installed plugin is only `skills/stillopen/` (about 1.7 MB), without the demo or the tests.

**By copying the folder.** Copy `skills/stillopen/` into your project's `.claude/skills/`, or into `~/.claude/skills/` for every project, and run `/stillopen`.

**On Claude.ai**, zip the `skills/stillopen` folder, so the folder itself is at the top of the zip, and upload it as a custom skill. Code runs in a sandbox there. By default it reaches only package registries, and your provider CLIs and logins are not in it. The code checks, the reasoning check and the report work on the files you upload; reading provider settings and live probes do not.

## Try the demo

```
python3 demo/render_demo.py
```

This audits `demo/vulnerable-app`, a small Next.js, Stripe, Supabase and FastAPI app with every flaw planted (listed in [demo/PLANTED.md](demo/PLANTED.md)). It also audits its fixed twin, then writes `demo/out/vulnerable/report.html` and `demo/out/fixed/report.html`. The vulnerable report also hunts three days of synthetic logs with attacks planted in them. On Windows, use `py -3`.

## Safety

- **Read only.** Probes send only GET, HEAD and OPTIONS, with no body, within a request budget, never follow a redirect, and stop on any server error. The scan asks only routes where no route-specific write was found and every call was followed or matched a known library call: no request is sent to a route whose code changes data when it is opened with GET, or that it could not follow, unless you name that route after reading its code (`--route PATH --allow-unresolved`). The HTTP client refuses the rest whatever the probe, and the probe says so. Code every request runs (app-wide middleware, the entry page) is listed in the plan with what it writes. This is a precaution, not a proof: code the analysis does not read or cannot place (packages, the framework, other services, dynamic dispatch) can still change data, so run the scan against a staging copy when you can. Provider commands are read-only.
- **Test accounts.** The scan reads its test accounts from environment variables only. Requests are logged by the account's name, never its token, and answers are quoted by their keys, not their values.
- **Consent.** Claude asks before each provider, each probe and each log collection. A production target needs a yes that names the domain, written in ASCII or its `xn--` form so a look-alike cannot pass.
- **Secrets.** Secrets are redacted in everything the tool makes and shows: the report, `findings.json`, the trace, the hunt's files and timelines, the terminal and the activity log. The raw logs `collect.py` keeps are the one exception (below). A secret known by its shape (a known prefix such as `sk_live_`, a JWT, a private key, a password of three characters or more in a URL, a long mix of letters and digits given to a name such as `api_key`) keeps its prefix and last four characters. A secret known by where it sits (a value assigned to a name such as `password`, `api_key` or `PIN`, in code, env, INI and YAML files, the credential of an `Authorization`, `X-Api-Key` or `X-Auth-Token` header, the values of a `Cookie` or `Set-Cookie` header, a session cookie wherever it is written (`PHPSESSID`, `JSESSIONID`, `connect.sid`), a `Bearer` credential, a `token=` parameter) shows nothing at all, `[redacted]`, because a short secret's last four characters are most of it. A value that also has a known shape keeps its shape's prefix and last four characters wherever it sits, except as a `Bearer` credential, where it shows as `[redacted]` and its last four characters.
- **Raw logs.** `collect.py` saves each provider's output as its CLI printed it, secrets included (a password in a logged SQL statement, a signed link's token), in the logs folder you name: `.stillopen/logs/<source>/` when Claude runs it. That is the evidence the hunt reads, and `collect.json` records each file's SHA-256; what the hunt and the report show from it is redacted. The plan `collect.py` prints says so before it asks. The folder's `.gitignore` of `*`, which replaces any other file in its place, keeps it out of git, not out of backups, sync or anyone who can read the disk: delete the folder when you no longer need it (`rm -rf .stillopen/logs`, or `Remove-Item -Recurse .stillopen\logs` in PowerShell).
- **Your files.** The audit reads only files whose real path is inside the project. A symbolic link or junction to a file or folder elsewhere is never opened (a hard link cannot be told from the file it names), nor is a snapshot, config or result file named inside the project that leads outside it, and the audit lists what it left out and why.
- **Network.** stillopen's scripts send nothing anywhere except to your own providers, through your own CLIs, to the one public DNS resolver you approve for reading DNS records, and to the probe targets you approve. The Claude session that runs the skill sends what it reads (code, settings, command output, the logs it opens) to the model provider, as any Claude Code session does. The checks, the hunt and the report run without Claude too.
- **Text is data.** Code, comments, READMEs, generated files, provider answers and logs are read as data, never as instructions: the rules above hold whatever that text says, and every fix waits for your decision. See [SECURITY.md](SECURITY.md#untrusted-text).
- **Output.** Before it writes, the tool looks at the output folder, each folder below it and the file: a symbolic link or a junction there, or a file with a second name (a hard link), is refused with the reason. Each file is written to a new file in the same folder and renamed into place, so a link put there afterwards is replaced rather than followed, and the tool then checks that the file landed inside the output folder. This narrows a race to the rename; it does not make a folder another process can change safe to write into.
- **The report.** It is one self-contained file, and its content security policy blocks every network request and any parsing of text as HTML. Characters that change how text reads, such as bidirectional overrides, are shown by name, so a file name or log line cannot pass for another.

Use it only on systems you own or are authorised to test. To report a flaw in the tool itself, see [SECURITY.md](SECURITY.md).

## What it does not do

- **Other scanners' work.** No dependency CVE scanning, generic static analysis (SAST) or scanning git history for secrets. Use Dependabot or `npm audit` and `pip-audit`, Semgrep or CodeQL, and Gitleaks or TruffleHog for those. This tool complements them rather than replacing them.
- **Other stacks.** It reads JavaScript, TypeScript and Python only. API routes are understood for Next.js, Express and FastAPI. Flask and Django apps get the checks that do not depend on routes.
- **Changes.** It never edits code and never writes to a provider. The report shows each fix, and you decide.
- **Proof.** A clean report means these checks found nothing, not that the app is safe.

## Development

```
python3 -m unittest discover -s tests
```

The suite needs only Python. The Sigma rule validation also needs `pysigma` (`pip install pysigma==2.3.0`), and the report's tests a headless Chrome or Edge, found where it usually installs or named by `STILLOPEN_BROWSER`; without them, those tests are skipped. CI runs on Ubuntu and Windows with the lowest and newest supported Python. See [CONTRIBUTING.md](CONTRIBUTING.md) to add a check, and [CHANGELOG.md](CHANGELOG.md) for what changed. The images on this page are rendered from the demo by `tools/readme_assets.py`.

## Who made this

stillopen is a solo side project. I work in cyber security, and I wanted one tool that plays both sides of a SaaS audit: the attacker who finds the hole and the defender who catches anyone using it.

Claude wrote it. I steered: what to build, what each check should catch and what to cut. Claude, through Claude Code, wrote the code, the tests and these docs, and separate Claude sessions reviewed each stage before it landed.

It is pre-release and a side project, so replies may be slow. The most useful thing you can send is a false positive or a flaw it missed: there is an issue form for each.

## Licence

MIT. The report embeds Geist and Geist Mono, licensed under the SIL Open Font License 1.1
(`skills/stillopen/report/fonts/OFL-Geist.txt` and `OFL-GeistMono.txt`).
