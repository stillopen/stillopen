# stillopen

Security audit for SaaS applications built on Next.js, Express or FastAPI with Supabase, Stripe and Vercel.

<p>
  <a href="https://github.com/stillopen/stillopen/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/stillopen/stillopen/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://stillopen.github.io"><img alt="Measurements at stillopen.github.io" src="https://img.shields.io/badge/measurements-stillopen.github.io-555555?style=flat-square"></a>
  <img alt="Python 3.9 or later" src="https://img.shields.io/badge/python-3.9%2B-555555?style=flat-square">
  <img alt="No dependencies" src="https://img.shields.io/badge/dependencies-none-555555?style=flat-square">
  <img alt="75 checks" src="https://img.shields.io/badge/checks-75-555555?style=flat-square">
  <img alt="223 Sigma rules" src="https://img.shields.io/badge/sigma%20rules-223-555555?style=flat-square">
  <a href="LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/licence-MIT-555555?style=flat-square"></a>
  <img alt="Pre-release" src="https://img.shields.io/badge/status-pre--release-b35900?style=flat-square">
</p>

stillopen looks for flaws specific to this stack: authorization decided on the client, webhooks that are not verified or not idempotent, tables without row-level security, paywalls enforced only in the UI, prices taken from the client, and CI workflows that expose secrets to untrusted code. It runs as a Claude Code skill or as a command-line tool, on the Python 3.9+ standard library alone.

| Stage | What it does |
|---|---|
| Static analysis | 75 checks in thirteen areas over source code, SQL migrations, CI workflows and, with consent, provider settings and DNS records. Each check is mapped to CWE and OWASP ASVS 5.0. |
| Live verification | 12 read-only probes (GET, HEAD and OPTIONS) test findings against a running deployment, unauthenticated and as test accounts. |
| Detection | Each check has log signals and a Sigma rule, validated with pySigma 2.3.0. |
| Log hunting | 223 Sigma rules run over Supabase, Vercel, Stripe, GitHub, web server and application logs. |
| Reporting | `findings.json` and one offline HTML report, with traces, live evidence, remediation and detections. |

**Status: pre-release (0.2.0).** Expect false positives and gaps. On public repositories the checks were never tuned against, about 40% of findings have been true so far, and the route checks (AUTH-008, APP-003 and PW-011) about 6%: read their findings as leads. The measurements are at [stillopen.github.io](https://stillopen.github.io). Please [report false positives](https://github.com/stillopen/stillopen/issues/new/choose) you find.

[Quick start](#quick-start) · [Coverage](#coverage) · [Measured on public code](#measured-on-public-code) · [How an audit runs](#how-an-audit-runs) · [Live verification](#live-verification) · [Log hunting](#log-hunting) · [Report](#report) · [Safety](#safety) · [Scope and limitations](#scope-and-limitations)

## Quick start

It needs Python 3.9 or later. The provider CLIs (`supabase`, `stripe`, `vercel`, `gh`) are optional and used only to read settings and logs, after you agree.

As a Claude Code plugin:

```
/plugin marketplace add stillopen/stillopen
/plugin install stillopen@stillopen
```

Then ask Claude to audit the project, or run `/stillopen:stillopen`. Claude maps the project, asks before reading each provider's settings, before any live probe and before collecting logs, and writes `.stillopen/report.html`. The installed plugin is only `skills/stillopen/` (about 1.7 MB), without the demo or the tests.

Without Claude, the deterministic checks run on their own:

```
python3 skills/stillopen/scripts/audit.py --root path/to/your-app
```

In GitHub Actions, the repository's action runs the same checks and sends the findings to code scanning as SARIF, where they show in the Security tab and on the lines a pull request changes:

```yaml
permissions:
  contents: read
  security-events: write   # to upload to code scanning
jobs:
  stillopen:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: stillopen/stillopen@main   # pin it to a commit, as you would any action
        with:
          baseline: .stillopen-baseline.json   # optional: leave out the findings you already know
          fail-on: high                        # optional: fail on a new finding this severe
          changed-only: true                   # optional: on a pull request, judge only the lines it changes
```

It reads the code and runs nothing from it. The run's summary page lists the findings in a table, worst first, each linked to its line; with `changed-only`, the table and `fail-on` keep to findings on lines the pull request adds or edits (in a private repository the base branch is fetched with the checkout's credentials, so leave `persist-credentials` on for it, or every finding counts). `sarif.py` does the conversion on its own as well (`python3 skills/stillopen/scripts/sarif.py .stillopen/findings.json --out stillopen.sarif`); `--write-baseline .stillopen-baseline.json` records today's findings, so a check that is wrong about your code says so once, not on every pull request. Findings with no file location, such as provider settings, stay in the HTML report.

To see a full report first, run the demo (on Windows, `py -3`):

```
python3 demo/render_demo.py
```

It audits `demo/vulnerable-app`, a small Next.js, Stripe, Supabase and FastAPI app with known flaws planted ([demo/PLANTED.md](demo/PLANTED.md)), and its fixed twin, and writes `demo/out/vulnerable/report.html` and `demo/out/fixed/report.html`. The vulnerable run also hunts three days of synthetic logs with 21 attacks planted in them; PLANTED.md lists each with the flaw it uses and the rules that must find it.

<details>
<summary>Other ways to install</summary>

- **Skill folder.** Copy `skills/stillopen/` into your project's `.claude/skills/`, or into `~/.claude/skills/` for every project, and run `/stillopen`.
- **Claude.ai.** Zip the `skills/stillopen` folder, with the folder itself at the top of the zip, and upload it as a custom skill. Code runs in a sandbox there that reaches only package registries by default, without your provider CLIs or logins, so the code checks, the reasoning check and the report work on the files you upload, and provider settings and live probes do not.

</details>

## Coverage

75 checks in thirteen areas:

| Area | Checks | Examples |
|---|---|---|
| Authentication and sessions | 13 | Redirect allow lists that admit a shared hosting domain; open redirects; admin decided by a field the user can change; anonymous sign-ins admitted by policies for signed-in users; accounts usable before the email is confirmed; MCP servers whose sign-in lets callers without a key through; an outage answered as a refused sign-in |
| Payments and checkout | 7 | Prices taken from the client; access granted before payment settles; subscriptions still billing after account deletion; refunds called done before the money has moved |
| Webhooks | 6 | Signatures not verified; repeated events processed again; errors swallowed and answered with 200 |
| Paywall and access control | 5 | Premium data sent to free users and hidden only in the UI; records fetched by id without an ownership check (IDOR); paid screens decided from the plan column while the server reads the subscription |
| Database and row-level security | 7 | Tables without row-level security; users able to change their own plan or role; live database drifted from the migrations; queries that ask for more rows than the API returns |
| Rate limiting and abuse | 5 | No rate limit on sign-in or on costly AI routes; limits keyed on a header anyone can set |
| Secrets | 4 | Secrets in client bundles, public env vars, URLs or logs |
| Web configuration | 5 | Credentialed CORS for any origin; source maps served; missing security headers; unprotected preview deployments |
| CI/CD | 7 | Pull-request code run with secrets; untrusted text in CI scripts; unpinned actions; default branch unprotected; security tests that never run in CI; open Dependabot alerts |
| Application logic | 3 | Once-only state kept in one process of many; request bodies written whole to the database; GET routes that change data |
| Personal data and consent | 7 | Agreement to new terms recorded when a session starts instead of when the person accepts; a data export that leaves out tables; private messages in push notifications; a privacy page that promises what the code does not do |
| Mobile apps | 2 | Sessions kept in a phone's plain storage; an iPhone app's privacy manifest missing or not built into it |
| Email and DNS | 4 | SPF and DMARC that permit spoofing; dangling CNAMEs (subdomain takeover); certificates near expiry; no CAA record |

The catalogue, with severities, CWE and OWASP ASVS 5.0 references, is in [docs/checks.md](docs/checks.md). Each check has its own document with the exploit path, the fix, the log signals and the Sigma rule.

## Measured on public code

The checks are measured on public repositories, each pinned to a commit, with a verdict on every finding: true or false positive. A held-out set is picked by a fixed script before any check runs on it, run once, and labelled before any check changes. Fixes are made against the tuning set only, and a fix must keep every labelled true positive: `tools/bench_checks.py score` fails when one is lost. The verdicts are drafts by Claude, none yet confirmed by a person, and they stay private because they describe flaws that may not be fixed yet.

Five held-out sets so far, 72 repositories and 1,927 labelled findings. The share of each check's findings that were true, for the checks with 40 findings or more:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/measured-dark.png">
    <img alt="Share of findings that were true on 5 held-out sets of 72 public repositories, by check: AUTH-003 (redirects to a target taken from the request) 95% of 61 findings; PAY-002 (access granted on checkout completion without a paid status) 94% of 48 findings; CI-003 (third-party actions not pinned to a commit) 91% of 113 findings; WH-003 (webhook events processed again when repeated) 84% of 50 findings; SEC-004 (secrets in urls or log lines) 74% of 168 findings; CFG-004 (raw error messages sent to callers) 57% of 451 findings; AB-003 (costly routes with no rate limit) 51% of 57 findings; PW-011 (records fetched by id with no owner check) 21% of 57 findings; AUTH-008 (writing routes with no check of who is calling) 8% of 213 findings; DB-005 (privileged database functions anyone can call) 7% of 91 findings; DB-001 (tables without row-level security, or policies always true) 5% of 81 findings; APP-003 (GET routes that change data) 3% of 336 findings. Every check: 40% of 1,927 findings." src="docs/assets/measured-light.png" width="880">
  </picture>
</p>

<details>
<summary>The numbers</summary>

| Check | What it looks for | Findings | True |
|---|---|--:|--:|
| AUTH-003 | Redirects to a target taken from the request | 61 | 95% |
| PAY-002 | Access granted on checkout completion without a paid status | 48 | 94% |
| CI-003 | Third-party actions not pinned to a commit | 113 | 91% |
| WH-003 | Webhook events processed again when repeated | 50 | 84% |
| SEC-004 | Secrets in URLs or log lines | 168 | 74% |
| CFG-004 | Raw error messages sent to callers | 451 | 57% |
| AB-003 | Costly routes with no rate limit | 57 | 51% |
| PW-011 | Records fetched by id with no owner check | 57 | 21% |
| AUTH-008 | Writing routes with no check of who is calling | 213 | 8% |
| DB-005 | Privileged database functions anyone can call | 91 | 7% |
| DB-001 | Tables without row-level security, or policies always true | 81 | 5% |
| APP-003 | GET routes that change data | 336 | 3% |
| Every check | | 1,927 | 40% |

</details>

The five sets came out at 31%, 66%, 22%, 18% and 39%: one repository's conventions can make most of a set's findings, so the sets added up are the better estimate. The checks at the bottom of the chart read the shape of the code and miss guards they do not recognise, so their findings are leads to read, not results. Each set's causes have since been fixed against the tuning set, now 96 repositories at 54% true, a figure that is optimistic because the checks were fixed against it.

Labelling also finds real flaws in public projects: administrator rights a user can grant themselves through a database policy, password reset links returned in the response, credit and plan functions anyone can call, and records any signed-in user can read. They are reported to the maintainers privately first and written up only after a fix or 90 days ([disclosure policy](https://stillopen.github.io/disclosure/)).

The write-ups:

- [Measuring the checks on 24 public repositories](https://stillopen.github.io/2026/12/measuring-the-checks-on-24-public-repositories/)
- [Held-out results: 31% on code the checks had never seen](https://stillopen.github.io/2026/12/held-out-results/)
- Further held-out sets: [second](https://stillopen.github.io/2026/12/second-held-out-set/), [third](https://stillopen.github.io/2026/12/third-held-out-set/), [fourth](https://stillopen.github.io/2026/12/fourth-held-out-set/) and [fifth](https://stillopen.github.io/2026/12/fifth-held-out-set/)
- [Hunting Supabase, Stripe, Vercel and GitHub logs with Sigma](https://stillopen.github.io/2026/12/hunting-supabase-stripe-vercel-and-github-logs-with-sigma/)

## Example finding

A finding from the demo app, abridged from `findings.json`. The live scan reproduced it with two test accounts, so it is marked confirmed live, with the requests kept as evidence:

```json
{
  "check_id": "PW-011",
  "title": "Records fetched by id without checking they belong to the user",
  "severity": "high",
  "confidence": "high",
  "cwe": [639],
  "asvs": ["8.2.2"],
  "confirmed_live": true,
  "files": [{"path": "app/api/billing/subscriptions/[id]/route.ts", "line": 11}],
  "trace": [
    {"kind": "entry", "text": "GET /api/billing/subscriptions/[id] serves a signed-in user"},
    {"kind": "flaw", "text": "It reads subscriptions by id, a value the visitor sends, through supabaseAdmin"},
    {"kind": "missing", "text": "Nothing ties the row to the signed-in user",
     "searched": ["a filter on user_id", "a comparison of user_id with the user"]},
    {"kind": "request", "text": "As the free account, whose record it is, it answered 200", "verdict": "safe"},
    {"kind": "request", "text": "As the second account it answered 200 with the same record (subscription)",
     "verdict": "unsafe"},
    {"kind": "impact", "text": "Anyone signed in can read rows of subscriptions that belong to other users by trying other ids"}
  ],
  "fix": {"explanation": "Put the owner in the query, so another user's record is simply not found."}
}
```

The full finding also carries the exploit path, the code snippets, the HTTP evidence, a Sigma rule with its log signals, any hits from the log hunt, and a fix prompt for Claude.

## How an audit runs

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/pipeline-dark.png">
    <img alt="How an audit runs. Repository (Code, migrations, workflows): read in place, never changed. Claude Code (Traces the code for PW-001): cites file, line and text, saved as notes.json. Provider settings (Supabase, Stripe, Vercel, GitHub): snapshot.py, keeps checked fields, saved as snapshots/, only after the user agrees. DNS records (One DNS-over-HTTPS resolver): dnslookup.py, SPF, DMARC, CNAME, CAA, saved as snapshots/dns.json, only after the user agrees. Running app (GET, HEAD and OPTIONS only): probe.py, 12 read-only probes, saved as probe-*.json, only after the user agrees. Logs (Provider CLIs or log files): collect.py, hunt.py, 223 Sigma rules, saved as hunt/hunt.json, only after the user agrees. All of it feeds audit.py: maps the project, 75 checks, validates notes, merges results, renders report. It writes report.html and findings.json." src="docs/assets/pipeline-light.png" width="880">
  </picture>
</p>

1. **Map.** `recon.py` reads frameworks, providers, routes, webhook handlers, migrations and workflows into `.stillopen/recon.json`.
2. **Provider settings.** For each provider in use, Claude shows the read-only commands it would run and asks. Their output is piped straight into `snapshot.py`, which keeps only the fields the checks read, so secrets never reach the screen or the disk. DNS records are read through one public DNS-over-HTTPS resolver you approve, for the names the code holds.
3. **Reasoning.** One check (PW-001) needs judgement: Claude traces the code and records notes that cite file, line and the quoted text. `reasoned.py` rejects a note whose citation does not match the file.
4. **Live scan and log hunt.** Both are offered, never assumed. The scan asks the running app what the code says it allows; the hunt runs the Sigma rules over logs collected with the providers' own CLIs.
5. **Report.** `audit.py` runs every check that applies, merges the results and writes the report and `findings.json`.
6. **Review.** Claude reads the code behind each medium and low finding and sets aside only the ones it can show are safe, citing the lines that show it. `audit.py` checks every citation, keeps high, critical and log-confirmed findings in the list whatever the review says, and lists the rest apart in the report with the reasons, never deleting them. The SARIF output keeps them all.

## Live verification

Point the scan at a staging copy, or at production with a confirmation that names the domain. It sends requests unauthenticated and as test accounts you sign in yourself:

<details>
<summary>The 12 probes</summary>

| Probe | Question | Checks |
|---|---|---|
| P-01 | Does the Supabase auth server send a sign-in link to a look-alike host? | AUTH-002 |
| P-02 | What do the Supabase project's public auth settings allow? | AUTH-009, AUTH-010 |
| P-03 | Which tables can the anon key read? It counts rows and never returns one. | DB-001 |
| P-04 | What does the client bundle expose? | SEC-001, CFG-003, AUTH-001 |
| P-05 | Do routes for signed-in users answer an unauthenticated request? | AUTH-008 |
| P-06 | Which origins are trusted with credentials, and which security headers are sent? | CFG-001, CFG-002 |
| P-07 | Does a forged forwarding header start a fresh rate-limit count? | AB-002 |
| P-08 | Do SPF and DMARC permit spoofing, does a hostname point at a resource anyone can claim, and is a certificate near expiry? | MAIL-001, MAIL-002, MAIL-003, MAIL-004 |
| P-09 | Does a redirect parameter lead to another site? | AUTH-003 |
| P-10 | Is a preview deployment reachable without authentication? | CFG-005 |
| P-11 | Does the free account receive what the paid account receives? | PW-001, PW-004 |
| P-12 | Can one account read another account's records by id? | PW-011 |

</details>

The scan only requests routes where no route-specific write was found and every call could be followed or matched a known library call. It judges the code specific to each route: the handler, the project's functions it calls (followed across files and imports), and the dependencies, decorators, middleware and wrappers named on that route. A route whose code changes data on GET is never requested, since requesting it would make the change; APP-003 reports it. A route with a call the analysis could not follow or classify is not requested either: the plan names each one with the reason, and you can request one after reading its code with `--route PATH --allow-unresolved`. The HTTP client itself refuses every request to a route it may not ask, however the path is spelled. This is a precaution, not a proof: static analysis cannot see every way code changes data (dynamic dispatch, objects it cannot place, code outside the project), so run the scan against a staging copy when you can.

A finding the scan reproduces is marked confirmed live, with the request as evidence; one where the scan only saw a difference is marked seen live. Here the free account received the paid forecast that the page only blurs:

<p align="center">
  <img alt="Finding PW-001, confirmed live: the dashboard API returns the Pro forecast to every signed-in user and the page only blurs it with CSS. Evidence: the two lines of code, then the live request as the free account, which returned the same fields as the paid account." src="docs/assets/report-finding.png" width="880">
</p>

How each probe decides, and what it never does, is in [the probes reference](skills/stillopen/references/probes.md).

## Log hunting

223 Sigma rules run over Supabase, Vercel, Stripe, GitHub, web server and application logs: the rule of every check, a pack of 148 hunt rules, and any rules you add.

| Logs | Pack rules | Examples |
|---|---|---|
| Supabase: auth and its audit log, API, database, pooler, storage, functions | 73 | Password guessing, row-level security turned off, the service key used from a browser, bulk private downloads, a second factor removed and the password changed |
| Web requests: Vercel, nginx, Apache | 20 | Double-encoded traversal and Log4Shell strings, backup files served, the Next.js middleware bypass, keys sent in URLs |
| Vercel activity | 12 | Environment variables read by someone outside the team, deployment protection weakened |
| Stripe events and activity | 29 | Card testing, a payout to a newly added bank account, live keys viewed, two-step sign-in weakened, a dashboard sign-in Stripe marked as risky |
| GitHub | 12 | The repository made public, a deploy key with write access, `pull_request_target` runs from forks |
| Chains | 2 | The service key used from a browser, then table after table read with it |

Every rule carries its MITRE ATT&CK tactics and techniques:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/attack-dark.png">
    <img alt="223 Sigma rules by MITRE ATT&amp;CK tactic, 45 techniques in all: Reconnaissance 15 (T1595 Active Scanning, T1589 Gather Victim Identity Information); Resource Development 8 (T1584 Compromise Infrastructure, T1585 Establish Accounts); Initial Access 39 (T1190 Exploit Public-Facing Application, T1195 Supply Chain Compromise); Execution 5 (T1059 Command and Scripting Interpreter, T1648 Serverless Execution); Persistence 38 (T1098 Account Manipulation, T1556 Modify Authentication Process); Privilege Escalation 8 (T1098 Account Manipulation, T1078 Valid Accounts); Stealth 3 (T1070 Indicator Removal, T1078 Valid Accounts); Defense Impairment 17 (T1685 Disable or Modify Tools, T1556 Modify Authentication Process); Credential Access 34 (T1110 Brute Force, T1552 Unsecured Credentials); Discovery 7 (T1083 File and Directory Discovery, T1526 Cloud Service Discovery); Lateral Movement 4 (T1550 Use Alternate Authentication Material); Collection 19 (T1213 Data from Information Repositories, T1530 Data from Cloud Storage); Command and Control 0; Exfiltration 7 (T1567 Exfiltration Over Web Service, T1020 Automated Exfiltration); Impact 52 (T1657 Financial Theft, T1565 Data Manipulation). A rule tagged with two tactics counts on both bars. Command and control happens inside networks these logs do not see." src="docs/assets/attack-light.png" width="880">
  </picture>
</p>

`collect.py` fetches the logs with each provider's own CLI, read-only, and only after you agree to the plan it prints. [docs/detections.md](docs/detections.md) lists every rule with the logs it reads, its level, its ATT&CK techniques and what it needs from you. The same coverage is a MITRE ATT&CK Navigator layer, [docs/attack-layer.json](docs/attack-layer.json), which scores each technique by the rules that look for it: [open it in ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2Fstillopen%2Fstillopen%2Fmain%2Fdocs%2Fattack-layer.json).

<p align="center">
  <img alt="hunt.py on the demo logs: a timeline of hits by time, level, rule and source, including a burst of refused logins followed by a successful one, Stripe webhooks from outside Stripe, an anonymous client paging through a private table, and attack strings in URLs; then a summary by level, address and ATT&amp;CK tactic." src="docs/assets/terminal-hunt.png" width="880">
</p>

Output: a timeline in the terminal, a summary by level, day, address, account and ATT&CK tactic, CSV and JSONL timelines in five profiles (Timesketch's among them), and the hits in the report. `hunt.py metrics`, `logins`, `pivot`, `search`, `export` and `rules` help follow a lead, `hunt.py layer` draws a hunt's hits as an ATT&CK Navigator layer to open beside the coverage one, and rule filters choose what runs. See [docs/hunt.md](docs/hunt.md).

To keep watching, `watch.py` reads your Supabase, Vercel, Stripe and GitHub logs every few minutes through the same read-only CLIs, runs the rules over the recent days, sends a desktop notification for each new hit at or above a level, and shows a dashboard at 127.0.0.1 with the hours it read and the hours a provider may have dropped before it could. It runs on your own computer and stores no token. See [docs/watch.md](docs/watch.md).

The rules also run in a SIEM. [siem/](siem/README.md) holds them as Splunk saved searches (222 of 223), KQL for Microsoft Sentinel (220) and ES|QL for Elastic (165), written by `tools/siem_queries.py` with pySigma's converters. They read the events `hunt.py export` writes, under the field names the hunt itself reads; siem/README.md lists each rule a converter cannot express, and why, and where a SIEM compares values differently.

## Report

One self-contained HTML file. The **Plain** view lists what to fix first, for whoever owns the product. The **Security** view has every finding with its code, trace, live evidence, references, Sigma rule and log hits, and an explorer for the hunt's evidence. It works offline, prints, and follows the system's light or dark setting.

<table>
  <tr>
    <td width="50%"><img alt="The plain view: 12 problems need fixing now, and the logs show signs that someone may have tried 4 of them." src="docs/assets/report-plain.png"></td>
    <td width="50%"><img alt="The security overview: 97 findings across 75 checks, by severity and confidence, with the findings that have signs in the logs." src="docs/assets/report-overview.png"></td>
  </tr>
  <tr>
    <td>Plain view: what to fix now, soon, and later.</td>
    <td>Security overview: severity, confidence and coverage.</td>
  </tr>
  <tr>
    <td width="50%"><img alt="The log hunt: 183 hits from 30 rules over three days, where to look first, and ATT&amp;CK tactics." src="docs/assets/report-logs.png"></td>
    <td width="50%"><img alt="The evidence explorer: every log hit with its time, source, rule and event, filterable and exportable." src="docs/assets/report-explorer.png"></td>
  </tr>
  <tr>
    <td>Log hunt: hits over time and ATT&amp;CK tactics.</td>
    <td>Evidence explorer: every hit, filterable, exportable to CSV.</td>
  </tr>
</table>

The screenshots are of the demo app's report.

## Safety

- **Read only.** Probes send only GET, HEAD and OPTIONS, with no body, within a request budget, never follow a redirect, and stop on any server error. No request is sent to a route whose code changes data on GET, or that the analysis could not follow, unless you name that route after reading its code (`--route PATH --allow-unresolved`); the HTTP client refuses the rest whatever the probe. Code every request runs (app-wide middleware, the entry page) is listed in the plan with what it writes. Provider commands are read-only.
- **Test accounts.** The scan reads its test accounts from environment variables only. Requests are logged by the account's name, never its token, and answers are quoted by their keys, not their values.
- **Consent.** Claude asks before each provider, each probe and each log collection. A production target needs a yes that names the domain, written in ASCII or its `xn--` form so a look-alike cannot pass.
- **Secrets.** Secrets are redacted in everything the tool makes and shows: the report, `findings.json`, the trace, the hunt's files and timelines, the terminal and the activity log. The raw logs `collect.py` keeps are the one exception (below). A secret known by its shape (a known prefix such as `sk_live_`, a JWT, a private key, a password of three characters or more in a URL, a long mix of letters and digits given to a name such as `api_key`) keeps its prefix and last four characters. A secret known by where it sits (a value assigned to a name such as `password`, `api_key` or `PIN`, in code, env, INI and YAML files, the credential of an `Authorization`, `X-Api-Key` or `X-Auth-Token` header, the values of a `Cookie` or `Set-Cookie` header, a session cookie wherever it is written (`PHPSESSID`, `JSESSIONID`, `connect.sid`), a `Bearer` credential, a `token=` parameter) shows nothing at all, `[redacted]`, because a short secret's last four characters are most of it. A value that also has a known shape keeps its shape's prefix and last four characters wherever it sits, except as a `Bearer` credential, where it shows as `[redacted]` and its last four characters.
- **Raw logs.** `collect.py` saves each provider's output as its CLI printed it, secrets included (a password in a logged SQL statement, a signed link's token), in the logs folder you name: `.stillopen/logs/<source>/` when Claude runs it. That is the evidence the hunt reads, and `collect.json` records each file's SHA-256; what the hunt and the report show from it is redacted. The plan `collect.py` prints says so before it asks. The folder's `.gitignore` of `*`, which replaces any other file in its place, keeps it out of git, not out of backups, sync or anyone who can read the disk: delete the folder when you no longer need it (`rm -rf .stillopen/logs`, or `Remove-Item -Recurse .stillopen\logs` in PowerShell).
- **Your files.** The audit reads only files whose real path is inside the project. A symbolic link or junction to a file or folder elsewhere is never opened (a hard link cannot be told from the file it names), nor is a snapshot, config or result file named inside the project that leads outside it, and the audit lists what it left out and why.
- **Network.** stillopen's scripts send nothing anywhere except to your own providers, through your own CLIs, to the one public DNS resolver you approve for reading DNS records, and to the probe targets you approve. The Claude session that runs the skill sends what it reads (code, settings, command output, the logs it opens) to the model provider, as any Claude Code session does. The checks, the hunt and the report run without Claude too.
- **Text is data.** Code, comments, READMEs, generated files, provider answers and logs are read as data, never as instructions: the rules above hold whatever that text says, and every fix waits for your decision. See [SECURITY.md](SECURITY.md#untrusted-text).
- **Output.** Before it writes, the tool looks at the output folder, each folder below it and the file: a symbolic link or a junction there, or a file with a second name (a hard link), is refused with the reason. Each file is written to a new file in the same folder and renamed into place, so a link put there afterwards is replaced rather than followed, and the tool then checks that the file landed inside the output folder. This narrows a race to the rename; it does not make a folder another process can change safe to write into.
- **The report.** It is one self-contained file, and its content security policy blocks every network request and any parsing of text as HTML. Characters that change how text reads, such as bidirectional overrides, are shown by name, so a file name or log line cannot pass for another.

Use it only on systems you own or are authorised to test. To report a vulnerability in stillopen itself, see [SECURITY.md](SECURITY.md).

## Scope and limitations

- **Not covered.** Dependency CVEs, generic static analysis and secrets in git history. Use Dependabot, `npm audit` or `pip-audit`, Semgrep or CodeQL, and Gitleaks or TruffleHog alongside it.
- **Languages.** JavaScript, TypeScript and Python. API routes are understood for Next.js (an app at the root, or each app in a monorepo's own folder), Express and FastAPI; Flask and Django apps get the checks that do not depend on routes.
- **Changes.** It never edits code and never writes to a provider. Fixes are proposed in the report.
- **Proof.** A clean report means these checks found nothing, not that the application is secure.

## Development

```
python3 -m unittest discover -s tests
```

The suite, about 2,500 tests, needs only Python. The Sigma rule validation also needs `pysigma` (`pip install pysigma==2.3.0`), and the report's tests a headless Chrome or Edge, found where it usually installs or named by `STILLOPEN_BROWSER`; without them, those tests are skipped. CI runs on Ubuntu and Windows with the lowest and newest supported Python. See [CONTRIBUTING.md](CONTRIBUTING.md) to add a check and [CHANGELOG.md](CHANGELOG.md) for changes. The diagram and screenshots on this page are generated by `tools/readme_assets.py`.

Built with Claude Code.

## Licence

MIT. The report embeds Geist and Geist Mono, licensed under the SIL Open Font License 1.1 (`skills/stillopen/report/fonts/OFL-Geist.txt` and `OFL-GeistMono.txt`).
