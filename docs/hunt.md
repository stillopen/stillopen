# Hunting your logs

The audit finds flaws. The hunt asks whether anyone has already used them. It runs Sigma rules over
your app's own logs and builds a forensic timeline, in the spirit of Hayabusa (which does the same
for Windows event logs). It reads local files only and needs nothing but Python 3.9 or later.

## Quick start

```
py -3 skills/stillopen/scripts/hunt.py LOGS
```

`LOGS` is a folder (or one file) of exported logs. The hunt prints a coloured timeline and a results
summary, and writes `hunt.json`, `timeline.csv` and `timeline.jsonl` to `hunt-out/` next to `LOGS`
(or `--out DIR`). To add what it found to the audit report:

```
py -3 skills/stillopen/scripts/merge.py --fragments ... --out findings.json --app-name "My app" --hunt hunt-out/hunt.json
```

Try it on the demo: `py -3 demo/make_logs.py demo/out/logs`, then
`py -3 skills/stillopen/scripts/hunt.py demo/out/logs --config demo/hunt.config.json`.

| Option | Meaning |
|---|---|
| `--rules DIR` | Also run your own Sigma rules (`*.yml`, `*.yaml`) |
| `--config FILE` | Placeholder values, exclusions and thresholds (see below) |
| `--from`, `--to` | Only events in this window (ISO 8601, or a day such as `2026-12-01`) |
| `--min-level LEVEL` | Lowest level shown in the terminal (default `low`; the files keep everything) |
| `--source NAME=PATH` | Read a file or folder as this source when it cannot be recognised |
| `--strict` | Stop when any rule cannot be loaded |
| `--fail-on LEVEL` | Exit with code 2 when a hit is at or above this level, for CI |
| `--quiet`, `--no-color` | Summary only; no colour (also off when `NO_COLOR` is set or output is not a terminal) |
| `--profile NAME` | The timeline's columns: `minimal`, `standard` (default), `verbose`, `all` or `timesketch` |
| `--workers N` | Processes to read with (default: up to 4; `1` reads in one process) |
| `--include-tag`, `--exclude-tag`, `--include-rule`, `--exclude-rule`, `--status`, `--enable-noisy` | Choose the rules (see Choosing rules) |

Exit codes: 0 done, 1 bad input or config, 2 a hit at or above `--fail-on`.

`hunt.py scan LOGS` is the same as `hunt.py LOGS`, for a folder named like one of the commands below.

## The results summary

After the timeline, the hunt says where to look first, the way Hayabusa's results summary does. The
same blocks are in `hunt.json` under `summary`, and on the report's Log hunt page:

- **Read**: events, sources and the window, and how fast the hunt read them.
- **Behind a hit**: how many events at least one hit rests on, out of all events read.
- **By level**: hits, and rules that hit, at each level.
- **Top rules**: the rules with the most hits at each level.
- **Busiest days**: the day (UTC) with the most hits at each level.
- **Most seen**: the addresses, accounts, user agents, hosts and Stripe customers in the most hits, each
  with the highest level it reached.
- **Tactics**: hits per MITRE ATT&CK tactic, from the rules' `attack.*` tags. `hunt.json` also counts
  each technique.

## Timeline profiles

`--profile` chooses the columns of `timeline.csv` and the keys of `timeline.jsonl`:

| Profile | Columns |
|---|---|
| `minimal` | time, level, rule, title, summary |
| `standard` | time, level, rule, title, source, group, count, summary, evidence, check_id (the JSONL keeps whole hits) |
| `verbose` | standard, plus first and last, ATT&CK tactics and techniques, the rule's origin and status, and every evidence reference |
| `all` | verbose, plus the first event's fields as JSON |
| `timesketch` | `message`, `datetime` and `timestamp_desc`, which Timesketch imports, with level, rule, title, source, tactics, techniques and evidence |

To run the rules continuously on your own computer, see [Watching your logs](watch.md).

## Other commands

Each reads local files only and prints a table; `--json FILE` writes the same as JSON (`export` writes a file only).

| Command | What it does |
|---|---|
| `hunt.py metrics LOGS` | Events per source, kind and day, and how many events carry each field the rules read. It names the fields a rule reads that no event carried, which is why that rule found nothing. |
| `hunt.py logins LOGS` | Supabase sign-ins per account and per address: those that worked and those refused, the addresses an account used and the accounts an address reached. A refused sign-in names no account in Supabase's logs, so it counts against the address. Supabase can log one sign-in twice, as the token request and as an audit entry: an audit entry within two seconds of a request that worked, from the same address and account, counts once. `--out DIR` writes two CSV files. |
| `hunt.py pivot hunt.json` | The addresses, accounts, user agents, hosts and Stripe customers in the hits at or above `--min-level`, one text file a kind with `--out DIR`, ready to search other systems for. |
| `hunt.py search LOGS` | Every record holding `--keyword` words (all of them, any case), matching `--regex` (`--ignore-case` for any case) or meeting `--field NAME=VALUE` as a rule compares it (`*` and `?` wildcards, any case). A regular expression reads the first 8,192 characters of each record, as in rules. It stops at `--limit` (default 10,000) and says so. `--out DIR` writes `search.csv` and `search.jsonl`. |
| `hunt.py export LOGS --out DIR` | Every record once, as a line of JSON in `DIR/events.jsonl`: its time as `@timestamp`, its log as `stillopen_source`, and its fields under the names rules read, with a hyphen written as an underscore (`cs_uri_stem`) and secrets hidden. [siem/](../siem/README.md) holds the rules as Splunk, Microsoft Sentinel and Elastic queries over these events. |
| `hunt.py layer hunt.json --out FILE` | The hunt's hits as a MITRE ATT&CK Navigator layer: each technique a rule that fired looks for, scored by that rule's hits (a parent counts its sub-techniques' too), with the rules and their hits in its tooltip. It holds no value from the logs. Open it in Navigator (Open Existing Layer, then Upload from local) beside [the coverage layer](attack-layer.json) to see what fired against what the rules look for. |
| `hunt.py rules` | The rules a hunt would run after the filters, with why any would not run, counted by level and tactic. |

`metrics`, `logins`, `search` and `export` take `--from`, `--to` and `--source` as a hunt does.

## Getting the logs

### Export them yourself

Put files anywhere under `LOGS`. A file in a folder named after a source (`supabase-auth/`,
`supabase-auth-audit/`, `supabase-api/`, `supabase-postgres/`, `supabase-pooler/`, `supabase-storage/`, `supabase-functions/`,
`vercel-requests/`, `vercel-activity/`, `stripe-events/`, `stripe-activity/`, `github-events/`, `webserver/`,
`app/`) is read as that source. Anything else is
recognised from its first 20 records; a Supabase record that names its log table (the `source` column,
or `source_name`) is recognised by that name. `.gz` files are read directly.

| Source | Sigma logsource | Accepted formats |
|---|---|---|
| `supabase-auth` | `product: supabase`, `service: auth` | Supabase CLI `stream-json` and `json`, Management API `{"result": [...]}`, dashboard exports |
| `supabase-auth-audit` | `product: supabase`, `service: auth_audit` (or `auth-audit`) | The same, for `auth-audit` logs (`auth_audit_logs`): the entry in `event_message`'s JSON, or in `log_attributes` (nested, as dotted keys or as JSON text) |
| `supabase-api` | `product: supabase`, `service: api_gateway` | The same, for `edge` (API gateway) logs |
| `supabase-postgres` | `product: supabase`, `service: postgres` | The same, for `postgres` logs (`postgres_logs`) |
| `supabase-pooler` | `product: supabase`, `service: pooler` (or `supavisor`) | The same, for `supavisor` logs |
| `supabase-storage` | `product: supabase`, `service: storage` | The same, for `storage` logs |
| `supabase-functions` | `product: supabase`, `service: functions` | The same, for `function-edge` (requests) and `functions` (console output) logs |
| `vercel-requests` | `category: webserver`, `product: vercel` | `vercel logs requests --json` lines (no client address, only its country), log drain NDJSON (`proxy.*`, with the client address) |
| `vercel-activity` | `product: vercel`, `service: activity` | `vercel activity --json` pages (`events` and `scope`), `GET /v3/events` replies, lists or JSON lines of events |
| `stripe-events` | `product: stripe`, `service: events` | `GET /v1/events` pages, single events, JSON lines of events |
| `stripe-activity` | `product: stripe`, `service: activity` | `GET /v2/iam/activity_logs` pages (a public preview), single entries, JSON lines of entries |
| `github-events` | `product: github`, `service: events` | `gh api` replies for a repository's `events`, `keys`, `hooks`, `actions/secrets`, `environments/<name>/secrets` and `actions/runs`, or JSON lines of their items |
| `webserver` | `category: webserver` (also nginx, apache) | Combined log format, with an optional trailing forwarded-for field (Apache's `\"` and nginx's `\x22` escapes are both read, and a request target with spaces is kept whole) |
| `app` | `product: webapp` | JSON lines with a `time`, `timestamp`, `ts` or `@timestamp` field |

Supabase's `postgrest` logs are not a source: their lines are the API server's own housekeeping (a worker thread
stopped by its timeout manager, an idle connection closed), not requests. Every request through the API is in the
API gateway's (`edge`) logs, which `supabase-api` reads.

A damaged file (a `.gz` cut short, say) is read up to the damage and named in the warnings. A line
longer than 1,000,000 characters, or a record nested too deeply to parse, is skipped and counted. A
whole-file JSON document larger than 256 MB is not read; export JSON lines instead. Times before
1970 or after 9999 are treated as unreadable.

A record read twice counts once, so two collections that overlap, or a file copied into the logs folder
twice, double no count and no hit. A record with its own id (a Supabase row's or auth audit entry's, a Stripe
event's or activity entry's, a Vercel request's or activity event's, a GitHub event's) is read the first time only. A GitHub deploy key,
webhook, secret or workflow run, which has none the hunt keeps, is known by its text and dropped when another
file holds it again (the first 100,000 such texts are kept). Records of other sources without an id, such as
access log lines, are not matched as repeats: two requests can look alike, and keeping each line's key would make
the hunt's memory grow with the logs. Each file in `hunt.json` says how many it dropped (`duplicates`), and
`summary.duplicates` adds them up.

**Which address is the client.** In access logs, `c-ip` is the connecting address, unless that is
a private address (a load balancer or proxy inside your network). Then it is the right-most
forwarded-for entry that is not private: that is the one your proxy wrote, and entries to its left
come from the client and can be forged. A port a proxy writes into an entry (Azure Application Gateway writes
`IP:port`) is dropped. If a public proxy such as Cloudflare sits in front of your
server, have the server log the real client address (nginx's `real_ip` module) so `$remote_addr`
holds it. For Supabase and Vercel the provider's own client address is used, and a forwarded-for
list counts only its last entry.

**Vercel's CLI request logs carry no client address.** A line of `vercel logs requests --json` gives the
client's country (`country`), user agent, host and path, but not its address. The web rules that need one
(`c-ip`: bursts and sweeps from one address, the webhook source checks) therefore do not run on them: they say
"these logs never had c-ip" rather than report a quiet result. A log drain (Vercel's Drains, sent to a store of
yours) gives the address in `proxy.clientIp`; drop its NDJSON files into `vercel-requests/` and those rules run.

### Or let collect.py fetch them

`collect.py` drives the vendors' own CLIs with read-only commands. It prints every command, the time
window and where the files will go, then asks before running anything (`--yes` skips the question,
and is required when there is no terminal).

```
py -3 skills/stillopen/scripts/collect.py --out LOGS --days 7 --supabase-ref <project ref> --vercel-project <name> --vercel-activity --stripe --stripe-activity --stripe-live --github-repo <owner>/<repo>
```

| Provider | Command it runs | Needs |
|---|---|---|
| Supabase | `supabase logs --remote=<ref> --service <service> --from --to --limit 1000 --output-format stream-json` for each of `auth`, `auth-audit`, `edge`, `postgres`, `supavisor`, `storage`, `function-edge` and `functions` (or those named in `--supabase-services`), one day at a time, halving any window that fills the 1,000-row page while each half is a minute or more (a full window under two minutes makes the source partial); a row two reads both return is written once | Supabase CLI v3 |
| Vercel | `vercel logs requests --project <name> --since --until --limit 10000 --json`, then `vercel logs requests --limit 10000 --json --next=<cursor>` for each further page: the cursor keeps the project, the window and the team, and the CLI refuses them beside it (a cursor of up to 4,096 characters: Vercel's are base64 JSON of 600 to 900) | Vercel CLI v64 |
| Vercel activity (`--vercel-activity`) | `vercel activity --all --since --until --limit 100 --json`, then `--next=<cursor>` | Vercel CLI 64.7 |
| Stripe | `stripe get /v1/events -l 100`, then `-a <last id>`, until the window starts | Stripe CLI |
| Stripe activity (`--stripe-activity`) | `stripe get /v2/iam/activity_logs -v 2026-11-18.preview -l 20`, then `stripe get "/v2/iam/activity_logs?page=<next page>" -v 2026-11-18.preview` for each page `next_page_url` names, to the last (at most 1,000 pages) | Stripe CLI |
| GitHub (`--github-repo`) | `gh api --method GET repos/<owner>/<repo>/<part> -f per_page=100` for `events` (up to 3 pages), `keys`, `hooks`, `actions/secrets`, `environments` and each environment's `secrets` (its name percent-encoded into the path; each with `-f page=<n>` while a page is full, up to 10 pages; a listing GitHub counts as longer than what it gave is partial), and `actions/runs` with `-f created=<from>..<to>` (up to 10 pages) | GitHub CLI v2 |

Credentials stay with each CLI: its own login, or the variable it reads (`SUPABASE_ACCESS_TOKEN`,
`VERCEL_TOKEN`, `STRIPE_API_KEY`). `collect.py` never reads, prints or stores them. Use the least
privilege each provider offers: a Supabase token scoped to one project that can only read logs, and a
Stripe restricted key with only **Events: Read** (and **Activity logs: Read** for the activity log). Vercel
has no read-only tokens; use a token scoped to the one project, and note that `collect.py` only ever runs
`vercel logs` and `vercel activity`. `gh` uses its own login (or `GH_TOKEN`); a fine-grained token limited to
the one repository with read access is enough, though webhooks can only be listed with admin rights, and
GitHub's names for the permissions each part needs are not yet confirmed here.

Raw output is written as each CLI returned it under `LOGS/<source>/` (`.stillopen/logs/<source>/` when Claude runs
it), except that a Supabase row two reads both returned is written once and a stray line around the JSON is left out:
it keeps everything the provider returned, secrets included (a password in a logged SQL statement, a signed link's
token), until you delete it. It is evidence. What is hidden below is hidden as the logs are read, not in these files:
`hunt.json`, the timelines, the terminal output, `findings.json` and the report are redacted, the raw files are not.
The plan `collect.py` prints says so before it asks. Delete the folder when you no longer need it (`rm -rf LOGS`, or
`Remove-Item -Recurse LOGS` in PowerShell). `LOGS/collect.json` records the commands,
CLI versions, the window asked for and the window actually covered, row counts, a partial flag with
its reason, and a SHA-256 for every file. `LOGS/` gets a `.gitignore` of `*`, because logs hold
personal data; it keeps them out of git, not out of backups or sync. Values put into a command are checked against narrow patterns first, and commands
never go through a shell.

The command flags follow the vendors' documentation as of December 2026. They have not yet been run
against live accounts; please open an issue if a CLI disagrees. The Supabase services other than `auth`,
`auth-audit` and `edge` were added on 7 December 2026 from Supabase's CLI and log field reference alone, as were
the activity logs. The auth audit log's fields, and the Stripe activity log's sign-in, key and export entries,
were read from live output on 7 December 2026:

- **Vercel.** `--next` became `vercel activity`'s paging flag in CLI 64.7.0, which `--vercel-activity`
  needs. Vercel does not say where the JSON puts the next page's cursor, so it is read from
  `pagination.next`, `next`, or the "Next page:" line the CLI prints; a full page with none of them is
  marked partial. Vercel does not publish how long it keeps the activity log.
- **Stripe.** The activity log is a public preview, read with its `Stripe-Version`
  (`2026-11-18.preview`), which `stripe get` sends with `-v`. The CLI refuses `-d` for a `/v2` path, so
  each further page is asked by the path `next_page_url` gives, its page value percent-encoded. The
  entries can come oldest first, so no order is assumed: every page is read, up to 1,000 (more makes the source
  partial), and the entries inside the window are kept; the pages saved hold every entry, so the hunt reads only
  those inside the window `collect.py` read for, as with GitHub's events. The read stops early only when a whole page is older
  than the window and newest first is proven: two or more distinct times so far, each no newer than the one
  before (a page token keeps a literal `+`). A line the CLI prints before or after the JSON (a
  notice, a tag) is left out, for events and the activity log alike, and the page is saved without it; output
  with no JSON object in it is refused. The page size the preview allows is not confirmed (20 is asked for).
  If your CLI refuses, the same read works with any HTTP client; save each reply under
  `LOGS/stripe-activity/`:

  ```
  curl -sS -G https://api.stripe.com/v2/iam/activity_logs -H "Authorization: Bearer $STRIPE_API_KEY" -H "Stripe-Version: 2026-11-18.preview" -d limit=20 [-d page=<next page>]
  ```
- **GitHub.** A repository's events go back 30 days, at most 300 of them. Deploy keys, webhooks and
  secrets are read as they stand; each becomes one event at the time it was added or last changed. A
  part that cannot be read (webhooks without admin rights) is named in the partial reason and the rest is
  kept. An environment's name goes into its path percent-encoded, so one with spaces, a slash or letters
  outside ASCII (a hosting integration names them like `web-app / production`) is read too; its secrets
  are saved as `environment-secrets-<slug>.json`, a slug already taken getting `-2`, `-3`. A name of only
  dots, over 255 characters or with a control character is not asked about, and the reason says so. An empty list (no deploy keys) leaves no record, so
  a rule about deploy keys then says these logs never had `read_only`.
- **Settings and the window.** A deploy key, webhook or secret is read as it stands, and timed when it was
  added or last changed. What stands is reported on every run, whatever `--days`, `--from` or `--to` say, by
  every rule that matches it: a webhook with certificate checks off, or added a minute before this week's
  window started, is never missed. One added or last changed before the window's start (`--from`, else the
  window `collect.py` read for, in `collect.json`) is labelled `standing: true`: the timelines list it after
  the changes with `Standing:` before its summary, the terminal under "Standing settings", and the report's
  explorer tags it Standing. The terminal's "Hits per day", the report's chart and the busiest days leave it out,
  and their days start at the first change, not at the oldest setting's last change. Logs without a `collect.json`
  or `--from` have no window, and nothing is labelled standing.
- **Events and the window.** GitHub returns up to 30 days of events whatever window was asked for. An event
  (a push, a collaborator added) is reported only inside the window `collect.py` read for (and inside `--from`
  and `--to`), so it is reported in one run, not again in every run while GitHub keeps it; the others count as
  outside the window, and `collect.json`'s `rows` counts only the events inside it.
- **Under Claude Code.** Vercel, Stripe and the Supabase CLI print a tag such as `<claude-code-hint v="1" ... />`
  when Claude Code runs them, on standard output or standard error. Every collector takes the JSON from what the
  CLI printed and leaves that tag out (a self-closing `<claude-code-... />` on a line of its own), of what it reads
  and of the files it saves. Any other line is kept: a notice or a line that does not parse, for the hunt to report,
  and an HTML error page, which is read as an error.
- **When a CLI fails.** The reason given is the CLI's final error, read from standard output and standard error
  together, so their order never decides: a JSON error on either wins, with any status it holds; otherwise the line
  that names the strongest status (a 4xx or 5xx other than 429 before a rate limit). A retry notice ("Rate limited.
  Retrying in 60s", which the Supabase CLI prints before it tries once more) and a closing hint ("Try rerunning the
  command with --debug") never decide. A failure counts as rate limited, and is waited on and tried again, only
  when that final error says 429, too many requests or rate limit and names no other 4xx or 5xx status, but for a
  403 whose message says rate limit, as GitHub sends its own. A Supabase read that exits 0 but ends with an error line
  keeps its rows and makes the source partial, with that error.
- **Vercel's window.** A further page is asked with its cursor alone, so each page's rows outside the window asked
  for are left out of the count, of `covered` and of the file, and a page whose every row is older than the window
  ends the read.

## Rules

Three sets run together:

- **Check rules**: the Sigma rule in each `checks/*.md`. A hit means "signs someone already used this
  problem", and the report shows it on the problem.
- **The hunt pack**: 148 rules in `skills/stillopen/hunt/rules/`, a folder for each log source.
- **Your own**: `--rules DIR`.

[Detections](detections.md) lists every bundled rule with the log sources it reads, its level, its ATT&CK
techniques and what it needs, and shows which tactics each source covers.

| Folder | Rules | What they find |
|---|---|---|
| `supabase-auth` | 15 | Password guessing and its success, sign-up and email floods, wrong codes, account enumeration, second factors failing or removed, an account changed after failures, refresh tokens reused, bursts of admin deletions, changes and factor removals, admin functions from outside `%server_egress_ips%` |
| `supabase-auth-audit` | 10 | Bursts of sign-ups, of sign-ups for existing accounts and of password changes across the project, an inbox flooded with reset or sign-in emails, one account signing in again and again, a second factor removed and the password changed, sign-in methods unlinked, recovery codes deleted, accounts invited or deleted by an admin, accounts in `%sso_email_domains%` that are not single sign-on accounts (Supabase leaves the entries' address empty, so no rule reads it) |
| `supabase-api` | 13 | The REST schema downloaded, many tables read (your own servers left out when `%server_egress_ips%` is set) or one table paged through, a refused table then one that works, rows changed or deleted without signing in, failing database functions, the service key in a browser or a mobile app, row counts over many tables, sweeps of function names, RPC names and GraphQL queries, GraphQL introspection |
| `supabase-postgres` | 25 | Password guessing, logins as a platform role, row security turned off, policies dropped, opened or always true, roles created or given bypass rights or a powerful role, a private schema or tables opened to the API roles, security definer functions, outbound extensions, drops and truncates, deletes without a WHERE, server file reads, timeout storms, secrets in the logs, views over `auth.users` or around access rules, logical replication, HTTP calls from SQL, event triggers, triggers on `auth.users` |
| `supabase-pooler` | 2 | Pooler user probing and password guessing |
| `supabase-storage` | 5 | Bulk private downloads, listing sweeps, a signed link shared with many viewers, refusal bursts, risky files in a public bucket (`%public_buckets%`) |
| `supabase-functions` | 3 | Error bursts, attack strings sent to a function, a function redeployed |
| `web` | 20 | Attack tools, `/.env` or `/.git/` served, traversal, injection and Log4Shell strings (plain, percent-encoded or encoded twice), 404 and secret file sweeps, rejected webhook POSTs, GraphQL introspection answered, cloud metadata addresses, backup or key files served, rare methods and very long addresses, the Next.js middleware bypass header and the React Server Components exploit, keys sent in web addresses, bursts of server errors |
| `vercel-activity` | 12 | Environment variables read by someone outside `%vercel_expected_principals%` or changed, new team access, deployment protection and the firewall weakened, drains and hooks created, projects or domains moved out, DNS changed, two-step sign-in removed or failing, a Git repository connected, a sign-in method linked |
| `stripe-events` | 15 | Card testing, early fraud warnings and fraud reports, 100% and deep long discounts, large fixed-amount coupons, refund bursts, a new payout bank account and a payout to it, payout settings changed, many cards on one customer, uncapped promotion codes, zero prices, an account's contact details changed |
| `stripe-activity` | 14 | Live keys created or viewed, users invited or given new roles, two-step authentication weakened, event destinations changed, Radar protection off, data exports, payout destinations changed, dashboard sign-ins marked risky, from outside `%stripe_expected_countries%` or from many countries or addresses in a day, keys with no expiry or address limit, secret keys created, keys created and deleted within minutes |
| `github-events` | 12 | The repository made public or a private one forked, a collaborator added, the main branch or a tag deleted or a tag recreated, a push or run by someone outside `%github_expected_actors%`, deploy keys with write access, webhooks without certificate checks or added or changed, Actions secrets changed, `pull_request_target` and `workflow_run` runs from forks |
| `chains` | 2 | The service key used from a browser and then tables read with it; a collaborator added and then an outsider's run |

Every bundled rule ships with events that must match and events that must not, and the test suite
runs them. The rules also pass pySigma.

### Supported Sigma

- Detection: selection maps, lists of maps, keyword lists (searched in the record's text: a line as logged, or a
  record from a whole-file JSON document written out again, its letters as they are rather than `\u` escapes), `null`.
- Modifiers: `contains`, `startswith`, `endswith`, `all`, `re` (with `i`, `m`, `s`), `cidr`, `expand`,
  `exists` (whether the field is there, whatever its value, null or empty included, as the specification says),
  `cased`, `gt`, `gte`, `lt`, `lte`.
- Conditions: `and`, `or`, `not`, parentheses, `1 of` and `all of` a pattern or `them`.
- Correlation (specification 2.1): `event_count`, `value_count`, `temporal`, `temporal_ordered`, with
  `group-by`, `timespan` and `condition`; rules referred to by id or `name` across files; chained
  correlations; `generate`.

Anything else is refused with the reason and listed under "Not loaded": other modifiers (`windash`,
`base64offset` and so on), `aliases`, `value_sum`, `value_avg`, `value_percentile`, conditions
written as lists, YAML anchors and tags, and rules nested too deeply to read. Strings match
case-insensitively, by Unicode case folding on both sides (so `STRASSE` matches its spelling with a German sharp s, and every
form of a Greek sigma matches the others), with `*` and `?` wildcards; wildcard matching takes time in proportion to the
value's length, whatever the pattern. A regular expression (`re`) in your own rules runs as written
on at most the first 8 KB of a value; Python's engine backtracks, so avoid nested quantifiers such
as `(a+)+`. A correlation reads its `group-by` and `value_count` fields as a detection reads a field, dotted paths
into nested objects included; items missing a group-by field are left out of it.

A rule that a loaded correlation from the same set (the checks, the pack, or your own rules) uses is
a helper and gives no hits of its own, unless the correlation sets `generate: true`. Your own rules
can therefore build on the pack's rules, but cannot silence them.

A rule is **not loaded** when it uses a field its log source never produces. A rule that ran but
whose fields never appeared in these logs is listed under **Fields missing**, so a quiet result is
not mistaken for a clean one. (Fields that only some records carry, such as a Stripe event's price
or a request's query string, are not counted.) The same goes for a rule over your app logs that
only matches events these logs never had, such as `stripe_webhook_unhandled`: either the app does
not log that event yet or it never happened, and the hunt cannot tell which, so it says "these logs
never had a stripe_webhook_unhandled event" instead of reporting no signs. Stripe's own events are
different: Stripe records every event, so a type that never appears means it never happened.

### Choosing rules

- `--include-tag TAG` and `--exclude-tag TAG` match a rule's tags; a tag takes the tags under it, so
  `attack.t1110` also takes `attack.t1110.003`.
- `--include-rule X` and `--exclude-rule X` match a rule's key (`HUNT-012`, `PW-001`), id or name.
- `--status stable,test` loads only rules with those statuses. By default every status loads except
  `deprecated` and `unsupported`.
- A pack rule marked `noisy` in its sidecar fires on ordinary traffic often enough to bury the rest, so it
  stays off unless `--enable-noisy`.

Each include filter given must hold. The filters choose among the reported rules; a correlation's helper
rules come with it, so a kept correlation still works. `hunt.json` records the filters and how many rules
they left out. `hunt.py rules` shows what a set of filters keeps before you hunt.

### Placeholders, exclusions and thresholds

`hunt.config.json`:

```json
{
  "placeholders": {"server_egress_ips": ["198.51.100.0/24"], "server_only_tables": ["reports"]},
  "exclude_rules": ["HUNT-012"],
  "thresholds": {"HUNT-001": 50}
}
```

The file may be saved with or without a UTF-8 byte-order mark, as Windows editors and PowerShell write one; so may
reasoning notes, probe results, findings, snapshot input, your own rules and log files, where a mark at the start of
any line (files joined after they were written) is read past.

A rule whose placeholder has no value is not run, and says which value it needs, unless the placeholder is one
it only uses to leave your own activity out: HUNT-008 runs on every address while `server_egress_ips` is empty, and
leaves those servers out once it is set, and HUNT-013 runs on every host while `spa_catch_all_hosts` and
`spa_index_bytes` are empty, and leaves those hosts and that size out once they are set. Nothing is left out by user agent, which whoever sends a request chooses,
nor counted per signed-in user, since one person can sign in as many throwaway users: a HUNT-008 hit whose requests
were for three or more different users says so instead, with the advice to list the address if it is your own server.
Every value must be real: an empty list, an empty text (which every text starts with) or a range of every address
(`0.0.0.0/0`) is refused when the file is read, so no value quietly disables a rule. A placeholder
value written as an address range (`198.51.100.0/24`) matches any address in it. `stripe_webhook_ips`
ships as a dated snapshot of Stripe's published list; the hunt warns when it is more than 90 days
older than your newest event. `thresholds` replaces the first number in a correlation's condition.

| Placeholder | What to put in it | Rules that need it |
|---|---|---|
| `server_egress_ips` | The addresses (or ranges) your own servers call Supabase from (HUNT-008 runs without it, and leaves them out when set) | HUNT-006, HUNT-008, SEC-001 |
| `admin_ips` | The addresses your team reaches admin pages from | AUTH-008 |
| `server_only_tables` | Tables the anon key should never read | DB-001 |
| `public_buckets` | Your public storage buckets | HUNT-044 |
| `app_origins` | Your app's own origins | CFG-001 |
| `own_preview_hosts` | Your own preview deployment hosts | AUTH-002 |
| `paid_item_routes` | Routes that serve paid items | PW-004 |
| `mcp_routes` | The paths of your MCP servers (`/api/mcp`) | AUTH-011 |
| `approved_price_ids` | The Stripe price ids you sell | PAY-001 |
| `stripe_webhook_ips` | Stripe's webhook addresses (ships as a dated snapshot) | WH-001 |
| `certificate_authorities` | The certificate authorities allowed to issue for your domain | MAIL-004 |
| `spa_catch_all_hosts` | Hosts whose app answers every path with its index page | HUNT-013, HUNT-077 |
| `spa_index_bytes` | The size in bytes of that index page, as the access log records it | HUNT-013, HUNT-077 |
| `vercel_expected_principals` | The Vercel usernames, user ids or emails of your team | HUNT-060 |
| `github_expected_actors` | The GitHub logins (people and bots, such as `github-actions[bot]`) that push, release or start runs | HUNT-102, HUNT-109 |
| `sso_email_domains` | The email domains whose accounts must all be single sign-on accounts, each with its `@` (`@acme.example`) | HUNT-126 |
| `stripe_expected_countries` | The countries your team signs in to Stripe from, as Stripe writes them (two-letter codes such as `US`) | HUNT-128 |

**Reading a SEC-001 hit.** Each address SEC-001 lists is a place the Supabase service-role key was used from. A CI
runner or a developer's machine is expected there, but each one holds a copy of a key that can read and write
everything, past every row-level policy. Keep those places few: add your servers to `server_egress_ips`, and move a
job or a laptop that does not need the key to the anon key and a signed-in user. An address you do not know is the
one to look into first.

HUNT-077 needs both of its values: a single-page app answers `/backup.zip` with its index page and status 200,
which looks like a served backup until the host or the size says otherwise.

## Field names

| Source | Fields |
|---|---|
| `supabase-auth` | `path` (GoTrue logs it without its query), `method`, `status`, `client_ip`, `grant_type`, `redirect_to` and `redirect_host` (only from a record that kept the query), `referer` and `referer_host` (GoTrue's `referer`: the `redirect_to` it accepted, else the request's Referer header, else your Site URL), `action`, `actor_id`, `actor_username`, `session_id`, `error`, `login_method` (from GoTrue's metering line, the only line that marks a sign-in as anonymous) |
| `supabase-auth-audit` | `action` (`login`, `logout`, `user_signedup`, `user_recovery_requested`, `user_repeated_signup`, `user_invited`, `user_deleted`, `user_updated_password`, `factor_unenrolled`, `identity_unlinked`, `token_refreshed`, ...), `log_type` (`account`, `team`, `token`, `user`, ...), `actor_id`, `actor_email` (the entry's `actor_username` when it is an email), `actor_phone` (the same when the account has a phone), `via_sso` (`actor_via_sso`: whether the account itself is a single sign-on account, not how this sign-in happened), `provider` (`traits.provider`, such as `email`), `client_ip` (`ip_address`, a bare address; Supabase Auth leaves it empty today, so no rule reads it), `user_agent`, `request_id`. A magic link or email code sent to an existing account is logged as `user_recovery_requested` |
| `supabase-api` | `path`, `query`, `method`, `status`, `client_ip`, `host`, `user_agent`, `api`, `table`, `rpc`, `jwt_role` (the Authorization token's role, else the apikey's), `apikey_role` (the apikey header's role alone), `jwt_subject` (the signed-in user the request is for), `caller` (that user, or `none` for the anon or service key alone: a HUNT-008 hit whose requests were for three or more different users says so, a sign of your own backend) |
| `supabase-postgres` | `event_message`, `statement` (the SQL of a `statement:` line, a pgAudit line or a failing query), `error_severity`, `user_name`, `database_name`, `connection_from`, `client_ip` (its address), `command_tag`, `sql_state_code`, `session_id`, `backend_type`, `audit_class` and `audit_command` (pgAudit only), `password_redacted`, `line_kind` (`statement`, `error` (an error line repeating the failed statement as its query), `audit` or `other`: a refused statement is logged twice, so a rule counts it once with `line_kind: statement`) |
| `supabase-pooler` | `event_message`, `severity`, `user_name`, `database_name`, `client_ip` |
| `supabase-storage` | `method`, `path`, `query`, `status`, `client_ip`, `user_agent`, `referer`, `access` (from the path: `public`, `sign`, `authenticated`, `list`, `info`, `upload_sign`, `object`, `move`, `copy`, `bucket`, `resumable`, `s3` (the S3 protocol's `/s3/<bucket>/<key>`), `s3_list` (an S3 listing: a bucket GET with no query or a listing's, such as `?list-type=2`); `/object/list-v2/<bucket>` is a `list`), `bucket`, `object`, `signed_link`, `response_time`, `error`, `request_id` |
| `supabase-functions` | `log_type` (`request` or `console`), `method`, `path`, `query`, `function_name`, `status`, `user_agent`, `execution_time_ms`, `function_id`, `deployment_id`, `version`, `execution_id`, `message`, `level`, `event_type` |
| `vercel-requests`, `webserver` | `c-ip` (never in Vercel's CLI request logs; a log drain has it), `cs-method`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs-user-agent`, `cs-host` (Vercel: `requestHostname`, or a log drain's `proxy.host`; a drain's top-level `host` is the deployment's own address), `country` (Vercel: `clientIpCountry`), `waf_action` (`wafAction`: `allow`, `deny`, ...), `cache_result` (`cacheResult`: `HIT`, `MISS`, ...), `route`, `environment` (`production`, `preview`), `request_id` (`requestId`, which a repeat is known by), `cs-referer`, `sc-bytes` and `cs-username` (access logs), `cs-uri-stem-decoded` and `cs-uri-query-decoded` (the address decoded until it stops changing, at most three times: percent escapes, overlong UTF-8 forms such as `%c0%af` and `%uXXXX`, so `%252e%252e%252f` and `..%c0%af` read as `../`; in the query a `+` as logged is a space; a control character is written as an escape such as `\x00`, never raw; decoded a parameter or path segment at a time, and a value whose name says it holds a secret, or whose raw form would be redacted, is `[redacted]`) |
| `vercel-activity` | `type`, `text`, `principal_id`, `principal_type`, `principal` (the username), `principal_email`, `user_id`, `token_id`, `via`, `session_id`, `request_id`, `project` (from the payload, which Vercel sends only when asked) |
| `stripe-events` | `type`, `livemode`, `object_id`, `customer`, `amount`, `currency`, `price_id`, `percent_off`, `failure_code`, `payment_status`, `request_id`, `email`, `previous_attributes` (the dotted paths of what changed), `payouts_enabled`, `destination` (a payout's bank account or card, or the account an `account.external_account` event is about), `card_fingerprint`, `fraud_type`, `reason` (a dispute's, a review's or a refund's), `duration`, `duration_in_months` (a repeating coupon's), `amount_off` (a coupon's fixed discount, in the smallest currency unit), `max_redemptions`, `unit_amount` |
| `stripe-activity` | `type`, `livemode`, `account` (the context), `actor_type`, `actor_email`, `actor_key`, `details_type`, `related_object`, `related_type`, `request_id`; dashboard sign-ins (`user_access_started`): `client_ip`, `country`, `city`, `region` (from `network`), `risk_signals` (the signals as text) and `risk_signal_count`, `roles`, `surface`, `user_agent` (`dashboard_client`'s `user_agent`, or its text); keys: `api_key_id`, `api_key_name`, `api_key_type` (`publishable_key` or `secret_key`; a restricted key is logged as `secret_key` too), `api_key_expires` (true when an expiry is set, false when none is), `api_key_ip_allowlist` (true when an address list is set, false when none is), `api_key_managed_by`; exports: `export_type` |
| `github-events` | `record` (`event`, `deploy_key`, `webhook`, `secret` or `workflow_run`); events: `type` (`PublicEvent`, `MemberEvent`, `DeleteEvent`, `PushEvent`, `ReleaseEvent`, ...), `action`, `actor`, `repo`, `ref`, `ref_type`, `member`, `release_tag`, `public` (false for a private repository's events); deploy keys: `key_id`, `key_title`, `read_only`, `actor` (who added it); webhooks: `hook_id`, `hook_host`, `hook_url_hash`, `insecure_ssl`, `active`, `hook_events`; secrets: `secret_name`, `secret_changed`; runs: `run_id`, `workflow`, `run_event`, `path`, `head_branch`, `head_repository`, `from_fork`, `actor`, `triggering_actor`, `run_attempt`, `conclusion`; deploy keys, webhooks and secrets: `standing` (see Settings and the window, above) |
| `app` | Every key as logged (an empty or null value too), with dotted paths into nested objects |

Each field is read from a list of candidate paths, because the CLI, the API, exports and drains
shape records differently (see `scripts/lib/logsources/`). Supabase does not document `jwt_role`,
`grant_type` or `redirect_to` as log fields: `grant_type` and `redirect_to` are taken from the query
string, and `jwt_role` from `request.sb.jwt` when the logs carry it. Vercel documents few of its CLI
request fields; the names above were read from live `vercel logs requests --json` output on 7 December 2026.
The Supabase mappings are confirmed against documentation.
Stripe renders each event in the API version it was created with, so `percent_off` and `duration` are
also read from a promotion code's `promotion.coupon`, where newer versions put it (when it is expanded).
The activity logs carry no IP address; Stripe does not document kinds of actor other than a user.

For the database, pooler, storage and functions, the logs endpoint puts each field in a `log_attributes`
map of dotted keys (`parsed.user_name`, `req.url`) to text; values still in JSON quotes are read without
them. Not yet confirmed: the pooler's fields other than `event_message` (Supabase does not document them,
so `user_name`, `database_name`, `client_ip` and `severity` are read from likely names, and a rule that
needs one says when no record had it), whether storage paths start with `/storage/v1` (both are read),
and the values of `event_type` in function logs. Function requests carry no client address. Postgres's
`connection_from` is the pooler's address when the connection came through Supavisor.

What the database logs decides what a rule can see. Supabase logs DDL by default (`log_statement=ddl`):
GRANT, CREATE and ALTER ROLE, CREATE FUNCTION, CREATE EXTENSION, ALTER TABLE, CREATE and DROP POLICY,
DROP TABLE. DELETE, TRUNCATE and COPY appear only when they fail, or with pgAudit on. Failed password
logins always appear (FATAL, SQLSTATE 28P01); successful connections do not. A rule that needs pgAudit's
fields says "these logs never had audit_command" when no pgAudit line was read.

## Personal data

Secrets are redacted in every output, by their shape (keys, tokens) and by where they sit (a field or parameter named like a password, a token or a key, an Authorization header). The analyst files (`hunt.json` and
the timelines) keep everything else as logged, since they sit next to the raw logs. The HTML report
is the copy people forward, so emails and names become `person-1`, `person-2` in order of first
appearance; addresses stay, because they are what you act on. `merge.py --raw-report` turns this off.
The results summary in the report uses the same names. The pivot lists and search results keep values as
logged, since they are for searching other systems; their folders get a `.gitignore` like `hunt-out/`.

Four values are hidden as the logs are read, so no output, search or rule ever holds them (the raw files
under `LOGS/` still do, until you delete them):
- a secret written into SQL, which Postgres logs as written: a password (`ALTER ROLE ... PASSWORD '...'`
  with or without a space or a comment before the literal, any of `'...'`, `E'...'`, `N'...'`, `U&'...'`
  or `$$...$$`; a user mapping's `password '...'` or `"password" '...'`; a connection string's
  `password=...`, quoted or not, or a connection URI's `user:password@`), and the value given to a setting
  whose name holds `secret`, `key`, `password` or `token` (`ALTER DATABASE ... SET
  "app.settings.jwt_secret" TO '...'`, `SET ... = '...'`, `set_config('...', '...', ...)`), every literal of a
  statement that touches Supabase Vault (one that names a table called `secrets`, as `vault.secrets` or with
  `vault` on the search path, or calls `create_secret` or `update_secret`: an `INSERT`, `UPDATE`, `ON CONFLICT`,
  a `WITH` or a `SELECT` feeding it, a nested call, a `CAST` or a `||` join alike) and the key given to pgcrypto.
  It becomes `'…'`
  (`…` in a connection string), and the event gets `password_redacted`, so a rule can report that a secret
  reached the logs;
- the `token=` of a signed link, in the storage and API gateway logs (in the address, the error text and
  the referer, percent-encoded or not), which becomes a short hash (`sha256:` and 16 hex digits, also in
  storage's `signed_link`). The same link used from several addresses can still be seen, without the link
  itself;
- a GitHub webhook's address, which can hold a secret in its path: only its host and a hash are kept;
- `details.api_key.new_key` in Stripe's activity log (Stripe documents it as the new key's id; it is hidden in
  case a form of the log carries the key itself), whatever its shape and at any depth of a page, with any value
  in `details` under a secret's name, and each of them wherever else the entry repeats it, which become
  `[redacted]`; a known key shape elsewhere in `details` keeps only its prefix and last four characters. A
  key's id (`api_key_id`) is not a secret and stays readable, nor is a role
  (`apikey_role: service_role`): a name ending in `id` or `by` describes, and one ending in `role` does when its
  value looks like a role's name (a short identifier without a key's mix of capitals, small letters and digits).
  Any other value under such a name (`token_role: Zx9!qQ`) is hidden as under any name, and a known key shape is
  hidden wherever it is.

What reaches the terminal is made safe first: a control character or a text direction override in a log
value or a rule prints as `?`, so a crafted log line cannot move the cursor, retitle the window or reorder
what you read.

## Speed

Each rule is indexed by the field values it needs: a Stripe rule needs a `type`, an auth rule a `path`, so an
event is tried only against the rules it could match. Each field is read and lower-cased once per event.
`--workers N` reads with several processes: files are shared out, and a big file read a line at a time is cut
into 8 MB parts at line ends. Correlations run once all the parts are in, so the result, `hunt.json`
included, is the same with one worker or many. Logs smaller than two parts are read in one process, where
starting others costs more than it saves.

`tools/bench_hunt.py` times the hunt on 300,000 synthetic events. On a 16-processor development PC, on
6 December 2026:

| | Events a second |
|---|---|
| Before this work | 26,800 |
| One worker | 46,400 |
| Two workers | 75,400 |
| Four workers | 124,300 |

## Limits

- The hunt sees only what your providers still keep: Supabase 1 day on Free and 7 on Pro, Vercel 1 hour
  on Hobby and 1 day on Pro, Stripe events 30 days. A clean result covers the window shown, nothing more.
- A hit is a lead to look into, not proof of an attack.
- GitHub's personal security log and an organisation's audit log are not read: the first has no API,
  and the second's API needs GitHub Enterprise Cloud.
- Vercel's CLI request logs carry no client address (a log drain does), so the web rules that need one do
  not run on them.
- Stripe events and both activity logs carry no IP addresses. Stripe's API request logs are not
  collected, and its activity log is a preview that can lag by 10 minutes or more.
- Supabase function requests carry no client address, and Postgres sees the pooler's address for
  connections made through Supavisor.
- It is built for the logs of a small or medium app, not for terabytes.
