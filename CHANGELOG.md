# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **CFG-004: catches that can only see harmless text.** The error message a catch sends is no longer reported when
  nothing in its try can throw an internal error: it only reads the request, calls `fetch`, queries Supabase (which
  returns its errors) or throws the app's own words, or everything else runs after a webhook's signature was checked, so
  only its sender reads the answer. One call that cannot be placed keeps the finding.

## [0.3.1] - 2026-12-27

Version `0.3.1`. Still a pre-release: expect false positives and gaps. It fixes the known problems listed under 0.3.0.

### Security

- **Redaction missed many services' keys when nothing named them.** A key passed as a bare argument, in a list or in a
  log line kept its full text in the report, `findings.json` and the terminal unless its prefix was a known one. Keys
  of Google, Hugging Face, Groq, xAI, OpenRouter, Replicate, Perplexity, DigitalOcean, Vercel, Doppler, PlanetScale,
  Databricks, Docker Hub, PyPI, Tailscale, Grafana, Polar, Square, Shopify, Mailgun, Brevo, Twilio, Telegram, Slack
  apps, Linear, Notion, Sentry, PostHog, Airtable and Figma, AWS temporary key ids, and Stripe organization and
  ephemeral keys are now hidden wherever they stand. A key with no prefix (an AWS secret access key) is still hidden
  only beside a name that says what it is.
- **A test account's session could cross the network in the clear.** `probe.py scan` now refuses a plain `http` address
  of another machine when test accounts are set.

### Fixed

- **`watch.py` lost logs.** Each Stripe and Vercel read replaced the one before it, so the rolling hunt saw only the
  latest. Every read is now kept beside the earlier ones. A provider's two logs are read apart, so when one fails it
  asks again from where it stopped; a read that stops early asks again for up to an hour. `--once` exits 1 and says why
  when a read failed, and a first read that got nothing no longer counts as what was there before.
- **One file could stop the audit.** A `package.json` or `pyproject.toml` of an unexpected shape, Python nested too
  deep to parse, a link that leads nowhere, or a file that cannot be opened. The last two are now listed as not read, as
  are folders that cannot be listed, in the project and in a folder of logs.
- **One file could hang the audit.** A long line of brackets or slashes, or a Prisma schema or migration of blocks that
  never close, took minutes, since the work grew with the square of its length.
- **Checks that passed over what they had not read.** DB-003, DB-005 and DB-006 without usable migrations or a snapshot,
  and 18 checks of a Python app's code when a file of it does not parse here, now say they could not check. A pass
  beside a scan that could not finish says which part was not checked.
- **DB-005** took `set name = case ... end, updated_by = auth.uid()` for a comparison with the caller, **PAY-003** let a
  `const plan` in one function vouch for another function's `plan`, and **APP-003** took a parameter typed with an alias
  of the project's own class (`inbox: InboxDep`) for a library's object. Each hid real findings.
- **`changed-only` could be led astray.** An added line that reads `++ b/other` moved the lines after it to another
  file, so `fail-on` missed them.
- `--write-baseline` leaves out no finding the SARIF holds (those a review set aside were missing). `run_checks.py` and
  `recon.py` exit 2 for a project folder that does not exist, and `hunt.py` exits 1, as documented, for a bad option.
- A Vercel page that says there is more but names no next page marks the read partial. `pyproject.toml` dependencies
  are read on Python 3.9 and 3.10 too.

## [0.3.0] - 2026-12-26

Version `0.3.0`. Still a pre-release: expect false positives and gaps. It fixes a security problem in the GitHub
Action, so update a pinned commit.

### Security

- **The GitHub Action could run a file of the project it audits.** The action counted the findings with an inline
  `python -c` started in the workspace, where Python looks for modules first, so a `json.py` at the project's root was
  run in its place. With an ordinary `pull_request` from a fork that code had a read-only token and no secrets; in a
  workflow that checks out a pull request under `pull_request_target` it had what the job had. Both inline calls now
  run isolated (`-I`). Version 0.2.0 is affected, and any commit after it up to this fix: move the action's pinned
  commit to this release.

### Known problems

- `watch.py` saves each Stripe and Vercel read under the same file names, so a read replaces the one before it and the
  rolling hunt sees only the latest. When one of a provider's two logs cannot be read, the next read of that one starts
  after the gap too. Until this is fixed, use `collect.py` and `hunt.py` for those two providers.
- A malformed `package.json` or `pyproject.toml`, or a very deeply nested Python file, stops the whole audit.
- DB-005 passes when a Supabase project has neither migrations nor a snapshot, and APP-003 when a Python file with
  routes does not parse: read those two passes as "not checked".

### Added

- **watch.py.** Keeps reading Supabase, Vercel, Stripe and GitHub logs every few minutes through the read-only CLI
  commands of `collect.py`, each read from where the last stopped, and runs the rules over a rolling window of the
  recent days, so correlations hold across reads. Each new hit at or above `--alert` brings one desktop
  notification naming the rules, its text never parsed by a shell or a script; the first read only shows. A
  dashboard at 127.0.0.1, at a secret link and refusing other host names, shows the hits, mutes rules, and names
  for each log the hours it read, failed reads, and the hours a provider may have dropped before a read, from
  each plan's retention (`--supabase-plan`, `--vercel-plan`; the shortest when not given). No token is stored:
  each CLI keeps its own login. See [docs/watch.md](docs/watch.md).
- **A review of the findings.** In the skill, after the audit runs, Claude reads the code behind each medium and low
  finding and sets aside only the ones it can show are safe, on one of six grounds (a check the analysis did not
  follow, code that never runs, a value the server sets, a value that is not secret, data the app already serves to
  anyone, a misread), each citing the lines that show it ([references/review.md](skills/stillopen/references/review.md)).
  `audit.py --review` applies it with guard rails of its own: every cited line must hold the quoted text, high and
  critical findings and those with signs in the logs stay in the list with the review as a note, and a finding a live
  probe confirmed cannot be named. Nothing is deleted: the report lists what was set aside, with the reasons, and the
  SARIF output keeps every finding. `findings.json` is now schema 1.3, with `set_aside`, `reviewed` and a finding's
  `review`.
- **SEC-004: a secret given to a helper.** A key passed to a function of the project that puts its argument in a query
  string is reported where it is passed (`_get(http, "me", access_token=token)` when `_get` ends in
  `urlencode(params)`; in JavaScript, a helper that builds a `URLSearchParams`), one or two functions deep. A helper
  that sends it in a body, or takes it out first for a header, is left alone.
- **AUTH-005: what sign-out leaves behind.** A list of keys to clear at sign-out is now compared with the keys the code
  writes, in `localStorage` and `sessionStorage`; before, any loop that cleared a list passed the check. New: one
  low-severity finding for the keys a sign-out list leaves out, maps kept by user id, and personal data that is
  ignored once too old but never removed.
- **CI-004: a plan without branch rules is an answer.** When GitHub refuses a private repository's rules because its
  plan has none, `snapshot.py` records that, and an unprotected default branch is reported with a way to guard the
  deploy without a paid plan; before, it was "could not check". An open branch whose pushes a workflow deploys to
  production is medium, not low.
- **PRIV-001, consent recorded without the person agreeing**, in a new area, personal data and consent: agreement to
  terms or a privacy policy recorded by code that runs on its own (an auth listener, an effect when a page opens,
  NextAuth's hooks, a route that ends a sign-in) with the app's current versions; a new version written over the record
  of the old one; and a failed record, or a failed lookup, answered as done. Planted in the demo app, fixed in its
  twin, with its Sigma rule.
- **AUTH-012, DB-007 and PAY-012: a failure reported as something else.** A sign-in check that answers 401 or 403 to any
  error, an outage of the auth provider or the database too, and may count it as a failed attempt; a Supabase query that
  asks for more rows than the API returns (`max_rows` in the project's config, else 1,000), so that totals, exports and
  clean-ups work on part of the data; and a refund whose status is never read, in a project that handles none of the
  events that say it failed. Each is planted in the demo app and fixed in its twin, with its Sigma rule.
- **PRIV-002 to PRIV-005: personal data.** A data export that never reads some of the tables with a person's rows, turns
  a failed read into an empty list, or an account deletion that leaves rows in a table nothing clears; a user's id or
  address sent to an ad or analytics platform raw beside its own hash, also when the caller builds the event id; email
  addresses, phone numbers and names in log lines (one finding for a project; fields the project's own logger hides do
  not count); and private messages, replies and tickets put in push notifications. What a request carries is followed
  through local names and the project's own functions, in JavaScript, TypeScript and Python (`lib/payloads.py`). Each is
  planted in the demo app and fixed in its twin, with its Sigma rule.
- **CI-005, CI-006, CI-007 and AUTH-013: tests, dependencies and sign-out.** A test of a security control that never runs
  in CI, skipped every time or by an environment variable for every value the project's CI files give it; open
  Dependabot alerts, one finding for each package, read by a new GitHub snapshot operation (`dependabot_alerts`), and a
  repository where GitHub says they are off; a build that installs with a command that may resolve versions the
  committed lockfile does not hold, and audit exceptions with no expiry or review date; and a sign-out with
  supabase-js's default global scope that the app makes on its own when a session fails, which ends the person's
  sessions on every device. A sign-out from a button is not a finding: the check's note names those places. Each is
  planted in the demo app and fixed in its twin, with its Sigma rule.
- **NAT-001 and NAT-002: mobile apps.** A new area. A session kept in a phone's plain storage: an auth client given
  AsyncStorage, Capacitor's Preferences or an MMKV store with no key, a token written to them, and the same in
  SharedPreferences and UserDefaults from Dart, Kotlin and Swift; and an iPhone app whose privacy manifest is missing
  (a Capacitor app that uses Preferences), does not declare UserDefaults, or is not built into the app because the
  Xcode project does not copy it, the repository does not hold it, or git ignores it. Each is planted in a small
  Capacitor app inside the demo and fixed in its twin, with its Sigma rule.
- **PW-012, PRIV-006 and PRIV-007: three reasoning checks.** Claude reads the code and cites both ends, as for
  PW-001: screens that decide "paid" from the plan column while the server also reads the subscription's status and
  end; a factual statement of the privacy page ("hashed", "never", "only") that code contradicts; and an age limit or
  legal notice chosen by a language, currency or format setting in one place and by the jurisdiction in another. A
  trial of a code check for the first found 11 projects in 95 with both halves, but could not tell a plan column the
  server keeps up to date from a stale one, so it is a reasoning check. Each is planted in the demo's notes with its
  fixed twin, and has its Sigma rule. The catalogue is 75 checks in thirteen areas and 223 Sigma rules.

### Fixed

- **Large projects.** To find a helper's callers, and a guard off the route's path, APP-003 read every file of the
  project again for each change it asked about. On a project of about 8,000 files that took 490 seconds of a
  573-second run, and on one of about 11,000 the checks never finished. Each is now read once per project, as are the
  guards found before a call and a file's matching brackets: APP-003 takes 9 and 8 seconds on the two, and finds the
  same changes it did.
- **APP-003: a database function that calls another.** When the SQL body of a function called through `rpc` calls
  another function the migrations define, that function's body is now read by the same rules, six functions deep
  at most, instead of the call counting as one that may write; a helper many functions call is read once. A role
  lookup that called the project's own context function, both only selecting, was reported on every route that
  checked a role.
- **APP-003: SQL that only reads.** `percentile_cont(...) within group (...)`, a WITH query's column list (`with
  levels(role, lvl) as (...)`), `get_byte`, `to_regclass` and the like, and PL/pgSQL's `PERFORM` of a function that
  only reads were taken for calls that may write. They are read as reads now; a `PERFORM` of a function that writes
  says which write it reaches.
- **Row-level security turned on in a loop.** A migration that sets up several tables the same way in a DO block,
  `foreach t in array array['sales', 'commissions'] loop execute format('alter table public.%I enable row level
  security', t); ... end loop`, was not read, so DB-001 reported each of those tables as having row-level security
  off (54 tables on one project). Such a loop is now read as the statements it runs for each name, when nothing in
  the block decides whether it runs and every statement in it is `execute format(...)` of a literal; the policies,
  grants and revokes it makes count too.
- **AUTH-008: a handler exported by its name.** `export const GET = handle` was read as the name alone, so a check of
  the caller further into `handle` was not followed: a cron secret compared in constant time by a helper of the
  project, two calls in (46 routes on one project). The function's own code is read now. A 405 answer built through
  a helper that only stamps a request id on the response now counts as a refusal.
- **DB-005: functions meant for signed-in users.** A SECURITY DEFINER function that `anon` cannot run, that a
  migration grants to `authenticated` by name, and whose code compares the caller's id with something
  (`where user_id = auth.uid()`, in its own body or in a function of the project it calls) is no longer reported
  (68 of 73 findings on one project). Testing the id for null, or writing it into a row, is no such comparison, so a
  function that only checks that someone is signed in is still reported.
- **PAY-003: plans that cannot be missing, and fallbacks that grant nothing.** `team.plan !== "FREE"`, where the
  Prisma schema makes `plan` a required enum of FREE and BASIC, lets no missing or unknown plan in, and is no longer
  reported; nor is a const typed as that enum, or set from a function that returns only string literals. It still is
  when the enum has a value such as EXPIRED or PAST_DUE. A paid default for the tier a feature needs
  (`MODEL_MIN_TIER[id] ?? "pro"`), for a plan held before, for a plan's name, JSX text or a function named for display
  is not an entitlement, and `hasActiveSession` is no plan check. 18 of 23 findings across ten projects.
- **APP-003: store syncs, commits before a stream, and helpers handed the request.** A store sync that marks the
  caller's subscription inactive only when Apple or Google answers that it lapsed, through a function held in a name
  (`const deactivate = async () => ...`), is now judged where that function is called, and reads of the App Store
  Server API and google-auth-library's `request({ url })` count as the store's answer (26 routes on one project). A
  SQLAlchemy commit that only ends a transaction before a stream was kept because a list's `append` and Redis
  pubsub's `subscribe` were taken for project methods of the same name, which change rows; a method called on
  something the project does not make (a container the function builds, a parameter typed `redis: Redis`) is no
  longer guessed to be one. A create of the caller's own missing row is no longer a change because a helper on the
  way was handed `req`, when what it passes on is only the session's user. 38 findings across four projects.
- **Test files read as app code.** `*.clienttest.tsx` and the like, component stories and test-runner setup files
  (`vitest.setup.ts`) are now left out by every check, as other tests are.
- **Workspace packages.** A helper in one of a monorepo's own packages, imported by its package name (`@acme/db`,
  `@acme/db/client`), is now read as Node resolves it: the package's `exports` (subpaths, conditions and `*`
  patterns), else `main` or its index, a build output such as `dist/index.js` looked for as its source under `src/`.
  Before, the checks that follow a route's helpers stopped at the package and, in APP-003, judged the helper by its
  name.
- **A name destructured from a call.** `export const { signIn, auth } = NextAuth({...})` binds `signIn` to what the
  call gives, no longer to a method of the same name inside its arguments (the config's `callbacks.signIn`), so a
  route that only starts a sign-in is not read as running the sign-in's callbacks.
- **APP-003 false positives.** A call is no longer judged by its name when it builds a value: a class or a component
  named in CapWords (`DeletePayoutAccountModal`, `new ZipArchive()`), or a function from Node's `crypto`, `zlib`,
  `path`, `url`, `util` and the like (`createCipheriv`), pydantic (`create_model`), the standard library's pure
  modules, `cryptography`, `jwt` or `jose`. An OAuth or OpenID Connect callback that refuses the request unless the
  `state` in its query matches the one in the cookie set when the sign-in began is left out, in JavaScript and
  Python. A row created only when missing now also covers a create inside `if (!row) { ... }`, Drizzle
  (`select().from(table).where(eq(...))` before an insert, or `.onConflictDoNothing()`), shorthand values
  (`{ userId }`), and the signed-in user a session call gives though it is handed the request's headers.
- **CFG-004 false positives.** Error text that only staff reach is left out: the route is served under an admin path
  and checks for an admin before the `try` whose `catch` sends it, or as the first call in that `try`. Both are
  needed, since on other routes an admin check may be for an admin of a customer's own account.
- **Inherited methods, braced return types and type parameter defaults.** A method a class gets from a class of the
  project it extends (`class SlackProvider extends OAuthProvider`) is now followed; a function whose return type
  holds braces (`Promise<{ id: string }>`, `{ ok: boolean }`) is read from its body, no longer from the type; and
  one whose type parameters have defaults (`function createPageBuffer<TItem, TMeta = unknown>(...)`) is found at
  all. Code these hid is now checked, so a scan may report findings it missed before.
- **More APP-003 false positives.** An OAuth callback is also left out when it checks the state the app stored when
  the sign-in began: a lookup by the query's state (in Redis, its database, or a function named for the state) that
  refuses the request when nothing is found, a function given both the query's state and the cookie's
  (`validateOAuthCallback({ receivedState, storedState })`) whose failure ends it, a call that throws on an unknown
  state, or Authlib's `authorize_access_token` in Python. An insert into an audit trail or an access log
  (`data_export_audit`, `AuditLog`, `access_log`) is left out as a record of the visit, and a use timestamp may come
  from a name declared with the current time (`const usedAt = new Date().toISOString()`). An update that stores
  another service's answer is also left out when the answer comes through a function of the project that reads that
  service (`getConfigResponse(domain)`, which asks Vercel), or when an earlier `if` leaves unless the answer is
  there.
- **Checks that stopped on some code.** Each made its whole result "could not check" for the project:
  - APP-003 on a Prisma update on a GET path whose `data` was a shorthand (`update({ where, data })`), since 0.1.0.
    That `data` is now read where the function declares it.
  - PAY-003 on a function whose name holds no word (`_`, `$`).
  - WH-001 on a Python file with a Python 3.12 type alias (`type Payload = dict[str, str]`).

  `tools/bench_checks.py` now counts a check that stopped as an error of the run, where before the findings it
  lost went unnoticed; that is how the last two were found.
- **APP-003: values read through names.** The values of an update that stores another service's answer are read
  through shorthands (`{ active }`), objects held in a name (`update: subscriptionData`, the declaration in scope where
  the function declares the name twice), spreads of constant objects (`...stripeStoreReset`, whose values are `null`
  and `Prisma.DbNull`) and TypeScript casts (`"APPLE" as const`).
- **PW-011: an id an earlier lookup confirmed.** A Supabase lookup filtered by the visitor's id and by the user's own
  column, its `data` stopped on with `if (!row) return`, now confirms that id for later queries, as a Prisma lookup
  already did. And a confirmed value confirms another: a document looked up by its id and a team the route has
  confirmed, then stopped on, makes the document's id the user's own, so a later update by that id alone is not
  reported.
- **WH-001 false positives.** When a Python webhook names its event types only in a list at module level, a signature
  check in the last statement of the function that reads the body now counts (`try: return
  stripe.Webhook.construct_event(...)` in a FastAPI dependency's `__call__`); before, only the statements ahead of
  the last one did. Of the `customer.` events only Stripe's own make a Stripe handler, so another provider's (Polar's
  `customer.state_changed`) does not.

## [0.2.0] - 2026-12-18

Version `0.2.0`. Still a pre-release: expect false positives and gaps.

### Added

- **AUTH-011: MCP servers that run their tools for callers without a key.** 58 checks now. mcp-handler's
  `withMcpAuth` hands a request with no bearer token to the MCP handler unless `required: true` is set, and checks
  `requiredScopes` only once a token is verified. A call that leaves `required` out or false is reported when its key
  check can answer "no caller" and no tool reads who is calling (`authInfo`, the request's `auth`, or a request-scoped
  `AsyncLocalStorage`). Over the MCP files of 30 public apps it reports none, after the one false positive there (tools
  reading the caller from an `AsyncLocalStorage`) was fixed. It is planted in the demo's reports agent server, and
  its Sigma rule finds tool calls answered with no caller in the app's logs.
- **Attacks in the demo's logs.** `demo/make_logs.py` plants 21 attacks, 12 of them new, most using a flaw planted
  in the demo app: the MCP tools run with no key, refunds through the open admin route, other customers'
  subscriptions read by id, the paid forecast asked for with `?plan=pro`, `grant_pro` called with the public key, a
  sign-in link that sends the user on to another site, Pro granted without a payment, the AI summary run hundreds of
  times an hour, the exports bucket listed, a plan switched on before the payment arrived, admin rights from user
  metadata and a plan set from the browser. Each names its flaw and the rules that must find it, and
  `tests/test_demo_stories.py` checks that each is found within its own minutes and that no rule fires anywhere
  else. [demo/PLANTED.md](demo/PLANTED.md) lists them.
- **The rules in a SIEM.** `siem/` holds the rules as Splunk saved searches, KQL for Microsoft Sentinel and ES|QL
  for Elastic, written by `tools/siem_queries.py` with pySigma's converters. They read the events the new
  `hunt.py export` writes: each record once, as JSON, with its source and the fields the rules read. Values from
  `hunt.config.json` come from a Splunk lookup or a Sentinel watchlist. pySigma's KQL converter writes no
  correlations, so the tool writes them itself (counts, distinct values and sequences, in fixed windows), and mends
  what the converter gets wrong in KQL (`=~` on booleans, numbers written as text, a column named with a KQL word).
  `siem/sentinel/columns.json` is the table's columns, and CI parses and type-checks every KQL query against them
  with Microsoft's parser (`tools/kql_check`, pinned with its hash). A rule a converter cannot express (ES|QL has no
  value lists, ordered correlations or `\b` in a regular expression) is listed with the reason in
  `siem/README.md`, never written half-converted. CI installs the converters and checks the files are current.
- **A summary on the Action's run.** The Action writes the findings as a table on the run's summary page, worst
  first, each linked to its line. With `changed-only` on a pull request, the table and `fail-on` keep to findings
  with a place, or a step of their trace, on a line the pull request adds or edits; when the base branch cannot be
  fetched, every finding counts and the run says so. `sarif.py` does the same with `--summary`, `--link` and
  `--changed`. Text from the repository is escaped, so a file name cannot add a link or HTML to the page.
- **A hunt as a Navigator layer.** `hunt.py layer hunt.json --out FILE` writes the techniques of the rules that
  fired, scored by their hits, with the rules in each tooltip and no value from the logs, to open in ATT&CK
  Navigator beside the coverage layer.
- **ATT&CK Navigator layer.** `docs/attack-layer.json`, written by `tools/attack_layer.py`, scores each ATT&CK technique
  by the rules that look for it and names them in its tooltip. `docs/detections.md` and the README link to it opened
  in MITRE's hosted Navigator. A test keeps it current.
- **SARIF and a baseline.** `sarif.py` turns `findings.json` into SARIF 2.1.0 for GitHub code scanning: a rule a
  check, from its document, with its CWEs and a security-severity; a result a finding with a file location, with a
  fingerprint that follows the code when lines move and its trace as a code flow. `--write-baseline` records the
  findings already known and `--baseline` leaves them out, so a check that is wrong about your code says so once;
  `--fail-on` exits 1 on a new finding that severe. Findings with no file location stay in the HTML report.
- **GitHub Action.** `action.yml` runs the audit and `sarif.py` and uploads the SARIF to code scanning (not on pull
  requests from forks, which GitHub gives no permission to upload). Its inputs reach the scripts through the
  environment. CI runs it on the demo's vulnerable app.
- **Attack path in the report.** A finding's trace opens with its steps drawn as a path, from where an attacker
  comes in to what it lets them do: the flaw steps marked, the impact in red, each with its file and line, and each
  a button to its step in the list below.

### Changed

- **ATT&CK 20.** The rules follow ATT&CK Enterprise 20.1, which split Defense Evasion into Stealth and Defense
  Impairment and revoked T1562. 23 rules were retagged: T1562 became T1685 (Disable or Modify Tools), T1562.007 became
  T1686.001 (Cloud Firewall), as ATT&CK's revocations say; second-factor changes moved to Defense Impairment; valid
  accounts, indicator removal and the replayed Stripe event to Stealth; reused tokens (T1550.001) to Lateral Movement,
  the only tactic ATT&CK 20 lists that technique under. `tools/attack_catalog.py` holds the version, the tactics and
  every technique the rules use, from MITRE's STIX data, and a test fails when a rule uses one it does not hold.

### Fixed

- **Workflow reader.** A list or a value that starts on the line after its key (`needs:` then `[` with one job a line,
  or `run:` with the command on the next line) made the reader give up, so CI-001, CI-002 and CI-003 said "could not
  check" for the whole file. Both are now read, joined over their lines as YAML does.
- **Self-repository actions.** CI-001, CI-002 and CI-003 now follow actions and reusable workflows named with
  GitHub's self-repository syntax (`uses: $/.github/actions/build`) as they follow `./` ones. CI-003 and SEC-002 no
  longer count such an action as an unpinned third-party one. CI-001 treats it as the workflow's own code: after a
  checkout of a pull request, it counts only when one of its steps runs the checked-out code.
- **AUTH-008 false positives.** FastAPI guards built by a factory (`Depends(org_guard(policy))`, or a module-level
  `auth = authenticator(...)`) are followed to what the factory returns, and a guard class that hands over to its
  base with `super().__call__(...)` is judged by the base's check. A Next.js wrapper that takes an API key from the
  `Authorization` header, looks it up and answers 401 when nothing matches now counts as a check of the caller; a
  header that is only checked for being there still does not.
- **HUNT-035.** The Postgres error code it matches is written as text (`'42501'`), as the logs hold it; unquoted,
  YAML read it as a number, which the hunt matched loosely and a SIEM would not.
- **AB-001 and AB-003 false positives.** asgi-ratelimit's `RateLimitMiddleware` now counts for the FastAPI routes
  its config's path patterns match, read through spread tables and a table picked by environment.

## [0.1.0] - 2026-12-17

Version `0.1.0`, the first release. It needs Python 3.9 or later and nothing else. It is a pre-release: expect
false positives and gaps.

### Added

- **Checks.** 57 checks in eleven areas read the code, migrations and workflows and, with your consent, the provider
  settings and the domain's DNS records: authentication and sessions, payments and checkout, webhooks, paywall and
  access control, database and row-level security, rate limiting and abuse, secrets, web configuration, CI/CD,
  application logic, and email and DNS. Each check has CWE and OWASP ASVS 5.0 references, an exploit path, a fix ready to
  paste into Claude, log signals and a Sigma rule validated with pySigma. The full list is in
  [docs/checks.md](docs/checks.md).
- **Monorepos.** A Next.js app need not sit at the project's root: each folder whose `package.json` depends on next,
  or that holds a `next.config`, is read as an app of its own, with its routes, middleware and entry page. An app's
  middleware covers its own routes only. In a project with several apps, the live scan asks for `--app`, the folder of
  the one at its address.
- **Reasoning.** A reasoning check in which Claude reads the code for what a pattern cannot see. A note that cites a
  line that is not there, or that does not hold the quoted text, is rejected.
- **Provider settings.** `snapshot.py` keeps only the Supabase, Stripe, Vercel, GitHub and DNS settings the checks
  read, from read-only commands piped straight in, so secrets never reach the screen or the disk. `dnslookup.py`
  reads the domain's records through one DNS-over-HTTPS resolver you approve, for the names the code holds.
- **Live scan.** `probe.py scan` runs 12 read-only probes that ask the running app what the code says it allows, as
  a visitor and as test accounts you sign in yourself. A finding a probe reproduces is marked confirmed live, with
  the request as evidence; one where the scan only saw a difference is marked seen live. The probes cover redirect
  allow lists, Supabase's public auth settings, the tables the public key can read, what the bundle gives away,
  routes that answer someone signed out, trusted origins and security headers, rate limits a forged header resets,
  mail and domain records, open redirects, preview deployments, paid data sent to a free account, and one account
  reading another's records. See [the probes reference](skills/stillopen/references/probes.md).
- **The scan's safety rule.** The scan sends only GET, HEAD and OPTIONS with no body, within a request budget,
  never follows a redirect and stops on any server error. It asks only routes where no route-specific write was
  found and every call was followed or matched a short, documented list of library calls of known effect. A route
  that another route's pattern also fits is asked only when the framework's own order shows its handler answers
  first. The HTTP client refuses every other route, whatever the probe, and the plan names each route left out and
  why; you can ask one after reading its code with `--route PATH --allow-unresolved`. A production target needs a
  yes that names the domain.
- **Detections.** 205 Sigma rules: the rule of each of the 57 checks and a hunt pack of 148 rules over Supabase, web
  requests, Vercel activity, Stripe events and activity, GitHub, and chains across events. Each pack rule ships with
  events that must match and events that must not. [docs/detections.md](docs/detections.md) lists every rule with
  its log sources, level, ATT&CK techniques and what it needs from you.
- **The log hunt.** `collect.py` fetches logs with each provider's own CLI, read-only, after you agree to the plan
  it prints. `hunt.py` runs the rules, and any of your own, over 14 log sources (Supabase, Vercel, Stripe, GitHub,
  web servers and your app's own logs), in the spirit of Hayabusa: a coloured terminal timeline, a results summary
  that says where to look first, CSV and JSONL timelines in five profiles including Timesketch's, rule filters, and
  `metrics`, `logins`, `pivot`, `search` and `rules` to follow a lead. See [docs/hunt.md](docs/hunt.md).
- **The report.** `audit.py` runs every check that applies and writes one offline HTML file with two ways in:
  Plain, what to fix first in plain words, and Security, every finding with its code, trace, live evidence,
  references, Sigma rule and log hits, with an evidence explorer that filters every hit and exports it to CSV. It
  prints, follows your light or dark setting, and its content security policy blocks every network request and,
  through Trusted Types, any parsing of text as HTML. Characters that change how text reads (bidirectional
  overrides, zero-width and tag characters, control characters) are shown by name, on the page and in what it
  copies, so a file name or a log line cannot pass for something else.
- **Safety and privacy.**
  - Read only: the tool never edits code and never writes to a provider, and every provider command is read-only.
  - Consent: Claude asks before each provider, each probe and each log collection.
  - Secrets are redacted in everything the tool makes and shows. Test accounts come from environment variables
    only, and requests are logged by the account's name, never its token. The raw logs `collect.py` saves are the
    one exception, kept in a folder git ignores.
  - The audit reads only files whose real path is inside the project, and refuses to write through a link.
  - The scripts send nothing anywhere except to your own providers through your own CLIs, to the one DNS resolver
    you approve and to the probe targets you approve.
  - Code, comments, provider answers and logs are read as data, never as instructions. See
    [SECURITY.md](SECURITY.md).
- **Packaging.** `SKILL.md` with its reference files, a Claude Code plugin manifest and a marketplace, so the skill
  installs with `/plugin`. It also works copied into `.claude/skills/` or uploaded to Claude.ai as a custom skill.
- **Repository.** A demo app with every flaw planted (listed in [demo/PLANTED.md](demo/PLANTED.md)), its fixed twin
  and three days of synthetic logs, the README, SECURITY.md, CONTRIBUTING.md, generated check and detection lists,
  issue forms, and CI on Ubuntu and Windows.
- **Measurement.** `tools/bench_checks.py` runs the deterministic checks over public repositories, each pinned to a
  commit, and scores the findings against a private list of verdicts; a fix must keep every labelled true positive.
  On five held-out sets, 72 repositories the checks were never tuned against, 40% of 1,927 findings were true, and
  the route checks (AUTH-008, APP-003 and PW-011) about 6%. The verdicts are drafts by Claude, not yet confirmed by
  a person. The results are at [stillopen.github.io](https://stillopen.github.io).

[Unreleased]: https://github.com/stillopen/stillopen/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/stillopen/stillopen/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/stillopen/stillopen/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/stillopen/stillopen/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/stillopen/stillopen/releases/tag/v0.1.0
