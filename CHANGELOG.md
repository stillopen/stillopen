# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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

[Unreleased]: https://github.com/stillopen/stillopen/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/stillopen/stillopen/releases/tag/v0.1.0
