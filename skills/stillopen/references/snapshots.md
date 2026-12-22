# Reading provider settings

Sixteen checks read how the user's providers and domain are set up:

| Provider | Operations | Checks |
|---|---|---|
| Supabase | `auth` | AUTH-002, AUTH-004, AUTH-007, AUTH-009, AUTH-010 |
| Supabase | `tables`, `policies`, `update_columns`, `functions`, `buckets`, `storage_policies`, `migrations` | DB-002, DB-003, DB-005, DB-006, and AUTH-010 when the project has no migrations |
| Stripe | `webhook_endpoints_live`, `webhook_endpoints_test` | WH-008 |
| Vercel | `project` | CFG-005 |
| GitHub | `repository`, `default_branch`, `branch_rules`, `dependabot_alerts` | CI-004, CI-006 |
| DNS | `answers` | MAIL-001, MAIL-002, MAIL-004 |

Without a provider's settings these checks report that they could not check, and the audit says so. That is a valid result; do not guess settings.

## Rules

- **Ask first.** For each provider, show the user the exact commands below, what they read, and which login they use. Run them only after a yes for that provider.
- **Pipe, never print.** Every command's output goes straight into `snapshot.py`. Never run a command on its own to look at the output, and never save raw output to a file. The Supabase auth settings, for example, hold the SMTP password and OAuth client secrets. `snapshot.py` keeps only the fields the checks read.
- **Credentials stay with the user.** Each command uses the provider CLI's own login, or an environment variable the user sets in their own terminal. Never ask the user to paste a token into the chat, and never write one into a command.
- **A failure is reported, not worked around.** If a command fails (not logged in, no access, an older CLI), tell the user what it needs and move on. If `snapshot.py` refuses an answer, give the user its message. It refuses output that could make a check pass wrongly:
  - a wrong query, or one operation's answer given for another;
  - a missing value, null or a value of the wrong type where a check needs one;
  - a list that may have more pages;
  - rows that row-level security may have hidden.
- **One at a time.** Run the commands one after another. Runs that overlap wait for each other, but a queue of them is slower and harder to follow.

Below, `python3` stands for the Python command found in step 1 of SKILL.md, and `SKILL_DIR` for the skill folder that SKILL.md names. `SNAP` stands for:

```
python3 "SKILL_DIR/scripts/snapshot.py" --out .stillopen/snapshots
```

On Windows PowerShell, write `curl.exe` rather than `curl`, and `$env:NAME` rather than `$NAME`.

## Supabase

### Auth settings

The Supabase CLI has no command that prints the auth settings. Use the Management API with a personal access token that the user puts in `SUPABASE_ACCESS_TOKEN` themselves. A token scoped to the least it needs has the Auth config permission at read only (`auth_config_read`).

```
curl -sS "https://api.supabase.com/v1/projects/<project ref>/config/auth" -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" | SNAP supabase auth
```

The project ref is the subdomain of the project URL (`https://<ref>.supabase.co`). A setting the API returns as null is left out, and the check that needs it says it could not tell.

### Database

Each query in `queries/supabase/` returns one JSON cell and changes nothing. They read the `public` schema, and the `storage` schema for buckets and their policies. If the project exposes other schemas through the Data API, tell the user those were not read. Run them with the Supabase CLI v3 or later from the linked project folder. `--read-only` makes the Management API refuse anything but a read.

```
supabase db query --remote --read-only -o json -f "SKILL_DIR/queries/supabase/tables.sql" | SNAP supabase tables
```

Run the same command for `policies`, `update_columns`, `functions`, `buckets`, `storage_policies` and `migrations`, changing the file name and the operation. Use `--remote=<project ref>` when the folder is not linked.

- `migrations` fails when the project has never had a migration pushed from the CLI. Skip it then: DB-002 still runs, but it cannot say which migrations were never applied.
- `buckets` also reports whether row-level security could have hidden buckets from the role that ran it. If `snapshot.py` refuses for that reason, use one of the other routes below.
- **Older CLI.** Versions before v3 have no `--read-only`. Do not run the queries through them. Ask the user to upgrade, or use another route.
- **MCP.** With the Supabase MCP server in read-only mode (`--read-only` locally, `read_only=true` hosted), run each file's SQL with `execute_sql`. Save the JSON result alone, without the text around it, to a file. Then run `SNAP supabase <operation> --input <file> --source mcp` and delete the file. These are catalogue rows with no secrets in them.
- **Dashboard.** The user can run each file in the SQL editor, copy the single cell into a file, and you run `SNAP supabase <operation> --input <file>`.

## Stripe

Live and test mode have separate webhook endpoints, and each command reads one mode. Stripe returns at most 100 endpoints a page, and `snapshot.py` refuses a list that says it has more.

```
stripe webhook_endpoints list --limit 100 --live | SNAP stripe webhook_endpoints_live
stripe webhook_endpoints list --limit 100 | SNAP stripe webhook_endpoints_test
```

Which mode answers depends on how the CLI is signed in:
- **`stripe login`.** `--live` asks for live mode, and the CLI refuses when it is signed in to the other mode. Run `stripe switch` between the two commands when it does.
- **`STRIPE_API_KEY`.** The key decides the mode, whatever `--live` says. Run the live command with a live key and the test command with a test key. A restricted key with only Webhook Endpoints read access is the least privilege.

`snapshot.py` refuses endpoints from the other mode. An empty list cannot show its mode, though, so check which mode the CLI is in when one comes back empty.

## Vercel

```
vercel api /v9/projects/<project name or id> | SNAP vercel project
```

Add `--scope <team>` for a team project. The name is in `.vercel/project.json` once the folder is linked. The answer holds far more than the check needs, which is why it is piped. `vercel api` sends GET unless told otherwise. Vercel has no read-only tokens.

Do not use `vercel curl`: it requests the deployment, not the settings, and it creates a protection bypass token.

## GitHub

`gh` fills in `{owner}` and `{repo}` from the current folder's repository and sends GET by default. After the first command, read the default branch's name from `.stillopen/snapshots/github.json` (`items.repository.default_branch`).

```
gh api "repos/{owner}/{repo}" | SNAP github repository
gh api "repos/{owner}/{repo}/branches/<default branch>" | SNAP github default_branch
gh api "repos/{owner}/{repo}/rules/branches/<default branch>?per_page=100" | SNAP github branch_rules
gh api "repos/{owner}/{repo}/dependabot/alerts?state=open&per_page=100" | SNAP github dependabot_alerts
```

Dependabot alerts need a classic token with the `security_events` or `repo` scope, or a fine-grained token with Dependabot alerts read access; `gh auth refresh -s security_events` adds the scope. Each alert keeps only its package, manifest, scope, severity, advisory and fixed version. A full page of 100 is refused, since there may be more: then read them all with `gh api --paginate --slurp "repos/{owner}/{repo}/dependabot/alerts?state=open&per_page=100"`. When GitHub says Dependabot alerts are disabled for the repository, that is recorded, and CI-006 reports it.

GitHub returns the secret scanning settings only to repository admins, and to owners and security managers of the organisation that owns the repository, and only where the plan offers them. When they are missing, CI-004 says it could not check them.

A private repository on GitHub's free plan has no branch rules: the third command answers with GitHub's error ("Upgrade to GitHub Pro or make this repository public"). That is an answer, not a failure: `snapshot.py` records that the plan offers no rules, and CI-004 reports the default branch when it is not protected. Any other error is quoted and nothing is written; then CI-004 says the rules were not read. Tell the user what GitHub said.

## DNS

The email and domain checks read the domain's public DNS records: SPF and DMARC (MAIL-001), names whose CNAME points at something that no longer exists (MAIL-002) and CAA (MAIL-004). `dnslookup.py` takes only the app's own names from the project: its site addresses (a site key such as `SITE_URL` in the frontend's source, env files, `vercel.json` or `netlify.toml`, a page's canonical address, `sitemap.xml`, a `CNAME` file, and CORS and redirect allow lists), its sender addresses, the hosts under those domains, and each domain with its `www` name. Other companies' addresses are left out: a key with another service's prefix (`OPENAI_BASE_URL`), a value given to a call (`base_url=`), a settings object named for a service, a request's headers (an `Origin` a job sends), a site key every use of which feeds what a job or server code calls (a scraper's `BASE_URL` given to `requests.get`, a server function's base given to `fetch`), build output and minified bundles (`dist/`, the web assets in `android/app/src/main/assets/` or `ios/App/App/public/`, an `index-<hash>.js` whose content is minified), the hosts of well-known services and mail providers' shared senders (`resend.dev`). Mail domains are the app's own domains, whether or not the code sends from them (DMARC and SPF guard a domain from spoofing even when nothing sends from it, and apps often send through their provider's settings), and each sender address's domain; a host the app only calls is never one. It asks one public DNS-over-HTTPS resolver about them and prints each answer on its own line.

First show the user the names, which sends nothing:

```
python3 "SKILL_DIR/scripts/dnslookup.py" --root . --snapshots .stillopen/snapshots --dry-run
```

Then, with a yes:

```
python3 "SKILL_DIR/scripts/dnslookup.py" --root . --snapshots .stillopen/snapshots | SNAP dns answers
```

- **Name the resolver when you ask.** The questions go to `cloudflare-dns.com` by default, or to `dns.google` with `--resolver google`. That host learns which names were asked about. Nothing else is sent, and no login is needed.
- **Never guess names.** Add `--name <host>` (repeatable) for a hostname or mail domain of the app that the code does not name, such as a status page or a docs site, when the user gives one. Do not try likely subdomains, and do not take names from certificate logs.
- **Limits.** At most 120 questions, one at a time. When it stops early (exit code 1), the answers it got are still kept, and the checks say what they could not read.
- **Pipe it all the same.** DNS records are public, but `snapshot.py` keeps only the name, type, status and records of each answer, whichever resolver gave it.

## Sources

Checked on 6 December 2026, with live questions to both resolvers:
- Cloudflare's DNS over HTTPS JSON API (`https://cloudflare-dns.com/dns-query`, which needs `accept: application/dns-json`);
- Google Public DNS's JSON API (`https://dns.google/resolve`).

Checked on 5 December 2026:
- the Supabase Management API reference (`v1-get-auth-service-config`) and its OpenAPI document;
- the Supabase CLI reference for `supabase db query`, and the CLI's source at v3.5.0;
- the Supabase MCP server's README and source;
- the Stripe API and CLI references for webhook endpoints;
- the Vercel REST API (`getProject`) and the CLI's `api` and `curl` pages;
- GitHub's REST reference for repositories, branches and rules, and the `gh api` manual;
- the PostgreSQL 17 documentation for `pg_tables`, `pg_policies`, `pg_proc` and the privilege functions.

The queries have not yet been run against a live project. Please open an issue if one fails.
