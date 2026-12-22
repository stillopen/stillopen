# Planted flaws

`vulnerable-app/` is a small market-report SaaS ("Acme Insights": Next.js, Stripe, Supabase and a
FastAPI billing service) with the flaws below planted on purpose. `fixed-app/` is the same app with
each one fixed, and stillopen must report nothing there. The paired tests read this table, so
every row must match a finding exactly (check, file, line) and the tool must find nothing else.

Rows whose line is `-` are live: a probe against a local stand-in confirms them (P-01 against
`tests/mock_target.py`, the live scan against `tests/mock_site.py`, which answers as each twin's
code would, with three test accounts), and the matching code finding is marked confirmed live.
The stand-in also answers P-08's DNS questions from each twin's zone (`tests/mock_dns.py`) and
serves the preview platform's page, and P-08 reads each twin's certificate from
`tests/cert_fixtures.py`. The `dns:` rows read `snapshots/<twin>/dns.json`, recorded from the
same zones.

Secrets in the demo files are placeholder tokens such as `__PLANT_STRIPE_SECRET__`. The tests and
`render_demo.py` copy each app to a temporary folder and swap the tokens for fake values in the
real formats (see `plant.py`), so the repository never holds a real-format secret.

| Check | File | Line | Planted flaw | Fix in the twin |
|---|---|---|---|---|
| SEC-001 | .env | 2 | A committed env file holding a Stripe live key, a webhook secret and a service-role key | `.gitignore` covers `.env*`; only `.env.example` with empty values is committed |
| SEC-001 | .env | 7 | The service-role key under a `NEXT_PUBLIC_` name, so it ships to browsers | `SUPABASE_SERVICE_ROLE_KEY`, read on the server only |
| SEC-001 | components/PricingTable.tsx | 5 | A Stripe secret key hardcoded in a client component | Plans are listed in code; checkout goes through the server |
| WH-001 | services/billing/app/webhooks.py | 12 | The billing webhook acts on events without verifying the signature; the TODO comment does not count | `stripe.Webhook.construct_event` on the raw body |
| PAY-001 | app/api/checkout/route.ts | 14 | The Stripe price id comes from the request body | The client sends a plan name; the server looks the price up |
| AUTH-001 | lib/supabaseBrowser.ts | 5 | The browser client keeps the implicit flow; `flowType: "pkce"` is commented out | `flowType: "pkce"` |
| DB-001 | supabase/migrations/20260105090000_init.sql | 15 | `public.reports` never enables RLS; the enable statement is a comment | RLS enabled, server-only access |
| DB-001 | supabase/migrations/20260105090000_init.sql | 31 | `for all to anon using (true)` on report previews | `for select ... using (published)` |
| AUTH-002 | supabase: auth.uri_allow_list | 2 | `https://*.vercel.app/**` in the recorded auth allowlist | `https://preview.acme-insights.example/**` |
| PW-004 | app/api/reports/[id]/route.ts | 6 | The list route calls `requirePro()`, the per-id route does not | `requirePro()` in the per-id route |
| PW-001 | app/api/dashboard/route.ts | 19 | The Pro forecast is sent to every user and blurred with CSS (also cites components/ForecastCard.tsx:10) | The forecast is sent only on the pro plan |
| PW-012 | components/ProBadge.tsx | 7 | The dashboard decides Pro from the plan column, while the server's accessLevel also needs an active subscription (also cites lib/accessLevel.ts:7) | The badge reads the server's access level |
| PAY-002 | app/api/stripe/webhook/route.ts | 21 | The plan is switched on at `checkout.session.completed` without checking `payment_status` | Only when `payment_status` is `paid` |
| PAY-002 | services/billing/app/webhooks.py | 16 | The billing service does the same | `data["payment_status"] == "paid"` |
| PAY-003 | lib/entitlements.ts | 12 | `canOpenProReports` lets in every plan that is not `free`, including no plan at all | `user?.plan === "pro"` |
| PAY-004 | app/api/revenuecat/route.ts | 12 | Store purchases unlock Pro without checking for sandbox purchases | `event.environment === "PRODUCTION"` |
| PAY-011 | app/api/account/route.ts | 11 | Deleting an account leaves the Stripe subscription billing | Cancel the subscription first |
| PAY-012 | app/api/admin/refunds/route.ts | 9 | The admin refund answers with the refund's id only, and nothing hears of one that is pending or fails later | The status is answered, and the webhook handles refund.failed |
| WH-002 | app/api/stripe/webhook/route.ts | 6 | The signing secret falls back to an empty string | The route refuses to start without it |
| WH-003 | app/api/stripe/webhook/route.ts | 21 | Events are acted on without recording their id | Ids go into `processed_events` first |
| WH-004 | app/api/stripe/webhook/route.ts | 31 | A failure is logged and answered 200, so Stripe never retries | Answer 500 and forget the event id |
| WH-005 | supabase/migrations/20260201090000_subscriptions.sql | 5 | The status check accepts only `active` and `canceled` | All eight Stripe statuses |
| WH-008 | stripe: webhook_endpoints | 1 | The app endpoint receives every Stripe event (`*`) | Only the three events it handles |
| WH-008 | stripe: webhook_endpoints | 2 | A test-mode endpoint points at the live billing host | Live mode |
| AUTH-003 | app/auth/callback/route.ts | 15 | The sign-in callback redirects to `next` after only a `startsWith("/")` check, which `//evil.example` passes | The target is parsed and must keep the app's origin |
| AUTH-004 | app/api/account/password/route.ts | 14 | The password route sets a new password with the admin API and never checks the current one | It signs in with the current password first |
| AUTH-004 | supabase: auth.security_update_password_require_reauthentication | 1 | Supabase needs neither a recent sign-in nor the current password to change it | Both protections on |
| AUTH-005 | lib/session.ts | 9 | The profile is kept in localStorage and never removed, not even on sign-out | Sign-out removes it |
| AUTH-005 | services/billing/app/auth.py | 10 | `@lru_cache` keeps every token check forever, so expired or signed-out tokens still work | Every request is checked |
| AUTH-006 | lib/admin.ts | 9 | Admin rights come from `user_metadata.role`, which every user can edit | `app_metadata.role`, which only the server can set |
| AUTH-006 | services/billing/app/admin.py | 17 | An empty `BILLING_ADMINS` lets every signed-in user in as an admin | An empty list lets nobody in |
| AUTH-007 | supabase: auth.security_captcha_enabled | 1 | Captcha is off while email sign-in is on | Captcha on |
| AUTH-008 | app/api/admin/refunds/route.ts | 7 | The admin refund route issues refunds for anyone who calls it | It requires an admin first |
| AUTH-009 | supabase: auth.mailer_autoconfirm | 1 | Sign-up is open and email confirmation is off, so accounts work with any address typed in | Confirm email on |
| AUTH-010 | supabase/migrations/20260401090000_team_notes.sql | 11 | Anonymous sign-ins are on, and `for select to authenticated using (true)` lets any anonymous visitor read every team's notes | Members read their own notes; anonymous sign-ins off |
| AUTH-011 | app/api/mcp/route.ts | 32 | The reports agent's MCP server is wrapped in `withMcpAuth` with `requiredScopes` but not `required: true`, so a request with no key runs its tools | `required: true` |
| AUTH-012 | services/billing/app/plan.py | 19 | Any error while checking who is calling, an outage of Supabase too, is answered 401 and counted as a failed attempt | An outage is answered 503; only a refused token counts |
| AUTH-013 | lib/sessionRecovery.ts | 7 | When refreshing a tab's session fails, the app signs the person out with the default scope, which ends their sessions on every device | It signs out this device only |
| SEC-002 | scripts/backfill-plans.ts | 3 | A one-off script falls back to a service-role key written into it | The script reads the key from the environment only |
| SEC-002 | .github/workflows/nightly-backfill.yml | 7 | The service-role key is set for every step, including a Slack action | Set only on the step that runs the script |
| SEC-003 | .gitleaks.toml | 9 | The allowlist entry `\.env` hides the committed `.env` from gitleaks | Only `^docs/` is allowed |
| SEC-003 | .github/workflows/secret-scan.yml | 11 | The gitleaks step has `continue-on-error: true`, so it never stops a build | It fails the build |
| SEC-004 | scripts/backfill-plans.ts | 6 | The service key is sent as `?apikey=` in the URL | It is sent in the `apikey` and Authorization headers |
| SEC-004 | services/billing/app/auth.py | 12 | Every access token is written to the log | The log says a token was checked, not which |
| CI-001 | .github/workflows/pr-preview.yml | 11 | A `pull_request_target` workflow checks out the pull request's head and builds it with a Vercel token | It runs on `pull_request` with read-only permissions and no secrets |
| CI-002 | .github/workflows/triage.yml | 12 | The triage job writes `github.event.issue.title` straight into an `echo` command | The title is passed through `env:` and read as `"$TITLE"` |
| CI-003 | .github/workflows/deploy.yml | 12 | `on: push` with no branch filter runs `vercel deploy --prod`, so every branch deploys to production | Only `main` deploys, through the `production` environment |
| CI-003 | .github/workflows/nightly-backfill.yml | 17 | `slackapi/slack-github-action@v1.27.0` is used by tag | Pinned to the v1.27.0 commit SHA |
| CI-003 | .github/workflows/secret-scan.yml | 10 | `gitleaks/gitleaks-action@v2` is used by tag | Pinned to the v2.3.9 commit SHA |
| CI-004 | github: security_and_analysis.secret_scanning | 1 | Secret scanning is off | On |
| CI-004 | github: security_and_analysis.secret_scanning_push_protection | 1 | Push protection is off | On |
| CI-004 | github: branches.main | 1 | `main` has no branch protection and no active rules | A ruleset requires pull requests and blocks force pushes |
| CI-005 | services/billing/tests/test_webhook_signature.py | 10 | The test that a forged Stripe signature is refused is skipped unless `STRIPE_WEBHOOK_SECRET` is set, and no workflow sets it | The test sets a value of its own |
| CI-006 | github: dependabot alert next | 1 | GitHub has a critical open alert for `next` (CVE-2025-29927), which ships with the app | No open alerts |
| CI-006 | github: dependabot alert @babel/helpers | 1 | A moderate alert for `@babel/helpers`, which only builds the app, so low | No open alerts |
| CI-007 | audit-ci.jsonc | 6 | The audit accepts `GHSA-968p-4wvh-cqc8` with no expiry | Accepted until a date, with a note |
| CFG-001 | services/billing/app/main.py | 9 | `CORSMiddleware` with `allow_origins=["*"]` and `allow_credentials=True`, so the billing API sends back any origin | Only the app's origin is allowed |
| CFG-003 | next.config.js | 4 | `productionBrowserSourceMaps: true`, so the live site serves its source maps | Source maps stay off |
| CFG-004 | app/api/export/route.ts | 19 | A failed export answers with the error's message and stack | The error is logged and the answer says only that the export failed |
| CFG-005 | vercel: project.ssoProtection | 1 | Neither Vercel Authentication nor Password Protection, so preview deployments are public | Vercel Authentication protects previews |
| CFG-005 | lib/embedOrigins.ts | 4 | The embed allowlist accepts any `acme-insights-*.vercel.app` origin, which anyone can create | Only the app's own hosts |
| DB-002 | supabase: database.tables.public.support_notes | 1 | `support_notes` has row-level security off in the live database, though its migration enables it | Row-level security is on live |
| DB-003 | supabase/migrations/20260301090000_profile_edits.sql | 4 | The profile UPDATE policy lets users change their own row, `plan` included | UPDATE is revoked and granted on `display_name` only |
| DB-004 | firebase/firestore.rules | 7 | The support chat rules let any signed-in user read and write every document | Each thread is limited to its customer and staff |
| DB-005 | supabase/migrations/20260310090000_billing_tools.sql | 2 | `public.grant_pro(uuid)` is SECURITY DEFINER and anyone can call it through the API | EXECUTE is revoked from public, anon and authenticated, and search_path is pinned |
| DB-006 | supabase/migrations/20260320090000_exports_bucket.sql | 3 | The `exports` bucket of customers' report exports is public | The bucket is private |
| DB-006 | supabase/migrations/20260320090000_exports_bucket.sql | 5 | A SELECT policy on the whole `exports` bucket lets anyone list every export | Customers read only their own exports |
| DB-007 | lib/yearlySummary.ts | 10 | The yearly summary asks for 50,000 receipts at once and gets the first 1,000, with no error | It reads them in pages of 1,000 |
| AB-001 | app/api/auth/magic-link/route.ts | 5 | Sends a sign-in link from the server for any email, with no rate limit | Limited per visitor address and per email |
| AB-002 | services/billing/app/limits.py | 7 | The billing limiter counts visitors by the first `X-Forwarded-For` entry, which the client writes | Counted by the connecting address |
| AB-002 | services/billing/app/limits.py | 11 | The limiter keeps its counts in memory while gunicorn runs 4 workers | Counts kept in Redis |
| AB-003 | app/api/reports/summarize/route.ts | 10 | Asks an AI model to summarise a report on every call, with no limit per user | Limited per user |
| AB-004 | services/billing/app/credits.py | 24 | `Spend.amount` is a plain float, so NaN passes both the "more than zero" and the balance check | `Field(gt=0, le=500, allow_inf_nan=False)` |
| AB-005 | services/billing/app/credits.py | 48 | The async invoices route runs the sync Supabase client, which blocks every other request while it waits | A plain `def` route, which FastAPI runs in its thread pool |
| AB-005 | services/billing/app/webhooks.py | 17 | The async Stripe webhook calls `set_plan`, which runs the sync Supabase client on the event loop | The database calls run through `run_in_threadpool` |
| PW-011 | app/api/billing/subscriptions/[id]/route.ts | 11 | Returns any subscription by id through the admin client, with no check that it belongs to the signed-in user | Filtered by `user_id` too |
| PW-005 | app/api/insights/route.ts | 12 | Returns the paid forecast whenever the request says `?plan=pro` | Decided from the signed-in user's plan |
| PAY-008 | app/api/billing/confirm/route.ts | 11 | Writes the plan the checkout success page posts, without asking Stripe | Retrieves the Checkout Session and checks it is paid and the user's |
| APP-001 | services/billing/app/usage.py | 10 | The free-export quota is counted in a module-level dict while gunicorn runs 4 workers | Counted in the database through an RPC |
| APP-002 | services/billing/app/profile.py | 12 | Saves the profile body as it is, so a user can send `plan` with their display name | A model that accepts `display_name` only |
| APP-003 | app/api/unsubscribe/route.ts | 7 | The unsubscribe link in every report email turns the emails off on a GET, so a link preview, a prefetch or another site's page that opens it unsubscribes the reader | The link opens a page whose button sends a POST |
| PRIV-001 | components/SessionProvider.tsx | 16 | The auth listener records everyone who comes back as accepting the current terms and privacy policy, and the page that asks never appears | Only the button on that page records it |
| PRIV-002 | lib/accountExport.ts | 4 | "Download my data" never reads the subscriptions, the support notes or the accepted terms, and says nothing about it | It reads every table in one list |
| PRIV-002 | lib/accountExport.ts | 5 | A profile or notes query that fails gives an empty section | A failed query is an error |
| PRIV-003 | services/billing/app/ads.py | 21 | The purchase event hashes the user id for the ad platform and sends the same id raw in the event id | The event id is hashed too |
| PRIV-004 | services/billing/app/ads.py | 27 | The customer's email address goes into the log line | It logs the user id |
| PRIV-005 | lib/replyPush.ts | 11 | The support team's reply is in the push, on the locked screen and at the push service | "Open the app to read it.", and the app loads the reply |
| PRIV-006 | app/privacy/page.tsx | 6 | The privacy page says every identifier sent to the ad partner is hashed, and the purchase event carries the raw user id (also cites services/billing/app/ads.py:21) | The event id is hashed, so the page is true |
| PRIV-007 | components/AgeNotice.tsx | 7 | The sign-up form picks the minimum age from the browser's language, while the server uses the country the sign-up comes from (also cites lib/signupRules.ts:9) | The form is given the server's country |
| NAT-001 | mobile/src/supabase.ts | 12 | The phone app hands Supabase an adapter over Capacitor's Preferences, so the session is a plain file on the phone | An adapter over the Keychain and Keystore |
| NAT-002 | mobile/ios/App/App/PrivacyInfo.xcprivacy | 1 | The iPhone app uses Preferences, which writes to UserDefaults, and its privacy manifest does not say why | The manifest declares UserDefaults with CA92.1 and is in the app's resources |
| MAIL-001 | dns: acme-insights.example | 1 | DMARC is `p=none` and SPF ends in `+all`, so mail sent as the app's address is delivered | `p=reject` and `-all` |
| MAIL-002 | dns: status.acme-insights.example | 1 | `status` is a CNAME to an Azure app that was deleted, so anyone can create it and serve pages on the app's domain | The Azure app is still there |
| MAIL-004 | dns: acme-insights.example | 1 | No CAA record on the domain or its hosts, so any certificate authority may issue for them | `0 issue "letsencrypt.org"` at the domain |
| AUTH-002 | GET /auth/v1/verify (P-01) | - | The mock auth server honours `*.vercel.app` redirects | The mock refuses every look-alike host |
| AB-002 | GET /invoices (P-07) | - | With X-Forwarded-For forged, the billing limiter starts a fresh count | It keeps counting the connecting address |
| CFG-005 | GET /__preview/ (P-10) | - | A preview deployment answers a visitor who is not signed in | It sends visitors to Vercel's sign-in |
| AUTH-003 | GET /auth/callback (P-09) | - | Asked with next=//stillopen.invalid/, the callback redirects to that host | It keeps the visitor on the site |
| AUTH-009 | GET /auth/v1/settings (P-02) | - | The project's public auth settings say sign-up is open with email confirmation off | Confirmation on |
| DB-001 | HEAD /rest/v1/reports (P-03) | - | With the anon key, the API counts the rows of reports and report previews | Neither shows a row |
| AUTH-010 | GET /auth/v1/settings (P-02) | - | The project's public auth settings say anonymous sign-ins are on | Anonymous sign-ins off |
| SEC-001 | GET /_next/static/chunks/main-4f1c2a.js (P-04) | - | The site's script carries the planted Stripe secret key and service-role key | The script holds the anon key only |
| AUTH-001 | GET /_next/static/chunks/main-4f1c2a.js (P-04) | - | The Supabase client's auth options leave out `flowType`, so it keeps the implicit flow | `flowType: "pkce"` |
| CFG-003 | GET /_next/static/chunks/main-4f1c2a.js.map (P-04) | - | The script's source map is served | No map is served |
| CFG-001 | GET /invoices (P-06) | - | The billing API sends back any origin with credentials allowed | Only the app's origin |
| CFG-002 | GET / (P-06) | - | The pages carry no security headers (a live-only check) | A policy with `frame-ancestors`, `nosniff` and a Referrer-Policy |
| PW-001 | GET /api/dashboard (P-11) | - | The free account gets the Pro forecast, the same as the paid one | The forecast is sent only on the pro plan |
| PW-004 | GET /api/reports/r-1 (P-11) | - | The free account reads a report its list route refuses it | The per-id route refuses it too |
| MAIL-001 | GET /dns-query?name=_dmarc.acme-insights.example (P-08) | - | Asked live, DMARC is `p=none` and SPF ends in `+all` | `p=reject` and `-all` |
| MAIL-002 | GET https://preview.acme-insights.example/ (P-08) | - | The preview host's CNAME points at Vercel, whose page for it says `DEPLOYMENT_NOT_FOUND` | Vercel serves the preview |
| MAIL-003 | TLS app.acme-insights.example:443 (P-08) | - | The site's 90-day certificate runs out in 5 days, with no renewal yet | A certificate issued two weeks ago |
| MAIL-004 | GET /dns-query?name=acme-insights.example&type=CAA (P-08) | - | Asked live, no CAA record; the fix names the certificate's authority | CAA names Let's Encrypt |
| PW-011 | GET /api/billing/subscriptions/s-free (P-12) | - | The second account reads the free account's subscription | Only its owner can |

## Decoys that must stay silent

- `app/api/stripe/webhook/route.ts` verifies its signature (WH-001).
- `lib/safeEqual.ts` compares the RevenueCat secret in constant time (WH-002).
- `lib/supabaseAdmin.ts` is a service-role client, so it is a server client (AUTH-001).
- `NEXT_PUBLIC_SUPABASE_ANON_KEY` holds an anon JWT, which is public by design (SEC-001).
- `profiles`, `report_previews` and `receipts` enable RLS (DB-001).
- `app/api/reports/route.ts` is the guarded list route (PW-004).
- `NEXT_PUBLIC_SITE_URL` and the Stripe API URL in `PricingTable.tsx` are not secrets (SEC-001).

## Planted attacks in the logs

`make_logs.py` writes three days of logs for the vulnerable app, as Supabase, Vercel, Stripe, its billing
service's web server and the app itself would record them, with these attacks in them. Most use a flaw
from the table above; a scanner and card testing need none. `tests/test_demo_stories.py` hunts the logs
with `hunt.config.json` and checks that each story's rules fire within the story's own minutes, that no
rule fires anywhere else, and that this table matches the one in `make_logs.py`.

| Story | What happens | Planted flaw | Rules that find it |
|---|---|---|---|
| 1 | Forged payment messages to the billing service: rejected tries, then accepted ones | WH-001 | WH-001, HUNT-016 |
| 2 | A table sweep with the public key: schema, many tables, then paging out reports | DB-001 | DB-001, HUNT-007, HUNT-008, HUNT-009 |
| 3 | Credential stuffing that gets in | AUTH-007 | AUTH-007, HUNT-001, HUNT-002 |
| 4 | A scanner on the web app, with attack strings | - | HUNT-012, HUNT-014, HUNT-015, HUNT-074 |
| 5 | Card testing on checkout | - | HUNT-017 |
| 6 | Free users served the Pro forecast | PW-001 | PW-001 |
| 7 | A free user reading paid reports by id | PW-004 | PW-004 |
| 8 | A subscription on a price the pricing page does not offer | PAY-001 | PAY-001 |
| 9 | A magic link sent to a look-alike preview host | AUTH-002 | AUTH-002 |
| 10 | An unknown client runs the reports agent's MCP tools with no key | AUTH-011 | AUTH-011 |
| 11 | Refunds issued through the admin route from an outside address | AUTH-008 | AUTH-008 |
| 12 | A signed-in customer reads other customers' subscriptions by id | PW-011 | PW-011 |
| 13 | A free user asks for the paid forecast with ?plan=pro | PW-005 | PW-005 |
| 14 | grant_pro called through the API with the public key | DB-005 | DB-005 |
| 15 | A sign-in link that sends the user on to a look-alike site | AUTH-003 | AUTH-003 |
| 16 | Pro switched on from the checkout success page without a payment | PAY-008 | PAY-008 |
| 17 | One account runs the AI summary hundreds of times an hour | AB-003 | AB-003 |
| 18 | The exports bucket listed and downloaded with the public key | DB-006 | DB-006 |
| 19 | A plan switched on for a checkout whose payment had not arrived | PAY-002 | PAY-002 |
| 20 | A user who set role: admin in their own metadata opens the admin reports | AUTH-006 | AUTH-006 |
| 21 | A user sets their own plan to pro from the browser | DB-003 | DB-003 |
