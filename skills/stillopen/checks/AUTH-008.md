---
id: AUTH-008
title: API routes that change data, and admin routes, with no check of who is calling
category: auth
kinds: [code, probe]
severity: high
confidence: medium
cwe: [862, 306]
asvs: [8.2.1]
applies_to: [nextjs, fastapi]
should: Every admin route, and every route that changes data, establishes who is calling before it acts, in the handler, through a dependency, or through middleware that covers the path.
actually: A route that is privileged or changes data never checks who is calling, and no middleware covers it.
impact: Anyone on the internet can call the route directly. An admin route hands out admin actions such as refunds or plan changes; a write route lets strangers change or delete data.
passed_note: Every admin route and every route that changes data checks who is calling.
broken_step: 1
headline: Some routes do not check who is calling
risk: Your app has routes that change data or run admin tasks without checking who is calling, so anyone can use them.
fix_prompt: Fix {check_id}: in {path} line {line}, check who is calling at the top of the handler (for example require a signed-in admin and return 403 otherwise), or cover the path with middleware that checks sign-in.
---

## What it is

Every route handler is a public door: the client app is only one way to knock. Routes for admin work and routes that write data must each establish who is calling, in the handler itself, through a shared helper, a framework dependency, or middleware. Next.js middleware (renamed proxy in Next.js 16) only runs for paths its `matcher` covers; the common template matcher `/((?!api|_next/static|...).*)` skips every API route, so an API route that relies on middleware for its auth is open.

## Exploit path

1. The attacker reads the app's JavaScript bundle or guesses common paths, and finds `/api/admin/refunds`.
2. They send a POST with a payment of their choosing, with no session at all.
3. The handler never checks who is calling and issues the refund.

## How it is detected

Next.js route handlers (`app/**/route.ts` methods and `pages/api` handlers, through the lexer, in each app's folder: the project's root, or each folder whose package.json depends on next or that holds a next.config, as a monorepo's `apps/web`) and FastAPI routes (through ast) are read. A route is reported when it is privileged, or it changes data, and nothing establishes who is calling:

- privileged: a path segment such as admin, internal, ops, staff, backoffice, cron, superuser or maintenance;
- changes data: a POST, PUT, PATCH or DELETE (or a pages-router handler) that calls something that writes. A function of the project the route calls is judged by what its body calls, one step in, never by its own name (a factory named createMethodNotAllowedHandler that only answers 405 changes nothing); a name decides only for a function the analysis cannot read, such as a package's. A write is a call named like one: insert, update, upsert, delete, create, remove, save, refund, cancel, transfer, charge and similar, or a longer name starting with set, send or add. Calls about clients, dates, headers, timers and file paths (createClient, addDays, setHeader, setDataPath) are not writes, and neither are dict, list and set methods on a local container (`out.update(...)`), creating a Stripe checkout or payment session for a guest, or asking an AI model for an answer on a client from its SDK (`openai.chat.completions.create`, `embeddings.create`, `OpenAIApi`'s `createChatCompletion`, `createEmbedding` and `createModeration`, read as AB-003 reads them);
- uses a saved key: a route that reads a row with a Supabase client that skips row-level security (built with the service-role key), picked by a value from the request (`.eq("id", customModelId)`, with `customModelId` from the body), and then reads a secret the row holds (`row.api_key`, a key, secret, password, token or credentials field). It changes no data, but anyone who has a record's id uses its owner's key;
- establishes who is calling: a call in the handler, or one step into the functions it calls (each call followed to the function it is bound to, as AB-001 does: never another file's function of the same name), such as getUser, getSession, getServerSession, auth, currentUser, requireAdmin, isAdmin, verifyIdToken, or any name with a verb (get, require, ensure, check, verify, is, has, with) and an identity word (user, session, auth, admin, token, role, access), or an API-key verifier (verifyApiKey). A token library's check counts too: jsonwebtoken's `jwt.verify(token, secret)` (or `verify` imported from it and given a token), and in Python PyJWT's or python-jose's `jwt.decode(token, key, ...)`, which check the signature; jsonwebtoken's `jwt.decode` and a Python decode with `verify_signature` turned off do not. A lookup of another user (`getUserById(params.id)`, `get_user(user_id)`) does not count. Also: a secret compared with an environment value or a Bearer string (in Python, with `os.environ`, `os.getenv` or settings), or through safeEqual, timingSafeEqual or compare_digest; a FastAPI `Depends` or `Security` on such a function, in a default, in an `Annotated[...]` annotation or through an alias such as `CurrentUser`, on the route, its router or `include_router` (whose prefix is added to the path; each include is bound to the module its import names, never by a file's name, a parent router's own prefix joins its children's paths, and a router included more than one way is protected only when every way is), followed into the dependency's own parameters (`get_current_active_superuser(current_user: CurrentUser)` depends on `get_current_user`); a `Depends` on a class of the project whose `__call__` (for an instance, `Depends(JWTBearer())`) or `__init__` (for the class) checks the caller, its own or, when it hands over with `super().__call__(...)`, its base class's, while FastAPI's own `HTTPBearer` and `OAuth2PasswordBearer` only read the header and do not count; a `Depends` on what a factory of the project returns (`Depends(org_guard(policy))`, or a module-level `auth = authenticator(...)` given to `Depends`): an inner function it defines, read with the factory's own names in scope (`_auth = authenticator(...)` and then `Depends(_auth)` in the inner function's parameters), or an instance of a class that checks the caller; an API key taken from the `Authorization` (or an API-key) header, looked up (`findUnique({ where: { publishableKey } })`, `.eq("key", apiKey)`) and refused with 401, 403 or an "unauthorized" or "forbidden" error when nothing matches, while a header only checked for being there does not count; Starlette's `@requires(...)` decorator on the route, or a read of `request.user.is_authenticated`; or the route's own app's middleware (`middleware.ts`, or `proxy.ts`, in that app's folder) that refuses signed-out requests on the path; or, for a handler wrapped in a function of the project (`export const POST = withEmailProvider(async (req) => {...})`), such a check anywhere along the wrapper's own chain, up to four functions deep: the calls it makes and the functions it is handed as arguments, each bound as the language binds it. Calls in the handler's own code are followed up to three steps the same way (a route that hands the request to `handleSync(request)`, which answers 401 unless `isAutomationAuthorized` compares the bearer token with `timingSafeEqual`). A handler exported by the name of a function in the same file (`export const GET = handle`) is that function's code. A handler whose one statement returns a fixed refusal is not reported, since it does nothing for whoever calls it: a response with a 401, 403, 404, 405 or 410 status built in place (`new Response("Method not allowed", { status: 405 })`), or a call of a function of the project whose code only builds such a response, writing no data and calling no AI model (`cronMethodNotAllowed(action)`), judged by that code, not by its name. Building it may call `JSON.stringify` and a function of the project that writes no data and calls no AI model or other service, such as one that stamps a request id on the response.
- middleware refuses signed-out requests when it, or a helper it calls one step in (such as Supabase's `updateSession`), calls Clerk's `auth.protect()` or `redirectToSignIn()`, or redirects, rewrites or answers 401 or 403 under a condition that holds for a signed-out caller (`!user`, `error`, `session === null`, `role !== "admin"`, the else branch of `if (user)`, or after an early return when signed in), or redirects to a sign-in page. A redirect only for signed-in callers (`if (user) redirect("/dashboard")`) refuses nobody. Calling getUser only to refresh the session refuses nobody, and neither does Clerk's bare `clerkMiddleware()` (Clerk's docs: it does not protect any routes by default). The paths a refusal is limited to are read from its conditions and the early returns before it: `pathname.startsWith("/x")`, `pathname === "/x"`, a list of paths (`PROTECTED.some(...)`, `PUBLIC.includes(pathname)`), a Clerk `createRouteMatcher([...])`, a regular expression, a boolean named for one (`const isProtected = ...`), or a function of the project that names paths; `if (isProtectedRoute(req)) await auth.protect()` covers only those routes, and `!isPublicRoute(req)` every other one. When the condition tests the path in a way that is not read, the route is still reported, at low confidence. Middleware that re-exports NextAuth v4's (`next-auth/middleware`) checks sign-in; Auth.js v5's `export { auth as middleware }` only does when the project defines the `authorized` callback, which is what refuses requests there. The middleware's matcher must cover the path too. Matchers are read as Next.js reads them: path-to-regexp parameters (`/:path*`) and regex groups, anchored at the start; a matcher that cannot be read counts as covering.

Webhook routes (signature checks, Stripe event types, paths with webhook, hook, callback or OAuth in them) are WH-001's. Paths with a `demo` segment, and paths whose last fixed segment is about sign-in, sign-up, asking for a password reset (forgot, recover, recovery: `/password-recovery/{email}`), health, contact and newsletter forms, analytics or verification, are public and left out (the step that sets the new password is not: its token is the check of who is calling), so `/api/auth/delete-account` is still checked. When middleware checks sign-in but its matcher skips a reported route, or it refuses signed-out requests only on other paths, the finding says so. Comments and test files never count.

## Evidence required

The route file and the line of the handler.

## Fix

Establish who is calling before acting.

```diff
 export async function POST(req: Request) {
+  if (!(await isAdmin(req))) return NextResponse.json({ error: "Staff only" }, { status: 403 });
   const { paymentIntent, reason } = await req.json();
   const refund = await stripe.refunds.create({ payment_intent: paymentIntent, reason });
```

## Detection

### Log signals

- Admin paths answered with success for addresses outside the team's own.

```yaml
title: Admin route answered for an outside address
id: 26111213-48e4-5bb9-9e59-6d17ed5b14ec
status: experimental
description: Detects requests to admin and internal paths that were answered with a success or redirect status for addresses outside the ones the team uses. Set admin_ips in hunt.config.json to the team's addresses or ranges.
references:
    - https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/index.html
author: stillopen
date: 2026-12-04
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-uri-stem|re|i: '(?:^|/)(?:admin|internal)(?:/|$)'
        sc-status|gte: 200
        sc-status|lt: 300
    next_assets:
        cs-uri-stem|startswith: /_next/
    filter_team:
        c-ip|expand: '%admin_ips%'
    condition: selection and not next_assets and not filter_team
falsepositives:
    - Staff working from a new network that is not in admin_ips yet
level: high
```

## References

- Next.js, proxy (middleware) matcher: https://nextjs.org/docs/app/api-reference/file-conventions/proxy
- FastAPI, dependencies: https://fastapi.tiangolo.com/tutorial/dependencies/
- FastAPI, advanced dependencies (callable instances): https://fastapi.tiangolo.com/advanced/advanced-dependencies/
- Supabase, API keys (the secret and service role keys bypass row-level security): https://supabase.com/docs/guides/getting-started/api-keys
- openai-edge, OpenAIApi's methods: https://github.com/dan-kwiat/openai-edge
- jsonwebtoken, verify and decode: https://github.com/auth0/node-jsonwebtoken
- PyJWT, usage: https://pyjwt.readthedocs.io/en/stable/usage.html
- Clerk, Core 2 middleware (no route protected by default): https://clerk.com/docs/upgrade-guides/core-2/nextjs
- Auth.js, Next.js reference (the authorized callback): https://authjs.dev/reference/nextjs
- OWASP Top 10, Broken Access Control: https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/index.html
- OWASP ASVS 5.0, V8.2 General Authorization Design: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x17-V8-Authorization.md
- CWE-862, Missing Authorization: https://cwe.mitre.org/data/definitions/862.html
- CWE-306, Missing Authentication for Critical Functionality: https://cwe.mitre.org/data/definitions/306.html
