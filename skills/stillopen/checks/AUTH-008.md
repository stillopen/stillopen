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

Next.js route handlers (`app/**/route.ts` methods and `pages/api` handlers, through the lexer) and FastAPI routes (through ast) are read. A route is reported when it is privileged, or it changes data, and nothing establishes who is calling:

- privileged: a path segment such as admin, internal, ops, staff, backoffice, cron, superuser or maintenance;
- changes data: a POST, PUT, PATCH or DELETE (or a pages-router handler) that calls something that writes: insert, update, upsert, delete, create, remove, save, refund, cancel, transfer, charge and similar, or a longer name starting with set, send or add. Calls about clients, dates, headers, timers and file paths (createClient, addDays, setHeader, setDataPath) are not writes, and neither are dict, list and set methods on a local container (`out.update(...)`) or creating a Stripe checkout or payment session for a guest;
- establishes who is calling: a call in the handler, or one step into the functions it calls, such as getUser, getSession, getServerSession, auth, currentUser, requireAdmin, isAdmin, verifyIdToken, or any name with a verb (get, require, ensure, check, verify, is, has, with) and an identity word (user, session, auth, admin, token, role, access), or an API-key verifier (verifyApiKey). A lookup of another user (`getUserById(params.id)`, `get_user(user_id)`) does not count. Also: a secret compared with an environment value or a Bearer string (in Python, with `os.environ`, `os.getenv` or settings), or through safeEqual, timingSafeEqual or compare_digest; a FastAPI `Depends` or `Security` on such a function, in a default, in an `Annotated[...]` annotation or through an alias such as `CurrentUser`, on the route, its router or `include_router` (whose prefix is added to the path); or middleware (`middleware.ts`, or `proxy.ts`) that checks sign-in and whose matcher covers the path. Middleware that re-exports NextAuth's (`next-auth/middleware`, `export { auth as middleware }`) checks sign-in; Clerk's `clerkMiddleware()` only does when it calls `protect`. Matchers are read as Next.js reads them: path-to-regexp parameters (`/:path*`) and regex groups, anchored at the start; a matcher that cannot be read counts as covering.

Webhook routes (signature checks, Stripe event types, paths with webhook, hook, callback or OAuth in them) are WH-001's. Paths with a `demo` segment, and paths whose last fixed segment is about sign-in, sign-up, health, contact and newsletter forms, analytics or verification, are public and left out, so `/api/auth/delete-account` is still checked. When middleware checks sign-in but its matcher skips a reported route, the finding says so. Comments and test files never count.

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
        cs-uri-stem|contains:
            - /admin
            - /internal
        sc-status|lt: 400
    filter_team:
        c-ip|expand: '%admin_ips%'
    condition: selection and not filter_team
falsepositives:
    - Staff working from a new network that is not in admin_ips yet
level: high
```

## References

- Next.js, proxy (middleware) matcher: https://nextjs.org/docs/app/api-reference/file-conventions/proxy
- FastAPI, dependencies: https://fastapi.tiangolo.com/tutorial/dependencies/
- OWASP Top 10, Broken Access Control: https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/index.html
- OWASP ASVS 5.0, V8.2 General Authorization Design: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x17-V8-Authorization.md
- CWE-862, Missing Authorization: https://cwe.mitre.org/data/definitions/862.html
- CWE-306, Missing Authentication for Critical Functionality: https://cwe.mitre.org/data/definitions/306.html
