---
id: AUTH-001
title: Auth client adopts session tokens from the URL (implicit flow)
category: auth
kinds: [code, probe]
severity: high
confidence: high
cwe: [352, 384]
asvs: [10.1.2, 10.4.4, 7.6.2]
applies_to: [supabase]
should: The browser client uses the PKCE flow, so a session in a link only works in the browser that started the sign-in.
actually: The browser client uses the implicit flow and adopts any access and refresh token it finds in the URL.
impact: An attacker can sign a victim into the attacker's own account with one link (login CSRF). Whatever the victim then enters, such as payment details, documents or messages, lands in an account the attacker controls.
passed_note: Sign-in links only work in the browser that asked for them.
broken_step: 3
headline: A link can sign people into someone else's account
risk: An attacker can send a link that quietly signs your user into the attacker's account, so whatever they enter goes to the attacker.
fix_prompt: Fix {check_id}: in {path}, create the Supabase browser client with auth.flowType set to "pkce", or switch to createBrowserClient from @supabase/ssr.
---

## What it is

supabase-js defaults to the implicit flow with detectSessionInUrl turned on: on page load the client looks for access_token and refresh_token in the URL fragment and stores them as the session. Nothing ties those tokens to a sign-in this browser started, so a link can carry anyone's session.

## Exploit path

1. The attacker signs in to their own account and copies their access and refresh tokens.
2. They send the victim a link to the app with those tokens in the URL fragment.
3. The client finds the tokens in the URL and stores them as the session, with no check that this browser started a sign-in.
4. The victim works inside the attacker's account, and everything they enter is the attacker's to read.

## How it is detected

Files that import createClient from @supabase/supabase-js (also through Deno's `npm:` and `jsr:` specifiers, or from a CDN such as esm.sh or jsDelivr) go through the lexer. A call is a browser client when the file has a "use client" directive or the key argument names an anon, publishable or public-prefixed key; clients built with a service-role or secret key are server clients and are skipped, and so are clients in files that only run on a server: Next.js route handlers (`app/**/route.ts`), `pages/api`, middleware or proxy files, `"use server"` files and `*.server.ts`; Supabase Edge Functions (`supabase/functions/`, which run on Deno, and any file that uses `Deno.`); files that import a server framework or a server-only module (express, fastify, koa, hono, @nestjs, `server-only`, `next/headers`); and clients given the incoming request's headers (`Authorization: req.headers.get("Authorization")`, as in Supabase's Edge Function examples), since a request only reaches server code. URL tokens are only read in a browser, so a server client cannot adopt them. A browser client fails unless its options set auth.flowType to "pkce" or auth.detectSessionInUrl to false. A commented-out flowType does not count. Options, or their auth part, built elsewhere are followed when that is unambiguous: a top-level const bound to an object literal, or a top-level function whose only top-level return, its last statement, returns one, in the same file or imported from a relative module, and declared nowhere else in that file. A key set from a variable or a parameter, a spread that may set the key again, and anything else (a conditional return, a reassigned name, a value from a package) are reported as could not check. createBrowserClient from @supabase/ssr uses PKCE and is not flagged.

## Evidence required

The file and line of the createClient call.

## Fix

Switch the browser client to PKCE. Sign-in links then carry a one-time code that only the browser holding the matching code verifier can exchange.

```diff
 export const supabase = createClient(url, anonKey, {
   auth: {
     persistSession: true,
-    // flowType: "pkce",
+    flowType: "pkce",
   },
 });
```

## Detection

### Log signals

- One session refreshed from two or more client addresses within minutes of being issued.
- Sign-ins with no magic-link, OTP or OAuth request from the same address beforehand.

```yaml
title: Supabase token refresh
id: dbecbe23-b164-5e70-a15e-ca485bff52c2
name: supabase_token_refresh
status: experimental
description: Base rule for the correlation below. Matches refresh-token grants in Supabase Auth logs.
references:
    - https://supabase.com/docs/guides/auth/sessions/pkce-flow
author: stillopen
date: 2026-12-04
logsource:
    product: supabase
    service: auth
detection:
    selection:
        path: /token
        grant_type: refresh_token
    condition: selection
level: informational
---
title: One Supabase session refreshed from several addresses
id: f01e1b73-c537-5857-ab69-49315ed8023c
status: experimental
description: Detects one session refreshed from two or more client addresses within an hour. In a login CSRF the tokens are issued to the attacker and then refreshed from the victim's browser.
references:
    - https://supabase.com/docs/guides/auth/sessions/pkce-flow
author: stillopen
date: 2026-12-04
tags:
    - attack.lateral-movement
    - attack.t1550.001
correlation:
    type: value_count
    rules:
        - supabase_token_refresh
    group-by:
        - session_id
    timespan: 1h
    condition:
        gte: 2
        field: client_ip
falsepositives:
    - Users moving between networks, such as from Wi-Fi to mobile data
level: medium
```

## References

- Supabase, PKCE flow: https://supabase.com/docs/guides/auth/sessions/pkce-flow
- Supabase, implicit flow: https://supabase.com/docs/guides/auth/sessions/implicit-flow
- Supabase, Edge Functions quickstart: https://supabase.com/docs/guides/functions/quickstart
- OWASP ASVS 5.0, V10 OAuth and OIDC: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x19-V10-OAuth-and-OIDC.md
- OWASP, Cross-Site Request Forgery Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- CWE-352, Cross-Site Request Forgery: https://cwe.mitre.org/data/definitions/352.html
- CWE-384, Session Fixation: https://cwe.mitre.org/data/definitions/384.html
