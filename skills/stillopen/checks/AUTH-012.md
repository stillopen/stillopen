---
id: AUTH-012
title: Outage answered as a refused sign-in
category: auth
kinds: [code]
severity: medium
confidence: medium
cwe: [393]
asvs: [16.5.2]
applies_to: [any]
should: A sign-in check answers 401 or 403 only when the caller is refused, and 503 when the service it asks is down.
actually: Any error in a sign-in check, an outage of the auth provider or the database too, is answered with 401 or 403.
impact: During an outage people are signed out and told that their credentials are wrong, and code that counts failed attempts locks them out.
passed_note: Your app tells a refused sign-in from a service that is down.
broken_step: 2
headline: When a service you rely on is down, your app signs people out
risk: If your sign-in provider or database has a short outage, your app tells everyone their sign-in is wrong instead of asking them to try again, so apps sign people out and retry in a loop.
fix_prompt: Fix {check_id}: in {path} line {line}, answer 401 or 403 only for the errors that mean the caller was refused, and 503 with a Retry-After for everything else. Do not count an outage as a failed attempt. Move database reads that are not part of checking who is calling out of this try.
---

## What it is

A route finds out who is calling by asking something else: the auth provider, or a table of keys. That call can fail in two ways. The caller can be refused, or the service can be down.

Code that catches every error and answers 401 makes the two look the same. Nobody gets in who should not, so this is not a way past the sign-in. But 401 means that the credentials are not valid, and clients act on it: they drop the session, refresh it again and again, or send people to the sign-in page, which is down as well. Where the same branch counts failed attempts, everyone who is signed in looks like someone guessing passwords, and stays locked out after the outage is over. The failure count, which should warn of an attack, means nothing that day.

## Exploit path

1. The auth provider or the database fails for a few minutes, by itself or because someone overloads it.
2. Every request that checks a sign-in lands in the same catch, and is answered with 401.
3. Clients sign people out and retry, which adds load, and a counter of failed attempts locks addresses out.
4. A short outage becomes a long one, and a real attack in those minutes is lost among the refusals.

## How it is detected

Code that checks a sign-in, by the name of its function or file or of the call it guards (`current_user`, `requireSession`, `middleware`, `validateApiToken`), in which:

- a `try` holds a network or database call, itself or up to two project functions away: `auth.get_user(...)`, a query, `fetch`, Prisma, an HTTP client;
- its catch takes every error: `except Exception`, a bare `except`, or `catch` and `.catch(() => ...)` in JavaScript and TypeScript;
- the catch answers 401 or 403, or throws an error named for them, and never looks at which error it was.

A catch that also counts a failed attempt makes the finding say so.

These are left alone:
- a `try` that only checks a token on the spot (`jwt.decode`, `jwtVerify`), where every error does mean a bad token;
- a catch that looks at the error's type, status, code or name, or decides anything first;
- an earlier handler that answers something else for an outage (`except AuthRetryableError: raise HTTPException(503)`);
- a catch that answers 5xx or throws the same error again;
- a catch that throws a plain `Error("Unauthorized")` or `Exception("Unauthorized")`: servers answer one with a 500, unless other code reads its message.

supabase-js hands its errors back instead of throwing them, and an `if (error) return 401` on one is not read. The same advice holds there: its `isAuthRetryableFetchError` tells an outage from a refusal.

Comments, strings and test files never count.

## Evidence required

The catch that answers 401 or 403, and the call to another service inside its `try`.

## Fix

Refuse only what was refused. Say 503 for the rest.

```diff
 try:
     user = client.auth.get_user(token).user
-except Exception:
-    note_failed_attempt(ip)
-    raise HTTPException(status_code=401)
+except (AuthRetryableError, httpx.TransportError):
+    raise HTTPException(status_code=503, headers={"Retry-After": "5"})
+except AuthError:
+    note_failed_attempt(ip)
+    raise HTTPException(status_code=401)
```

Keep the `try` small: a read of the person's plan or profile is not part of checking who they are.

## Detection

### Log signals

- A burst of 401 answers to many different accounts in the minutes when the auth provider or the database answers with errors.

```yaml
title: Sign-in refused because a service was down
id: 0261f1b3-5488-5091-8a06-2d8ecb293139
status: experimental
description: Detects requests answered with 401 or 403 while the service the sign-in check asked answered with a server error, which refuses people whose credentials are fine. Needs the app to log request_refused with the status of the service it asked.
references:
    - https://www.rfc-editor.org/rfc/rfc9110.html
author: stillopen
date: 2026-12-21
tags:
    - attack.impact
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: request_refused
        status:
            - 401
            - 403
        upstream_status|gte: 500
    condition: selection
falsepositives:
    - A provider that answers a malformed token with a server error
level: medium
```

## References

- RFC 9110, HTTP Semantics, 401 and 503: https://www.rfc-editor.org/rfc/rfc9110.html
- Supabase, auth error codes: https://supabase.com/docs/guides/auth/debugging/error-codes
- Supabase auth-js, errors that can be retried: https://github.com/supabase/auth-js/blob/master/src/lib/errors.ts
- OWASP ASVS 5.0, V16.5 Error Handling: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
- CWE-393, Return of Wrong Status Code: https://cwe.mitre.org/data/definitions/393.html
