---
id: AUTH-013
title: A failed session signs the person out on every device
category: auth
kinds: [code]
severity: low
confidence: high
cwe: [754]
asvs: [7.5.2]
applies_to: [supabase]
should: When one device's session goes wrong, only that device is signed out; signing out everywhere is a separate action the person chooses.
actually: Code that runs when a session fails calls auth.signOut() with the global scope, which is supabase-js's default.
impact: One stale tab or one refresh token used twice signs the person out on their phone, laptop and every other browser.
passed_note: Your app signs out only the device whose session failed.
broken_step: 2
headline: One stale tab can sign your users out everywhere
risk: When a session fails in one tab, your app signs the person out of every device they use, because the default sign-out ends all of their sessions.
fix_prompt: Fix {check_id}: in {path} line {line}, give auth.signOut the scope "local" so that only this device is signed out. Keep a separate "Sign out of all devices" action that uses the global scope and reports whether it worked.
---

## What it is

Supabase can end one session or all of them. The scope says which: `local` ends this device's session, `others` every session but this one, and `global` all of them. supabase-js, the Swift, Python and C# clients use `global` when no scope is given. The Dart and Kotlin clients use `local`.

Code that signs out by itself when a session goes wrong usually means "this device needs to sign in again". With the default scope it signs the person out on every device. A tab left open for days, a refresh token used twice by two tabs, or a brief error while refreshing is enough.

This check reports sign-outs that run on their own. A sign-out the person asks for, from a button or a sign-out route, is not a finding: the check passes and its note lists those places, since ending every session there may be what is meant.

## Exploit path

1. A person has the app open on their phone and in two browser tabs.
2. One tab was left open overnight, and its refresh fails when it wakes up.
3. The code signs out with no scope, which is global, while that tab's access token is still valid.
4. The phone and the other tab are signed out too.

## How it is detected

A call of `auth.signOut()` with no scope, or with `scope: "global"`, in JavaScript or TypeScript, that the code makes on its own when a session goes wrong:

- in the callback of `onAuthStateChange`;
- in a `catch`, a `.catch()` or an `if (error)` after the code asked for the session (`getSession`, `getUser`, `refreshSession`, `setSession`, `exchangeCodeForSession`);
- under a test that names an expired or invalid session or refresh token, Supabase's error codes for them (`refresh_token_not_found`, `refresh_token_already_used`, `session_not_found`), or a 401 answer.

Sign-outs after a password change, an account deletion or a ban, and functions named for every device, are left out: global is right there.

## Evidence required

The sign-out, the failure it answers, and the missing scope.

## Fix

Sign out this device only, and offer the rest as a choice.

```diff
   const { data, error } = await supabase.auth.refreshSession();
   if (error) {
-    await supabase.auth.signOut();
+    await supabase.auth.signOut({ scope: "local" });
     return null;
   }
```

- Keep "Sign out of all devices" as its own action. It should say whether it worked: someone who lost a phone must not be told it is signed out when it is not.
- Sign-out on another device fails with an error about the session. Handle it there by asking to sign in again.

## Detection

### Log signals

- A global sign-out that the app made on its own after a session error.

```yaml
title: Every session ended after one session failed
id: ca9e7df7-be89-5cc9-8ea2-2b17fc55b0b1
status: experimental
description: Detects a global sign-out that the app made by itself after a session error, which signs the person out on every device. Needs the app to log signed_out with the scope and what triggered it.
references:
    - https://supabase.com/docs/guides/auth/signout
author: stillopen
date: 2026-12-22
tags:
    - attack.impact
    - attack.t1531
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: signed_out
        scope: global
        trigger:
            - refresh_failed
            - session_error
            - auth_listener
    condition: selection
falsepositives:
    - A sign-out the app makes on purpose after a password change
level: low
```

## References

- Supabase, signing out: https://supabase.com/docs/guides/auth/signout
- Supabase, auth error codes: https://supabase.com/docs/guides/auth/debugging/error-codes
- supabase-js, signOut: https://supabase.com/docs/reference/javascript/auth-signout
- OWASP ASVS 5.0, V7.5 Defenses Against Session Abuse: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x16-V7-Session-Management.md
- CWE-754, Improper Check for Unusual or Exceptional Conditions: https://cwe.mitre.org/data/definitions/754.html
