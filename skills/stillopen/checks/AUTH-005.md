---
id: AUTH-005
title: Token checks cached past the token's life, or account data left in the browser after sign-out
category: auth
kinds: [code]
severity: medium
confidence: medium
cwe: [1464, 524]
asvs: [7.4.1, 9.2.1, 14.3.3]
applies_to: [any]
should: Token checks are cached for no longer than the token lives, and account data kept in the browser is removed on sign-out.
actually: A token check is cached with no expiry or for longer than a token lives, or account data is written to the browser's storage and never removed.
impact: A cached token check keeps accepting a token after it expired or its session was signed out, so signing out does not end access. Account data left in the browser's storage is readable by the next person on a shared device.
passed_note: Sign-out ends access, and nothing about the account stays on the device.
broken_step: 1
headline: Sign-in can outlive sign-out
risk: Your app keeps sign-ins or account details around after they should be gone, so signing out does not fully end access.
fix_prompt: Fix {check_id}: in {path} line {line}, cache token checks for no longer than the token's own expiry (or not at all), and remove account data from the browser's storage when the user signs out.
---

## What it is

Access tokens are short-lived on purpose: Supabase and Firebase issue them for an hour by default, and signing out revokes the session behind them. A server that caches "this token is valid" with no expiry, or for longer than the token lives, keeps saying yes after the token expired or the session ended. In the browser, account details saved to localStorage stay there after sign-out unless the code removes them, so the next person on the device can read them. Session tokens themselves are expected in browser storage and are not reported.

## Exploit path

1. A user signs out, or their session is revoked after a stolen device is reported.
2. The server still finds the old token in its cache of valid tokens, and accepts it.
3. Whoever holds the token keeps using the account until the cache lets go, which with lru_cache may be never.
4. On a shared computer, the next person opens the app and reads the previous user's profile from localStorage.

## How it is detected

Four shapes:

- a cached token check. In Python: `@lru_cache` or `@cache` on a function that takes a token (a parameter named token, jwt, authorization, bearer or credentials) and verifies it (calls verify, decode, validate, introspect, authenticate or get_user); `@cached(TTLCache(ttl=...))` with a ttl over an hour; or a module-level dict or TTLCache written as `cache[token] = <a token check>`. In JavaScript and TypeScript: a module-level Map or object with no expiry, or an LRU cache or NodeCache whose ttl (`ttl`, lru-cache 6's `maxAge`, NodeCache's `stdTTL`) is over an hour or missing, written with a token as the key, in a file that verifies tokens. The options are read from an object literal, a const in the same file bound to one (`new LRUCache(options)`) or a spread of such a const, with TypeScript type arguments (`new LRUCache<string, Claims>({ max: 1000 })`) stepped over. A per-entry ttl on `set()` (NodeCache's third argument, `{ ttl }`) counts too. A ttl that cannot be read (a value from config, a spread from another module) is still reported, at low confidence, unless the file reads the token's expiry. A Map or object counts as expiring when the file deletes from it or reads an expiry (exp, expires, expiresAt), and a cache declared inside a function lives for one call and is left out;
- account data written to `localStorage` or `sessionStorage` with `setItem` when no code anywhere removes that key or clears that storage. Account data is a key, or a whole value, about the user, profile, account, email, entitlement, subscription, customer or billing; one that is the signed-in user's own `me` or `viewer` object, such as `acme:me` or `JSON.stringify(me)`; or a map kept by user id (`{ ...names, [user.id]: name }`), which holds every past user of the device. A property such as `user.locale` is not account data, and neither are names that only contain those words, such as `rememberMe` or `pdf-viewer-zoom`. Keys about tokens and sessions are left out, and so are a flag (a constant value such as `"true"`), a bare id (`subscriptionId`), and settings of the device: theme, language, layout, preferences, tours, banners and notices already seen, consent, and how a visitor came to the site. Data in `sessionStorage` is low severity, since it goes when the tab closes;
- a sign-out clean-up that leaves keys out: a loop that removes a list of keys (or those with a prefix) as part of signing out or clearing the user's data, by the name of its list, function or file, or because the file that calls it signs out. The other keys the code writes, not settings of the device, that no code removes are one finding on the list, at low severity, naming each;
- personal data kept past its time, at low severity: code that reads a stored value, finds it too old (`Date.now() - saved.ts > HOUR`, `saved.expiresAt < now`, `isExpired(saved)`) and returns without removing it, or returns it only while fresh and never removes it, when the key or what is stored under it names an email address, a name, a phone number, a token, a message or the user. A stored time ahead of the clock (`now < saved.ts`) is a clock set back, not an expiry, and does not count.

A list of keys to clear is compared with the keys written, not trusted for being there. Keys are read as literals, constants and members of constant objects (from other files too), templates and concatenations (a part filled in at run time matches any text) and what a one-line function returns (`draftKey(id)`). Removals are read from single calls, loops over a list, its spreads or `Object.values` of an object, and loops over the storage's own keys kept to a prefix, a pattern or a list. A function of the project that writes or removes the key it is given counts where it is called. A storage adapter handed to a library, which calls it with its own keys, clears none of the app's, and neither do tests, stories and minified files. A removal that cannot be read this way, or one that keeps some keys and removes the rest, counts as removing everything.

Comments, strings and test files never count.

## Evidence required

The file and line of the cache, of the write to storage, of the clean-up list, or of the test that finds a value too old.

## Fix

Verify on every request, or cache for less than the token lives.

```diff
-@lru_cache(maxsize=4096)
 def verify_token(token):
     response = _client.auth.get_user(token)
     return response.user
```

Remove account data on sign-out.

```diff
 export async function signOut() {
+  localStorage.removeItem(PROFILE_KEY);
   await supabase.auth.signOut();
 }
```

Clear by a prefix your keys share, so a key added later is covered, and test it: fail when a key the app writes is neither cleared nor on a short list of device settings.

Remove a value that is too old, or that cannot be read, before returning.

```diff
-  if (Date.now() - saved.ts > HOUR) return null;
+  if (Date.now() - saved.ts > HOUR) {
+    localStorage.removeItem(PENDING_KEY);
+    return null;
+  }
```

## Detection

### Log signals

- Requests the app accepted with a token that had already expired, which only the app can log.

```yaml
title: Request accepted with an expired token
id: 0162bbaa-5efb-523a-b39e-83c46421506b
status: experimental
description: Detects requests the app authenticated with an access token that had already expired, the sign of a token check served from a cache. Needs the app to log request_authenticated with token_expired.
references:
    - https://supabase.com/docs/guides/auth/sessions
author: stillopen
date: 2026-12-04
tags:
    - attack.lateral-movement
    - attack.t1550.001
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: request_authenticated
        token_expired: true
    condition: selection
falsepositives:
    - Clock differences between servers of a few seconds
level: medium
```

## References

- Supabase, user sessions: https://supabase.com/docs/guides/auth/sessions
- Supabase, signing out: https://supabase.com/docs/guides/auth/signout
- Firebase, manage user sessions: https://firebase.google.com/docs/auth/admin/manage-sessions
- OWASP ASVS 5.0, V7.4 Session Termination: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x16-V7-Session-Management.md
- OWASP ASVS 5.0, V14.3 Client-side Data Protection: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x23-V14-Data-Protection.md
- CWE-1464, Improper Session Invalidation: https://cwe.mitre.org/data/definitions/1464.html
- CWE-524, Use of Cache Containing Sensitive Information: https://cwe.mitre.org/data/definitions/524.html
