---
id: AUTH-003
title: Redirect to a target from the request, unchecked or checked in a way that can be fooled
category: auth
kinds: [code, probe]
severity: high
confidence: medium
cwe: [601]
asvs: [3.7.2]
applies_to: [any]
should: Redirect targets taken from the request are parsed and only followed when they stay on the app's own origin or match an allowlist.
actually: A redirect follows a target from the request with no check, or with a check that a crafted address passes.
impact: A link on the app's own domain sends people to an attacker's look-alike site. Because the link starts on the real domain, it gets past people and mail filters, and the look-alike page can ask for a password or a one-time code.
passed_note: Your sign-in pages only send people on to your own site.
broken_step: 1
headline: A link on your site can send people to a look-alike login page
risk: Your app sends people wherever a link tells it to after sign-in, so an attacker can make a real link on your domain end on their fake page.
fix_prompt: Fix {check_id}: in {path} line {line}, parse the redirect target with new URL(target, origin) and only redirect when its origin equals your own; otherwise redirect to a fixed page.
---

## What it is

Sign-in and callback pages often send people back where they started, using a parameter such as `next` or `returnTo`. When that target is followed without a proper check, the page becomes an open redirect. Common checks fail in known ways: `startsWith("/")` accepts `//evil.example`, which browsers read as another host; rejecting `//` still lets `/\evil.example` through, because browsers treat the backslash as a slash; and substring tests such as `includes("acme.example")` accept `acme.example.evil.example`.

## Exploit path

1. The attacker sends a link to the real sign-in page with `next=//evil.example/login`.
2. The person signs in on the real site, so the link looks trustworthy.
3. The callback checks only that the target starts with `/`, and redirects.
4. The browser lands on the attacker's look-alike page, which asks for the password again or for a one-time code.

## How it is detected

A redirect target is user-controlled when it comes from a query or form parameter with a redirect name (next, redirect, redirect_to, returnTo, return_to, returnUrl, callbackUrl, continue, goto, dest, destination, target, back, from), read as `searchParams.get("next")`, `req.query.next`, an Express form's `req.body.next`, destructured (`const { next } = await searchParams`, `const { returnTo } = req.query`), `request.args.get("next")`, or a parameter of a FastAPI or Flask route function (`next: str = "/"`, which FastAPI reads from the query), directly or through variables built from it. A parameter used only as a key into a fixed table (`DESTINATIONS[searchParams.get("next")]`, `DESTINATIONS.get(request.args.get("next"), "/")`) gives one of the table's own values, not a target from the request. Redirects are `redirect()`, `NextResponse.redirect()`, `Response.redirect()`, `res.redirect()`, a `Location` header, `location.href =`, `window.location =`, `location.assign()` and `location.replace()`, `router.push()` and `router.replace()`, and in Python `redirect()`, `RedirectResponse()`, `HttpResponseRedirect()` and `HttpResponsePermanentRedirect()`.

A redirect counts when its target starts with the request value (`next`, `new URL(next, origin)`, `` `${next}` ``, `cond ? next : "/"`), or, in JavaScript, when the value comes right after the site's origin (`` `${origin}${next}` ``, `origin + next`, `` `${process.env.NEXT_PUBLIC_SITE_URL}${next}` ``): with nothing between them, `next=@evil.example` turns the origin into a user name and sends the browser to evil.example. There a leading `/` check is enough. A target that starts with fixed text or another value, such as `` `/login?next=${next}` ``, `` `${origin}/${next}` `` or `url_for("login", next=nxt)`, cannot send people to another host. Statements are read the way JavaScript reads them, with or without semicolons.

A redirect to such a target is reported when the file has no proper check of it, naming what the file does instead: nothing; only `startsWith("/")`; a `//` check that misses `/\`; or a substring, an unbounded prefix (`https://app.acme.example` with no trailing slash) or a suffix without a leading dot.

Proper checks are comparing the parsed URL's origin or host, an allowlist lookup (`ALLOWED.includes(next)`, `next in ALLOWED`), a function named for the job given the target or the parameter itself, in any inflection of safe, allowed, valid, sanitize or trusted (`isSafeRedirect(next)`, `safeRedirect(searchParams.get("next"), "/")`, `getValidatedCallbackUrl(callbackUrl, base)`, Django's `url_has_allowed_host_and_scheme`), reading the host with `urlparse(next).netloc`, or rejecting both `//` and `/\` (including with a regular expression, as a lookahead `^\/(?![\/\\])` or a character class `^\/[^\/\\]`). Comments, strings and test files never count.

P-09 of the live scan (`probe.py scan`, with the user's consent) asks each route whose code reads such a parameter to redirect to a host under `.invalid`, which cannot resolve: first `//host`, then `/\host`, `https://host` and a look-alike that starts with the site's own name, stopping at the first that works. A redirect to another host confirms the finding live. Redirects are never followed, and a refusal does not clear a route that redirects only after a step the probe cannot take, such as exchanging a sign-in code.

## Evidence required

The file and line of the redirect.

## Fix

Resolve the target against your own origin and compare origins.

```diff
-if (next.startsWith("/")) {
-  return NextResponse.redirect(new URL(next, origin));
+const target = new URL(next, origin);
+if (target.origin === origin) {
+  return NextResponse.redirect(target);
 }
```

## Detection

### Log signals

- Requests to sign-in or callback pages whose redirect parameter starts with `//` or `/\`, encoded or not.
- A burst of such requests from one address, which is someone testing the bypasses.

```yaml
title: Sign-in page asked to redirect to another host
id: 290651e2-83f6-5d8c-9aa6-5e93aff66934
status: experimental
description: Detects requests to sign-in and callback pages whose redirect parameter starts with // or /\ in plain or encoded form, the open redirect payloads that browsers send to another host.
references:
    - https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html
author: stillopen
date: 2026-12-04
tags:
    - attack.initial-access
    - attack.t1566.002
logsource:
    category: webserver
detection:
    selection_page:
        cs-uri-stem|contains:
            - /callback
            - /login
            - /signin
            - /sign-in
            - /auth
    selection_target:
        cs-uri-query|re|i: '(^|&)(next|redirect|redirect_to|redirectto|redirect_url|returnto|return_to|returnurl|callbackurl|continue|goto|dest|destination)=(//|/%5c|/\\|%2f%2f|%2f%5c|%2f/|/%2f)'
    condition: selection_page and selection_target
falsepositives:
    - Scanners and penetration tests, which send these payloads on purpose
level: medium
```

## References

- OWASP, Unvalidated Redirects and Forwards Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html
- WHATWG URL Standard, backslashes in special URLs: https://url.spec.whatwg.org/#special-scheme
- OWASP ASVS 5.0, V3.7 Other Browser Security Considerations: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x12-V3-Web-Frontend-Security.md
- CWE-601, URL Redirection to Untrusted Site: https://cwe.mitre.org/data/definitions/601.html
