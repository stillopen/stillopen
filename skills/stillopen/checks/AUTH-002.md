---
id: AUTH-002
title: Redirect allowlist wildcard on a shared hosting suffix
category: auth
kinds: [config, probe]
severity: critical
confidence: high
cwe: [601]
asvs: [3.7.2, 10.4.1]
applies_to: [supabase]
should: The auth redirect allowlist names exact origins that the app controls.
actually: The allowlist has a wildcard on a shared hosting suffix, so hosts anyone can register are accepted.
impact: An attacker registers a matching host, triggers a genuine sign-in or password-reset email that redirects there, and receives the victim's tokens or one-time code: a full account takeover.
passed_note: Your login settings only send people back to sites you own.
broken_step: 3
headline: Accounts can be taken over through a fake preview site
risk: Your login settings trust a kind of site anyone can create, so a password-reset link can be made to deliver a user's login to an attacker.
fix_prompt: Fix {check_id}: in the Supabase auth settings, replace the wildcard redirect URL with the exact addresses of your own sites, such as your production and preview domains.
---

## What it is

Sign-in links, password resets and OAuth callbacks send the user, with tokens or a one-time code, to the redirect_to address. The auth server only allows addresses on its allowlist. A wildcard such as https://*.vercel.app/** is meant to cover the app's preview deployments, but anyone can deploy to vercel.app, so the wildcard covers the attacker too.

## Exploit path

1. The attacker deploys any page to a host the wildcard matches, such as attacker.vercel.app.
2. They request a magic link or password reset for the victim's email, with redirect_to set to that host.
3. The auth server checks redirect_to against the allowlist, and the wildcard matches.
4. The victim clicks the genuine email, and the tokens or code land on the attacker's page.

## How it is detected

The Supabase snapshot's auth.uri_allow_list is read. Each entry's host is split into labels. When the labels after the last wildcard form a shared hosting suffix (vercel.app, netlify.app, pages.dev, onrender.com, herokuapp.com, fly.dev, github.io, web.app, firebaseapp.com, workers.dev, ngrok domains and others), anyone can register a matching host. A bare * host matches anything. An entry with an app's own scheme (`com.acme.app://**`, `exp://**`) opens an installed app, never a website, and is left out. The P-01 probe confirms it live: it asks the verify endpoint, with an invalid token so nothing can be redeemed, to redirect to a look-alike host and to a control host that cannot exist, and reports when the look-alike is honoured.

## Evidence required

The allowlist entry from the snapshot, or the probe's request and the Location header it got back.

## Fix

List exact origins. For preview deployments, use a custom domain you own (such as preview.example.com), or add the exact preview URLs you need.

```diff
 [auth]
 site_url = "https://app.example.com"
-additional_redirect_urls = ["https://app.example.com/**", "https://*.vercel.app/**"]
+additional_redirect_urls = ["https://app.example.com/**", "https://preview.example.com/**"]
```

## Detection

### Log signals

- Auth requests (sign-up, OTP, recovery, authorize) whose redirect_to host is on a shared suffix but is not one of your deployments. Supabase Auth logs the path without its query, and records the redirect it accepted as the request's referer, so the referer's host is read too.
- Password resets or magic links for many different users that all redirect to one unfamiliar host.
- Sessions first used from an address that never requested the sign-in link.

```yaml
title: Supabase auth redirect to an unfamiliar shared-hosting domain
id: 1cc62af2-d635-5fb5-b1f3-3ca8bd2ebf6d
status: experimental
description: Detects Supabase Auth requests whose redirect target is on a shared hosting suffix but is not one of the application's own deployments, the setup step of a redirect-based account takeover.
references:
    - https://supabase.com/docs/guides/auth/redirect-urls
author: stillopen
date: 2026-12-04
tags:
    - attack.credential-access
    - attack.t1528
logsource:
    product: supabase
    service: auth
detection:
    selection_redirect:
        redirect_to|contains:
            - '.vercel.app'
            - '.netlify.app'
            - '.pages.dev'
    filter_own_redirect:
        redirect_host|expand: '%own_preview_hosts%'
    selection_referer:
        path:
            - /verify
            - /authorize
            - /callback
            - /signup
            - /otp
            - /magiclink
            - /recover
            - /invite
            - /resend
            - /user
        referer_host|endswith:
            - '.vercel.app'
            - '.netlify.app'
            - '.pages.dev'
    filter_own_referer:
        referer_host|expand: '%own_preview_hosts%'
    condition: (selection_redirect and not filter_own_redirect) or (selection_referer and not filter_own_referer)
falsepositives:
    - New preview deployments that are not on the list yet
level: high
```

## References

- Supabase, redirect URLs: https://supabase.com/docs/guides/auth/redirect-urls
- OWASP ASVS 5.0, V3.7 Other Browser Security Considerations: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x12-V3-Web-Frontend-Security.md
- OWASP, Unvalidated Redirects and Forwards Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html
- CWE-601, Open Redirect: https://cwe.mitre.org/data/definitions/601.html
