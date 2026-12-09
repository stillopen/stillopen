---
id: AUTH-009
title: Accounts are made without confirming the email address
category: auth
kinds: [config, probe]
severity: medium
confidence: high
cwe: [304, 1390]
asvs: [2.3.1]
applies_to: [supabase]
should: A new account works only after its owner confirms the email address (or phone number) it was made with.
actually: Sign-up is open and Supabase creates working accounts without confirming the email address (mailer_autoconfirm is on).
impact: Anyone can register with someone else's address and use the account at once, take an address before its owner signs up, and get whatever the app grants by email domain, such as joining a company's workspace.
passed_note: New accounts confirm their email address before they work, or sign-up is closed.
broken_step: 1
headline: Anyone can sign up with an email address that is not theirs
risk: Your app does not check that people own the email address they sign up with, so anyone can make an account in someone else's name and use it straight away.
fix_prompt: Fix {check_id}: turn on "Confirm email" in the Supabase auth settings (mailer_autoconfirm off; for phone sign-in, sms_autoconfirm off), and make the app show a "check your inbox" step after sign-up instead of signing the user straight in.
---

## What it is

Supabase can create an account and sign it in at once, or wait until the owner clicks a link sent to the address. With confirmation off (`mailer_autoconfirm` on), the address on an account is only what someone typed. Apps lean on that address more than it looks: invitations sent to an address, workspaces that admit everyone at a company's domain, password resets, receipts and support all treat it as proven. The same holds for phone sign-in and `sms_autoconfirm`.

## Exploit path

1. An attacker signs up with someone else's address, such as a target's work email.
2. Supabase creates the account and signs them in, without asking the owner.
3. The account gets what the app grants that address: a pending invitation, a workspace joined by email domain, or the name of a person or company.
4. When the real owner tries to sign up, the address is already taken.

## How it is detected

- **Settings.** The Supabase snapshot's auth settings. The check reports when sign-up is open (`disable_signup` off) and email sign-in is on (`external_email_enabled`, on unless recorded off) with `mailer_autoconfirm` on, or phone sign-in is on (`external_phone_enabled`) with `sms_autoconfirm` on. Without a snapshot, or without the setting in it, it could not check. The CLI's project config is not read: it describes the developer's local stack, where confirmation is off by default.
- **Live.** P-02 of the live scan (`probe.py scan --supabase-url`, with the user's consent) reads `disable_signup`, `mailer_autoconfirm`, `phone_autoconfirm` and `external` from the project's public auth settings (`GET /auth/v1/settings`) and confirms the finding live.

## Evidence required

The auth settings for sign-up, the email and phone providers, and confirmation.

## Fix

Turn on "Confirm email" (Authentication, Providers, Email) so `mailer_autoconfirm` is off, and show a "check your inbox" step after sign-up:

```diff
 const { data, error } = await supabase.auth.signUp({ email, password });
-router.push("/dashboard");
+if (!data.session) router.push("/check-your-inbox");
```

## Detection

### Log signals

- A password sign-in that works within a minute of a sign-up from the same address. With confirmation on, a new account cannot sign in until the link is clicked. With it off, sign-up already returns a session, so this mostly catches scripts that make accounts and then use them, not people.

```yaml
title: Password sign-in right after sign-up
id: d2685571-b389-5641-8ff3-37722af792ca
status: experimental
description: Detects a sign-up followed within one minute by a password sign-in that works, from the same address. With email confirmation on, a new account cannot sign in until its owner clicks the link. With it off, sign-up already returns a session, so a person's browser seldom sends a password sign-in straight after; the rule mostly catches scripts that make accounts and then use them.
references:
    - https://supabase.com/docs/guides/auth/general-configuration
author: stillopen
date: 2026-12-06
tags:
    - attack.resource-development
    - attack.t1585
correlation:
    type: temporal_ordered
    rules:
        - stillopen_unconfirmed_signup
        - stillopen_unconfirmed_password_login
    group-by:
        - client_ip
    timespan: 1m
falsepositives:
    - Someone who confirms their email within a minute of signing up
level: low
---
title: Sign-up
id: 6be831ab-15d1-55ca-a1e2-828ef0131ee1
name: stillopen_unconfirmed_signup
status: experimental
description: Helper for the rule above. A new account created in Supabase Auth.
author: stillopen
date: 2026-12-06
logsource:
    product: supabase
    service: auth
detection:
    selection:
        path: /signup
        method: POST
        status: 200
    condition: selection
level: informational
---
title: Password sign-in that worked
id: ff2c76fd-264e-5b26-8432-564ad42909a8
name: stillopen_unconfirmed_password_login
status: experimental
description: Helper for the rule above. A password sign-in to Supabase Auth that worked.
author: stillopen
date: 2026-12-06
logsource:
    product: supabase
    service: auth
detection:
    selection:
        path: /token
        grant_type: password
        status: 200
    condition: selection
level: informational
```

## References

- Supabase, general auth configuration (confirm email): https://supabase.com/docs/guides/auth/general-configuration
- Supabase, Management API auth config: https://supabase.com/docs/reference/api/v1-get-auth-service-config
- OWASP ASVS 5.0, V2.3 Business Logic Security (2.3.1, steps in a flow are not skipped; ASVS 5.0 has no requirement for proving an email address at sign-up, so this is the nearest): https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x11-V2-Validation-and-Business-Logic.md
- CWE-304, Missing Critical Step in Authentication: https://cwe.mitre.org/data/definitions/304.html
- CWE-1390, Weak Authentication: https://cwe.mitre.org/data/definitions/1390.html
