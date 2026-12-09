---
id: AUTH-007
title: Sign-in and sign-up without bot defence (captcha off)
category: auth
kinds: [config]
severity: medium
confidence: high
cwe: [799]
asvs: [6.3.1, 2.4.1]
applies_to: [supabase]
should: Sign-up, password sign-in, one-time codes and password recovery ask for a captcha, so scripts cannot run them at scale.
actually: Supabase captcha protection is off while email or phone sign-in is on.
impact: Scripts can create fake accounts in bulk, try leaked passwords against real accounts, and make the app send sign-in emails or texts to anyone, which costs money and can get the sending domain blocked.
passed_note: Sign-up and sign-in ask for a captcha before bots can use them.
broken_step: 1
headline: Bots can sign up and try passwords on your app
risk: Your sign-up and sign-in pages have no captcha, so scripts can create fake accounts, try stolen passwords and send emails in bulk.
fix_prompt: Fix {check_id}: turn on captcha protection in the Supabase auth settings (security_captcha_enabled, with Cloudflare Turnstile or hCaptcha), and pass the captcha token from your sign-up, sign-in and password recovery forms.
---

## What it is

Supabase can require a captcha (Cloudflare Turnstile or hCaptcha) on sign-up, password sign-in, one-time codes and password recovery. With it off, the only defence against scripts is rate limiting, which slows a single address but not a botnet. Bots use open sign-up for fake accounts (free plans, trials, referral credits), password sign-in for credential stuffing with leaked passwords, and one-time-code and recovery requests to make the app send emails or texts to anyone.

## Exploit path

1. A script finds the app's Supabase project from its public client settings.
2. It calls sign-up, password sign-in or the one-time-code request directly, with no captcha to solve.
3. It spreads the calls across many addresses to stay under the rate limits.
4. Fake accounts pile up, some leaked passwords work, and the app's email sending gets flagged as spam.

## How it is detected

The Supabase snapshot's auth settings are read. The check reports when `security_captcha_enabled` is off while email sign-in (`external_email_enabled`, on unless recorded off) or phone sign-in (`external_phone_enabled`) is on. Projects that only use social sign-in pass. Without a Supabase snapshot, or without the captcha setting in it, the check records that it could not check.

## Evidence required

The Supabase auth settings for captcha and the email and phone providers.

## Fix

Turn on captcha protection in the Supabase auth settings, then send the token from each form.

```diff
 await supabase.auth.signUp({
   email,
   password,
+  options: { captchaToken },
 });
```

## Detection

### Log signals

- Many sign-ups, password sign-ins, one-time-code or recovery requests from one address in a short time.

```yaml
title: Burst of sign-in and sign-up requests from one address
id: a5714f0e-c2c6-57b9-a2ae-aff25805794b
status: experimental
description: Detects 20 or more sign-up, password sign-in, one-time code or password recovery requests from one address within 10 minutes, the traffic a captcha would stop.
references:
    - https://supabase.com/docs/guides/auth/auth-captcha
author: stillopen
date: 2026-12-04
tags:
    - attack.credential-access
    - attack.t1110.004
correlation:
    type: event_count
    rules:
        - stillopen_auth_form_request
    group-by:
        - client_ip
    timespan: 10m
    condition:
        gte: 20
falsepositives:
    - Load tests, and many people behind one office or school network
level: medium
---
title: Auth form request
id: 50b286ca-700a-5b5a-8e04-923a01eb046e
name: stillopen_auth_form_request
status: experimental
description: Base rule for the correlation above. Matches each sign-up, password sign-in, one-time code and password recovery request to Supabase Auth.
author: stillopen
date: 2026-12-04
logsource:
    product: supabase
    service: auth
detection:
    selection_forms:
        method: POST
        path:
            - /signup
            - /otp
            - /recover
    selection_password:
        method: POST
        path: /token
        grant_type: password
    condition: 1 of selection_*
level: informational
```

## References

- Supabase, enable captcha protection: https://supabase.com/docs/guides/auth/auth-captcha
- Supabase, Management API auth config: https://supabase.com/docs/reference/api/v1-get-auth-service-config
- OWASP ASVS 5.0, V6.3 General Authentication Security: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x15-V6-Authentication.md
- OWASP ASVS 5.0, V2.4 Anti-automation: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x11-V2-Validation-and-Business-Logic.md
- CWE-799, Improper Control of Interaction Frequency: https://cwe.mitre.org/data/definitions/799.html
