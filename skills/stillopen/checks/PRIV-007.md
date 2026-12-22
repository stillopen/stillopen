---
id: PRIV-007
title: Age limit or legal notice chosen by a display setting
category: privacy
kinds: [reasoning]
severity: low
confidence: medium
cwe: [807]
asvs: [2.2.3]
applies_to: [any]
should: Every place that shows or applies a minimum age, a helpline or a legal notice chooses it from the same jurisdiction, the one the app works out.
actually: One caller chooses the age or notice from a language, currency or format setting, while another works out the real jurisdiction.
impact: People are shown one rule and held to another, and the notice cannot be relied on.
passed_note: Your app chooses ages and legal notices from one jurisdiction everywhere.
broken_step: 2
headline: People are shown the age limit or notice for the wrong country
risk: One part of your app picks the minimum age or a legal notice from the person's language or currency, while another picks it from where they are, so people are told one rule and held to another.
fix_prompt: Fix {check_id}: in {path} line {line}, pass the jurisdiction the app works out (the one the other callers use) instead of the language, currency or format setting. Add a test that fails when a caller passes a display setting again.
---

## What it is

Some rules depend on where a person is: the minimum age to sign up, the helpline a crisis page shows, the notice a form must carry. An app usually keeps them in one table or function, keyed by country.

A display setting looks like a country and is not one. `en-US` is a language, not a location; a price in euros says nothing about which country. When one screen passes the browser's language and the server passes the country it works out, the same person is shown one rule and held to another.

No knowledge of the law is needed: the check compares callers with each other.

## Exploit path

1. A person in one country uses a browser set to another country's language.
2. The sign-up form picks the minimum age from the language and shows that country's limit.
3. The server picks it from where the person is, and applies a different one.
4. The notice they were shown was wrong, either refusing them for a reason they were not told or admitting them under a rule that does not apply.

## How it is detected

A reasoning check: Claude reads the code and writes a note that cites both callers.

1. Find the function, table or map that holds an age, a helpline or a legal notice by country or region.
2. List every caller, and what each passes in.
3. Report callers that disagree: one passes a language, a locale, a currency or a format preference (`navigator.language`, `Accept-Language`, `i18n.locale`, a currency code), while another passes a country the app works out (an IP country header, a billing address, a country the person chose).

## Evidence required

The two callers: the one that passes a display setting and the one that passes the jurisdiction.

## Fix

Pass the jurisdiction everywhere.

```diff
-export function AgeNotice() {
-  const country = navigator.language.split("-")[1] ?? "US";
+export function AgeNotice({ country }: { country: string }) {
   return <p>You must be {minimumAge(country)} or older to create an account.</p>;
```

- A small test that lists the callers of the function and fails when one passes a language or a currency keeps it fixed.

## Detection

### Log signals

- Sign-ups refused for age where the age shown on the form differed from the one applied.

```yaml
title: Age limit shown differs from the one applied
id: b77cb657-2ace-55a0-8f5f-18bcfb1c7d57
status: experimental
description: Detects sign-ups where the minimum age the form showed differs from the one the server applied. Needs the app to log signup_age_checked with whether the age shown and the age applied differ.
references:
    - https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html
author: stillopen
date: 2026-12-22
tags:
    - attack.impact
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: signup_age_checked
        ages_differ: true
    condition: selection
falsepositives:
    - A form loaded before the rules changed
level: low
```

## References

- OWASP User Privacy Protection Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html
- OWASP ASVS 5.0, V2.2 Input Validation: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x11-V2-Validation-and-Business-Logic.md
- CWE-807, Reliance on Untrusted Inputs in a Security Decision: https://cwe.mitre.org/data/definitions/807.html
