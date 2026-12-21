---
id: PRIV-001
title: Agreement to terms or a privacy policy recorded without the person agreeing
category: privacy
kinds: [code]
severity: high
confidence: medium
cwe: [841, 390]
asvs: [2.3.1, 16.5.3]
applies_to: [any]
should: Agreement is recorded only when a person accepts the versions they were shown, each acceptance is kept, and a failure to record it is reported as one.
actually: Agreement is recorded by code that runs on its own, a new version overwrites the record of an old one, or a failed record is answered as done.
impact: People who come back are filed as accepting terms they never saw, the screen that should ask them never appears, and the record cannot show what anyone agreed to.
passed_note: Your app records agreement only when a person gives it.
broken_step: 2
headline: People are recorded as agreeing to terms they were never shown
risk: Your app marks people as having accepted your latest terms without asking them, so the record proves nothing if it is ever questioned.
fix_prompt: Fix {check_id}: in {path} line {line}, stop recording agreement when a session starts. Record it only from the form or button where the person accepts, with the versions that screen showed, and make the server refuse a request that does not say which versions were shown. Leave the old records as they are, but stop counting the automatic ones and ask those people once.
---

## What it is

An app that asks people to accept its terms keeps a record of who accepted which version, and when. The record is only worth something if it is written when the person accepts.

It is easy to write it somewhere else: in the listener that runs when a session starts, in an effect that runs when a page opens, or after a sign-in. Starting a session is not agreeing. An auth listener also runs for a session that is restored, and Supabase's runs again each time the tab becomes visible, so everyone who comes back is filed as accepting whatever version is current that day. The screen that should ask them checks the record, finds a yes, and never appears.

Three smaller mistakes spoil the record too: writing a new version over the old one, answering that an agreement was recorded when saving it failed, and answering yes or no when the record could not be read.

This check says how the code records agreement. It never says whether an app meets a law.

## Exploit path

1. The app publishes new terms and raises the version its code calls current.
2. A person opens the app. Their session starts, and the code records them as accepting the new version.
3. The screen that asks people to accept checks the record, finds the new version, and does not appear.
4. The person disputes the new terms. The record says they agreed, at a moment when they were shown nothing.

## How it is detected

Four shapes:

- auto, high severity: agreement recorded by code that runs on its own. In JavaScript and TypeScript: the callback of `onAuthStateChange`, `onAuthStateChanged` or `onIdTokenChanged`; an effect that runs when a page opens (`useEffect`, `useLayoutEffect`, `onMounted`, `onMount`); NextAuth's `signIn`, `jwt` and `session` events and callbacks; and a function that refreshes or restores a session. In both JavaScript and Python: a route whose path ends a sign-in or refreshes a session (`/auth/callback`, `/session`, `/refresh`). What records an agreement is a call named for it (`recordConsent`, `user.acceptTerms.mutate`), a request to an address named for it (`/api/consent`), or a write of a member about it (`terms_accepted_at`), given the app's own words: a current version constant (`TERMS_VERSION`), a literal true, the time now, or nothing. Calls are followed through the project's own functions, two deep;
- overwritten, medium severity: a table of agreements (`user_consents`, `terms_acceptances`) whose row is given a new version in place, by an update, or by an upsert whose conflict key leaves out a version it writes: with `onConflict: "user_id,terms_version"`, accepting a new privacy policy replaces the row that recorded the old one. One latest version kept on the user's own row is a choice, not this;
- unsaved, medium severity: a write to such a table fails, the `catch` or the `if (error)` only logs it, and the function goes on to answer `recorded: true` (or accepted, consented, saved, ok or success);
- status, low severity: a read of such a table fails, and the `catch` answers `accepted: true` or `accepted: false`.

The first shape does not count when:
- the call comes from a form or a button, or from a handler an effect only sets up;
- a test on the way says that the person agreed or that the account is new (`if (pending)`, `if (isNewUser)`, `if (!accepted) return`): an app may show its terms on the form that creates the account. A test that they have not agreed yet (`if (!status.accepted)`) is the flaw itself, and does not help;
- the call passes on what was kept when the person agreed, such as the versions stored at sign-up.

Cookie banners, analytics and marketing consent, and OAuth's consent screen are other things and are left out. Comments, strings and test files never count.

## Evidence required

The line that records the agreement, the code that runs it on its own, and nothing on the way that shows the person agreed.

## Fix

Record agreement where the person gives it, with the versions that screen showed.

```diff
 supabase.auth.onAuthStateChange((event, session) => {
-  if (session) recordConsent({ terms: TERMS_VERSION, privacy: PRIVACY_VERSION });
+  if (session) loadProfile(session.user.id);
 });
```

```diff
+async function accept(shown) {
+  await recordConsent({ terms: shown.terms, privacy: shown.privacy });
+}
+<button onClick={() => accept(shown)}>I accept</button>
```

- To record what someone ticked while signing up, once they have a session, keep the versions they saw and send those, never the current ones.
- Fix the server too. Older versions of a mobile app keep sending the old request, so refuse one that does not say which versions were shown.
- Add a row for each acceptance; never change one. Let the unique key cover every version the row holds.
- Leave the automatic records as they are, stop counting them, and ask those people once.
- Look for a test that expects the automatic record. It will fail after the fix, and it should.

## Detection

### Log signals

- Agreement recorded in the same moment as a session is restored or refreshed, or for many people within minutes of a new version, with no visit to the page that asks.

```yaml
title: Agreement recorded without the person acting
id: ed97a7aa-8acf-5c40-9990-05b8eaeb2c77
status: experimental
description: Detects agreement to terms or a privacy policy recorded by code that runs on its own, when a session starts, is restored or is refreshed, instead of from the screen that asks. Needs the app to log consent_recorded with what triggered it.
references:
    - https://supabase.com/docs/reference/javascript/auth-onauthstatechange
author: stillopen
date: 2026-12-21
tags:
    - attack.impact
    - attack.t1565.001
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: consent_recorded
        trigger:
            - auth_listener
            - session_restored
            - token_refresh
            - app_start
    condition: selection
falsepositives:
    - A sign-up that sends the versions the person ticked once their first session starts
level: medium
```

## References

- Supabase, listen to auth events: https://supabase.com/docs/reference/javascript/auth-onauthstatechange
- Supabase auth-js, the listener runs when a tab becomes visible: https://github.com/supabase/auth-js/issues/579
- Firebase, manage users: https://firebase.google.com/docs/auth/web/manage-users
- GDPR, Article 7, conditions for consent: https://gdpr-info.eu/art-7-gdpr/
- GDPR, Recital 32, silence and pre-ticked boxes are not consent: https://gdpr-info.eu/recitals/no-32/
- OWASP ASVS 5.0, V2.3 Business Logic Security: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x11-V2-Validation-and-Business-Logic.md
- OWASP ASVS 5.0, V16.5 Error Handling: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
- CWE-841, Improper Enforcement of Behavioral Workflow: https://cwe.mitre.org/data/definitions/841.html
- CWE-390, Detection of Error Condition Without Action: https://cwe.mitre.org/data/definitions/390.html
