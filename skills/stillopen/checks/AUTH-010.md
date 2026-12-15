---
id: AUTH-010
title: Anonymous sign-ins are on, and policies for signed-in users admit them
category: auth
kinds: [config, code, probe]
severity: high
confidence: high
cwe: [1220, 863]
asvs: [8.2.1, 8.2.2]
applies_to: [supabase]
should: Policies meant for real accounts tie each row to its user or check is_anonymous, so a visitor who signs in anonymously gets only their own rows.
actually: Anonymous sign-ins are on, and some row-level security policies admit every signed-in user.
impact: Anyone can sign in anonymously without giving an email and then read or write everything those policies allow, as if they had a real account.
passed_note: No policy admits every signed-in user while anonymous sign-ins are on.
broken_step: 1
headline: Anyone can get into data meant for your signed-in users
risk: Your app lets visitors sign in without an account, and some of your database rules let in anyone who is signed in, so a visitor who never registered gets that data too.
fix_prompt: Fix {check_id}: in {path} line {line}, make the policy admit only real accounts or only the row's owner, for example `using ((select auth.uid()) = user_id)` or `using ((auth.jwt() ->> 'is_anonymous')::boolean is false)`, and do the same for every policy the finding lists; or turn anonymous sign-ins off if the app does not need them.
---

## What it is

Supabase anonymous sign-ins let a visitor try an app before registering: one call with no email or phone gives them a real session. That session has the same Postgres role as a registered user, `authenticated`, and its access token says `is_anonymous: true`. So a row-level security policy written for "signed-in users" (`to authenticated using (true)`, or a condition that only asks `auth.uid() is not null`) admits every anonymous visitor as well. Supabase's guide says to check the `is_anonymous` claim in policies that are meant for permanent users.

## Exploit path

1. An attacker finds the app's Supabase project URL and public key in its scripts.
2. They call the anonymous sign-in, which needs no email, and get a session as `authenticated`.
3. With that session they read the tables, or write to them, as a policy for signed-in users allows.
4. They repeat it as often as they like: each anonymous sign-in is a fresh account.

## How it is detected

- **Setting.** The Supabase snapshot's `external_anonymous_users_enabled`, or else `auth.enable_anonymous_sign_ins` in the CLI's project config (`supabase/config.json`, `config.jsonc` or `config.toml`, the order the CLI reads them, the shallowest first). The snapshot wins: it is the hosted project. The CLI's config describes the local stack, so on there is reported at medium confidence, and off, its default, leaves the check undecided.
- **Policies.** From the migrations, with `ALTER POLICY` applied (or the snapshot's policies when the project has none; with neither, the check could not decide). A permissive policy is reported when its roles include `authenticated` (or it has no role or `public` and asks that someone is signed in) and the clause that decides its command lets every signed-in user through: `using` for select, update and delete, `with check` for insert, either for all. A clause does when it is empty or true, or when, after the checks that only ask for a sign-in (`auth.uid() is not null`, `auth.role() = 'authenticated'`, `auth.jwt() ->> 'role' = 'authenticated'`; Supabase's docs: anonymous users use the `authenticated` role), nothing in it refers to the user: no other `auth.` call (`auth.uid()` or a claim of `auth.jwt()` compared with something) and no function (a membership helper). Postgres's string, null and time functions (`lower`, `coalesce`, `now` and the like) and Supabase Storage's helpers (`storage.foldername`, `storage.extension`, `storage.filename`, which read the object's name, and the operation checks) do not read the user. A condition on the row alone, such as `bucket_id = 'avatars'` or `storage.extension(name) = 'jpg'`, still lets every signed-in user through; with `or`, one such branch is enough. Postgres's stored forms (`( SELECT auth.uid() AS uid)`, casts) are read as written ones. A clause that reads `is_anonymous` is a guard. Restrictive policies grant nothing and are never reported, and a restrictive policy that reads `is_anonymous` covers the permissive ones on its table and command. Policies for `anon`, or for `public` with no sign-in check, are DB-001's.
- With the setting on and such policies, one finding lists up to 10 of them. With the snapshot saying off, the check passes and says how many would admit anonymous users if it were turned on. When the setting is not known, it could not check.
- **Live.** P-02 of the live scan (`probe.py scan --supabase-url`, with the user's consent) reads `external.anonymous_users` from the project's public auth settings and marks the finding confirmed live.

## Evidence required

The policy (file and line, or the snapshot's policy), and where anonymous sign-ins were seen to be on.

## Fix

Tie the policy to the row's owner, or keep anonymous users out of what is meant for real accounts:

```diff
 create policy "Members read team notes" on public.team_notes
-  for select to authenticated using (true);
+  for select to authenticated using ((select auth.uid()) = user_id);
```

```sql
-- Data for permanent accounts only:
create policy "Members read reports" on public.reports as restrictive
  for select to authenticated
  using ((select (auth.jwt() ->> 'is_anonymous')::boolean) is false);
```

## Detection

### Log signals

- Many anonymous sign-ins in a short time. GoTrue writes no audit entry for an anonymous sign-in, and its request line is a plain `POST /signup`; the only line that marks it is a metering line with `action: login` and `login_method: anonymous`, which carries no address, so the count is for the whole project.

```yaml
title: Burst of anonymous sign-ins
id: db273fa7-5551-528d-a046-05cb27a14674
status: experimental
description: Detects 30 or more anonymous sign-ins within 10 minutes, the shape of a script making throwaway sessions to read what policies for signed-in users allow.
references:
    - https://supabase.com/docs/guides/auth/auth-anonymous
author: stillopen
date: 2026-12-06
tags:
    - attack.initial-access
    - attack.t1078
correlation:
    type: event_count
    rules:
        - stillopen_anonymous_sign_in
    timespan: 10m
    condition:
        gte: 30
falsepositives:
    - A launch or a promotion that brings many first-time visitors at once
level: medium
---
title: Anonymous sign-in
id: b77f3c81-e4ae-5598-bf3c-edb1a558aec7
name: stillopen_anonymous_sign_in
status: experimental
description: Base rule for the correlation above. Matches GoTrue's metering line for an anonymous sign-in.
author: stillopen
date: 2026-12-06
logsource:
    product: supabase
    service: auth
detection:
    selection:
        action: login
        login_method: anonymous
    condition: selection
level: informational
```

## References

- Supabase, anonymous sign-ins: https://supabase.com/docs/guides/auth/auth-anonymous
- Supabase, Management API auth config: https://supabase.com/docs/reference/api/v1-get-auth-service-config
- Supabase, Storage helper functions: https://supabase.com/docs/guides/storage/schema/helper-functions
- OWASP ASVS 5.0, V8.2 General Authorization Design: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x17-V8-Authorization.md
- CWE-1220, Insufficient Granularity of Access Control: https://cwe.mitre.org/data/definitions/1220.html
- CWE-863, Incorrect Authorization: https://cwe.mitre.org/data/definitions/863.html
