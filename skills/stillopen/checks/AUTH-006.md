---
id: AUTH-006
title: Admin or role decided by something the user can change, or by a default that lets everyone in
category: auth
kinds: [code]
severity: high
confidence: medium
cwe: [807, 863]
asvs: [8.2.1, 8.3.1]
applies_to: [any]
should: Admin rights and roles come from data only the server can set (Supabase app_metadata, a roles table, Clerk publicMetadata), and an admin check refuses everyone when its setting is empty or missing.
actually: A role or admin decision reads metadata the user can edit, an email address, or a setting whose empty or missing value lets everyone in.
impact: A user who edits their own metadata, or an environment where one setting was never filled in, gets admin rights. Admin tools usually reach every customer's data and billing.
passed_note: Admin rights come only from data the server controls.
broken_step: 1
headline: Admin access is decided by something users can change
risk: Your app decides who is an admin from details a user can change, or lets everyone in when a setting is missing.
fix_prompt: Fix {check_id}: in {path} line {line}, decide roles from server-controlled data (Supabase app_metadata or a roles table, Clerk publicMetadata), and make an empty admin list mean nobody is an admin.
---

## What it is

Supabase stores two kinds of user metadata. Users can edit their own `user_metadata` with `updateUser({ data })`, and Supabase's docs warn against using it in RLS policies or authorization logic; `app_metadata` can only be changed with admin rights. Clerk has the same split: `unsafeMetadata` is writable from the frontend, `publicMetadata` only from the backend. An email address is a contact detail, not a permission: deciding admin by address or domain hands admin rights to whatever address the sign-in provider accepts. And an admin check written as "everyone, when the list is empty" turns one missing environment variable into a server full of admins.

## Exploit path

1. The app decides admin rights from `user_metadata.role`.
2. A user calls `supabase.auth.updateUser({ data: { role: "admin" } })` from the browser console.
3. Their next request passes the admin check.
4. They open the admin tools and read or change every customer's data.

## How it is detected

JavaScript and TypeScript (through the lexer), Python (through ast) and SQL files are searched for three shapes:

- metadata: a role, roles, admin, permission, staff, owner, moderator, plan, tier, scope, access, level or group read from `user_metadata`, `raw_user_meta_data` or Clerk's `unsafeMetadata`, directly, destructured (`const { role } = user.user_metadata`) or through a name bound to it (`const meta = user.user_metadata; meta.role`); also in SQL policies, views, functions and triggers, as `user_metadata->>'role'`. A one-time UPDATE or INSERT at the top level of a migration that copies the value somewhere the user cannot write (`update auth.users set raw_app_meta_data = ... raw_user_meta_data->>'role'`) decides nothing later and is not reported; the same copy in a function or trigger body, which runs for every new user, is;
- email: inside a function or variable named for an admin decision (admin, staff, superuser, owner, moderator, internal), an email compared with an address or checked with `endsWith("@...")`; or anywhere, an email compared with a setting that names the admins' addresses (`user.email === process.env.ADMIN_EMAIL`, `user.email == os.environ["ADMIN_EMAIL"]`) or looked up in an admin list (`ADMIN_EMAILS.includes(user.email)`, `process.env.ADMIN_EMAILS.split(",").includes(email)`, `email in ADMINS`, `email in settings.ADMIN_EMAILS`). An address shown verified on every path to the test is its owner's, so it is not reported: a test before it, in its function, that leaves when the address is not verified (`if (!profile.email_verified) return false`, `if not user.email_verified: return False`), or, for a function of the file, such a test before each place the file calls it, or a call in the sign-up fields of Wasp's email sign-in (the `userSignupFields` main.wasp or a TypeScript config gives the `email` method beside `emailVerification`), since Wasp requires the address to be verified before the user can log in (Wasp's docs, Email auth). A function called from another file, or one call without such a test, is still reported;
- default: an environment flag about auth or admin checks whose name says skip, bypass, disable, no or insecure and whose default is on (`process.env.SKIP_AUTH ?? "true"`, `os.getenv("DISABLE_AUTH", "1")`; a public prefix such as `NEXT_PUBLIC_` is not read as a word, so feature flags stay quiet), an admin list that defaults to `"*"`, or an admin list (ADMINS, ADMIN_EMAILS, ALLOWED_USERS and the like, not a single `admin` object) that lets everyone in when it is empty (`!ADMINS.length || ADMINS.includes(id)`, `not ADMINS or user.id in ADMINS`, `if not ADMINS: return True`). A condition that refuses access is not reported: one that throws, raises, returns false or answers 401 or 403, or whose other half is a negation such as `!ADMINS.includes(id)`, `ADMINS.indexOf(id) === -1` (or `< 0`) or `ADMINS.includes(id) === false`.

Seed and fixture code (a path with seed, seeds, seeder or fixtures in it, such as `prisma/seed.ts`), which makes sample data once by hand, is left out. Comments, strings outside SQL, and test files never count.

## Evidence required

The file and line of the decision.

## Fix

Read roles from data only the server can write, and fail closed.

```diff
-return data.user?.user_metadata?.role === "admin";
+return data.user?.app_metadata?.role === "admin";
```

```diff
-if not ADMINS or user.id in ADMINS:
+if user.id in ADMINS:
     return user
```

## Detection

### Log signals

- Admin access the app granted on metadata, an email or a default, which only the app can log.

```yaml
title: Admin access granted on user-editable data or a default
id: 65effc96-fb3f-545a-92c7-f5846904518b
status: experimental
description: Detects admin access the app granted because of user metadata, an email address or an empty admin setting. Needs the app to log admin_access_granted with granted_by.
references:
    - https://supabase.com/docs/guides/auth/managing-user-data
author: stillopen
date: 2026-12-04
tags:
    - attack.privilege-escalation
    - attack.t1078
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: admin_access_granted
        granted_by:
            - user_metadata
            - email
            - default
    condition: selection
falsepositives:
    - A one-off bootstrap admin while a project is being set up
level: high
```

## References

- Supabase, managing user data (user_metadata and app_metadata): https://supabase.com/docs/guides/auth/managing-user-data
- Clerk, user metadata: https://clerk.com/docs/guides/users/extending
- Wasp, email auth (a verified address before the user can log in): https://wasp.sh/docs/auth/email
- OWASP ASVS 5.0, V8.2 General Authorization Design: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x17-V8-Authorization.md
- CWE-807, Reliance on Untrusted Inputs in a Security Decision: https://cwe.mitre.org/data/definitions/807.html
- CWE-863, Incorrect Authorization: https://cwe.mitre.org/data/definitions/863.html
