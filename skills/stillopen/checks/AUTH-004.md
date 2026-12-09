---
id: AUTH-004
title: Password change without the current password or a recent sign-in
category: auth
kinds: [code, config]
severity: medium
confidence: medium
cwe: [620]
asvs: [6.2.3, 7.5.1]
applies_to: [any]
should: Changing a password needs the current password, or a sign-in moments before, so a borrowed session cannot change it.
actually: A signed-in session can set a new password without the current one, either because the auth settings allow it or because server code sets it with admin rights.
impact: Someone with brief access to a signed-in session, on a shared computer, an unlocked phone or through a stolen session, sets a new password and locks the owner out of the account for good.
passed_note: Changing a password needs the current one, or a fresh sign-in.
broken_step: 2
headline: A password can be changed without knowing the current one
risk: Your app lets a signed-in session set a new password without the old one, so anyone using an unlocked device can take the account over.
fix_prompt: Fix {check_id}: in {path}, check the current password before setting a new one (sign in with it first), and in the Supabase auth settings turn on security_update_password_require_current_password or security_update_password_require_reauthentication (secure_password_change in supabase/config.toml).
---

## What it is

A session is a weaker proof than a password: it lives on devices people share, leave unlocked or lose. If a session alone can change the password, anyone who holds it for a minute can make the account theirs. Supabase can require a recent sign-in (within 24 hours, otherwise a one-time code sent to the user's email) or the current password before a password update, and both can be turned off (the CLI's config template ships with `secure_password_change = false`). Server code that sets passwords through the admin API skips those protections entirely, so it has to check the current password itself.

## Exploit path

1. The attacker gets a signed-in session: a shared computer, an unlocked phone, or a stolen session.
2. They call the password change with a new password of their choosing.
3. Nothing asks for the current password or a fresh sign-in, so the change goes through.
4. The owner's password no longer works, and the attacker keeps the account.

## How it is detected

Two shapes:

- the Supabase snapshot's auth settings have both `security_update_password_require_reauthentication` and `security_update_password_require_current_password` off while email sign-in (`external_email_enabled`) is on. Supabase already ends the user's other sessions when the password changes, so that is not checked. A project that uses Supabase with no snapshot records "could not check" for this part;
- JavaScript, TypeScript (through the lexer) or Python (through ast) that sets a password with admin rights: `auth.admin.updateUserById(id, { password })`, Firebase Admin's `updateUser(uid, { password })`, `update_user_by_id(id, {"password": ...})`, `update_user(uid, password=...)`, or Django's `set_password()` inside a function or class named for changing a password (`change_password`, `ChangePasswordView`). A sign-up's `set_password`, and a one-argument `update_user({...})` (the user's own session call), are not admin password changes. It is reported when nothing on the handler's own path checks the current password first: a call such as `signInWithPassword`, `verifyPassword`, `checkPassword`, `check_password`, `authenticate`, `reauthenticate`, or a hash compare (`bcrypt.compare`, `argon2.verify`). The check counts only before the set, in the function that sets the password or in a function of the project it calls first (followed three functions in), or, when that function is a helper, in each of its callers before they call it. It must run on every path to the set (not in a branch the set is not in, a loop, or a closure never called), and its failure must stop the set: a condition on its result that returns, that throws where no catch swallows the error, or that holds the set; or the check throwing by itself (`reauthenticate`, or a call inside a try whose catch returns or throws again). In a function called first, only a throw out of it stops the route. A check in a function the route never reaches changes nothing, and one whose failure is ignored (a catch that only logs, a result never read or only logged) does not count; the finding says which. A check in middleware or a FastAPI dependency, which the analysis does not follow, leaves the finding with lower confidence and says so: the check never passes because of it. Files whose path mentions reset, recovery, forgot, invite, seed, onboarding, migration or import are password-reset and setup code and are left out.

Comments, strings and test files never count.

## Evidence required

For the settings: the two Supabase auth settings. For code: the file and line that sets the password.

## Fix

Check the current password before the admin update.

```diff
-const { password } = await req.json();
+const { currentPassword, password } = await req.json();
+const { error } = await anon.auth.signInWithPassword({ email: user.email, password: currentPassword });
+if (error) return NextResponse.json({ error: "The current password is wrong" }, { status: 403 });
 await supabaseAdmin.auth.admin.updateUserById(user.id, { password });
```

In the Supabase auth settings, turn on `security_update_password_require_current_password` or `security_update_password_require_reauthentication` (`secure_password_change = true` in `supabase/config.toml`).

## Detection

### Log signals

- Password changes that did not check the current password, which only the app can log.

```yaml
title: Password changed without the current password
id: c6274549-6838-59f6-8a80-1d39f270dccf
status: experimental
description: Detects password changes the app made without checking the current password. Needs the app to log password_changed with current_password_checked.
references:
    - https://supabase.com/docs/guides/auth/passwords
author: stillopen
date: 2026-12-04
tags:
    - attack.persistence
    - attack.t1098
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: password_changed
        current_password_checked: false
    condition: selection
falsepositives:
    - Password resets through an emailed link, if the app logs them as password_changed
level: medium
```

## References

- Supabase, password-based auth (changing a password): https://supabase.com/docs/guides/auth/passwords
- Supabase Auth source, reauthentication before a password update: https://github.com/supabase/auth/blob/0c8e2523a25d295cc56ad8dda3175bb0d131fcae/internal/api/user.go
- Supabase, Management API auth config: https://supabase.com/docs/reference/api/v1-get-auth-service-config
- OWASP ASVS 5.0, V6.2 Password Security: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x15-V6-Authentication.md
- OWASP ASVS 5.0, V7.5 Defenses Against Session Abuse: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x16-V7-Session-Management.md
- CWE-620, Unverified Password Change: https://cwe.mitre.org/data/definitions/620.html
