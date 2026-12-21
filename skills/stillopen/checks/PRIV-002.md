---
id: PRIV-002
title: Data export or account deletion that leaves some of a person's data out
category: privacy
kinds: [code]
severity: medium
confidence: medium
cwe: [392]
asvs: [14.1.1, 14.2.7, 16.5.3]
applies_to: [any]
should: A data export reads every table that holds the person's data, and names what it leaves out on purpose.
actually: The data export never reads some of the tables that hold a person's rows.
impact: People who ask for their data get part of it as if it were all, and nobody notices when a table is added.
passed_note: Your data export and account deletion cover every table with a person's data.
broken_step: 3
headline: People who download their data do not get all of it
risk: Your export leaves out tables that hold data about the person, so what you hand over is incomplete and looks complete.
fix_prompt: Fix {check_id}: the data export in {path} line {line} never reads the tables named in the finding. Read each of them for the signed-in person, or list the ones left out on purpose in the export itself and in a comment there. Then add a test that compares the tables with a user column against the ones the export reads.
---

## What it is

An app that lets people download their data, or delete their account, has a list of tables somewhere in its code. The list was right on the day it was written. Then a table was added, for notes, devices or consent records, and nobody went back to it.

Two related mistakes are read as well. An export that turns a failed read into an empty list tells the person that nothing is held, when it means that nothing could be read. And an account deletion that forgets a table with no foreign key leaves rows behind after the person was told their data is gone.

This check compares the code with the project's own tables. It never says whether an app meets a law.

## Exploit path

1. The app adds a table with a user id column, for example the devices a person signs in from.
2. The export and the deletion are not changed.
3. A person downloads their data. The new table is not in it, and nothing says so.
4. They learn from elsewhere that you hold more than you gave them.

## How it is detected

The code read is an export of one person's data, told by its name (`exportUserData`, `build_account_export`, a route such as `/api/account/export`), and an account deletion that runs on the server and deletes the account itself. Both are followed through the project's own functions, two deep.

- missing, medium severity: a table that holds rows about a person and that the export never reads. The tables are those the project's SQL migrations leave: ones with a `user_id` or `profile_id` column, or a foreign key to the users table. Only an export that already reads at least two tables about the person is compared;
- kept, medium severity: such a table that the deletion never names, that no SQL function clears, and whose user column has no foreign key, so the database does not clear it either;
- hidden, medium severity: in the export, a `catch` or `except` that gives an empty value and goes on, or a Supabase result whose `error` is never looked at. supabase-js returns errors instead of throwing them.

These are left alone:
- a table the code names anywhere in the same files, in a comment too: it was left out on purpose;
- tables of passing things: sessions, tokens, locks, counters, jobs;
- after a deletion, records of money, audits, consent and bans, which are often kept for good reasons;
- a failed read that the export records (`failed`, `errors`, `partial`) or passes on.

Only SQL migrations are read for the tables. A project that keeps its schema only in Prisma, Drizzle or Django models gets the third shape alone. Comments, strings and test files never count.

## Evidence required

The export or the deletion, and the line that creates a table it leaves out; or the line that drops an error.

## Fix

Keep one list of the tables with a person's data, and use it for both the export and the deletion.

```diff
+const TABLES = { profiles: "id", notes: "user_id", devices: "user_id", consents: "user_id" };
 export async function exportUserData(userId) {
-  const { data: notes } = await db.from("notes").select("*").eq("user_id", userId);
-  return { notes: notes ?? [] };
+  const sections = {};
+  for (const [table, column] of Object.entries(TABLES)) {
+    const { data, error } = await db.from(table).select("*").eq(column, userId);
+    if (error) throw error;
+    sections[table] = data;
+  }
+  return sections;
 }
```

- If one section fails and the rest is still worth sending, name the failed sections in the export, and do not record the request as complete.
- For deletion, a foreign key with `on delete cascade` keeps working when somebody adds a table.
- Add a test that lists the tables with a user column and fails when one is in neither the export nor a list of exceptions.

## Detection

### Log signals

- An export that could not read some of its sections and was sent all the same.

```yaml
title: Data export sent with sections missing
id: a400b69e-781e-5e1b-a19b-902d669d63da
status: experimental
description: Detects an export of a person's data that was sent although one or more of its sections could not be read. Needs the app to log data_export_sent with the number of sections that failed.
references:
    - https://gdpr-info.eu/art-15-gdpr/
author: stillopen
date: 2026-12-21
tags:
    - attack.impact
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: data_export_sent
        failed_sections|gte: 1
    condition: selection
falsepositives:
    - An export that names the failed sections to the person and is sent again later
level: medium
```

## References

- GDPR, Article 15, right of access: https://gdpr-info.eu/art-15-gdpr/
- GDPR, Article 20, right to data portability: https://gdpr-info.eu/art-20-gdpr/
- OWASP ASVS 5.0, V14 Data Protection: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x23-V14-Data-Protection.md
- OWASP ASVS 5.0, V16.5 Error Handling: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
- CWE-392, Missing Report of Error Condition: https://cwe.mitre.org/data/definitions/392.html
