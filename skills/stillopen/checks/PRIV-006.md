---
id: PRIV-006
title: Privacy page that promises what the code does not do
category: privacy
kinds: [reasoning]
severity: medium
confidence: medium
cwe: [359]
asvs: [14.2.3]
applies_to: [any]
should: Each factual statement on the privacy page ("only", "never", "hashed", "we do not") is what the code does.
actually: A factual statement on the privacy page is contradicted by code that can be quoted.
impact: The page makes a promise the code does not keep, which a customer, a journalist or a regulator can check.
passed_note: The factual statements on your privacy page match what the code does.
broken_step: 2
headline: Your privacy page promises something your code does not do
risk: A statement on your privacy page, such as that data is hashed or never shared, is not what your code does, so the page tells your customers something untrue.
fix_prompt: Fix {check_id}: make the code keep the promise the privacy page makes, starting in {path} line {line}, or change the page to say what the code does. Check every other statement on the page against the code the same way.
---

## What it is

A privacy page makes factual statements about the code: what is collected, what is hashed, who receives what, what is never stored. They are written once and the code moves on. A statement that was true when it was written stops being true without anyone noticing.

This check compares the two. It never says whether a page meets a law: only whether the code does what the page says.

## Exploit path

1. A customer reads the privacy page and relies on a promise, such as that identifiers sent to an ad platform are hashed.
2. The code sends one of them as it is.
3. The customer, a journalist or a regulator compares the page with what the app sends, and the page is wrong.

## How it is detected

A reasoning check: Claude reads the page and the code, and writes a note that cites both lines.

1. Find the privacy page or policy in the repository (a page, a markdown file, a component), and list its factual statements: "only", "never", "hashed", "encrypted", "we do not", "deleted after", "you will be asked".
2. For each one, find the code that implements it.
3. Report a statement only when a line of the page and a line of code that contradicts it can both be quoted.

Worth looking for:

- "Only people who clicked our ads" while the code accepts any visit from that platform; a platform's click id treated as proof of an ad, when platforms add one to ordinary links too.
- "Hashed" or "anonymised" when one field is sent raw (see PRIV-003).
- "All your data" in an export that leaves tables out (see PRIV-002).
- "You will be asked to accept changes" while the code records acceptance on its own (see PRIV-001).
- "Deleted after 30 days" with no code that deletes.

Statements of intent ("we take privacy seriously") and legal bases are not compared.

## Evidence required

The line of the page that makes the statement, and the line of code that contradicts it.

## Fix

Make the code keep the promise, or make the page say what the code does.

```diff
-        "event_id": f"purchase-{user.id}",
+        "event_id": sha256(f"purchase-{user.id}"),
```

- Keep a list of the page's factual statements beside the code that implements each one, and review it when that code changes.

## Detection

### Log signals

- Events sent to a partner that carry a field the privacy page says is never sent, or never sent unhashed.

```yaml
title: Partner event carries a field the privacy page rules out
id: 766e6e96-3434-5ca7-ac0f-c53dc6787e69
status: experimental
description: Detects events sent to an advertising or analytics partner that carry an email address or an unhashed user id, which a privacy page promising hashed identifiers rules out. Needs the app to log partner_event_sent with the fields it carried.
references:
    - https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html
author: stillopen
date: 2026-12-22
tags:
    - attack.collection
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: partner_event_sent
        unhashed_identifier: true
    condition: selection
falsepositives:
    - A field the privacy page names as sent
level: medium
```

## References

- OWASP User Privacy Protection Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html
- OWASP ASVS 5.0, V14 Data Protection: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x23-V14-Data-Protection.md
- CWE-359, Exposure of Private Personal Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/359.html
