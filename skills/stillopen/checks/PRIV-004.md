---
id: PRIV-004
title: Email addresses and other personal data in log lines
category: privacy
kinds: [code]
severity: low
confidence: high
cwe: [532, 359]
asvs: [16.2.5]
applies_to: [any]
should: Log lines name a person by an id that means nothing outside the app, or by a hashed or masked value.
actually: Log lines carry people's email addresses, phone numbers or names as they are.
impact: Everyone who can read the logs, and every service they are sent to, gets a list of your customers.
passed_note: Your app keeps people's email addresses and phone numbers out of its logs.
broken_step: 2
headline: Your logs hold your customers' email addresses
risk: Your app writes customers' email addresses, phone numbers or names into its logs, which more people and services can read than the database, and which outlive a deleted account.
fix_prompt: Fix {check_id}: in {path} line {line} and the other files named in the finding, log the user's id instead of the address. If you need to find a person by address, log a masked or hashed form through one helper, or set the logger to hide those fields itself.
---

## What it is

Logs are kept in more places than the database: the hosting provider, a log service, an error tracker, a developer's terminal. More people can read them, they are copied around, and nobody clears them when a person deletes their account.

An email address in a log line is rarely needed. The user id says the same to anyone who can look it up, and nothing to anyone who cannot.

Security logs are different: an IP address in a record of failed sign-ins is there for a reason. This check leaves IP addresses alone, unless the project hides them in its other log lines.

## Exploit path

1. A person signs in, pays or gets an email, and the app logs it with their address.
2. The line is sent to the hosting provider's logs and to every service connected to them.
3. Someone gets read access to the logs: a contractor, a leaked key, a breach at the log service.
4. They have a list of your customers and what each one did.

## How it is detected

A log call (`console`, a logger, Python's `logging`, `print`) given a variable or member named for an email address, a phone number or a person's name: `user.email`, `phoneNumber`, `first_name`. It counts in the message, as an argument, in an object, and in fields kept for later lines (`logger.child({ email })`).

There is one finding for the project, listing the files, because the fix is one: the logger, or a helper. It is low, and medium when another log line already hides such a value with a helper (`maskEmail`, `hash_email`), since then these lines are the exception.

These are left alone:
- a value that goes through a helper that hides it, or is only tested, counted or compared;
- a field the project's own logger hides: a list of field names next to code named for redacting, such as pino's `redact`. Text put in the message itself is not a field, and still counts;
- browser code, whose console only the reader sees;
- scripts, seeds and command-line tools, a logger's `debug` and `trace` lines, and lines only a development build runs;
- the app's own addresses: `SUPPORT_EMAIL`, `fromEmail`, `config.email`.

The word "email" in a message with no value never counts, nor do comments, strings and test files.

## Evidence required

The log lines, and the values they write.

## Fix

Log the id.

```diff
-logger.info("Invoice sent", { email: customer.email });
+logger.info("Invoice sent", { customerId: customer.id });
```

- To keep new lines from bringing it back, hide the fields in the logger: pino has `redact`, structlog takes a processor, and a `logging.Filter` does it in Python.
- A template string cannot be hidden that way. Pass values as fields.
- Old lines stay until the log service drops them. Shorten how long they are kept, or ask for them to be deleted.

## Detection

### Log signals

- Log lines from the app whose message holds an email address.

```yaml
title: Email address in an application log line
id: 2132c02f-6705-502a-90d4-e97e27e587da
status: experimental
description: Detects application log lines whose message holds an email address, which copies customers' addresses to everyone and every service that reads the logs. Needs the app's log messages.
references:
    - https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
author: stillopen
date: 2026-12-21
tags:
    - attack.collection
logsource:
    product: webapp
    service: api
detection:
    selection:
        message|re|i: '[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}'
    condition: selection
falsepositives:
    - The app's own addresses, such as the one support mail comes from
level: low
```

## References

- OWASP Logging Cheat Sheet, data to exclude: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- pino, redaction: https://github.com/pinojs/pino/blob/main/docs/redaction.md
- OWASP ASVS 5.0, V16.2 General Logging: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
- CWE-532, Insertion of Sensitive Information into Log File: https://cwe.mitre.org/data/definitions/532.html
- CWE-359, Exposure of Private Personal Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/359.html
