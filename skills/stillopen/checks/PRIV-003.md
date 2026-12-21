---
id: PRIV-003
title: Raw identifier sent to an ad or analytics service beside its hash
category: privacy
kinds: [code]
severity: medium
confidence: high
cwe: [359]
asvs: [14.2.3]
applies_to: [any]
should: A value that is hashed for an ad or analytics service appears nowhere in the same request as it is.
actually: The same request carries a person's id or address both hashed and as it is.
impact: The service can tell which person each hash stands for, so the hashing protects nothing.
passed_note: Your app never sends an identifier to an ad service both hashed and raw.
broken_step: 3
headline: The ad platform gets the raw customer id you meant to hide
risk: Your app hashes a customer's id for an ad platform and then sends the same id unhashed in the same request, so the hashing protects nothing.
fix_prompt: Fix {check_id}: in {path} line {line}, build the event id from the hash of the identifier, or from a random value stored with the event, so that the raw identifier is nowhere in the request. If the browser sends the same event, give both the same new id, or the platform counts it twice.
---

## What it is

Ad and analytics platforms take events from a server and match them to people by hashed identifiers: a SHA-256 of an email address, a phone number or the app's own user id. The hash is sent so that the platform learns nothing about people it cannot already match.

The same request often carries an event id as well, so that an event sent by both the browser and the server counts once. It is easy to build it from the user id, as in `signup-` followed by the id. Then the raw id sits next to its own hash, and the platform can pair them up for every customer.

## Exploit path

1. A person signs up, and the server reports it to the ad platform.
2. The user id is hashed for the field that identifies the person.
3. The event id is built from the same user id, as it is.
4. The platform holds the id and its hash side by side, and can follow the person across every event that uses either.

## How it is detected

The requests read are those to Meta's Conversions API, Google Analytics' Measurement Protocol, Google Ads' conversion uploads, TikTok's Events API and LinkedIn's Conversions API, in JavaScript, TypeScript and Python. What each one carries is followed through local names, string templates and the project's own functions, up to two calls back.

A finding is one value that names a person (a user's id, an email address, a phone number, a name) both inside a call named for hashing (`sha256(...)`, `hash(...)`, `createHash("sha256").update(...)`, `hashlib.sha256(...)`) and outside one.

These are left alone: a value sent only raw, since an analytics user id is meant to be the app's own; a value only hashed; the ids of orders and events; an id hashed as a whole (`hash("signup-" + user.id)`); and what a database lookup is given, which is not sent.

Comments, strings and test files never count.

## Evidence required

The line that hashes the value, the line that sends the same value as it is, and the request they share.

## Fix

Build the event id from the hash, or use a random one kept with the event.

```diff
-    event = {"event_id": f"signup-{user.id}", "user_data": {"external_id": [sha256(user.id)]}}
+    event = {"event_id": sha256(f"signup-{user.id}"), "user_data": {"external_id": [sha256(user.id)]}}
```

- Look at the rest of the payload too: custom data, the page address, and any test or debug copy of the event.
- If the browser reports the same event, its event id has to change in the same way, or the event is counted twice.
- A hash of an email address still identifies the person to anyone who has the address. Send events only for people who agreed to it.

## Detection

### Log signals

- Events reported to an ad platform whose event id holds a user id or an email address.

```yaml
title: Ad event id that holds a raw identifier
id: d19ee40f-effc-5492-9f2e-b2952ab2d0f4
status: experimental
description: Detects events sent to an ad or analytics platform whose event id holds a UUID or an email address, which the platform can pair with the hashed identifier in the same event. Needs the app to log ad_event_sent with the event id.
references:
    - https://developers.facebook.com/docs/marketing-api/conversions-api/parameters/customer-information-parameters
author: stillopen
date: 2026-12-21
tags:
    - attack.collection
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: ad_event_sent
        event_id|re|i: '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[^@\s]+@[^@\s]+\.[a-z]{2,}'
    condition: selection
falsepositives:
    - An event id that is a random UUID of its own
level: low
```

## References

- Meta, Conversions API, customer information parameters: https://developers.facebook.com/docs/marketing-api/conversions-api/parameters/customer-information-parameters
- Meta, deduplicate pixel and server events: https://developers.facebook.com/docs/marketing-api/conversions-api/deduplicate-pixel-and-server-events
- OWASP ASVS 5.0, V14 Data Protection: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x23-V14-Data-Protection.md
- CWE-359, Exposure of Private Personal Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/359.html
