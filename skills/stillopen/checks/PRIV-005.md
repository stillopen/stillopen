---
id: PRIV-005
title: Private message text sent in a push notification
category: privacy
kinds: [code]
severity: medium
confidence: high
cwe: [359]
asvs: [14.2.4]
applies_to: [any]
should: A push says that something arrived, and the app loads the private text itself once it is open.
actually: A push notification carries the text of a private message, reply or ticket.
impact: The text shows on a locked screen, and the services that deliver the push can read it.
passed_note: Your push notifications carry no private text.
broken_step: 2
headline: Private messages show on locked phones and pass through push services
risk: Your app puts what people write to each other into push notifications, where it shows on a locked screen and passes through the services that deliver it.
fix_prompt: Fix {check_id}: in {path} line {line}, send a fixed sentence such as "Open the app to read it." and the id of the message in the push, and let the app load the text once it is open. Keep the full text in the in-app inbox. If people should be able to see previews, make it a setting that is off until they turn it on.
---

## What it is

A push notification is read in places the app does not control. It shows on a locked phone lying on a desk. On the way there it passes through the service that delivers it: Apple, Google, and Expo or OneSignal when the app uses them. Unless the app encrypts the text itself, those services can read it.

That is fine for "Your invoice is ready". It is not for what someone wrote to a support team, a doctor or another person. Apple's own guidance is to leave customer information out of a notification, or to encrypt it.

It often happens by accident. One `notify` function fills the in-app inbox and sends the push, and takes the same text for both.

## Exploit path

1. Someone answers a private message or a support ticket.
2. The app sends a push with the text of the answer in it.
3. The phone is locked, on a desk or in someone else's hand, and shows it.
4. The services that delivered the push had the text as well.

## How it is detected

The sends read are firebase-admin's messaging in JavaScript and Python, requests to Firebase Cloud Messaging, Apple's push service, Expo and OneSignal, Expo's SDKs, and the web-push and pywebpush libraries. What each one carries is followed through local names and the project's own functions, up to three calls back.

Text counts as private by its names: a member or variable for text (`content`, `text`, `body`, `subject`) of something private (a message, reply, ticket, chat, note, email, diagnosis), such as `message.content` or `replyBody`.

It is medium for the services that can read the text, and low for Web Push, whose payload is encrypted between the server and the browser, so only the screen is left.

These are left alone: a fixed sentence; comments, posts and statuses, which are public in most apps; text that is encrypted or hidden first; and text sent only when a setting for previews is on (`showPreview`).

Comments, strings and test files never count.

## Evidence required

The line that takes the private text, the calls that hand it on, and the line that sends the push.

## Fix

Send a fixed sentence and an id.

```diff
-await sendPush(device, "Support replied", reply.body.slice(0, 300));
+await sendPush(device, "Support replied", "Open the app to read it.", { replyId: reply.id });
```

- Keep the full text in the in-app inbox. If one function does both, give it a separate text for the push.
- A sender's name can be private too: "New message from the clinic" says a lot on its own.
- On Android, set the notification's visibility to private, so the locked screen shows no text.
- To show the text all the same, encrypt it and decrypt it on the device: iOS has notification service extensions for this.

## Detection

### Log signals

- Pushes sent with text a person wrote instead of one of the app's own sentences.

```yaml
title: Push notification with text a person wrote
id: 47e10ea5-fdab-5bfe-a702-3709c2cf6ffa
status: experimental
description: Detects push notifications whose body is text a person wrote, which shows on a locked screen and passes through the push service. Needs the app to log push_sent with where the body came from.
references:
    - https://developer.apple.com/documentation/usernotifications/generating-a-remote-notification
author: stillopen
date: 2026-12-21
tags:
    - attack.collection
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: push_sent
        body_source:
            - user_text
            - message
            - ticket
    condition: selection
falsepositives:
    - People who turned previews on
level: low
```

## References

- Apple, generating a remote notification: https://developer.apple.com/documentation/usernotifications/generating-a-remote-notification
- Apple, Human Interface Guidelines, notifications: https://developer.apple.com/design/human-interface-guidelines/notifications
- Android, lock screen visibility of a notification: https://developer.android.com/develop/ui/views/notifications/build-notification
- RFC 8291, Message Encryption for Web Push: https://www.rfc-editor.org/rfc/rfc8291
- OWASP ASVS 5.0, V14 Data Protection: https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x23-V14-Data-Protection.md
- CWE-359, Exposure of Private Personal Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/359.html
