---
id: MAIL-003
title: A site's certificate is expired, not for its host, or past the point where it should have been renewed
category: mail
kinds: [probe]
severity: medium
confidence: high
cwe: [324]
asvs: [12.2.2]
applies_to: [any]
should: Every HTTPS host serves a certificate that is valid now, names the host, and is renewed well before it runs out.
actually: A host serves a certificate that has expired, is not yet valid or is for another host, or one close to running out that should already have been renewed.
impact: Browsers refuse the site with a full-page warning, now or within days, and users who click through learn to ignore the warning that protects them from someone posing as the site.
passed_note: Your sites serve certificates that are valid for them and renewed in time.
broken_step: 2
headline: Your site's security certificate has expired, is wrong or is about to run out
risk: Browsers will warn visitors away from your site, now or within days, because its security certificate has run out, is about to, or is for another address.
fix_prompt: Fix {check_id} ({path}): renew the certificate now and find out why automatic renewal did not run (an ACME client should renew with a third of the lifetime left), or, for a host it does not name, issue one that names the host or point the host at the service that holds its certificate.
---

## What it is

A site's certificate is valid between two dates and only for the hosts it names. Outside them, every browser stops the visit with a full-page warning. Certificates are short-lived and renewed by a client such as certbot, or by the hosting platform, and a renewal that fails does so quietly until the day the old certificate runs out.

How soon is too soon depends on the certificate. The CA/Browser Forum's ballot SC-081v3 caps certificates at 200 days from 15 March 2026, 100 days from 15 March 2027 and 47 days from 15 March 2029. Let's Encrypt issues 90-day certificates (and 45-day and 6-day ones on request) and advises renewing once two thirds of the lifetime has passed; certbot renews with a third left. A fixed rule such as "30 days left" would report a 45-day certificate for most of its life, so the check uses the certificate's own lifetime.

## Exploit path

1. A certificate's renewal fails without anyone noticing: a job stopped running, a validation record changed, or the host moved to another service.
2. The site keeps serving the old certificate into its last days and then past its end, or serves one for another host.
3. Browsers stop every visitor with a warning; some leave, others click through.
4. Users who have learned to click through accept the next warning too, including one from someone posing as the site on their network.

## How it is detected

The live scan's P-08 (`probe.py scan`, with the user's consent for each host) opens a TLS connection to each confirmed HTTPS host: the site, the API, each preview and each `--host`, but not the Supabase project. It verifies the certificate as a browser does and, when that fails, connects again without verifying to read the certificate's dates and issuer. Each connection counts against the scan's request budget and keeps the scan's pace.

- Expired, not yet valid, or not for this host (a hostname mismatch): a finding.
- Otherwise, with L the certificate's lifetime and R the time left, a finding when R is under a third of L and under 30 days (half of L when L is under 10 days): renewal should already have happened. The finding says how long is left and when the certificate was issued.
- A certificate that does not verify for another reason, such as an issuer browsers do not trust, and a host that does not answer, are listed and not judged. So is a certificate that cannot be read or judged, and the other hosts keep their results. Any date a certificate can hold is read, before 1970 and after 3000 too, and `99991231235959Z`, which RFC 5280 gives a certificate with no expiry date, is shown as such.

One finding a certificate, naming every host that served it. Without the live scan, the check could not check.

## Evidence required

The certificate each confirmed HTTPS host serves: its validity, its issuer, and whether it verified for the host.

## Fix

Renew the certificate, then fix the renewal itself, so the next one happens with a third of the lifetime left. For a host the certificate does not name, issue one that names it, or point the host at the service that holds its certificate.

```diff
-# 0 3 * * * certbot renew --quiet
+0 3 * * * certbot renew --quiet --deploy-hook "systemctl reload nginx"
```

## Detection

### Log signals

- A certificate renewal that failed, for a team that logs its ACME client's or hosting platform's renewal results.

```yaml
title: Certificate renewal failed
id: afe07dfa-ca94-5266-9a42-93f018b6264b
status: experimental
description: Detects a certificate renewal that failed, which, left alone, ends with a site that browsers refuse. Needs the ACME client's or hosting platform's renewal results to be logged as certificate_renewal events with an outcome.
references:
    - https://letsencrypt.org/docs/integration-guide/
author: stillopen
date: 2026-12-07
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: certificate_renewal
        outcome: failure
    condition: selection
falsepositives:
    - A renewal that failed once and succeeded on its next try
level: medium
```

## References

- RFC 5280, the certificate's validity period (4.1.2.5): https://www.rfc-editor.org/rfc/rfc5280
- Let's Encrypt, integration guide (renewal): https://letsencrypt.org/docs/integration-guide/
- Python, the ssl module (getpeercert): https://docs.python.org/3/library/ssl.html
- OWASP ASVS 5.0, V12.2 HTTPS Communication with External Facing Services (12.2.2, publicly trusted certificates): https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x21-V12-Secure-Communication.md
- CWE-324, Use of a Key Past its Expiration Date: https://cwe.mitre.org/data/definitions/324.html
