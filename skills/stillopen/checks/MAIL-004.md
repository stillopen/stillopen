---
id: MAIL-004
title: The domain does not name the certificate authorities that may issue for it (CAA)
category: mail
kinds: [config, probe]
severity: low
confidence: high
cwe: [1188]
asvs: [12.2.2]
applies_to: [any]
should: The domain publishes a CAA record naming the certificate authorities it uses, so every other authority refuses to issue a certificate for its hosts.
actually: No CAA record names a certificate authority for the host, on it or on any parent up to its domain, so every certificate authority may issue for it.
impact: An authority the team never uses can be tricked, or can err, into issuing a valid certificate for the app's hosts, which lets someone pose as the site on a network they control.
passed_note: Your domain names the certificate authorities allowed to issue for it.
broken_step: 2
headline: Any certificate authority may issue certificates for your domain
risk: Your domain does not limit which companies may issue security certificates for it, so a mistake at any one of them can give someone else a certificate for your site.
fix_prompt: Fix {check_id} ({path}): add a CAA record at the domain naming the certificate authority your certificate comes from, such as 0 issue "letsencrypt.org", one for each other authority you or your hosting platform use, and 0 iodef "mailto:security@" followed by your domain for reports.
---

## What it is

A CAA record (RFC 8659) names the certificate authorities that may issue certificates for a domain. Every public authority must read it before it issues, and refuses when it is not named. With no CAA record, any of the authorities browsers trust may issue, and the domain is only as safe as the weakest of their checks.

An authority reads CAA at the host it issues for, then at each parent up to the domain, and stops at the first CAA record set it finds. When the host is a CNAME, it reads the record at the CNAME's target for the host itself, then climbs the host's own parents. Only an `issue` record in that set restricts it (`issuewild` too, for a wildcard name): a set of `iodef` or `contactemail` records alone, or `issuewild` alone for a name that is not a wildcard, restricts nothing. So one `issue` record at the domain covers every host under it that has no record set of its own. `0 issue ";"` allows no authority at all, which is right for a name that never needs a certificate.

No one requires a domain to publish CAA, so this is a hardening gap of low severity, not a flaw on its own.

## Exploit path

1. An attacker asks an authority the team does not use for a certificate for the app's host, using a weak domain check at that authority, or a moment of control over the host's DNS or traffic.
2. The authority reads CAA for the host and its parents, finds none, and may issue.
3. The attacker holds a certificate for the site that every browser trusts.
4. On a network they control, they pose as the site and read what users send it.

## How it is detected

- **Settings.** The DNS snapshot (`snapshots/dns.json`). For each domain the snapshot asked CAA about, each host is covered when the first CAA record set on its climb holds an `issue` record, open when that set holds none or every name on the climb answered with no record, and not judged when an answer is missing or the resolver could not give it. One finding a domain lists its open hosts, and the record sets that restrict nothing. `dnslookup.py` asks the domain, then each host and each parent up to it, since a host's own record set comes first. Without a snapshot it could not check.
- **Live.** The live scan's P-08 (`probe.py scan --resolver cloudflare`) asks the same questions and confirms the finding live. When P-08 also read the site's certificate, the fix names the authority it came from, from the issuer's organization name: Let's Encrypt (`letsencrypt.org`), Google Trust Services (`pki.goog`), DigiCert (`digicert.com`), Sectigo (`sectigo.com`), Amazon (`amazon.com`) and GlobalSign (`globalsign.com`). Another issuer is named, with its CAA domain left for the team to look up.

## Evidence required

The CAA answers for the domain and for each host and parent below it.

## Fix

Add a CAA record at the domain for each authority that issues your certificates, including the one your hosting platform uses, and an `iodef` address for reports of refused requests:

```diff
+acme.example.  CAA 0 issue "letsencrypt.org"
+acme.example.  CAA 0 iodef "mailto:security@acme.example"
```

## Detection

### Log signals

- A certificate for the domain issued by an authority the team does not use, for a team that logs the alerts of a certificate transparency monitor.

```yaml
title: Certificate issued for the domain by another authority
id: f328aac2-602a-573b-8483-74929547125c
status: experimental
description: Detects a certificate for the domain issued by an authority the team does not use. Needs the alerts of a certificate transparency monitor to be logged as certificate_issued events with the issuer's organization name, and certificate_authorities set in hunt.config.json.
references:
    - https://www.rfc-editor.org/rfc/rfc8659
author: stillopen
date: 2026-12-07
tags:
    - attack.resource-development
    - attack.t1588.004
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: certificate_issued
    filter_known:
        issuer|expand: '%certificate_authorities%'
    condition: selection and not filter_known
falsepositives:
    - A hosting platform or CDN that issues its own certificates for the domain but is missing from certificate_authorities
level: medium
```

## References

- RFC 8659, DNS Certification Authority Authorization (CAA) Resource Record: https://www.rfc-editor.org/rfc/rfc8659
- Let's Encrypt, CAA: https://letsencrypt.org/docs/caa/
- Google Trust Services, configure CAA: https://developers.google.com/public-key-infrastructure/faq/configure-caa
- DigiCert, DNS CAA resource record check: https://docs.digicert.com/en/certcentral/manage-certificates/dns-caa-resource-record-check.html
- Sectigo, CAA record: https://www.sectigo.com/knowledge-base/detail/CAA-Record-Certification-Authority-Authorization-1527076091491/kA01N000000zFMO
- AWS Certificate Manager, CAA: https://docs.aws.amazon.com/acm/latest/userguide/setup-caa.html
- GlobalSign, add a CAA record: https://support.globalsign.com/ssl/manage-domains/how-add-dns-caa-record-dns-zone-file
- OWASP ASVS 5.0, V12.2 HTTPS Communication with External Facing Services (12.2.2, publicly trusted certificates; ASVS 5.0 has no requirement for CAA, so this is the nearest): https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x21-V12-Secure-Communication.md
- CWE-1188, Initialization of a Resource with an Insecure Default: https://cwe.mitre.org/data/definitions/1188.html
