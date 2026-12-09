---
id: MAIL-001
title: Mail can be sent in the domain's name (SPF and DMARC)
category: mail
kinds: [config, probe]
severity: medium
confidence: high
cwe: [290]
asvs: [13.1.1]
applies_to: [any]
should: Each domain the app sends mail from publishes one SPF record that ends in -all or ~all within ten DNS lookups, and one DMARC record whose policy quarantines or rejects mail that fails, for the domain and its subdomains.
actually: The domain's SPF or DMARC record is missing, doubled, or lets mail that fails its checks through.
impact: Anyone can send mail from the app's own address, such as a password reset or an invoice that links to their own site, and receivers deliver it as genuine.
passed_note: Your domain's SPF and DMARC records tell receivers what to do with mail that only claims to come from you, refuse it (-all, p=reject) or send it to spam (~all, p=quarantine), and no record they read lets it through.
broken_step: 2
headline: Anyone can send email that looks like it came from your domain
risk: Your domain does not tell email providers to refuse mail that falsely uses your address, so someone can email your users as you.
fix_prompt: Fix {check_id} ({path}): publish one SPF record that lists the services that send your mail and ends in ~all or -all, within ten DNS lookups, and one DMARC record at _dmarc with p=quarantine or p=reject once its reports show your own mail passes, such as v=DMARC1; p=reject; rua=mailto:dmarc-reports@ followed by your domain. Remove any second SPF or DMARC record, and any +all, ?all or ptr.
---

## What it is

Email has no built-in proof of who sent it: any server can write any From address. Two DNS records let receivers tell. SPF (RFC 7208) lists the servers allowed to send a domain's mail. DMARC (RFC 9989) tells receivers what to do with mail that fails both SPF and DKIM for the From domain: nothing (`p=none`), the spam folder (`p=quarantine`) or refuse it (`p=reject`).

Without a DMARC policy that enforces, a message claiming to be from the app's own address reaches the inbox whatever SPF says. Gmail, Yahoo and Microsoft require bulk senders to publish DMARC, but `p=none` is enough for them, so many domains stop there. That is valid monitoring, and it still delivers spoofed mail, so this check reports it.

The check reads each domain the app sends mail from (the apex of the site, and each sender address in the code) and names every problem it finds:

- **DMARC.** No record. Two records, which receivers discard, so there is no policy. `p=none`, no valid `p`, or `p=quarantine` with the testing mode `t=y` or with `pct=0` (receivers that still follow RFC 7489 apply the policy to no mail), which receivers apply as none. Under a policy that enforces, `sp=none` (subdomains) and `np=none` (names that do not exist), each named. A subdomain with no record of its own reads its domain's `sp`, or else `p`.
- **SPF.** No record. Two records, which make every check end in an error (permerror). `+all`, which lets every server send, and so does a term reached before the `all` that matches every sender: an `include` whose own record ends in `+all` (or a bare `all`), or an address range of length 0 (`ip4:0.0.0.0/0`, `ip6:::/0`). `?all`, or no `all` at all, which says nothing about other servers. More than ten DNS lookups (`include`, `a`, `mx`, `ptr`, `exists` and `redirect`, counted through every include, and again each time an include is reached). An `include` or `redirect` whose target is not a domain name (`include:192.0.2.10`), does not exist, holds no SPF record or two, or leads back into the record. Each of these ends the check in permerror. `ptr`, which RFC 7208 says not to publish.

DKIM is not judged: its selectors cannot be discovered from DNS.

## Exploit path

1. An attacker sends mail from a server of their own with the app's address in From, such as billing@ the app's domain.
2. The receiving provider reads the domain's DNS: SPF does not refuse the server, or DMARC has no policy that refuses mail failing both checks.
3. The message is delivered to the inbox as if the app sent it.
4. The user follows its link to a look-alike sign-in page, or pays a fake invoice.

## How it is detected

- **Settings.** The DNS snapshot (`snapshots/dns.json`, from `dnslookup.py` piped into `snapshot.py dns answers`). The mail domains are the names whose TXT records and `_dmarc` record were both asked. For each, the check reads the TXT records at the domain and at `_dmarc`, and follows the SPF record's include and redirect targets until the count passes ten lookups, and judges what an evaluation for a server the record does not list would meet. A domain whose answers are missing, that the resolver could not answer, or that does not exist could not be checked, and the check says which. Without a snapshot it could not check.
- **Live.** The live scan's P-08 (`probe.py scan --resolver cloudflare`, with the user's consent for the resolver's host) asks the same questions and confirms the finding live.

## Evidence required

The TXT records at each mail domain and at its `_dmarc` name, and those of each SPF include and redirect target.

## Fix

Publish one SPF record that names the services that send your mail and ends in `~all` or `-all`, and one DMARC record. Start DMARC at `p=none` with a report address only while you check that your own mail passes, then move to `p=quarantine` or `p=reject`. A domain that sends no mail at all can publish `v=spf1 -all` and `p=reject`.

```diff
-acme.example.         TXT "v=spf1 include:_spf.mailer.example +all"
-_dmarc.acme.example.  TXT "v=DMARC1; p=none; rua=mailto:dmarc@acme.example"
+acme.example.         TXT "v=spf1 include:_spf.mailer.example -all"
+_dmarc.acme.example.  TXT "v=DMARC1; p=reject; rua=mailto:dmarc@acme.example"
```

## Detection

### Log signals

- DMARC aggregate report rows for mail that claimed the domain, failed both SPF and DKIM, and was delivered anyway, for a team that turns the reports its `rua` address receives into log events.

```yaml
title: Mail in the domain's name failed SPF and DKIM and was delivered
id: 668219e4-7a6a-5b8e-9f60-70cc392f64ce
status: experimental
description: Detects DMARC aggregate report rows for mail that used the domain in From, failed both SPF and DKIM, and was still delivered (disposition none), which is mail someone else sent as the domain. Needs the aggregate reports the rua address receives to be logged as dmarc_record events, one a report row, with the evaluated dkim, spf and disposition.
references:
    - https://www.rfc-editor.org/rfc/rfc9990
author: stillopen
date: 2026-12-07
tags:
    - attack.initial-access
    - attack.t1566
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: dmarc_record
        dkim: fail
        spf: fail
        disposition: none
    condition: selection
falsepositives:
    - Forwarded mail and mailing lists, which can break both SPF and DKIM
level: medium
```

## References

- RFC 7208, Sender Policy Framework (SPF): https://www.rfc-editor.org/rfc/rfc7208
- RFC 9989, Domain-based Message Authentication, Reporting, and Conformance (DMARC): https://www.rfc-editor.org/rfc/rfc9989
- RFC 9990, DMARC aggregate reporting: https://www.rfc-editor.org/rfc/rfc9990
- Google, email sender guidelines: https://support.google.com/a/answer/81126
- Yahoo, sender best practices: https://senders.yahooinc.com/best-practices/
- OWASP ASVS 5.0, V13.1 Configuration Documentation (13.1.1, the external services the app relies on are documented; ASVS 5.0 leaves DNS to other teams and has no requirement for mail sender authentication, so this is the nearest): https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x22-V13-Configuration.md
- CWE-290, Authentication Bypass by Spoofing: https://cwe.mitre.org/data/definitions/290.html
