---
id: MAIL-002
title: A hostname points at something that no longer exists (subdomain takeover)
category: mail
kinds: [config, probe]
severity: high
confidence: high
cwe: [672]
asvs: [3.3.3]
applies_to: [any]
should: Every CNAME the domain publishes points at a name the team still holds, and a record goes before, or with, the resource it points at.
actually: A hostname's CNAME points at a name that no longer exists on its platform, or at a domain that is no longer registered, so someone else can claim it.
impact: Whoever claims the name serves their own pages at the app's hostname, such as a sign-in form that collects passwords, and reads the cookies set for the whole domain.
passed_note: Every hostname of yours that was read points at something that exists.
broken_step: 2
headline: A web address of yours points at a site someone else could claim
risk: One of your web addresses still points at a hosting service you stopped using, so anyone who signs up there with the same name can put their own site on your address.
fix_prompt: Fix {check_id} ({path}): delete this hostname's CNAME record at your DNS provider, or point it at something you hold again. When you retire a hosting resource, remove its DNS record first.
---

## What it is

A CNAME makes one hostname an alias of another: `status.acme.example` of `acme-status.azurewebsites.net`, say. When the team deletes the Azure app but not the record, the alias points at a name that no longer exists. Many platforms hand out names to whoever asks first, so anyone can create an app with that name and serve their own site at `status.acme.example`, under the app's domain. The same holds when the alias points into a domain whose registration has lapsed: whoever registers it controls the host.

That host is the app's as far as browsers know. It reads cookies set for the whole domain, passes origin checks that trust subdomains, and its pages look as genuine as the real site's.

DNS alone shows this in two cases, and the check reports only those:

- the chain ends in NXDOMAIN at a name on a platform that hands out names (Azure, AWS Elastic Beanstalk with a region in the name, Discourse), so the name is free to take. The platform is that of the name the chain ends at: an Azure name in the middle of a chain that ends elsewhere proves nothing;
- the registrable domain the chain ends in has no SOA record (NXDOMAIN) and its top-level domain exists: the domain is not in DNS. That means it is not registered, unless it is registered but on hold or without name servers, which also keeps it out of DNS (ICANN's EPP status codes `clientHold`, `serverHold` and `inactive`). The finding says so. The registrable domain is the last two labels of the name, or three under a common second-level suffix such as `co.uk` or `com.au`. A suffix missing from the list gives a domain one label too short, which exists, so the check asks rather than passes. For the same reason a chain counts as staying within the host's own domain only when that domain cannot itself be such a suffix (two labels such as `co.zw`); otherwise it is judged like a chain that leaves it.

A chain that ends under a top-level domain no one can register in is no takeover: a local or reserved one (`.internal`, `.local`, `.lan`, `.corp`, `.home.arpa` and the like, which the check never asks about), or one that does not exist in public DNS.

Some names that no longer exist still cannot be taken, so they are not reported:

- an App Service secure unique default hostname (`<app>-<16-character hash>.<region>.azurewebsites.net`, and its `.scm.` site), the default for apps made in the Azure portal. Microsoft says no one outside the owner's organisation can create it again;
- a public IP name with a domain name label scope (`<label>.<hash>.<region>.cloudapp.azure.com`), whose hash comes from the owner's subscription;
- an App Service name whose host has a domain verification ID (a TXT record at `asuid.<host>`). Microsoft says no other subscription can then validate the host. The DNS reading asks that record for every host whose chain ends at `azurewebsites.net` (a snapshot made before it did may not hold it); when there is none, the finding shows it.

An Elastic Beanstalk name without a region (`acme.elasticbeanstalk.com`) is listed as not told from DNS. Only environments made before early 2016 have such names, and AWS gives new environments a name with the region, so no one can create it as a new environment.

Platforms that answer every name (Amazon S3, GitHub Pages, Heroku, Netlify, Vercel) look the same in DNS whether the name is claimed or not. Only the platform's own page tells: "NoSuchBucket", "There isn't a GitHub Pages site here.", "No such app", "Not Found - Request ID:", "DEPLOYMENT_NOT_FOUND". The check lists such hosts as not told from DNS, and the live scan's P-08 reads their page. A name that answers NOERROR with no address proves nothing either: zones signed online answer that way for names that do not exist (RFC 9824). The platforms and their texts come from the community list can-i-take-over-xyz, last refreshed in February 2025, and Microsoft's guidance for Azure; the list is a starting point, and each entry in the code names its source.

## Exploit path

1. The team retires a hosting resource, such as an Azure app, a Vercel project or a storage bucket, and leaves the hostname's CNAME pointing at it.
2. The name the CNAME points at no longer exists, or its platform shows that no one holds it.
3. An attacker creates a resource with that name on the platform, or registers the lapsed domain.
4. The app's hostname serves the attacker's pages, under the app's domain and with its cookies.

## How it is detected

- **Settings.** The DNS snapshot (`snapshots/dns.json`). The hosts are the names whose CNAME was asked: the site's hostnames in the code and settings, each domain and its `www` name, and any `--name`. Each is judged from its A answer, where the resolver follows the CNAME chain and gives the last name's status, and from the SOA of the registrable domain the chain ends in when the chain does not resolve, and, when that domain does not exist, from the SOA of its top-level domain. A chain that stays within the host's own domain, or that resolves to an address on a platform that hands out names, is fine. Without a snapshot the check could not check.
- **Live.** The live scan's P-08 asks the same questions (with `--resolver`) and confirms a finding live. For a host on a platform that answers every name, P-08 asks the host for its page, when the user confirmed that host, and a 404 page that holds the platform's text is a finding, confirmed live; a 2xx page means the name is claimed, even one that quotes the text. A finding P-08 makes takes the place of the settings finding about the same host, and a host P-08 reads as fine drops it, as the DNS snapshot was out of date.

## Evidence required

The CNAME and A answers for each hostname, and the SOA answers for the registrable domain its chain ends in and its top-level domain, or, for a platform that answers every name, the page the host serves.

## Fix

Delete the record, or point it at a resource you hold again. Retire hosting in that order: the DNS record first, then the resource.

```diff
-status.acme.example.  CNAME  acme-status.azurewebsites.net.
```

## Detection

### Log signals

- A custom domain removed from a hosting project, the moment its DNS record starts to point at a name anyone may claim, for a team that logs its hosting platforms' audit events.

```yaml
title: Custom domain removed from a hosting project
id: c125a493-380b-50e8-b781-d7f8119e96ed
status: experimental
description: Detects a custom domain removed from a hosting project or app, which leaves any CNAME that still points at the project free for someone else to claim. Needs the hosting platforms' audit events to be logged as custom_domain_removed with the domain.
references:
    - https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover
author: stillopen
date: 2026-12-07
tags:
    - attack.resource-development
    - attack.t1584.001
logsource:
    product: webapp
    service: api
detection:
    selection:
        event: custom_domain_removed
    condition: selection
falsepositives:
    - A domain moved to another project of the team's in the same change
level: medium
```

## References

- Microsoft, Prevent dangling DNS entries and avoid subdomain takeover: https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover
- Microsoft, Prevent subdomain takeovers in Azure App Service (unique default hostnames, asuid): https://learn.microsoft.com/en-us/azure/app-service/reference-dangling-subdomain-prevention
- Microsoft, Public IP addresses in Azure (domain name label scope): https://learn.microsoft.com/en-us/azure/virtual-network/ip-services/public-ip-addresses
- AWS, Route 53 AliasTarget (Elastic Beanstalk names before early 2016 have no region): https://docs.aws.amazon.com/Route53/latest/APIReference/API_AliasTarget.html
- AWS, Your Elastic Beanstalk environment's domain name (other customers can reuse a hostname): https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/customdomains.html
- ICANN, EPP status codes (clientHold, serverHold, inactive): https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en
- can-i-take-over-xyz, the community list of platforms and their signals: https://github.com/EdOverflow/can-i-take-over-xyz
- RFC 6604, the rcode of a CNAME chain is the last name's: https://www.rfc-editor.org/rfc/rfc6604
- RFC 9824, compact denial of existence in DNSSEC: https://www.rfc-editor.org/rfc/rfc9824
- OWASP ASVS 5.0, V3.3 Cookie Setup (3.3.3, cookies use the __Host- prefix unless meant for other hosts, which keeps them from a taken-over subdomain; ASVS 5.0 leaves DNS to other teams, so this is the nearest): https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x12-V3-Web-Frontend-Security.md
- CWE-672, Operation on a Resource after Expiration or Release: https://cwe.mitre.org/data/definitions/672.html
