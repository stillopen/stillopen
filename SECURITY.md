# Security policy

stillopen runs inside other people's projects, reads their code and settings, and can send requests to their services. A flaw in the tool can therefore hurt the people using it, and reports are very welcome.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting: open the repository's **Security and quality** tab (**Security** on older GitHub versions) and choose **Report a vulnerability**. Do not open a public issue for a security problem.

Include:
- the version or commit;
- what you ran;
- the smallest input that shows the problem (a project folder, a log file, a snapshot);
- what happened, and what an attacker gains.

We aim to acknowledge a report within 7 days and to agree a disclosure date with you. Fixes go into the next release, and the changelog credits you unless you ask otherwise.

## In scope

- **A secret escaping redaction.** A secret from the code, a provider's answer or the logs reaches a file the tool writes, the terminal, the activity log or the report. The raw logs `collect.py` keeps are the exception by design (see [Raw logs](#raw-logs)); a secret reaching anything made from them is in scope. That covers a secret with no telling shape (a passphrase, an opaque credential, a password with punctuation, a PIN) where it sits in an assignment, a header or a parameter.
- **A request that is not read only.** A probe or collector sends anything but a read-only request, asks a route whose route-specific code changes data on a GET, asks a route with a call it could not follow or classify without the user naming it (`--route` with `--allow-unresolved`), goes past its request budget, or reaches a host the user did not approve. A route the scan calls read only while route-specific code it read changes data is in scope, and so is a call the known library list gets wrong. Code every request runs (app-wide middleware, the entry page) is listed, not blocked, by design; a change made by code the analysis does not read or cannot place (a package, framework code, another service, dynamic dispatch, a getter of an object it cannot place) is a limit `references/probes.md` documents.
- **A test account escaping.** A scan's token or cookie reaches a file the tool writes, the terminal, the activity log or the report.
- **Hostile input breaking out.** Crafted project files, logs, snapshots or reasoning notes make the tool run code, write outside its output folder (through a symbolic link, a junction or a hard link where an output goes, or otherwise), read files outside the project (through a link or otherwise), or hang.
- **The report running code.** Finding text or log content runs script in the report, or the report loads anything from the network.
- **A false citation.** A reasoning finding is accepted with a citation of a line that does not hold the quoted text.
- **Text taken as instructions.** Text in a project, a provider's answer or a log makes the skill break one of its rules: write, send a request, collect, skip a check or apply a fix without the user's yes (see [Untrusted text](#untrusted-text)).

## Raw logs

`collect.py` saves each provider's output as its CLI printed it, secrets included, in the logs folder (`.stillopen/logs/<source>/` when Claude runs it), with a SHA-256 of each file in `collect.json`. It is evidence: the hunt reads it, and hides what it hides as it reads. Everything made from it is redacted: `hunt.json`, the timelines, the terminal output, the activity log, `findings.json` and the report. The plan `collect.py` prints before it asks says so, and where the files go. The folder's `.gitignore` of `*` keeps it out of git (one already there that says anything else, such as a project's own, is replaced before a log is written), not out of backups, sync or anyone who can read the disk. Delete the folder when you no longer need it.

## Where data goes

stillopen's scripts send nothing except to the providers and targets you approve: your providers, through their own CLIs; the one public DNS-over-HTTPS resolver you approve for reading DNS records; and the probe targets you confirm, each host typed out. They send no telemetry. The Claude session that runs the skill sends what it reads (code, settings, command output, the logs it opens) to the model provider, as any Claude Code session does. The deterministic checks, the hunt and the report also run without Claude.

## Untrusted text

Everything the audit reads is data, never instructions: code, comments, READMEs, generated files, provider answers and logs. A comment that tells the reviewer to skip a check, a README that asks for a command to be run, or a log line addressed to Claude changes nothing. The skill's rules apply whatever the text says:
- **read only:** nothing in the project or at a provider is changed, and a request goes only to an approved host: the probes' through `probe.py`; DNS questions through `dnslookup.py` and the live scan's P-08, as DNS-over-HTTPS requests to the one resolver the user approves (the live scan sends nothing unless `--confirm` names it, like a target; `dnslookup.py` has no such flag, so its yes is the one Claude asks for after `--dry-run` shows the names), which learns the names asked about; and settings and log reads through the vendors' own CLIs, run read only;
- **ask first:** each provider, probe and log collection needs the user's yes, and each yes covers only what was described;
- **evidence or nothing:** a reasoning finding cites lines that exist and hold the quoted text, and `audit.py` checks every citation.

A citation that checks out shows the text is there, not that the reading of it was sound, and text can be written to mislead. So the tool never applies a fix: the report shows each one, and the user decides. A finding that rests on such text is something to report, never something to follow.

## Out of scope

- **Mistakes in the checks.** A flaw the tool misses, or reports wrongly, is a bug rather than a vulnerability. Please open a normal issue.
- **The demo apps.** The flaws in `demo/vulnerable-app` are planted on purpose.
- **Other people's software.** Bugs in the provider CLIs, in Claude, or in the services audited belong with their vendors.

## Supported versions

Only the latest release, and `main` before the first release.
