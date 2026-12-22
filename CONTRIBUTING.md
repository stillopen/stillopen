# Contributing

Thank you for helping. The most useful contributions are:
- false positives, with the smallest code that triggers them;
- flaws the checks miss;
- new checks for business-logic flaws that generic scanners cannot see.

## Setup

You need Python 3.9 or later and nothing else.

```
python3 -m unittest discover -s tests
python3 demo/render_demo.py
```

The Sigma rule validation test also needs pySigma (`pip install pysigma==2.3.0`), and the report's tests load the report in a headless Chrome or Edge. The tests find the browser where it usually installs, or at the path in `STILLOPEN_BROWSER`. Without them those tests are skipped, and CI requires both. On Windows, use `py -3`.

## Adding a check

A check pairs a flaw with the evidence it needs and with how to detect it being used. Pick the next free id in its area:

| Prefix | Area |
|---|---|
| AUTH | logins and sessions |
| PAY | payments and checkout |
| WH | webhooks |
| PW | paid features |
| DB | the database |
| AB | abuse and limits |
| SEC | secrets |
| CFG | website settings |
| CI | build and deploy |
| APP | how the app behaves |
| PRIV | personal data and consent |
| NAT | mobile apps |
| MAIL | email and domain |

### The files

Every check ships five things.

**1. The document: `skills/stillopen/checks/<ID>.md`.** Its frontmatter:
- `id`, `title`, `category`, `kinds` (code, config, reasoning or probe), `severity` and `confidence`;
- `cwe`, `asvs` and `applies_to`;
- `should`, `actually`, `impact` and `passed_note`;
- `broken_step`, `headline`, `risk` and `fix_prompt`.

Then these sections:
- What it is
- Exploit path
- How it is detected
- Evidence required
- Fix
- Detection: its log signals and a Sigma rule
- References

**2. The script: `skills/stillopen/scripts/checks/<id>.py`.** It defines `CHECK_ID` and `run(ctx, spec)`, and returns `finding.result(...)` or `finding.from_findings(...)`.
- Read code through `ctx`: tokens for JavaScript and TypeScript, the `ast` for Python. A match inside a comment or a string must never count.
- Report a finding only with evidence on both sides: the flaw, and the absence of what would close it.
- When the inputs are missing, report "could not check" with the reason, rather than passing.

**3. The rule's test events: `skills/stillopen/hunt/rules/checks/<ID>.json`.** It holds `match` and `no_match` events for the Sigma rule in the document, with its `placeholders` and `source`.

**4. The tests: `tests/test_check_<id>.py`.** Cover:
- the vulnerable shape and the fixed shape;
- the near misses;
- code in comments and strings;
- every framework the check reads.

**5. The demo.** Plant the flaw in `demo/vulnerable-app`, fix it in `demo/fixed-app`, and add a row to `demo/PLANTED.md`. The vulnerable report must show the finding and the fixed report must stay empty.

Then refresh the generated check list with `python3 tools/checks_table.py`, the list of detections with
`python3 tools/detections_table.py`, and the SIEM queries with `python3 tools/siem_queries.py` (it needs pySigma's
converters: `pip install pysigma==2.3.0 pysigma-backend-splunk==3.3.0 pysigma-backend-kusto==0.4.5
pysigma-backend-elasticsearch==2.2.1`). CI also reads every KQL query with Microsoft's parser:
`cd tools/kql_check && npm ci --ignore-scripts && node check.js`.

### Rules for checks and their copy

- **Standards.**
  - The Sigma rule's id is `uuid5(NAMESPACE_URL, "stillopen/checks/<ID>")`. A correlation's base rule uses `stillopen/checks/<ID>/<name>`.
  - ASVS ids are copied from the OWASP ASVS 5.0.0 documents, and CWE ids are checked on cwe.mitre.org.
  - Vendor behaviour is cited from the vendor's documentation or source, never from memory.
- **Headlines.** Under 80 characters, in plain words. They avoid these: webhook, RLS, row-level, JWT, CSRF, PKCE, allowlist, endpoint, token, CWE.
- **Placeholders.** `fix_prompt` may use only `{check_id}`, `{path}` and `{line}`, and no other braces.
- **Wording.** No em dashes, and no claims that the tool is powered by AI.
- **Demo and test data.** Use `.example` hosts and documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) only. Assemble secret-shaped values at run time, so the repository never holds one.
- **Runtime.** The standard library only. Checks never use the network.

## Measuring the checks on real repositories

`tools/bench_checks.py` runs the deterministic checks over real repositories, each pinned to a commit, and compares
what they find with labels: a verdict of true or false positive on each finding. It needs no tokens and, once the
repositories are cloned, no network.

```
python3 tools/bench_checks.py --bench ../stillopen-bench add https://github.com/acme/shop --set held-out
python3 tools/bench_checks.py --bench ../stillopen-bench fetch
python3 tools/bench_checks.py --bench ../stillopen-bench run
python3 tools/bench_checks.py --bench ../stillopen-bench score --todo ../stillopen-bench/todo.json
```

- **Keep the folder outside this repository.** The labels describe flaws in other people's code that may not be fixed yet; the tool refuses a folder inside it.
- **Nothing in a clone runs.** Repositories are fetched over HTTPS at their commit with hooks, submodules, LFS downloads and symbolic links off, and only read.
- **Sets.** Fix false positives against the `tuning` set. Label `held-out` repositories before changing any check and never tune against them, so their precision stays an honest estimate.
- **Labels.** `score --todo` writes the unlabelled findings ready to label. A label matches the finding at its repository, check, file and line; two findings at one place, such as two routes that call one helper, need the finding's `id` in their labels. A label drafted by Claude stays a draft until a person checks it and sets `"confirmed": true`; `score` says how many are.
- **Regressions.** `score` exits 1 when a labelled true positive is no longer reported. A change to a check should keep every one, and say which false positives it removes.

## Releasing

The version lives in four places: `skills/stillopen/scripts/lib/version.py`, the plugin's `plugin.json`, `SKILL.md`'s metadata and the changelog. A test keeps them equal.

Claude Code keeps every plugin user on the version in `plugin.json` until that string changes, so bump it with every release. Move the changelog's Unreleased entries under the new version, then tag it as `v<version>`.

## Pull requests

- Keep one change per pull request, with its tests. The suite must pass with no skips.
- Run the demo and look at both reports before you open it.
- Explain any false-positive fix with the code that triggered it.
