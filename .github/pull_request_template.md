## What this changes

<!-- One change per pull request. For a false-positive fix, include the code that triggered it. -->

## Checklist

- [ ] The suite passes with no skips: `python3 -m unittest discover -s tests`, with `pysigma` installed.
- [ ] New or changed checks have tests for the vulnerable shape, the fixed shape, the near misses, and code in comments and strings.
- [ ] `docs/checks.md` is regenerated (`python3 tools/checks_table.py`) if a check was added or renamed.
- [ ] The demo still renders (`python3 demo/render_demo.py`), and both reports look right.
- [ ] Copy follows CONTRIBUTING.md: headlines under 80 characters, plain words, no em dashes.
- [ ] Demo and test data use `.example` hosts and documentation addresses only, and no real secrets.
