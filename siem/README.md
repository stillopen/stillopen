# stillopen's rules in a SIEM

Written by `tools/siem_queries.py` from the same 210 Sigma rules the hunt runs; do not edit by hand.

| SIEM | File | Rules |
|---|---|---|
| Splunk | [splunk/savedsearches.conf](splunk/savedsearches.conf) | 209 of 210 |
| Microsoft Sentinel | [sentinel/stillopen.kql](sentinel/stillopen.kql) | 207 of 210 |
| Elastic | [elastic/stillopen.esql](elastic/stillopen.esql) | 152 of 210 |

## Getting the events in

The queries read the events `hunt.py export` writes, not the providers' raw logs. It reads the same logs as
a hunt and writes each record once, as a line of JSON with:

- `@timestamp`, the record's time in UTC;
- `stillopen_source`, the log it came from (`supabase-api`, `vercel-requests`, `stripe-events` and so on);
- its fields under the names the hunt uses, a hyphen written as an underscore (`cs-uri-stem` is
  `cs_uri_stem`), with secrets hidden.

```
python3 skills/stillopen/scripts/hunt.py export logs/ --out export/
```

- **Splunk.** Ingest `export/events.jsonl` with `INDEXED_EXTRACTIONS = json` and `TIMESTAMP_FIELDS =
  @timestamp`, and copy `savedsearches.conf` into an app's `local` folder. The searches are not scheduled.
- **Microsoft Sentinel.** Create a custom table named `StillopenEvents` with the columns in
  [sentinel/columns.json](sentinel/columns.json), send the lines to it through a data collection rule that
  maps `@timestamp` to `TimeGenerated`, and paste a query into an analytics rule or a hunting query. Every
  query is parsed and type-checked against those columns with Microsoft's KQL parser (`tools/kql_check`).
- **Elastic.** Index the lines into an index matching `stillopen-*`, for example with `_bulk` or Filebeat, and
  run a query in Discover or as an ES|QL rule in Elastic Security.

Values a rule takes from `hunt.config.json` (your admin addresses, your MCP routes) come from a Splunk
lookup `stillopen_<name>.csv` with a column `value`, or a Sentinel watchlist `stillopen_<name>` whose
SearchKey holds the values. A watchlist matches each value exactly; it does not read address ranges or
wildcards as the hunt and Splunk do.

A correlation counts in fixed windows of its timespan here, as pySigma's Splunk and Elastic converters write
it and as this tool writes the KQL, which pySigma's KQL converter does not. The hunt's window slides, ending at
each event, so a burst that straddles two fixed windows can be missed here and found by the hunt.

Sigma compares text without regard to case, and so do the hunt, Splunk's searches and the KQL queries
(`=~`, `in~`). The ES|QL queries compare with `==` as the Elastic converter writes them, which minds case.

## Not converted

Each converter leaves out the rules it cannot express, rather than write a query that means something else.
Run those with `hunt.py`, which runs every rule.

### Splunk (1)

- 1 rule: a value from hunt.config.json inside a longer pattern, which a lookup cannot fill.
  HUNT-126

### Microsoft Sentinel (3)

- 2 rules: a search for text anywhere in the record, which the KQL converter writes as bare strings.
  HUNT-081, HUNT-082
- 1 rule: a value from hunt.config.json inside a longer pattern, which a lookup cannot fill.
  HUNT-126

### Elastic (58)

- 20 rules: a value from hunt.config.json, which ES|QL cannot read from another index.
  AUTH-002, AUTH-008, AUTH-011, CFG-001, DB-001, MAIL-004, PAY-001, PW-004, SEC-001, WH-001, HUNT-006, HUNT-008, HUNT-013, HUNT-044, HUNT-060, HUNT-077, HUNT-102, HUNT-109, HUNT-126, HUNT-128
- 9 rules: events in a set order, which the ES|QL converter does not support.
  AUTH-009, HUNT-002, HUNT-010, HUNT-052, HUNT-084, HUNT-108, HUNT-110, HUNT-133, HUNT-152
- 26 rules: a regular expression Elasticsearch's syntax cannot express (\b or \x).
  HUNT-024, HUNT-025, HUNT-026, HUNT-027, HUNT-028, HUNT-029, HUNT-030, HUNT-031, HUNT-032, HUNT-033, HUNT-034, HUNT-037, HUNT-039, HUNT-047, HUNT-071, HUNT-072, HUNT-073, HUNT-075, HUNT-116, HUNT-150, HUNT-153, HUNT-154, HUNT-155, HUNT-156, HUNT-157, HUNT-158
- 1 rule: a correlation over more than one rule, which the ES|QL converter cannot write as one query.
  HUNT-046
- 2 rules: a search for text anywhere in the record, which the ES|QL converter does not support.
  HUNT-081, HUNT-082
