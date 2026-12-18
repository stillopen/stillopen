"""Write every bundled Sigma rule as Splunk, Microsoft Sentinel and Elastic queries, under siem/.

The queries read the events `hunt.py export` writes: each record with the hunt's own field names (hyphens as
underscores) and the log source it came from in `stillopen_source`. A rule's logsource becomes a test of that field,
for the sources the hunt itself reads for it, so a query finds what the hunt finds in the same events. Values a rule
takes from hunt.config.json become a Splunk lookup and a Sentinel watchlist named stillopen_<placeholder>.

A rule a converter cannot express is listed in siem/README.md with the reason, never written half-converted.

This is a tool for maintainers. It needs pySigma and three of its converters, pinned as CI installs them:
    pip install pysigma==2.3.0 pysigma-backend-splunk==3.3.0 pysigma-backend-kusto==0.4.5
        pysigma-backend-elasticsearch==2.2.1

Usage: python tools/siem_queries.py [--check]
--check writes nothing and exits 1 when a file differs from what it would write.
"""
import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "skills", "stillopen", "scripts"))

from lib import hunt_commands, hunt_rules, logsources, paths  # noqa: E402
from lib import spec as speclib  # noqa: E402

OUT = os.path.join(ROOT, "siem")
SPLUNK = "splunk/savedsearches.conf"
SENTINEL = "sentinel/stillopen.kql"
COLUMNS = "sentinel/columns.json"
ELASTIC = "elastic/stillopen.esql"
TABLE = "StillopenEvents"
INDEX = "stillopen-*"
TARGETS = (("splunk", "Splunk", SPLUNK), ("sentinel", "Microsoft Sentinel", SENTINEL), ("elastic", "Elastic", ELASTIC))
# Why a converter refused a rule, in words, by the error it raised.
REASONS = (
    ("'temporal_ordered' is not supported", "events in a set order, which the ES|QL converter does not support"),
    ("unhandled placeholder", "a value from hunt.config.json, which ES|QL cannot read from another index"),
    ("placeholder-only strings", "a value from hunt.config.json inside a longer pattern, which a lookup cannot fill"),
    ("can't be translated for Lucene", "a regular expression Elasticsearch's syntax cannot express (\\b or \\x)"),
    ("String value expressions are not supported", "a search for text anywhere in the record, which the ES|QL "
                                                   "converter does not support"),
)
# KQL words a column cannot be named bare (Kusto.Language: "needs to be bracketed").
_KQL_RESERVED = frozenset(("title",))


def reported_rules():
    """Every rule the hunt reports, by its key, with the documents it needs: its own and those it uses."""
    ruleset = hunt_rules.load_rules(specs=speclib.load_all(paths.CHECKS_DIR), config=hunt_rules.load_config())
    found = []
    for rule in ruleset.reported():
        docs, seen = [], set()

        def add(item):
            if id(item) in seen:
                return
            seen.add(id(item))
            for used in item.uses:
                add(used)
            docs.append(item.doc)
        add(rule)
        found.append((rule.key, rule, docs))
    return sorted(found, key=lambda item: _order(item[0]))


def _order(key):
    prefix, _, number = key.partition("-")
    return (prefix == "HUNT", prefix, int(number) if number.isdigit() else 0, key)


def _fields(docs):
    """Every field name the documents name: detection keys, correlation group-by and aggregated fields."""
    names = set()

    def walk(value):
        if isinstance(value, dict):
            for key, inner in value.items():
                if key not in ("condition", "timeframe"):
                    names.add(str(key).split("|")[0])
                walk(inner)
        elif isinstance(value, list):
            for inner in value:
                walk(inner)
    for doc in docs:
        walk(doc.get("detection") or {})
        correlation = doc.get("correlation") or {}
        names.update(correlation.get("group-by") or [])
        condition = correlation.get("condition") or {}
        if isinstance(condition, dict) and condition.get("field"):
            names.add(condition["field"])
    return names


def _pipeline(docs, target):
    from sigma.processing.conditions import LogsourceCondition
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import (AddConditionTransformation, FieldMappingTransformation,
                                                  QueryExpressionPlaceholderTransformation, SetStateTransformation)
    items = []
    renamed = {name: hunt_commands.siem_name(name) for name in _fields(docs) if hunt_commands.siem_name(name) != name}
    if renamed:
        items.append(ProcessingItem(FieldMappingTransformation(renamed)))
    seen = []
    for doc in docs:
        logsource = doc.get("logsource")
        if not logsource or logsource in seen:
            continue
        seen.append(logsource)
        names = sorted(source.name for source in logsources.for_logsource(logsource))
        items.append(ProcessingItem(AddConditionTransformation({"stillopen_source": names}),
                                    rule_conditions=[LogsourceCondition(**logsource)]))
    if target == "splunk":
        items.append(ProcessingItem(QueryExpressionPlaceholderTransformation(
            expression="[| inputlookup stillopen_{id}.csv | rename value AS {field} | fields {field}]")))
    elif target == "sentinel":
        items.append(ProcessingItem(QueryExpressionPlaceholderTransformation(
            expression="{field} in ((_GetWatchlist('stillopen_{id}') | project SearchKey))")))
    else:
        items.insert(0, ProcessingItem(SetStateTransformation("index", INDEX)))
    return ProcessingPipeline(items=items, name="stillopen events")


def _backend(target, pipeline):
    if target == "splunk":
        from sigma.backends.splunk import SplunkBackend
        return SplunkBackend(processing_pipeline=pipeline)
    if target == "sentinel":
        from sigma.backends.kusto import KustoBackend
        return KustoBackend(processing_pipeline=pipeline)
    from sigma.backends.elasticsearch import ESQLBackend
    return ESQLBackend(processing_pipeline=pipeline)


def _reason(error):
    text = str(error)
    for marker, words in REASONS:
        if marker in text:
            return words
    return re.sub(r"\s*\(while converting rule [^)]*\)", "", text.split("\n")[0][:160]).rstrip(". ")


def _keywords(docs):
    """True when a rule searches for text anywhere in the record (a Sigma keyword list), not in a field."""
    for doc in docs:
        for name, value in (doc.get("detection") or {}).items():
            if name == "condition":
                continue
            if isinstance(value, str) or (isinstance(value, list) and any(isinstance(item, str) for item in value)):
                return True
    return False


# The Sentinel table's column types, filled by build() before any rule is converted.
_TYPES = {}
_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'')


def _kql_fix(query):
    """What pySigma's KQL converter writes that KQL does not accept, mended outside string literals: booleans
    compared with =~ (defined for strings only), a list of numbers for a number column written as strings with in~,
    and a column named with a KQL word, which needs brackets."""
    parts, last = [], 0
    for match in _LITERAL.finditer(query):
        parts.append((query[last:match.start()], False))
        parts.append((match.group(0), True))
        last = match.end()
    parts.append((query[last:], False))
    out = []
    for index, (text, literal) in enumerate(parts):
        if not literal:
            text = re.sub(r" =~ (true|false)\b", r" == \1", text)
            text = re.sub(r" !~ (true|false)\b", r" != \1", text)
            for word in _KQL_RESERVED:
                text = re.sub(r"(?<![\w\[.'])%s(?![\w'])" % word, "['%s']" % word, text)
        out.append(text)
    query = "".join(out)

    def numbers(match):
        if _TYPES.get(match.group(1)) != "long":
            return match.group(0)
        return "%s in (%s)" % (match.group(1), ", ".join(re.findall(r'"(-?\d+)"', match.group(2))))
    return re.sub(r'\b(\w+) in~ \(((?:"-?\d+"(?:, )?)+)\)', numbers, query)


def convert(key, rule, docs, target):
    """(the query text, None) or (None, why it was not converted)."""
    from sigma.collection import SigmaCollection
    if target == "sentinel" and _keywords(docs):
        return None, "a search for text anywhere in the record, which the KQL converter writes as bare strings"
    if target == "sentinel" and rule.kind == "correlation":
        try:
            return _kql_fix(_kql(rule)), None
        except (ValueError, KeyError) as exc:
            return None, str(exc)
        except Exception as exc:     # the converter's refusal of a base rule
            return None, _reason(exc)
    docs = [dict(doc) for doc in docs]
    docs[-1]["title"] = "stillopen %s: %s" % (key, rule.title)
    try:
        collection = SigmaCollection.from_dicts(docs)
        queries = _backend(target, _pipeline(docs, target)).convert(collection)
    except Exception as exc:     # a converter's refusal, in many classes: recorded with its reason
        return None, _reason(exc)
    if len(queries) != 1:
        return None, "the converter wrote %d queries" % len(queries)
    query = "\n".join(line.rstrip() for line in str(queries[0]).strip("\n").split("\n") if line.strip())
    if target == "sentinel":
        query = _kql_fix("%s\n| where %s" % (TABLE, query))
    if target == "elastic" and query.count("from %s " % INDEX) != 1:
        # A correlation over several rules comes out as whole queries nested in a where, which ES|QL cannot run.
        return None, "a correlation over more than one rule, which the ES|QL converter cannot write as one query"
    return query, None


# KQL for the correlations, which pySigma's KQL converter does not write. Each counts in fixed windows of the rule's
# timespan (bin), as pySigma's Splunk and Elastic converters do, so a burst that straddles two windows can be missed.
# A base rule is converted by pySigma's KQL converter, with the same pipeline as every other rule.
_SPAN = re.compile(r"^(\d+)([smhdw])$")
_COMPARE = {"gte": ">=", "gt": ">", "lte": "<=", "lt": "<", "eq": "=="}


def _kql_span(text):
    match = _SPAN.match(str(text or ""))
    if not match:
        raise ValueError("a timespan of %r, which this KQL writer does not read" % (text,))
    number, unit = int(match.group(1)), match.group(2)
    return "%dd" % (number * 7) if unit == "w" else "%d%s" % (number, unit)


def _kql_condition(condition, column, default=None):
    condition = {key: value for key, value in (condition or {}).items() if key != "field"}
    if not condition:
        if default is None:
            raise ValueError("a correlation with no condition, which this KQL writer does not read")
        return default
    tests = []
    for key, value in sorted(condition.items()):
        if key not in _COMPARE or not isinstance(value, int):
            raise ValueError("a correlation condition %s: %r, which this KQL writer does not read" % (key, value))
        tests.append("%s %s %d" % (column, _COMPARE[key], value))
    return " and ".join(tests)


def _kql_detection(rule):
    from sigma.collection import SigmaCollection
    doc = dict(rule.doc)
    doc.pop("generate", None)
    queries = _backend("sentinel", _pipeline([doc], "sentinel")).convert(SigmaCollection.from_dicts([doc]))
    if len(queries) != 1:
        raise ValueError("the converter wrote %d queries for a base rule" % len(queries))
    where = " ".join(line.strip() for line in str(queries[0]).split("\n") if line.strip())
    return "%s\n| where %s" % (TABLE, where)


def _kql_source(rule):
    """A tabular expression for a rule a correlation uses: its events, or for a correlation its rows."""
    return _kql(rule) if rule.kind == "correlation" else _kql_detection(rule)


def _indent(text):
    return "\n".join("    " + line for line in text.split("\n"))


def _kql(rule):
    """KQL for a correlation: its rules' events (or rows) in one table, counted per window and group."""
    spec = rule.doc.get("correlation") or {}
    kind = spec.get("type")
    span = _kql_span(spec.get("timespan"))
    group = [hunt_commands.siem_name(field) for field in spec.get("group-by") or []]
    by = ", ".join(["bin(TimeGenerated, %s)" % span] + group)
    # The hunt leaves out an event missing a group-by field, so an unknown address never forms a group of its own.
    grouped = "\n| where %s" % " and ".join("isnotempty(%s)" % field for field in group) if group else ""
    used = list(rule.uses)
    if not used:
        raise ValueError("a correlation that names no rules")
    if kind in ("event_count", "value_count"):
        if len(used) == 1:
            events = _kql_source(used[0])
        else:
            events = "union\n" + ",\n".join("(%s)" % _indent(_kql_source(item)).strip() for item in used)
        if kind == "event_count":
            return "%s%s\n| summarize event_count = count() by %s\n| where %s" % (
                events, grouped, by, _kql_condition(spec.get("condition"), "event_count"))
        field = (spec.get("condition") or {}).get("field")
        if not field:
            raise ValueError("a value_count correlation with no field")
        return "%s%s\n| summarize value_count = dcount(%s) by %s\n| where %s" % (
            events, grouped, hunt_commands.siem_name(field), by, _kql_condition(spec.get("condition"), "value_count"))
    if kind in ("temporal", "temporal_ordered"):
        names = ["r%d" % (index + 1) for index in range(len(used))]
        parts = ["(%s\n| extend stillopen_rule = \"%s\")" % (_kql_source(item), name) for item, name in zip(used, names)]
        aggregate = ["stillopen_rules = dcount(stillopen_rule)"]
        tests = [_kql_condition(spec.get("condition"), "stillopen_rules", "stillopen_rules == %d" % len(used))]
        if kind == "temporal_ordered":
            aggregate += ["first_%s = minif(TimeGenerated, stillopen_rule == \"%s\")" % (name, name) for name in names]
            tests += ["first_%s < first_%s" % (a, b) for a, b in zip(names, names[1:])]
        return "union\n%s%s\n| summarize %s by %s\n| where %s" % (
            ",\n".join(parts), grouped, ", ".join(aggregate), by, " and ".join(tests))
    raise ValueError("a %s correlation, which this KQL writer does not read" % kind)


def _stanza(key, rule, query):
    """A savedsearches.conf stanza: the title as its name, a one-line description, the search over continued
    lines. The Splunk converter's own stanza format pastes a nested correlation's stanza into the search."""
    name = re.sub(r"[\[\]\r\n]", "", "stillopen %s: %s" % (key, rule.title))
    description = " ".join(str(rule.doc.get("description") or "").split())
    if any(line.endswith("\\") for line in query.split("\n")):
        raise ValueError("%s: a search line ends with a backslash" % key)
    return "[%s]\ndescription = %s\nsearch = %s" % (name, description, " \\\n".join(query.split("\n")))


def _header(key, rule):
    tags = rule.doc.get("tags") or []
    techniques = [tag[7:].upper() for tag in tags if re.match(r"attack\.t\d", tag)]
    return ["// %s: %s" % (key, rule.title),
            "// level %s%s; Sigma id %s" % (rule.doc.get("level", "-"),
                                            "; ATT&CK " + ", ".join(techniques) if techniques else "", rule.uuid)]


_NUMERIC = frozenset(("gt", "gte", "lt", "lte"))


def columns(rules):
    """{column: KQL type} for the Sentinel table: the time, the source, every field a log source writes, and every
    field a rule reads, typed by how the rules compare it: a yes or no value is bool, a number or a comparison with
    one is long, a field read both as text and as a number is dynamic, and the rest is string."""
    kinds = {}

    def note(field, kind):
        name = hunt_commands.siem_name(field)
        before = kinds.get(name)
        if before in (None, "string") or before == kind:
            kinds[name] = kind if before is None or kind != "string" else before
        elif kind != "string":
            kinds[name] = "dynamic"

    def walk(detection):
        for name, value in detection.items():
            if name == "condition" or not isinstance(value, (dict, list)):
                continue
            for item in value if isinstance(value, list) else [value]:
                if not isinstance(item, dict):
                    continue
                for key, wanted in item.items():
                    field, _, modifiers = str(key).partition("|")
                    values = wanted if isinstance(wanted, list) else [wanted]
                    numeric = bool(_NUMERIC & set(modifiers.split("|")))
                    if "exists" in modifiers.split("|"):
                        note(field, "string")     # true or false here says whether the field is there, not its type
                    elif any(isinstance(v, bool) for v in values):
                        note(field, "bool")
                    elif numeric or any(isinstance(v, int) for v in values):
                        note(field, "long")
                    else:
                        note(field, "string")
    for source in logsources.SOURCES.values():
        for field in getattr(source, "fields", None) or ():
            kinds.setdefault(hunt_commands.siem_name(field), "string")
    for _key, _rule, docs in rules:
        for doc in docs:
            walk(doc.get("detection") or {})
            correlation = doc.get("correlation") or {}
            for field in correlation.get("group-by") or []:
                note(field, "string")
            condition = correlation.get("condition") or {}
            if isinstance(condition, dict) and condition.get("field"):
                note(condition["field"], "string")
    for name in [name for name in kinds if "." in name]:
        del kinds[name]          # a nested field is reached through its parent, a dynamic column
    table = {"TimeGenerated": "datetime", "stillopen_source": "string"}
    table.update(sorted(kinds.items()))
    return table


def build():
    """{relative path: text} for every file under siem/."""
    rules = reported_rules()
    _TYPES.clear()
    _TYPES.update(columns(rules))
    done = {target: [] for target, _name, _path in TARGETS}
    skipped = {target: [] for target, _name, _path in TARGETS}
    for key, rule, docs in rules:
        for target, _name, _path in TARGETS:
            query, why = convert(key, rule, docs, target)
            if query is None:
                skipped[target].append((key, why))
            else:
                done[target].append((key, rule, query))
    files = {}
    splunk_default = ("[default]\n"
                      "# Each search reads the events hunt.py export writes. Add index=<yours> to its first line.\n"
                      "dispatch.earliest_time = -24h\n"
                      "dispatch.latest_time = now\n"
                      "enableSched = 0\n")
    files[SPLUNK] = ("# stillopen's Sigma rules as Splunk saved searches, written by tools/siem_queries.py.\n"
                     "# Do not edit: run the tool. See siem/README.md.\n\n" + splunk_default + "\n"
                     + "\n\n".join(_stanza(key, rule, query) for key, rule, query in done["splunk"]) + "\n")
    for target, intro, path in (("sentinel", "KQL for Microsoft Sentinel, over the table %s" % TABLE, SENTINEL),
                                ("elastic", "ES|QL for Elastic, over the index %s" % INDEX, ELASTIC)):
        blocks = ["\n".join(_header(key, rule) + [query]) for key, rule, query in done[target]]
        files[path] = ("// stillopen's Sigma rules as %s, written by tools/siem_queries.py.\n"
                       "// Do not edit: run the tool. See siem/README.md.\n\n" % intro + "\n\n".join(blocks) + "\n")
    files[COLUMNS] = json.dumps(_TYPES, indent=1) + "\n"
    files["README.md"] = readme(len(rules), done, skipped)
    return files


def readme(total, done, skipped):
    lines = [
        "# stillopen's rules in a SIEM",
        "",
        "Written by `tools/siem_queries.py` from the same %d Sigma rules the hunt runs; do not edit by hand." % total,
        "",
        "| SIEM | File | Rules |",
        "|---|---|---|",
    ]
    for target, name, path in TARGETS:
        lines.append("| %s | [%s](%s) | %d of %d |" % (name, path, path, len(done[target]), total))
    lines += [
        "",
        "## Getting the events in",
        "",
        "The queries read the events `hunt.py export` writes, not the providers' raw logs. It reads the same logs as",
        "a hunt and writes each record once, as a line of JSON with:",
        "",
        "- `@timestamp`, the record's time in UTC;",
        "- `stillopen_source`, the log it came from (`supabase-api`, `vercel-requests`, `stripe-events` and so on);",
        "- its fields under the names the hunt uses, a hyphen written as an underscore (`cs-uri-stem` is",
        "  `cs_uri_stem`), with secrets hidden.",
        "",
        "```",
        "python3 skills/stillopen/scripts/hunt.py export logs/ --out export/",
        "```",
        "",
        "- **Splunk.** Ingest `export/events.jsonl` with `INDEXED_EXTRACTIONS = json` and `TIMESTAMP_FIELDS =",
        "  @timestamp`, and copy `savedsearches.conf` into an app's `local` folder. The searches are not scheduled.",
        "- **Microsoft Sentinel.** Create a custom table named `%s` with the columns in" % TABLE,
        "  [sentinel/columns.json](sentinel/columns.json), send the lines to it through a data collection rule that",
        "  maps `@timestamp` to `TimeGenerated`, and paste a query into an analytics rule or a hunting query. Every",
        "  query is parsed and type-checked against those columns with Microsoft's KQL parser (`tools/kql_check`).",
        "- **Elastic.** Index the lines into an index matching `%s`, for example with `_bulk` or Filebeat, and" % INDEX,
        "  run a query in Discover or as an ES|QL rule in Elastic Security.",
        "",
        "Values a rule takes from `hunt.config.json` (your admin addresses, your MCP routes) come from a Splunk",
        "lookup `stillopen_<name>.csv` with a column `value`, or a Sentinel watchlist `stillopen_<name>` whose",
        "SearchKey holds the values. A watchlist matches each value exactly; it does not read address ranges or",
        "wildcards as the hunt and Splunk do.",
        "",
        "A correlation counts in fixed windows of its timespan here, as pySigma's Splunk and Elastic converters write",
        "it and as this tool writes the KQL, which pySigma's KQL converter does not. The hunt's window slides, ending at",
        "each event, so a burst that straddles two fixed windows can be missed here and found by the hunt.",
        "",
        "Sigma compares text without regard to case, and so do the hunt, Splunk's searches and the KQL queries",
        "(`=~`, `in~`). The ES|QL queries compare with `==` as the Elastic converter writes them, which minds case.",
        "",
        "## Not converted",
        "",
        "Each converter leaves out the rules it cannot express, rather than write a query that means something else.",
        "Run those with `hunt.py`, which runs every rule.",
        "",
    ]
    for target, name, _path in TARGETS:
        lines.append("### %s (%d)" % (name, len(skipped[target])))
        lines.append("")
        if not skipped[target]:
            lines += ["None.", ""]
            continue
        by_reason = {}
        for key, why in skipped[target]:
            by_reason.setdefault(why, []).append(key)
        for why, keys in by_reason.items():
            lines.append("- %s %s: %s." % (len(keys), "rule" if len(keys) == 1 else "rules", why.rstrip(".")))
            lines.append("  " + ", ".join(keys))
        lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="exit 1 when a file is not current")
    args = parser.parse_args(argv)
    files = build()
    stale = []
    for rel, text in sorted(files.items()):
        path = os.path.join(OUT, *rel.split("/"))
        current = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                current = handle.read()
        if current == text:
            continue
        stale.append(rel)
        if not args.check:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
    if args.check:
        if stale:
            print("Not current: %s. Run python tools/siem_queries.py." % ", ".join("siem/" + rel for rel in stale))
            return 1
        print("siem/ is current.")
        return 0
    print("Wrote %s." % (", ".join("siem/" + rel for rel in stale) or "nothing: siem/ was current"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
