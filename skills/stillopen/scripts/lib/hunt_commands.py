"""hunt.py's other commands, and the rule filters every command shares.

rules   list what would run after the filters, with counts by level and tactic.
metrics events per source, kind and day, and how many events carry each field.
logins  Supabase sign-ins per account and per address, worked and refused.
pivot   the addresses, accounts, user agents, hosts and customers in a hunt's hits.
search  every record holding keywords, a regular expression or field values.
export  every record in the hunt's own field names, as JSON Lines a SIEM can ingest (siem/ holds the rules for it).
layer   a hunt.json's hits as an ATT&CK Navigator layer, techniques scored by the hits of the rules that look for them.
Each command reads local files only, prints a table, and with --json FILE writes the
same as JSON. Nothing is written through a link (lib.outfile): the command stops and says why.
"""
import argparse
import csv
import io
import json
import os
import time

from lib import hunt_rules, hunt_summary, logsources, outfile, paths, redact, sigma, terminal
from lib.timeparse import iso, parse_bound
from lib import spec as speclib

COMMANDS = ("scan", "rules", "metrics", "logins", "pivot", "search", "export", "layer")
NOT_LOADED_BY_DEFAULT = sigma.SKIPPED_STATUSES


def add_filter_args(parser):
    group = parser.add_argument_group("rule filters")
    group.add_argument("--include-tag", action="append", default=[], metavar="TAG",
                       help="only rules with this tag, or a tag under it (attack.t1110 takes attack.t1110.003)")
    group.add_argument("--exclude-tag", action="append", default=[], metavar="TAG", help="leave out rules with this tag")
    group.add_argument("--include-rule", action="append", default=[], metavar="RULE",
                       help="only this rule, by key (HUNT-012, PW-001), id or name")
    group.add_argument("--exclude-rule", action="append", default=[], metavar="RULE", help="leave out this rule")
    group.add_argument("--status", help="the rule statuses to load, such as stable,test (default: all but "
                                        "deprecated and unsupported)")
    group.add_argument("--enable-noisy", action="store_true", help="also run the pack rules marked noisy")


def filters_from(args):
    """The filters the arguments ask for, or {} when none."""
    filters = {}
    for key, value in (("include_tags", args.include_tag), ("exclude_tags", args.exclude_tag),
                       ("include_rules", args.include_rule), ("exclude_rules", args.exclude_rule)):
        if value:
            filters[key] = list(value)
    if args.status:
        filters["statuses"] = [part.strip() for part in args.status.split(",") if part.strip()]
    if args.enable_noisy:
        filters["enable_noisy"] = True
    return filters


def _table(rows, columns):
    widths = [max([len(title)] + [len(str(row[i])) for row in rows]) for i, title in enumerate(columns)]
    lines = ["  ".join(title.ljust(widths[i]) for i, title in enumerate(columns)).rstrip()]
    for row in rows:
        lines.append("  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)).rstrip())
    return lines


def _write_json(path, data):
    outfile.write_text(path, json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def _out_folder(folder, names, note=None):
    """The output folder made, with nothing a link where any of `names` goes (checked before anything is written),
    and a .gitignore of * holding `note` when it has none."""
    folder = outfile.prepare(folder)
    ignore = os.path.join(folder, ".gitignore")
    fresh = note is not None and not os.path.lexists(ignore)
    for name in tuple(names) + ((".gitignore",) if fresh else ()):
        outfile.check(os.path.join(folder, name), folder)
    if fresh:
        outfile.write_text(ignore, "# %s Keep them out of git.\n*\n" % note, folder)
    return folder


def _tactics(tags):
    out = []
    for tag in tags:
        name = tag[len("attack."):] if tag.startswith("attack.") else None
        if name in hunt_summary.TACTICS:
            out.append(hunt_summary.tactic_name(name))
    return out


def rule_listing(ruleset):
    """One entry a reported rule: what the rules command prints."""
    out = []
    for rule in ruleset.reported():
        tags = [str(tag) for tag in rule.doc.get("tags", []) if isinstance(tag, str)] \
            if isinstance(rule.doc.get("tags"), list) else []
        logsource = rule.doc.get("logsource") if isinstance(rule.doc.get("logsource"), dict) else {}
        out.append({
            "rule": rule.key, "title": rule.title, "level": rule.level or rule.doc.get("level") or "medium",
            "status": rule.status, "reason": rule.reason, "origin": rule.origin, "type": rule.type,
            "logsource": "correlation (%s)" % rule.type if rule.kind == "correlation" else
            ", ".join("%s: %s" % (key, logsource[key]) for key in ("category", "product", "service")
                      if key in logsource),
            "tags": tags, "tactics": _tactics([tag.lower() for tag in tags]), "noisy": rule.noisy,
            "sigma_status": rule.doc.get("status") if isinstance(rule.doc.get("status"), str) else None,
        })
    return out


def rules_command(argv, stdout):
    parser = argparse.ArgumentParser(prog="hunt.py rules", description="List the rules a hunt would run.")
    parser.add_argument("--rules", help="a folder of your own Sigma rules")
    parser.add_argument("--config", help="hunt.config.json with placeholder values, exclusions and thresholds")
    parser.add_argument("--json", help="also write the list to this file")
    add_filter_args(parser)
    args = parser.parse_args(argv)
    if args.rules and not os.path.isdir(args.rules):
        stdout.write("No rules folder at %s\n" % args.rules)
        return 1
    try:
        config = hunt_rules.load_config(args.config)
        ruleset = hunt_rules.load_rules(specs=speclib.load_all(paths.CHECKS_DIR), config=config,
                                        user_dir=args.rules, filters=filters_from(args))
    except (ValueError, OSError) as exc:
        stdout.write("Rules failed: %s\n" % terminal.safe(exc))
        return 1
    listing = rule_listing(ruleset)
    rows = [(terminal.safe(entry["rule"]), entry["level"],
             terminal.safe(entry["status"] + (": " + entry["reason"] if entry["reason"] else "")),
             entry["origin"], terminal.safe(entry["logsource"]), ", ".join(entry["tactics"])) for entry in listing]
    lines = _table(rows, ("Rule", "Level", "Status", "Origin", "Log source", "Tactics"))
    levels = {level: sum(1 for entry in listing if entry["level"] == level) for level in sigma.LEVELS}
    lines.append("")
    lines.append("%d rules: %s" % (len(listing), ", ".join("%d %s" % (levels[level], level)
                                                          for level in reversed(sigma.LEVELS) if levels[level])))
    tactics = {}
    for entry in listing:
        for name in entry["tactics"]:
            tactics[name] = tactics.get(name, 0) + 1
    if tactics:
        order = {hunt_summary.tactic_name(name): index for index, name in enumerate(hunt_summary.TACTICS)}
        lines.append("Tactics: %s" % ", ".join("%s %d" % (name, tactics[name])
                                               for name in sorted(tactics, key=order.get)))
    if ruleset.left_out:
        lines.append("%d rule%s left out by the filters" % (ruleset.left_out, "" if ruleset.left_out == 1 else "s"))
    stdout.write("\n".join(lines) + "\n")
    if args.json:
        _write_json(args.json, {"rules": listing, "left_out": ruleset.left_out})
    return 0


def _csv_cell(value):
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _write_csv(path, columns, rows, folder=None):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_csv_cell(cell) for cell in row])
    outfile.write_text(path, out.getvalue(), folder)


def _log_args(parser):
    parser.add_argument("logs", help="a folder (or one file) of logs")
    parser.add_argument("--source", action="append", help="NAME=PATH: read a file or folder as this source")
    parser.add_argument("--from", dest="start", help="only events at or after this time (ISO 8601 or a day)")
    parser.add_argument("--to", dest="end", help="only events at or before this time")
    parser.add_argument("--json", help="also write the result to this file")


def read_events(args):
    """(events in file order, files as (path, label, source), files not read) for the log arguments."""
    if not os.path.exists(args.logs):
        raise ValueError("No logs at %s" % args.logs)
    start = parse_bound(args.start) if args.start else None
    end = parse_bound(args.end) if args.end else None
    files, not_read = logsources.plan_files(args.logs, logsources.forced_sources(args.source))
    readers = [logsources.FileReader(path, label, source) for path, label, source in files]
    repeats = logsources.Repeats()

    def events():
        for reader in readers:
            for event in reader:
                key = logsources.record_key(event)
                if key is not None and repeats.repeat(reader.label, *key):
                    reader.events -= 1   # a record another file or line already gave (logsources.Repeats)
                    continue
                if (start is None or event["_time"] >= start) and (end is None or event["_time"] <= end):
                    yield event
    return events(), readers, not_read


def _kind(event):
    """What happened, in a word or two, per source."""
    source = event["_source"]
    if source == "supabase-auth":
        return event.get("action") or event.get("path") or "-"
    if source == "supabase-auth-audit":
        return event.get("action") or "-"
    if source == "supabase-api":
        return " ".join(str(part) for part in (event.get("method"), event.get("table") or event.get("rpc")
                                               or event.get("path")) if part) or "-"
    if source == "supabase-postgres":
        code = event.get("sql_state_code")
        if code and code != "00000":
            return " ".join(str(part) for part in (event.get("error_severity"), code) if part)
        return event.get("audit_command") or event.get("command_tag") or event.get("error_severity") or "-"
    if source == "supabase-pooler":
        return event.get("severity") or "-"
    if source == "supabase-storage":
        return " ".join(str(part) for part in (event.get("method"), event.get("access")) if part) or "-"
    if source == "supabase-functions":
        if event.get("log_type") == "request":
            status = event.get("status")
            return " ".join(part for part in (event.get("method"), "%dxx" % (status // 100) if isinstance(
                status, int) else None) if part) or "-"
        return event.get("event_type") or event.get("level") or "-"
    if source in ("webserver", "vercel-requests"):
        status = event.get("sc-status")
        band = "%dxx" % (status // 100) if isinstance(status, int) else "status ?"
        return " ".join(part for part in (event.get("cs-method"), band) if part)
    if source in ("stripe-events", "stripe-activity", "vercel-activity"):
        return event.get("type") or "-"
    if source == "github-events":
        return event.get("type") or event.get("record") or "-"
    value = event.get("event") or event.get("type")
    return str(value) if value is not None else "-"


def _sources_of(rule, seen=None):
    """The log sources a rule reads: its own, or for a correlation those of the rules it uses."""
    seen = set() if seen is None else seen
    if id(rule) in seen:
        return set()
    seen.add(id(rule))
    if rule.kind == "detection":
        return set(rule.sources)
    found = set()
    for used in rule.uses:
        found |= _sources_of(used, seen)
    return found


def _fields_read(ruleset):
    """{source: the fields the loaded rules read from it}: what detections test, and what
    correlations group and count by."""
    out = {}
    for rule in ruleset.ready():
        if rule.kind == "detection":
            fields = set(rule.needs)
        else:
            spec = rule.spec or {}
            fields = set(spec.get("group_by") or []) | ({spec["field"]} if spec.get("field") else set())
        for source in _sources_of(rule):
            out.setdefault(source, set()).update(fields)
    return out


def metrics(events, readers, ruleset):
    """Counts per source: events, the first and last, per kind and per day, and field coverage."""
    per = {}
    for event in events:
        name = event["_source"]
        entry = per.setdefault(name, {"events": 0, "first": event["_time"], "last": event["_time"],
                                      "kinds": {}, "days": {}, "fields": {}})
        entry["events"] += 1
        entry["first"] = min(entry["first"], event["_time"])
        entry["last"] = max(entry["last"], event["_time"])
        kind = _kind(event)
        entry["kinds"][kind] = entry["kinds"].get(kind, 0) + 1
        day = time.strftime("%Y-%m-%d", time.gmtime(event["_time"]))
        entry["days"][day] = entry["days"].get(day, 0) + 1
        source = logsources.get(name)
        for field in source.seen({k: v for k, v in event.items() if not k.startswith("_")}):
            entry["fields"][field] = entry["fields"].get(field, 0) + 1
    wanted = _fields_read(ruleset)
    out = []
    for name, source in logsources.SOURCES.items():
        mine = [reader for reader in readers if reader.source.name == name]
        if not mine:
            continue
        entry = per.get(name, {"events": 0, "first": None, "last": None, "kinds": {}, "days": {}, "fields": {}})
        known = set(source.fields) if source.fields is not None else set(entry["fields"])
        fields = sorted(known | wanted.get(name, set()))
        coverage = [{"field": field, "events": entry["fields"].get(field, 0),
                     "percent": round(100.0 * entry["fields"].get(field, 0) / entry["events"], 1)
                     if entry["events"] else 0.0,
                     "rules_read_it": field in wanted.get(name, set())} for field in fields]
        out.append({
            "source": name, "label": source.label, "events": entry["events"],
            "first": iso(entry["first"]) if entry["first"] is not None else None,
            "last": iso(entry["last"]) if entry["last"] is not None else None,
            "files": [{"path": reader.label, "events": reader.events, "unreadable": reader.skipped}
                      for reader in mine],
            "kinds": [{"kind": redact.redact_text(kind), "events": count}
                      for kind, count in sorted(entry["kinds"].items(), key=lambda item: (-item[1], item[0]))],
            "days": [{"day": day, "events": entry["days"][day]} for day in sorted(entry["days"])],
            "coverage": coverage,
            "never_seen": [item["field"] for item in coverage if item["rules_read_it"] and not item["events"]],
        })
    return out


KINDS_SHOWN = 12


def metrics_command(argv, stdout):
    parser = argparse.ArgumentParser(prog="hunt.py metrics", description="Count what the logs hold.")
    _log_args(parser)
    parser.add_argument("--config", help="hunt.config.json, for the rules whose fields are counted")
    parser.add_argument("--rules", help="a folder of your own Sigma rules, whose fields are counted too")
    args = parser.parse_args(argv)
    try:
        events, readers, not_read = read_events(args)
        ruleset = hunt_rules.load_rules(specs=speclib.load_all(paths.CHECKS_DIR),
                                        config=hunt_rules.load_config(args.config), user_dir=args.rules)
        found = metrics(events, readers, ruleset)
    except (ValueError, OSError) as exc:
        stdout.write("Metrics failed: %s\n" % terminal.safe(exc))
        return 1
    lines = []
    for entry in found:
        lines.append("%s: %s events%s" % (entry["label"], "{:,}".format(entry["events"]),
                                         ", %s to %s UTC" % (entry["first"][:16].replace("T", " "),
                                                             entry["last"][:16].replace("T", " "))
                                         if entry["first"] else ""))
        for item in entry["files"]:
            lines.append("  file   %s: %s events%s" % (terminal.safe(item["path"]), "{:,}".format(item["events"]),
                                                     ", %d unreadable" % item["unreadable"] if item["unreadable"]
                                                     else ""))
        for item in entry["kinds"][:KINDS_SHOWN]:
            lines.append("  kind   %-40s %s" % (terminal.safe(item["kind"])[:40], "{:,}".format(item["events"])))
        if len(entry["kinds"]) > KINDS_SHOWN:
            lines.append("  kind   ... %d more" % (len(entry["kinds"]) - KINDS_SHOWN))
        for item in entry["days"]:
            lines.append("  day    %s  %s" % (item["day"], "{:,}".format(item["events"])))
        read_by_rules = [item for item in entry["coverage"] if item["rules_read_it"]]
        for item in read_by_rules:
            lines.append("  field  %-28s %5.1f%%" % (item["field"], item["percent"]))
        if entry["never_seen"]:
            lines.append("  Rules read these fields, which no event carried: %s" % ", ".join(entry["never_seen"]))
        lines.append("")
    for item in not_read:
        lines.append("Not read: %s: %s" % (item["path"], item["reason"]))
    stdout.write("\n".join(lines).rstrip("\n") + "\n")
    if args.json:
        _write_json(args.json, {"sources": found, "files_not_read": not_read})
    return 0


SIGN_IN_GRANTS = ("password", "pkce", "id_token")


SAME_SIGN_IN = 2.0     # seconds: a request and its audit entry are one sign-in


def sign_in(event):
    """('worked' or 'refused', 'request' or 'audit'), or None. A request is a token request
    with a sign-in grant (not a refresh), or with no grant when the record names a login;
    an audit entry is a login event with no request path."""
    if event["_source"] != "supabase-auth":
        return None
    status = event.get("status")
    login = event.get("action") == "login"
    if event.get("path") == "/token" and (event.get("grant_type") in SIGN_IN_GRANTS
                                          or (login and not event.get("grant_type"))):
        if isinstance(status, int) and 200 <= status < 300:
            return "worked", "request"
        if isinstance(status, int) and status >= 400:
            return "refused", "request"
        if status is None and login:
            return "worked", "request"
        return None
    if login and event.get("path") in (None, "") and (not isinstance(status, int) or status < 300):
        return "worked", "audit"
    return None


def _account(event):
    return event.get("actor_username") or event.get("actor_id")


def logins(events):
    """(per account, per address): sign-ins that worked and were refused, addresses and accounts.

    Supabase can log a sign-in twice: the token request, and an audit entry. An audit entry
    within SAME_SIGN_IN seconds of a request that worked, from the same address (and the same
    account, when both name one), is that sign-in again, so it adds only the account a
    request did not name."""
    found = sorted(((event["_time"], event, sign_in(event)) for event in events), key=lambda item: item[0])
    found = [(when, event, outcome) for when, event, outcome in found if outcome is not None]
    requests = {}
    for when, event, (outcome, kind) in found:
        if kind == "request" and outcome == "worked" and event.get("client_ip"):
            requests.setdefault(event["client_ip"], []).append((when, _account(event)))
    accounts, addresses = {}, {}
    for when, event, (outcome, kind) in found:
        account = _account(event)
        address = event.get("client_ip")
        count_address = True
        if kind == "audit" and address:
            twins = [named for at, named in requests.get(address, []) if abs(at - when) <= SAME_SIGN_IN
                     and (named is None or account is None or named == account)]
            if twins:
                count_address = False
                if any(named == account for named in twins):
                    continue
        stamp = iso(when)
        if outcome == "worked" and account:
            entry = accounts.setdefault(account, {"account": account, "worked": 0, "addresses": set(),
                                                  "first": stamp, "last": stamp})
            entry["worked"] += 1
            if address:
                entry["addresses"].add(address)
            entry["first"], entry["last"] = min(entry["first"], stamp), max(entry["last"], stamp)
        if address:
            entry = addresses.setdefault(address, {"address": address, "worked": 0, "refused": 0,
                                                   "accounts": set(), "first": stamp, "last": stamp})
            if count_address:
                entry[outcome] += 1
            if outcome == "worked" and account:
                entry["accounts"].add(account)
            entry["first"], entry["last"] = min(entry["first"], stamp), max(entry["last"], stamp)
    by_account = sorted(({**entry, "addresses": sorted(entry["addresses"])} for entry in accounts.values()),
                        key=lambda e: (-e["worked"], e["account"]))
    by_address = sorted(({**entry, "accounts": sorted(entry["accounts"])} for entry in addresses.values()),
                        key=lambda e: (-e["refused"], -e["worked"], e["address"]))
    return by_account, by_address


def logins_command(argv, stdout):
    parser = argparse.ArgumentParser(prog="hunt.py logins", description="Supabase sign-ins per account and address.")
    _log_args(parser)
    parser.add_argument("--out", help="write logins-by-account.csv and logins-by-address.csv here")
    args = parser.parse_args(argv)
    try:
        events, _readers, _not_read = read_events(args)
        by_account, by_address = logins(events)
    except (ValueError, OSError) as exc:
        stdout.write("Logins failed: %s\n" % terminal.safe(exc))
        return 1
    if not by_account and not by_address:
        stdout.write("No Supabase sign-ins in these logs.\n")
    else:
        lines = ["Sign-ins by account (only sign-ins that worked name the account)"]
        lines += _table([(terminal.safe(e["account"]), e["worked"], len(e["addresses"]), e["first"][:19].replace("T", " "),
                          e["last"][:19].replace("T", " ")) for e in by_account],
                        ("Account", "Worked", "Addresses", "First (UTC)", "Last (UTC)"))
        lines += ["", "Sign-ins by address"]
        lines += _table([(terminal.safe(e["address"]), e["worked"], e["refused"], len(e["accounts"]),
                          e["first"][:19].replace("T", " "),
                          e["last"][:19].replace("T", " ")) for e in by_address],
                        ("Address", "Worked", "Refused", "Accounts", "First (UTC)", "Last (UTC)"))
        stdout.write("\n".join(lines) + "\n")
    if args.out:
        folder = _out_folder(args.out, ("logins-by-account.csv", "logins-by-address.csv"))
        _write_csv(os.path.join(folder, "logins-by-account.csv"),
                   ("account", "worked", "addresses", "first", "last"),
                   [(e["account"], e["worked"], "; ".join(e["addresses"]), e["first"], e["last"]) for e in by_account],
                   folder)
        _write_csv(os.path.join(folder, "logins-by-address.csv"),
                   ("address", "worked", "refused", "accounts", "first", "last"),
                   [(e["address"], e["worked"], e["refused"], "; ".join(e["accounts"]), e["first"], e["last"])
                    for e in by_address], folder)
    if args.json:
        _write_json(args.json, {"accounts": by_account, "addresses": by_address})
    return 0


def pivot(result, min_level="low"):
    """{kind: [{value, hits, level}]} over hits at or above min_level, most hits first."""
    from lib import terminal
    found = {kind: {} for kind in hunt_summary.ENTITY_KINDS}
    rank = {level: index for index, level in enumerate(sigma.LEVELS)}
    for hit in result.get("hits") or []:
        if not isinstance(hit, dict) or hit.get("level") not in sigma.LEVELS:
            continue
        if not terminal.at_least(hit["level"], min_level):
            continue
        for kind, values in hunt_summary.entity_values(hit).items():
            for value in values:
                entry = found[kind].setdefault(value, {"value": value, "hits": 0, "level": hit["level"]})
                entry["hits"] += 1
                if rank[hit["level"]] > rank[entry["level"]]:
                    entry["level"] = hit["level"]
    return {kind: sorted(values.values(), key=lambda e: (-e["hits"], e["value"])) for kind, values in found.items()}


PIVOT_LABELS = {"address": "Addresses", "account": "Accounts", "agent": "User agents", "host": "Hosts",
                "customer": "Stripe customers"}


def pivot_command(argv, stdout):
    parser = argparse.ArgumentParser(prog="hunt.py pivot", description="List the values to search other systems for.")
    parser.add_argument("hunt", help="a hunt.json that hunt.py wrote")
    parser.add_argument("--min-level", default="low", choices=sigma.LEVELS,
                        help="only hits at or above this level (default low)")
    parser.add_argument("--out", help="write pivot-<kind>.txt files here, one value a line")
    parser.add_argument("--json", help="also write the lists to this file")
    args = parser.parse_args(argv)
    try:
        from lib import jsonio
        result = jsonio.load(args.hunt)
    except (OSError, ValueError) as exc:
        stdout.write("Pivot failed: cannot read %s (%s)\n" % (terminal.safe(args.hunt), terminal.safe(exc)))
        return 1
    if not isinstance(result, dict) or not isinstance(result.get("hits"), list):
        stdout.write("Pivot failed: %s is not a hunt.json\n" % terminal.safe(args.hunt))
        return 1
    lists = pivot(result, args.min_level)
    lines = []
    for kind in hunt_summary.ENTITY_KINDS:
        if lists[kind]:
            lines.append("%s (%d)" % (PIVOT_LABELS[kind], len(lists[kind])))
            lines += ["  %-48s %4d  %s" % (terminal.safe(entry["value"])[:48], entry["hits"], entry["level"])
                      for entry in lists[kind]]
            lines.append("")
    stdout.write("\n".join(lines).rstrip("\n") + "\n" if lines else "No hits at %s or above.\n" % args.min_level)
    if args.out:
        names = ["pivot-%s.txt" % kind for kind in hunt_summary.ENTITY_KINDS]
        folder = _out_folder(args.out, names, "Pivot lists hold raw log values.")
        for kind, name in zip(hunt_summary.ENTITY_KINDS, names):
            outfile.write_text(os.path.join(folder, name), "".join(entry["value"] + "\n" for entry in lists[kind]),
                               folder)
    if args.json:
        _write_json(args.json, {"min_level": args.min_level, "lists": lists})
    return 0


SEARCH_LIMIT = 10000


def _field_test(text):
    """A test for NAME=VALUE: the value as a Sigma rule compares it (any case, * and ? wildcards,
    any item of a list)."""
    if "=" not in text:
        raise ValueError("--field needs NAME=VALUE, such as client_ip=203.0.113.*")
    name, value = text.split("=", 1)
    if not name:
        raise ValueError("--field needs a field name before the =")
    return sigma.compile_detection({"selection": {name: value}, "condition": "selection"}).match


def search(events, keywords=(), regex=None, fields=(), limit=SEARCH_LIMIT):
    """(matching events as rows, whether the limit stopped it)."""
    import re
    words = [word.casefold() for word in keywords]
    tests = [_field_test(text) for text in fields]
    pattern = re.compile(regex) if regex is not None else None
    rows, stopped = [], False
    for event in events:
        raw = event.get("_raw", "")
        if words and not all(word in raw.casefold() for word in words):
            continue
        if pattern is not None and pattern.search(raw[:sigma.REGEX_LIMIT]) is None:
            continue
        if tests and not all(test(event) for test in tests):
            continue
        if len(rows) >= limit:
            stopped = True
            break
        source = logsources.get(event["_source"])
        fields_ = {key: value for key, value in event.items() if not key.startswith("_")}
        rows.append({"time": iso(event["_time"]), "source": event["_source"],
                     "summary": redact.redact_text(source.summary(fields_)), "ref": event["_ref"],
                     "fields": redact.redact_deep(fields_)})
    return rows, stopped


def search_command(argv, stdout):
    parser = argparse.ArgumentParser(prog="hunt.py search", description="Find every record that holds what you ask.")
    _log_args(parser)
    parser.add_argument("--keyword", action="append", default=[], help="a word the record holds (any case); "
                                                                       "give it again for more, all must appear")
    parser.add_argument("--regex", help="a regular expression the record's text matches (in its first %s "
                                        "characters, as in rules)" % "{:,}".format(sigma.REGEX_LIMIT))
    parser.add_argument("--ignore-case", action="store_true", help="the regular expression ignores case")
    parser.add_argument("--field", action="append", default=[], help="NAME=VALUE with * and ? wildcards, any case")
    parser.add_argument("--limit", type=int, default=SEARCH_LIMIT, help="stop after this many (default 10,000)")
    parser.add_argument("--out", help="write search.csv and search.jsonl here")
    args = parser.parse_args(argv)
    if not (args.keyword or args.regex or args.field):
        stdout.write("Search needs --keyword, --regex or --field.\n")
        return 1
    if args.limit < 1:
        stdout.write("Search needs a --limit of 1 or more.\n")
        return 1
    try:
        import re
        regex = None
        if args.regex is not None:
            regex = ("(?i)" if args.ignore_case else "") + args.regex
            re.compile(regex)
        events, _readers, _not_read = read_events(args)
        rows, stopped = search(events, args.keyword, regex, args.field, args.limit)
    except re.error as exc:
        stdout.write("Search failed: bad regular expression (%s)\n" % terminal.safe(exc))
        return 1
    except (ValueError, OSError) as exc:
        stdout.write("Search failed: %s\n" % terminal.safe(exc))
        return 1
    lines = ["%-20s %-16s %s  [%s]" % (row["time"][:19].replace("T", " "), row["source"],
                                       terminal.safe(row["summary"])[:100], terminal.safe(row["ref"])) for row in rows]
    lines.append("%s record%s%s" % ("{:,}".format(len(rows)), "" if len(rows) == 1 else "s",
                                    ", stopped at the limit of %s" % "{:,}".format(args.limit) if stopped else ""))
    stdout.write("\n".join(lines) + "\n")
    if args.out:
        folder = _out_folder(args.out, ("search.csv", "search.jsonl"), "Search results hold raw log values.")
        _write_csv(os.path.join(folder, "search.csv"), ("time", "source", "summary", "ref"),
                   [(row["time"], row["source"], row["summary"], row["ref"]) for row in rows], folder)
        outfile.write_text(os.path.join(folder, "search.jsonl"),
                           "".join(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n" for row in rows), folder)
    if args.json:
        _write_json(args.json, {"records": rows, "stopped_at_limit": stopped})
    return 0


def siem_name(field):
    """A field's name in the export: the hunt's own, with a hyphen as an underscore, so that a SIEM reads it
    without quoting (cs-uri-stem is cs_uri_stem). tools/siem_queries.py maps the rules' fields the same way."""
    return field.replace("-", "_")


def export(events):
    """Each event as one JSON object: its time, its source and its fields, secrets hidden as in search."""
    for event in events:
        fields = {siem_name(key): value for key, value in event.items() if not key.startswith("_")}
        row = {"@timestamp": iso(event["_time"]), "stillopen_source": event["_source"]}
        row.update(redact.redact_deep(fields))
        yield row


def export_command(argv, stdout):
    parser = argparse.ArgumentParser(prog="hunt.py export", description="Write every record in the hunt's field "
                                                                       "names, for a SIEM.")
    parser.add_argument("logs", help="a folder (or one file) of logs")
    parser.add_argument("--source", action="append", help="NAME=PATH: read a file or folder as this source")
    parser.add_argument("--from", dest="start", help="only events at or after this time (ISO 8601 or a day)")
    parser.add_argument("--to", dest="end", help="only events at or before this time")
    parser.add_argument("--out", required=True, help="write events.jsonl here")
    args = parser.parse_args(argv)
    try:
        events, _readers, not_read = read_events(args)
        folder = _out_folder(args.out, ("events.jsonl",), "Exported events hold raw log values.")
        rows = [json.dumps(row, sort_keys=True, ensure_ascii=False, default=str) for row in export(events)]
        outfile.write_text(os.path.join(folder, "events.jsonl"), "".join(row + "\n" for row in rows), folder)
    except (ValueError, OSError) as exc:
        stdout.write("Export failed: %s\n" % terminal.safe(exc))
        return 1
    stdout.write("Wrote %s event%s to %s%s\n" % ("{:,}".format(len(rows)), "" if len(rows) == 1 else "s",
                                                terminal.safe(os.path.join(folder, "events.jsonl")),
                                                "; %d file%s not read" % (len(not_read), "" if len(not_read) == 1
                                                                          else "s") if not_read else ""))
    return 0


def layer_command(argv, stdout):
    parser = argparse.ArgumentParser(prog="hunt.py layer", description="Write a hunt's hits as an ATT&CK Navigator "
                                                                       "layer.")
    parser.add_argument("hunt", help="a hunt.json that hunt.py wrote")
    parser.add_argument("--out", required=True, help="the layer file to write")
    parser.add_argument("--name", default="stillopen hunt", help="the layer's name in Navigator")
    args = parser.parse_args(argv)
    try:
        from lib import jsonio, navigator
        result = jsonio.load(args.hunt)
    except (OSError, ValueError) as exc:
        stdout.write("Layer failed: cannot read %s (%s)\n" % (terminal.safe(args.hunt), terminal.safe(exc)))
        return 1
    if not isinstance(result, dict) or not isinstance(result.get("rules"), list):
        stdout.write("Layer failed: %s is not a hunt.json\n" % terminal.safe(args.hunt))
        return 1
    data = navigator.layer(result, args.name)
    _write_json(args.out, data)
    count = len(data["techniques"])
    stdout.write("Wrote %d technique%s to %s. Open it in ATT&CK Navigator: Open Existing Layer, then Upload from "
                 "local.\n" % (count, "" if count == 1 else "s", terminal.safe(args.out)))
    return 0


def run(command, argv, stdout):
    try:
        return {"rules": rules_command, "metrics": metrics_command, "logins": logins_command, "pivot": pivot_command,
                "search": search_command, "export": export_command, "layer": layer_command}[command](argv, stdout)
    except outfile.LinkedOutput as exc:
        stdout.write("%s failed: %s\n" % (command.capitalize(), terminal.safe(exc)))
        return 1
