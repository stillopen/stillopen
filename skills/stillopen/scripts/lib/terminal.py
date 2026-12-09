"""The hunt's terminal output: the detection table, the results summary and the frequency timeline.

Colour is used only for a terminal, never when NO_COLOR is set; on Windows the
console's virtual terminal mode is switched on first. The timeline uses block
characters when the output encoding can show them and an ASCII ramp otherwise.
"""
import calendar
import os
import sys
import time

from lib import hunt_summary, sigma

RESET = "\033[0m"
COLORS = {"critical": "\033[1;37;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[32m",
          "informational": "\033[2m"}
BLOCKS = "".join(chr(0x2581 + n) for n in range(8))
ASCII = "_.-=+*#@"
RANK = {level: rank for rank, level in enumerate(sigma.LEVELS)}
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def enable_windows_vt():
    """Turn on ANSI colour handling in a Windows console. False when that is not possible."""
    try:
        import ctypes
        kernel = ctypes.windll.kernel32
        handle = kernel.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel.SetConsoleMode(handle, mode.value | 0x0004))
    except (AttributeError, OSError):
        return False


def use_color(stream, wanted=True):
    if not wanted or os.environ.get("NO_COLOR") or not hasattr(stream, "isatty") or not stream.isatty():
        return False
    if sys.platform == "win32":
        return enable_windows_vt()
    return True


def can_show(text, encoding):
    try:
        text.encode(encoding or "ascii")
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def paint(text, level, color):
    return COLORS[level] + text + RESET if color else text


def at_least(level, floor):
    return RANK.get(level, 0) >= RANK[floor]


def _clock(iso_time):
    return iso_time[:19].replace("T", " ")


def _epoch(iso_time):
    return calendar.timegm(time.strptime(iso_time[:19], "%Y-%m-%dT%H:%M:%S"))


def _day_label(epoch):
    stamp = time.gmtime(epoch)
    return "%d %s" % (stamp.tm_mday, MONTHS[stamp.tm_mon - 1])


_UNSAFE = set(range(0, 32)) | set(range(127, 160)) | {0x2028, 0x2029} | set(range(0x202A, 0x202F)) | \
    set(range(0x2066, 0x206A))


def safe(text):
    """Text from logs or rules as it may reach a terminal: control characters (escape
    sequences among them) and direction overrides become '?', so a log line cannot move the
    cursor, retitle the window or reorder what is shown."""
    text = str(text)
    if not any(ord(char) in _UNSAFE for char in text):
        return text
    return "".join("?" if ord(char) in _UNSAFE else char for char in text)


def _clip(text, width):
    text = safe(text)
    return text if len(text) <= width else text[:width - 3] + "..."


def frequency(hits, first, last, ramp):
    """A one-line timeline of hits per day, or per hour when the span is two days or less."""
    if first is None or last is None:
        return ""
    hourly = last - first <= 2 * 86400
    size = 3600 if hourly else 86400
    start = int(first // size * size)
    buckets = [0] * (int((last - start) // size) + 1)
    for hit in hits:
        if hit.get("standing"):
            continue   # a setting as it stands is not a change at that time
        index = int((_epoch(hit["time"]) - start) // size)
        if 0 <= index < len(buckets):
            buckets[index] += 1
    top = max(buckets) or 1

    def mark(count):
        return " " if count == 0 else ramp[min(len(ramp) - 1, (count * len(ramp) - 1) // top)]
    if hourly:
        stamp = lambda e: "%s %02d:00" % (_day_label(e), time.gmtime(e).tm_hour)  # noqa: E731
        return "%s %s %s" % (stamp(start), "".join(mark(c) for c in buckets), stamp(start + (len(buckets) - 1) * size))
    return "  ".join("%s %s" % (_day_label(start + n * size), mark(c)) for n, c in enumerate(buckets))


def _count(number, word):
    return "%s %s%s" % ("{:,}".format(number), word, "" if number == 1 else "s")


def header(result):
    rules = [row for row in result["rules"] if row["status"] != "not_loaded"]
    origins = {}
    for row in rules:
        origins[row["origin"]] = origins.get(row["origin"], 0) + 1
    parts = ", ".join("%d %s" % (origins[o], o) for o in ("pack", "check", "user") if o in origins)
    not_run = sum(1 for row in rules if row["status"] == "not_run")
    not_loaded = sum(1 for row in result["rules"] if row["status"] == "not_loaded")
    sources = [s for s in result["sources"] if s["events"]]
    events = sum(s["events"] for s in sources)
    span = ""
    if sources:
        first = min(s["first"] for s in sources)
        last = max(s["last"] for s in sources)
        span = " - %s to %s UTC" % (_clock(first)[:16], _clock(last)[:16])
    left_out = (result.get("filters") or {}).get("left_out")
    return ["stillopen hunt",
            "Rules  %d loaded%s - %d not run - %d not loaded%s" % (
                len(rules), " (%s)" % parts if parts else "", not_run, not_loaded,
                " - %d left out by filters" % left_out if left_out else ""),
            "Logs   %s from %s%s" % (_count(events, "event"), _count(len(sources), "source"), span)]


def table(hits, min_level, color, limit):
    shown = [hit for hit in hits if at_least(hit["level"], min_level)]
    lines = ["%-20s %-13s %-9s %-16s %s" % ("Time (UTC)", "Level", "Rule", "Source", "Details")]
    changes = [hit for hit in shown if not hit.get("standing")]
    standing = [hit for hit in shown if hit.get("standing")]
    for group in (changes, standing):
        if group is standing and standing:
            lines.append("Standing settings, reported on every run (the time is the last change):")
        for hit in group[:limit]:
            level = "%-13s" % hit["level"]
            lines.append("%-20s %s %-9s %-16s %s" % (_clock(hit["time"]), paint(level, hit["level"], color),
                                                     safe(hit["rule"]), _clip(hit["source"], 16),
                                                     _clip(hit["summary"], 100)))
        if len(group) > limit:
            lines.append("... %d more in timeline.csv" % (len(group) - limit))
    if not shown:
        lines.append("No hits at %s or above." % min_level)
    return lines


TERMINAL_ENTITIES = 5
ENTITY_LABELS = (("address", "Addresses"), ("account", "Accounts"), ("agent", "User agents"), ("host", "Hosts"),
                 ("customer", "Customers"))


def _row(label, text):
    return "  %-16s%s" % (label, text)


def details(result, color):
    """The summary's blocks after the counts: what was read, how fast, how much of it a hit
    rests on, hits and rules per level, the top rules, the busiest days, the top entities and
    the ATT&CK tactics. Empty for a hunt.json written before these existed."""
    summary_ = result["summary"]
    if "levels" not in summary_:
        return []
    lines = []
    read = summary_["read"]
    sources = [s for s in read["sources"] if s["events"]]
    if sources:
        lines.append(_row("Read", "%s from %s, %s to %s UTC" % (
            _count(summary_["events"], "event"), _count(len(sources), "source"), _clock(read["first"])[:16],
            _clock(read["last"])[:16])))
    timing = result.get("run", {}).get("timing")
    if timing:
        lines.append(_row("Speed", "%.1f s, %s events a second, %s" % (
            timing["seconds"], "{:,}".format(timing["events_per_second"]), _count(timing["workers"], "worker"))))
    reduction = summary_["reduction"]
    if reduction["events"]:
        lines.append(_row("Behind a hit", "%s of %s (%.2f%%)" % (
            "{:,}".format(reduction["events_with_hits"]), _count(reduction["events"], "event"), reduction["percent"])))
    hit_levels = [entry for entry in summary_["levels"] if entry["hits"]]
    if hit_levels:
        lines.append(_row("By level", "; ".join(
            "%s %s, %s" % (paint(entry["level"], entry["level"], color), _count(entry["hits"], "hit"),
                           _count(entry["rules"], "rule")) for entry in hit_levels)))
    first = True
    for entry in hit_levels:
        top = summary_["top_rules"].get(entry["level"], [])
        text = "%s: %s" % (paint(entry["level"], entry["level"], color), "; ".join(
            "%s %s (%d)" % (safe(rule["rule"]), _clip(rule["title"], 48), rule["hits"]) for rule in top))
        lines.append(_row("Top rules" if first else "", text))
        first = False
    days = summary_["busiest_days"]
    if days:
        lines.append(_row("Busiest days", "; ".join(
            "%s %s (%d)" % (paint(level, level, color), days[level]["day"], days[level]["hits"])
            for level in [entry["level"] for entry in hit_levels] if level in days)))
    for kind, label in ENTITY_LABELS:
        top = summary_["entities"].get(kind, [])[:TERMINAL_ENTITIES]
        if top:
            lines.append(_row(label, "; ".join("%s (%s, %s)" % (_clip(item["value"], 40), _count(item["hits"], "hit"),
                                                               paint(item["level"], item["level"], color))
                                               for item in top)))
    tactics = summary_["attack"]["tactics"]
    if tactics:
        lines.append(_row("Tactics", "; ".join("%s %s" % (safe(item["name"]), _count(item["hits"], "hit"))
                                              for item in tactics)))
    return lines


def summary(result, color, encoding):
    by_level = result["summary"]["by_level"]
    counts = "   ".join(paint("%s %d" % (level, by_level.get(level, 0)), level, color and by_level.get(level))
                        for level in reversed(sigma.LEVELS))
    lines = ["Results summary", "  " + counts]
    sources = [s for s in result["sources"] if s["events"]]
    if sources and result["hits"]:
        ramp = BLOCKS if can_show(BLOCKS, encoding) else ASCII
        # A standing setting is listed under "Standing settings", not charted: its time is its last change, months
        # back, and the chart's days come from the changes (hunt_summary.chart_bounds).
        times = [_epoch(value) for value in hunt_summary.chart_bounds(sources)]
        times += [_epoch(hit["time"]) for hit in result["hits"] if not hit.get("standing")]
        first, last = min(times), max(times)
        lines.append("  %-16s%s" % ("Hits per day" if last - first > 2 * 86400 else "Hits per hour",
                                    frequency(result["hits"], first, last, ramp)))
    lines += details(result, color)
    groups = (("Not run", "not_run"), ("Not loaded", "not_loaded"))
    for label, status in groups:
        for row in result["rules"]:
            if row["status"] == status:
                lines.append("  %-16s%s %s" % (label, safe(row["id"]), safe(row["reason"])))
    for row in result["rules"]:
        if row["status"] == "ran" and row["blind_fields"]:
            lines.append("  %-16s%s: %s" % ("Fields missing", safe(row["id"]), safe(row["reason"])))
    no_logs = [row for row in result["rules"] if row["status"] == "no_logs"]
    if no_logs:
        missing = sorted({reason for reason in (row["reason"][len("no logs from "):] for row in no_logs)})
        lines.append("  %-16s%s had no logs to read: %s" % ("No logs", _count(len(no_logs), "rule"),
                                                          "; ".join(missing)))
    for item in result["files_not_read"]:
        lines.append("  %-16s%s: %s" % ("Not read", safe(item["path"]), safe(item["reason"])))
    for warning in result["warnings"]:
        lines.append("  %-16s%s" % ("Warning", safe(warning)))
    return lines


def render(result, min_level="low", color=False, limit=500, encoding="utf-8", quiet=False):
    lines = header(result) + [""]
    if not quiet:
        lines += table(result["hits"], min_level, color, limit) + [""]
    lines += summary(result, color, encoding)
    return "\n".join(lines) + "\n"
