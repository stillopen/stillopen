"""Log times to UTC epoch seconds and back.

Accepted: ISO 8601 (T or space, any fraction, Z, +hh:mm, +hhmm or no zone, read as
UTC), epoch seconds, milliseconds, microseconds or nanoseconds (as numbers or digit
strings, told apart by size), and access-log times such as 02/Dec/2026:08:02:11 +0200.
Times before 1970 or after 9999 are refused, so one odd record cannot stop a hunt.
"""
import calendar
import datetime
import re

_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?"
                  r"\s*(Z|[+-]\d{2}:?\d{2})?$", re.I)
_CLF = re.compile(r"^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})?$")
_MONTHS = {name: number for number, name in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), start=1)}


def _offset(text):
    if not text or text.upper() == "Z":
        return 0
    sign = -1 if text[0] == "-" else 1
    digits = text[1:].replace(":", "")
    return sign * (int(digits[:2]) * 3600 + int(digits[2:]) * 60)


_DAYS = {}
_DAYS_KEPT = 100000
_DIGITS = re.compile(r"^\d{9,19}(?:\.\d+)?$")


def _day(year, month, day):
    """Epoch seconds at midnight UTC of a real calendar day, else None; remembered, since a
    log's records share a handful of days."""
    key = (year, month, day)
    found = _DAYS.get(key, False)
    if found is False:
        try:
            datetime.date(year, month, day)
            found = calendar.timegm((year, month, day, 0, 0, 0, 0, 0, 0))
        except ValueError:
            found = None
        if len(_DAYS) < _DAYS_KEPT:
            _DAYS[key] = found
    return found


def _epoch(year, month, day, hour, minute, second):
    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        return None
    base = _day(year, month, day)
    return None if base is None else base + hour * 3600 + minute * 60 + second


def _number(value):
    value = float(value)
    size = abs(value)
    if size >= 1e17:
        return value / 1e9
    if size >= 1e14:
        return value / 1e6
    if size >= 1e11:
        return value / 1e3
    return value


LATEST = 253402300799.0  # 9999-12-31T23:59:59Z


def parse_time(value):
    """Epoch seconds as a float, or None."""
    found = _parse(value)
    return found if found is not None and 0 <= found <= LATEST else None


def _parse(value):
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return _number(value)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if _DIGITS.match(text):
        return _number(text)
    match = _ISO.match(text)
    if match:
        year, month, day, hour, minute = (int(match.group(n)) for n in range(1, 6))
        base = _epoch(year, month, day, hour, minute, int(match.group(6) or 0))
        if base is None:
            return None
        fraction = float("0." + match.group(7)[:6]) if match.group(7) else 0.0
        return base + fraction - _offset(match.group(8))
    match = _CLF.match(text)
    if match and match.group(2).lower() in _MONTHS:
        base = _epoch(int(match.group(3)), _MONTHS[match.group(2).lower()], int(match.group(1)),
                      int(match.group(4)), int(match.group(5)), int(match.group(6)))
        if base is None:
            return None
        return base - _offset(match.group(7))
    return None


def iso(seconds):
    """ISO 8601 UTC with milliseconds and a Z, the form used everywhere in hunt output."""
    epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    stamp = epoch + datetime.timedelta(milliseconds=round(seconds * 1000))
    return stamp.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_bound(text):
    """A --from or --to value: ISO 8601, or a day such as 2026-12-01 (midnight UTC)."""
    if re.match(r"^\d{4}-\d{2}-\d{2}$", text or ""):
        text += "T00:00:00Z"
    found = parse_time(text)
    if found is None:
        raise ValueError("not a time: %s" % text)
    return found
