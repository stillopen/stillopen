"""A small reader of the parts of an X.509 certificate (DER) that P-08 judges: its validity, its subject's common
name and its issuer's organization and common name.

Python's ssl module gives these as a dict only for a certificate that verified. For one that did not (expired, or
for another host), getpeercert(binary_form=True) still gives the DER, which this reads without the module's private
functions. Times are UTCTime (two-digit years, 50 to 99 meaning 1950 to 1999) or GeneralizedTime, in UTC (RFC 5280,
4.1.2.5). Anything else is refused with ValueError, never guessed: a date that does not exist, such as 31
February, is unreadable rather than read as 3 March.
"""
import calendar
import collections
import hashlib

Certificate = collections.namedtuple("Certificate", "not_before not_after subject_cn issuer_o issuer_cn sha256")
_SEQUENCE, _SET, _OID, _UTC, _GENERALIZED, _VERSION = 0x30, 0x31, 0x06, 0x17, 0x18, 0xA0
_CN, _O = bytes((0x55, 0x04, 0x03)), bytes((0x55, 0x04, 0x0A))
_STRINGS = {0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii", 0x14: "latin-1", 0x1E: "utf-16-be", 0x1C: "utf-32-be"}


def _element(data, offset, end):
    """(tag, start of the content, end of the content) of the element at offset."""
    if offset + 2 > end:
        raise ValueError("the certificate ends early")
    tag, length = data[offset], data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4 or offset + count > end:
            raise ValueError("a length in the certificate cannot be read")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    if offset + length > end:
        raise ValueError("an element runs past the end of the certificate")
    return tag, offset, offset + length


def _children(data, start, end):
    items, offset = [], start
    while offset < end:
        tag, inner, stop = _element(data, offset, end)
        items.append((tag, inner, stop))
        offset = stop
    return items


def _time(tag, text):
    """Seconds since the epoch, UTC, for a UTCTime or GeneralizedTime value."""
    try:
        text = text.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("a validity time is not text")
    if not text.endswith("Z"):
        raise ValueError("a validity time is not in UTC")
    digits = text[:-1]
    if tag == _UTC and len(digits) == 12 and digits.isdigit():
        year = int(digits[:2])
        year += 1900 if year >= 50 else 2000
        rest = digits[2:]
    elif tag == _GENERALIZED and len(digits) == 14 and digits.isdigit():
        year, rest = int(digits[:4]), digits[4:]
    else:
        raise ValueError("a validity time is not one RFC 5280 allows")
    month, day, hour, minute, second = (int(rest[index:index + 2]) for index in range(0, 10, 2))
    if not (1 <= year and 1 <= month <= 12 and hour < 24 and minute < 60 and second < 60):
        raise ValueError("a validity time is out of range")
    if not 1 <= day <= calendar.monthrange(year, month)[1]:
        raise ValueError("a validity time names a day its month does not have")
    return calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))


def _name(data, start, end):
    """{"CN": ..., "O": ...} from a Name, the first of each."""
    found = {}
    for tag, inner, stop in _children(data, start, end):
        if tag != _SET:
            raise ValueError("a name in the certificate is not a set of attributes")
        for _seq, attr_start, attr_end in _children(data, inner, stop):
            parts = _children(data, attr_start, attr_end)
            if len(parts) != 2 or parts[0][0] != _OID:
                continue
            oid = data[parts[0][1]:parts[0][2]]
            key = "CN" if oid == _CN else "O" if oid == _O else None
            encoding = _STRINGS.get(parts[1][0])
            if key and encoding and key not in found:
                found[key] = data[parts[1][1]:parts[1][2]].decode(encoding, errors="replace")
    return found


def parse(der):
    """The Certificate in DER bytes. Raises ValueError for anything that is not one."""
    if not isinstance(der, (bytes, bytearray)) or not der:
        raise ValueError("no certificate")
    data = bytes(der)
    tag, start, end = _element(data, 0, len(data))
    if tag != _SEQUENCE or end != len(data):
        raise ValueError("not a certificate")
    tbs = _children(data, start, end)
    if not tbs or tbs[0][0] != _SEQUENCE:
        raise ValueError("the certificate has no body")
    fields = _children(data, tbs[0][1], tbs[0][2])
    if fields and fields[0][0] == _VERSION:
        fields = fields[1:]
    if len(fields) < 5:
        raise ValueError("the certificate's body is too short")
    _serial, _algorithm, issuer, validity, subject = fields[:5]
    if issuer[0] != _SEQUENCE or validity[0] != _SEQUENCE or subject[0] != _SEQUENCE:
        raise ValueError("the certificate's body is not in the order X.509 sets")
    times = _children(data, validity[1], validity[2])
    if len(times) != 2:
        raise ValueError("the certificate's validity does not hold two times")
    not_before, not_after = (_time(tag, data[inner:stop]) for tag, inner, stop in times)
    issued_by, issued_to = _name(data, issuer[1], issuer[2]), _name(data, subject[1], subject[2])
    return Certificate(not_before, not_after, issued_to.get("CN"), issued_by.get("O"), issued_by.get("CN"),
                       hashlib.sha256(data).hexdigest())
