"""Flat frontmatter: `key: value` lines between `---` fences, lists written as [a, b].

List items made only of digits become integers. Everything else stays a string.
"""


def _unquote(text):
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _item(text):
    text = _unquote(text.strip())
    return int(text) if text.isdigit() else text


def _value(raw):
    raw = raw.strip()
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return [_item(part) for part in inner.split(",")]
    return _unquote(raw)


def parse(text):
    """Return (meta, body) for a document that opens with a frontmatter block."""
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines or lines[0].strip() != "---":
        raise ValueError("frontmatter must open with ---")
    meta = {}
    for index in range(1, len(lines)):
        line = lines[index]
        if line.strip() == "---":
            return meta, "\n".join(lines[index + 1:])
        if not line.strip():
            continue
        key, sep, raw = line.partition(":")
        key = key.strip()
        if not sep or not key or " " in key:
            raise ValueError("bad frontmatter line %d: %r" % (index + 1, line))
        if key in meta:
            raise ValueError("duplicate frontmatter key %r" % key)
        meta[key] = _value(raw)
    raise ValueError("frontmatter is not closed with ---")
