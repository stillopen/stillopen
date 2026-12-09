"""Dotted field lookup that works on flat keys, nested objects and one-item lists.

Log records mix shapes: `{"request.method": "GET"}`, `{"request": {"method": "GET"}}` and
`{"metadata": [{"request": [{"method": "GET"}]}]}` all hold the same field. `dig` tries the
longest flat key first, then descends; a list stands for its first item.
"""

MISSING = object()


_PARTS = {}
_SPLITS = {}
_KEPT = 10000


def dig(obj, path):
    """The value at a dotted path, or MISSING."""
    if isinstance(path, str):
        if isinstance(obj, dict):
            found = obj.get(path, MISSING)
            if found is not MISSING:
                return found
        parts = _PARTS.get(path)
        if parts is None:
            parts = tuple(path.split("."))
            if len(_PARTS) < _KEPT:
                _PARTS[path] = parts
    else:
        parts = tuple(path)
    return _dig(obj, parts)


def _splits(parts):
    """(flat key, the parts after it) for each way to read the parts, longest key first."""
    found = _SPLITS.get(parts)
    if found is None:
        found = [(".".join(parts[:cut]), parts[cut:]) for cut in range(len(parts), 0, -1)]
        if len(_SPLITS) < _KEPT:
            _SPLITS[parts] = found
    return found


def _dig(obj, parts):
    if not parts:
        return obj
    if isinstance(obj, list):
        return _dig(obj[0], parts) if obj else MISSING
    if not isinstance(obj, dict):
        return MISSING
    for key, rest in _splits(parts):
        if key in obj:
            found = _dig(obj[key], rest)
            if found is not MISSING:
                return found
    return MISSING


def first(obj, paths):
    """The first path that holds a value other than None or an empty string, or MISSING."""
    for path in paths:
        found = dig(obj, path)
        if found is not MISSING and found is not None and found != "":
            return found
    return MISSING


def leaves(obj, prefix="", depth=4):
    """Every dotted path to a non-object value, a few levels deep."""
    out = set()
    if isinstance(obj, list):
        obj = obj[0] if obj and isinstance(obj[0], dict) else None
    if not isinstance(obj, dict) or depth == 0:
        return out
    for key, value in obj.items():
        path = prefix + key
        out.add(path)
        if isinstance(value, (dict, list)):
            out |= leaves(value, path + ".", depth - 1)
    return out
