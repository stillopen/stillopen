"""Deterministic JSON reading and writing (sorted keys, LF line endings, UTF-8).

load() reads every JSON file stillopen is given (a hunt config, reasoning notes, a probe result, findings.json)
with or without a UTF-8 byte-order mark, as Windows editors and PowerShell write one. dump() never writes through a
link (lib.outfile).
"""
import json

from lib import outfile


def dumps(obj):
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def dump(obj, path, folder=None):
    """Write the JSON after outfile's checks. folder: the output folder the file belongs in (see outfile.write_bytes)."""
    outfile.write_text(path, dumps(obj), folder)


def load(path):
    with open(path, "r", encoding="utf-8-sig") as handle:
        return json.load(handle)
