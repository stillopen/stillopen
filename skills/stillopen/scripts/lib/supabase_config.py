"""The few settings the checks read from the Supabase CLI's project config.

The CLI reads supabase/config.json, else supabase/config.jsonc (what CLI v3 writes), else
supabase/config.toml (CLI v2), and so does this. For TOML it reads the part those settings
use: `[section]` headers and `key = true`, `key = false` or `key = 1000` lines, with comments after `#`.
For JSON and JSONC (comments and trailing commas allowed) it reads the nested keys.

flag() gives True, False or None (no file, no such key, or not a plain boolean), so a check
falls back to the provider snapshot or says it could not decide. The file describes the
project's local stack and what `supabase config push` sends; the hosted project can differ,
so the provider snapshot wins where a check has both. The shallowest such file in the
project counts (the root app's before apps/admin/supabase/); `[remotes.<branch>]` overrides
are not read.
"""
import json
import re

NAMES = ("supabase/config.json", "supabase/config.jsonc", "supabase/config.toml")
_SECTION = re.compile(r"^\s*\[\s*([A-Za-z0-9_.\-]+)\s*\]\s*(?:#.*)?$")
_FLAG = re.compile(r"^\s*([A-Za-z0-9_\-]+)\s*=\s*(true|false)\s*(?:#.*)?$")
_NUMBER = re.compile(r"^\s*([A-Za-z0-9_\-]+)\s*=\s*(\d[\d_]*)\s*(?:#.*)?$")
_TRAILING_COMMA = re.compile(r",(\s*[}\]])")


def path(ctx):
    """The config file the CLI would read, or None."""
    for name in NAMES:
        found = sorted((rel for rel in ctx.files if rel == name or rel.endswith("/" + name)),
                       key=lambda rel: (rel.count("/"), rel))       # the shallowest: the root app before apps/admin
        if found:
            return found[0]
    return None


def flag(ctx, *keys):
    """(value, (file, line)) of the setting at keys, such as ("auth", "enable_anonymous_sign_ins") or
    ("auth", "email", "enable_confirmations"), or (None, None)."""
    return _read(ctx, keys, _FLAG, bool)


def number(ctx, *keys):
    """(value, (file, line)) of a whole number, such as ("api", "max_rows"), or (None, None)."""
    return _read(ctx, keys, _NUMBER, int)


def _read(ctx, keys, pattern, kind):
    rel = path(ctx)
    if rel is None:
        return None, None
    text = ctx.read(rel)
    if rel.endswith(".toml"):
        return _toml(text, rel, ".".join(keys[:-1]), keys[-1], pattern)
    try:
        value = json.loads(_TRAILING_COMMA.sub(r"\1", strip_comments(text)))
    except ValueError:
        return None, None
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    if type(value) is not kind:
        return None, None
    needle = '"%s"' % keys[-1]
    line = next((number for number, row in enumerate(strip_comments(text).splitlines(), 1) if needle in row), 1)
    return value, (rel, line)


def _toml(text, rel, section, key, pattern):
    current = None
    for number, line in enumerate(text.splitlines(), 1):
        header = _SECTION.match(line)
        if header:
            current = header.group(1)
            continue
        setting = pattern.match(line)
        if setting and current == section and setting.group(1) == key:
            value = setting.group(2)
            return (value == "true" if pattern is _FLAG else int(value.replace("_", ""))), (rel, number)
    return None, None


def strip_comments(text):
    """JSONC without its // and /* */ comments; strings are kept as they are, and so are line breaks."""
    out, i, quote = [], 0, False
    while i < len(text):
        char = text[i]
        if quote:
            out.append(char)
            if char == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 1
            elif char == '"':
                quote = False
        elif char == '"':
            quote = True
            out.append(char)
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            out.append("\n" * text.count("\n", i, len(text) if end < 0 else end))
            i = len(text) if end < 0 else end + 2
            continue
        else:
            out.append(char)
        i += 1
    return "".join(out)
