"""Evidence traces: the ordered proof behind a finding, from entry point to impact.

A step names what happened in plain words and, where there is one, points at the
evidence: a source line, a provider setting or a live request. Steps that prove
something is missing list what was searched for, and the lines where it appears
only in a comment or a string (which does not count).
"""
import io
import tokenize

from . import jslex

KINDS = ("entry", "setting", "flaw", "missing", "request", "impact", "note")
VERDICTS = ("safe", "unsafe")


def step(kind, text, location=None, searched=(), mentions=(), verdict=None, event=None):
    if kind not in KINDS:
        raise ValueError("unknown trace step kind %r" % (kind,))
    if verdict is not None and verdict not in VERDICTS:
        raise ValueError("unknown verdict %r" % (verdict,))
    if not isinstance(text, str) or not text.strip():
        raise ValueError("a trace step needs text")
    return {
        "kind": kind,
        "text": text,
        "location": location,
        "searched": [str(item) for item in searched],
        "mentions": sorted({int(line) for line in mentions}),
        "verdict": verdict,
        "event": event,
    }


def _lines(text):
    return text.replace("\r\n", "\n").split("\n")


def python_code_text(text):
    """The source with comments and string literals blanked, keeping line numbers."""
    rows = [list(line) for line in _lines(text)]
    try:
        for token in tokenize.generate_tokens(io.StringIO("\n".join(_lines(text))).readline):
            if token.type not in (tokenize.COMMENT, tokenize.STRING):
                continue
            (start_row, start_col), (end_row, end_col) = token.start, token.end
            for row in range(start_row, end_row + 1):
                if row - 1 >= len(rows):
                    break
                cells = rows[row - 1]
                first = start_col if row == start_row else 0
                last = end_col if row == end_row else len(cells)
                for col in range(first, min(last, len(cells))):
                    cells[col] = " "
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return "\n".join("".join(cells) for cells in rows)


def js_code_text(text):
    """One line per source line holding only code tokens (no comments, no string text)."""
    rows = [[] for _ in _lines(text)]
    for token in jslex.tokenize(text):
        if token.kind in ("name", "num", "punct") and 1 <= token.line <= len(rows):
            rows[token.line - 1].append(token.value)
    return "\n".join(" ".join(parts) for parts in rows)


# A mention is a note for a reader. A line longer than this is generated, and a pattern with .* in it can take minutes.
_READABLE = 5000


def _hits(pattern, line):
    if len(line) > _READABLE:
        return False
    if isinstance(pattern, str):
        return pattern in line
    return bool(pattern.search(line))


def find_mentions(raw_text, code_text, patterns):
    """Lines where a pattern appears in the raw text but not in the code on that line."""
    raw = _lines(raw_text)
    code = _lines(code_text)
    found = []
    for index, line in enumerate(raw):
        code_line = code[index] if index < len(code) else ""
        for pattern in patterns:
            if _hits(pattern, line) and not _hits(pattern, code_line):
                found.append(index + 1)
                break
    return found
