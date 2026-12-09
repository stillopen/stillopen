"""The YAML subset that Sigma rules use, with no third-party parser.

Supported: block mappings and sequences, `- key: value` items, plain, single- and
double-quoted scalars, plain scalars folded over several lines, `|` and `>` block
scalars, simple flow sequences of scalars, comments and multi-document files.
Scalars resolve the way PyYAML resolves them for these rules: null, YAML 1.1
booleans, integers, floats, and text for everything else.

Refused with the line number: anchors, aliases, tags, flow mappings, nested flow
sequences, tabs in indentation, duplicate keys, and a plain value holding ": ".
"""
import re


class YamlError(ValueError):
    def __init__(self, message, line):
        super().__init__("line %d: %s" % (line, message))
        self.line = line


_DOC_START = re.compile(r"^---\s*(?:#.*)?$")
_DOC_END = re.compile(r"^\.\.\.\s*(?:#.*)?$")
_NULLS = ("", "~", "null", "Null", "NULL")
_TRUE = ("true", "True", "TRUE", "yes", "Yes", "YES", "on", "On", "ON")
_FALSE = ("false", "False", "FALSE", "no", "No", "NO", "off", "Off", "OFF")
_INT = re.compile(r"^[-+]?(?:0|[1-9][0-9]*)$")
_FLOAT = re.compile(r"^[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][-+][0-9]+)?$")
_ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r",
            "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\"}
_HEX = {"x": 2, "u": 4, "U": 8}


def load_all(text):
    """Every document in the text, skipping empty ones."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    docs, start = [], 0
    for index, line in enumerate(lines + ["---"]):
        if _DOC_START.match(line) or _DOC_END.match(line):
            parser = _Parser(lines[start:index], start)
            if parser.has_content():
                docs.append(parser.parse())
            start = index + 1
    return docs


def load(text):
    """Exactly one document."""
    docs = load_all(text)
    if len(docs) != 1:
        raise YamlError("expected one document, found %d" % len(docs), 1)
    return docs[0]


def strip_comment(text):
    """Cut a `#` comment that starts the text or follows a space, outside quotes."""
    quote = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 1
            elif char == quote:
                if quote == "'" and text[index + 1:index + 2] == "'":
                    index += 1
                else:
                    quote = None
        elif char in "'\"" and (index == 0 or text[index - 1] in " [,:-"):
            quote = char
        elif char == "#" and (index == 0 or text[index - 1] in " \t"):
            return text[:index].rstrip()
        index += 1
    return text.rstrip()


def resolve(text):
    """Type a plain scalar."""
    if text in _NULLS:
        return None
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    if _INT.match(text):
        return int(text)
    if _FLOAT.match(text):
        return float(text)
    return text


def _unquote(text, line):
    """Parse a quoted scalar at the start of text; return (value, rest)."""
    quote = text[0]
    out = []
    index = 1
    while index < len(text):
        char = text[index]
        if quote == "'" and char == "'":
            if text[index + 1:index + 2] == "'":
                out.append("'")
                index += 2
                continue
            return "".join(out), text[index + 1:]
        if quote == '"' and char == '"':
            return "".join(out), text[index + 1:]
        if quote == '"' and char == "\\":
            code = text[index + 1:index + 2]
            if code in _ESCAPES:
                out.append(_ESCAPES[code])
                index += 2
                continue
            if code in _HEX:
                digits = text[index + 2:index + 2 + _HEX[code]]
                if len(digits) != _HEX[code] or not re.match(r"^[0-9A-Fa-f]+$", digits):
                    raise YamlError("bad escape \\%s" % code, line)
                if int(digits, 16) > 0x10FFFF:
                    raise YamlError("escape \\%s%s is out of range" % (code, digits), line)
                out.append(chr(int(digits, 16)))
                index += 2 + _HEX[code]
                continue
            raise YamlError("unknown escape \\%s" % code, line)
        out.append(char)
        index += 1
    raise YamlError("quoted text must end on the same line", line)


def _key(content, line):
    """Split `key: rest`; return (key, rest) or None when the content is not a mapping entry."""
    if content[:1] in "'\"":
        key, rest = _unquote(content, line)
        if rest[:1] != ":" or rest[1:2] not in ("", " "):
            return None
        return key, rest[1:]
    match = re.search(r":(?: |$)", content)
    if not match:
        return None
    key = content[:match.start()].rstrip()
    if not key or key.startswith(("- ", "[", "{")) or key == "-":
        return None
    return key, content[match.end():]


class _Parser:
    def __init__(self, lines, offset):
        self.raw = lines
        self.offset = offset
        self.pos = 0
        self.override = {}

    def has_content(self):
        return any(strip_comment(line).strip() for line in self.raw)

    def _line_no(self, index):
        return self.offset + index + 1

    def _significant(self, index):
        """(indent, content) of a line, or None when it is blank or only a comment."""
        if index in self.override:
            return self.override[index]
        raw = self.raw[index]
        body = raw.lstrip(" ")
        indent = len(raw) - len(body)
        if not body.strip() or body.lstrip().startswith("#"):
            return None
        if body.startswith("\t"):
            raise YamlError("tabs are not allowed for indentation", self._line_no(index))
        content = strip_comment(body)
        if not content.strip():
            return None
        return indent, content

    def _peek(self):
        while self.pos < len(self.raw):
            found = self._significant(self.pos)
            if found is not None:
                return found[0], found[1], self.pos
            self.pos += 1
        return None

    def parse(self):
        first = self._peek()
        value = self._block(first[0])
        rest = self._peek()
        if rest is not None:
            raise YamlError("unexpected indentation", self._line_no(rest[2]))
        return value

    def _block(self, indent):
        _indent, content, _index = self._peek()
        if content == "-" or content.startswith("- "):
            return self._seq(indent)
        return self._map(indent)

    def _map(self, indent):
        result = {}
        while True:
            nxt = self._peek()
            if nxt is None or nxt[0] < indent:
                return result
            at, content, index = nxt
            line = self._line_no(index)
            if at > indent:
                raise YamlError("unexpected indentation", line)
            if content == "-" or content.startswith("- "):
                raise YamlError("a list item where a key was expected", line)
            split = _key(content, line)
            if split is None:
                raise YamlError("expected `key: value`", line)
            key, rest = split
            if key in result:
                raise YamlError("duplicate key %s" % key, line)
            self.override.pop(index, None)
            self.pos = index + 1
            result[key] = self._value(rest, indent, line, in_map=True)

    def _seq(self, indent):
        items = []
        while True:
            nxt = self._peek()
            if nxt is None or nxt[0] < indent:
                return items
            at, content, index = nxt
            line = self._line_no(index)
            if at > indent:
                raise YamlError("unexpected indentation", line)
            if not (content == "-" or content.startswith("- ")):
                if items or at == indent:
                    return items
                raise YamlError("expected a list item", line)
            rest = content[1:]
            body = rest.lstrip(" ")
            if not body:
                self.override.pop(index, None)
                self.pos = index + 1
                after = self._peek()
                if after is not None and after[0] > indent:
                    items.append(self._block(after[0]))
                else:
                    items.append(None)
                continue
            column = at + 1 + len(rest) - len(body)
            if body == "-" or body.startswith("- ") or (body[:1] not in "[|>" and _key(body, line) is not None):
                self.override[index] = (column, body)
                self.pos = index
                items.append(self._block(column))
                continue
            self.override.pop(index, None)
            self.pos = index + 1
            items.append(self._value(body, indent, line, in_map=False))

    def _value(self, rest, indent, line, in_map):
        text = rest.strip()
        if not text:
            nxt = self._peek()
            if nxt is None:
                return None
            if nxt[0] > indent:
                return self._block(nxt[0])
            if in_map and nxt[0] == indent and (nxt[1] == "-" or nxt[1].startswith("- ")):
                return self._seq(indent)
            return None
        head = text[0]
        if head == "&":
            raise YamlError("anchors are not supported", line)
        if head == "*":
            raise YamlError("aliases are not supported; quote values that start with *", line)
        if head == "!":
            raise YamlError("tags are not supported", line)
        if head == "{":
            raise YamlError("flow mappings are not supported", line)
        if head in "|>":
            return self._block_scalar(text, indent, line)
        if head == "[":
            return self._flow(text, line)
        if head in "'\"":
            value, after = _unquote(text, line)
            if after.strip():
                raise YamlError("unexpected text after a quoted value", line)
            return value
        parts = [text]
        while self.pos < len(self.raw):
            found = self._significant(self.pos)
            if found is None or found[0] <= indent:
                break
            if self.raw[self.pos].strip().startswith("#"):
                break
            parts.append(found[1].strip())
            self.pos += 1
        joined = " ".join(parts)
        if re.search(r": |:$", joined):
            raise YamlError("a plain value holds ': '; quote it", line)
        if " #" in joined:
            raise YamlError("unexpected comment inside a value", line)
        return resolve(joined)

    def _flow(self, text, line):
        if not text.endswith("]"):
            raise YamlError("a flow list must end on the same line", line)
        inner = text[1:-1].strip()
        items = []
        while inner:
            if inner[0] in "[{":
                raise YamlError("nested flow collections are not supported", line)
            if inner[0] in "'\"":
                value, inner = _unquote(inner, line)
                inner = inner.strip()
                if inner and not inner.startswith(","):
                    raise YamlError("expected , in a flow list", line)
            else:
                cut = inner.find(",")
                piece = inner if cut < 0 else inner[:cut]
                inner = "" if cut < 0 else inner[cut:]
                if ": " in piece:
                    raise YamlError("flow mappings are not supported", line)
                value = resolve(piece.strip())
            items.append(value)
            inner = inner[1:].strip() if inner.startswith(",") else inner
        return items

    def _block_scalar(self, header, indent, line):
        match = re.match(r"^([|>])([-+]?)([1-9]?)([-+]?)$", header)
        if not match:
            raise YamlError("bad block scalar header %s" % header, line)
        style = match.group(1)
        chomp = match.group(2) or match.group(4)
        explicit = int(match.group(3)) if match.group(3) else None
        lines = []
        while self.pos < len(self.raw):
            raw = self.raw[self.pos]
            if raw.strip():
                lead = len(raw) - len(raw.lstrip(" "))
                if lead <= indent:
                    break
            lines.append(raw)
            self.pos += 1
        while lines and not lines[-1].strip():
            lines.pop()
            self.pos -= 1
        trailing = 0
        while self.pos < len(self.raw) and not self.raw[self.pos].strip():
            trailing += 1
            self.pos += 1
        content_indent = explicit + indent if explicit else min(
            (len(l) - len(l.lstrip(" ")) for l in lines if l.strip()), default=indent + 1)
        body = [l[content_indent:] if l.strip() else "" for l in lines]
        if style == "|":
            text = "\n".join(body)
        else:
            text = ""
            for index, piece in enumerate(body):
                if index == 0:
                    text = piece
                elif not piece:
                    text += "\n"
                elif body[index - 1] == "":
                    text += piece
                else:
                    text += " " + piece
        if not body:
            return ""
        if chomp == "-":
            return text
        if chomp == "+":
            return text + "\n" * (1 + trailing)
        return text + "\n"
