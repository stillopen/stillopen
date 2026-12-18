"""A small reader for GitHub Actions workflow files that keeps every line number.

It reads the block YAML workflows use: mappings, sequences (including `- key: value`
items), plain and quoted scalars, and `|` and `>` block scalars. Flow collections
(`[push, pull_request]`, `{ ref: main }`) are kept as their text, and tags are read as
plain text, which is enough for the checks that use it. A flow collection or a plain or
quoted scalar may start on the line after its key (`needs:` then `[` and one item a line,
or `run:` then the command), and may go on over several lines: they are joined with
spaces, as YAML folds them.

Anchors and aliases, which GitHub Actions supports (`steps: &build` then `steps: *build`),
are followed: an alias gives the anchored Node itself, with the anchor's line numbers.
An alias to an anchor not yet defined, an alias used as a key, an anchor or alias inside
a flow collection and a merge key (`<<: *base`) are not followed. Anything it cannot
follow raises WorkflowError with the line number, so a check can say it could not read
the file instead of guessing.
"""
import re


class WorkflowError(ValueError):
    def __init__(self, message, line):
        super().__init__("line %d: %s" % (line, message))
        self.line = line


class Node:
    """kind is "map" (value: [(key, Node, line)]), "seq" (value: [Node]) or "scalar" (value: str or None).

    block is the header of a `|` or `>` block scalar ("|", ">-", "|+"), else None."""

    block = None

    def __init__(self, kind, value, line):
        self.kind, self.value, self.line = kind, value, line

    def get(self, key):
        if self.kind == "map":
            for name, node, _line in self.value:
                if name == key:
                    return node
        return None

    def key_line(self, key):
        if self.kind == "map":
            for name, _node, line in self.value:
                if name == key:
                    return line
        return None

    def text(self):
        return self.value if self.kind == "scalar" and isinstance(self.value, str) else ""

    def items(self):
        return list(self.value) if self.kind in ("map", "seq") else []


_ANCHOR = re.compile(r"^&([^\s,\[\]{}]+)(?:\s+(.*))?$")
_ALIAS = re.compile(r"^\*([^\s,\[\]{}]+)$")
_KEY = re.compile(r"""^(?:"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'|([^\s#'"\-?][^#]*?|-[^\s][^#]*?))\s*:(?:\s+(.*?)|)\s*$""")
_BLOCK = re.compile(r"^[|>](?:[+-]?[1-9]?|[1-9][+-])\s*(?:#.*)?$")


def _strip_comment(text):
    """The text before a comment that starts with ' #' outside quotes."""
    quote = None
    for k, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'" and (k == 0 or text[k - 1] in " :[{,"):
            quote = ch
        elif ch == "#" and (k == 0 or text[k - 1] in " \t"):
            return text[:k].rstrip()
    return text.rstrip()


def _flow_props(text):
    """True when a flow collection kept as text holds an anchor (&a) or an alias (*a) outside quotes and ${{ }}."""
    quote = None
    k = 0
    previous = "["
    while k < len(text):
        ch = text[k]
        if quote:
            if ch == quote:
                quote = None
        elif text.startswith("${{", k):
            close = text.find("}}", k)
            k = len(text) if close < 0 else close + 2
            previous = "}"
            continue
        elif ch in "\"'" and previous in "[{,:":
            quote = ch
        elif ch in "&*" and previous in "[{,:":
            return True
        if not ch.isspace():
            previous = ch
        k += 1
    return False


def _starts_text(content):
    """True when a line indented under a key with no value starts that value as text rather than as a block: a flow
    collection (`[` on its own line) or a plain or quoted scalar (the command of a `run:`). A `- ` item, a key, an
    anchor, alias, tag, block scalar header or complex key (`?`) is read as before."""
    if content == "-" or content.startswith("- ") or content[:1] in "&*!|>?":
        return False
    return content[:1] in "[{" or not _KEY.match(content)


def _scalar(text):
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return text[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if text in ("", "~", "null", "Null", "NULL"):
        return None
    return text


class _Reader:
    def __init__(self, text):
        self.raw = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.lines = []
        self.tabbed = set()
        for number, line in enumerate(self.raw, start=1):
            if "\t" in line[:len(line) - len(line.lstrip())]:
                self.tabbed.add(number)
            content = _strip_comment(line.strip()) if not line.strip().startswith("#") else ""
            if content in ("---", "...") and not line.startswith(" "):
                continue
            if content:
                self.lines.append([number, len(line) - len(line.lstrip()), content])
        self.i = 0
        self.anchors = {}

    def _structural(self):
        """The current line, read as structure: tabs in its indentation cannot be followed.

        Lines inside `|` and `>` blocks are text, so a tab there (a Makefile, a heredoc) is fine."""
        entry = self.lines[self.i]
        if entry[0] in self.tabbed:
            raise WorkflowError("tabs in indentation", entry[0])
        return entry

    def parse(self):
        if not self.lines:
            return Node("map", [], 1)
        node = self.block(self.lines[0][1])
        if self.i < len(self.lines):
            raise WorkflowError("unexpected indentation", self.lines[self.i][0])
        return node

    def block(self, indent):
        number, _indent, content = self._structural()
        if content == "-" or content.startswith("- "):
            return self.sequence(indent)
        return self.mapping(indent)

    def mapping(self, indent):
        start = self.lines[self.i][0]
        entries = []
        while self.i < len(self.lines) and self.lines[self.i][1] == indent:
            number, _indent, content = self._structural()
            if content == "-" or content.startswith("- "):
                break
            anchor = _ANCHOR.match(content)
            if anchor:
                content = anchor.group(2) or ""
            if content.startswith("*"):
                raise WorkflowError("an alias used as a key is not followed", number)
            match = _KEY.match(content)
            if not match:
                raise WorkflowError("expected a key", number)
            key = match.group(1) if match.group(1) is not None else (
                match.group(2).replace("''", "'") if match.group(2) is not None else match.group(3).strip())
            if key == "<<" and match.group(3) is not None:
                raise WorkflowError("merge keys (<<) are not followed", number)
            if anchor:
                self.anchors[anchor.group(1)] = Node("scalar", key, number)
            rest = match.group(4) or ""
            self.i += 1
            entries.append((key, self.value(indent, number, rest), number))
        return Node("map", entries, start)

    def alias(self, text, number, indent):
        """The Node an alias (*name) stands for; nothing may follow it, on its line or below it."""
        match = _ALIAS.match(text)
        if not match:
            raise WorkflowError("unreadable alias", number)
        if match.group(1) not in self.anchors:
            raise WorkflowError("alias *%s names no anchor defined before it" % match.group(1), number)
        if self.i < len(self.lines) and self.lines[self.i][1] > indent:
            raise WorkflowError("unexpected indentation after an alias", self.lines[self.i][0])
        return self.anchors[match.group(1)]

    def value(self, indent, number, rest):
        anchor = _ANCHOR.match(rest)
        if anchor:
            node = self.value(indent, number, anchor.group(2) or "")
            self.anchors[anchor.group(1)] = node
            return node
        if rest.startswith("&"):
            raise WorkflowError("unreadable anchor", number)
        if rest.startswith("*"):
            return self.alias(rest, number, indent)
        if rest[:1] in ("[", "{") and _flow_props(rest):
            raise WorkflowError("anchors and aliases inside a flow collection are not followed", number)
        if _BLOCK.match(rest):
            return self.block_scalar(indent, number, rest)
        if rest:
            parts = [rest]
            while self.i < len(self.lines) and self.lines[self.i][1] > indent:
                parts.append(self.lines[self.i][2])
                self.i += 1
            return Node("scalar", _scalar(" ".join(parts)), number)
        if self.i < len(self.lines):
            following = self.lines[self.i]
            if following[1] > indent and _starts_text(following[2]):
                return self.folded(indent, number)
            if following[1] > indent or (following[1] == indent and (following[2] == "-" or following[2].startswith("- "))):
                return self.block(following[1])
        return Node("scalar", None, number)

    def folded(self, indent, number):
        """A flow collection or plain or quoted scalar that starts on the line after its key (or its `-`): every
        line indented under it, joined with spaces. The Node keeps the key's line, as a value on the key's line
        does."""
        parts = []
        while self.i < len(self.lines) and self.lines[self.i][1] > indent:
            parts.append(self.lines[self.i][2])
            self.i += 1
        text = " ".join(parts)
        if text[:1] in ("[", "{") and _flow_props(text):
            raise WorkflowError("anchors and aliases inside a flow collection are not followed", number)
        return Node("scalar", _scalar(text), number)

    def block_scalar(self, indent, number, header):
        style = header[0]
        body = []
        k = number
        while k < len(self.raw):
            line = self.raw[k]
            if line.strip() and len(line) - len(line.lstrip()) <= indent:
                break
            body.append(line)
            k += 1
        while body and not body[-1].strip():
            body.pop()
        while self.i < len(self.lines) and self.lines[self.i][0] <= number + len(body):
            self.i += 1
        margin = min((len(line) - len(line.lstrip()) for line in body if line.strip()), default=0)
        lines = [line[margin:] for line in body]
        text = "\n".join(lines) if style == "|" else " ".join(line.strip() for line in lines if line.strip())
        node = Node("scalar", text, number)
        node.block = header.split("#", 1)[0].strip()
        return node

    def sequence(self, indent):
        start = self.lines[self.i][0]
        items = []
        while self.i < len(self.lines) and self.lines[self.i][1] == indent:
            entry = self._structural()
            number, _indent, content = entry
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:]
            stripped = rest.lstrip()
            anchor = _ANCHOR.match(stripped)
            after = (anchor.group(2) or "") if anchor else stripped
            if not after:
                self.i += 1
                if self.i < len(self.lines) and self.lines[self.i][1] > indent and _starts_text(self.lines[self.i][2]):
                    items.append(self.folded(indent, number))
                elif self.i < len(self.lines) and self.lines[self.i][1] > indent:
                    items.append(self.block(self.lines[self.i][1]))
                else:
                    items.append(Node("scalar", None, number))
            elif _KEY.match(after) and after[0] not in "{[*":
                # `- &a key: value` anchors the key, as YAML does; mapping() reads it.
                entry[1], entry[2] = indent + 1 + (len(rest) - len(stripped)), stripped
                items.append(self.mapping(entry[1]))
                continue
            else:
                self.i += 1
                if after.startswith("*"):
                    items.append(self.alias(after, number, indent))
                elif after.startswith("&"):
                    raise WorkflowError("unreadable anchor", number)
                elif _BLOCK.match(after):
                    items.append(self.block_scalar(indent, number, after))
                elif after[:1] in ("[", "{") and _flow_props(after):
                    raise WorkflowError("anchors and aliases inside a flow collection are not followed", number)
                else:
                    items.append(Node("scalar", _scalar(after), number))
            if anchor:
                self.anchors[anchor.group(1)] = items[-1]
        return Node("seq", items, start)


def load(text):
    """The workflow's top-level Node. Raises WorkflowError on what it cannot read."""
    return _Reader(text).parse()


def jobs(doc):
    """[(job id, job Node)] in file order."""
    found = as_map(doc.get("jobs"))
    if found is None:
        return []
    return [(key, as_map(node)) for key, node, _line in found.value if as_map(node) is not None]


def steps(job):
    found = job.get("steps") if job is not None else None
    if found is not None and found.kind == "scalar":
        found = parse_flow(found.text(), found.line)
    if found is None or found.kind != "seq":
        return []
    return [as_map(step) for step in found.value if as_map(step) is not None]


class _Flow:
    """A reader for one flow collection kept as text: `{ ref: main, with: [a, "b, c"] }`."""

    def __init__(self, text, line):
        self.text, self.k, self.line = text, 0, line

    def space(self):
        while self.k < len(self.text) and self.text[self.k] in " \t":
            self.k += 1

    def value(self, closers):
        self.space()
        if self.k >= len(self.text):
            raise WorkflowError("unfinished flow collection", self.line)
        ch = self.text[self.k]
        if ch == "{":
            return self.collection("}")
        if ch == "[":
            return self.collection("]")
        if ch in "\"'":
            end = self.k + 1
            while end < len(self.text):
                if self.text[end] == ch and not (ch == '"' and self.text[end - 1] == "\\"):
                    if ch == "'" and end + 1 < len(self.text) and self.text[end + 1] == "'":
                        end += 2
                        continue
                    break
                end += 1
            raw = self.text[self.k:end + 1]
            self.k = end + 1
            return Node("scalar", _scalar(raw), self.line)
        start = self.k
        while self.k < len(self.text):
            if self.text.startswith("${{", self.k):
                close = self.text.find("}}", self.k)
                self.k = len(self.text) if close < 0 else close + 2
                continue
            if self.text[self.k] in closers or (self.text[self.k] == ":" and "}" in closers and (
                    self.k + 1 >= len(self.text) or self.text[self.k + 1] in " ,}")):
                break
            self.k += 1
        return Node("scalar", _scalar(self.text[start:self.k]), self.line)

    def collection(self, close):
        self.k += 1
        items = []
        while True:
            self.space()
            if self.k < len(self.text) and self.text[self.k] == close:
                self.k += 1
                break
            if close == "}":
                key = self.value(",:}")
                self.space()
                if self.k < len(self.text) and self.text[self.k] == ":":
                    self.k += 1
                    value = self.value(",}")
                else:
                    value = Node("scalar", None, self.line)
                items.append((key.text(), value, self.line))
            else:
                items.append(self.value(",]"))
            self.space()
            if self.k < len(self.text) and self.text[self.k] == ",":
                self.k += 1
            elif not (self.k < len(self.text) and self.text[self.k] == close):
                raise WorkflowError("unreadable flow collection", self.line)
        return Node("map" if close == "}" else "seq", items, self.line)


def parse_flow(text, line=1):
    """A Node for a flow collection kept as text, or None when it is not one or cannot be read."""
    text = (text or "").strip()
    if not text or text[0] not in "{[":
        return None
    try:
        reader = _Flow(text, line)
        node = reader.value("")
    except WorkflowError:
        return None
    return node if reader.k >= len(text.rstrip()) else None


def as_map(node):
    """A mapping Node for a block mapping or a flow mapping kept as text (`with: { ref: x }`), else None."""
    if node is None:
        return None
    if node.kind == "map":
        return node
    if node.kind == "scalar":
        found = parse_flow(node.text(), node.line)
        return found if found is not None and found.kind == "map" else None
    return None


def env_entries(node):
    """[(name, value text, line)] of a workflow, job or step `env:` mapping."""
    env = node.get("env") if node is not None else None
    if env is None or env.kind != "map":
        return []
    return [(key, value.text(), line) for key, value, line in env.value]


def flow_items(text):
    """The items of a flow sequence kept as text: "[push, pull_request]" gives ["push", "pull_request"]."""
    text = (text or "").strip()
    if not (text.startswith("[") and text.endswith("]")):
        return [text] if text else []
    return [item.strip().strip("'\"") for item in text[1:-1].split(",") if item.strip()]


def triggers(doc):
    """{event name: its Node or None} for the workflow's `on:` key, in any of its three shapes."""
    node = doc.get("on")
    if node is None:
        node = doc.get("true")
    if node is None:
        return {}
    if node.kind == "scalar" and node.text().strip().startswith("{"):
        node = as_map(node)
        if node is None:
            return {}
    if node.kind == "scalar":
        return {name: None for name in flow_items(node.text())}
    if node.kind == "seq":
        return {item.text(): None for item in node.value if item.kind == "scalar" and item.text()}
    return {key: value for key, value, _line in node.value}


def branches(event):
    """The branch filters of a push or pull_request trigger: (branches, branches-ignore), each a list or None."""
    if event is None or event.kind != "map":
        return None, None
    found = []
    for key in ("branches", "branches-ignore"):
        value = event.get(key)
        if value is None:
            found.append(None)
        elif value.kind == "seq":
            found.append([item.text() for item in value.value if item.kind == "scalar"])
        else:
            found.append(flow_items(value.text()))
    return found[0], found[1]


_ONE_EXPRESSION = re.compile(r"\$\{\{(?:(?!\}\}).)*\}\}", re.S)


def always_true(node):
    """True when an `if:` value holds a ${{ }} expression with other text around it.

    GitHub then reads the value as a string, which is never empty, so the condition always
    passes (CodeQL's actions/if-expression-always-true): `${{ a }} == true`, `" ${{ a }}"`,
    and a `|` or `>` block, whose kept final newline is such text unless it is stripped (`|-`)."""
    text = node.text() if node is not None else ""
    if "${{" not in text:
        return False
    if node.block is not None and "-" not in node.block:
        return True
    return not _ONE_EXPRESSION.fullmatch(text)


def never_runs(node):
    """True when an `if:` value is the literal false (`if: false`, `if: ${{ false }}`), so the job or step it is on
    never runs. A block value, or anything else, may run."""
    if node is None or node.block is not None:
        return False
    text = node.text().strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    return text.lower() == "false"


def secret_names(text):
    """Names read as ${{ secrets.NAME }} in a value."""
    return re.findall(r"\$\{\{\s*secrets\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}", text or "")


def action_owner(uses):
    """The owner of a `uses:` action ("actions" for actions/checkout@v4), or None for local and docker actions."""
    if not uses or uses.startswith("docker://") or local_path(uses) is not None:
        return None
    return uses.split("/", 1)[0].lower()


def local_path(uses):
    """The project path of a local action or reusable workflow a `uses:` names, else None.

    `./path` names it in the job's workspace, so a checkout before it changes what runs. `$/path` (GitHub's
    self-repository syntax, July 2026) names it in the workflow's own repository at the commit that is running,
    whatever the job checked out. Both give the same path: "./.github/actions/build" and "$/.github/actions/build"
    give ".github/actions/build", and "./" gives "" (an action at the top of the repository)."""
    uses = (uses or "").strip()
    if not uses.startswith(("./", "$/")):
        return None
    return uses[2:].split("@", 1)[0].strip("/")


def local_action_file(files, uses):
    """The action.yml or action.yaml in files (a project's paths) that a local `uses:` runs, else None."""
    path = local_path(uses)
    if path is None:
        return None
    for name in ("action.yml", "action.yaml"):
        candidate = "%s/%s" % (path, name) if path else name
        if candidate in files:
            return candidate
    return None


_PARTS = re.compile(r"&&|\|\||[;|&()`]")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PREFIXES = frozenset(("sudo", "time", "exec", "env", "command", "nohup", "then", "do", "else", "elif", "if",
                       "while", "until", "!", "{"))


def commands(script):
    """The simple commands of a `run:` script as word lists, in order.

    Line continuations are joined and comment lines dropped; leading VAR=value assignments,
    sudo-like prefixes and shell keywords (then, do, if) are removed, so the first word is
    the program that runs. Quoting is not followed: this is for finding which programs run."""
    text = re.sub(r"\\\r?\n", " ", script or "")
    found = []
    for line in text.split("\n"):
        if line.strip().startswith("#"):
            continue
        for part in _PARTS.split(line):
            words = [word.strip("\"'") for word in part.split() if word.strip("\"'$")]
            while words and (_ASSIGNMENT.match(words[0]) or words[0] in _PREFIXES):
                words = words[1:]
            if words:
                found.append(words)
    return found


_SHA = re.compile(r"^[0-9a-f]{40}$")


def uses_ref(uses):
    """(name, ref) of a `uses:` value: "actions/checkout@v4" gives ("actions/checkout", "v4"); ref is "" without @."""
    name, _sep, ref = (uses or "").strip().partition("@")
    return name.lower(), ref.strip()


def is_sha(ref):
    return bool(_SHA.match(ref or ""))


def comment_at(text, line):
    """The comment at the end of a line of the raw file ("v7.0.0" for `uses: a/b@<sha> # v7.0.0`), or ""."""
    lines = (text or "").replace("\r\n", "\n").split("\n")
    if not 1 <= line <= len(lines):
        return ""
    raw = lines[line - 1]
    code = _strip_comment(raw.strip())
    rest = raw.strip()[len(code):].strip()
    return rest[1:].strip() if rest.startswith("#") else ""


def major_version(ref, comment=""):
    """The major version a `uses:` ref names: 4 for v4 or v4.1.2; for a commit SHA, the version in its comment.

    None when it cannot tell (a branch name, or a SHA without a version comment)."""
    if is_sha(ref):
        match = re.search(r"(?:^|[^\w.])v(\d+)(?:\.\d+)*\b", comment or "")
    else:
        match = re.match(r"^v?(\d+)(?:\.\d+)*$", ref or "")
    return int(match.group(1)) if match else None
