"""The project being audited: a sorted file list, cached reads and parsed forms.

Nothing whose real path is outside the project is opened, however it is reached: a link in
the walk (to a file or a folder), a read by name, a snapshot in a folder inside the project, or
a file named on the command line inside it (guarded()). A read checks the path before it opens
the file and checks again after, that the file it opened is still the one the path leads to, so
a file swapped for a link after the walk is never read. Each is listed in `outside` (folders end
in "/"), and `not_read()` gives every file the walk left out with the reason. real_path() is the
one lookup that decides where a path really is; Windows' long-path prefixes are taken off before
paths are compared.
"""
import ast
import os
import stat

from . import finding, jslex, jsonio

SKIP_DIRS = frozenset((
    "node_modules", ".git", ".stillopen", "dist", "build", ".next", ".vercel", ".turbo",
    "__pycache__", ".venv", "venv", "env", "coverage", ".pytest_cache", ".mypy_cache", "out",
))
MAX_BYTES = 1000000
JS_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
LABELS = {"dns": "DNS"}
OUTSIDE = "its real path is outside the project"
TOO_LARGE = "it is over 1 MB"
UNREADABLE = "it could not be read"


def real_path(path):
    """Where a path really is, with every link and junction on the way resolved."""
    return os.path.realpath(path)


def _plain(path):
    """A path to compare: without a Windows long-path prefix (for a local or a network path), in the platform's
    case."""
    if path.startswith("\\\\?\\UNC\\"):
        path = "\\\\" + path[8:]
    elif path.startswith("\\\\?\\"):
        path = path[4:]
    return os.path.normcase(path)


def _within(path, base):
    try:
        return os.path.commonpath([path, base]) == base
    except ValueError:      # another drive
        return False


def inside(path, root):
    """True when the real path of `path` is the real path of `root` or under it."""
    return _within(_plain(real_path(path)), _plain(real_path(root)))


def under(path, root):
    """True when a path, as written (links not followed), is root or under it."""
    return _within(_plain(os.path.abspath(path)), _plain(os.path.abspath(root)))


def in_project(path, root):
    """True when a path is named inside the project: as written, or by its folder's real path (a root given through
    a link and a file given by its real path)."""
    return under(path, root) or inside(os.path.dirname(os.path.abspath(path)), root)


def guarded(path, root=None):
    """The path of a file named on the command line, when it may be read. A file named inside the project (root, by
    default the working folder) whose real path is outside it raises ValueError and is never opened."""
    root = os.getcwd() if root is None else root
    if in_project(path, root) and not inside(path, root):
        raise ValueError("%s is not read: %s" % (path, OUTSIDE))
    return path


class Context:
    def __init__(self, root, snapshots_dir=None, recorder=None):
        self.root = os.path.abspath(root)
        self.snapshots_dir = snapshots_dir
        self.recorder = recorder
        self.skipped = []
        self.outside = []
        self.unreadable = []
        self.providers_read = {}
        self._text = {}
        self._tokens = {}
        self._ast = {}
        self._real_root = _plain(real_path(self.root))
        self.files = self._walk()
        self._known = frozenset(self.files)

    def _inside(self, path):
        return _within(_plain(real_path(path)), self._real_root)

    def _rel(self, path):
        return os.path.relpath(path, self.root).replace(os.sep, "/")

    def _unlisted(self, error):
        self.unreadable.append(self._rel(error.filename or self.root) + "/")

    def _walk(self):
        found = []
        for folder, dirs, names in os.walk(self.root, onerror=self._unlisted):
            kept = []
            for name in sorted(d for d in dirs if d not in SKIP_DIRS):
                if self._inside(os.path.join(folder, name)):
                    kept.append(name)
                else:
                    self.outside.append(self._rel(os.path.join(folder, name)) + "/")
            dirs[:] = kept
            for name in names:
                full = os.path.join(folder, name)
                rel = self._rel(full)
                if not self._inside(full):
                    self.outside.append(rel)
                    continue
                try:            # a link that leads nowhere, a file gone since it was listed, one that may not be opened
                    held = os.stat(full)
                    readable = stat.S_ISREG(held.st_mode) and os.access(full, os.R_OK)
                except OSError:
                    readable = False
                if not readable:
                    self.unreadable.append(rel)
                    continue
                if held.st_size > MAX_BYTES:
                    self.skipped.append(rel)
                    continue
                found.append(rel)
        self.skipped.sort()
        self.outside.sort()
        self.unreadable.sort()
        return sorted(found)

    def not_read(self):
        """[(path, reason)] for every file or folder the audit did not read, in path order."""
        return sorted([(rel, OUTSIDE) for rel in self.outside] + [(rel, TOO_LARGE) for rel in self.skipped]
                      + [(rel, UNREADABLE) for rel in self.unreadable])

    def _refuse(self, rel):
        if rel not in self.outside:
            self.outside.append(rel)
        raise ValueError("%s is not read: %s" % (rel, OUTSIDE))

    def _still_inside(self, path, handle):
        """True when the path still leads, inside the project, to the very file that is open."""
        real = real_path(path)
        if not _within(_plain(real), self._real_root):
            return False
        try:
            return os.path.samestat(os.fstat(handle.fileno()), os.stat(real))
        except OSError:
            return False

    def read(self, rel):
        if rel not in self._text:
            path = os.path.join(self.root, rel)
            if not self._inside(path):
                self._refuse(rel)
            with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
                text = handle.read()
                if not self._still_inside(path, handle):
                    self._refuse(rel)
            self._text[rel] = text.replace("\r\n", "\n")
        return self._text[rel]

    def tokens(self, rel):
        if rel not in self._tokens:
            self._tokens[rel] = jslex.tokenize(self.read(rel))
        return self._tokens[rel]

    def py_ast(self, rel):
        """The parsed module, or None when it does not parse (nested deeper than Python's parser goes, too)."""
        if rel not in self._ast:
            try:
                self._ast[rel] = ast.parse(self.read(rel), filename=rel)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                self._ast[rel] = None
        return self._ast[rel]

    def js_files(self):
        return [rel for rel in self.files if rel.endswith(JS_EXTS)]

    def py_files(self):
        return [rel for rel in self.files if rel.endswith(".py")]

    def location(self, rel, line):
        return finding.file_location(rel, self.read(rel), line)

    def snapshot(self, provider):
        """A recorded provider snapshot, or None. Reading one is noted for the report. A snapshot named inside the
        project (as written, or by its folder's real path) is read only when its real path is inside it too."""
        if not self.snapshots_dir:
            return None
        path = os.path.join(self.snapshots_dir, provider + ".json")
        if not os.path.isfile(path):
            return None
        if in_project(path, self.root) and not self._inside(path):
            rel = self._rel(os.path.abspath(path)) if under(path, self.root) else path
            if rel not in self.outside:
                self.outside.append(rel)
            return None
        data = jsonio.load(path)
        source = data.get("source", "fixture")
        if provider not in self.providers_read and self.recorder is not None:
            how = {"cli": "through its CLI", "mcp": "through MCP", "fixture": "from a recorded fixture"}
            if provider == "dns":
                how["cli"] = "through dnslookup.py"
            self.recorder.add("config", "snapshot.load", "Loaded %s settings %s" % (
                LABELS.get(provider, provider.capitalize()), how.get(source, "from " + source)), status=source)
        self.providers_read[provider] = source
        return data
