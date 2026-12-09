"""Writing output files where links could lead them elsewhere.

A project under audit, or a folder of logs, can hold a link where an output goes: `.stillopen` as a link to another
folder, or `.stillopen/recon.json` as a link to a file somewhere else, which a plain write would follow and change.
What is checked, and how a file is written (write_bytes):
1. check(), by path: no link (a symbolic link, or a Windows reparse point that names another place, such as a
   junction) at the output folder, at a folder below it or at the file; no file with a second name (a hard link);
   and the file's real path inside the output folder's. The message says which path and why.
2. The file's folder is made, and every folder from the output folder down to it is looked at again.
3. The bytes go to a new temporary file in that folder, created exclusively (O_EXCL, and O_NOFOLLOW where the system
   has it), which os.replace renames onto the file: a link or a hard link put there after the check is replaced,
   never followed or written into, so the file it named keeps its content.
4. Afterwards the file's real path must be inside the output folder's real path as it was before the write, and be
   the file just written (same device and file number); otherwise what was written is removed and the write refused.
These narrow a race to the rename itself; they do not make a folder another process can change safe to write into.

The output folder is the one a script was told to write into (audit.py's, collect.py's and hunt.py's --out), or,
for a file named on its own (merge.py and recon.py --out FILE and the like), the nearest folder named .stillopen
above it, from which every folder down is judged, else the file's own folder, which is judged itself. Folders above
the output folder are the user's choice and are not judged (on macOS, /tmp is itself a link, so name a folder inside
it). A new file is readable by its user only.
"""
import os
import stat
import tempfile

OUT_NAME = ".stillopen"
# A Windows reparse point (st_file_attributes) whose tag is a name surrogate (a symbolic link, a junction) names
# another place; a cloud file placeholder (OneDrive) is the file itself.
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_NAME_SURROGATE = 0x20000000


class LinkedOutput(ValueError):
    """An output path a write would follow out of its folder. The message says which path and why."""


def _lstat(path):
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None


def link_at(path):
    """True when the name leads somewhere else: a symbolic link, or a Windows reparse point whose tag names another
    place (a junction, a symbolic link), or whose tag cannot be read."""
    found = _lstat(path)
    if found is None:
        return False
    if stat.S_ISLNK(found.st_mode):
        return True
    if not (getattr(found, "st_file_attributes", 0) or 0) & _REPARSE_POINT:
        return False
    tag = getattr(found, "st_reparse_tag", 0) or 0
    return not tag or bool(tag & _NAME_SURROGATE)


def names_of(path):
    """How many names the file has (1 for a folder, or when nothing is there): more than one is a hard link."""
    found = _lstat(path)
    return found.st_nlink if found is not None and stat.S_ISREG(found.st_mode) else 1


def real(path):
    return os.path.realpath(path)


def _inside(path, folder):
    try:
        return os.path.normcase(os.path.commonpath([path, folder])) == os.path.normcase(folder)
    except ValueError:      # another drive
        return False


def _linked(path, step):
    return LinkedOutput("Not writing %s: %s is a link (a symbolic link or a junction), so it would be written wherever "
                        "the link leads. Remove the link, or choose another folder." % (path, step))


def check(path, folder, own_folder=True):
    """The path, made absolute, when writing it cannot leave `folder`; else LinkedOutput. With own_folder, the folder
    itself must not be a link either."""
    folder, path = os.path.abspath(folder), os.path.abspath(path)
    if path == folder or not _inside(path, folder):
        raise LinkedOutput("Not writing %s: it is not inside the output folder %s." % (path, folder))
    steps = [folder] if own_folder else []
    current = folder
    for part in os.path.relpath(path, folder).split(os.sep):
        current = os.path.join(current, part)
        steps.append(current)
    for step in steps:
        if _lstat(step) is None:
            break       # nothing there yet, nor below it: the writer makes it
        if link_at(step):
            raise _linked(path, step)
    count = names_of(path)
    if count > 1:
        raise LinkedOutput("Not writing %s: the file has %d names (a hard link), so writing it would change the same "
                           "file under its other names. Delete it, or choose another folder." % (path, count))
    found, home = real(path), real(folder)
    if not _inside(found, home):
        raise LinkedOutput("Not writing %s: its real path, %s, is outside the output folder %s." % (path, found, home))
    return path


def top(folder):
    """The nearest folder named .stillopen at or above `folder`, or None."""
    current = os.path.abspath(folder)
    while True:
        if os.path.basename(current) == OUT_NAME:
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def prepare(folder):
    """Make an output folder, after checking that no link is in the way: every folder from the nearest .stillopen
    folder at or above it down to it, else the folder itself. Returns the folder, made absolute."""
    folder = os.path.abspath(folder)
    home = top(folder)
    if home is not None and home != folder:
        check(folder, home)
    elif link_at(folder):
        raise _linked(folder, folder)
    os.makedirs(folder, exist_ok=True)
    return folder


def check_file(path):
    """check() for a file named on its own (merge.py and recon.py --out FILE and the like): every folder from the
    nearest .stillopen folder above it down, else the file's own folder and the file."""
    root, own = _root(path, None)
    return check(path, root, own)


def _root(path, folder):
    """(the output folder a file is judged from, whether that folder itself is judged): the folder given; else the
    nearest .stillopen folder above the file; else the file's own folder. Each is judged itself: a link there (a
    junction in the folder named for merge.py --out) would lead the file elsewhere."""
    if folder is not None:
        return os.path.abspath(folder), True
    home = top(os.path.dirname(os.path.abspath(path)))
    return (home if home is not None else os.path.dirname(os.path.abspath(path))), True


def _folders(folder, root, own):
    """Refuse when a folder from root (when it is judged) down to folder is a link: looked at after it was made."""
    steps = [root] if own else []
    current = root
    rel = os.path.relpath(folder, root)
    for part in [] if rel == os.curdir else rel.split(os.sep):
        current = os.path.join(current, part)
        steps.append(current)
    for step in steps:
        if link_at(step):
            raise _linked(folder, step)


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def write_bytes(path, data, folder=None):
    """Write the bytes as the module's docstring says (checks, the folder looked at again, a new file renamed into
    place, where it landed); returns the path. folder: the output folder the file belongs in, judged itself too;
    without it, see check_file()."""
    root, own = _root(path, folder)
    path = check(path, root, own)
    home = real(root)
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    _folders(parent, root, own)
    handle, temporary = tempfile.mkstemp(dir=parent, prefix="." + os.path.basename(path) + ".", suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            written = os.fstat(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        _remove(temporary)
        raise
    landed = _lstat(path)
    ours = landed is not None and os.path.samestat(written, landed)
    if not ours or not _inside(real(path), home):
        if ours:
            _remove(path)
        raise LinkedOutput("Not writing %s: it did not land inside the output folder %s as the file just written, so "
                           "a folder or the file changed during the write." % (path, home))
    return path


def write_text(path, text, folder=None):
    """Write the text as UTF-8, its line endings as they are; see write_bytes."""
    return write_bytes(path, text.encode("utf-8"), folder)
