"""What every collector shares: checked values, a runner that never uses a shell,
back-off on rate limits, version checks, and raw output written with a SHA-256.

Commands are argv lists built from fixed templates. Every value put into one is
checked against a narrow pattern first (SAFE_VALUE), so nothing a command line or a
Windows .cmd shim treats as special (quotes, %, &, |, <, >, ^) can reach it. An API
path given as one value (checked_path: a Stripe page, a GitHub environment) may also
hold a ? and percent escapes (ESCAPED_VALUE); since % starts a variable in a Windows
batch file, the runner never gives a value holding one to a CLI found as a .cmd or .bat.
Credentials stay with each CLI: its own login, or the environment variable it reads.
Nothing here reads, prints or stores them. The CLI is looked up in absolute PATH folders
only, never the current folder, so a file in the project cannot stand in for it.

A CLI can print lines that are not its JSON: Vercel, Stripe and the Supabase CLI print a tag
such as <claude-code-hint v="1" ... /> when they run under Claude Code, on standard output or
standard error. Only that tag (<claude-code-... />, self-closing, on a line of its own) is a
stray line: every collector reads its output through document() (one JSON value) or
json_lines() (JSON a line), which leave it out, and any other line stays output, so an HTML
error page is still read as an error. A failure is explained by the CLI's final error
(final_error()), read from both streams together: a JSON error on either wins, else the line
that names the strongest status. A retry notice or a closing hint ("Try rerunning the command
with --debug") never decides. A failure is rate limited (rate_limited()) only when that final
error says 429, too many requests or rate limit and names no other 4xx or 5xx status, but for a
403 whose message says rate limit, as GitHub sends its own.
"""
import calendar
import hashlib
import itertools
import json
import os
import re
import subprocess
import time

from lib import outfile, redact

SAFE_VALUE = re.compile(r"^[A-Za-z0-9._:/=+~-]*$")
ESCAPED_VALUE = re.compile(r"^(?:[A-Za-z0-9._:/=+~?-]|%[0-9A-F]{2})*$")
BATCH = (".bat", ".cmd")
_ISO_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_RATE = re.compile(r"\b429\b|rate.?limit|too many requests", re.I)
_RATE_WORDS = re.compile(r"rate.?limit", re.I)
_LOGIN = re.compile(r"not logged in|log ?in|access token|unauthori[sz]ed|\b401\b|\b403\b|forbidden|api key", re.I)
BACKOFF = (5, 10, 20)
# Claude Code's own tag on a line of its own, <claude-code-hint v="1" type="plugin" value="..." />: never the CLI's
# data. Any other markup (an HTML error page) is output.
_TAG_LINE = re.compile(r"^\s*<claude-code-[a-z-]{1,40}(?:\s[^<>\n]{0,4000})?/>\s*$")
# What a CLI prints on the way to its error, never the error itself: a retry notice, a closing hint, a link.
_CHATTER = re.compile(r"^(?:rate limited\.?\s+retrying\b|retrying in\b|try rerunning the command\b|"
                      r"run (?:it |this |the command )?(?:again )?with --debug\b|learn more\b)", re.I)
# An HTTP status of a failure, 400 to 599, not part of a longer number or a version.
_STATUS = re.compile(r"(?<![\d.])([45]\d\d)(?![\d.])")
# Where a JSON value may start: an object or array at the start of a line.
_JSON_START = re.compile(r"^[\[{]", re.M)
MAX_STARTS = 20   # places in one output where a JSON value is tried
# Words that mark a line as an error, read with any address taken out (a "Learn more" link can hold "error").
_ERROR_WORDS = re.compile(r"\berror\b|\bfail|denied|forbidden|unauthori[sz]ed|not logged in|not found|invalid|"
                          r"\b[45]\d\d\b|rate.?limit|too many requests", re.I)
_URL = re.compile(r"https?://\S{1,2000}")


class CollectError(Exception):
    """One plain line saying what went wrong and what to do next."""


class RateLimited(CollectError):
    pass


class Runner:
    """Runs a vendor CLI with an argv list, no shell and no stdin. Tests use a fake with the same methods."""

    def which(self, name):
        """The CLI's full path from absolute PATH folders, or None. On Windows only PATHEXT names count. A folder
        inside the working folder (the project, when Claude runs this) is passed over even when PATH names it in
        full (direnv, an npm script, a project's bin folder): a file the project holds never stands in for the CLI.
        `self.passed_over` keeps the last such file, for the message."""
        if os.name == "nt":
            endings = [ext.lower() for ext in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if ext]
        else:
            endings = [""]
        here = _project()
        for folder in os.environ.get("PATH", "").split(os.pathsep):
            folder = folder.strip().strip('"')
            if not folder or not os.path.isabs(folder):
                continue
            inside = here is not None and _within(os.path.realpath(folder), here)
            for ending in endings:
                path = os.path.join(folder, name + ending)
                if os.path.isfile(path) and os.access(path, os.X_OK):
                    if inside:
                        self.passed_over = path
                        break
                    return path
        return None

    def run(self, argv, timeout=600):
        exe = self.which(argv[0])
        if exe is None and getattr(self, "passed_over", None):
            raise CollectError("The %s CLI was found only at %s, inside the project, which is never run: a file the "
                               "project holds must not stand in for it. Install the CLI outside the project." % (
                                   argv[0], self.passed_over))
        if exe is None:
            raise FileNotFoundError(argv[0])
        if exe.lower().endswith(BATCH) and any("%" in str(value) for value in argv[1:]):
            raise CollectError("The %s CLI is installed as a Windows batch file (%s), which would read the %% of an "
                               "escaped path as a variable. Install the CLI's own program instead." % (
                                   argv[0], os.path.basename(exe)))
        try:
            done = subprocess.run([exe] + list(argv[1:]), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=timeout, shell=False)
        except subprocess.TimeoutExpired:
            raise CollectError("%s did not finish within %d seconds." % (argv[0], timeout))
        return done.returncode, done.stdout, done.stderr


def _project():
    """The working folder's real path, or None when it is a drive's root or the user's home folder, which hold the
    folders a CLI is installed in rather than one project."""
    here = os.path.realpath(os.getcwd())
    if os.path.dirname(here) == here or os.path.normcase(here) == os.path.normcase(
            os.path.realpath(os.path.expanduser("~"))):
        return None
    return here


def _within(path, folder):
    try:
        return os.path.normcase(os.path.commonpath([path, folder])) == os.path.normcase(folder)
    except ValueError:      # another drive
        return False


def checked(value, pattern, what):
    """The value when it matches the pattern and SAFE_VALUE, else CollectError."""
    text = str(value)
    if not re.fullmatch(pattern, text) or not SAFE_VALUE.fullmatch(text):
        raise CollectError("%s does not look right: %r" % (what, text))
    return text


def checked_path(value, pattern, what):
    """An API path given as one value, when it matches the pattern and ESCAPED_VALUE, else CollectError."""
    text = str(value)
    if not re.fullmatch(pattern, text) or not ESCAPED_VALUE.fullmatch(text):
        raise CollectError("%s does not look right: %r" % (what, text))
    return text


def iso_z(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(epoch)))


def epoch_of(text):
    if not _ISO_Z.match(text or ""):
        raise CollectError("Times must be UTC, like 2026-12-01T00:00:00Z: %r" % (text,))
    return calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))


def version_tuple(text):
    """(64, 7, 0) from 'vercel 64.7.0', or None."""
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(part) for part in match.groups()) if match else None


def stray(line):
    """True for a line a CLI prints that is never its data: a tag on a line of its own (<claude-code-hint ... />)."""
    return bool(_TAG_LINE.match(line))


def _starts(text):
    """Where a JSON value may start, in the order tried: a { or [ at the start of a line, then the first { and the
    first [ anywhere (a value printed after a notice on the same line). At most MAX_STARTS."""
    found = [match.start() for match in itertools.islice(_JSON_START.finditer(text), MAX_STARTS)]
    for mark in "{[":
        at = text.find(mark)
        if at >= 0 and at not in found:
            found.append(at)
    return found[:MAX_STARTS]


def document(text):
    """(the JSON value the CLI printed, where it starts, where it ends), or None when there is none: the whole output
    when it is JSON, else the first object or array that parses from where one may start (_starts), so a line printed
    before or after it (a notice, a tag such as <claude-code-hint ... />) is left out, as snapshot.py leaves out the
    lines a CLI prints first."""
    try:
        return json.loads(text), 0, len(text)
    except (ValueError, RecursionError):
        pass
    decoder = json.JSONDecoder()
    for at in _starts(text):
        try:
            value, end = decoder.raw_decode(text, at)
        except (ValueError, RecursionError):
            continue
        if isinstance(value, (dict, list)):
            return value, at, end
    return None


def json_lines(text):
    """The output of a CLI that prints JSON a line, without its stray lines (Claude Code's tag, stray()). Every other
    line is kept, a notice or a damaged line alike: the hunt reports what it cannot read. Lines are split at newlines
    only, as JSON text may hold other line separators."""
    return "\n".join(line for line in text.split("\n") if not stray(line))


def _status(value):
    """An HTTP status a JSON error holds as a number or digits (status, statusCode, httpStatus), or None."""
    for key in ("status", "statusCode", "httpStatus", "status_code"):
        found = value.get(key) if isinstance(value, dict) else None
        if isinstance(found, (int, str)) and not isinstance(found, bool) and _STATUS.fullmatch(str(found)):
            return str(found)
    return None


def error_of(value):
    """The message of an error a CLI printed as JSON, with any status it holds, or None: Supabase's {"_tag": "Error",
    "error": {"code", "message"}} and {"_tag": "Errors", "errors": [...]}, Stripe's {"error": {"message", "type"}},
    gh's {"message", "documentation_url"}, or {"error": "text"}."""
    if not isinstance(value, dict):
        return None
    message, status = None, _status(value)
    error = value.get("error")
    if isinstance(error, dict):
        status = _status(error) or status
        message = next((error[key].strip() for key in ("message", "code", "type")
                        if isinstance(error.get(key), str) and error[key].strip()), None)
    elif isinstance(error, str) and error.strip():
        message = error.strip()
    errors = value.get("errors")
    if message is None and isinstance(errors, list) and errors:
        return error_of({"error": errors[-1]})
    text = value.get("message")
    if message is None and isinstance(text, str) and text.strip() and (
            value.get("_tag") == "Error" or "documentation_url" in value or "status" in value):
        message = text.strip()
    if message is None:
        return None
    return message if status is None or status in message else "%s (HTTP %s)" % (message, status)


def _json_errors(text):
    """The errors a stream holds as JSON, in order: one printed over several lines, then one a line."""
    found = []
    whole = document(text)
    if whole and "\n" in text[whole[1]:whole[2]].strip() and error_of(whole[0]):
        found.append(error_of(whole[0]))
    for line in text.split("\n"):
        line = line.strip()
        if line[:1] in ("{", "["):
            try:
                message = error_of(json.loads(line))
            except (ValueError, RecursionError):
                continue
            if message:
                found.append(message)
    return found


def _is_data(line):
    """True for a line of JSON that is not an error: the CLI's data, never its error."""
    if line[:1] not in ("{", "["):
        return False
    try:
        json.loads(line)
    except (ValueError, RecursionError):
        return False
    return True


def final_error(err, out=""):
    """The error a failed CLI printed, as one line, read from both streams together, so neither their order nor a line
    printed last decides. A JSON error on either stream wins (standard error's when both hold one), with any status
    inside it. Otherwise, of the lines that name an error (error, failed, denied, an HTTP status and the like): the
    last that names a 4xx or 5xx status other than 429, else the last that says 429 or rate limit, else the last;
    failing those, the last line. Stray lines and chatter (a retry notice, a closing hint, a link) never count, and
    chatter is given only when nothing else was printed."""
    texts = [err or "", out or ""]
    for text in texts:
        errors = _json_errors(text)
        if errors:
            return errors[-1]
    printed = [line.strip() for text in texts for line in text.split("\n") if line.strip() and not stray(line)]
    lines = [line for line in printed if not _CHATTER.match(line) and not _is_data(line)]
    named = [line for line in lines if _ERROR_WORDS.search(_URL.sub(" ", line))]
    for keep in (lambda line: any(code != "429" for code in _STATUS.findall(_URL.sub(" ", line))),
                 lambda line: _RATE.search(_URL.sub(" ", line)), lambda line: True):
        found = [line for line in named if keep(line)]
        if found:
            return found[-1]
    return (lines or printed or [""])[-1]


def rate_limited(err, out=""):
    """True when the CLI's final error says 429, too many requests or rate limit and names no other 4xx or 5xx status,
    but for a 403 whose message says rate limit: GitHub sends its rate limit so ("API rate limit exceeded ... (HTTP
    403)"). A retry notice alone never makes a failure rate limited."""
    said = _URL.sub(" ", final_error(err, out))
    if _CHATTER.match(said) or not _RATE.search(said):
        return False
    others = {code for code in _STATUS.findall(said) if code != "429"}
    if others == {"403"} and _RATE_WORDS.search(said):
        return True
    return not others


def version(runner, cli, minimum, install, recorder=None):
    """'supabase 3.1.0' when the CLI is installed and new enough, else CollectError. Stray lines are not read."""
    try:
        code, out, err = runner.run([cli, "--version"], timeout=60)
    except FileNotFoundError:
        raise CollectError("The %s CLI is not installed. Install it from %s" % (cli, install))
    text = "\n".join(line for line in (out + "\n" + err).split("\n") if not stray(line))
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
    if code != 0 or not match:
        raise CollectError("Could not read the %s CLI version." % cli)
    found = tuple(int(part) for part in match.groups())
    if found < minimum:
        raise CollectError("The %s CLI is %s; this needs %s or later. Update it from %s" % (
            cli, ".".join(map(str, found)), ".".join(map(str, minimum)), install))
    return "%s %s" % (cli, ".".join(map(str, found)))


def explain(cli, login, err, out=""):
    """A one-line reason for a failed command: the CLI's final error (final_error), redacted, with the next step
    when there is one."""
    said = redact.redact_text(final_error(err, out))[:300].rstrip(" .")
    if not said:
        return "%s failed: no error message" % cli
    if _LOGIN.search(said):
        return "%s failed: %s. If the CLI is not logged in or cannot see this project, run `%s` first." % (
            cli, said, login)
    return "%s failed: %s" % (cli, said)


def run_command(runner, argv, cli, login, sleep, recorder, label, both=False):
    """Run one read-only command, backing off on rate limits. Returns stdout, or (stdout, stderr) with both. A
    failure is rate limited only when rate_limited() says so: a CLI that retried by itself and then failed for another
    reason reports that reason."""
    for attempt in range(len(BACKOFF) + 1):
        started = time.monotonic()
        code, out, err = runner.run(argv)
        took = (time.monotonic() - started) * 1000
        if code == 0:
            if recorder:
                recorder.add("logs", "collect.run", label, status=0, duration_ms=took)
            return (out, err) if both else out
        limited = rate_limited(err, out)
        if limited and attempt < len(BACKOFF):
            if recorder:
                recorder.add("logs", "collect.run", "%s: rate limited, waiting %d s" % (label, BACKOFF[attempt]),
                             status=code, duration_ms=took)
            sleep(BACKOFF[attempt])
            continue
        if recorder:
            recorder.add("logs", "collect.run", "%s: failed" % label, status=code, duration_ms=took)
        if limited:
            raise RateLimited("still rate limited after %d tries" % (len(BACKOFF) + 1))
        raise CollectError(explain(cli, login, err, out))
    raise RateLimited("still rate limited")


GITIGNORE = "# Collected logs hold personal data. Keep them out of git.\n*\n"


def ensure_gitignore(root):
    """The logs folder, made after checking no link is in the way (lib.outfile), with its .gitignore of *: one that
    says anything else (a project can ship .stillopen/logs/.gitignore with !* in it, or an empty one) is replaced, so
    no file in the project decides whether the raw logs reach git. A .gitignore that is a link, even one that leads
    nowhere, is never read or written through: the run stops (outfile.LinkedOutput)."""
    outfile.prepare(root)
    path = os.path.join(root, ".gitignore")
    if outfile.link_at(path) or not os.path.isfile(path) or _text(path) != GITIGNORE:
        outfile.write_text(path, GITIGNORE, root)


def _text(path):
    try:
        with open(path, "r", encoding="utf-8", newline="") as handle:
            return handle.read(len(GITIGNORE) + 1)
    except (OSError, ValueError):
        return None


class Output:
    """Raw files for one source under root/<source>/, each with its size and SHA-256. Each is written as the CLI
    printed it (without stray lines), secrets included: this is the evidence the hunt reads, and what it hides it
    hides as it reads. Nothing is written through a link (lib.outfile).

    stamp, given by a caller that reads again and again into one folder (watch.py), starts each file's name, so a read
    never replaces an earlier one's pages; a page with no record of the window asked for is then not kept, since
    a list's first page comes back full whatever is new."""

    def __init__(self, root, source, stamp=""):
        self.root = root
        self.stamp = stamp
        self.source = source
        self.folder = os.path.join(root, source)
        self.files = []
        ensure_gitignore(root)
        outfile.check(self.folder, root)
        os.makedirs(self.folder, exist_ok=True)

    def write(self, name, text, rows=1):
        if self.stamp:
            if not rows:
                return None
            name = "%s-%s" % (self.stamp, name)
        data = text.encode("utf-8")
        path = outfile.write_bytes(os.path.join(self.folder, name), data, self.root)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self.files.append({"path": "%s/%s" % (self.source, name), "bytes": len(data),
                           "sha256": hashlib.sha256(data).hexdigest()})
        return path


def summary(source, cli, commands, start, end, first, last, rows, pages, files, partial=False, reason="", notes=()):
    return {
        "source": source,
        "cli": cli,
        "commands": commands,
        "window": {"from": iso_z(start), "to": iso_z(end)},
        "covered": {"first": iso_z(first), "last": iso_z(last)} if first is not None else None,
        "rows": rows,
        "pages": pages,
        "partial": partial,
        "reason": reason,
        "notes": list(notes),
        "files": files,
    }
