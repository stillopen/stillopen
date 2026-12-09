"""A GitHub repository's events and settings through the GitHub CLI (`gh`, v2 or later), read-only.

    gh api --method GET repos/<owner>/<repo>/events -f per_page=100 -f page=<n>            (n = 1 to 3)
    gh api --method GET repos/<owner>/<repo>/keys -f per_page=100 [-f page=<n>]         (each listing, while full)
    gh api --method GET repos/<owner>/<repo>/hooks -f per_page=100
    gh api --method GET repos/<owner>/<repo>/actions/secrets -f per_page=100
    gh api --method GET repos/<owner>/<repo>/environments -f per_page=100
    gh api --method GET repos/<owner>/<repo>/environments/<env>/secrets -f per_page=100   (each, <env> encoded)
    gh api --method GET repos/<owner>/<repo>/actions/runs -f per_page=100 -f created=<from>..<to> -f page=<n>

GitHub keeps a repository's events for 30 days and at most 300 of them. Deploy keys,
webhooks and secrets are read as they stand now; a listing is read a page at a time while
a page is full, and one cut short (or that GitHub counts as longer) is reported. Each reply
is saved as it came, without a stray line the CLI printed around its JSON (base.document). A
part that cannot be read (webhooks need admin rights) makes the
source partial with the reason and the others are kept. `gh` uses its own login; this
script never sees it. An environment's name is percent-encoded into its path (a hosting
integration names them like `web-app / production`), and its secrets are saved as
environment-secrets-<slug>.json.
"""
import re
from urllib.parse import quote

from lib.collectors.base import (CollectError, Output, RateLimited, checked, checked_path, document, iso_z,
                                 run_command, summary, version)
from lib.timeparse import parse_time

NAME = "github"
LABEL = "GitHub"
FLAG = "--github-repo"
CLI = "gh"
MIN_VERSION = (2, 0, 0)
INSTALL = "https://cli.github.com"
LOGIN = "gh auth login"
SOURCE = "github-events"
# An owner starts with a letter or digit; a repository may start with a dot and a letter or digit (.github), so
# neither is ever . or .., which would climb out of the API path.
REPO = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/\.?[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$"
# An environment's name, percent-encoded into one path segment: 255 characters of up to four UTF-8 bytes each.
ENVIRONMENT_PATH = r"^environments/(?:[A-Za-z0-9._~-]|%[0-9A-F]{2}){1,3060}/secrets$"
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_NOT_SLUG = re.compile(r"[^A-Za-z0-9._-]+")
EVENT_PAGES = 3      # 300 events, all GitHub keeps
RUN_PAGES = 10
LIST_PAGES = 10      # keys, webhooks, secrets and environments: up to 1,000 of each
PER_PAGE = 100


def add_arguments(parser):
    parser.add_argument("--github-repo", help="OWNER/REPO: read the repository's events, deploy keys, webhooks, "
                                              "Actions secrets and workflow runs")


def wanted(args):
    return bool(getattr(args, "github_repo", None))


def api(repo, path, *params):
    argv = ["gh", "api", "--method", "GET", "repos/%s/%s" % (checked(repo, REPO, "The GitHub repository"), path),
            "-f", "per_page=%d" % PER_PAGE]
    for param in params:
        argv += ["-f", param]
    return argv


def environment_path(name):
    """environments/<name>/secrets with the name percent-encoded into one segment (a space, a slash or a letter
    outside ASCII included), or None for a name never put in a path: not text, empty, over 255 characters, holding a
    control character, only dots (which would climb out of the path), or text UTF-8 cannot encode (a lone
    surrogate). None is that environment's problem alone: the others are read."""
    if not isinstance(name, str) or not 1 <= len(name) <= 255 or _CONTROL.search(name) or not name.strip("."):
        return None
    try:
        return "environments/%s/secrets" % quote(name, safe="")
    except UnicodeEncodeError:
        return None


def environment_file(name, taken):
    """environment-secrets-<slug>.json: the name's letters, digits, `.`, `_` and `-`, a dash for anything else, then
    -2, -3 when the slug is already in `taken` (letter case aside, as on Windows and macOS). Adds it to `taken`."""
    slug = _NOT_SLUG.sub("-", name).strip("-.")[:100].rstrip("-.") or "environment"
    found, count = slug, 1
    while found.casefold() in taken:
        count += 1
        found = "%s-%d" % (slug, count)
    taken.add(found.casefold())
    return "environment-secrets-%s.json" % found


def _day(epoch):
    return iso_z(epoch)[:10]


def runs_command(repo, start, end, page):
    return api(repo, "actions/runs", "created=%s..%s" % (_day(start), _day(end)), "page=%d" % page)


def plan(args, start, end):
    repo = args.github_repo
    return [" ".join([CLI, "--version"]),
            " ".join(api(repo, "events", "page=1")),
            "  ... then page=2 and page=3 when a page is full",
            " ".join(api(repo, "keys")),
            " ".join(api(repo, "hooks")),
            " ".join(api(repo, "actions/secrets")),
            " ".join(api(repo, "environments")),
            "  ... then environments/<name>/secrets for each environment",
            " ".join(runs_command(repo, start, end, 1)),
            "  ... then further pages, up to %d" % RUN_PAGES]


def _parse(text, what):
    """(the JSON gh printed, its text without stray lines), else CollectError."""
    found = document(text)
    if found is None:
        raise CollectError("gh returned something that is not JSON for %s" % what)
    return found[0], text[found[1]:found[2]]


class _Job:
    def __init__(self, runner, args, out_root, sleep, recorder):
        self.runner, self.args, self.sleep, self.recorder = runner, args, sleep, recorder
        self.output = Output(out_root, SOURCE)
        self.commands, self.rows, self.first, self.last = [], 0, None, None
        self.problems, self.read = [], 0

    def fetch(self, argv, name, label):
        """The parsed reply, saved as it came."""
        self.commands.append(argv)
        text = run_command(self.runner, argv, CLI, LOGIN, self.sleep, self.recorder, label)
        data, saved = _parse(text, label)
        if isinstance(data, dict) and isinstance(data.get("message"), str) and "documentation_url" in data:
            raise CollectError("gh failed: %s" % data["message"])
        self.output.write(name, saved)
        self.read += 1
        return data

    def seen(self, when):
        if when is not None:
            self.first = when if self.first is None else min(self.first, when)
            self.last = when if self.last is None else max(self.last, when)

    def part(self, what, step):
        """Run one part; a failure is noted and the rest goes on. A rate limit stops everything."""
        try:
            step()
        except RateLimited:
            raise
        except CollectError as exc:
            self.problems.append("%s could not be read: %s" % (what, exc))


def collect(runner, args, start, end, out_root, sleep, recorder=None):
    cli = version(runner, CLI, MIN_VERSION, INSTALL)
    repo = args.github_repo
    checked(repo, REPO, "The GitHub repository")
    job = _Job(runner, args, out_root, sleep, recorder)
    notes = ["GitHub keeps a repository's events for 30 days and at most 300; deploy keys, webhooks and "
             "secrets are read as they stand now."]

    def events():
        for page in range(1, EVENT_PAGES + 1):
            data = job.fetch(api(repo, "events", "page=%d" % page), "events-page-%04d.json" % page,
                             "gh api events page %d" % page)
            if not isinstance(data, list):
                raise CollectError("the reply is not a list of events")
            for item in data:
                when = parse_time(item.get("created_at")) if isinstance(item, dict) else None
                if when is not None and start <= when <= end:
                    job.rows += 1
                    job.seen(when)
            if len(data) < PER_PAGE:
                return
        oldest = min((parse_time(item.get("created_at")) for item in data if isinstance(item, dict)
                      and parse_time(item.get("created_at")) is not None), default=None)
        if oldest is not None and oldest > start:
            job.problems.append("events: GitHub keeps only the last %d, which reach back to %s" % (
                EVENT_PAGES * PER_PAGE, iso_z(oldest)))

    def pages(path, name, key=None, what="a list", rows=True):
        """Every item of a listing, a page at a time while pages are full; a listing cut short is noted."""
        items, total = [], None
        for page in range(1, LIST_PAGES + 1):
            extra = ("page=%d" % page,) if page > 1 else ()
            saved = name if page == 1 else "%s-page-%04d.json" % (name[:-len(".json")], page)
            data = job.fetch(api(repo, path, *extra), saved, "gh api %s" % path + (" page %d" % page if extra else ""))
            found = data.get(key) if key and isinstance(data, dict) else data
            if not isinstance(found, list):
                raise CollectError("the reply is not %s" % what)
            items += found
            job.rows += len(found) if rows else 0
            count = data.get("total_count") if isinstance(data, dict) else None
            if isinstance(count, int) and not isinstance(count, bool):
                total = count
            if len(found) < PER_PAGE or (total is not None and len(items) >= total):
                break
        else:
            job.problems.append("%s: stopped after %d pages" % (path, LIST_PAGES))
            return items
        if total is not None and total > len(items):
            job.problems.append("%s: GitHub counts %d but gave %d" % (path, total, len(items)))
        return items

    def listing(path, name, key=None):
        def step():
            pages(path, name, key)
        return step

    def environments():
        found = pages("environments", "environments.json", "environments", "a list of environments", rows=False)
        taken = set()
        for item in found:
            env = item.get("name") if isinstance(item, dict) else None
            path = environment_path(env)
            if path is None:
                job.problems.append("the secrets of environment %r were not read: its name cannot be put in a path"
                                    % (env,))
                continue
            job.part("environment %s secrets" % env,
                     listing(checked_path(path, ENVIRONMENT_PATH, "The environment's path"),
                             environment_file(env, taken), "secrets"))

    def runs():
        for page in range(1, RUN_PAGES + 1):
            data = job.fetch(runs_command(repo, start, end, page), "runs-page-%04d.json" % page,
                             "gh api actions/runs page %d" % page)
            items = data.get("workflow_runs") if isinstance(data, dict) else None
            if not isinstance(items, list):
                raise CollectError("the reply is not a list of workflow runs")
            for item in items:
                when = parse_time(item.get("created_at")) if isinstance(item, dict) else None
                job.rows += 1
                job.seen(when)
            if len(items) < PER_PAGE:
                return
        job.problems.append("workflow runs: stopped after %d pages" % RUN_PAGES)

    partial_reason = ""
    try:
        job.part("events", events)
        job.part("deploy keys", listing("keys", "keys.json"))
        job.part("webhooks", listing("hooks", "hooks.json"))
        job.part("Actions secrets", listing("actions/secrets", "actions-secrets.json", "secrets"))
        job.part("environments", environments)
        job.part("workflow runs", runs)
    except RateLimited as exc:
        partial_reason = "%s; stopped" % exc
    if job.read == 0:
        raise CollectError((job.problems or [partial_reason or "nothing could be read"])[0])
    reasons = job.problems + ([partial_reason] if partial_reason else [])
    return [summary(SOURCE, cli, job.commands, start, end, job.first, job.last, job.rows, len(job.commands),
                    job.output.files, bool(reasons), "; ".join(reasons), notes)]
