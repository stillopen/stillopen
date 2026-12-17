"""CI-003: unpinned third-party actions, production deploys from any branch, the token uploaded with the workspace.

- unpinned: a third-party action or reusable workflow (owner other than `actions` or
  `github`) used by tag or branch instead of a full commit SHA, or a `docker://` image
  without a digest. One finding per file, naming each. An action that GitHub's workflow
  lockfile (.github/workflows/actions.lock, generally available since 28 October 2026)
  locks to a commit for that workflow counts as pinned: listed under the workflow's path
  in `workflows`, with a full commit SHA as the `commit` of its `dependencies` entry (bare,
  or after `sha1-` as GitHub writes it). A
  composite action's own actions count only when every workflow that runs it (directly or
  through another composite action) is listed and locks them. The lockfile does not pin
  reusable workflows or images, so those still need a SHA or a digest. A lockfile that
  cannot be read pins nothing; one nested more than MAX_DEPTH levels (brackets outside
  quoted strings, or indentation) counts as unreadable before it is parsed, because
  whether a parser gives up on deep nesting depends on the Python version and platform;
- deploy: a production deploy command (vercel --prod, netlify deploy --prod, firebase
  deploy, fly deploy, wrangler deploy, supabase db push, supabase functions deploy,
  railway up) in a workflow that any branch can start (push without a branch filter, or
  a pull-request trigger), with no `github.ref` test in the job's or step's `if:` and no
  environment. The `if:` is read as GitHub does: every `||` branch must keep other
  branches out and one `&&` term is enough; `github.ref != ...` keeps nothing out; and an
  `if:` with text around its ${{ }} is always true (workflows.always_true);
- persisted: actions/checkout before v6 without `persist-credentials: false`, followed by
  actions/upload-artifact with `include-hidden-files: true` and a path that covers the
  workspace, which uploads the token checkout saved in .git/config.
"""
import json
import re

from lib import finding, trace, workflows

CHECK_ID = "CI-003"
LOCKFILE = ".github/workflows/actions.lock"
MAX_DEPTH = 64      # a lockfile nests a few levels; deeper text is refused before it is parsed
FIRST_PARTY = frozenset(("actions", "github"))
_ACTION = re.compile(r"^\.github/actions/(?:.+/)?action\.ya?ml$")
_REF_GUARD = re.compile(r"github\.ref(?:_name)?\b(?!\s*!=)")
_ANY_BRANCH = ("pull_request", "pull_request_target")
_LAUNCHERS = frozenset(("npx", "bunx", "pnpx"))
_WORKSPACE = re.compile(r"^(?:\.|\./|\*|\*\*|\$\{\{\s*github\.workspace\s*\}\}/?)$")
_PLAIN = {
    "unpinned": dict(
        headline="Your CI runs other people's code that can change without notice",
        risk="Your CI uses outside actions by version names their owners can move, so a hijacked action could run new "
             "code with your secrets."),
    "deploy": dict(
        headline="Any branch can deploy straight to your live site",
        risk="Your deploy job runs for every branch or pull request, so code nobody reviewed can reach your live site "
             "or database."),
    "persisted": dict(
        headline="Your CI uploads its GitHub access along with your files",
        risk="A CI job uploads its whole folder, including the GitHub access saved in it, so anyone who can download "
             "the upload can use that access."),
}


def run(ctx, spec):
    findings = []
    unread = []
    lock = Lockfile.read(ctx)
    parsed = []
    for rel in ctx.files:
        workflow = rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml"))
        if not (workflow or _ACTION.match(rel)):
            continue
        raw = ctx.read(rel)
        try:
            doc = workflows.load(raw)
        except workflows.WorkflowError as exc:
            unread.append("%s (%s)" % (rel, exc))
            continue
        groups = workflows.jobs(doc) if workflow else [("composite action", doc.get("runs"))]
        groups = [(job_id, job) for job_id, job in groups if job is not None and job.kind == "map"]
        parsed.append((rel, raw, doc, groups, workflow))
    users = _composite_users(ctx, parsed)
    for rel, raw, doc, groups, workflow in parsed:
        found = _unpinned(ctx, spec, rel, groups, lock, workflow, users.get(rel, ()))
        if found:
            findings.append(found)
        if workflow:
            findings.extend(_deploys(ctx, spec, rel, doc, groups))
        for job_id, job in groups:
            found = _persisted(ctx, spec, rel, raw, job_id, job)
            if found:
                findings.append(found)
    if not findings and unread:
        return finding.result(CHECK_ID, "could_not_check", "Could not read %s." % ", ".join(unread))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _make(ctx, spec, shape, rel, line, actually, steps, others=()):
    here = ctx.location(rel, line)
    locations = [here] + [ctx.location(rel, other) for other in others]
    return finding.make_finding(spec, locations, "code", key="%s:%s:%d" % (shape, rel, line), actually=actually,
                                trace_steps=steps(here), **_PLAIN[shape])


# unpinned

def unpinned_ref(uses):
    """True when a `uses:` value is a third-party action or image not pinned to an immutable version."""
    uses = (uses or "").strip()
    if not uses or uses.startswith("./"):
        return False
    if uses.startswith("docker://"):
        return "@sha256:" not in uses
    name, ref = workflows.uses_ref(uses)
    if name.split("/", 1)[0] in FIRST_PARTY:
        return False
    return not workflows.is_sha(ref)


class Lockfile:
    """GitHub's workflow lockfile: which action references it locks to a commit, for which workflows.

    Its documented shape (YAML, written by `gh actions-lock`):
        version: 'v0.0.3'
        workflows:
            '.github/workflows/ci.yml':
                - 'octo-org/deploy-action@v3.1.0'
        dependencies:
            'octo-org/deploy-action@v3.1.0':
                ref: 'v3.1.0'
                commit: 'sha1-...'
    The same as JSON is read too. A reference counts only with a full commit SHA recorded for it, bare or as
    GitHub writes it, after `sha1-` (locked_commit), and a workflow path may be written with a leading ./ or /."""

    def __init__(self, present=False, per_workflow=None, locked=None, problem=None):
        self.present = present
        self.per_workflow = per_workflow or {}
        self.locked = locked or set()
        self.problem = problem

    @classmethod
    def read(cls, ctx):
        if LOCKFILE not in ctx.files:
            return cls()
        text = ctx.read(LOCKFILE)
        if _too_deep(text):
            return cls(True, problem="could not be read (it is nested too deeply)")
        try:
            return cls._parse(text)
        except RecursionError:
            return cls(True, problem="could not be read (it is nested too deeply)")

    @classmethod
    def _parse(cls, text):
        try:
            data = json.loads(text)
        except ValueError:
            try:
                data = _plain(workflows.load(text))
            except workflows.WorkflowError as exc:
                return cls(True, problem="could not be read (%s)" % exc)
        if not isinstance(data, dict):
            return cls(True, problem="holds no workflows")
        dependencies = data.get("dependencies") if isinstance(data.get("dependencies"), dict) else {}
        locked = {_ref_key(name) for name, entry in dependencies.items()
                  if isinstance(entry, dict) and isinstance(entry.get("commit"), str)
                  and locked_commit(entry["commit"])}
        per_workflow = {}
        flows = data.get("workflows") if isinstance(data.get("workflows"), dict) else {}
        for path, refs in flows.items():
            if isinstance(refs, list):
                key = str(path).strip()
                key = (key[2:] if key.startswith("./") else key).lstrip("/")
                per_workflow[key] = {_ref_key(ref) for ref in refs if isinstance(ref, str)} & locked
        return cls(True, per_workflow, locked)

    def locks(self, rel, uses, workflow, users=()):
        """True when the lockfile locks this step's action reference for this file: for a workflow, under its
        own path; for a composite action, under the path of every workflow that runs it (users), of which there
        must be one."""
        key = _ref_key(uses)
        if workflow:
            return key in self.per_workflow.get(rel, ())
        return bool(users) and all(key in self.per_workflow.get(flow, ()) for flow in users)


def locked_commit(value):
    """True when a lockfile's `commit` records a full commit SHA: 40 hex characters, bare or after the `sha1-` that
    GitHub's documented lockfile writes (commit: 'sha1-...'). Another algorithm's prefix is not read."""
    value = value.strip()
    return workflows.is_sha(value[len("sha1-"):] if value.startswith("sha1-") else value)


def _local_action(ctx, uses):
    """The composite action file a local `uses: ./path` runs, when the project has it, else None."""
    uses = (uses or "").strip()
    if not uses.startswith("./"):
        return None
    for name in ("action.yml", "action.yaml"):
        candidate = "%s/%s" % (uses[2:].rstrip("/"), name)
        if candidate in ctx.files:
            return candidate
    return None


def _composite_users(ctx, parsed):
    """{composite action file: the workflow files that run it, directly or through other composite actions}."""
    runs = {}
    for rel, _raw, _doc, groups, _workflow in parsed:
        runs[rel] = {_local_action(ctx, step.get("uses").text()) for _job_id, job in groups
                     for step in workflows.steps(job) if step.get("uses") is not None} - {None}
    users = {rel: {rel} for rel, _raw, _doc, _groups, workflow in parsed if workflow}
    changed = True
    while changed:
        changed = False
        for rel, targets in runs.items():
            for target in targets:
                known = users.setdefault(target, set())
                more = users.get(rel, set()) - known
                if more and target != rel:
                    known |= more
                    changed = True
    flows = {rel for rel, _raw, _doc, _groups, workflow in parsed if workflow}
    return {rel: found & flows for rel, found in users.items() if rel not in flows}


def _ref_key(uses):
    """owner/repo[/path]@ref with the name in lower case, as GitHub compares names."""
    name, _sep, ref = str(uses).strip().partition("@")
    return "%s@%s" % (name.lower(), ref)


def _too_deep(text):
    """True when the lockfile nests more than MAX_DEPTH levels: brackets outside quoted strings (JSON, or YAML flow
    style), or distinct indentation levels (YAML block style). Measured before parsing, so the answer is the same
    on every platform."""
    level = 0
    quote = None
    escaped = False
    for char in text:
        if quote:
            if escaped:
                escaped = False
            elif char == "\\" and quote == '"':
                escaped = True
            elif char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char in "[{":
            level += 1
            if level > MAX_DEPTH:
                return True
        elif char in "]}":
            level -= 1
    indents = {len(line) - len(line.lstrip(" ")) for line in text.splitlines() if line.strip()}
    return len(indents) > MAX_DEPTH


def _plain(node):
    """A workflows.Node as dicts, lists and text."""
    if node.kind == "map":
        return {key: _plain(value) for key, value, _line in node.value}
    if node.kind == "seq":
        return [_plain(item) for item in node.value]
    parsed = workflows.as_map(node) if node.text().strip().startswith("{") else None
    return _plain(parsed) if parsed is not None else node.text()


def _unpinned(ctx, spec, rel, groups, lock=None, workflow=True, users=()):
    lock = lock or Lockfile()
    found = []
    for _job_id, job in groups:
        if workflows.never_runs(job.get("if")):
            continue        # `if: false`: the job, and every step in it, never runs
        steps = workflows.steps(job)
        for node in [job] + steps:
            uses = node.get("uses")
            if uses is None or not unpinned_ref(uses.text()) or workflows.never_runs(node.get("if")):
                continue
            # The lockfile locks the actions steps use; it does not pin a job's reusable workflow or an image.
            if node is not job and not uses.text().strip().startswith("docker://") and lock.locks(
                    rel, uses.text(), workflow, users):
                continue
            found.append((node.key_line("uses"), uses.text()))
    if not found:
        return None
    found.sort()
    names = ", ".join(uses for _line, uses in found)
    note = ""
    if lock.problem:
        note = " %s %s, so it pins nothing." % (LOCKFILE, lock.problem)
    elif lock.present:
        note = " %s does not lock %s for %s." % (LOCKFILE, "it" if len(found) == 1 else "them",
                                                 "this file" if workflow else "every workflow that runs this action")
    return _make(ctx, spec, "unpinned", rel, found[0][0],
                 "%s uses %s by tag or branch, not by commit SHA.%s" % (rel, names, note),
                 lambda here: [
                     trace.step("flaw", "%s is used by a tag or branch its owner can move" % found[0][1], here),
                     trace.step("impact", "If that repository is taken over, the next run pulls the new code and runs "
                                          "it with this job's secrets and token")],
                 [line for line, _uses in found[1:]])


# deploy

_ALIASES = {"firebase-tools": "firebase", "netlify-cli": "netlify", "flyctl": "fly", "@railway/cli": "railway"}
_VERCEL_NOT_DEPLOYS = frozenset(("build", "pull", "env", "link", "login", "logs", "inspect", "dev", "list", "ls"))
_TARGET_FLAGS = frozenset(("--env", "-e", "--environment", "--project", "-P", "--app", "-a", "--alias"))
_NON_PRODUCTION = re.compile(r"(?i)stag|preview|dev|test|qa|sandbox|review|^pr-")
_EVENT_IS = re.compile(r"github\.event_name\s*==\s*['\"](\w+)['\"]")
_EVENT_IS_NOT = re.compile(r"github\.event_name\s*!=\s*['\"](\w+)['\"]")
_CHECK_ONLY = frozenset(("--dry-run", "--dryrun", "--dry_run", "--build-only"))
# github.event.pull_request.merged as the condition, or == true: the job runs only once the pull request is merged
_MERGED = re.compile(r"github\.event\.pull_request\.merged\s*(?:==\s*true\b|$|&&|\))", re.I)


def _non_production(rest):
    """True when a deploy names a target that is not production (--env staging, -P preview, --app x-dev), or only
    checks what it would deploy (--dry-run, --build-only)."""
    for k, word in enumerate(rest):
        name, _sep, value = word.partition("=")
        if name in _CHECK_ONLY and value.lower() not in ("false", "0"):
            return True
        if name in _TARGET_FLAGS:
            value = value or (rest[k + 1] if k + 1 < len(rest) else "")
            if _NON_PRODUCTION.search(value):
                return True
    return False


def _deploy_command(words):
    """The production deploy a command runs, as text, or None."""
    if words and words[0] in _LAUNCHERS:
        words = words[1:]
        while words and words[0].startswith("-"):
            words = words[1:]
    elif len(words) > 2 and words[0] in ("pnpm", "yarn") and words[1] in ("dlx", "exec"):
        words = words[2:]
    if not words:
        return None
    program, rest = re.sub(r"(?<=.)@.*$", "", words[0]), words[1:]
    program = _ALIASES.get(program, program)
    text = " ".join([program] + rest)
    if _non_production(rest):
        return None
    prod = "--prod" in rest or "--production" in rest or "--target=production" in rest or any(
        rest[k] == "--target" and rest[k + 1] == "production" for k in range(len(rest) - 1))
    if program == "vercel":
        return text if prod and not (rest and rest[0] in _VERCEL_NOT_DEPLOYS) else None
    if program == "netlify" and rest[:1] == ["deploy"] and prod:
        return text
    if (program, rest[:1]) in (("firebase", ["deploy"]), ("fly", ["deploy"]),
                               ("wrangler", ["deploy"]), ("wrangler", ["publish"]), ("railway", ["up"])):
        return text
    if program == "supabase" and (rest[:2] == ["db", "push"] or rest[:2] == ["functions", "deploy"]):
        return text
    return None


def _deploy_action(step):
    """The production deploy a deploy action is given, as text, or None."""
    name = workflows.uses_ref(step.get("uses").text() if step.get("uses") is not None else "")[0]
    with_ = workflows.as_map(step.get("with"))
    if with_ is None:
        return None

    def value(key):
        node = with_.get(key)
        return node.text().strip() if node is not None else ""

    if name == "amondnet/vercel-action" and "--prod" in value("vercel-args").split():
        return "%s with vercel-args %s" % (name, value("vercel-args"))
    if name == "nwtgck/actions-netlify" and value("production-deploy").lower() == "true":
        return "%s with production-deploy: true" % name
    if name == "firebaseextended/action-hosting-deploy" and value("channelId") == "live":
        return "%s with channelId: live" % name
    if name == "cloudflare/wrangler-action":
        command = value("command").split()
        if command[:1] in (["deploy"], ["publish"]) and not _non_production(command[1:]):
            return "%s with command: %s" % (name, " ".join(command))
    return None


def _any_branch(doc):
    """The triggers that let any branch start the workflow, as a set of event names."""
    events = workflows.triggers(doc)
    found = {name for name in _ANY_BRANCH if name in events}
    if "push" in events:
        node = events["push"]
        branches, _ignored = workflows.branches(node)
        if branches is None:
            tags_only = node is not None and node.kind == "map" and (
                node.get("tags") is not None or node.get("tags-ignore") is not None)
            if not tags_only:
                found.add("push")
        elif any(pattern.strip() in ("*", "**") for pattern in branches):
            found.add("push")
    return found


def _guarded(condition, open_events, merged_only=frozenset()):
    """True when an if: keeps branches that any branch can start from deploying.

    Every branch of an `||` must keep them out, and one term of an `&&` is enough. A
    github.ref test counts, unless it is negated (`!=`, `!startsWith(...)`). A github.event_name
    check counts when it leaves out every event that any branch can start (push filtered to
    main plus `event_name == 'push'`). A check that the pull request was merged counts when
    every pull-request trigger that is open is in merged_only (filtered to base branches, so
    only code merged into them, and reviewed there, runs)."""
    text = _unwrap(condition or "")
    if not text:
        return False
    branches = _split(text, "||")
    if len(branches) > 1:
        return all(_guarded(branch, open_events, merged_only) for branch in branches)
    terms = _split(text, "&&")
    if len(terms) > 1:
        return any(_guarded(term, open_events, merged_only) for term in terms)
    negated = text.startswith("!") and not text.startswith("!=")
    if _REF_GUARD.search(text) and not negated:
        return True
    if _MERGED.search(text) and not negated \
            and all(event in merged_only for event in open_events if event in _ANY_BRANCH):
        return True
    only = set(_EVENT_IS.findall(text))
    if only and not only & open_events:
        return True
    excluded = set(_EVENT_IS_NOT.findall(text))
    return bool(excluded) and not open_events - excluded


def _split(text, operator):
    """text cut at each operator outside quoted strings and parentheses."""
    parts, depth, quoted, start, k = [], 0, False, 0, 0
    while k < len(text):
        char = text[k]
        if quoted:
            if char == "'":
                if text[k + 1:k + 2] == "'":
                    k += 2
                    continue
                quoted = False
        elif char == "'":
            quoted = True
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif depth == 0 and text.startswith(operator, k):
            parts.append(text[start:k].strip())
            k += len(operator)
            start = k
            continue
        k += 1
    parts.append(text[start:].strip())
    return parts


def _unwrap(text):
    """An `if:` without its ${{ }} and the parentheses around all of it."""
    text = text.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    while text.startswith("(") and _closes(text):
        text = text[1:-1].strip()
    return text


def _closes(text):
    """True when the '(' that starts text is closed by its last character."""
    depth, quoted = 0, False
    for k, char in enumerate(text):
        if quoted:
            quoted = char != "'"
        elif char == "'":
            quoted = True
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return k == len(text) - 1
    return False


def _deploys(ctx, spec, rel, doc, groups):
    open_events = _any_branch(doc)
    if not open_events:
        return []
    trigger = " and ".join(sorted(open_events))
    raw = ctx.read(rel)
    triggers = workflows.triggers(doc)
    merged_only = set()
    for event in _ANY_BRANCH:
        branches = workflows.branches(triggers[event])[0] if event in triggers else None
        if branches and not any(pattern.strip() in ("*", "**") for pattern in branches):
            merged_only.add(event)
    found = []
    for job_id, job in groups:
        if job.get("environment") is not None or _guarded(_condition(job), open_events, merged_only):
            continue
        for step in workflows.steps(job):
            if _guarded(_condition(step), open_events, merged_only):
                continue
            script = step.get("run")
            deploys = []
            if script is not None:
                for words in workflows.commands(script.text()):
                    command = _deploy_command(words)
                    if command is not None:
                        deploys.append((_line_in(raw, script.line, command.split()[0]), command))
                        break
            else:
                command = _deploy_action(step)
                if command is not None:
                    deploys.append((step.key_line("uses"), command))
            for line, command in deploys:
                found.append(_make(
                    ctx, spec, "deploy", rel, line,
                    "%s runs %s in job %s on %s, for any branch, with no branch check or environment."
                    % (rel, command, job_id, trigger),
                    lambda here, command=command: [
                        trace.step("entry", "The workflow runs on %s, which any branch can start" % trigger,
                                   ctx.location(rel, doc.key_line("on") or doc.key_line("true") or 1)),
                        trace.step("flaw", "The job deploys to production: %s" % command, here),
                        trace.step("impact", "A branch nobody reviewed goes live as soon as it is pushed")]))
    return found


def _condition(node):
    """The `if:` of a job or step, or "" when it has none or one that is always true."""
    value = node.get("if")
    return value.text() if value is not None and not workflows.always_true(value) else ""


def _line_in(raw, start, needle):
    lines = raw.replace("\r\n", "\n").split("\n")
    for index in range(max((start or 1) - 1, 0), len(lines)):
        if needle and needle in lines[index]:
            return index + 1
    return start


# persisted

def _persisted(ctx, spec, rel, raw, job_id, job):
    steps = workflows.steps(job)
    for index, step in enumerate(steps):
        uses = step.get("uses").text() if step.get("uses") is not None else ""
        name, ref = workflows.uses_ref(uses)
        if name != "actions/checkout":
            continue
        version = workflows.major_version(ref, workflows.comment_at(raw, step.key_line("uses")))
        with_ = workflows.as_map(step.get("with"))
        keep = with_.get("persist-credentials") if with_ is not None else None
        if version is None or version >= 6 or (keep is not None and keep.text().lower() == "false"):
            continue
        for later in steps[index + 1:]:
            upload = later.get("uses").text() if later.get("uses") is not None else ""
            if workflows.uses_ref(upload)[0] != "actions/upload-artifact" or not _uploads_workspace(later):
                continue
            checkout_line = step.key_line("uses")
            upload_line = later.key_line("uses")
            return _make(ctx, spec, "persisted", rel, checkout_line,
                         "%s job %s checks out with %s, which saves the token in .git/config, then uploads the "
                         "workspace with hidden files." % (rel, job_id, uses),
                         lambda here: [
                             trace.step("flaw", "actions/checkout before v6 saves the job's token in .git/config", here),
                             trace.step("flaw", "The workspace is uploaded with hidden files, .git included",
                                        ctx.location(rel, upload_line)),
                             trace.step("impact", "Anyone who can download the artifact gets a token for the "
                                                  "repository while the job runs")],
                         [upload_line])
    return None


def _uploads_workspace(step):
    with_ = workflows.as_map(step.get("with"))
    if with_ is None or with_.kind != "map":
        return False
    hidden = with_.get("include-hidden-files")
    if hidden is None or hidden.text().lower() != "true":
        return False
    path = with_.get("path")
    entries = [entry.strip() for entry in (path.text() if path is not None else "").split("\n")]
    return any(_WORKSPACE.match(entry) or ".git" in entry.split("/") for entry in entries
               if entry and not entry.startswith("!"))
