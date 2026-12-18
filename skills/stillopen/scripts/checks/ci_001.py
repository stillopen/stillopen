"""CI-001: pull-request code run with the repository's secrets and token ("pwn request").

`pull_request_target`, `workflow_run` and `issue_comment` workflows run with the base
repository's secrets and a token that can write, even for pull requests from forks. A job
in such a workflow is reported when it fetches the pull request's code (a pull-request
ref, also through an env entry) and a later step runs it (a build, install, test or script
command, a tool or action on GitHub's CodeQL list of ones whose files run code, a local
action, a script that github-script loads from the checkout, or a Docker build).

Not reported: actions/checkout v7 and later under pull_request_target and workflow_run,
which refuses fork code unless `allow-unsafe-pr-checkout: true`; jobs that only run after
approval, through their own `if:` or a job they need (maintainers, a label added on a
`labeled`-only trigger, a named person, the pull request's author, a same-repository branch,
a merged pull request, a workflow_run started by a push, an event other than the privileged
one, an environment); jobs where an actions/github-script step that reads the user's
permission fails the job (core.setFailed or throw) before the code runs, or in a job they
need, and likewise a step of an action made to fail unless the user may write
(_GATE_ACTIONS: lannonbr/repo-permission-check-action 2.0.1 or later with `permission:
write` or `admin` and GITHUB_TOKEN in its env; 2.0.0 reads a misspelled input, so its
`permission` is ignored and everyone passes). An `if:` is read as GitHub does: every `||`
branch must be an approval, one `&&` term is enough, and an `if:` with text around its
${{ }} is always true. A job that needs a gated
job is not gated when its `if:` runs it after a failure (always(), failure(), cancelled()).
An actor test against a bot (`github.actor == 'dependabot[bot]'`) is no approval: an outsider
can make Dependabot the actor of their own pull request. Local reusable workflows called
from a privileged workflow, and local composite actions a job runs, are followed under the
caller's triggers; a reusable workflow the project does not hold makes the result "could
not check" when nothing else is found. Local means `./path` or GitHub's self-repository
`$/path`. A `./path` action after the checkout comes from the checked-out code, so running
it runs that code; a `$/path` action comes from the workflow's own commit, so it counts
only when one of its steps runs the checked-out code (a build in the workspace).
"""
import re

from lib import finding, jslex, trace, workflows

CHECK_ID = "CI-001"
PRIVILEGED = ("pull_request_target", "workflow_run", "issue_comment")
_CHECKOUT_REFUSES = ("pull_request_target", "workflow_run")
HEAD_REF = (r"github\.event\.pull_request\.(?:head\.(?:sha|ref)|merge_commit_sha)|github\.head_ref|refs/pull/"
            r"|github\.event\.workflow_run\.(?:head_(?:sha|branch)|head_commit\.id"
            r"|pull_requests(?:\[\d+\]|\.\*)\.head\.(?:sha|ref))"
            r"|steps\.[\w-]+\.outputs\.(?:head_ref|head_sha|head-ref|head-sha|head_branch)")
_HEAD_REPO = re.compile(r"github\.event\.(?:pull_request\.head\.repo|workflow_run\.head_repository)\.full_name")
_LABELS = re.compile(r"contains\(\s*github\.event\.pull_request\.labels")
_ACTOR = re.compile(r"github\.(?:actor|triggering_actor)\s*==|==\s*github\.(?:actor|triggering_actor)\b"
                    r"|contains\([^)]*github\.(?:actor|triggering_actor)")
_APPROVALS = (
    re.compile(r"github\.event\.[\w.]*author_association\s*==|contains\(.*author_association"),
    _LABELS,
    re.compile(r"github\.event\.label\.name\s*=="),
    _ACTOR,
    re.compile(r"github\.event\.pull_request\.user\.login\s*==|==\s*github\.event\.pull_request\.user\.login\b"
               r"|contains\([^)]*github\.event\.pull_request\.user\.login"),
    re.compile(r"github\.event\.[\w.]*head(?:\.repo|_repository)\.full_name\s*==\s*github\.repository\b"
               r"|github\.repository\s*==\s*github\.event\.[\w.]*head(?:\.repo|_repository)\.full_name"),
    re.compile(r"github\.event\.[\w.]*head(?:\.repo|_repository)\.fork\s*==\s*false"),
    re.compile(r"github\.event\.pull_request\.merged(?!\s*[!=]=\s*false)(?!\s*!=)"),
    re.compile(r"github\.event\.workflow_run\.event\s*==\s*['\"](?:push|schedule|workflow_dispatch|release)['\"]"
               r"|github\.event\.workflow_run\.event\s*!=\s*['\"]pull_request['\"]"),
)
_NOT_A_FORK = re.compile(r"!\s*github\.event\.[\w.]*head(?:\.repo|_repository)\.fork\b(?!\s*[!=]=)")
_EVENT_IS = re.compile(r"^(?:github\.event_name\s*==\s*'(\w+)'|'(\w+)'\s*==\s*github\.event_name)$")
_EVENT_IS_NOT = re.compile(r"^(?:github\.event_name\s*!=\s*'(\w+)'|'(\w+)'\s*!=\s*github\.event_name)$")
_STATUS = re.compile(r"\b(?:always|failure|cancelled)\s*\(\s*\)")
# github-script calls and fields that read whether a user may write to the repository
_PERMISSION_READS = frozenset(("getCollaboratorPermissionLevel", "checkCollaborator", "checkMembershipForUser",
                               "getMembershipForUserInOrg", "getMembershipForUser", "author_association"))
_PERMISSION_WORDS = frozenset(("permission", "role_name", "author_association"))
# Actions that fail their step unless the user has a permission: {action: (input, values that require write access,
# first version that reads the input, commits of the releases from it on)}. lannonbr/repo-permission-check-action
# reads the user's level with getCollaboratorPermissionLevel and exits 1 when it ranks below the input's in
# none, read, write, admin (its index.js); an input outside that list ranks below all and lets everyone through.
# 2.0.0 reads the input as "permision", so `permission:` is ignored there; 2.0.1 fixed the name (its CHANGELOG).
_GATE_ACTIONS = {
    "lannonbr/repo-permission-check-action": (
        "permission", frozenset(("write", "admin")), (2, 0, 1),
        frozenset(("d5bc348fee0106380fb71c560dfe39137f957cd3", "2bb8c89ba8bf115c4bfab344d6a6f442b24c9a1f", "master"))),
}
_RUNNERS = frozenset((
    "npm", "npx", "yarn", "pnpm", "pnpx", "bun", "bunx", "node", "deno", "python", "python3", "pip", "pip3", "pipx",
    "poetry", "uv", "uvx", "pytest", "tox", "nox", "make", "cmake", "cargo", "go", "gradle", "mvn", "bundle", "rake",
    "ruby", "composer", "php", "dotnet",
    # GitHub's CodeQL list of commands that run code a checkout holds (poisonable_steps.json, from BoostSecurity's
    # Living Off The Pipeline): their config or input files can run code
    "ant", "asv", "checkov", "eslint", "golangci-lint", "gomplate", "goreleaser", "mdformat", "mkdocs", "msbuild",
    "mypy", "pre-commit", "prettier", "phpstan", "pylint", "rails", "rubocop", "sonar-scanner", "stylelint",
    "terraform", "tflint", "webpack"))
# Commands that run a file only with a flag: java -jar, awk -f, sed -f (the same list)
_RUNS_WITH = {"java": ("-jar",), "awk": ("-f",), "sed": ("-f",)}
# Actions that run code a checkout holds (the same list); ruby/setup-ruby only with bundler-cache: true, when it runs
# bundle install (its README)
_POISONABLE = frozenset(("azure/powershell", "pre-commit/action", "oxsecurity/megalinter",
                         "bridgecrewio/checkov-action", "actions/jekyll-build-pages",
                         "qcastel/github-actions-maven/actions/maven", "sonarsource/sonarcloud-github-action"))
_SHELLS = frozenset(("bash", "sh", "zsh", "source", "."))
_VERSION_ONLY = frozenset(("--version", "-v", "-V", "version"))
_DIR_FLAGS = ("--prefix", "-C", "--cwd", "--dir", "--working-directory", "--manifest-path")
_REQUIRE = re.compile(r"require\(\s*[`'\"](?:\./|\.\./|\$\{\{\s*github\.workspace)|process\.cwd\(\)")
_PLAIN = dict(
    headline="Anyone can open a pull request that runs code with your CI's secrets",
    risk="A CI job builds the code from a pull request while it holds your repository's secrets, so a stranger's "
         "pull request can steal them or change your repository.")


def run(ctx, spec):
    findings = []
    unread = []     # files that could not be read, and "uses:" calls to workflows the project does not hold
    for rel in ctx.files:
        if not (rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml"))):
            continue
        raw = ctx.read(rel)
        try:
            doc = workflows.load(raw)
        except workflows.WorkflowError as exc:
            unread.append("%s (%s)" % (rel, exc))
            continue
        events = workflows.triggers(doc)
        privileged = [name for name in PRIVILEGED if name in events]
        if not privileged:
            continue
        trigger_line = (doc.key_line("on") or doc.key_line("true") or 1)
        entry = trace.step("entry", "The workflow runs on %s, which gets the base repository's secrets and token, "
                                    "also for pull requests from forks" % " and ".join(privileged),
                           ctx.location(rel, trigger_line))
        uses_secrets = any(name != "GITHUB_TOKEN" for name in workflows.secret_names(raw))
        findings.extend(_workflow(ctx, spec, rel, raw, doc, events, HEAD_REF, [entry], uses_secrets, unread, {rel}))
    if not findings and unread:
        files = [item for item in unread if not isinstance(item, tuple)]
        calls = [item for item in unread if isinstance(item, tuple)]
        sentences = ["Could not read %s." % ", ".join(files)] if files else []
        if calls:
            sentences.append("Could not read the reusable workflows %s, which run under a privileged trigger but are "
                             "not in the project." % ", ".join("%s (job %s in %s)" % (uses, job_id, rel)
                                                               for rel, job_id, uses in calls))
        return finding.result(CHECK_ID, "could_not_check", " ".join(sentences))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _workflow(ctx, spec, rel, raw, doc, events, head_pattern, entry_steps, secrets, unread, seen):
    """Findings in one workflow's jobs, run under events (the triggers of the workflow that started it).

    A job that calls a local reusable workflow is followed into it, under the same events; one that calls a
    workflow the project does not hold is noted in unread."""
    found = []
    all_jobs = dict(workflows.jobs(doc))
    for job_id, job in workflows.jobs(doc):
        if _gated(all_jobs, job_id, events):
            continue
        uses = job.get("uses").text().strip() if job.get("uses") is not None else ""
        if uses:
            called = _called_workflow(ctx, uses)
            if called is None:
                unread.append((rel, job_id, uses))
            elif called not in seen:
                found.extend(_follow(ctx, spec, rel, job_id, job, called, events, head_pattern, entry_steps, unread,
                                     seen | {called}))
            continue
        result = _job(ctx, spec, rel, raw, job_id, job, events, _with_env(head_pattern, [doc, job]), entry_steps,
                      secrets or job.get("secrets") is not None)
        if result:
            found.append(result)
        else:
            found.extend(_composites(ctx, spec, rel, job_id, job, events, head_pattern, entry_steps,
                                     secrets or job.get("secrets") is not None, unread, seen))
    return found


def _with_env(head_pattern, nodes):
    """head_pattern, plus the env entries of these nodes (workflow, job, step) that hold a pull-request ref, read
    as `${{ env.NAME }}` or as the shell variable $NAME."""
    names = [name for node in nodes for name, value, _line in workflows.env_entries(node)
             if re.search(head_pattern, value)]
    return head_pattern + "".join(r"|env\.%s\b|\$\{?%s\b" % (re.escape(name), re.escape(name)) for name in names)


def _local_action(ctx, uses):
    """The composite action file a local `uses: ./path` or `uses: $/path` runs, when the project has it, else None."""
    return workflows.local_action_file(ctx.files, uses)


def _composites(ctx, spec, rel, job_id, job, events, head_pattern, entry_steps, secrets, unread, seen):
    """Findings inside the local composite actions a job runs: their steps run in the job, with its event, so a
    composite action that checks out the pull request's code and runs it is the same flaw. An input the step sets
    to a pull-request ref counts as that ref inside the action."""
    found = []
    steps = workflows.steps(job)
    for index, step in enumerate(steps):
        action = _local_action(ctx, step.get("uses").text() if step.get("uses") is not None else "")
        if action is None or action in seen or approved(_condition(step), events):
            continue
        if not _after_failure(step) and any(_permission_gate(item) for item in steps[:index]):
            continue
        raw = ctx.read(action)
        try:
            runs = workflows.as_map(workflows.load(raw).get("runs"))
        except workflows.WorkflowError as exc:
            unread.append("%s (%s)" % (action, exc))
            continue
        if runs is None or runs.get("using") is None or runs.get("using").text().strip() != "composite":
            continue
        with_ = workflows.as_map(step.get("with"))
        names = [key for key, value, _line in with_.value if re.search(head_pattern, value.text())] \
            if with_ is not None else []
        pattern = HEAD_REF + "".join(r"|inputs\.%s\b" % re.escape(name) for name in names)
        trail = entry_steps + [trace.step("entry", "Job %s runs the local action %s, whose steps run in the job"
                                          % (job_id, action), ctx.location(rel, step.key_line("uses") or step.line))]
        result = _job(ctx, spec, action, raw, job_id, runs, events, pattern, trail, secrets)
        if result:
            found.append(result)
        else:
            found.extend(_composites(ctx, spec, action, job_id, runs, events, pattern, trail, secrets, unread,
                                     seen | {action}))
    return found


def approved(condition, events=None):
    """True when an `if:` lets the job or step run only after a maintainer's approval or for trusted code.

    events are the workflow's triggers ({name: Node}); with them, a test that the event is not a privileged one
    counts, and a label's presence counts only when pull_request_target runs on `labeled` alone. Every `||` branch
    must be an approval, and one `&&` term is enough. A negated test (`!contains(...labels...)`) is not an approval,
    and neither is an actor test against a bot (`github.actor == 'dependabot[bot]'`)."""
    text = _unwrap(condition or "")
    if not text:
        return False
    branches = _split(text, "||")
    if len(branches) > 1:
        return all(approved(branch, events) for branch in branches)
    terms = _split(text, "&&")
    if len(terms) > 1:
        return any(approved(term, events) for term in terms)
    return _approval(text, events)


def _approval(text, events):
    """One term of an `if:` (no top-level && or ||) that approves the run."""
    if _NOT_A_FORK.search(text):
        return True
    if events is not None:
        privileged = {name for name in PRIVILEGED if name in events}
        event = _EVENT_IS.match(text)
        if event:
            return (event.group(1) or event.group(2)) not in privileged
        event = _EVENT_IS_NOT.match(text)
        if event:
            return privileged == {event.group(1) or event.group(2)}
    for pattern in _APPROVALS:
        for match in pattern.finditer(text):
            before = text[:match.start()].rstrip()
            if before.endswith("!") and not before.endswith("!="):
                continue
            if before.endswith("(") and before[:-1].rstrip().endswith("!"):
                continue
            if pattern is _ACTOR and "[bot]" in text.lower():
                continue  # an outsider can make a bot (Dependabot) the actor of their own pull request
            if pattern is _LABELS and not _labeled_only(events):
                continue  # the label stays on while new commits are pushed
            return True
    return False


def _labeled_only(events):
    """True unless pull_request_target runs on more than `labeled` (its default types are opened, synchronize and
    reopened), when a label added once still stands for every commit pushed after it."""
    if events is None or "pull_request_target" not in events:
        return True
    node = events["pull_request_target"]
    types = node.get("types") if node is not None and node.kind == "map" else None
    if types is None:
        return False
    names = [item.text() for item in types.value if item.kind == "scalar"] if types.kind == "seq" \
        else workflows.flow_items(types.text())
    return bool(names) and set(names) == {"labeled"}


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
    while text.startswith("(") and _closes_at_end(text):
        text = text[1:-1].strip()
    return text


def _closes_at_end(text):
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


def _condition(node):
    """The `if:` of a job or step, or "" when it has none or one that is always true."""
    value = node.get("if") if node is not None else None
    if value is None or workflows.always_true(value):
        return ""
    return value.text()


def _after_failure(node):
    """True when an `if:` holds a status function that runs the job or step after a failure or skip."""
    value = node.get("if") if node is not None else None
    return value is not None and bool(_STATUS.search(value.text()))


def _needs(job):
    node = job.get("needs")
    if node is None:
        return []
    if node.kind == "seq":
        return [item.text() for item in node.value if item.kind == "scalar"]
    return workflows.flow_items(node.text())


def _gated(all_jobs, job_id, events, seen=None):
    """True when the job, or a job it needs, runs only after approval or through an environment, or a job it
    needs fails when the user may not write. A job that fails or is skipped skips the jobs that need it, unless
    their `if:` runs them anyway (always(), failure(), cancelled()) without asking that it succeeded."""
    seen = set() if seen is None else seen
    if job_id in seen or job_id not in all_jobs:
        return False
    seen.add(job_id)
    job = all_jobs[job_id]
    if job.get("environment") is not None or approved(_condition(job), events):
        return True
    for need in _needs(job):
        if _after_failure(job) and not _requires_success(job, need):
            continue
        if need in all_jobs and (_gated(all_jobs, need, events, seen) or _gate_job(all_jobs[need])):
            return True
    return False


def _requires_success(job, need):
    text = job.get("if").text() if job.get("if") is not None else ""
    return "||" not in text and bool(re.search(r"needs\.%s\.result\s*==\s*'success'" % re.escape(need), text))


def _gate_job(job):
    """True when a job fails, unless the user may write, through a permission-checking github-script step."""
    keep_going = job.get("continue-on-error")
    if keep_going is not None and keep_going.text().strip().lower() != "false":
        return False
    return any(_permission_gate(step) for step in workflows.steps(job))


def _permission_gate(step):
    """True when an actions/github-script step reads the user's permission and fails (core.setFailed or throw)
    under an `if` that tests it, or a step uses an action made to fail unless the user may write (_gate_action). A
    failed step stops the steps after it, unless they run after a failure; it does not when the step has its own
    `if:` (it may be skipped) or continue-on-error."""
    name, ref = workflows.uses_ref(step.get("uses").text() if step.get("uses") is not None else "")
    if (name != "actions/github-script" and name not in _GATE_ACTIONS) or step.get("if") is not None:
        return False
    keep_going = step.get("continue-on-error")
    if keep_going is not None and keep_going.text().strip().lower() != "false":
        return False
    if name in _GATE_ACTIONS:
        return _gate_action(step, name, ref)
    with_ = workflows.as_map(step.get("with"))
    script = with_.get("script") if with_ is not None else None
    tokens = jslex.tokenize(script.text() if script is not None else "")
    if not any(token.kind == "name" and token.value in _PERMISSION_READS for token in tokens):
        return False
    words = _PERMISSION_WORDS | _permission_names(tokens)
    for k, token in enumerate(tokens):
        if not (token.kind == "name" and token.value == "if" and jslex.is_punct(_at(tokens, k + 1), "(")):
            continue
        close = jslex.matching(tokens, k + 1)
        if not any(item.kind == "name" and item.value in words for item in tokens[k + 2:close]):
            continue
        end = _statement_end(tokens, close + 1)
        if _fails(tokens[close + 1:end]):
            return True
        following = _at(tokens, end)
        if following is not None and following.kind == "name" and following.value == "else" \
                and _fails(tokens[end + 1:_statement_end(tokens, end + 1)]):
            return True
    return False


def _gate_action(step, name, ref):
    """True when a step of a permission-check action (_GATE_ACTIONS) requires write access: a version that reads the
    input, the input set to one of its write levels, and GITHUB_TOKEN in the step's env, which the action reads."""
    key, levels, first, commits = _GATE_ACTIONS[name]
    with_ = workflows.as_map(step.get("with"))
    level = with_.get(key) if with_ is not None else None
    env = workflows.as_map(step.get("env"))
    if level is None or level.text().strip() not in levels or env is None or env.get("GITHUB_TOKEN") is None:
        return False
    version = re.match(r"^v?(\d+)\.(\d+)\.(\d+)$", ref)
    return ref in commits or (version is not None and tuple(int(part) for part in version.groups()) >= first)


def _at(tokens, index):
    return tokens[index] if 0 <= index < len(tokens) else None


def _permission_names(tokens):
    """Names a script declares from a permission read (`const { data } = await ...getCollaboratorPermissionLevel`),
    and names declared from those."""
    found = set()
    for _round in range(2):
        for k, token in enumerate(tokens):
            if not (token.kind == "name" and token.value in ("const", "let", "var")):
                continue
            end = _statement_end(tokens, k)
            equals = next((j for j in range(k + 1, end) if jslex.is_punct(tokens[j], "=")), None)
            if equals is None:
                continue
            value = {item.value for item in tokens[equals + 1:end] if item.kind == "name"}
            if value & (_PERMISSION_READS | _PERMISSION_WORDS | found):
                found |= {item.value for item in tokens[k + 1:equals] if item.kind == "name"}
    return found


def _statement_end(tokens, start):
    """The index just past the statement or block that starts at tokens[start]."""
    if start >= len(tokens):
        return len(tokens)
    if jslex.is_punct(tokens[start], "{"):
        return jslex.matching(tokens, start) + 1
    depth = 0
    for j in range(start, len(tokens)):
        token = tokens[j]
        if j > start and depth == 0 and token.line > tokens[j - 1].line and not jslex.is_punct(token, *_GOES_ON):
            return j
        if token.kind == "punct":
            if token.value in jslex.OPEN:
                depth += 1
            elif token.value in jslex.CLOSE:
                if depth == 0:
                    return j
                depth -= 1
            elif token.value == ";" and depth == 0:
                return j + 1
    return len(tokens)


_GOES_ON = (".", "?.", "&&", "||", "??", "?", ":", "+", "-", "*", "/", "=", "==", "===", "!=", "!==", "<", ">",
            "<=", ">=")


def _fails(tokens):
    """True when the tokens throw or call core.setFailed."""
    for k, token in enumerate(tokens):
        if token.kind == "name" and token.value == "throw":
            return True
        if token.kind == "name" and token.value == "core" and jslex.is_punct(_at(tokens, k + 1), ".") \
                and getattr(_at(tokens, k + 2), "value", None) == "setFailed" \
                and jslex.is_punct(_at(tokens, k + 3), "("):
            return True
    return False


def _called_workflow(ctx, uses):
    """The project file a job's `uses:` calls, or None when it is not a local workflow the project holds."""
    rel = workflows.local_path(uses)
    if rel is None or not rel.startswith(".github/workflows/"):
        return None
    return rel if rel in ctx.files else None


def _follow(ctx, spec, caller_rel, caller_id, caller, rel, events, head_pattern, entry_steps, unread, seen):
    """Findings in a local reusable workflow called from a privileged job, read under the caller's triggers."""
    raw = ctx.read(rel)
    try:
        doc = workflows.load(raw)
    except workflows.WorkflowError as exc:
        unread.append("%s (%s)" % (rel, exc))
        return []
    head_inputs = []
    with_ = workflows.as_map(caller.get("with"))
    if with_ is not None:
        head_inputs = [key for key, value, _line in with_.value if re.search(head_pattern, value.text())]
    pattern = HEAD_REF + "".join(r"|inputs\.%s\b" % re.escape(name) for name in head_inputs)
    steps = entry_steps + [trace.step("entry", "Job %s calls %s, which runs with the same trigger" % (caller_id, rel),
                                      ctx.location(caller_rel, caller.line))]
    secrets = caller.get("secrets") is not None or bool(workflows.secret_names(raw))
    return _workflow(ctx, spec, rel, raw, doc, events, pattern, steps, secrets, unread, seen)


def _job(ctx, spec, rel, raw, job_id, job, events, head_pattern, entry_steps, secrets):
    privileged = [name for name in PRIVILEGED if name in events]
    steps = workflows.steps(job)
    for index, step in enumerate(steps):
        fetched = _fetches_head(raw, step, privileged, _with_env(head_pattern, [step]))
        if fetched is None or approved(_condition(step), events):
            continue
        line, what, path, rest = fetched
        runner = _runs_in(raw, step, rest) or _runs_it(raw, steps[index + 1:], path, job, ctx)
        if runner is None or approved(_condition(runner[0]), events):
            continue
        runner_step, runner_line, runner_text = runner
        at = next(k for k, item in enumerate(steps) if item is runner_step)
        if not _after_failure(runner_step) and any(_permission_gate(item) for item in steps[:at]):
            continue
        here = ctx.location(rel, line)
        names = sorted({name for name in workflows.secret_names(raw) if name != "GITHUB_TOKEN"})
        holds = "the job's secrets (%s) and its token" % ", ".join(names) if names else (
            "the secrets passed to it and its token" if secrets else "the repository's token")
        return finding.make_finding(
            spec, [here, ctx.location(rel, runner_line)], "code", key="%s:%s:%d" % (rel, job_id, line),
            actually="%s job %s checks out %s and then runs it (%s), with %s." % (rel, job_id, what, runner_text, holds),
            trace_steps=entry_steps + [
                trace.step("flaw", "This step checks out the pull request's code (%s)" % what, here),
                trace.step("flaw", "A later step runs that code: %s" % runner_text, ctx.location(rel, runner_line)),
                trace.step("impact", "Whoever opens the pull request can change the build scripts to send out %s, "
                                     "or to push changes with the token" % holds)],
            **_PLAIN)
    return None


def _fetches_head(raw, step, privileged, head_pattern):
    """(line, what was checked out, checkout path, the commands after it in the same script) when a step
    fetches pull-request code, else None."""
    uses = step.get("uses").text() if step.get("uses") is not None else ""
    name, ref = workflows.uses_ref(uses)
    with_ = workflows.as_map(step.get("with"))
    if name == "actions/checkout":
        if with_ is None:
            return None
        for key in ("ref", "repository"):
            value = with_.get(key)
            text = value.text() if value is not None else ""
            match = re.search(head_pattern, text) if key == "ref" else _HEAD_REPO.search(text)
            if not match:
                continue
            if _checkout_refuses(raw, step, with_, ref, privileged):
                return None
            path = with_.get("path").text() if with_.get("path") is not None else ""
            line = with_.key_line(key) if with_ is step.get("with") else step.key_line("with")
            return line, match.group(0), path.strip("./"), []
        return None
    script = step.get("run")
    if script is None:
        return None
    found = workflows.commands(script.text())
    for index, words in enumerate(found):
        line_text = " ".join(words)
        if words[:3] == ["gh", "pr", "checkout"] or (
                words[0] == "git" and len(words) > 1 and words[1] in ("fetch", "checkout", "switch", "pull")
                and (re.search(head_pattern, line_text) or re.search(r"\bpull/.+?/(?:head|merge)\b", line_text))):
            return _line_in(raw, script.line, words[0] + " " + words[1]), line_text, "", found[index + 1:]
    return None


def _runs_in(raw, step, rest):
    """(step, line, text) when a command after the fetch, in the same script, runs code; else None."""
    for words in rest:
        if _runs_code(words):
            return step, _line_in(raw, step.get("run").line, words[0] + " " + " ".join(words[1:2])), " ".join(words)
    return None


def _checkout_refuses(raw, step, with_, ref, privileged):
    """actions/checkout v7+ refuses fork code under pull_request_target and workflow_run without the opt-in."""
    if any(name not in _CHECKOUT_REFUSES for name in privileged):
        return False
    version = workflows.major_version(ref, workflows.comment_at(raw, step.key_line("uses") or step.line))
    opt_in = with_.get("allow-unsafe-pr-checkout")
    return version is not None and version >= 7 and not (opt_in is not None and opt_in.text().lower() == "true")


def _under(value, path):
    value = value.strip("\"'")
    value = value[2:] if value.startswith("./") else value
    return value == path or value.startswith(path + "/")


def _command_inside(words, path):
    """True when one command runs inside the checkout folder: its program is there, or a folder flag names it."""
    if _under(words[0], path):
        return True
    for k, word in enumerate(words[1:], start=1):
        for flag in _DIR_FLAGS:
            if word == flag and k + 1 < len(words) and _under(words[k + 1], path):
                return True
            if word.startswith(flag + "=") and _under(word[len(flag) + 1:], path):
                return True
    return False


def _runs_it(raw, steps, path, job, ctx=None, seen=frozenset()):
    """(step, line, text) of the first later step that runs code from the checkout, else None.

    A `./path` action under the checkout comes from it. A `$/path` action comes from the workflow's own commit, so
    it runs the checkout only through its steps, which run in the job's workspace (ctx reads them)."""
    defaults = workflows.as_map(job.get("defaults"))
    default_dir = ""
    run_defaults = workflows.as_map(defaults.get("run")) if defaults is not None else None
    if run_defaults is not None and run_defaults.get("working-directory") is not None:
        default_dir = run_defaults.get("working-directory").text()
    for step in steps:
        uses = step.get("uses").text().strip() if step.get("uses") is not None else ""
        if uses.startswith("./") and (not path or _under(uses, path)):
            return step, step.key_line("uses"), "the local action %s" % uses
        if uses.startswith("$/"):
            inner = _self_action_runs(ctx, uses, path, seen)
            if inner is not None:
                return step, step.key_line("uses"), "the action %s, whose step runs %s" % (uses, inner)
            continue
        name = workflows.uses_ref(uses)[0]
        if name == "docker/build-push-action":
            return step, step.key_line("uses"), "a Docker build of the checked-out code"
        with_ = workflows.as_map(step.get("with"))
        bundler = with_.get("bundler-cache") if with_ is not None else None
        inside = not path or (with_ is not None and any(_under(value.text(), path) for _key, value, _line in with_.value))
        if inside and (name in _POISONABLE or (name == "ruby/setup-ruby" and bundler is not None
                                               and bundler.text().strip().lower() == "true")):
            return step, step.key_line("uses"), "%s, which runs code from the checkout" % uses
        if name == "actions/github-script":
            with_ = workflows.as_map(step.get("with"))
            script = with_.get("script").text() if with_ is not None and with_.get("script") is not None else ""
            if _REQUIRE.search(script) and (not path or path in script):
                return step, step.key_line("uses"), "a script that github-script loads from the checkout"
            continue
        script = step.get("run")
        if script is None:
            continue
        folder = step.get("working-directory").text() if step.get("working-directory") is not None else default_dir
        text = script.text().strip()
        found = workflows.commands(text)
        step_inside = not path or _under(folder, path) or any(
            words[0] == "cd" and len(words) > 1 and _under(words[1], path) for words in found)
        for words in found:
            if _runs_code(words) and (step_inside or _command_inside(words, path)):
                shown = text if "\n" not in text else " ".join(words)
                return step, _line_in(raw, script.line, words[0]), shown
    return None


def _self_action_runs(ctx, uses, path, seen):
    """What a `$/path` composite action's steps run from the checkout (a command, or an action that runs it), or
    None. Its file is the workflow's own, but its steps run in the job's workspace, after the checkout."""
    action = _local_action(ctx, uses) if ctx is not None else None
    if action is None or action in seen:
        return None
    raw = ctx.read(action)
    try:
        runs = workflows.as_map(workflows.load(raw).get("runs"))
    except workflows.WorkflowError:
        return None
    if runs is None or runs.get("using") is None or runs.get("using").text().strip() != "composite":
        return None
    found = _runs_it(raw, workflows.steps(runs), path, runs, ctx, seen | {action})
    return found[2] if found else None


def _runs_code(words):
    program = words[0]
    if all(word in _VERSION_ONLY for word in words[1:]) and len(words) > 1:
        return False
    if program in _RUNNERS:
        return True
    if program in _RUNS_WITH:
        return any(word in _RUNS_WITH[program] for word in words[1:])
    if program == "docker":
        return len(words) > 1 and words[1] in ("build", "buildx", "compose")
    if program in _SHELLS:
        return len(words) > 1 and words[1] != "-c" and not words[1].startswith("-")
    return program.startswith(("./", "../")) or program.endswith((".sh", ".py"))


def _line_in(raw, start, needle):
    """The first line from start on that holds needle (start itself when needle is empty or not found)."""
    if not needle:
        return start
    lines = raw.split("\n")
    for index in range(max(start - 1, 0), len(lines)):
        if needle in lines[index]:
            return index + 1
    return start
