"""CI-001: pull-request code run with the repository's secrets and token ("pwn request").

`pull_request_target`, `workflow_run` and `issue_comment` workflows run with the base
repository's secrets and a token that can write, even for pull requests from forks. A job
in such a workflow is reported when it fetches the pull request's code and a later step
runs it (a build, install, test or script command, a local action, a script that
github-script loads from the checkout, or a Docker build).

Not reported: actions/checkout v7 and later under pull_request_target and workflow_run,
which refuses fork code unless `allow-unsafe-pr-checkout: true`; jobs that only run after
approval, through their own `if:` or a job they need (maintainers, a label, a named actor,
a same-repository branch, a merged pull request, a workflow_run started by a push, an
environment). Local reusable workflows called from a privileged workflow are read one hop
deep, under the caller's triggers.
"""
import re

from lib import finding, trace, workflows

CHECK_ID = "CI-001"
PRIVILEGED = ("pull_request_target", "workflow_run", "issue_comment")
_CHECKOUT_REFUSES = ("pull_request_target", "workflow_run")
HEAD_REF = (r"github\.event\.pull_request\.(?:head\.(?:sha|ref)|merge_commit_sha)|github\.head_ref|refs/pull/"
            r"|github\.event\.workflow_run\.head_(?:sha|branch)"
            r"|steps\.[\w-]+\.outputs\.(?:head_ref|head_sha|head-ref|head-sha|head_branch)")
_HEAD_REPO = re.compile(r"github\.event\.(?:pull_request\.head\.repo|workflow_run\.head_repository)\.full_name")
_APPROVALS = (
    re.compile(r"github\.event\.[\w.]*author_association\s*==|contains\(.*author_association"),
    re.compile(r"contains\(\s*github\.event\.pull_request\.labels|github\.event\.label\.name\s*=="),
    re.compile(r"github\.(?:actor|triggering_actor)\s*==|==\s*github\.(?:actor|triggering_actor)\b"
               r"|contains\([^)]*github\.(?:actor|triggering_actor)"),
    re.compile(r"github\.event\.[\w.]*head(?:\.repo|_repository)\.full_name\s*==\s*github\.repository\b"
               r"|github\.repository\s*==\s*github\.event\.[\w.]*head(?:\.repo|_repository)\.full_name"),
    re.compile(r"github\.event\.[\w.]*head(?:\.repo|_repository)\.fork\s*==\s*false"),
    re.compile(r"github\.event\.pull_request\.merged(?!\s*[!=]=\s*false)(?!\s*!=)"),
    re.compile(r"github\.event\.workflow_run\.event\s*==\s*['\"](?:push|schedule|workflow_dispatch|release)['\"]"
               r"|github\.event\.workflow_run\.event\s*!=\s*['\"]pull_request['\"]"),
)
_NOT_A_FORK = re.compile(r"!\s*github\.event\.[\w.]*head(?:\.repo|_repository)\.fork\b(?!\s*[!=]=)")
_RUNNERS = frozenset((
    "npm", "npx", "yarn", "pnpm", "pnpx", "bun", "bunx", "node", "deno", "python", "python3", "pip", "pip3", "pipx",
    "poetry", "uv", "uvx", "pytest", "tox", "nox", "make", "cmake", "cargo", "go", "gradle", "mvn", "bundle", "rake",
    "ruby", "composer", "php", "dotnet"))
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
    unread = []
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
        all_jobs = dict(workflows.jobs(doc))
        for job_id, job in workflows.jobs(doc):
            if _gated(all_jobs, job_id):
                continue
            called = _called_workflow(ctx, job)
            if called is not None:
                findings.extend(_follow(ctx, spec, rel, job_id, job, called, privileged, entry, unread))
                continue
            found = _job(ctx, spec, rel, raw, job_id, job, privileged, HEAD_REF, [entry],
                         uses_secrets or job.get("secrets") is not None)
            if found:
                findings.append(found)
    if not findings and unread:
        return finding.result(CHECK_ID, "could_not_check", "Could not read %s." % ", ".join(unread))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def approved(condition):
    """True when an `if:` lets the job or step run only after a maintainer's approval or for trusted code.

    A negated test (`!contains(...labels...)`) is not an approval."""
    if _NOT_A_FORK.search(condition or ""):
        return True
    for pattern in _APPROVALS:
        for match in pattern.finditer(condition or ""):
            before = condition[:match.start()].rstrip()
            if before.endswith("!") and not before.endswith("!="):
                continue
            if before.endswith("(") and before[:-1].rstrip().endswith("!"):
                continue
            return True
    return False


def _condition(node):
    value = node.get("if") if node is not None else None
    return value.text() if value is not None else ""


def _needs(job):
    node = job.get("needs")
    if node is None:
        return []
    if node.kind == "seq":
        return [item.text() for item in node.value if item.kind == "scalar"]
    return workflows.flow_items(node.text())


def _gated(all_jobs, job_id, seen=None):
    """True when the job, or a job it needs, runs only after approval or through an environment."""
    seen = set() if seen is None else seen
    if job_id in seen or job_id not in all_jobs:
        return False
    seen.add(job_id)
    job = all_jobs[job_id]
    if job.get("environment") is not None or approved(_condition(job)):
        return True
    return any(_gated(all_jobs, need, seen) for need in _needs(job))


def _called_workflow(ctx, job):
    uses = job.get("uses").text() if job.get("uses") is not None else ""
    if not uses.startswith("./.github/workflows/"):
        return None
    rel = uses[2:].split("@", 1)[0]
    return rel if rel in ctx.files else None


def _follow(ctx, spec, caller_rel, caller_id, caller, rel, privileged, entry, unread):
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
        head_inputs = [key for key, value, _line in with_.value if re.search(HEAD_REF, value.text())]
    pattern = HEAD_REF + "".join(r"|inputs\.%s\b" % re.escape(name) for name in head_inputs)
    steps = [entry, trace.step("entry", "Job %s calls %s, which runs with the same trigger" % (caller_id, rel),
                               ctx.location(caller_rel, caller.line))]
    secrets = caller.get("secrets") is not None or bool(workflows.secret_names(raw))
    all_jobs = dict(workflows.jobs(doc))
    found = []
    for job_id, job in workflows.jobs(doc):
        if _gated(all_jobs, job_id):
            continue
        result = _job(ctx, spec, rel, raw, job_id, job, privileged, pattern, steps, secrets)
        if result:
            found.append(result)
    return found


def _job(ctx, spec, rel, raw, job_id, job, privileged, head_pattern, entry_steps, secrets):
    steps = workflows.steps(job)
    for index, step in enumerate(steps):
        fetched = _fetches_head(raw, step, privileged, head_pattern)
        if fetched is None or approved(_condition(step)):
            continue
        line, what, path, rest = fetched
        runner = _runs_in(raw, step, rest) or _runs_it(raw, steps[index + 1:], path, job)
        if runner is None or approved(_condition(runner[0])):
            continue
        _runner_step, runner_line, runner_text = runner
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


def _runs_it(raw, steps, path, job):
    """(step, line, text) of the first later step that runs code from the checkout, else None."""
    defaults = workflows.as_map(job.get("defaults"))
    default_dir = ""
    run_defaults = workflows.as_map(defaults.get("run")) if defaults is not None else None
    if run_defaults is not None and run_defaults.get("working-directory") is not None:
        default_dir = run_defaults.get("working-directory").text()
    for step in steps:
        uses = step.get("uses").text() if step.get("uses") is not None else ""
        if uses.startswith("./") and (not path or _under(uses, path)):
            return step, step.key_line("uses"), "the local action %s" % uses
        name = workflows.uses_ref(uses)[0]
        if name == "docker/build-push-action":
            return step, step.key_line("uses"), "a Docker build of the checked-out code"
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


def _runs_code(words):
    program = words[0]
    if all(word in _VERSION_ONLY for word in words[1:]) and len(words) > 1:
        return False
    if program in _RUNNERS:
        return True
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
