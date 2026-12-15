"""SEC-003: secret-scanning blind spots.

- allowlist: a gitleaks config (.gitleaks.toml or gitleaks.toml) whose allowlist path entry,
  an unanchored regular expression, matches real project files (not tests, docs,
  lockfiles, vendored code or images), or matches every path. Both the [allowlist] table
  and the newer [[allowlists]] tables are read, per-rule allowlists included;
- ci: a CI step that runs gitleaks, trufflehog, detect-secrets or ggshield but cannot fail
  the build: continue-on-error, `|| true`, `--exit-code 0`, `if: false`, trufflehog run
  from the command line without --fail (it exits 0 on findings without it; the official
  action passes --fail), or the scanner piped into another command (`gitleaks detect | tee
  log`) by a shell without pipefail: GitHub's default on Linux and macOS, `bash -e {0}`,
  and `sh`, but not `shell: bash`, which adds `-o pipefail` (_pipefail).
"""
import re

from lib import events, finding, trace, workflows

CHECK_ID = "SEC-003"
SCANNERS = ("gitleaks", "trufflehog", "detect-secrets", "ggshield")
_CONFIG = re.compile(r"(?:^|/)\.?gitleaks\.toml$")
_TABLE = re.compile(r"^\s*\[\[?\s*([A-Za-z0-9_.]+)\s*\]\]?\s*(?:#.*)?$")
_STRING = re.compile(r"'''(.*?)'''|\"\"\"(.*?)\"\"\"|'([^'\n]*)'|\"((?:[^\"\\\n]|\\.)*)\"", re.S)
_SKIP_EXTS = (".md", ".rst", ".adoc", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".pdf", ".woff",
              ".woff2", ".ttf", ".otf", ".zip", ".gz", ".mp4", ".mov", ".lock")
_SKIP_DIRS = ("docs/", "doc/", "vendor/", "third_party/", "third-party/")
_TEST_DATA = re.compile(r"(?:^|/)(?:__snapshots__|testdata|test-data|test_data|fixtures|__fixtures__|mocks|__mocks__)/")
_ENV_TEMPLATE = re.compile(r"^\.env.*\.(?:example|sample|template|dist|defaults?)$")
_FAIL_FLAG = re.compile(r"--fail(?![-\w])")
_LOCKFILES = frozenset(("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
                        "Cargo.lock", "go.sum", "composer.lock", "Gemfile.lock"))
_SWALLOW = re.compile(r"\|\|\s*(?:true|:|exit\s+0)\b|;\s*exit\s+0\b")
_PIPE = re.compile(r"(?<!\|)\|(?!\|)")
_QUOTED = re.compile(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"")
_PLAIN = {
    "allowlist": dict(
        headline="Your secret scanner skips files that can hold secrets",
        risk="An entry in your secret scanner's settings also hides real files from it, so a key committed there "
             "would not be caught."),
    "ci": dict(
        headline="Your secret scan can never fail the build",
        risk="Your CI runs a secret scanner but carries on whatever it finds, so a committed key does not stop the "
             "change."),
}
_PLAIN["pipe"] = dict(_PLAIN["ci"], fix_prompt=(
    "Fix {check_id}: in {path} line {line}, let the scan step fail the build: set `shell: bash` on the step, which "
    "GitHub runs with pipefail, or stop piping the scanner's output into another command."))


def run(ctx, spec):
    findings = []
    for rel in ctx.files:
        if _CONFIG.search(rel) and not events.is_test(rel):
            findings += _allowlist(ctx, spec, rel)
    unread = []
    for rel in ctx.files:
        if rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
            try:
                doc = workflows.load(ctx.read(rel))
            except workflows.WorkflowError as exc:
                unread.append("%s (%s)" % (rel, exc))
                continue
            findings += _ci(ctx, spec, rel, doc)
    if not findings and unread:
        return finding.result(CHECK_ID, "could_not_check", "Could not read %s." % ", ".join(unread))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _unescape(text):
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), text)


def allowlist_paths(text):
    """(pattern, line) for every path entry of an allowlist table in a gitleaks config."""
    found, table = [], ""
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        header = _TABLE.match(line)
        if header:
            table = header.group(1)
            i += 1
            continue
        if table.split(".")[-1] in ("allowlist", "allowlists") and re.match(r"^\s*paths\s*=", line):
            start = i
            block = line.split("=", 1)[1]
            while block.count("[") > block.count("]") and i + 1 < len(lines):
                i += 1
                block += "\n" + lines[i]
            offset = len(line) - len(line.split("=", 1)[1])
            source = "\n".join(lines[start:i + 1])
            for match in _STRING.finditer(block):
                literal, multi, single, basic = match.groups()
                pattern = literal if literal is not None else multi if multi is not None else \
                    single if single is not None else _unescape(basic)
                position = offset + match.start()
                found.append((pattern, start + 1 + source[:position].count("\n")))
        i += 1
    return found


def _real(rel, config):
    """True for files a scanner must read: not tests or test data, docs, lockfiles, vendored code, images or env
    templates such as .env.example."""
    base = rel.rsplit("/", 1)[-1]
    return not (rel == config or events.is_test(rel) or rel.endswith(_SKIP_EXTS) or base in _LOCKFILES
                or rel.startswith(_SKIP_DIRS) or rel.startswith(".git/") or _TEST_DATA.search(rel)
                or _ENV_TEMPLATE.search(base))


def _allowlist(ctx, spec, rel):
    findings = []
    real = [path for path in ctx.files if _real(path, rel)]
    for pattern, line in allowlist_paths(ctx.read(rel)):
        try:
            compiled = re.compile(pattern)
        except re.error:
            continue
        everything = compiled.search("") is not None
        hidden = [path for path in real if compiled.search(path)]
        if not everything and not hidden:
            continue
        here = ctx.location(rel, line)
        what = "every file" if everything else ", ".join(hidden[:3]) + (
            " and %d more" % (len(hidden) - 3) if len(hidden) > 3 else "")
        findings.append(finding.make_finding(
            spec, [here], "code", key="allowlist:%d" % line,
            actually="The gitleaks allowlist entry %s in %s also hides %s." % (pattern, rel, what),
            trace_steps=[trace.step("flaw", "The allowlist entry %s matches anywhere in a path" % pattern, here),
                         trace.step("impact", "A key committed to %s would never be reported" % what)],
            **_PLAIN["allowlist"]))
    return findings


def _scanner(step):
    uses = step.get("uses").text().lower() if step.get("uses") is not None else ""
    run_text = step.get("run").text() if step.get("run") is not None else ""
    if uses.startswith(("gitleaks/", "trufflesecurity/trufflehog", "gitguardian/ggshield")):
        return uses.split("@")[0], None
    logical = re.sub(r"\\\n\s*", " ", run_text).split("\n")
    for name in SCANNERS:
        pattern = re.compile(r"(?:^|[\s;&|(/])%s(?:\s|$)" % re.escape(name))
        lines = [line for line in logical if pattern.search(line)]
        if lines:
            return name, "\n".join(lines)
    return None, None


def _piped(run_text, name):
    """True when a scanner's command line pipes its output into another command (`gitleaks detect | tee log`), quoted
    text aside, so the pipeline's exit code is the last command's."""
    pattern = re.compile(r"(?:^|[\s;&|(/])%s(?:\s|$)" % re.escape(name))
    for line in run_text.split("\n"):
        found = pattern.search(line)
        if found and _PIPE.search(_QUOTED.sub("''", line[found.end():])):
            return True
    return False


def _shell(doc, job, step):
    """The shell a run step uses: its own, else its job's defaults.run.shell, else the workflow's."""
    for node in (step, job, doc):
        value = node.get("shell")
        if node is not step:
            defaults = workflows.as_map(node.get("defaults"))
            run = workflows.as_map(defaults.get("run")) if defaults is not None else None
            value = run.get("shell") if run is not None else None
        if value is not None and value.text().strip():
            return value.text().strip()
    return None


def _scalars(node):
    if node is None:
        return []
    if node.kind == "scalar":
        return [node.text()]
    return [text for item in node.items() for text in _scalars(item[1] if isinstance(item, tuple) else item)]


def _pipefail(doc, job, step):
    """True when a step's pipelines fail with any command in them, or the analysis cannot say they do not. GitHub's
    shells (workflow syntax, jobs.<job_id>.steps[*].shell): `bash` runs `bash --noprofile --norc -eo pipefail {0}`;
    `sh` runs `sh -e {0}`, and so does a Linux or macOS runner's default, `bash -e {0}`, both without pipefail. pwsh,
    PowerShell (the Windows default), cmd, python and other shells are not read as hiding the scanner's code. A
    script that sets pipefail itself, or reads PIPESTATUS, counts too."""
    script = step.get("run").text() if step.get("run") is not None else ""
    if "pipefail" in script or "PIPESTATUS" in script:
        return True
    shell = _shell(doc, job, step)
    if shell is None:
        runs_on = " ".join(_scalars(job.get("runs-on"))).lower()
        return "windows" in runs_on
    if shell == "bash" or "pipefail" in shell:
        return True
    words = shell.split()
    program = words[0].rsplit("/", 1)[-1] if words else ""
    return not (shell == "sh" or ("{0}" in shell and program in ("bash", "sh", "dash", "zsh")))


def _ci(ctx, spec, rel, doc):
    findings = []
    for job_id, job in workflows.jobs(doc):
        job_ignores = job.get("continue-on-error") is not None and job.get("continue-on-error").text() == "true"
        for step in workflows.steps(job):
            name, run_text = _scanner(step)
            if name is None:
                continue
            reason, line, plain = None, None, _PLAIN["ci"]
            if step.get("continue-on-error") is not None and step.get("continue-on-error").text() == "true":
                reason, line = "continue-on-error is set, so its result is ignored", step.key_line("continue-on-error")
            elif job_ignores:
                reason, line = "the job sets continue-on-error, so its result is ignored", job.key_line("continue-on-error")
            elif step.get("if") is not None and step.get("if").text().replace(" ", "") in ("false", "${{false}}"):
                reason, line = "it is switched off with if: false", step.key_line("if")
            elif run_text is not None and _SWALLOW.search(run_text):
                reason, line = "its exit code is swallowed", step.key_line("run")
            elif run_text is not None and name == "gitleaks" and re.search(r"--exit-code[=\s]+0\b", run_text):
                reason, line = "--exit-code 0 makes it succeed even when it finds secrets", step.key_line("run")
            elif run_text is not None and name == "trufflehog" and not _FAIL_FLAG.search(run_text):
                reason, line = "trufflehog exits 0 on findings unless --fail is given", step.key_line("run")
            elif run_text is not None and _piped(run_text, name) and not _pipefail(doc, job, step):
                reason, line = ("its output is piped into another command and the shell runs without pipefail, so "
                                "the step gets that command's exit code"), step.key_line("run")
                plain = _PLAIN["pipe"]
            if reason is None:
                continue
            here = ctx.location(rel, line)
            findings.append(finding.make_finding(
                spec, [here], "code", key="ci:%d" % line,
                actually="The %s step in job %s of %s cannot fail the build: %s." % (name, job_id, rel, reason),
                trace_steps=[trace.step("flaw", "The %s scan cannot fail the build: %s" % (name, reason), here),
                             trace.step("impact", "A change that commits a key still goes through")],
                **plain))
    return findings
