"""CI-007: a build that may change the lockfile, and audit exceptions with no end.

- lockfile, low: a build installs dependencies with a command that may resolve versions the lockfile does not hold,
  while the lockfile is committed. In a CI file (GitHub Actions, GitLab, Bitbucket, CircleCI, Azure Pipelines,
  Codemagic, Bitrise): `npm install` or `npm i` with no package named (npm ci fails instead of changing the lock),
  Yarn 1's `yarn` or `yarn install` without --frozen-lockfile or --pure-lockfile, and `--no-frozen-lockfile` with
  pnpm in a file that never asks for a frozen lockfile. Yarn 2 and later and pnpm refuse to change the lockfile on CI
  by themselves, so their plain install passes there. In a Dockerfile or a
  Fastlane lane, where nothing says it is CI, pnpm and every Yarn need --frozen-lockfile or --immutable too, and the
  lockfile counted is one in the build file's folder or above it. A command that only rewrites the lockfile
  (--lockfile-only) is left alone: it is how a lockfile is updated on purpose.
- exceptions, low: advisories an audit is told to accept with nothing that ends the acceptance: an audit-ci allowlist
  entry or a .nsprc exception with no expiry, an osv-scanner.toml IgnoredVulns entry with no effectiveUntil, a
  .trivyignore line with no exp: and a .trivyignore.yaml entry with no expired_at, and the lists that cannot expire
  (Yarn's npmAuditIgnoreAdvisories, pnpm's audit ignore lists, dependency-review-action's allow-ghsas, pip-audit's
  --ignore-vuln) unless a date on the line or the one above says when it was reviewed.

Whether an advisory was withdrawn or fixed is not looked up: the check reads the repository only.
"""
import json
import posixpath
import re

from lib import events, finding, routedata, trace, workflows

CHECK_ID = "CI-007"
_CI = re.compile(r"^(?:\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|bitbucket-pipelines\.ya?ml|codemagic\.ya?ml|"
                 r"bitrise\.ya?ml|\.circleci/config\.ya?ml|azure-pipelines\.ya?ml)$")
_LOCAL = re.compile(r"(?:^|/)(?:Dockerfile[^/]*|[^/]+\.Dockerfile|Containerfile|fastlane/Fastfile)$")
_LOCKS = {"npm": ("package-lock.json", "npm-shrinkwrap.json"), "yarn": ("yarn.lock",), "pnpm": ("pnpm-lock.yaml",)}
_FROZEN = frozenset(("--frozen-lockfile", "--immutable", "--frozen-lockfile=true", "--immutable=true", "--pure-lockfile",
                     "--lockfile-only"))
_DATE = re.compile(r"\b20\d\d-\d\d-\d\d\b|\b(?:until|review(?:ed)?|expires?)\b", re.I)
_ADVISORY = re.compile(r"\b(?:GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|CVE-\d{4}-\d{4,}|PYSEC-\d{4}-\d+|GO-\d{4}-\d+|"
                       r"RUSTSEC-\d{4}-\d+|\d{6,7})\b")
_PLAIN = {
    "lockfile": dict(
        headline="Your release build can install different versions than you tested",
        risk="A build installs dependencies with a command that may pick versions the lockfile does not hold, so what "
             "ships is not what you tested, and a bad release of a dependency can slip in."),
    "exceptions": dict(
        severity="low",
        headline="Known vulnerabilities are accepted with no date to look at them again",
        risk="Your dependency audit is told to ignore some advisories forever, so nobody is asked again when a fix "
             "comes out or the risk changes.",
        should="Each advisory an audit accepts has an expiry or a review date, and a reason.",
        fix_prompt="Fix {check_id}: in {path} line {line}, give each accepted advisory an expiry date (audit-ci "
                   "\"expiry\", .nsprc \"expiry\", osv-scanner \"effectiveUntil\", Trivy \"exp:\" or \"expired_at\"), "
                   "or a dated comment saying when it was last reviewed and why it does not apply. Remove the ones "
                   "whose fix you have installed."),
}


def run(ctx, spec):
    files = set(ctx.files)
    locks = {manager: sorted(rel for rel in files if posixpath.basename(rel) in names) for manager, names in _LOCKS.items()}
    berry = _berry(ctx, files)
    findings = []
    for rel in sorted(files):
        on_ci = bool(_CI.match(rel))
        if on_ci or _LOCAL.search(rel):
            text = ctx.read(rel)
            folders = _working_dirs(text) if rel.startswith(".github/") else {}
            found = _installs(text, on_ci, locks, berry, folders, None if on_ci else rel)
            if found:
                findings.append(_lockfile_finding(ctx, spec, rel, found, locks))
        listed = _exceptions(ctx, rel)
        if listed:
            findings.append(_exception_finding(ctx, spec, rel, listed))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _beside(build, lock):
    """True when the lockfile is in the build file's folder or one above it: what a Dockerfile copies in."""
    folder = posixpath.dirname(build)
    if folder.endswith("fastlane"):
        folder = posixpath.dirname(folder)
    where = posixpath.dirname(lock)
    return where == "" or folder == where or folder.startswith(where + "/")


def _berry(ctx, files):
    """True when the project uses Yarn 2 or later."""
    if ".yarnrc.yml" in files:
        return True
    try:
        data = json.loads(ctx.read("package.json")) if "package.json" in files else {}
    except ValueError:
        return False
    manager = data.get("packageManager") if isinstance(data, dict) else None
    return isinstance(manager, str) and re.match(r"yarn@[2-9]", manager) is not None


def _working_dirs(text):
    """{line of a run script: the working directory it runs in} for a GitHub workflow."""
    try:
        doc = workflows.load(text)
    except workflows.WorkflowError:
        return {}
    found = {}
    for _name, job in workflows.jobs(doc):
        defaults = workflows.as_map(job.get("defaults"))
        default = workflows.as_map(defaults.get("run")) if defaults is not None else None
        default = default.get("working-directory") if default is not None else None
        for step in workflows.steps(job):
            script, folder = step.get("run"), step.get("working-directory") or default
            if script is not None and folder is not None and folder.text():
                for line in range(script.line, script.line + (script.text() or "").count("\n") + 2):
                    found[line] = folder.text().strip().lstrip("./").rstrip("/")
    return found


def _locks_for(locks, folder, build):
    """The lockfiles a command uses: those of its working directory, or of the build file's folder and above."""
    if folder is not None:
        return {manager: [lock for lock in found if posixpath.dirname(lock) == folder] for manager, found in locks.items()}
    if build is not None:
        return {manager: [lock for lock in found if _beside(build, lock)] for manager, found in locks.items()}
    return locks


def _installs(text, on_ci, all_locks, berry, folders, build):
    """[(line, command, why)] for the installs of a build file that may change the lockfile."""
    found, frozen = [], False
    for number, raw in enumerate(text.splitlines(), 1):
        locks = _locks_for(all_locks, folders.get(number), build)
        line = re.sub(r"^\s*(?:-\s+)?(?:run:|script:|RUN\b|sh\(|- script:)?\s*", "", raw)
        if raw.lstrip().startswith("#"):
            continue
        for words in workflows.commands(line.strip("\"')")):
            words = [word.rstrip("\"');,") for word in words]
            if not words:
                continue
            tool, rest = words[0], words[1:]
            flags = {word for word in rest if word.startswith("-")}
            args = [word for word in rest if not word.startswith("-")]
            if tool in ("pnpm", "yarn") and flags & _FROZEN:
                frozen = True
            why = None
            if tool == "npm" and args[:1] in (["install"], ["i"]) and len(args) == 1 \
                    and not flags & {"-g", "--global", "--package-lock-only"} and locks["npm"]:
                why = "npm install may resolve versions package-lock.json does not hold; npm ci installs exactly what it holds"
            elif tool == "yarn" and (not args or args[:1] == ["install"]) and not flags & _FROZEN and locks["yarn"] \
                    and (not berry or not on_ci) and not flags & {"--version", "-v", "--help"}:
                why = "yarn install may resolve versions yarn.lock does not hold"
            elif tool == "pnpm" and args[:1] in (["install"], ["i"]) and len(args) == 1 and locks["pnpm"] \
                    and "--lockfile-only" not in flags \
                    and ("--no-frozen-lockfile" in flags and not frozen or not on_ci and not flags & _FROZEN):
                why = "pnpm install %s may resolve versions pnpm-lock.yaml does not hold" % (
                    "--no-frozen-lockfile" if "--no-frozen-lockfile" in flags else "outside CI")
            if why:
                found.append((number, " ".join(words), why))
    return found


def _lockfile_finding(ctx, spec, rel, found, locks):
    places = [ctx.location(rel, line) for line, _command, _why in found[:6]]
    steps = [trace.step("flaw", "`%s`: %s" % (command, why), ctx.location(rel, line)) for line, command, why in found[:6]]
    steps.append(trace.step("impact", "The build can ship versions that were never tested, or a release published minutes before"))
    return finding.make_finding(
        spec, places, "code", key="lockfile", trace_steps=steps,
        actually="%s installs dependencies with `%s`, which may install versions the committed lockfile does not hold%s." % (
            rel, found[0][1], " (%d places)" % len(found) if len(found) > 1 else ""), **_PLAIN["lockfile"])


# Audit exceptions

def _exceptions(ctx, rel):
    """[(line, advisory)] the file accepts with nothing that ends it."""
    name = posixpath.basename(rel)
    if events.is_test(rel) or "node_modules/" in rel:
        return []
    text = ctx.read(rel) if name in (".nsprc", "osv-scanner.toml", ".trivyignore", ".trivyignore.yaml", ".yarnrc.yml",
                                     "pnpm-workspace.yaml", "package.json") or name.startswith("audit-ci.json") \
        or _CI.match(rel) else ""
    if not text:
        return []
    lines = text.splitlines()
    if name.startswith("audit-ci.json"):
        return _audit_ci(routedata._jsonc(text), lines)
    if name == ".nsprc":
        return _nsprc(text, lines)
    if name == "osv-scanner.toml":
        return _toml_blocks(lines, "[[IgnoredVulns]]", ("effectiveUntil", "ignoreUntil"))
    if name == ".trivyignore":
        return [(n, line.split()[0]) for n, line in enumerate(lines, 1)
                if line.strip() and not line.lstrip().startswith("#") and "exp:" not in line]
    if name == ".trivyignore.yaml":
        return _yaml_entries(lines)
    if name in (".yarnrc.yml", "pnpm-workspace.yaml", "package.json"):
        keys = {".yarnrc.yml": ("npmAuditIgnoreAdvisories",), "pnpm-workspace.yaml": ("ignore", "ignoreGhsas", "ignoreCves"),
                "package.json": ("ignoreGhsas", "ignoreCves")}[name]
        return _listed(lines, keys)
    return _listed(lines, ("allow-ghsas",)) + [
        (n, advisory) for n, line in enumerate(lines, 1) for advisory in re.findall(r"--ignore-vuln[ =](\S+)", line)
        if not _reviewed(lines, n)]


def _reviewed(lines, number):
    return any(_DATE.search(lines[n - 1]) for n in (number, number - 1) if 0 < n <= len(lines))


def _line_of(lines, value):
    return next((n for n, line in enumerate(lines, 1) if value in line), 1)


def _audit_ci(data, lines):
    entries = data.get("allowlist") if isinstance(data, dict) else None
    found = []
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, str):
            found.append((_line_of(lines, entry), entry))
        elif isinstance(entry, dict):
            for key, value in entry.items():
                if not (isinstance(value, dict) and value.get("expiry")):
                    found.append((_line_of(lines, key), key))
    return [(line, advisory) for line, advisory in found if not _reviewed(lines, line)]


def _nsprc(text, lines):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    found = []
    for key, value in data.items() if isinstance(data, dict) else []:
        if _ADVISORY.search(key) and not (isinstance(value, dict) and value.get("expiry")):
            found.append((_line_of(lines, '"%s"' % key), key))
    return found


def _toml_blocks(lines, header, ends):
    found, block = [], None
    for number, line in enumerate(lines + ["["], 1):
        stripped = line.strip()
        if stripped.startswith("["):
            if block and block[1] and not block[2]:
                found.append((block[0], block[1]))
            block = [number, None, False] if stripped == header else None
            continue
        if block is not None:
            match = re.match(r"id\s*=\s*[\"']([^\"']+)", stripped)
            if match:
                block[1] = match.group(1)
            if any(re.match(r"%s\s*=" % end, stripped) for end in ends):
                block[2] = True
    return found


def _yaml_entries(lines):
    found, entry = [], None
    for number, line in enumerate(lines + ["- id: end"], 1):
        match = re.match(r"\s*-\s+id:\s*[\"']?([^\"'\s#]+)", line)
        if match:
            if entry and not entry[2]:
                found.append((entry[0], entry[1]))
            entry = [number, match.group(1), False]
        elif entry and re.match(r"\s*expired_at:", line):
            entry[2] = True
    return found[:-1] if found and found[-1][1] == "end" else found


def _listed(lines, keys):
    """[(line, advisory)] under a YAML or JSON key that holds a list of advisories, each not dated."""
    found, inside, indent = [], False, 0
    for number, line in enumerate(lines, 1):
        key = re.match(r"(\s*)[\"']?([\w-]+)[\"']?\s*:(.*)$", line)
        if key and key.group(2) in keys:
            inside, indent = True, len(key.group(1))
            found += [(number, advisory) for advisory in _ADVISORY.findall(key.group(3)) if not _reviewed(lines, number)]
            continue
        if inside:
            depth = len(line) - len(line.lstrip())
            if line.strip() and depth <= indent and not line.strip().startswith(("-", "]", "#")):
                inside = False
                continue
            found += [(number, advisory) for advisory in _ADVISORY.findall(line) if not _reviewed(lines, number)]
    return found


def _exception_finding(ctx, spec, rel, listed):
    places = [ctx.location(rel, line) for line, _advisory in listed[:6]]
    shown = ", ".join(advisory for _line, advisory in listed[:6]) + (" and %d more" % (len(listed) - 6) if len(listed) > 6 else "")
    steps = [trace.step("setting", "%s is accepted with no expiry or review date" % advisory, ctx.location(rel, line))
             for line, advisory in listed[:6]]
    steps.append(trace.step("impact", "The audit stays quiet about them for good, fixed or not"))
    return finding.make_finding(spec, places, "code", key="exceptions", trace_steps=steps,
                                actually="%s accepts %s with nothing that ends it." % (rel, shown), **_PLAIN["exceptions"])
