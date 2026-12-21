"""Measure the checks on real repositories: which findings are true, which are false, and which are new.

A benchmark folder, kept outside this repository, holds:

    corpus.json     the repositories, each pinned to a commit and put in a set:
                    {"repos": [{"name": "acme__shop", "url": "https://github.com/acme/shop",
                                "commit": "<40 hex digits>", "set": "tuning"}]}
    labels/*.json   verdicts on findings, each file a list of
                    {"repo", "check", "path", "line", "verdict": "TP" or "FP", "reason", "cause", "confirmed"}
                    where "confirmed": true says a person checked the verdict, not only drafted it, and an "id"
                    (the finding's own, from the run) tells apart findings at one place, such as two routes
                    that call one helper
    repos/<name>/   the clones, made by fetch
    runs/*.json     what each run found, written by run
    history.jsonl   one line for each run scored with --record: counts by set and by check

Keep the folder out of this repository: the labels describe flaws in other people's code that may not be fixed yet.

A repository's set says what it is for. Fix false positives against "tuning" repositories. Label "held-out" ones
before changing any check and never tune against them, so their precision stays an honest estimate; once a fix is
made for one, move it to "tuning".

    py -3 tools/bench_checks.py --bench DIR add https://github.com/acme/shop [--set held-out]
    py -3 tools/bench_checks.py --bench DIR fetch
    py -3 tools/bench_checks.py --bench DIR run [NAME ...]
    py -3 tools/bench_checks.py --bench DIR score [RUN] [--record] [--todo FILE]

--bench defaults to $STILLOPEN_BENCH. fetch clones over HTTPS only, at the pinned commit, with hooks, submodules,
LFS downloads and symbolic links off; nothing in a clone is ever run. run uses the deterministic checks alone
(run_checks.py), so it needs no tokens and no network. score matches each finding to the label for its repository,
check, file and line, and exits 1 when a labelled true positive is no longer reported, a repository could not be
scanned, or a check failed.
"""
import argparse
import concurrent.futures
import datetime
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNNER = os.path.join(ROOT, "skills", "stillopen", "scripts", "run_checks.py")
SETS = ("tuning", "held-out")
VERDICTS = ("TP", "FP")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
URL = re.compile(r"^https://[A-Za-z0-9.-]+(?::\d+)?/[A-Za-z0-9._~/-]+$")
CHECK = re.compile(r"^[A-Z]+-\d{3}$")
TIMEOUT = 900


class BenchError(Exception):
    """A benchmark folder, corpus, label or run file that cannot be used; the message says why."""


# Files ------------------------------------------------------------------------------------------------------------

def load_json(path, what):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        raise BenchError("%s not found: %s" % (what, path))
    except (OSError, ValueError) as exc:
        raise BenchError("%s is not readable JSON: %s (%s)" % (what, path, exc))


def write_json(path, data):
    """Write through a new file renamed into place, so a run cut short leaves the old file whole."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, indent=1, sort_keys=True, ensure_ascii=False)
        handle.write("\n")
    os.replace(temporary, path)


def load_corpus(bench):
    data = load_json(os.path.join(bench, "corpus.json"), "The corpus")
    repos = data.get("repos") if isinstance(data, dict) else None
    if not isinstance(repos, list):
        raise BenchError('corpus.json needs a list under "repos"')
    seen = set()
    for index, repo in enumerate(repos, 1):
        where = "corpus.json, repository %d" % index
        if not isinstance(repo, dict):
            raise BenchError("%s is not an object" % where)
        name = repo.get("name")
        if not isinstance(name, str) or not NAME.match(name):
            raise BenchError("%s: the name must be letters, digits, dots, dashes and underscores" % where)
        where = "corpus.json, %s" % name
        if name in seen:
            raise BenchError("%s is listed twice" % where)
        seen.add(name)
        if not isinstance(repo.get("url"), str) or not URL.match(repo["url"]):
            raise BenchError("%s: the url must be an https:// address" % where)
        if not isinstance(repo.get("commit"), str) or not COMMIT.match(repo["commit"]):
            raise BenchError("%s: the commit must be a full 40-character commit id" % where)
        if repo.get("set") not in SETS:
            raise BenchError("%s: the set must be %s" % (where, " or ".join(SETS)))
    return repos


def load_labels(bench, names):
    """Every label in labels/*.json, checked: a known repository, a check id, a path, a line and a verdict."""
    labels, seen = [], {}
    for path in sorted(glob.glob(os.path.join(bench, "labels", "*.json"))):
        rel = "labels/" + os.path.basename(path)
        data = load_json(path, "A label file")
        if not isinstance(data, list):
            raise BenchError("%s must hold a list of labels" % rel)
        for index, label in enumerate(data, 1):
            where = "%s, label %d" % (rel, index)
            if not isinstance(label, dict):
                raise BenchError("%s is not an object" % where)
            if label.get("repo") not in names:
                raise BenchError("%s: %r is not in corpus.json" % (where, label.get("repo")))
            if not isinstance(label.get("check"), str) or not CHECK.match(label["check"]):
                raise BenchError("%s: the check must be an id such as AUTH-003" % where)
            if not isinstance(label.get("path"), str) or not label["path"]:
                raise BenchError("%s: the path is missing" % where)
            line = label.get("line")
            if line is not None and (not isinstance(line, int) or isinstance(line, bool) or line < 1):
                raise BenchError("%s: the line must be a number from 1, or null" % where)
            if label.get("verdict") not in VERDICTS:
                raise BenchError("%s: the verdict must be TP or FP, not %r" % (where, label.get("verdict")))
            if not isinstance(label.get("confirmed", False), bool):
                raise BenchError("%s: confirmed must be true or false" % where)
            if label.get("id") is not None and (not isinstance(label["id"], str) or not label["id"]):
                raise BenchError("%s: the id must be a finding's id from a run" % where)
            key = _label_key(label)
            if key in seen:
                raise BenchError("%s labels the same finding as %s" % (where, seen[key]))
            seen[key] = where
            labels.append(dict(label, source=where))
    return labels


def latest_run(bench):
    runs = sorted(glob.glob(os.path.join(bench, "runs", "*.json")))
    if not runs:
        raise BenchError("no runs in %s yet: run first" % os.path.join(bench, "runs"))
    return runs[-1]


# Git --------------------------------------------------------------------------------------------------------------

def git(bench, args, runner, timeout=600):
    """git with nothing a clone could make it run: no hooks, no submodules, no LFS downloads, no symbolic links,
    no prompts, and HTTPS as the only transport."""
    hooks = os.path.join(bench, ".no-hooks")
    os.makedirs(hooks, exist_ok=True)
    config = ["-c", "core.hooksPath=" + hooks, "-c", "core.symlinks=false", "-c", "core.longpaths=true",
              "-c", "core.fsmonitor=false", "-c", "submodule.recurse=false", "-c", "protocol.allow=never",
              "-c", "protocol.https.allow=always", "-c", "advice.detachedHead=false"]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1")
    return runner(["git"] + config + args, capture_output=True, text=True, timeout=timeout, env=env)


def head_of(bench, folder, runner):
    done = git(bench, ["-C", folder, "rev-parse", "HEAD"], runner, timeout=60)
    return done.stdout.strip() if done.returncode == 0 else None


def is_clean(bench, folder, runner):
    done = git(bench, ["-C", folder, "status", "--porcelain", "--untracked-files=normal"], runner, timeout=300)
    return done.returncode == 0 and not done.stdout.strip()


def inside(path, folder):
    try:
        return os.path.commonpath([os.path.normcase(path), os.path.normcase(folder)]) == os.path.normcase(folder)
    except ValueError:      # another drive
        return False


def tail(text, size=300):
    text = " ".join((text or "").split())
    return text[-size:]


# Commands ---------------------------------------------------------------------------------------------------------

def add(bench, url, commit=None, kind="tuning", name=None, runner=subprocess.run, out=print):
    url = url.rstrip("/")
    match = re.match(r"^https://github\.com/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(?:\.git)?$", url)
    if not URL.match(url):
        raise BenchError("the url must be an https:// address")
    if name is None:
        if not match:
            raise BenchError("give --name for a repository that is not on github.com")
        name = "%s__%s" % match.groups()
    if commit is None:
        done = git(bench, ["ls-remote", url, "HEAD"], runner, timeout=120)
        commit = done.stdout.split()[0] if done.returncode == 0 and done.stdout.split() else ""
        if not COMMIT.match(commit):
            raise BenchError("could not read the default branch's commit of %s: %s" % (url, tail(done.stderr)))
    path = os.path.join(bench, "corpus.json")
    data = {"repos": load_corpus(bench)} if os.path.exists(path) else {"repos": []}
    if any(repo["name"] == name or repo["url"].rstrip("/") == url for repo in data["repos"]):
        raise BenchError("%s is already in corpus.json" % name)
    data["repos"].append({"name": name, "url": url, "commit": commit, "set": kind})
    write_json(path, data)
    out("Added %s at %s to the %s set" % (name, commit[:12], kind))
    return 0


def fetch(bench, repos, runner=subprocess.run, out=print):
    failed = 0
    for repo in repos:
        name, commit = repo["name"], repo["commit"]
        dest = os.path.join(bench, "repos", name)
        if os.path.isdir(dest):
            head = head_of(bench, dest, runner)
            if head == commit:
                out("%-50s present" % name)
            else:
                out("%-50s at %s, but corpus.json pins %s: delete the folder and fetch again"
                    % (name, head[:12] if head else "no commit", commit[:12]))
                failed += 1
            continue
        steps = (["init", "-q", dest],
                 ["-C", dest, "fetch", "-q", "--depth", "1", "--no-tags", repo["url"], commit],
                 ["-C", dest, "checkout", "-q", "--detach", "FETCH_HEAD"])
        for step in steps:
            done = git(bench, step, runner)
            if done.returncode != 0:
                out("%-50s failed: git %s: %s" % (name, step[2] if step[0] == "-C" else step[0], tail(done.stderr)))
                failed += 1
                break
        else:
            head = head_of(bench, dest, runner)
            if head != commit:
                out("%-50s checked out %s, not %s" % (name, head, commit))
                failed += 1
            else:
                out("%-50s fetched %s" % (name, commit[:12]))
    return 1 if failed else 0


def stillopen_state(bench, runner):
    sys.path.insert(0, os.path.join(ROOT, "skills", "stillopen", "scripts"))
    from lib import version
    return {"version": version.TOOL_VERSION, "commit": head_of(bench, ROOT, runner),
            "dirty": not is_clean(bench, ROOT, runner)}


def summarise(fragment):
    """(findings, errors) of one repository's checks. A check that raised is an error: run_checks.py answers it
    could not check, "The check stopped with TypeError.", and its findings are lost, so it must not pass as quiet."""
    findings, errors = [], []
    for check in fragment.get("checks") or []:
        reason = check.get("reason") or ""
        if check.get("outcome") == "error" or (check.get("outcome") == "could_not_check"
                                               and reason.startswith("The check stopped with ")):
            errors.append("%s: %s" % (check.get("id"), reason or "error"))
        for finding in check.get("findings") or []:
            place = (finding.get("files") or [{}])[0]
            findings.append({"id": finding.get("id"), "check": finding.get("check_id"), "path": place.get("path"),
                             "line": place.get("line"),
                             "severity": finding.get("severity"), "confidence": finding.get("confidence"),
                             "title": finding.get("title"), "actually": finding.get("actually")})
    return findings, errors


def run_one(bench, repo, runner, timeout):
    """One repository's entry in a run: its status, the findings and errors, and how long the checks took."""
    dest = os.path.join(bench, "repos", repo["name"])
    entry = {"commit": repo["commit"], "set": repo["set"], "findings": [], "errors": []}
    if not os.path.isdir(dest):
        return dict(entry, status="missing: fetch it first")
    if head_of(bench, dest, runner) != repo["commit"]:
        return dict(entry, status="not at the pinned commit")
    entry["clean"] = is_clean(bench, dest, runner)
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="so-bench-") as work:
        fragment = os.path.join(work, "fragment.json")
        try:
            done = runner([sys.executable, "-E", "-s", RUNNER, "--root", dest, "--out", fragment],
                          capture_output=True, text=True, timeout=timeout, cwd=ROOT)
            if done.returncode != 0:
                entry["status"] = "run_checks.py exited %d: %s" % (done.returncode, tail(done.stderr))
            else:
                entry["findings"], entry["errors"] = summarise(load_json(fragment, "The checks' result"))
                entry["status"] = "ok"
        except subprocess.TimeoutExpired:
            entry["status"] = "timed out after %d s" % timeout
    entry["seconds"] = round(time.monotonic() - started, 1)
    return entry


def run(bench, repos, names=(), runner=subprocess.run, out=print, now=None, jobs=1, timeout=TIMEOUT):
    """Run the checks on each repository, `jobs` of them at a time, and write the run in the corpus's order."""
    known = {repo["name"] for repo in repos}
    unknown = sorted(set(names) - known)
    if unknown:
        raise BenchError("not in corpus.json: " + ", ".join(unknown))
    now = now or datetime.datetime.now(datetime.timezone.utc)
    state = stillopen_state(bench, runner)
    chosen = [repo for repo in repos if not names or repo["name"] in names]
    results, failed = {repo["name"]: None for repo in chosen}, 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        waiting = {pool.submit(run_one, bench, repo, runner, timeout): repo for repo in chosen}
        for done in concurrent.futures.as_completed(waiting):
            repo, entry = waiting[done], done.result()
            results[repo["name"]] = entry
            failed += entry["status"] != "ok" or bool(entry["errors"])
            out("%-50s %-8s %6s s  %3d findings  %s%s" % (
                repo["name"], repo["set"], entry.get("seconds", "-"), len(entry["findings"]), entry["status"],
                "" if entry.get("clean", True) else ", the clone has local changes"))
            for error in entry["errors"]:
                out("    check error: " + error)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    commit = (state["commit"] or "nogit")[:7] + ("-dirty" if state["dirty"] else "")
    path = os.path.join(bench, "runs", "%s-%s.json" % (stamp, commit))
    write_json(path, {"started": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "stillopen": state, "repos": results})
    out("Wrote %s" % path)
    return 1 if failed else 0


# Scoring ----------------------------------------------------------------------------------------------------------

def _label_key(label):
    """What a label names: a finding's id when it has one, else its repository, check, file and line."""
    if label.get("id"):
        return label["repo"], "id", label["id"]
    return label["repo"], label["check"], label["path"], label.get("line")


def match(findings, labels):
    """Pair each finding with its label: the one with its id, else the one for its repository, check, file and line
    (which pairs with one finding only, so two findings at one place need labels with ids). The repositories are
    pinned, so a line moves only when a check changes what it cites, and such a finding is shown to be labelled
    again rather than paired with a guess.

    Returns (pairs, lost, gone): (finding, label or None) for every finding; the labelled true positives no finding
    matched, each with "near", the lines where the same check now reports in that file; and the labelled false
    positives no finding matched."""
    by_key = {_label_key(label): label for label in labels}
    pairs, used = [], set()
    for finding in findings:
        label = None
        for key in ((finding["repo"], "id", finding.get("id")),
                    (finding["repo"], finding["check"], finding["path"], finding.get("line"))):
            if key[-1] is not None and key in by_key and key not in used:
                label = by_key[key]
                used.add(key)
                break
        pairs.append((finding, label))
    lost, gone = [], []
    for key, label in by_key.items():
        if key in used:
            continue
        if label["verdict"] == "FP":
            gone.append(label)
            continue
        near = sorted(finding.get("line") or 0 for finding, paired in pairs if paired is None
                      and (finding["repo"], finding["check"], finding["path"]) == (label["repo"], label["check"],
                                                                                   label["path"]))
        lost.append(dict(label, near=near))
    return pairs, lost, gone


def percent(part, whole):
    return "%.1f%%" % (100.0 * part / whole) if whole else "-"


def tally(pairs, lost, gone):
    true = sum(1 for _f, label in pairs if label and label["verdict"] == "TP")
    false = sum(1 for _f, label in pairs if label and label["verdict"] == "FP")
    return {"findings": len(pairs), "true": true, "false": false, "unlabelled": len(pairs) - true - false,
            "precision": round(true / (true + false), 4) if true + false else None,
            "true_labels": true + len(lost), "false_labels": false + len(gone)}


def score(bench, run_path=None, record=False, todo=None, out=print, now=None):
    repos = load_corpus(bench)
    sets = {repo["name"]: repo["set"] for repo in repos}
    labels = load_labels(bench, set(sets))
    run_path = run_path or latest_run(bench)
    data = load_json(run_path, "The run")
    scanned = {name: entry for name, entry in (data.get("repos") or {}).items()
               if name in sets and entry.get("status") == "ok"}
    problems = ["%s: %s" % (name, entry.get("status")) for name, entry in sorted((data.get("repos") or {}).items())
                if entry.get("status") != "ok"]
    problems += ["%s: %s" % (name, error) for name, entry in sorted(scanned.items()) for error in entry["errors"]]
    problems += ["%s: the clone had local changes" % name for name, entry in sorted(scanned.items())
                 if entry.get("clean") is False]
    findings = [dict(finding, repo=name) for name, entry in sorted(scanned.items()) for finding in entry["findings"]]
    pairs, lost, gone = match(findings, [label for label in labels if label["repo"] in scanned])

    state = data.get("stillopen") or {}
    out("Run %s: stillopen %s%s, %d of %d repositories scanned" % (
        os.path.basename(run_path), (state.get("commit") or "?")[:7], " with uncommitted changes" if state.get("dirty")
        else "", len(scanned), len(repos)))
    out("")
    out("%-9s %5s %8s %5s %5s %10s %9s %12s %12s" % ("Set", "Repos", "Findings", "True", "False", "Unlabelled",
                                                    "Precision", "True kept", "False gone"))
    summary = {}
    for kind in SETS:
        inside = {name for name in scanned if sets[name] == kind}
        counts = tally([pair for pair in pairs if pair[0]["repo"] in inside],
                       [label for label in lost if label["repo"] in inside],
                       [label for label in gone if label["repo"] in inside])
        counts["repos"] = len(inside)
        summary[kind] = counts
        out("%-9s %5d %8d %5d %5d %10d %9s %12s %12s" % (
            kind, len(inside), counts["findings"], counts["true"], counts["false"], counts["unlabelled"],
            percent(counts["true"], counts["true"] + counts["false"]),
            "%d of %d" % (counts["true"], counts["true_labels"]),
            "%d of %d" % (counts["false_labels"] - counts["false"], counts["false_labels"])))

    confirmed = sum(1 for label in labels if label.get("confirmed"))
    out("")
    out("Labels: %d, of which %d confirmed by a person; the rest are drafts." % (len(labels), confirmed))
    out("")
    out("%-10s %8s %5s %5s %10s %9s" % ("Check", "Findings", "True", "False", "Unlabelled", "Precision"))
    checks = sorted({finding["check"] for finding in findings} | {label["check"] for label in lost + gone})
    for check in checks:
        counts = tally([pair for pair in pairs if pair[0]["check"] == check],
                       [label for label in lost if label["check"] == check],
                       [label for label in gone if label["check"] == check])
        out("%-10s %8d %5d %5d %10d %9s" % (check, counts["findings"], counts["true"], counts["false"],
                                             counts["unlabelled"], percent(counts["true"],
                                                                           counts["true"] + counts["false"])))

    def where(item):
        return "%-9s %s %s:%s" % (item["check"], item["repo"], item["path"], item.get("line"))

    sections = (
        ("Labelled true positives no longer reported", [
            where(label) + ("  the check now reports line %s of this file: label that finding if it is the same flaw"
                            % ", ".join(str(line) for line in label["near"]) if label["near"]
                            else "  " + (label.get("reason") or "")[:100]) for label in lost]),
        ("False positives still reported", [where(finding) + "  " + (label.get("cause") or "")
                                            for finding, label in pairs if label and label["verdict"] == "FP"]),
        ("Unlabelled findings: label them", ["%s [%s] %s" % (where(finding), finding.get("confidence"),
                                                             (finding.get("actually") or "")[:120])
                                             for finding, label in pairs if label is None]),
        ("Could not score", problems),
    )
    for title, lines in sections:
        if lines:
            out("")
            out("%s (%d):" % (title, len(lines)))
            for line in lines:
                out("  " + line)

    if todo:
        write_json(todo, [{"id": finding.get("id"), "repo": finding["repo"], "check": finding["check"],
                           "path": finding["path"],
                           "line": finding.get("line"), "verdict": "", "reason": "", "cause": "",
                           "title": finding.get("title"), "confidence": finding.get("confidence"),
                           "actually": finding.get("actually")}
                          for finding, label in pairs if label is None])
        out("")
        out("Wrote the unlabelled findings to %s: give each a verdict, then move the file into labels/" % todo)
    if record:
        by_check = {}
        for kind in SETS:
            inside = {name for name in scanned if sets[name] == kind}
            for check in sorted({finding["check"] for finding in findings if finding["repo"] in inside}):
                counts = tally([pair for pair in pairs if pair[0]["repo"] in inside and pair[0]["check"] == check],
                               [], [])
                by_check.setdefault(kind, {})[check] = {key: counts[key] for key in
                                                        ("findings", "true", "false", "unlabelled")}
        now = now or datetime.datetime.now(datetime.timezone.utc)
        os.makedirs(bench, exist_ok=True)
        with open(os.path.join(bench, "history.jsonl"), "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps({"scored": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "run": os.path.basename(run_path),
                                     "stillopen": state, "sets": summary, "checks": by_check,
                                     "problems": len(problems), "labels": len(labels), "confirmed": confirmed},
                                    sort_keys=True) + "\n")
    return 1 if lost or problems else 0


# ------------------------------------------------------------------------------------------------------------------

def main(argv=None, out=print, runner=subprocess.run):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--bench", default=os.environ.get("STILLOPEN_BENCH"),
                        help="the benchmark folder (default: $STILLOPEN_BENCH)")
    # The same option after the command; SUPPRESS keeps a value given before it.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--bench", default=argparse.SUPPRESS, help="the benchmark folder")
    commands = parser.add_subparsers(dest="command", required=True)
    adding = commands.add_parser("add", parents=[common], help="add a repository to corpus.json")
    adding.add_argument("url")
    adding.add_argument("--commit", help="the commit to pin (default: the default branch's current commit)")
    adding.add_argument("--set", dest="kind", choices=SETS, default="tuning")
    adding.add_argument("--name", help="the folder name (default: owner__repo for github.com)")
    commands.add_parser("fetch", parents=[common], help="clone every repository at its pinned commit")
    running = commands.add_parser("run", parents=[common], help="run the checks on every repository")
    running.add_argument("names", nargs="*", help="only these repositories")
    running.add_argument("--jobs", type=int, default=1, help="repositories to check at a time (default 1)")
    running.add_argument("--timeout", type=int, default=TIMEOUT, help="seconds each may take (default %d)" % TIMEOUT)
    scoring = commands.add_parser("score", parents=[common], help="compare a run with the labels")
    scoring.add_argument("run", nargs="?", help="the run file (default: the latest)")
    scoring.add_argument("--record", action="store_true", help="append the scores to history.jsonl")
    scoring.add_argument("--todo", help="write the unlabelled findings to this file, ready to label")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    if not args.bench:
        parser.error("name the benchmark folder with --bench or STILLOPEN_BENCH")
    bench = os.path.abspath(args.bench)
    if inside(bench, ROOT):
        parser.error("keep the benchmark folder outside this repository: its labels describe other people's flaws")
    try:
        if args.command == "add":
            return add(bench, args.url, args.commit, args.kind, args.name, runner=runner, out=out)
        if args.command == "fetch":
            return fetch(bench, load_corpus(bench), runner=runner, out=out)
        if args.command == "run":
            return run(bench, load_corpus(bench), args.names, runner=runner, out=out, jobs=args.jobs,
                       timeout=args.timeout)
        return score(bench, args.run, args.record, args.todo, out=out)
    except BenchError as exc:
        print("bench_checks: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
