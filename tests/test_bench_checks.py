"""tools/bench_checks.py: the corpus and labels it accepts, how git is called, and how a run is scored."""
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import _path  # noqa: F401
from _path import ROOT

sys.path.insert(0, os.path.join(ROOT, "tools"))
import bench_checks  # noqa: E402

SHOP, BLOG = "1" * 40, "2" * 40


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def repo(name="acme__shop", commit=SHOP, kind="tuning"):
    return {"name": name, "url": "https://github.com/%s" % name.replace("__", "/"), "commit": commit, "set": kind}


def label(check="AUTH-003", path="app/callback.ts", line=10, verdict="TP", name="acme__shop", **extra):
    return dict({"repo": name, "check": check, "path": path, "line": line, "verdict": verdict, "reason": "r",
                 "cause": ""}, **extra)


def finding(check="AUTH-003", path="app/callback.ts", line=10, name="acme__shop"):
    return {"repo": name, "check": check, "path": path, "line": line, "confidence": "high", "actually": "a",
            "title": "t"}


class Git:
    """A stand-in for subprocess.run that answers git and records each call; anything else runs for real."""

    def __init__(self, heads=None, clean=True, remote=SHOP):
        self.calls, self.heads, self.clean, self.remote = [], dict(heads or {}), clean, remote

    def __call__(self, args, **kwargs):
        if args[0] != "git":
            return subprocess.run(args, **kwargs)
        self.calls.append((args, kwargs))
        command = [part for part in args[1:] if part != "-c"]
        command = [part for part in command if "=" not in part or part.startswith("--")]
        folder = command[command.index("-C") + 1] if "-C" in command else None
        answer = ""
        if "rev-parse" in command:
            head = self.heads.get(os.path.normcase(os.path.abspath(folder))) if folder else None
            return subprocess.CompletedProcess(args, 0 if head else 128, head + "\n" if head else "", "")
        if "status" in command:
            answer = "" if self.clean else " M file.ts\n"
        if "ls-remote" in command:
            answer = "%s\tHEAD\n" % self.remote
        if "init" in command:
            os.makedirs(command[command.index("init") + 2], exist_ok=True)
        return subprocess.CompletedProcess(args, 0, answer, "")

    def place(self, folder, commit):
        self.heads[os.path.normcase(os.path.abspath(folder))] = commit


class BenchCase(unittest.TestCase):
    def setUp(self):
        self.bench = tempfile.mkdtemp(prefix="so-bench-test-")
        self.addCleanup(shutil.rmtree, self.bench, True)
        self.said = []

    def out(self, line=""):
        self.said.append(line)

    def write(self, rel, data):
        bench_checks.write_json(os.path.join(self.bench, *rel.split("/")), data)

    def corpus(self, *repos):
        self.write("corpus.json", {"repos": list(repos) or [repo()]})


class CorpusTest(BenchCase):
    def test_a_good_corpus_loads(self):
        self.corpus(repo(), repo("acme__blog", BLOG, "held-out"))
        self.assertEqual([item["name"] for item in bench_checks.load_corpus(self.bench)], ["acme__shop", "acme__blog"])

    def test_each_field_is_checked(self):
        cases = {
            "the name must be": dict(repo(), name="../escape"),
            "the url must be an https://": dict(repo(), url="git@github.com:acme/shop.git"),
            "full 40-character commit": dict(repo(), commit="main"),
            "the set must be tuning or held-out": dict(repo(), set="training"),
        }
        for words, entry in cases.items():
            with self.subTest(words):
                self.corpus(entry)
                with self.assertRaises(bench_checks.BenchError) as caught:
                    bench_checks.load_corpus(self.bench)
                self.assertIn(words, str(caught.exception))
        self.corpus(repo(), repo())
        with self.assertRaisesRegex(bench_checks.BenchError, "listed twice"):
            bench_checks.load_corpus(self.bench)

    def test_labels_are_checked(self):
        cases = {
            "is not in corpus.json": label(name="other__app"),
            "the verdict must be TP or FP, not ''": label(verdict=""),
            "the check must be an id": label(check="auth"),
            "the line must be a number": label(line=0),
            "confirmed must be true or false": label(confirmed="yes"),
        }
        for words, entry in cases.items():
            with self.subTest(words):
                self.write("labels/a.json", [entry])
                with self.assertRaises(bench_checks.BenchError) as caught:
                    bench_checks.load_labels(self.bench, {"acme__shop"})
                self.assertIn(words, str(caught.exception))
        self.write("labels/a.json", [label()])
        self.write("labels/b.json", [label(verdict="FP")])
        with self.assertRaisesRegex(bench_checks.BenchError, r"labels/b.json, label 1 labels the same finding as "
                                                             r"labels/a.json, label 1"):
            bench_checks.load_labels(self.bench, {"acme__shop"})


class MatchTest(unittest.TestCase):
    def test_a_finding_takes_the_label_on_its_own_line_only(self):
        findings = [finding(line=10), finding(line=13), finding(check="WH-001", path="api/hook.ts", line=40)]
        labels = [label(line=10), label(line=14, verdict="FP"), label(check="WH-001", path="api/hook.ts", line=20),
                  label(check="AB-001", path="api/login.ts", line=5)]
        pairs, lost, gone = bench_checks.match(findings, labels)
        self.assertEqual([(item["line"], paired and paired["line"]) for item, paired in pairs],
                         [(10, 10), (13, None), (40, None)])
        self.assertEqual([(item["check"], item["near"]) for item in lost], [("WH-001", [40]), ("AB-001", [])])
        self.assertEqual([item["line"] for item in gone], [14], "line 13 is another finding, not the FP at 14")


    def test_two_findings_at_one_place_are_told_apart_by_their_ids(self):
        first = dict(finding(line=22), id="APP-003-aaaa1111")
        second = dict(finding(line=22), id="APP-003-bbbb2222")
        pairs, lost, gone = bench_checks.match([first, second], [label(line=22)])
        self.assertEqual([paired is not None for _item, paired in pairs], [True, False],
                         "a label by place pairs with one finding only")
        labels = [label(line=22, id="APP-003-bbbb2222", verdict="FP"), label(line=22, id="APP-003-aaaa1111")]
        pairs, lost, gone = bench_checks.match([first, second], labels)
        self.assertEqual([(item["id"], paired["verdict"]) for item, paired in pairs],
                         [("APP-003-aaaa1111", "TP"), ("APP-003-bbbb2222", "FP")])
        self.assertEqual((lost, gone), ([], []))

class ScoreTest(BenchCase):
    def run_file(self, repos):
        self.write("runs/20261215T000000Z-abc1234.json", {
            "started": "2026-12-15T00:00:00Z", "stillopen": {"version": "0.1.0-dev", "commit": "abc1234" + "0" * 33,
                                                             "dirty": False},
            "repos": {name: dict({"status": "ok", "clean": True, "errors": [], "findings": found})
                      for name, found in repos.items()}})

    def test_counts_by_set_and_what_needs_doing(self):
        self.corpus(repo(), repo("acme__blog", BLOG, "held-out"))
        self.write("labels/a.json", [label(line=10, confirmed=True), label(line=20, verdict="FP"),
                                     label(line=30, verdict="FP"), label(name="acme__blog", line=5)])
        self.run_file({"acme__shop": [finding(line=10), finding(line=20), finding(line=25)],
                       "acme__blog": [finding(name="acme__blog", line=5)]})
        todo = os.path.join(self.bench, "todo.json")
        code = bench_checks.score(self.bench, record=True, todo=todo, out=self.out)
        self.assertEqual(code, 0)
        said = "\n".join(self.said)
        self.assertIn("tuning        1        3     1     1          1     50.0%       1 of 1       1 of 2", said)
        self.assertIn("held-out      1        1     1     0          0    100.0%       1 of 1       0 of 0", said)
        self.assertIn("Labels: 4, of which 1 confirmed by a person; the rest are drafts.", said)
        self.assertIn("False positives still reported (1):", said)
        self.assertIn("Unlabelled findings: label them (1):", said)
        stubs = load(todo)
        self.assertEqual([(stub["line"], stub["verdict"]) for stub in stubs], [(25, "")])
        with open(os.path.join(self.bench, "history.jsonl"), encoding="utf-8") as handle:
            record = json.loads(handle.read().splitlines()[-1])
        self.assertEqual(record["sets"]["tuning"]["precision"], 0.5)
        self.assertEqual((record["labels"], record["confirmed"], record["problems"]), (4, 1, 0))
        self.assertEqual(record["checks"], {
            "tuning": {"AUTH-003": {"findings": 3, "true": 1, "false": 1, "unlabelled": 1}},
            "held-out": {"AUTH-003": {"findings": 1, "true": 1, "false": 0, "unlabelled": 0}}})

    def test_a_lost_true_positive_or_a_failed_repository_fails_the_score(self):
        self.corpus(repo(), repo("acme__blog", BLOG))
        self.write("labels/a.json", [label(line=10)])
        self.run_file({"acme__shop": [finding(line=12)], "acme__blog": []})
        self.assertEqual(bench_checks.score(self.bench, out=self.out), 1)
        self.assertIn("the check now reports line 12 of this file", "\n".join(self.said))
        self.write("labels/a.json", [label(line=12)])
        self.assertEqual(bench_checks.score(self.bench, out=self.out), 0)
        data = load(bench_checks.latest_run(self.bench))
        data["repos"]["acme__blog"]["status"] = "timed out after 900 s"
        self.write("runs/20261215T000000Z-abc1234.json", data)
        self.assertEqual(bench_checks.score(self.bench, out=self.out), 1)
        self.assertIn("acme__blog: timed out after 900 s", "\n".join(self.said))


class GitTest(BenchCase):
    def test_fetch_clones_at_the_pin_with_nothing_that_runs(self):
        self.corpus()
        dest = os.path.join(self.bench, "repos", "acme__shop")
        git = Git()
        real_call = git.__call__

        def answer(args, **kwargs):
            done = real_call(args, **kwargs)
            if "checkout" in args:
                git.place(dest, SHOP)
            return done
        code = bench_checks.fetch(self.bench, bench_checks.load_corpus(self.bench), runner=answer, out=self.out)
        self.assertEqual(code, 0, self.said)
        commands = [[part for part in args if not part.startswith(("core.", "submodule.", "protocol.", "advice."))
                     and part != "-c"][1:] for args, _kwargs in git.calls]
        self.assertEqual(commands[:3], [
            ["init", "-q", dest], ["-C", dest, "fetch", "-q", "--depth", "1", "--no-tags",
                                  "https://github.com/acme/shop", SHOP],
            ["-C", dest, "checkout", "-q", "--detach", "FETCH_HEAD"]])
        for args, kwargs in git.calls:
            self.assertIn("core.hooksPath=" + os.path.join(self.bench, ".no-hooks"), args)
            for setting in ("core.symlinks=false", "submodule.recurse=false", "protocol.allow=never",
                            "protocol.https.allow=always"):
                self.assertIn(setting, args)
            self.assertEqual((kwargs["env"]["GIT_LFS_SKIP_SMUDGE"], kwargs["env"]["GIT_TERMINAL_PROMPT"]), ("1", "0"))
        self.assertIn("fetched 111111111111", self.said[-1])

    def test_fetch_leaves_a_clone_at_another_commit_for_you(self):
        self.corpus()
        dest = os.path.join(self.bench, "repos", "acme__shop")
        os.makedirs(dest)
        git = Git()
        git.place(dest, BLOG)
        self.assertEqual(bench_checks.fetch(self.bench, bench_checks.load_corpus(self.bench), runner=git,
                                            out=self.out), 1)
        self.assertIn("at 222222222222, but corpus.json pins 111111111111: delete the folder", self.said[-1])
        self.assertTrue(os.path.isdir(dest), "nothing was deleted")
        git.place(dest, SHOP)
        self.assertEqual(bench_checks.fetch(self.bench, bench_checks.load_corpus(self.bench), runner=git,
                                            out=self.out), 0)

    def test_add_pins_the_default_branch(self):
        git = Git(remote=BLOG)
        bench_checks.add(self.bench, "https://github.com/acme/blog.git/", kind="held-out", runner=git, out=self.out)
        self.assertEqual(bench_checks.load_corpus(self.bench), [
            {"name": "acme__blog", "url": "https://github.com/acme/blog.git", "commit": BLOG, "set": "held-out"}])
        with self.assertRaisesRegex(bench_checks.BenchError, "already in corpus.json"):
            bench_checks.add(self.bench, "https://github.com/acme/blog.git", runner=git, out=self.out)
        with self.assertRaisesRegex(bench_checks.BenchError, "give --name"):
            bench_checks.add(self.bench, "https://git.example/acme/blog", runner=git, out=self.out)

    def test_the_folder_is_named_before_or_after_the_command_and_stays_outside_the_repository(self):
        import io
        from contextlib import redirect_stderr
        from unittest import mock
        with mock.patch.dict(os.environ, {"STILLOPEN_BENCH": ""}):
            for argv in (["--bench", os.path.join(ROOT, "bench"), "score"],
                         ["score", "--bench", os.path.join(ROOT, "bench")]):
                with self.subTest(argv), redirect_stderr(io.StringIO()) as said, self.assertRaises(SystemExit):
                    bench_checks.main(argv, out=self.out)
                self.assertIn("keep the benchmark folder outside this repository", said.getvalue())
            self.corpus()
            self.assertEqual(bench_checks.main(["--bench", self.bench, "fetch"], out=self.out, runner=Git()), 1,
                             "the folder named before the command was used: acme__shop is not fetched")


class SummariseTest(unittest.TestCase):
    def test_a_check_that_stopped_is_an_error(self):
        fragment = {"checks": [
            {"id": "APP-003", "outcome": "could_not_check", "reason": "The check stopped with TypeError."},
            {"id": "CFG-004", "outcome": "could_not_check", "reason": "src/app.py does not parse here."},
            {"id": "AUTH-003", "outcome": "error", "reason": ""},
            {"id": "SEC-004", "outcome": "passed", "reason": "", "findings": []}]}
        self.assertEqual(bench_checks.summarise(fragment),
                         ([], ["APP-003: The check stopped with TypeError.", "AUTH-003: error"]))


class RunTest(BenchCase):
    def test_run_records_what_the_checks_found(self):
        self.corpus(repo(), repo("acme__blog", BLOG))
        dest = os.path.join(self.bench, "repos", "acme__shop")
        shutil.copytree(os.path.join(ROOT, "demo", "vulnerable-app"), dest)
        git = Git()
        git.place(dest, SHOP)
        git.place(bench_checks.ROOT, "f" * 40)
        code = bench_checks.run(self.bench, bench_checks.load_corpus(self.bench), runner=git, out=self.out)
        self.assertEqual(code, 1, "acme__blog was never fetched")
        data = load(bench_checks.latest_run(self.bench))
        shop = data["repos"]["acme__shop"]
        self.assertEqual((shop["status"], shop["clean"], shop["errors"]), ("ok", True, []))
        self.assertGreater(len(shop["findings"]), 20)
        self.assertEqual(set(shop["findings"][0]), {"id", "check", "path", "line", "severity", "confidence",
                                                    "title", "actually"})
        self.assertEqual(data["repos"]["acme__blog"]["status"], "missing: fetch it first")
        self.assertEqual(data["stillopen"]["commit"], "f" * 40)
        beside = bench_checks.run(self.bench, bench_checks.load_corpus(self.bench), runner=git, out=self.out, jobs=4,
                                  now=datetime.datetime(2099, 1, 1, tzinfo=datetime.timezone.utc))
        again = load(bench_checks.latest_run(self.bench))
        self.assertEqual((beside, list(again["repos"])), (1, list(data["repos"])), "side by side, in the same order")
        self.assertEqual(again["repos"]["acme__shop"]["findings"], shop["findings"])
        with self.assertRaisesRegex(bench_checks.BenchError, "not in corpus.json: acme__nope"):
            bench_checks.run(self.bench, bench_checks.load_corpus(self.bench), ["acme__nope"], runner=git,
                             out=self.out)


if __name__ == "__main__":
    unittest.main()
