"""GitHub repository events and settings as events, and collecting them through `gh api`. Every reply here is
recorded JSON shaped as GitHub's REST reference shows it (December 2026); nothing reaches the network."""
import argparse
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr

import _path  # noqa: F401
import collect
import hunt
from fake_cli import FakeRunner, github_handler
from hunt_helpers import user_rules
from lib import hunt_commands, hunt_engine, jsonio, logsources, terminal
from lib.collectors import github
from lib.collectors.base import CollectError, epoch_of
from lib.logsources.github import url_hash

REPO = "acme/app"
ACTOR = {"id": 5521, "login": "owner-x", "display_login": "owner-x"}
RECORD_REPO = {"id": 9911, "name": REPO, "url": "https://api.github.com/repos/acme/app"}


def gh_event(kind, payload, when, actor=ACTOR):
    return {"id": "440" + "".join(ch for ch in when if ch.isdigit())[4:12], "type": kind, "actor": actor,
            "repo": RECORD_REPO, "payload": payload, "public": False, "created_at": when}


# The research's own MemberEvent, then the other kinds the rules read.
MEMBER = {"id": "44012345678", "type": "MemberEvent", "actor": {"id": 5521, "login": "owner-x"},
          "repo": {"id": 9911, "name": "owner-x/app"}, "payload": {"action": "added", "member": {"login": "new-collab"}},
          "public": False, "created_at": "2026-12-05T03:12:44Z"}
PUBLIC = gh_event("PublicEvent", {}, "2026-12-05T03:30:00Z")
DELETE_TAG = gh_event("DeleteEvent", {"ref": "v1.2.0", "ref_type": "tag", "pusher_type": "user"},
                      "2026-12-05T03:40:00Z")
PUSH = gh_event("PushEvent", {"repository_id": 9911, "push_id": 1, "ref": "refs/heads/main", "head": "a" * 40,
                              "before": "b" * 40}, "2026-12-05T03:50:00Z", {"id": 7, "login": "stranger-7"})
RELEASE = gh_event("ReleaseEvent", {"action": "published", "release": {"tag_name": "v1.3.0", "draft": False}},
                   "2026-12-05T04:00:00Z")
EVENTS = [RELEASE, PUSH, DELETE_TAG, PUBLIC, MEMBER]

KEYS = [{"id": 1, "key": "ssh-ed25519 AAAAexample", "url": "https://api.github.com/repos/acme/app/keys/1",
         "title": "deploy-bot", "verified": True, "created_at": "2026-12-05T03:20:00Z", "read_only": False,
         "added_by": "owner-x", "last_used": "2026-12-06T01:00:00Z", "enabled": True},
        {"id": 2, "key": "ssh-ed25519 AAAAother", "url": "https://api.github.com/repos/acme/app/keys/2",
         "title": "mirror", "verified": True, "created_at": "2026-06-01T00:00:00Z", "read_only": True}]
HOOK_URL = "https://hooks.chat.example/services/T0001/B0001/" + "x" * 8 + "y" * 8
HOOKS = [{"type": "Repository", "id": 12345678, "name": "web", "active": True, "events": ["push", "pull_request"],
          "config": {"content_type": "json", "insecure_ssl": "1", "url": HOOK_URL},
          "updated_at": "2026-12-06T04:00:00Z", "created_at": "2026-12-01T04:00:00Z",
          "url": "https://api.github.com/repos/acme/app/hooks/12345678",
          "ping_url": "https://api.github.com/repos/acme/app/hooks/12345678/pings",
          "last_response": {"code": None, "status": "unused", "message": None}}]
SECRETS = {"total_count": 2, "secrets": [
    {"name": "STRIPE_KEY", "created_at": "2026-11-01T00:00:00Z", "updated_at": "2026-12-05T05:00:00Z"},
    {"name": "NPM_PUBLISH", "created_at": "2026-10-01T00:00:00Z", "updated_at": "2026-10-01T00:00:00Z"}]}
ENV_SECRETS = {"total_count": 1, "secrets": [
    {"name": "DEPLOY_KEY", "created_at": "2026-12-02T00:00:00Z", "updated_at": "2026-12-02T00:00:00Z"}]}
ENVIRONMENTS = {"total_count": 2, "environments": [{"id": 1, "name": "production"}, {"id": 2, "name": "QA env"}]}
QA_SECRETS = {"total_count": 1, "secrets": [
    {"name": "QA_TOKEN", "created_at": "2026-12-03T00:00:00Z", "updated_at": "2026-12-03T00:00:00Z"}]}
RUNS = {"total_count": 2, "workflow_runs": [
    {"id": 30433642, "name": "CI", "head_branch": "patch-1", "path": ".github/workflows/ci.yml", "run_number": 562,
     "event": "pull_request_target", "status": "completed", "conclusion": "success", "workflow_id": 159038,
     "created_at": "2026-12-05T06:00:00Z", "run_started_at": "2026-12-05T06:00:05Z", "run_attempt": 1,
     "actor": {"login": "outsider-1"}, "triggering_actor": {"login": "outsider-1"},
     "repository": {"full_name": REPO}, "head_repository": {"full_name": "outsider-1/app", "fork": True}},
    {"id": 30433643, "name": "Deploy", "head_branch": "main", "path": ".github/workflows/deploy.yml",
     "event": "push", "conclusion": "success", "workflow_id": 159039, "run_number": 12, "run_attempt": 2,
     "created_at": "2026-12-05T07:00:00Z", "actor": {"login": "owner-x"}, "triggering_actor": {"login": "owner-x"},
     "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO}}]}


def fields(records):
    return [{key: value for key, value in event.items() if not key.startswith("_")}
            for event in logsources.events_from_records("github-events", records)]


class SourceTest(unittest.TestCase):
    def test_repository_events(self):
        member, public, delete, push, release = fields([MEMBER, PUBLIC, DELETE_TAG, PUSH, RELEASE])
        self.assertEqual(member, {"record": "event", "type": "MemberEvent", "action": "added", "actor": "owner-x",
                                  "repo": "owner-x/app", "member": "new-collab", "public": False})
        self.assertEqual(public, {"record": "event", "type": "PublicEvent", "actor": "owner-x", "repo": REPO,
                                  "public": False})
        shown = fields([dict(PUBLIC, public=True), dict(PUBLIC, public="false"), {
            key: value for key, value in PUBLIC.items() if key != "public"}])
        self.assertEqual([event.get("public") for event in shown], [True, None, None])
        self.assertEqual((delete["ref"], delete["ref_type"]), ("v1.2.0", "tag"))
        self.assertEqual((push["ref"], push["actor"]), ("refs/heads/main", "stranger-7"))
        self.assertEqual((release["action"], release["release_tag"]), ("published", "v1.3.0"))
        source = logsources.get("github-events")
        self.assertEqual(source.summary(member), "MemberEvent added new-collab by owner-x")
        self.assertEqual(source.summary(delete), "DeleteEvent tag v1.2.0 by owner-x")

    def test_deploy_keys(self):
        write, read = fields([KEYS])
        self.assertEqual(write, {"record": "deploy_key", "actor": "owner-x", "repo": REPO, "key_id": 1,
                                 "key_title": "deploy-bot", "read_only": False})
        self.assertTrue(read["read_only"])
        self.assertEqual(logsources.get("github-events").summary(write),
                         "deploy key deploy-bot (read and write) by owner-x")

    def test_webhooks_keep_only_the_host_and_a_hash(self):
        (hook,) = fields([HOOKS])
        self.assertEqual(hook, {"record": "webhook", "repo": REPO, "hook_id": 12345678, "hook_host": "hooks.chat.example",
                                "hook_url_hash": url_hash(HOOK_URL), "insecure_ssl": True, "active": True,
                                "hook_events": ["push", "pull_request"]})
        event = logsources.events_from_records("github-events", [HOOKS])[0]
        self.assertIn("hooks.chat.example", json.dumps(HOOKS), "positive control")
        self.assertNotIn("x" * 8, event["_raw"])
        self.assertNotIn("/services/", json.dumps({k: v for k, v in event.items() if k != "_raw"}))
        self.assertEqual(logsources.get("github-events").summary(hook),
                         "webhook 12345678 to hooks.chat.example, certificate checks off")
        safe = json.loads(json.dumps(HOOKS))
        safe[0]["config"]["insecure_ssl"] = "0"
        self.assertFalse(fields([safe])[0]["insecure_ssl"])

    def test_secrets_are_known_by_their_reply(self):
        changed, steady = fields([SECRETS])
        self.assertEqual(changed, {"record": "secret", "secret_name": "STRIPE_KEY", "secret_changed": True})
        self.assertFalse(steady["secret_changed"])
        times = [e["_time"] for e in logsources.events_from_records("github-events", [SECRETS])]
        self.assertEqual(times, [epoch_of("2026-12-05T05:00:00Z"), epoch_of("2026-10-01T00:00:00Z")])
        self.assertEqual(fields([{"name": "STRIPE_KEY", "created_at": "2026-11-01T00:00:00Z",
                                  "updated_at": "2026-12-05T05:00:00Z"}]), [], "a bare secret is not recognised")
        self.assertEqual(fields([ENVIRONMENTS]), [])

    def test_workflow_runs(self):
        fork, push = fields([RUNS])
        self.assertEqual(fork, {"record": "workflow_run", "repo": REPO, "run_id": 30433642, "workflow": "CI",
                                "run_event": "pull_request_target", "path": ".github/workflows/ci.yml",
                                "head_branch": "patch-1", "head_repository": "outsider-1/app", "from_fork": True,
                                "actor": "outsider-1", "triggering_actor": "outsider-1", "run_attempt": 1,
                                "conclusion": "success"})
        self.assertFalse(push["from_fork"])
        self.assertEqual(logsources.get("github-events").summary(fork),
                         "workflow run CI on pull_request_target from outsider-1/app by outsider-1")

    def github_folder(self, files, window=None):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        folder = os.path.join(root, "github-events")
        os.makedirs(folder)
        for name, value in files.items():
            with open(os.path.join(folder, name), "w", encoding="utf-8") as handle:
                json.dump(value, handle)
        if window:
            jsonio.dump({"sources": [{"source": "github-events", "window": {"from": window[0], "to": window[1]}}]},
                        os.path.join(root, "collect.json"))
        return root

    def test_settings_are_reported_every_run_and_labelled_standing(self):
        # The collection window starts 2026-12-03: the hook and STRIPE_KEY changed inside it, the old hook and
        # NPM_PUBLISH's change before it. A setting is reported whatever the window and labelled standing when it
        # changed before it. An event is reported only inside the window: the PublicEvent of 20 November, which
        # GitHub still returns, was reported by an earlier run (this corrects the earlier expectation that it
        # still gave HUNT-099, which reported the same event again every run for up to 30 days).
        old_hook = dict(HOOKS[0], id=12345679, updated_at="2026-11-02T04:00:00Z", created_at="2026-11-01T04:00:00Z",
                        url="https://api.github.com/repos/acme/app/hooks/12345679")
        secrets = {"total_count": 2, "secrets": [
            SECRETS["secrets"][0],
            {"name": "NPM_PUBLISH", "created_at": "2026-10-01T00:00:00Z", "updated_at": "2026-10-02T00:00:00Z"}]}
        old_event = gh_event("PublicEvent", {}, "2026-11-20T03:30:00Z")
        files = {"hooks.json": HOOKS + [old_hook], "secrets.json": secrets, "keys.json": KEYS,
                 "events.json": [old_event, PUBLIC]}
        before = hunt.hunt(self.github_folder(files))
        root = self.github_folder(files, ("2026-12-03T00:00:00Z", "2026-12-09T00:00:00Z"))
        after = hunt.hunt(root)

        def hits(rule, result):
            return sorted((hit["summary"], hit.get("standing", False)) for hit in result["hits"] if hit["rule"] == rule)

        self.assertEqual([standing for _summary, standing in hits("HUNT-105", before)], [False, False],
                         "no window: nothing is labelled")
        self.assertEqual(hits("HUNT-105", after), [
            ("webhook 12345678 to hooks.chat.example, certificate checks off", False),
            ("webhook 12345679 to hooks.chat.example, certificate checks off", True)])
        self.assertEqual(hits("HUNT-106", after), [("Actions secret NPM_PUBLISH updated", True),
                                                   ("Actions secret STRIPE_KEY updated", False)])
        self.assertEqual(hits("HUNT-104", after), hits("HUNT-105", after), "both hooks have certificate checks off")
        self.assertEqual([standing for _summary, standing in hits("HUNT-103", after)], [False])
        self.assertEqual(len(hits("HUNT-099", before)), 2, "positive control: without a window both events hit")
        self.assertEqual(len(hits("HUNT-099", after)), 1, "the event from before the window is not reported again")
        (source,) = after["sources"]
        self.assertEqual(source["files"][[f["path"] for f in source["files"]].index("github-events/events.json")]
                         ["outside_window"], 1)
        workers = hunt.hunt(root, workers=2, part_bytes=64)
        self.assertEqual(workers["run"]["timing"]["workers"], 2)
        for rule in ("HUNT-099", "HUNT-104", "HUNT-105", "HUNT-106"):
            self.assertEqual(hits(rule, workers), hits(rule, after), rule)
        with_from = hunt.hunt(root, start=epoch_of("2026-12-04T00:00:00Z"))
        self.assertEqual(hits("HUNT-106", with_from), [("Actions secret NPM_PUBLISH updated", True),
                                                       ("Actions secret STRIPE_KEY updated", False)],
                         "--from never drops a setting; it moves where standing starts")
        self.assertEqual([standing for _summary, standing in hits("HUNT-105", with_from)], [False, True])
        self.assertEqual([(row["status"], row["blind_fields"]) for row in after["rules"] if row["id"] == "HUNT-105"],
                         [("ran", [])])

    def test_a_change_between_two_collections_is_reported(self):
        # Last week's collection ended 3 Dec 09:00; this week's ran an hour later, so its window starts at 10:00. A
        # webhook added at 09:30 falls between them, and still gives HUNT-105, labelled standing.
        hook = dict(HOOKS[0], id=777, updated_at="2026-12-03T09:30:00Z", created_at="2026-12-03T09:30:00Z",
                    config={"content_type": "json", "insecure_ssl": "0", "url": "https://collect.attacker.example/x"},
                    url="https://api.github.com/repos/acme/app/hooks/777")
        result = hunt.hunt(self.github_folder({"hooks.json": [hook]}, ("2026-12-03T10:00:00Z", "2026-12-10T10:00:00Z")))
        self.assertEqual([(hit["rule"], hit.get("standing")) for hit in result["hits"]], [("HUNT-105", True)])

    def test_an_event_before_the_window_is_not_reported_again(self):
        member = dict(MEMBER, created_at="2026-11-10T00:00:00Z")
        files = {"events-page-0001.json": [member]}
        self.assertIn("HUNT-100", [hit["rule"] for hit in hunt.hunt(self.github_folder(files))["hits"]],
                      "positive control: without a window it is reported")
        late = hunt.hunt(self.github_folder(files, ("2026-12-03T10:00:00Z", "2026-12-10T10:00:00Z")))
        self.assertNotIn("HUNT-100", [hit["rule"] for hit in late["hits"]])

    def test_from_keeps_rules_about_a_standing_setting(self):
        key = dict(KEYS[0], created_at="2026-11-01T00:00:00Z")
        root = self.github_folder({"keys.json": [key]}, ("2026-12-03T10:00:00Z", "2026-12-10T10:00:00Z"))
        for start in (None, epoch_of("2026-12-03T10:00:00Z")):
            with self.subTest(start=start):
                hits = [(hit["rule"], hit.get("standing")) for hit in hunt.hunt(root, start=start)["hits"]]
                self.assertIn(("HUNT-103", True), hits)

    def test_standing_hits_are_grouped_apart_from_changes(self):
        old_key = dict(KEYS[0], created_at="2026-11-01T00:00:00Z")
        result = hunt.hunt(self.github_folder({"keys.json": [old_key], "events.json": [PUBLIC]},
                                              ("2026-12-03T00:00:00Z", "2026-12-09T00:00:00Z")))
        self.assertEqual([(hit["rule"], hit.get("standing", False)) for hit in hunt.grouped(result["hits"])],
                         [("HUNT-099", False), ("HUNT-103", True)])
        rows = list(hunt.timeline_rows(result, "verbose"))
        self.assertEqual([row["rule"] for row in rows], ["HUNT-099", "HUNT-103"], "changes first, then standing")
        self.assertTrue(rows[1]["summary"].startswith(hunt.STANDING))
        self.assertFalse(rows[0]["summary"].startswith(hunt.STANDING))
        sketch = list(hunt.timeline_rows(result, "timesketch"))
        self.assertEqual([row["timestamp_desc"] for row in sketch], ["Hunt detection", hunt.STANDING_DESC])
        self.assertEqual([json.loads(line).get("standing", False) for line in hunt.timeline_jsonl(result).splitlines()],
                         [False, True])
        text = terminal.render(result)
        self.assertLess(text.index("HUNT-099"), text.index("Standing settings"))
        self.assertLess(text.index("Standing settings"), text.rindex("HUNT-103"))
        busiest = result["summary"]["busiest_days"]
        self.assertNotIn("2026-11-01", json.dumps(busiest), "a standing setting is not a change on its day")
        from lib import viewmodel
        logs = viewmodel._logs(dict(result, truncated={}))
        self.assertEqual(sum(bucket["total"] for bucket in logs["buckets"]), 1, "the chart draws the change only")

    def test_standing_needs_a_setting_and_a_window(self):
        source = logsources.get("github-events")
        self.assertEqual([source.standing({"record": kind}) for kind in
                          ("deploy_key", "webhook", "secret", "event", "workflow_run")],
                         [True, True, True, False, False])
        self.assertFalse(logsources.get("stripe-events").standing({"record": "webhook"}))
        self.assertTrue(source.collection_window)
        self.assertEqual({name for name, other in logsources.SOURCES.items() if other.collection_window},
                         {"github-events", "stripe-activity"}, "Stripe's activity log is read to its last page")
        self.assertEqual(hunt._windows({"github-events": {"window": {"from": "2026-12-03T00:00:00Z",
                                                                     "to": "2026-12-09T00:00:00Z"}},
                                        "stripe-events": {"window": {"from": None, "to": None}},
                                        "vercel-activity": {"window": "odd"}, "x": "odd"}),
                         {"github-events": (epoch_of("2026-12-03T00:00:00Z"), epoch_of("2026-12-09T00:00:00Z"))})

    def test_recognition_and_logsource(self):
        root = tempfile.mkdtemp(prefix="stillopen-gh-")
        self.addCleanup(shutil.rmtree, root, True)
        for name, value in (("events.json", EVENTS), ("keys.json", KEYS), ("hooks.json", HOOKS),
                            ("runs.json", RUNS)):
            with open(os.path.join(root, name), "w", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(value, indent=2))
            with self.subTest(name):
                self.assertEqual(logsources.sniff(os.path.join(root, name)), "github-events")
        self.assertEqual(logsources.folder_source("github-events/keys.json"), "github-events")
        self.assertEqual([s.name for s in logsources.for_logsource({"product": "github", "service": "events"})],
                         ["github-events"])
        self.assertEqual(logsources.for_logsource({"product": "github", "service": "audit"}), [])
        self.assertEqual(logsources.get("github-events").personal, ("actor", "member", "triggering_actor"))

    def test_rules_bind(self):
        rule = ("title: %s\nlogsource:\n    product: github\n    service: events\ndetection:\n    selection:\n"
                "%s    condition: selection\nlevel: high\n")
        ruleset = user_rules({
            "pub.yml": rule % ("Repository made public", "        type: PublicEvent\n"),
            "key.yml": rule % ("Deploy key can write", "        record: deploy_key\n        read_only: false\n"),
            "hook.yml": rule % ("Webhook without certificate checks", "        insecure_ssl: true\n"),
            "prt.yml": rule % ("Fork code on a privileged trigger",
                               "        run_event: pull_request_target\n        from_fork: true\n"),
        })
        hits = hunt_engine.hits_for_records(ruleset, "github-events", [EVENTS, KEYS, HOOKS, SECRETS, RUNS])
        self.assertEqual(sorted(hit["rule"] for hit in hits), ["hook", "key", "prt", "pub"])
        events = logsources.events_from_records("github-events", [MEMBER, KEYS[0], SECRETS])
        self.assertEqual([hunt_commands._kind(e) for e in events], ["MemberEvent", "deploy_key", "secret", "secret"])


def gargs(repo=REPO):
    return argparse.Namespace(github_repo=repo)


START = epoch_of("2026-12-01T00:00:00Z")
END = epoch_of("2026-12-07T00:00:00Z")


def replies(**changes):
    found = {"events": EVENTS, "keys": KEYS, "hooks": HOOKS, "actions/secrets": SECRETS,
             "environments": ENVIRONMENTS, "environments/production/secrets": ENV_SECRETS,
             "environments/QA%20env/secrets": QA_SECRETS, "actions/runs": RUNS}
    found.update(changes)
    return {key: value for key, value in found.items() if value is not None}


class CollectTest(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="stillopen-gh-collect-")

    def tearDown(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def collect(self, runner, args=None):
        return github.collect(runner, args or gargs(), START, END, self.out, lambda s: None)

    def test_command_shapes(self):
        self.assertEqual(github.api(REPO, "events", "page=2"), [
            "gh", "api", "--method", "GET", "repos/acme/app/events", "-f", "per_page=100", "-f", "page=2"])
        self.assertEqual(github.runs_command(REPO, START, END, 1)[-4:],
                         ["-f", "created=2026-12-01..2026-12-07", "-f", "page=1"])
        for bad in ("acme", "acme/app/x", "acme/app&calc", "../x/y", "acme/a b", "../x", "../..", "acme/..",
                    "acme/.", ".github/.github", "-acme/app", "acme/-app", "acme/.-x"):
            with self.subTest(bad):
                with self.assertRaises(CollectError):
                    github.api(bad, "events")
        self.assertEqual(github.api("acme/.github", "keys")[4], "repos/acme/.github/keys")
        for name, path in (("production", "production"), ("web-app / production", "web-app%20%2F%20production"),
                           ("Pr\u00e9visualisation", "Pr%C3%A9visualisation"), ("v1.2", "v1.2"), (".hidden", ".hidden"),
                           ("-x", "-x"), ("a%b&c", "a%25b%26c"), ("x" * 255, "x" * 255)):
            with self.subTest(environment=name):
                self.assertEqual(github.environment_path(name), "environments/%s/secrets" % path)
                self.assertRegex(github.environment_path(name), github.ENVIRONMENT_PATH)
        for bad in ("..", ".", "...", "", "a\x00b", "line\nbreak", "tab\there", "x" * 256, None, 7, ["x"]):
            with self.subTest(environment=bad):
                self.assertIsNone(github.environment_path(bad))
        lines = github.plan(gargs(), START, END)
        self.assertEqual(lines[0], "gh --version")
        self.assertIn("repos/acme/app/hooks", " ".join(lines))

    def test_reads_every_part(self):
        runner = FakeRunner(github_handler(replies()))
        (result,) = self.collect(runner)
        self.assertEqual((result["source"], result["cli"]), ("github-events", "gh 2.63.0"))
        self.assertEqual([call[4] for call in runner.calls[1:]], [
            "repos/acme/app/events", "repos/acme/app/keys", "repos/acme/app/hooks", "repos/acme/app/actions/secrets",
            "repos/acme/app/environments", "repos/acme/app/environments/production/secrets",
            "repos/acme/app/environments/QA%20env/secrets", "repos/acme/app/actions/runs"])
        self.assertEqual(result["rows"], 5 + 2 + 1 + 2 + 1 + 1 + 2)
        self.assertEqual(result["covered"], {"first": "2026-12-05T03:12:44Z", "last": "2026-12-05T07:00:00Z"})
        self.assertEqual((result["partial"], result["reason"]), (False, ""))
        self.assertEqual([f["path"] for f in result["files"]], [
            "github-events/events-page-0001.json", "github-events/keys.json", "github-events/hooks.json",
            "github-events/actions-secrets.json", "github-events/environments.json",
            "github-events/environment-secrets-production.json", "github-events/environment-secrets-QA-env.json",
            "github-events/runs-page-0001.json"])
        self.assertEqual(runner.unsafe_values(escaped=True), [])
        self.assertEqual(runner.unsafe_values(), ["repos/acme/app/environments/QA%20env/secrets"])

    def test_environment_names_that_need_escaping(self):
        """A hosting integration names environments like `web-app / production`: each name goes into its path
        percent-encoded, as one segment, and its secrets are saved under a slug, a slug already taken getting -2, -3
        whatever the letter case."""
        names = ["web-app / production", "web-app/production", "Web-App / Production", "Pr\u00e9visualisation",
                 "v1.2", "..", "staging"]
        environments = {"total_count": len(names), "environments": [{"name": name} for name in names]}
        secret = {"total_count": 1, "secrets": [
            {"name": "DEPLOY_HOOK", "created_at": "2026-12-04T00:00:00Z", "updated_at": "2026-12-04T00:00:00Z"}]}
        paths = ["web-app%20%2F%20production", "web-app%2Fproduction", "Web-App%20%2F%20Production",
                 "Pr%C3%A9visualisation", "v1.2", "staging"]
        runner = FakeRunner(github_handler(replies(environments=environments, **{
            "environments/%s/secrets" % path: {"total_count": 1, "secrets": [dict(secret["secrets"][0], name="HOOK_%d" % n)]}
            for n, path in enumerate(paths)})))
        (result,) = self.collect(runner)
        self.assertEqual([call[4] for call in runner.calls[1:] if "/environments/" in call[4]],
                         ["repos/acme/app/environments/%s/secrets" % path for path in paths])
        self.assertEqual(result["reason"], "the secrets of environment '..' were not read: its name cannot be put in "
                                           "a path")
        self.assertEqual([f["path"][len("github-events/"):] for f in result["files"] if "environment-secrets" in f["path"]],
                         ["environment-secrets-web-app-production.json",
                          "environment-secrets-web-app-production-2.json",
                          "environment-secrets-Web-App-Production-3.json",
                          "environment-secrets-Pr-visualisation.json", "environment-secrets-v1.2.json",
                          "environment-secrets-staging.json"])
        self.assertEqual(runner.unsafe_values(escaped=True), [])
        for value in runner.unsafe_values():
            self.assertRegex(value, r"^repos/acme/app/environments/(?:[A-Za-z0-9._~-]|%[0-9A-F]{2})+/secrets$")
        self.assertEqual(sum(1 for f in os.listdir(os.path.join(self.out, "github-events"))
                             if f.startswith("environment-secrets-")), 6, "no file overwrote another")
        result = hunt.hunt(self.out)
        self.assertEqual(result["files_not_read"], [])
        self.assertEqual(result["sources"][0]["events"], 5 + 2 + 1 + 2 + 6 + 2)

    def test_a_name_that_cannot_be_encoded_is_its_own_problem(self):
        """Found in review: a name holding a lone surrogate (valid JSON) made quote() raise, which lost the whole
        GitHub source. It is that environment's problem now, and the rest are read."""
        bad = "bad\ud800"
        self.assertIsNone(github.environment_path(bad))
        environments = {"total_count": 2, "environments": [{"name": "ok"}, {"name": bad}]}
        runner = FakeRunner(github_handler(replies(environments=environments, **{
            "environments/ok/secrets": {"total_count": 0, "secrets": []}})))
        (result,) = self.collect(runner)
        self.assertIn("the secrets of environment 'bad\\ud800' were not read: its name cannot be put in a path",
                      result["reason"])
        self.assertIn("repos/acme/app/environments/ok/secrets", [call[4] for call in runner.calls[1:]])
        self.assertIn("github-events/actions-secrets.json", [f["path"] for f in result["files"]])

    def test_environment_files(self):
        taken = set()
        self.assertEqual([github.environment_file(name, taken) for name in (
            "production", "Production", "a b", "a-b", "---", "../../etc", "\u00e9t\u00e9", "x" * 150)], [
            "environment-secrets-production.json", "environment-secrets-Production-2.json",
            "environment-secrets-a-b.json", "environment-secrets-a-b-2.json", "environment-secrets-environment.json",
            "environment-secrets-etc.json", "environment-secrets-t.json", "environment-secrets-%s.json" % ("x" * 100)])

    def test_a_part_that_fails_is_named(self):
        (result,) = self.collect(FakeRunner(github_handler(replies(hooks=None, environments={"environments": []}))))
        self.assertTrue(result["partial"])
        self.assertEqual(result["reason"], "webhooks could not be read: gh failed: Not Found (HTTP 404)")
        self.assertEqual(result["rows"], 5 + 2 + 2 + 2)

    def test_odd_environment_names_are_not_read(self):
        odd = {"total_count": 3, "environments": [{"name": ".."}, {"name": "."}, {"name": "production"},
                                                  {"name": "bad\x1bname"}]}
        runner = FakeRunner(github_handler(replies(environments=odd)))
        (result,) = self.collect(runner)
        self.assertEqual([call[4] for call in runner.calls[1:] if "/environments/" in call[4]],
                         ["repos/acme/app/environments/production/secrets"])
        self.assertIn("the secrets of environment '..' were not read", result["reason"])
        self.assertIn("the secrets of environment '.' were not read", result["reason"])
        self.assertIn("the secrets of environment 'bad\\x1bname' were not read", result["reason"])

    def test_listings_are_read_page_by_page(self):
        """A full page of 100 asks for the next; a listing GitHub counts as longer than what it gave is partial."""
        keys = [dict(KEYS[1], id=n, title="key-%d" % n) for n in range(100)]
        runner = FakeRunner(github_handler(replies(**{"keys": keys, "keys?page=2": KEYS})))
        (result,) = self.collect(runner)
        self.assertEqual([call[-1] for call in runner.calls[1:] if call[4].endswith("/keys")],
                         ["per_page=100", "page=2"])
        self.assertEqual(result["rows"], 5 + 102 + 1 + 2 + 1 + 1 + 2)
        self.assertIn("github-events/keys-page-0002.json", [f["path"] for f in result["files"]])
        self.assertEqual((result["partial"], result["reason"]), (False, ""))

        full = {"total_count": 150, "secrets": [dict(SECRETS["secrets"][1], name="S%d" % n) for n in range(100)]}
        short = {"total_count": 5, "secrets": SECRETS["secrets"]}
        cases = (({"actions/secrets": full, "actions/secrets?page=2": {"total_count": 150, "secrets": []}},
                  "actions/secrets: GitHub counts 150 but gave 100"),
                 ({"actions/secrets": short}, "actions/secrets: GitHub counts 5 but gave 2"),
                 ({"hooks": HOOKS * 100, "hooks?page=2": HOOKS * 100}, None))
        for changes, reason in cases:
            with self.subTest(reason):
                pages = {"hooks?page=%d" % n: HOOKS * 100 for n in range(2, 11)} if reason is None else {}
                (result,) = self.collect(FakeRunner(github_handler(replies(**dict(changes, **pages)))))
                self.assertIn(reason or "hooks: stopped after 10 pages", result["reason"])
                self.assertTrue(result["partial"])

    def test_three_full_pages_of_events(self):
        def page(day):
            return [gh_event("WatchEvent", {"action": "started"}, "2026-12-%02dT10:00:00Z" % day)] * 100
        runner = FakeRunner(github_handler(replies(**{"events": page(6), "events?page=2": page(5),
                                                      "events?page=3": page(4)})))
        (result,) = self.collect(runner)
        self.assertEqual([call[-1] for call in runner.calls[1:4]], ["page=1", "page=2", "page=3"])
        self.assertIn("events: GitHub keeps only the last 300, which reach back to 2026-12-04T10:00:00Z",
                      result["reason"])

    def test_nothing_readable(self):
        login = (1, "", "gh: Requires authentication (HTTP 401)\n")
        everything = {key: login for key in replies()}
        with self.assertRaises(CollectError) as caught:
            self.collect(FakeRunner(github_handler(everything)))
        self.assertIn("run `gh auth login` first", str(caught.exception))
        self.assertIn("gh failed: gh: Requires authentication (HTTP 401)", str(caught.exception))
        with self.assertRaises(CollectError) as caught:
            self.collect(FakeRunner(github_handler(replies(), version="gh version 1.14.0")))
        self.assertIn("needs 2.0.0 or later", str(caught.exception))

    def test_through_collect_then_hunt(self):
        out = os.path.join(self.out, "logs")
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stderr(stderr):
            code = collect.main(["--out", out, "--yes", "--days", "6", "--github-repo", REPO], stdout=stdout,
                                runner=FakeRunner(github_handler(replies())), sleep=lambda s: None, now=lambda: END)
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertIn("gh api --method GET repos/acme/app/events", stdout.getvalue())
        self.assertEqual([s["source"] for s in jsonio.load(os.path.join(out, "collect.json"))["sources"]],
                         ["github-events"])
        result = hunt.hunt(out)
        (source,) = result["sources"]
        self.assertEqual((source["source"], source["events"]), ("github-events", 14))
        self.assertEqual(result["files_not_read"], [])


if __name__ == "__main__":
    unittest.main()
