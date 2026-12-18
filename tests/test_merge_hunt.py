import collections
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr

import _path  # noqa: F401
import merge
import render_demo
from browser import DATE, demo_hunt, demo_report
from fixtures import demo_app, specs
from lib import finding, jsonio, logsources

PLANTED = {"DB-001": 106, "WH-001": 15, "HUNT-012": 12, "PW-004": 8, "AUTH-011": 6, "PW-001": 6, "AUTH-008": 4,
           "PW-005": 3, "HUNT-014": 2, "AB-003": 1, "AUTH-002": 1, "AUTH-003": 1, "AUTH-006": 1, "AUTH-007": 1,
           "DB-003": 1, "DB-005": 1, "DB-006": 1, "HUNT-001": 1, "HUNT-002": 1, "HUNT-007": 1, "HUNT-008": 1,
           "HUNT-009": 1, "HUNT-015": 1, "HUNT-016": 1, "HUNT-017": 1, "HUNT-074": 1, "PAY-001": 1, "PAY-002": 1,
           "PAY-008": 1, "PW-011": 1}


class DemoHuntTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hunt = demo_hunt()
        cls.report = demo_report(with_hunt=True)

    def test_the_hunt_finds_the_planted_stories_and_nothing_else(self):
        self.assertEqual(dict(collections.Counter(hit["rule"] for hit in self.hunt["hits"])), PLANTED)
        rows = {row["id"]: row for row in self.hunt["rules"]}
        self.assertEqual((rows["SEC-001"]["status"], rows["HUNT-006"]["status"]), ("not_run", "not_run"))
        self.assertEqual(rows["AUTH-001"]["status"], "ran")

    def test_no_email_reaches_the_report(self):
        text = json.dumps(self.report["hunt"]) + json.dumps([item.get("hunt") for item in self.report["findings"]])
        self.assertNotIn("@example.com", text)
        self.assertIn("person-1", text)
        self.assertTrue(self.report["hunt"]["pseudonyms"])
        raw = merge.hunt_for_report(self.hunt, raw=True)
        self.assertIn("@example.com", json.dumps(raw))
        self.assertFalse(raw["pseudonyms"])

    def test_the_summary_names_people_as_the_hits_do(self):
        hunt_ = self.report["hunt"]
        entities = json.dumps(hunt_["summary"]["entities"])
        self.assertNotIn("@example.com", entities)
        self.assertTrue(re.findall(r"person-\d+", entities), "the demo's top accounts are people")
        raw = merge.hunt_for_report(self.hunt, raw=True)
        self.assertIn("@example.com", json.dumps(raw["summary"]["entities"]))
        # The report keeps 50 hits a rule, so some people are only in the summary. Everyone
        # in both carries the same name in both.
        raw_hits, named_hits = json.dumps(raw["hits"]), json.dumps(hunt_["hits"])
        both = 0
        for before, after in zip(raw["summary"]["entities"]["account"], hunt_["summary"]["entities"]["account"]):
            if '"%s"' % before["value"] in raw_hits:
                both += 1
                self.assertIn('"%s"' % after["value"], named_hits, before["value"])
        self.assertGreater(both, 2)

    def test_hits_are_capped(self):
        hits = self.report["hunt"]["hits"]
        self.assertEqual(sum(1 for hit in hits if hit["rule"] == "DB-001"), 50)
        self.assertEqual(self.report["hunt"]["truncated"], {"DB-001": 56})
        self.assertTrue(all(len(hit["events"]) <= 5 for hit in hits))
        sweep = [hit for hit in hits if hit["rule"] == "HUNT-009"][0]
        self.assertEqual((len(sweep["events"]), sweep["more_events"]), (5, 100))
        self.assertNotIn("run", self.report["hunt"])

    def test_problems_say_what_the_logs_show(self):
        status = {}
        for item in self.report["findings"]:
            status.setdefault(item["check_id"], set()).add(item["hunt"]["status"])
        expected = {"AUTH-001": {"none_seen"}, "AUTH-002": {"signs"}, "DB-001": {"signs"}, "PAY-001": {"signs"},
                    "PW-001": {"signs"}, "PW-004": {"signs"}, "SEC-001": {"not_run"}, "WH-001": {"signs"},
                    "PAY-002": {"signs"}, "AUTH-007": {"signs"}, "AUTH-011": {"signs"}, "PAY-003": {"blind"}, "WH-004": {"blind"},
                    "WH-008": {"blind"}}
        self.assertEqual({check: status[check] for check in expected}, expected)
        reasons = {item["check_id"]: item["hunt"]["reason"] for item in self.report["findings"]}
        self.assertEqual(reasons["WH-008"], "these logs never had a stripe_webhook_unhandled event")
        webhook = [item for item in self.report["findings"] if item["check_id"] == "WH-001"][0]["hunt"]
        self.assertEqual((webhook["hits"], webhook["first"], webhook["sources"]),
                         (15, "2026-12-02T14:00:00.000Z", ["Vercel requests", "Web server"]))
        quiet = [item for item in self.report["findings"] if item["check_id"] == "AUTH-001"][0]["hunt"]
        self.assertEqual(quiet["window"]["from"][:10], "2026-12-01")
        secret = [item for item in self.report["findings"] if item["check_id"] == "SEC-001"][0]["hunt"]
        self.assertEqual(secret["reason"], "needs server_egress_ips: set it in hunt.config.json")

    def test_signs_come_first_within_each_severity(self):
        order = [(finding.SEVERITY_ORDER[item["severity"]], item["hunt"]["status"] != "signs")
                 for item in self.report["findings"]]
        self.assertEqual(order, sorted(order))

    def test_activity_includes_the_hunt(self):
        actions = [event["action"] for event in self.report["run"]["activity"]]
        for action in ("hunt.start", "hunt.read", "hunt.rules", "hunt.done"):
            self.assertIn(action, actions)
        merged = [e for e in self.report["run"]["activity"] if e["action"] == "merge"][0]
        self.assertIn("the log hunt found 183 hits", merged["text"])


class WithoutHuntTest(unittest.TestCase):
    def test_reports_without_a_hunt_are_unchanged(self):
        report = demo_report()
        self.assertNotIn("hunt", report)
        self.assertFalse(any("hunt" in item for item in report["findings"]))


class PseudonymTest(unittest.TestCase):
    def test_names_follow_first_appearance(self):
        names = merge.Pseudonyms()
        self.assertEqual([names.name("B@example.com"), names.name("a@example.com"), names.name(" b@EXAMPLE.com")],
                         ["person-1", "person-2", "person-1"])
        self.assertEqual(names.text("login by a@example.com from x"), "login by person-2 from x")
        scrubbed = merge._scrub({"actor_username": "Sam Smith", "note": "c@example.com", "n": 3}, names,
                                {"actor_username"})
        self.assertEqual(scrubbed, {"actor_username": "person-3", "n": 3, "note": "person-4"})

    def test_encoded_emails_and_names_in_summaries(self):
        names = merge.Pseudonyms()
        self.assertEqual(names.text("select=*&email=eq.jane.doe%40example.com"), "select=*&email=person-1")
        self.assertEqual(names.name("JANE.DOE@example.com"), names.name("jane.doe%40EXAMPLE.com"))
        hit = {"rule": "r", "summary": "3 events for actor_username Jane Doe within 1m", "title": "t",
               "group": {"actor_username": "Jane Doe"}, "events": [{"fields": {"actor_username": "Jane Doe"}}]}
        clean = merge._scrub_hit(hit, merge.Pseudonyms(), {"actor_username"})
        self.assertNotIn("Jane Doe", json.dumps(clean))
        self.assertEqual(clean["summary"], "3 events for actor_username person-1 within 1m")

    def test_names_inside_other_fields(self):
        """Vercel's activity text names who acted; that name becomes the person's pseudonym, as a whole word only."""
        hit = {"rule": "r", "summary": "user-token-created: dev created a token", "title": "t", "group": {},
               "events": [{"fields": {"principal": "dev", "text": "dev created a token for /dev/app (dev's)",
                                      "path": "/dev/null", "note": "devops"}}]}
        clean = merge._scrub_hit(hit, merge.Pseudonyms(), {"principal"})
        self.assertEqual(clean["events"][0]["fields"], {"principal": "person-1", "path": "/dev/null", "note": "devops",
                                                        "text": "person-1 created a token for /dev/app (person-1's)"})
        bare = {"rule": "r", "summary": "s", "title": "t"}
        self.assertEqual(merge._scrub_hit(bare, merge.Pseudonyms(), {"principal"}), bare)

    def github_hit(self, record):
        """A one-event hit on a GitHub record, as the hunt makes it."""
        (event,) = logsources.events_from_records("github-events", [record])
        fields = {key: value for key, value in event.items() if not key.startswith("_")}
        return {"rule": "r", "title": "t", "count": 1, "group": {},
                "summary": logsources.get("github-events").summary(fields),
                "events": [{"ref": "x:1", "source": "github-events", "fields": fields}]}

    def test_logins_inside_names_of_things(self):
        """A login that is also a branch name changes only where it is the person; a repository's owner becomes the
        owner's pseudonym, in any case."""
        delete = {"id": "2", "type": "DeleteEvent", "actor": {"login": "main"}, "repo": {"name": "acme/app"},
                  "payload": {"ref": "main", "ref_type": "branch"}, "created_at": "2026-12-05T03:12:44Z"}
        clean = merge._scrub_hit(self.github_hit(delete), merge.Pseudonyms(), merge._personal_fields())
        self.assertEqual(clean["events"][0]["fields"], {"record": "event", "type": "DeleteEvent", "actor": "person-1",
                                                        "repo": "acme/app", "ref": "main", "ref_type": "branch"})
        self.assertEqual(clean["summary"], "DeleteEvent branch main by person-1")
        release = {"id": "3", "type": "ReleaseEvent", "actor": {"login": "dev-2"}, "repo": {"name": "acme/dev-2"},
                   "payload": {"action": "published", "release": {"tag_name": "dev-2"}},
                   "created_at": "2026-12-05T03:12:44Z"}
        clean = merge._scrub_hit(self.github_hit(release), merge.Pseudonyms(), merge._personal_fields())
        self.assertEqual((clean["events"][0]["fields"]["release_tag"], clean["events"][0]["fields"]["repo"],
                          clean["summary"]), ("dev-2", "acme/dev-2", "ReleaseEvent published dev-2 by person-1"))
        run = {"id": 7, "name": "CI", "event": "pull_request_target", "path": ".github/workflows/ci.yml",
               "head_branch": "x", "workflow_id": 3, "run_attempt": 1, "created_at": "2026-12-05T03:12:44Z",
               "actor": {"login": "Evil-X"}, "triggering_actor": {"login": "evil-x"},
               "head_repository": {"full_name": "evil-x/app"}, "repository": {"full_name": "owner-x/app"}}
        clean = merge._scrub_hit(self.github_hit(run), merge.Pseudonyms(), merge._personal_fields())
        fields = clean["events"][0]["fields"]
        self.assertEqual((fields["actor"], fields["triggering_actor"], fields["head_repository"], fields["repo"]),
                         ("person-1", "person-1", "person-1/app", "owner-x/app"))
        self.assertEqual(clean["summary"], "workflow run CI on pull_request_target from person-1/app by person-1")
        member = {"id": "1", "type": "MemberEvent", "actor": {"login": "owner-x"}, "repo": {"name": "owner-x/app"},
                  "payload": {"action": "added", "member": {"login": "new-collab"}},
                  "created_at": "2026-12-05T03:12:44Z"}
        clean = merge._scrub_hit(self.github_hit(member), merge.Pseudonyms(), merge._personal_fields())
        self.assertEqual((clean["events"][0]["fields"]["repo"], clean["summary"]),
                         ("person-1/app", "MemberEvent added person-2 by person-1"))
        self.assertNotIn("owner-x", json.dumps(clean))

    def test_names_in_any_case_and_at_the_end_of_a_sentence(self):
        """Pseudonyms count Dev-Two and dev-two as one person, so the text does too; a full stop ends a name, a host
        does not."""
        hit = {"rule": "r", "summary": "user-token-created: dev-two created a token.", "title": "t", "group": {},
               "events": [{"fields": {"principal": "Dev-Two", "text": "dev-two created a token. Seen: DEV-TWO.",
                                      "note": "Environment variables were pulled by Dev-Two.",
                                      "host": "dev-two.example", "path": "/dev-two./x"}}]}
        clean = merge._scrub_hit(hit, merge.Pseudonyms(), {"principal"})
        self.assertEqual(clean["events"][0]["fields"], {
            "principal": "person-1", "text": "person-1 created a token. Seen: person-1.",
            "note": "Environment variables were pulled by person-1.", "host": "dev-two.example",
            "path": "/dev-two./x"})
        self.assertEqual(clean["summary"], "user-token-created: person-1 created a token.")


class MergeCliTest(unittest.TestCase):
    def test_hunt_flag(self):
        work = tempfile.mkdtemp(prefix="stillopen-merge-")
        try:
            paths = []
            for index, fragment in enumerate(render_demo.fragments_for("vulnerable", demo_app("vulnerable"), specs(),
                                                                       with_probe=False)):
                path = os.path.join(work, "f%d.json" % index)
                jsonio.dump(fragment, path)
                paths.append(path)
            hunt_path = os.path.join(work, "hunt.json")
            jsonio.dump(demo_hunt(), hunt_path)
            out = os.path.join(work, "findings.json")
            code = merge.main(["--fragments"] + paths + ["--out", out, "--app-name", "Demo", "--date", DATE,
                                                         "--hunt", hunt_path])
            self.assertEqual(code, 0)
            self.assertTrue(jsonio.load(out)["hunt"]["pseudonyms"])
            with redirect_stderr(io.StringIO()) as err:
                code = merge.main(["--fragments"] + paths + ["--out", out, "--app-name", "Demo", "--hunt",
                                   os.path.join(work, "missing.json")])
            self.assertEqual(code, 2)
            self.assertIn("Merge failed", err.getvalue())
        finally:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
