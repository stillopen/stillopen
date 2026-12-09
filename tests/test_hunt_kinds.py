"""Rules that only match app events the logs never contained say so instead of reading as quiet."""
import unittest
from unittest import mock

import _path  # noqa: F401
from hunt_helpers import user_rules
from lib import hunt_engine, logsources

APP = "logsource:\n    product: webapp\n    service: api\n"


def app_rule(title, detection):
    return "title: %s\nname: %s\n%sdetection:\n%s" % (title, title.lower().replace(" ", "_"), APP, detection)


UNHANDLED = app_rule("Unhandled", "    selection:\n        event: stripe_webhook_unhandled\n    condition: selection\n")
FAILED = app_rule("Failed", "    selection:\n        event:\n            - stripe_webhook_failed\n"
                            "            - stripe_webhook_error\n        status: 200\n    condition: selection\n")
WILD = app_rule("Wild", "    selection:\n        event: stripe_*\n    condition: selection\n")
EITHER = app_rule("Either", "    named:\n        event: stripe_webhook_unhandled\n    any_status:\n"
                            "        status: 500\n    condition: named or any_status\n")
MODIFIED = app_rule("Modified", "    selection:\n        event|contains: unhandled\n    condition: selection\n")
UNPLANNED = app_rule("Unplanned", "    selection:\n        event: premium_access_granted\n    known_plan:\n"
                                  "        user_plan: pro\n    condition: selection and not known_plan\n")
NEGATED = app_rule("Negated", "    selection:\n        event: login\n    condition: not selection\n")
TWICE = ("title: Twice\nname: twice\ncorrelation:\n    type: event_count\n    rules:\n        - unhandled\n"
         "    group-by:\n        - user\n    timespan: 1h\n    condition:\n        gte: 2\n")


def app_events(*names):
    return logsources.events_from_records("app", [
        {"time": "2026-12-02T10:00:%02dZ" % i, "event": name, "status": 200, "user": "u1", "user_plan": "free"}
        for i, name in enumerate(names)])


def rows(files, events):
    ruleset = user_rules(files)
    hits, stats, _matched = hunt_engine.run(ruleset, events)
    return {row["id"]: (row["status"], row["reason"], row["blind_fields"], row["hits"])
            for row in hunt_engine.rule_rows(ruleset, hits, stats)}


class EventKindTest(unittest.TestCase):
    def test_an_event_the_logs_never_had(self):
        found = rows({"u.yml": UNHANDLED}, app_events("login", "report_viewed"))
        self.assertEqual(found["u"], ("ran", "these logs never had a stripe_webhook_unhandled event",
                                      ["a stripe_webhook_unhandled event"], 0))

    def test_several_names_are_listed(self):
        found = rows({"f.yml": FAILED}, app_events("login"))
        self.assertEqual(found["f"][1], "these logs never had stripe_webhook_failed or stripe_webhook_error events")

    def test_a_logged_event_that_did_not_match_is_quiet(self):
        found = rows({"f.yml": FAILED}, logsources.events_from_records("app", [
            {"time": "2026-12-02T10:00:00Z", "event": "Stripe_Webhook_Failed", "status": 500}]))
        self.assertEqual(found["f"], ("ran", "", [], 0))

    def test_hits_are_never_called_blind(self):
        found = rows({"u.yml": UNHANDLED}, app_events("stripe_webhook_unhandled"))
        self.assertEqual(found["u"], ("ran", "", [], 1))

    def test_rules_that_can_match_any_event_make_no_claim(self):
        found = rows({"w.yml": WILD, "e.yml": EITHER, "m.yml": MODIFIED}, app_events("login"))
        self.assertEqual([found[key][2] for key in ("w", "e", "m")], [[], [], []])

    def test_filters_under_not_do_not_count(self):
        found = rows({"un.yml": UNPLANNED, "n.yml": NEGATED}, app_events("login"))
        self.assertEqual(found["un"][2], ["a premium_access_granted event"])
        self.assertEqual(found["n"], ("ran", "", [], 0))

    def test_correlations_over_a_never_logged_event(self):
        found = rows({"u.yml": UNHANDLED + "---\n" + TWICE}, app_events("login"))
        self.assertEqual(found["u"][1], "these logs never had a stripe_webhook_unhandled event")

    def test_too_many_kinds_to_track_make_no_claim(self):
        with mock.patch.object(hunt_engine, "MAX_KINDS", 2):
            found = rows({"u.yml": UNHANDLED}, app_events("a", "b", "c"))
        self.assertEqual(found["u"], ("ran", "", [], 0))

    def test_only_app_logs_have_kinds(self):
        self.assertEqual(logsources.get("app").kind, "event")
        self.assertEqual([name for name, source in logsources.SOURCES.items() if source.kind], ["app"])


if __name__ == "__main__":
    unittest.main()
