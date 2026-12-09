"""A record read twice counts once: two collections that overlap give each record, count and hit once, with one
worker or several, and the hunt says how many it dropped."""
import argparse
import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
import hunt
from hunt_helpers import TempRules
from lib import hunt_commands, hunt_parallel, logsources
from lib.collectors.base import epoch_of

T0 = epoch_of("2026-12-05T03:00:00Z")
FAILED = 'password authentication failed for user "supabase_admin"'


def pg_row(n):
    return {"type": "log-entry", "data": {
        "id": "row-%d" % n, "timestamp": (T0 + n) * 1000000, "source": "postgres_logs", "event_message": FAILED,
        "log_attributes": {"parsed.error_severity": "FATAL", "parsed.sql_state_code": "28P01",
                           "parsed.user_name": "supabase_admin", "parsed.connection_from": "203.0.113.9:5432"}}}


def gh_event(n, kind="WatchEvent"):
    return {"id": "4400%d" % n, "type": kind, "actor": {"login": "someone-%d" % n}, "repo": {"name": "acme/app"},
            "payload": {}, "created_at": "2026-12-05T03:%02d:00Z" % n}


def stripe_event(n):
    return {"id": "evt_%d" % n, "object": "event", "type": "charge.succeeded", "created": T0 + n,
            "livemode": True, "data": {"object": {"id": "ch_%d" % n}}}


ACCESS = '198.51.100.7 - - [05/Dec/2026:03:00:01 +0000] "POST /login HTTP/1.1" 401 12 "-" "curl/8.5"'
FILES = {
    "supabase-postgres/a.jsonl": [pg_row(n) for n in range(10)],
    "supabase-postgres/b.jsonl": [pg_row(n) for n in range(5, 15)],
    "github-events/events-1.json": [gh_event(1), gh_event(2), gh_event(3, "PublicEvent")],
    "github-events/events-2.json": [gh_event(2), gh_event(3, "PublicEvent"), gh_event(4)],
    "stripe-events/page-1.json": {"object": "list", "data": [stripe_event(1), stripe_event(2)]},
    "stripe-events/page-2.json": {"object": "list", "data": [stripe_event(2)]},
    "webserver/access.log": [ACCESS, ACCESS],
    "webserver/old-access.log": [ACCESS],
}
RULES = {
    "fatal.yml": "title: Refused database login\nlogsource:\n    product: supabase\n    service: postgres\n"
                 "detection:\n    selection:\n        error_severity: FATAL\n    condition: selection\nlevel: low\n",
    "public.yml": "title: Repository made public\nlogsource:\n    product: github\n    service: events\n"
                  "detection:\n    selection:\n        type: PublicEvent\n    condition: selection\nlevel: high\n",
}


class RepeatsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="stillopen-repeats-")
        for rel, value in FILES.items():
            path = os.path.join(cls.root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                if rel.endswith(".jsonl"):
                    handle.write("".join(json.dumps(row) + "\n" for row in value))
                elif rel.endswith(".log"):
                    handle.write("".join(line + "\n" for line in value))
                else:
                    handle.write(json.dumps(value))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def run_hunt(self, **options):
        with TempRules(RULES) as rules:
            return hunt.hunt(self.root, rules_dir=rules, include_pack=False, **options)

    def test_overlapping_collections_count_once(self):
        # Access log lines carry no id and are not matched as repeats (the hunt keeps nothing per line), so
        # old-access.log's line counts again: constant memory for sources without ids is worth that.
        result = self.run_hunt()
        events = {source["source"]: source["events"] for source in result["sources"]}
        self.assertEqual(events, {"supabase-postgres": 15, "github-events": 4, "stripe-events": 2, "webserver": 3})
        files = {f["path"]: (f["events"], f["duplicates"]) for source in result["sources"] for f in source["files"]}
        self.assertEqual(files, {
            "supabase-postgres/a.jsonl": (10, 0), "supabase-postgres/b.jsonl": (5, 5),
            "github-events/events-1.json": (3, 0), "github-events/events-2.json": (1, 2),
            "stripe-events/page-1.json": (2, 0), "stripe-events/page-2.json": (0, 1),
            "webserver/access.log": (2, 0), "webserver/old-access.log": (1, 0)})
        self.assertEqual((result["summary"]["duplicates"], result["summary"]["events"]), (8, 24))
        hits = [hit["rule"] for hit in result["hits"]]
        self.assertEqual((hits.count("fatal"), hits.count("public")), (15, 1))

    def test_the_same_with_several_workers(self):
        """Parts read in other processes: a repeat across parts and files is still dropped once, in file order."""
        one = self.run_hunt()
        many = self.run_hunt(workers=2, part_bytes=256)
        self.assertEqual(many["run"]["timing"]["workers"], 2)
        for key in ("sources", "hits"):
            self.assertEqual(many[key], one[key], key)
        self.assertEqual(many["summary"]["duplicates"], 8)

    def test_the_other_commands_count_once_too(self):
        args = argparse.Namespace(logs=self.root, start=None, end=None, source=None)
        events, readers, _not_read = hunt_commands.read_events(args)
        self.assertEqual(len(list(events)), 24)
        self.assertEqual(sum(reader.events for reader in readers), 24)


class IdTest(unittest.TestCase):
    def test_an_event_read_again_with_other_text_is_known_by_its_id(self):
        """GitHub may return the same event with its payload slimmed differently: its id, not its text, makes it one."""
        root = tempfile.mkdtemp(prefix="stillopen-ids-")
        self.addCleanup(shutil.rmtree, root, True)
        os.makedirs(os.path.join(root, "github-events"))
        for name, event in (("a.json", gh_event(7, "PublicEvent")),
                            ("b.json", dict(gh_event(7, "PublicEvent"), payload={"slimmed": True}))):
            with open(os.path.join(root, "github-events", name), "w", encoding="utf-8") as handle:
                json.dump([event], handle)
        with TempRules(RULES) as rules:
            result = hunt.hunt(root, rules_dir=rules, include_pack=False)
        (source,) = result["sources"]
        self.assertEqual((source["events"], result["summary"]["duplicates"]), (1, 1))
        self.assertEqual([hit["rule"] for hit in result["hits"]], ["public"])


class MemoryTest(unittest.TestCase):
    """The hunt keeps nothing per event for a source without ids, and a bounded number of texts otherwise."""

    def test_records_without_an_id_keep_no_key(self):
        def lines(count):
            for n in range(count):
                yield {"_source": "webserver", "_ref": "access.log:%d" % n, "_time": T0 + n, "_id": None,
                       "_raw": ACCESS.replace("03:00:01", "03:00:%02d" % (n % 60)) + str(n)}
        keyed = hunt_parallel._Keyed(FakeReader(lines(100000)))
        self.assertEqual(sum(1 for _event in keyed), 100000, "positive control: every line went through")
        self.assertEqual(keyed.keys, [])
        self.assertIsNone(logsources.record_key(next(lines(1))))
        with_ids = hunt_parallel._Keyed(FakeReader(
            {"_source": "stripe-events", "_ref": "p:%d" % n, "_time": T0 + n, "_id": "evt_%d" % n, "_raw": "{}"}
            for n in range(3)))
        self.assertEqual(len(list(with_ids)) and len(with_ids.keys), 3)

    def test_the_text_store_is_bounded(self):
        repeats = logsources.Repeats(max_texts=10)
        for n in range(1000):
            self.assertFalse(repeats.repeat("a.json", "text", b"%d" % n))
        self.assertEqual(len(repeats.texts), 10)
        self.assertTrue(repeats.repeat("b.json", "text", b"3"), "a kept text is still a repeat in another file")
        self.assertFalse(repeats.repeat("a.json", "text", b"3"), "the same file holds it twice: two records")
        self.assertFalse(repeats.repeat("b.json", "text", b"500"), "past the bound a text is not kept")
        self.assertEqual(logsources.Repeats().max_texts, logsources.Repeats.MAX_TEXTS)
        self.assertTrue(logsources.get("github-events").text_keys)
        self.assertFalse(any(source.text_keys for name, source in logsources.SOURCES.items()
                             if name != "github-events"))


class FakeReader:
    def __init__(self, events):
        self.events, self.label, self.source = events, "fake", None

    def __iter__(self):
        return iter(self.events)


if __name__ == "__main__":
    unittest.main()
