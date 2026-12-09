"""The hunt's speed work changes speed only: the rule index, the per-event cache, the time
and field-path fast paths, line-aligned file parts and several workers all give exactly
what the plain way gives."""
import calendar
import copy
import datetime
import gzip
import json
import os
import random
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from _path import CHECKS_DIR, DEMO
import hunt
import make_logs
from lib import fieldpath, hunt_engine, hunt_parallel, hunt_rules, logsources, sigma, timeparse
from lib import spec as speclib
from lib.fieldpath import MISSING
from test_hunt_pack import pack


def pin(detection):
    return sigma.compile_detection(detection).pin


class PinTest(unittest.TestCase):
    def test_plain_values_pin_their_field(self):
        self.assertEqual(pin({"s": {"path": "/Token", "method": ["POST", "put"]}, "condition": "s"}),
                         ("path", frozenset(["/token"])))
        self.assertEqual(pin({"s": {"status": 200}, "condition": "s"}), ("status", frozenset(["200"])))
        self.assertEqual(pin({"s": {"type|cased": "Charge.Failed"}, "condition": "s"}),
                         ("type", frozenset(["charge.failed"])))

    def test_tests_that_are_not_plain_equality_pin_nothing(self):
        for body in ({"path|contains": "/token"}, {"path": "/tok*"}, {"path": "/to?en"}, {"path": "a\\*b"},
                     {"path": None}, {"path": ["/token", None]}, {"path|all": ["a", "b"]},
                     {"path|re": "^/token$"}, {"ip|cidr": "10.0.0.0/8"}, {"path|exists": True},
                     {"status|gte": 200}, {"path|startswith": "/"}):
            with self.subTest(body):
                self.assertIsNone(pin({"s": body, "condition": "s"}))
        self.assertIsNone(pin({"k": ["union select"], "condition": "k"}))

    def test_conditions(self):
        a, b = {"type": "a"}, {"type": ["b", "c"]}
        self.assertEqual(pin({"x": a, "y": b, "condition": "x or y"}), ("type", frozenset("abc")))
        self.assertEqual(pin({"x": a, "y": {"other": "z"}, "condition": "x or y"}), None)
        self.assertEqual(pin({"x": a, "y": b, "condition": "x and y"}), ("type", frozenset("a")))
        self.assertEqual(pin({"x": a, "y": {"status": 1}, "condition": "x and not y"}), ("type", frozenset("a")))
        self.assertEqual(pin({"x": a, "condition": "not x"}), None)
        self.assertEqual(pin({"sel_1": a, "sel_2": b, "condition": "1 of sel_*"}), ("type", frozenset("abc")))
        self.assertEqual(pin({"sel_1": a, "sel_2": {"m": "q"}, "condition": "all of sel_*"}),
                         ("m", frozenset("q")))
        self.assertEqual(pin({"s": [{"type": "a", "m": "x"}, {"type": "b"}], "condition": "s"}),
                         ("type", frozenset("ab")))

    def test_a_list_valued_field_can_meet_two_pins_on_it(self):
        compiled = sigma.compile_detection({"x": {"tag": "a"}, "y": {"tag": "b"}, "condition": "x and y"})
        self.assertTrue(compiled.match({"tag": ["a", "b"]}))
        index = hunt_engine.RuleIndex([_Rule(compiled)])
        self.assertTrue(index.candidates(_cached({"tag": ["A", "b"]})), "the index keeps the rule for this event")


class _Rule:
    def __init__(self, compiled):
        self.compiled = compiled


def _cached(event):
    event[sigma.CACHE] = {}
    return event


def _variants(record, rng):
    """The event, and copies with case changed, numbers as text, a field dropped, or (in app
    logs, which hold any JSON) a value in a list: the shapes an index or cache could mishandle."""
    out = [record]
    keys = [key for key in record if not key.startswith("_")]
    for _ in range(3):
        copy_ = copy.deepcopy(record)
        if not keys:
            break
        key = rng.choice(keys)
        value = copy_[key]
        roll = rng.random()
        if isinstance(value, str) and roll < 0.4:
            copy_[key] = value.upper() if rng.random() < 0.5 else value.swapcase()
        elif isinstance(value, int) and not isinstance(value, bool) and roll < 0.6:
            copy_[key] = str(value)
        elif roll < 0.8 and record.get("_source") == "app":
            copy_[key] = [value, "other"]
        else:
            del copy_[key]
        out.append(copy_)
    return out


class _Demo:
    """The demo logs, written once for the module, and the full rule set over them."""
    folder = None

    @classmethod
    def logs(cls):
        if cls.folder is None:
            cls.folder = tempfile.mkdtemp(prefix="stillopen-speed-")
            make_logs.write(cls.folder)
        return cls.folder


def tearDownModule():
    if _Demo.folder:
        shutil.rmtree(_Demo.folder, ignore_errors=True)


def full_rules():
    placeholders = {}
    for _key, _file, side in pack():
        placeholders.update(side["tests"]["placeholders"])
    config = hunt_rules.load_config(os.path.join(DEMO, "hunt.config.json"))
    config["placeholders"].update(placeholders)
    return hunt_rules.load_rules(specs=speclib.load_all(CHECKS_DIR), config=config)


class IndexAndCacheTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ruleset = full_rules()
        rng = random.Random(41)
        events = []
        for path, label in logsources.find_files(_Demo.logs()):
            source = logsources.folder_source(label) or logsources.sniff(path)
            events += list(logsources.FileReader(path, label, source))
        for _key, _file, side in pack():
            events += logsources.events_from_records(side["tests"]["source"], side["tests"]["match"])
            events += logsources.events_from_records(side["tests"]["source"], side["tests"]["no_match"])
        cls.events = []
        for event in events:
            cls.events += _variants(event, rng)
        cls.events.sort(key=lambda event: event["_time"])

    def test_some_rules_are_indexed(self):
        pinned = [rule for rule in hunt_engine.detections(self.ruleset) if rule.compiled.pin]
        self.assertGreater(len(pinned), 10)

    def test_the_index_never_changes_a_hit(self):
        with_index = hunt_engine.run(self.ruleset, copy.deepcopy(self.events), use_index=True)
        without = hunt_engine.run(self.ruleset, copy.deepcopy(self.events), use_index=False)
        self.assertGreater(len(with_index[0]), 100, "the events reach many rules")
        self.assertEqual(with_index[0], without[0])
        self.assertEqual(with_index[2], without[2])

    def test_the_cache_never_changes_a_match(self):
        for rule in hunt_engine.detections(self.ruleset):
            for event in self.events:
                plain = rule.compiled.match(event)
                cached = dict(event)
                cached[sigma.CACHE] = {}
                self.assertEqual(rule.compiled.match(cached), plain, rule.key)
                self.assertEqual(rule.compiled.match(cached), plain, "%s, from a warm cache" % rule.key)


class TimeTest(unittest.TestCase):
    @staticmethod
    def reference(year, month, day, hour, minute, second):
        try:
            datetime.datetime(year, month, day, hour, minute, second)
        except ValueError:
            return None
        return calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))

    def test_the_day_cache_agrees_with_the_calendar(self):
        rng = random.Random(5)
        cases = [(2024, 2, 29, 0, 0, 0), (2026, 2, 29, 0, 0, 0), (2026, 12, 31, 23, 59, 59), (2026, 1, 1, 24, 0, 0),
                 (2026, 1, 1, 0, 60, 0), (2026, 1, 1, 0, 0, 60), (0, 1, 1, 0, 0, 0), (9999, 12, 31, 23, 59, 59),
                 (2026, 13, 1, 0, 0, 0), (2026, 0, 1, 0, 0, 0), (2026, 4, 31, 0, 0, 0), (1, 1, 1, 0, 0, 0)]
        for _ in range(3000):
            cases.append((rng.randint(1960, 2100), rng.randint(0, 13), rng.randint(0, 32),
                          rng.randint(-1, 25), rng.randint(-1, 61), rng.randint(-1, 61)))
        for case in cases:
            for _ in range(2):
                self.assertEqual(timeparse._epoch(*case), self.reference(*case), case)

    def test_forms(self):
        self.assertEqual(timeparse.parse_time("2026-12-02T10:01:00Z"), 1796205660.0)
        self.assertEqual(timeparse.parse_time("02/Dec/2026:10:01:00 +0000"), 1796205660.0)
        self.assertEqual(timeparse.parse_time("1796205660"), 1796205660.0)
        self.assertIsNone(timeparse.parse_time("2026-02-30T10:00:00Z"))


class DigTest(unittest.TestCase):
    @staticmethod
    def reference(obj, path):
        def walk(obj, parts):
            if not parts:
                return obj
            if isinstance(obj, list):
                return walk(obj[0], parts) if obj else MISSING
            if not isinstance(obj, dict):
                return MISSING
            for cut in range(len(parts), 0, -1):
                key = ".".join(parts[:cut])
                if key in obj:
                    found = walk(obj[key], parts[cut:])
                    if found is not MISSING:
                        return found
            return MISSING
        return walk(obj, path.split("."))

    def test_agrees_with_the_plain_walk(self):
        rng = random.Random(9)
        words = ["a", "b", "a.b", "c", "b.c", "a.b.c"]

        def value(depth):
            roll = rng.random()
            if depth > 2 or roll < 0.35:
                return rng.choice([None, "", 0, "x", True])
            if roll < 0.55:
                return [value(depth + 1) for _ in range(rng.randint(0, 2))]
            return {rng.choice(words): value(depth + 1) for _ in range(rng.randint(0, 3))}
        for _ in range(4000):
            obj = value(0)
            path = rng.choice(["a", "b", "a.b", "a.b.c", "b.c", "c.a", "a.c.b"])
            self.assertIs(type(fieldpath.dig(obj, path)), type(self.reference(obj, path)))
            self.assertEqual(fieldpath.dig(obj, path), self.reference(obj, path), (obj, path))


class PartsTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="stillopen-parts-")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.root, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def whole_and_parts(self, path, source, size):
        source = logsources.get(source)
        whole = list(logsources.raw_records(path, "f", source))
        parts = logsources.parts_of(path, source, size)
        joined = []
        for part in parts:
            joined += list(logsources.raw_records(path, "f", source, part))
        return whole, joined, parts

    def test_text_lines_with_every_line_ending(self):
        lines = []
        for n in range(60):
            ending = [b"\n", b"\r\n", b"\r"][n % 3]
            lines.append(b'198.51.100.%d - - [02/Dec/2026:10:00:%02d +0000] "GET /p%d HTTP/1.1" 200 5 "-" "x"'
                         % (n, n % 60, n) + ending)
            if n % 7 == 0:
                lines.append(b"\n")
        path = self.write("access.log", b"".join(lines) + "caf\u00e9\n".encode("utf-8"))
        for size in (1, 7, 40, 97, 500, 4096):
            whole, joined, parts = self.whole_and_parts(path, "webserver", size)
            with self.subTest(size=size):
                self.assertEqual(joined, whole)
                if size <= 500:
                    self.assertGreater(len(parts), 3)
        self.assertEqual(logsources.parts_of(path, logsources.get("webserver"), os.path.getsize(path)), [None])

    def test_json_lines_split_and_a_long_line_still_counts_once(self):
        records = [json.dumps({"timestamp": "2026-12-02T10:00:%02dZ" % (n % 60), "path": "/token", "status": 400,
                               "remote_addr": "203.0.113.%d" % n}).encode() + b"\n" for n in range(50)]
        records.insert(20, b"x" * (logsources.MAX_LINE + 10) + b"\n")
        path = self.write("auth.jsonl", b"".join(records))
        for size in (64, 1000, 300000):
            whole, joined, _parts = self.whole_and_parts(path, "supabase-auth", size)
            self.assertEqual(joined, whole, size)
        self.assertIn(("f:21", None, ""), whole)

    def test_documents_and_gzip_are_read_whole(self):
        doc = self.write("events.json", json.dumps([{"id": n, "type": "charge.failed", "created": 1796205660}
                                                     for n in range(200)]).encode())
        self.assertEqual(logsources.parts_of(doc, logsources.get("stripe-events"), 10), [None])
        packed = os.path.join(self.root, "access.log.gz")
        with gzip.open(packed, "wb") as handle:
            handle.write(b'198.51.100.1 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"\n' * 500)
        self.assertEqual(logsources.parts_of(packed, logsources.get("webserver"), 10), [None])


class WorkersTest(unittest.TestCase):
    def test_one_worker_and_three_give_the_same_hunt(self):
        specs = speclib.load_all(CHECKS_DIR)
        config = hunt_rules.load_config(os.path.join(DEMO, "hunt.config.json"))
        one = hunt.hunt(_Demo.logs(), specs=specs, config=config, workers=1)
        three = hunt.hunt(_Demo.logs(), specs=specs, config=config, workers=3, part_bytes=4096)
        for result in (one, three):
            result.pop("run")
        self.assertEqual(len(one["hits"]), 161, "the demo's hits")
        self.assertEqual(json.dumps(three, sort_keys=True), json.dumps(one, sort_keys=True))

    def test_unreadable_lines_keep_their_order_across_parts(self):
        root = tempfile.mkdtemp(prefix="stillopen-workers-")
        try:
            os.makedirs(os.path.join(root, "webserver"))
            with open(os.path.join(root, "webserver", "access.log"), "w", encoding="utf-8", newline="\n") as handle:
                for n in range(1, 401):
                    if n in (10, 120, 250, 390):
                        handle.write("not a log line %d\n" % n)
                    else:
                        handle.write('198.51.100.%d - - [02/Dec/2026:10:%02d:00 +0000] "GET /x HTTP/1.1" 404 5 "-" "x"\n'
                                     % (n % 250, n % 60))
            one = hunt.hunt(root, workers=1)
            two = hunt.hunt(root, workers=2, part_bytes=2048)
            for result in (one, two):
                result.pop("run")
            read = one["sources"][0]["files"][0]
            self.assertEqual((read["skipped"], read["skipped_lines"]),
                             (4, ["webserver/access.log:10", "webserver/access.log:120", "webserver/access.log:250"]))
            self.assertEqual(json.dumps(two, sort_keys=True), json.dumps(one, sort_keys=True))
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_the_parts_are_many(self):
        files = [(path, label, logsources.folder_source(label) or logsources.sniff(path))
                 for path, label in logsources.find_files(_Demo.logs())]
        parts = sum(len(logsources.parts_of(path, logsources.get(source), 4096)) for path, _l, source in files)
        self.assertGreater(parts, 2 * len(files), "the comparison above splits files, not only shares them out")

    def test_the_cli_refuses_no_workers(self):
        with open(os.devnull, "w") as quiet:
            self.assertEqual(hunt.main([_Demo.logs(), "--workers", "0", "--quiet"], stdout=quiet), 1)

    def test_default_workers(self):
        self.assertEqual(hunt_parallel.default_workers(), max(1, min(4, os.cpu_count() or 1)))


class UnicodeTest(unittest.TestCase):
    """Case is ignored by folding both sides, so the index and the match agree for every letter.
    Lower-casing a whole value gave the Greek final sigma, lower-casing each character did not."""

    def test_folding_matches_and_the_index_offers_the_rule(self):
        cases = [("A\u03a3", "a\u03c3"), ("A\u03a3", "a\u03c2"), ("A\u03a3", "A\u03a3"), ("STRASSE", "stra\u00dfe"), ("stra\u00dfe", "STRASSE")]
        for value, text in cases:
            with self.subTest(value=value, text=text):
                compiled = sigma.compile_detection({"s": {"name": value}, "condition": "s"})
                event = _cached({"name": text})
                self.assertTrue(compiled.match(event))
                self.assertTrue(hunt_engine.RuleIndex([_Rule(compiled)]).candidates(event))
        for key, text in (("name|contains", "xxA\u03a3yy"), ("name|startswith", "a\u03c3..."), ("name|endswith", "..A\u03a3")):
            compiled = sigma.compile_detection({"s": {key: "a\u03c2"}, "condition": "s"})
            self.assertTrue(compiled.match({"name": text}), key)
        self.assertTrue(sigma.compile_detection({"s": {"name": "STR*E"}, "condition": "s"}).match({"name": "stra\u00dfe"}))

    def test_cased_stays_exact(self):
        compiled = sigma.compile_detection({"s": {"name|cased": "A\u03a3"}, "condition": "s"})
        self.assertTrue(compiled.match(_cached({"name": "A\u03a3"})))
        self.assertFalse(compiled.match(_cached({"name": "a\u03c3"})))
        self.assertTrue(hunt_engine.RuleIndex([_Rule(compiled)]).candidates(_cached({"name": "A\u03a3"})))


class CacheKeyTest(unittest.TestCase):
    """A log record may hold a key named like anything; none can stand in for the cache."""

    def test_a_record_with_its_own_texts_key(self):
        compiled = sigma.compile_detection({"s": {"user": "alice"}, "condition": "s"})
        for odd in ("oops", {"user": [True, ["zzz"], ["zzz"]]}, ["x"]):
            records = [{"time": "2026-12-02T10:00:00Z", "_texts": odd, "user": "alice"}]
            event = logsources.events_from_records("app", records)[0]
            self.assertTrue(compiled.match(event), odd)
            self.assertTrue(compiled.match(_cached(dict(event))), odd)
        self.assertFalse(isinstance(sigma.CACHE, str), "the cache's key is not text")


def _big_log(root, name, lines=300):
    os.makedirs(os.path.join(root, "webserver"), exist_ok=True)
    path = os.path.join(root, "webserver", name)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for n in range(lines):
            handle.write('198.51.100.%d - - [02/Dec/2026:10:%02d:00 +0000] "GET /x HTTP/1.1" 404 5 "-" "x"\n'
                         % (n % 250, n % 60))
    return path


class TroubleTest(unittest.TestCase):
    """What one worker survives, several do too, with the same result."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="stillopen-trouble-")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def same(self, files, **kwargs):
        ruleset = hunt_rules.load_rules(specs={})
        recipe = {"specs": {}, "config": hunt_rules.load_config(), "user_dir": None, "include_pack": True}
        one = hunt_parallel.scan_files(ruleset, files, workers=1, recipe=recipe, part_bytes=2048)
        two = hunt_parallel.scan_files(ruleset, files, workers=2, recipe=recipe, part_bytes=2048, **kwargs)
        for first, second in ((one[0], two[0]), (one[1].sources, two[1].sources)):
            self.assertEqual(first, second)
        self.assertEqual({k: vars(v) for k, v in one[2].items()}, {k: vars(v) for k, v in two[2].items()})
        return one

    def test_a_file_gone_before_it_is_read(self):
        path = _big_log(self.root, "a.log")
        gone = os.path.join(self.root, "webserver", "gone.log")
        one = self.same([(path, "webserver/a.log", "webserver"), (gone, "webserver/gone.log", "webserver")])
        self.assertIn("stopped reading webserver/gone.log", one[2]["webserver/gone.log"].error)

    def test_a_file_that_cannot_be_looked_into(self):
        path = _big_log(self.root, "a.log")
        real = logsources.parts_of

        def locked(path_, source, part_bytes):
            raise PermissionError("locked")
        logsources.parts_of = locked
        try:
            self.same([(path, "webserver/a.log", "webserver"), (path, "webserver/b.log", "webserver")])
        finally:
            logsources.parts_of = real

    def test_user_rules_reach_every_worker(self):
        logs = os.path.join(self.root, "logs")
        _big_log(logs, "a.log", 600)
        rules = os.path.join(self.root, "rules")
        os.makedirs(rules)
        with open(os.path.join(rules, "mine.yml"), "w", encoding="utf-8", newline="\n") as handle:
            handle.write("title: Not found\nstatus: experimental\nlogsource:\n    category: webserver\n"
                         "detection:\n    s:\n        sc-status: 404\n    condition: s\nlevel: low\n")
        one = hunt.hunt(logs, rules_dir=rules, workers=1)
        two = hunt.hunt(logs, rules_dir=rules, workers=2, part_bytes=4096)
        for result in (one, two):
            result.pop("run")
        self.assertEqual(sum(1 for h in one["hits"] if h["rule"] == "mine"), 600)
        self.assertEqual(json.dumps(two, sort_keys=True), json.dumps(one, sort_keys=True))


class LineCountTest(unittest.TestCase):
    def test_a_carriage_return_at_the_end_of_a_block(self):
        root = tempfile.mkdtemp(prefix="stillopen-cr-")
        saved = logsources.BLOCK
        try:
            path = os.path.join(root, "a.log")
            data = b"".join((b"line %d" % n) + [b"\r\n", b"\r", b"\n"][n % 3] for n in range(200))
            with open(path, "wb") as handle:
                handle.write(data)
            source = logsources.get("webserver")
            whole = list(logsources.raw_records(path, "f", source))
            for block in (1, 2, 3, 5, 7):
                logsources.BLOCK = block
                for size in (5, 9, 40):
                    joined = []
                    for part in logsources.parts_of(path, source, size):
                        joined += list(logsources.raw_records(path, "f", source, part))
                    self.assertEqual(joined, whole, (block, size))
        finally:
            logsources.BLOCK = saved
            shutil.rmtree(root, ignore_errors=True)

    def test_json_lines_with_a_long_first_record(self):
        root = tempfile.mkdtemp(prefix="stillopen-long-")
        try:
            path = os.path.join(root, "auth.jsonl")
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps({"timestamp": "2026-12-02T10:00:00Z", "path": "/token", "status": 400,
                                         "remote_addr": "203.0.113.1", "pad": "x" * 6000}) + "\n")
                for n in range(4):
                    handle.write(json.dumps({"timestamp": "2026-12-02T10:00:0%dZ" % n, "path": "/token",
                                             "status": 400, "remote_addr": "203.0.113.2"}) + "\n")
            records = list(logsources.raw_records(path, "f", logsources.get("supabase-auth")))
            self.assertEqual(len(records), 5)
            self.assertTrue(all(record is not None for _ref, record, _text in records))
            self.assertEqual([ref for ref, _r, _t in records], ["f:%d" % n for n in range(1, 6)])
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
