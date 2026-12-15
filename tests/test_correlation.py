import unittest

import _path  # noqa: F401
from lib import correlation
from lib.sigma import RuleError

T0 = 1764684000  # 2 Dec 2025 14:00 UTC; any fixed number works


def items(rule, times, **fields):
    return [{"t": T0 + t, "ref": "%s:%d" % (rule, n), "rule": rule, "fields": dict(fields)}
            for n, t in enumerate(times)]


def spec(kind="event_count", rules=("fail",), group_by=("ip",), timespan="10m", condition=None, **extra):
    body = {"type": kind, "rules": list(rules), "group-by": list(group_by), "timespan": timespan}
    if condition is not None:
        body["condition"] = condition
    body.update(extra)
    return correlation.check_correlation_rule({"title": "t", "correlation": body})


class ShapeTest(unittest.TestCase):
    def test_timespans(self):
        self.assertEqual([correlation.timespan_seconds(t) for t in ("30s", "10m", "1h", "2d")], [30, 600, 3600, 172800])
        for bad in ("10", "1w", "0m", "m"):
            with self.assertRaises(RuleError):
                correlation.timespan_seconds(bad)

    def test_normalised_spec(self):
        result = correlation.check_correlation_rule({"title": "t", "correlation": {
            "type": "value_count", "rules": "read", "group-by": "ip", "timespan": "5m",
            "condition": {"field": "table", "gte": 10}, "generate": True}})
        self.assertEqual(result, {"type": "value_count", "rules": ["read"], "group_by": ["ip"], "timespan": 300,
                                  "condition": {"gte": 10}, "field": "table", "generate": True})

    def test_refusals(self):
        cases = (
            ({"type": "value_sum", "rules": ["a"], "timespan": "1m", "condition": {"gte": 1}}, "unsupported"),
            ({"type": "event_count", "rules": ["a"], "timespan": "1m", "condition": {"gte": 1},
              "aliases": {"x": {}}}, "aliases"),
            ({"type": "event_count", "rules": ["a"], "timespan": "1m"}, "needs a condition"),
            ({"type": "value_count", "rules": ["a"], "timespan": "1m", "condition": {"gte": 2}}, "field"),
            ({"type": "event_count", "rules": [], "timespan": "1m", "condition": {"gte": 1}}, "needs rules"),
            ({"type": "event_count", "rules": ["a"], "timespan": "1m", "condition": {"over": 1}}, "operator"),
            ({"type": "temporal", "rules": ["a"], "timespan": "1m"}, "two or more"),
            ({"type": "sometimes", "rules": ["a"], "timespan": "1m"}, "unknown correlation type"),
        )
        for body, words in cases:
            with self.subTest(words):
                with self.assertRaises(RuleError) as caught:
                    correlation.check_correlation_rule({"title": "t", "correlation": body})
                self.assertIn(words, str(caught.exception))

    def test_threshold_override(self):
        self.assertEqual(correlation.apply_threshold({"gte": 20}, 50), {"gte": 50})
        self.assertEqual(correlation.apply_threshold({"gt": 2, "lte": 9}, 4), {"gt": 4, "lte": 9})


class EventCountTest(unittest.TestCase):
    def test_a_burst_from_one_address(self):
        found = items("fail", range(0, 250, 10), ip="198.51.100.7") + items("fail", range(0, 50, 10), ip="192.0.2.1")
        hits = correlation.evaluate(spec(condition={"gte": 20}), found)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["group"], {"ip": "198.51.100.7"})
        self.assertEqual(hit["count"], 25)
        self.assertEqual(hit["peak"], 25)
        self.assertEqual(hit["first"], T0)
        self.assertEqual(hit["time"], T0 + 190)
        self.assertEqual(hit["last"], T0 + 240)
        self.assertEqual(hit["ends"], [T0 + t for t in range(190, 250, 10)])

    def test_spread_out_events_do_not_qualify(self):
        found = items("fail", range(0, 1200, 60), ip="198.51.100.7")
        self.assertEqual(correlation.evaluate(spec(condition={"gte": 20}), found), [])

    def test_separate_bursts_are_separate_hits(self):
        found = items("fail", list(range(0, 30, 1)) + list(range(3600, 3630, 1)), ip="198.51.100.7")
        hits = correlation.evaluate(spec(condition={"gte": 20}), found)
        self.assertEqual([hit["count"] for hit in hits], [30, 30])

    def test_items_without_the_group_field_are_left_out(self):
        found = items("fail", range(0, 30))
        self.assertEqual(correlation.evaluate(spec(condition={"gte": 20}), found), [])
        self.assertEqual(len(correlation.evaluate(spec(group_by=(), condition={"gte": 20}), found)), 1)

    def test_ranges(self):
        found = items("fail", range(0, 3), ip="a") + items("fail", range(0, 6), ip="b")
        hits = correlation.evaluate(spec(condition={"gt": 2, "lte": 4}), found)
        self.assertEqual([hit["group"]["ip"] for hit in hits], ["a"])
        hits = correlation.evaluate(spec(condition={"eq": 6}), found)
        self.assertEqual([hit["group"]["ip"] for hit in hits], ["b"])


class ValueCountTest(unittest.TestCase):
    def test_many_tables_from_one_address(self):
        found = [dict(item, fields={"ip": "198.51.100.23", "table": "t%d" % n})
                 for n, item in enumerate(items("read", range(0, 120, 10)))]
        found += [dict(item, fields={"ip": "192.0.2.9", "table": "profiles"}) for item in items("read", range(50))]
        hits = correlation.evaluate(spec("value_count", rules=("read",), timespan="5m",
                                         condition={"gte": 10, "field": "table"}), found)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["group"], {"ip": "198.51.100.23"})
        self.assertEqual(hits[0]["distinct"], 12)


class NestedFieldTest(unittest.TestCase):
    """A correlation reads its group-by and value_count fields as a detection reads a field: a flat key, else a dotted
    path into nested objects (app logs keep them nested), so a rule can group by user.id."""

    def test_group_by_a_dotted_path(self):
        found = [dict(item, fields={"user": {"id": "u1"}}) for item in items("fail", range(0, 50, 10))]
        hits = correlation.evaluate(spec(group_by=("user.id",), condition={"gte": 5}), found)
        self.assertEqual([hit["group"] for hit in hits], [{"user.id": "u1"}])
        flat = [dict(item, fields={"user.id": "u1"}) for item in items("fail", range(0, 50, 10))]
        self.assertEqual(len(correlation.evaluate(spec(group_by=("user.id",), condition={"gte": 5}), flat)), 1)
        nothing = [dict(item, fields={"user": {"id": None}}) for item in items("fail", range(0, 50, 10))]
        self.assertEqual(correlation.evaluate(spec(group_by=("user.id",), condition={"gte": 5}), nothing), [],
                         "a null group value is no group")

    def test_value_count_of_a_dotted_path(self):
        found = [dict(item, fields={"ip": "198.51.100.7", "req": {"table": "t%d" % n}})
                 for n, item in enumerate(items("read", range(0, 100, 10)))]
        hits = correlation.evaluate(spec("value_count", rules=("read",), condition={"gte": 10, "field": "req.table"}),
                                    found)
        self.assertEqual([hit["distinct"] for hit in hits], [10])


class TemporalTest(unittest.TestCase):
    def test_unordered(self):
        both = items("a", [0], ip="x") + items("b", [60], ip="x") + items("a", [0], ip="y")
        hits = correlation.evaluate(spec("temporal", rules=("a", "b"), timespan="5m"), both)
        self.assertEqual([hit["group"]["ip"] for hit in hits], ["x"])
        self.assertEqual(hits[0]["distinct"], 2)

    def test_ordered(self):
        right = items("burst", [0], ip="x") + items("ok", [120], ip="x")
        wrong = items("ok", [0], ip="y") + items("burst", [120], ip="y")
        hits = correlation.evaluate(spec("temporal_ordered", rules=("burst", "ok"), timespan="30m"), right + wrong)
        self.assertEqual([hit["group"]["ip"] for hit in hits], ["x"])
        self.assertEqual(hits[0]["time"], T0 + 120)

    def test_too_far_apart(self):
        found = items("burst", [0], ip="x") + items("ok", [3600], ip="x")
        self.assertEqual(correlation.evaluate(spec("temporal_ordered", rules=("burst", "ok"), timespan="30m"), found), [])


if __name__ == "__main__":
    unittest.main()
