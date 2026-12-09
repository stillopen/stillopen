import json
import re
import unittest

import _path  # noqa: F401
from _path import SKILL
from lib import activity, schema_check

with open(SKILL + "/schema/findings.schema.json", encoding="utf-8") as handle:
    SCHEMA = json.load(handle)


class RecorderTest(unittest.TestCase):
    def test_ids_times_and_shape(self):
        times = iter(["2026-12-04T09:00:00.000Z", "2026-12-04T09:00:00.250Z"])
        recorder = activity.Recorder("probe", clock=lambda: next(times))
        first = recorder.add("probe", "probe.approve", "Approved")
        second = recorder.add("probe", "probe.request", "GET / answered 303", check_id="AUTH-002",
                              status=303, duration_ms=2.6, url="https://x.example/")
        self.assertEqual((first, second), ("probe:1", "probe:2"))
        self.assertEqual(recorder.events[1]["status"], "303")
        self.assertEqual(recorder.events[1]["duration_ms"], 2)
        for event in recorder.events:
            self.assertEqual(schema_check.validate_def(event, SCHEMA, "event"), [])

    def test_validation(self):
        recorder = activity.Recorder("run_checks")
        with self.assertRaises(ValueError):
            recorder.add("network", "scan.start", "x")
        with self.assertRaises(ValueError):
            recorder.add("scan", "scan.finish", "x")

    def test_now_format(self):
        self.assertRegex(activity.now(), r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


if __name__ == "__main__":
    unittest.main()
