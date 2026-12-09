import unittest

import _path  # noqa: F401
from lib.timeparse import iso, parse_bound, parse_time

NOON = 1764676800.0  # 2025-12-02T12:00:00Z


class ParseTimeTest(unittest.TestCase):
    def test_iso_forms(self):
        for text in ("2025-12-02T12:00:00Z", "2025-12-02 12:00:00", "2025-12-02T14:00:00+02:00",
                     "2025-12-02T07:00:00-0500", "2025-12-02T12:00Z", "2025-12-02t12:00:00z"):
            with self.subTest(text):
                self.assertEqual(parse_time(text), NOON)
        self.assertAlmostEqual(parse_time("2025-12-02T12:00:00.123456789Z"), NOON + 0.123456, places=5)

    def test_epochs_of_every_size(self):
        for value in (NOON, int(NOON) * 1000, int(NOON) * 1000000, int(NOON) * 1000000000, str(int(NOON) * 1000)):
            with self.subTest(value):
                self.assertAlmostEqual(parse_time(value), NOON, places=3)

    def test_access_log_times(self):
        self.assertEqual(parse_time("02/Dec/2025:14:00:00 +0200"), NOON)
        self.assertEqual(parse_time("02/Dec/2025:12:00:00"), NOON)

    def test_unreadable(self):
        for value in ("yesterday", "2025-13-02T12:00:00Z", "31/Feb/2025:12:00:00 +0000", None, True, {}, "12"):
            with self.subTest(value):
                self.assertIsNone(parse_time(value))

    def test_times_outside_1970_to_9999_are_refused(self):
        self.assertEqual(parse_time("9999-12-31T23:59:59Z"), 253402300799.0)
        self.assertEqual(iso(253402300799.0), "9999-12-31T23:59:59.000Z")
        for value in ("1960-01-01T00:00:00Z", 1e30, -5, "0000-01-01T00:00:00Z"):
            with self.subTest(value):
                self.assertIsNone(parse_time(value))

    def test_iso_output_and_bounds(self):
        self.assertEqual(iso(NOON + 0.25), "2025-12-02T12:00:00.250Z")
        self.assertEqual(parse_bound("2025-12-02"), NOON - 12 * 3600)
        self.assertEqual(parse_bound("2025-12-02T12:00:00Z"), NOON)
        with self.assertRaises(ValueError):
            parse_bound("soon")


if __name__ == "__main__":
    unittest.main()
