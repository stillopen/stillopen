import io
import os
import unittest
from unittest import mock

import _path  # noqa: F401
from lib import terminal

DAY = 1796169600  # 2026-12-02T00:00:00Z


def hit(time, level="high", rule="HUNT-008", summary="198.51.100.23 read 14 tables"):
    return {"time": time, "level": level, "rule": rule, "source": "supabase-api", "summary": summary}


def rule(rule_id, status, reason="", origin="pack", blind=()):
    return {"id": rule_id, "status": status, "reason": reason, "origin": origin, "blind_fields": list(blind)}


RESULT = {
    "rules": [rule("HUNT-008", "ran"), rule("WH-001", "ran", origin="check"),
              rule("SEC-001", "not_run", "needs server_egress_ips: set it in hunt.config.json", "check"),
              rule("DB-001", "ran", "these logs never had jwt_role", "check", ["jwt_role"]),
              rule("HUNT-017", "no_logs", "no logs from Stripe events"),
              rule("mine", "not_loaded", "unsupported modifier windash", "user")],
    "sources": [{"events": 1200, "first": "2026-12-02T09:00:00.000Z", "last": "2026-12-05T09:00:00.000Z"},
                {"events": 0, "first": None, "last": None}],
    "hits": [hit("2026-12-02T14:02:11.000Z"), hit("2026-12-02T15:00:00.000Z", "medium", "WH-001"),
             hit("2026-12-03T01:00:00.000Z", "informational", "HUNT-007")],
    "summary": {"by_level": {"critical": 0, "high": 1, "medium": 1, "low": 0, "informational": 1}},
    "files_not_read": [{"path": "misc/notes.txt", "reason": "not a log format this tool knows"}],
    "warnings": ["Supabase auth was only partly collected: rate limited"],
}


class FrequencyTest(unittest.TestCase):
    def test_hourly_and_daily(self):
        hits = [hit("2026-12-02T10:05:00.000Z"), hit("2026-12-02T10:50:00.000Z"), hit("2026-12-02T12:00:00.000Z")]
        self.assertEqual(terminal.frequency(hits, DAY + 36000, DAY + 43300, terminal.ASCII),
                         "2 Dec 10:00 @ = 2 Dec 12:00")
        daily = terminal.frequency(hits + [hit("2026-12-05T01:00:00.000Z")], DAY, DAY + 4 * 86400, terminal.BLOCKS)
        self.assertEqual(daily, "2 Dec %s  3 Dec    4 Dec    5 Dec %s  6 Dec  " % (terminal.BLOCKS[7], terminal.BLOCKS[2]))
        self.assertEqual(terminal.frequency(hits, None, None, terminal.ASCII), "")


class StandingTest(unittest.TestCase):
    def test_standing_settings_stay_off_the_chart(self):
        """A deploy key last changed in June, read from a source whose oldest setting dates from March, is listed
        under "Standing settings"; the per-day chart covers the days of the changes, as without it."""
        sources = [dict(RESULT["sources"][0], source="supabase-api"),
                   {"source": "github-events", "events": 3, "first": "2026-03-15T12:00:00.000Z",
                    "last": "2026-12-04T08:00:00.000Z"}]
        standing = dict(hit("2026-06-15T08:00:00.000Z", "low", "HUNT-104", "Deploy key deploy-bot can write"),
                        source="github-events", standing=True)
        result = dict(RESULT, sources=sources, hits=RESULT["hits"] + [standing])
        text = terminal.render(result, "low", color=False, encoding="ascii")
        chart = [line for line in text.splitlines() if "Hits per" in line]
        self.assertEqual(chart, ["  Hits per day    2 Dec @  3 Dec =  4 Dec    5 Dec  "])
        listed = text.split("Standing settings, reported on every run (the time is the last change):\n")[1]
        self.assertTrue(listed.startswith("2026-06-15 08:00:00  low           HUNT-104"), listed[:80])
        early = dict(hit("2026-11-30T23:00:00.000Z", "medium", "HUNT-101", "Collaborator added"), source="github-events")
        text = terminal.render(dict(result, hits=result["hits"] + [early]), "low", color=False, encoding="ascii")
        chart = [line for line in text.splitlines() if "Hits per" in line][0]
        self.assertTrue(chart.startswith("  Hits per day    30 Nov =  1 Dec    2 Dec @"), chart)


class RenderTest(unittest.TestCase):
    def test_plain_render(self):
        text = terminal.render(RESULT, "low", color=False, encoding="ascii")
        lines = text.splitlines()
        self.assertEqual(lines[:3], [
            "stillopen hunt",
            "Rules  5 loaded (2 pack, 3 check) - 1 not run - 1 not loaded",
            "Logs   1,200 events from 1 source - 2026-12-02 09:00 to 2026-12-05 09:00 UTC"])
        self.assertIn("2026-12-02 14:02:11  high          HUNT-008  supabase-api     198.51.100.23 read 14 tables", lines)
        self.assertNotIn("HUNT-007", text.split("Results summary")[0])
        summary = text.split("Results summary")[1]
        for expected in ("critical 0   high 1   medium 1   low 0   informational 1",
                         "Hits per day    2 Dec @  3 Dec =  4 Dec    5 Dec  ",
                         "Not run         SEC-001 needs server_egress_ips: set it in hunt.config.json",
                         "Not loaded      mine unsupported modifier windash",
                         "Fields missing  DB-001: these logs never had jwt_role",
                         "No logs         1 rule had no logs to read: Stripe events",
                         "Not read        misc/notes.txt: not a log format this tool knows",
                         "Warning         Supabase auth was only partly collected: rate limited"):
            self.assertIn(expected, summary)
        self.assertNotIn("\033[", text)

    def test_colour_quiet_limit_and_levels(self):
        coloured = terminal.render(RESULT, "informational", color=True, encoding="utf-8")
        self.assertIn(terminal.COLORS["high"] + "high         " + terminal.RESET, coloured)
        self.assertIn(terminal.BLOCKS[7], coloured)
        quiet = terminal.render(RESULT, "low", color=False, quiet=True)
        self.assertNotIn("Time (UTC)", quiet)
        limited = "\n".join(terminal.table(RESULT["hits"], "informational", False, 2))
        self.assertIn("... 1 more in timeline.csv", limited)
        self.assertEqual(terminal.table([], "low", False, 5)[-1], "No hits at low or above.")
        self.assertTrue(terminal.at_least("critical", "high"))
        self.assertFalse(terminal.at_least("low", "medium"))

    def test_when_colour_is_used(self):
        self.assertFalse(terminal.use_color(io.StringIO()))
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            tty = mock.Mock()
            tty.isatty.return_value = True
            self.assertFalse(terminal.use_color(tty))
        self.assertFalse(terminal.use_color(io.StringIO(), wanted=False))


if __name__ == "__main__":
    unittest.main()
