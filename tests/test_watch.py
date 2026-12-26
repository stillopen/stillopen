"""watch.py: reads on a schedule, a rolling hunt, one alert a new hit, the coverage it shows, and its dashboard."""
import http.client
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import _path  # noqa: F401
from _path import DEMO
import make_logs
import watch
from lib.collectors import stripe
from lib.collectors.base import CollectError

NOW = 1796374800    # 2026-12-04T09:00:00Z, the end of the demo's three days
CONFIG = os.path.join(DEMO, "hunt.config.json")


class FakeProvider:
    """A provider whose reads hand over the files queued for them, as a CLI's output would arrive."""
    NAME, LABEL, FLAG = "supabase", "Supabase", "--supabase-ref"

    def __init__(self, queue=(), fail=False, name="supabase"):
        self.queue, self.fail, self.calls, self.NAME = list(queue), fail, [], name

    def wanted(self, _args):
        return True

    def plan(self, _args, _start, _end):
        return ["read the fake logs"]

    def collect(self, _runner, _args, start, end, out, _sleep, _recorder=None):
        self.calls.append((start, end))
        if self.fail:
            raise CollectError("the CLI said no")
        files = self.queue.pop(0) if self.queue else {}
        for rel, text in files.items():
            path = os.path.join(out, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        return [{"source": "app", "rows": sum(t.count("\n") for t in files.values()), "partial": False, "reason": "",
                 "covered": {"first": watch.iso_z(start), "last": watch.iso_z(end)} if files else None}]


def demo_files():
    root = tempfile.mkdtemp(prefix="stillopen-watch-demo-")
    try:
        make_logs.write(root)
        found = {}
        for folder, _dirs, names in os.walk(root):
            for name in names:
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as handle:
                    found[os.path.relpath(path, root).replace(os.sep, "/")] = handle.read()
        return found
    finally:
        shutil.rmtree(root, ignore_errors=True)


def mcp_call(when, address="203.0.113.200"):
    return json.dumps({"time": when, "event": "mcp_request", "route": "/api/mcp", "mcp_method": "tools/call",
                       "tool": "list_reports", "status": 200, "client_ip": address}) + "\n"


class CycleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.demo = demo_files()

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="stillopen-watch-")
        self.args = watch.build_parser().parse_args(["--dir", self.dir, "--supabase-ref", "abcdefghijklmnopqrst",
                                                     "--config", CONFIG, "--yes"])
        os.makedirs(os.path.join(self.dir, "logs"))
        self.state = watch.State(self.dir)
        self.config, self.ruleset = watch.load(self.args)
        self.told = []

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def run_cycle(self, provider, now=NOW):
        return watch.cycle(self.args, self.state, self.dir, None, self.config, self.ruleset, now,
                           notify=lambda title, body: self.told.append((title, body)), providers=[provider])

    def test_the_first_read_shows_and_later_reads_alert_each_new_hit_once(self):
        provider = FakeProvider([self.demo, {"app/later-1.jsonl": mcp_call("2026-12-04T08:30:00.000Z")}, {}])
        first = self.run_cycle(provider)
        self.assertTrue(first["first"])
        self.assertGreater(first["hits"], 100, "the demo's hits are found")
        self.assertEqual((first["new"], self.told), (0, []), "the first read only shows")
        second = self.run_cycle(provider, NOW + 300)
        self.assertEqual(second["new"], 1)
        self.assertEqual(len(self.told), 1)
        self.assertIn("1 new high hit", self.told[0][0])
        self.assertIn("AUTH-011", self.told[0][1])
        third = self.run_cycle(provider, NOW + 600)
        self.assertEqual((third["new"], len(self.told)), (0, 1), "a hit already told is not told again")

    def test_a_muted_rule_and_a_lower_level_do_not_alert(self):
        provider = FakeProvider([self.demo, {"app/later-1.jsonl": mcp_call("2026-12-04T08:31:00.000Z")}])
        self.run_cycle(provider)
        self.state.data["muted"] = ["AUTH-011"]
        self.assertEqual(self.run_cycle(provider, NOW + 300)["new"], 0)
        self.assertEqual(self.told, [])
        self.assertTrue(watch.at_least("critical", "high"))
        self.assertFalse(watch.at_least("medium", "high"))

    def test_reads_continue_from_where_they_stopped(self):
        provider = FakeProvider([self.demo, {}])
        self.run_cycle(provider)
        self.run_cycle(provider, NOW + 300)
        (start1, end1), (start2, end2) = provider.calls
        self.assertEqual((end1 - start1), 24 * 3600, "the first read goes back --first-hours")
        self.assertEqual(start2, end1 - watch.OVERLAP)
        self.assertEqual(end2, NOW + 300)

    def test_a_failed_read_is_kept_and_the_others_still_run(self):
        bad, good = FakeProvider(fail=True, name="vercel"), FakeProvider([self.demo])
        summary = watch.cycle(self.args, self.state, self.dir, None, self.config, self.ruleset, NOW,
                              providers=[bad, good])
        self.assertEqual(summary["failed"], 1)
        reads = self.state.data["reads"]
        self.assertEqual([(r["provider"], r["ok"]) for r in reads], [("vercel", False), ("supabase", True)])
        self.assertIn("the CLI said no", reads[0]["reason"])
        self.assertNotIn("vercel", self.state.data["cursor"], "a failed read does not move its cursor")

    def test_the_state_survives_a_restart(self):
        self.run_cycle(FakeProvider([self.demo]))
        again = watch.State(self.dir)
        self.assertTrue(again.data["baseline"])
        self.assertEqual(again.data["told"], self.state.data["told"])


class CoverageTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="stillopen-watch-")
        self.state = watch.State(self.dir)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def args(self, *extra):
        return watch.build_parser().parse_args(["--dir", self.dir, "--vercel-project", "web"] + list(extra))

    def test_hours_a_provider_may_have_dropped_are_named(self):
        asked_from = watch.iso_z(NOW - 3 * 3600)
        self.state.data["reads"] = [{"provider": "vercel", "source": "vercel-requests", "asked": [asked_from,
                                                                                                    watch.iso_z(NOW)],
                                     "at": watch.iso_z(NOW), "ok": True, "rows": 4, "covered": None,
                                     "partial": False, "reason": ""}]
        (row,) = watch.coverage(self.args(), self.state, NOW)
        self.assertTrue(row["assumed"])
        self.assertEqual((row["plan"], row["hours"]), ("hobby", 1))
        self.assertEqual(row["lost"], [(asked_from, watch.iso_z(NOW - 3600))])
        (row,) = watch.coverage(self.args("--vercel-plan", "pro"), self.state, NOW)
        self.assertEqual((row["assumed"], row["lost"]), (False, []))

    def test_the_page_says_what_it_assumed_and_escapes_what_the_logs_hold(self):
        self.state.data["reads"] = [{"provider": "vercel", "source": "vercel-requests",
                                     "asked": [watch.iso_z(NOW - 600), watch.iso_z(NOW)], "at": watch.iso_z(NOW),
                                     "ok": False, "reason": "<b>refused</b>"}]
        with open(os.path.join(self.dir, "last-hunt.json"), "w", encoding="utf-8") as handle:
            json.dump({"hits": [{"time": "2026-12-04T08:00:00Z", "level": "high", "rule": "X-1",
                                 "title": "<script>alert(1)</script>", "source": "app", "summary": "a & b"}]}, handle)
        text = watch.page(self.args(), self.state, "tok", NOW)
        self.assertIn("assuming hobby, which keeps 1 hour", text)
        self.assertEqual((watch._hours(24), watch._hours(168), watch._hours(1), watch._hours(72)),
                         ("1 day", "7 days", "1 hour", "3 days"))
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", text)
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;b&gt;refused&lt;/b&gt;", text)
        self.assertIn("a &amp; b", text)


class ApproveTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="stillopen-watch-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_approval_is_asked_once_for_the_same_sources(self):
        state = watch.State(self.dir)
        args = watch.build_parser().parse_args(["--dir", self.dir, "--stripe"])
        with self.assertRaises(watch.WatchError):
            watch.approve(args, state, io.StringIO(), io.StringIO(), NOW)
        said = io.StringIO()
        approved = watch.build_parser().parse_args(["--dir", self.dir, "--stripe", "--yes"])
        self.assertTrue(watch.approve(approved, state, io.StringIO(), said, NOW))
        self.assertIn("Every 5 minutes", said.getvalue())
        self.assertTrue(watch.approve(args, state, io.StringIO(), io.StringIO(), NOW), "approved before")
        other = watch.build_parser().parse_args(["--dir", self.dir, "--stripe", "--stripe-live"])
        with self.assertRaises(watch.WatchError, msg="new sources are asked about again"):
            watch.approve(other, state, io.StringIO(), io.StringIO(), NOW)


class PruneTest(unittest.TestCase):
    def test_old_files_go_and_recent_ones_stay(self):
        root = tempfile.mkdtemp(prefix="stillopen-watch-")
        try:
            old, new = os.path.join(root, "old.jsonl"), os.path.join(root, "new.jsonl")
            for path in (old, new):
                with open(path, "w") as handle:
                    handle.write("{}\n")
            os.utime(old, (NOW - 9 * watch.DAY, NOW - 9 * watch.DAY))
            os.utime(new, (NOW - 3600, NOW - 3600))
            self.assertEqual(watch.prune(root, 7, NOW), 1)
            self.assertEqual(os.listdir(root), ["new.jsonl"])
        finally:
            shutil.rmtree(root, ignore_errors=True)


class NotifyTest(unittest.TestCase):
    TITLE, BODY = "stillopen: 1 new high hit", "AUTH-011: '; Remove-Item C:\\ -Recurse; $(calc) \" `whoami`"

    def test_the_scripts_read_the_text_from_the_environment(self):
        for system in ("windows", "macos"):
            command = watch.notify_command(self.TITLE, self.BODY, system)
            joined = " ".join(command)
            for part in ("Remove-Item", "calc", "whoami", "stillopen: 1"):
                self.assertNotIn(part, joined, system)
            self.assertIn("STILLOPEN_BODY", joined, system)

    def test_notify_send_takes_the_text_as_whole_arguments(self):
        self.assertEqual(watch.notify_command(self.TITLE, self.BODY, "linux"),
                         ["notify-send", "--", self.TITLE, self.BODY])

    def test_no_shell_and_the_text_in_the_environment(self):
        with mock.patch("watch.subprocess.run") as run, mock.patch("builtins.print"):
            watch.notify(self.TITLE, self.BODY)
        env = run.call_args[1]["env"]
        self.assertEqual((env["STILLOPEN_TITLE"], env["STILLOPEN_BODY"]), (self.TITLE, self.BODY))
        self.assertFalse(run.call_args[1].get("shell"))
        self.assertEqual(run.call_args[0][0], watch.notify_command(self.TITLE, self.BODY, watch._system()))

    def test_one_notification_names_the_rules(self):
        hits = [{"rule": "AUTH-011", "level": "high", "title": "MCP tool run"}] * 3 + [
            {"rule": "DB-005", "level": "critical", "title": "RPC"}]
        title, body = watch.alert_text(hits)
        self.assertEqual(title, "stillopen: 4 new critical hits")
        self.assertTrue(body.startswith("AUTH-011 x3: MCP tool run; DB-005: RPC"))


class DashboardTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="stillopen-watch-")
        self.args = watch.build_parser().parse_args(["--dir", self.dir, "--stripe"])
        self.state = watch.State(self.dir)
        self.server, self.url = watch.serve(self.args, self.state)
        self.port = self.server.server_address[1]
        self.token = self.url.rstrip("/").rsplit("/", 1)[-1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def ask(self, method, path, host=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": host or "127.0.0.1:%d" % self.port}
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read()
        connection.close()
        return response.status, response, data

    def test_only_the_secret_link_on_this_host_answers(self):
        self.assertTrue(self.url.startswith("http://127.0.0.1:"))
        self.assertGreaterEqual(len(self.token), 20)
        status, response, data = self.ask("GET", "/%s/" % self.token)
        self.assertEqual(status, 200)
        self.assertIn(b"stillopen watch", data)
        self.assertIn("default-src 'none'", response.getheader("Content-Security-Policy"))
        self.assertEqual(self.ask("GET", "/")[0], 404)
        self.assertEqual(self.ask("GET", "/wrong/")[0], 404)
        self.assertEqual(self.ask("GET", "/%s/" % self.token, host="evil.example:%d" % self.port)[0], 403,
                         "a site's own name pointed at 127.0.0.1 is refused")

    def test_mute_and_unmute(self):
        status, response, _data = self.ask("POST", "/%s/mute" % self.token, body="rule=AUTH-011")
        self.assertEqual(status, 303)
        self.assertEqual(response.getheader("Location"), "/%s/" % self.token)
        self.assertEqual(watch.State(self.dir).data["muted"], ["AUTH-011"])
        self.ask("POST", "/%s/unmute" % self.token, body="rule=AUTH-011")
        self.assertEqual(watch.State(self.dir).data["muted"], [])
        self.assertEqual(self.ask("POST", "/wrong/mute", body="rule=X")[0], 404)
        self.assertEqual(self.ask("POST", "/%s/mute" % self.token, body="rule=")[0], 400)


class CommandTest(unittest.TestCase):
    def test_it_needs_a_source_and_sane_numbers(self):
        said = io.StringIO()
        self.assertEqual(watch.main(["--dir", tempfile.gettempdir()], stdout=said), 1)
        self.assertIn("Choose at least one source", said.getvalue())
        said = io.StringIO()
        self.assertEqual(watch.main(["--dir", tempfile.gettempdir(), "--stripe", "--every", "0"], stdout=said), 1)
        self.assertIn("must be 1 or more", said.getvalue())


class SeparateReadsTest(unittest.TestCase):
    """The watcher's own reads through the real Stripe collector."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="stillopen-watch-")
        self.logs = os.path.join(self.dir, "logs")
        self.args = watch.build_parser().parse_args(["--dir", self.dir, "--stripe", "--stripe-activity"])
        self.state = watch.State(self.dir)
        self.events, self.activity_fails = [], False

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def answer(self, _runner, argv, *_rest, **_more):
        if "/v1/events" in argv:
            return json.dumps({"object": "list", "data": self.events, "has_more": False})
        if self.activity_fails:
            raise CollectError("signed out")
        return json.dumps({"data": [], "next_page_url": None})

    def read(self, now):
        with mock.patch.object(stripe, "version", return_value="1.99.0"), \
                mock.patch.object(stripe, "run_command", self.answer):
            return watch.read_logs(self.args, self.state, self.logs, None, now, lambda s: None, [stripe])

    def kept(self):
        folder, found = os.path.join(self.logs, "stripe-events"), []
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name), encoding="utf-8") as handle:
                found.append([item["id"] for item in json.load(handle)["data"]])
        return found

    def test_a_read_never_replaces_an_earlier_one(self):
        event = {"object": "event", "type": "charge.failed", "data": {"object": {}}}
        one, two = dict(event, id="evt_1", created=NOW - 600), dict(event, id="evt_2", created=NOW + 200)
        self.events = [one]
        self.read(NOW)
        self.events = [two, one]
        self.read(NOW + 300)
        self.assertEqual(self.kept(), [["evt_1"], ["evt_2", "evt_1"]])
        self.read(NOW + 900)
        self.read(NOW + 1500)
        self.assertEqual(len(self.kept()), 3, "a page with nothing in its window is not kept")

    def test_a_log_that_fails_asks_again_from_its_own_place(self):
        self.read(NOW)
        self.activity_fails = True
        reads = self.read(NOW + 300)
        self.assertEqual([(r["source"], r["ok"]) for r in reads], [("stripe-events", True), ("stripe-activity", False)])
        self.assertEqual(self.state.data["cursor"], {"stripe-events": NOW + 300, "stripe-activity": NOW})

    def test_a_partial_read_asks_again_then_moves_on(self):
        provider = FakeProvider()
        partial = {"source": "app", "rows": 0, "partial": True, "reason": "rate limited", "covered": None}
        provider.collect = lambda *a: [partial]

        def read(now):
            watch.read_logs(self.args, self.state, self.logs, None, now, lambda s: None, [provider])
            return self.state.data["cursor"]["supabase"]
        self.state.data["cursor"]["supabase"] = NOW
        self.assertEqual(read(NOW + 300), NOW)
        self.assertEqual(read(NOW + watch.HOLD + 300), NOW + watch.HOLD + 300)

    def test_once_says_when_a_read_failed(self):
        said, provider = io.StringIO(), FakeProvider(fail=True)
        with mock.patch.object(watch, "PROVIDERS", (provider,)), \
                mock.patch.object(provider, "add_arguments", lambda parser: None, create=True):
            code = watch.main(["--dir", self.dir, "--once", "--yes"], stdout=said, now=lambda: NOW)
        self.assertEqual(code, 1)
        self.assertIn("supabase: the CLI said no", said.getvalue())
        self.assertFalse(watch.State(self.dir).data["baseline"], "nothing was read, so nothing was there before")


if __name__ == "__main__":
    unittest.main()
