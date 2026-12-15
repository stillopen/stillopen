import io
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr

import _path  # noqa: F401
import collect
from fake_cli import REF, FakeRunner, supabase_handler
from lib import jsonio
from lib.collectors.base import epoch_of

NOW = epoch_of("2026-12-04T09:00:00Z")


class Terminal(io.StringIO):
    def isatty(self):
        return True


def steady_clock():
    count = [0]

    def clock():
        count[0] += 1
        return "2026-12-04T09:00:%02d.000Z" % count[0]
    return clock


class CollectCliTest(unittest.TestCase):
    def setUp(self):
        self.out = os.path.join(tempfile.mkdtemp(prefix="stillopen-collect-cli-"), "logs")
        self.runner = FakeRunner(supabase_handler(lambda s, a, b: 5))

    def tearDown(self):
        shutil.rmtree(os.path.dirname(self.out), ignore_errors=True)

    def run_main(self, extra, stdin=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stderr(stderr):
            code = collect.main(["--out", self.out] + extra, stdin=stdin or io.StringIO(), stdout=stdout,
                                runner=self.runner, sleep=lambda s: None, now=lambda: NOW, clock=steady_clock())
        return code, stdout.getvalue(), stderr.getvalue()

    def test_needs_a_source(self):
        code, _out, err = self.run_main([])
        self.assertEqual(code, 1)
        self.assertIn("Choose at least one source: --supabase-ref", err)

    def test_will_not_run_without_consent(self):
        code, out, err = self.run_main(["--supabase-ref", REF])
        self.assertEqual(code, 1)
        self.assertIn("needs --yes when it cannot ask", err)
        self.assertIn("These read-only commands will run, for 2026-11-27T09:00:00Z to 2026-12-04T09:00:00Z", out)
        self.assertEqual(self.runner.calls, [])
        code, out, _err = self.run_main(["--supabase-ref", REF], stdin=Terminal("n\n"))
        self.assertEqual((code, self.runner.calls), (1, []))
        self.assertIn("Run these read-only commands? [y/N] Stopped: nothing was run.", out)

    def test_runs_after_yes_and_writes_the_manifest(self):
        code, out, _err = self.run_main(["--supabase-ref", REF, "--days", "2"], stdin=Terminal("y\n"))
        self.assertEqual(code, 0)
        self.assertIn("supabase-auth: 10 rows in 2 reads", out)
        manifest = jsonio.load(os.path.join(self.out, "collect.json"))
        self.assertEqual([item["source"] for item in manifest["sources"]], [
            "supabase-api", "supabase-auth", "supabase-auth-audit", "supabase-functions", "supabase-pooler",
            "supabase-postgres", "supabase-storage"])
        actions = [event["action"] for event in manifest["run"]["activity"]]
        self.assertEqual(actions[0], "collect.approve")
        self.assertEqual(actions.count("collect.run"), 16)
        self.assertEqual(manifest["run"]["activity"][0]["status"], "yes")
        self.assertEqual(self.runner.unsafe_values(), [])

    def test_the_hunt_reads_what_was_collected(self):
        import hunt
        self.run_main(["--supabase-ref", REF, "--yes", "--days", "2"])
        result = hunt.hunt(self.out, clock=lambda: "2026-12-04T10:00:00.000Z")
        auth = [item for item in result["sources"] if item["source"] == "supabase-auth"][0]
        self.assertEqual((auth["events"], auth["collected"]["rows"], len(auth["files"])), (10, 10, 2))
        self.assertEqual(result["files_not_read"], [])
        self.assertEqual([e["action"] for e in result["run"]["activity"]][:2], ["collect.approve", "collect.run"])

    def test_yes_flag_window_and_rerun_keeps_other_sources(self):
        code, _out, _err = self.run_main(["--supabase-ref", REF, "--yes", "--from", "2026-12-03T00:00:00Z",
                                          "--to", "2026-12-03T12:00:00Z"])
        self.assertEqual(code, 0)
        manifest = jsonio.load(os.path.join(self.out, "collect.json"))
        auth = [item for item in manifest["sources"] if item["source"] == "supabase-auth"][0]
        self.assertEqual(auth["window"], {"from": "2026-12-03T00:00:00Z", "to": "2026-12-03T12:00:00Z"})
        manifest["sources"].append({"source": "stripe-events", "rows": 1})
        jsonio.dump(manifest, os.path.join(self.out, "collect.json"))
        self.run_main(["--supabase-ref", REF, "--supabase-services", "auth,edge", "--yes", "--days", "1"])
        sources = [item["source"] for item in jsonio.load(os.path.join(self.out, "collect.json"))["sources"]]
        self.assertEqual(sources, ["stripe-events", "supabase-api", "supabase-auth", "supabase-auth-audit",
                                   "supabase-functions", "supabase-pooler", "supabase-postgres", "supabase-storage"])

    def test_a_provider_crash_is_reported_not_raised(self):
        def boom(argv):
            if argv[1] == "--version":
                return 0, "3.2.1", ""
            raise RuntimeError("boom")
        self.runner = FakeRunner(boom)
        code, _out, err = self.run_main(["--supabase-ref", REF, "--yes"])
        self.assertEqual(code, 1)
        self.assertIn("Collect failed for Supabase: RuntimeError: boom", err)


    def test_a_failure_quoting_what_a_cli_printed_is_redacted(self):
        secret = "Zx9" + "qQ7tRm"
        def leaky(argv):
            if argv[1] == "--version":
                return 0, "3.2.1", ""
            raise RuntimeError("unexpected line: password=" + secret)
        self.runner = FakeRunner(leaky)
        code, _out, err = self.run_main(["--supabase-ref", REF, "--yes"])
        self.assertEqual(code, 1)
        self.assertIn("Collect failed for Supabase: RuntimeError: unexpected line: password=[redacted]", err)
        self.assertNotIn(secret, err)

    def test_bad_window_and_failures(self):
        for extra, words in ((["--from", "yesterday"], "Times must be UTC"),
                             (["--supabase-services", "realtime"], "--supabase-services takes auth"),
                             (["--from", "2026-12-04T00:00:00Z", "--to", "2026-12-03T00:00:00Z"], "before its end"),
                             (["--days", "0"], "--days must be 1 or more")):
            with self.subTest(words):
                code, _out, err = self.run_main(["--supabase-ref", REF, "--yes"] + extra)
                self.assertEqual(code, 1)
                self.assertIn(words, err)
        self.runner = FakeRunner(supabase_handler(lambda s, a, b: 1), installed=False)
        code, _out, err = self.run_main(["--supabase-ref", REF, "--yes"])
        self.assertEqual(code, 1)
        self.assertIn("Collect failed for Supabase: The supabase CLI is not installed", err)


if __name__ == "__main__":
    unittest.main()
