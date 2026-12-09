import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from _path import DEMO
from fixtures import specs
from lib import jsonio
from mock_target import MockTarget
import probe

VERCEL = "https://stillopen-probe.vercel.app/"


class P01Test(unittest.TestCase):
    def run_against(self, mode, candidates, budget=probe.DEFAULT_BUDGET):
        with MockTarget(mode) as target:
            fragment, client = probe.run_p01(target.base_url, candidates, specs=specs(), budget=budget)
        return fragment["checks"][0], client, target

    def test_vulnerable_target_honours_the_look_alike(self):
        result, client, target = self.run_against("vulnerable", probe.default_candidates())
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(len(result["findings"]), 1)
        made = result["findings"][0]
        self.assertEqual((made["kind"], made["confidence"]), ("probe", "high"))
        self.assertIn("stillopen-probe.vercel.app", made["files"][0]["snippet"])
        self.assertEqual(len(target.requests), 4)

    def test_trace_and_activity(self):
        with MockTarget("vulnerable") as target:
            fragment, _client = probe.run_p01(target.base_url, probe.default_candidates(), specs=specs())
        made = fragment["checks"][0]["findings"][0]
        self.assertTrue(made["confirmed_live"])
        self.assertEqual([(s["kind"], s["verdict"]) for s in made["trace"]],
                         [("request", "safe"), ("request", "unsafe"), ("impact", None)])
        events = fragment["meta"]["activity"]
        self.assertEqual([e["action"] for e in events], ["probe.approve"] + ["probe.request"] * 4)
        by_id = {e["id"]: e for e in events}
        control, look_alike = made["trace"][0], made["trace"][1]
        self.assertIn("stillopen-control.invalid", by_id[control["event"]]["url"])
        self.assertIn("stillopen-probe.vercel.app", by_id[look_alike["event"]]["url"])
        self.assertEqual(by_id[look_alike["event"]]["status"], "303")
        self.assertTrue(by_id[look_alike["event"]]["url"].startswith(target.base_url + "/auth/v1/verify?"))

    def test_fixed_target_passes(self):
        result, _client, _target = self.run_against("fixed", probe.default_candidates())
        self.assertEqual(result["outcome"], "passed")

    def test_only_get_is_sent(self):
        _result, _client, target = self.run_against("vulnerable", [VERCEL])
        self.assertEqual({method for method, _path in target.requests}, {"GET"})
        with self.assertRaises(ValueError):
            probe.Client("http://127.0.0.1:9").request("POST", "/")

    def test_budget_stops_the_group(self):
        result, client, target = self.run_against("fixed", probe.default_candidates(), budget=2)
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("budget", result["reason"])
        self.assertEqual(len(target.requests), 2)

    def test_server_error_stops_the_group(self):
        result, _client, target = self.run_against("broken", probe.default_candidates())
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("500", result["reason"])
        self.assertEqual(len(target.requests), 1)

    def test_unreachable_target(self):
        with MockTarget("fixed") as target:
            base = target.base_url
        fragment, _client = probe.run_p01(base, [VERCEL], specs=specs())
        self.assertEqual(fragment["checks"][0]["outcome"], "could_not_check")

    def test_candidates_from_the_allowlist(self):
        self.assertEqual(probe.candidates_from_allowlist(
            ["https://app.example/**", "https://*.vercel.app/**", "https://x-*.vercel.app", "*.pages.dev"]),
            [VERCEL, "https://stillopen-probe.pages.dev/"])


class ConsentTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_refuses_without_the_exact_host(self):
        with MockTarget("vulnerable") as target:
            out = os.path.join(self.folder, "p.json")
            code = probe.main(["p01", "--base-url", target.base_url, "--confirm", "example.com", "--out", out])
            self.assertEqual(code, 2)
            self.assertEqual(target.requests, [])
            self.assertFalse(os.path.exists(out))

    def test_cli_with_snapshot_candidates(self):
        with MockTarget("vulnerable") as target:
            out = os.path.join(self.folder, "p.json")
            code = probe.main(["p01", "--base-url", target.base_url, "--confirm", "127.0.0.1", "--out", out,
                               "--snapshots", os.path.join(DEMO, "snapshots", "vulnerable")])
            self.assertEqual(code, 0)
            self.assertEqual(len(target.requests), 2)
        fragment = jsonio.load(out)
        self.assertEqual(fragment["meta"]["probes"], ["P-01"])
        self.assertEqual(fragment["checks"][0]["outcome"], "failed")


if __name__ == "__main__":
    unittest.main()
