import sys
import unittest

import _path  # noqa: F401
from _path import DEMO
from fixtures import demo_app, specs
from lib import context, finding, probing, scan, scan_headers
from mock_site import MockSite, env_for
import merge

sys.path.insert(0, DEMO)
import render_demo  # noqa: E402

GOOD = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin", "Strict-Transport-Security": "max-age=63072000"}


class Answer:
    def __init__(self, headers):
        self.headers = {name.lower(): value for name, value in headers.items()}


def problems(headers, https=True):
    return scan_headers.header_problems(Answer(headers), https)


def run_p06(mode, **kwargs):
    site_kwargs = {key: kwargs.pop(key) for key in ("headers", "cors") if key in kwargs}
    kwargs.setdefault("accounts", probing.accounts_from_env(env_for("free")))
    with MockSite(mode, **site_kwargs) as site:
        fragment = scan.Scan(context.Context(demo_app(mode)), site.base_url, specs=specs(), **kwargs).run(["p06"])
    return {result["id"]: result for result in fragment["checks"]}, site


class HeaderRulesTest(unittest.TestCase):
    def test_a_complete_set_passes(self):
        self.assertEqual(problems(GOOD), [])
        self.assertEqual(problems(dict(GOOD, **{"Strict-Transport-Security": ""}), https=False), [])

    def test_each_missing_header(self):
        self.assertEqual(problems({}), [
            ("medium", "no Content-Security-Policy"),
            ("medium", "nothing that stops other sites from framing the page"),
            ("medium", "no Strict-Transport-Security"),
            ("low", "no X-Content-Type-Options: nosniff"),
            ("low", "no Referrer-Policy")])
        self.assertNotIn(("medium", "no Strict-Transport-Security"), problems({}, https=False))

    def test_weak_values(self):
        only_xfo = dict(GOOD, **{"Content-Security-Policy": "default-src 'self'", "X-Frame-Options": "DENY"})
        self.assertEqual([level for level, _text in problems(only_xfo)], ["low"])
        self.assertIn("X-Frame-Options, which ASVS 5.0 calls obsolete", problems(only_xfo)[0][1])
        self.assertEqual(problems(dict(GOOD, **{"Strict-Transport-Security": "max-age=86400"})),
                         [("low", "a Strict-Transport-Security max-age under a year")])
        self.assertEqual([text for _level, text in problems(dict(GOOD, **{"Referrer-Policy": "unsafe-url"}))],
                         ["a Referrer-Policy of unsafe-url, which sends full addresses to other sites"])
        report_only = dict(GOOD)
        report_only["Content-Security-Policy-Report-Only"] = report_only.pop("Content-Security-Policy")
        self.assertEqual(problems(report_only)[0], ("medium", "no Content-Security-Policy"))

    def test_origins(self):
        self.assertEqual(scan_headers.look_alikes("app.example.com"),
                         ["https://app.example.com.attacker.example", "https://attacker-app.example.com", "null"])
        answer = Answer({"Access-Control-Allow-Origin": "https://x.example",
                         "Access-Control-Allow-Credentials": "true"})
        self.assertTrue(scan_headers.allows(answer, "https://x.example"))
        self.assertFalse(scan_headers.allows(answer, "https://y.example"))
        self.assertFalse(scan_headers.allows(Answer({"Access-Control-Allow-Origin": "https://x.example"}),
                                             "https://x.example"))
        self.assertFalse(scan_headers.allows(Answer({"Access-Control-Allow-Origin": "*",
                                                     "Access-Control-Allow-Credentials": "true"}), "https://x.example"))

    def test_targets_put_the_api_first(self):
        run = scan.Scan(context.Context(demo_app("vulnerable")), "http://127.0.0.1:9", specs=specs())
        (client, items), = scan_headers.targets(run).items()
        self.assertEqual([route.path for route, _path in items],
                         ["/invoices", "/health", "/api/admin/reports", "/api/dashboard"])


class P06Test(unittest.TestCase):
    def test_vulnerable_twin(self):
        found, site = run_p06("vulnerable")
        cors = found["CFG-001"]["findings"][0]
        self.assertEqual(cors["title"], "The API at 127.0.0.1 lets any website read it with a visitor's login "
                                        "(confirmed live)")
        self.assertEqual(cors["files"][0]["path"], "GET /invoices with Origin https://attacker.example, as the free "
                                                   "account")
        headers = found["CFG-002"]["findings"][0]
        self.assertEqual(headers["severity"], "medium")
        self.assertIn("no Content-Security-Policy", headers["actually"])
        self.assertIn("Content-Security-Policy: (not sent)", headers["files"][0]["snippet"])
        self.assertNotIn("Strict-Transport-Security", headers["files"][0]["snippet"])     # plain HTTP here
        preflights = [entry for entry in site.requests if entry[0] == "OPTIONS"]
        self.assertEqual(preflights, [("OPTIONS", "/invoices", False, "https://attacker.example")])

    def test_fixed_twin(self):
        found, site = run_p06("fixed")
        self.assertEqual((found["CFG-001"]["outcome"], found["CFG-002"]["outcome"]), ("passed", "passed"))
        origins = {origin for _method, _path, _signed, origin in site.requests}
        self.assertEqual(origins, {None, "https://attacker.example", "https://127.0.0.1.attacker.example",
                                   "https://attacker-127.0.0.1", "null"})
        self.assertEqual({method for method, _path, _signed, _origin in site.requests}, {"GET", "OPTIONS"})

    def test_a_substring_allowlist(self):
        def cors(origin, path):
            if "127.0.0.1" in origin:
                return {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"}
            return {}
        found, _site = run_p06("fixed", cors=cors)
        made = found["CFG-001"]["findings"][0]
        self.assertIn("a look-alike of the site's own address", made["title"])
        self.assertIn("Origin https://127.0.0.1.attacker.example", made["actually"])

    def test_the_null_origin(self):
        def cors(origin, path):
            if origin == "null":
                return {"Access-Control-Allow-Origin": "null", "Access-Control-Allow-Credentials": "true"}
            return {}
        found, _site = run_p06("fixed", cors=cors)
        self.assertIn("the null origin", found["CFG-001"]["findings"][0]["title"])

    def test_x_frame_options_alone_is_low(self):
        headers = {"Content-Security-Policy": "default-src 'self'", "X-Frame-Options": "SAMEORIGIN",
                   "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}
        found, _site = run_p06("fixed", headers=headers)
        made = found["CFG-002"]["findings"][0]
        self.assertEqual(made["severity"], "low")
        self.assertEqual(made["trace"][-1]["text"], "Browsers protect the page less than they could")

    def test_without_an_account_and_out_of_budget(self):
        found, site = run_p06("vulnerable", accounts={})
        self.assertIn("signed out", found["CFG-001"]["findings"][0]["files"][0]["path"])
        self.assertFalse(any(signed for _method, _path, signed, _origin in site.requests))
        found, site = run_p06("vulnerable", budget=1)
        self.assertEqual(found["CFG-001"]["outcome"], "could_not_check")
        self.assertEqual(found["CFG-002"]["outcome"], "could_not_check")
        self.assertEqual(len(site.requests), 1)


class MergeTest(unittest.TestCase):
    def test_a_probe_only_check_that_did_not_run(self):
        report = merge.merge([finding.fragment("run_checks", [], {})], specs(), "App", "2026-12-06T09:00:00Z")
        row = {item["id"]: item for item in report["coverage"]["checks"]}["CFG-002"]
        self.assertEqual(row["outcome"], "could_not_check")
        self.assertEqual(row["reason"], "The live scan was not run (it asks the running site, with your consent).")

    def test_the_demo(self):
        fragments = render_demo.fragments_for("vulnerable", demo_app("vulnerable"), specs(), with_scan=False)
        with MockSite("vulnerable") as site:
            fragments.append(scan.Scan(context.Context(demo_app("vulnerable")), site.base_url, specs=specs(),
                                       accounts=probing.accounts_from_env(env_for("free"))).run(["p06"]))
        report = merge.merge(fragments, specs(), "Acme Insights", "2026-12-06T09:00:00Z")
        by_check = {}
        for item in report["findings"]:
            by_check.setdefault(item["check_id"], []).append(item)
        self.assertEqual([(item["kind"], item["confirmed_live"], item["files"][0]["path"])
                          for item in by_check["CFG-001"]], [("code", True, "services/billing/app/main.py")])
        self.assertEqual([(item["kind"], item["severity"]) for item in by_check["CFG-002"]], [("probe", "medium")])


if __name__ == "__main__":
    unittest.main()
