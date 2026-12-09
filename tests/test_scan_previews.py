import contextlib
import io
import unittest

import _path  # noqa: F401
from fixtures import demo_app, demo_snapshots, specs
from lib import context, scan, scan_previews
from mock_site import PREVIEW, MockSite
import merge
import probe
import run_checks


class Answer:
    def __init__(self, status, headers=None, body=""):
        self.status = status
        self.headers = {name.lower(): value for name, value in (headers or {}).items()}
        self._body = body

    def text(self):
        return self._body


def run_p10(mode, previews=True):
    with MockSite(mode) as site:
        run = scan.Scan(context.Context(demo_app(mode)), site.base_url, specs=specs(),
                        preview_urls=[site.base_url + PREVIEW] if previews else None)
        fragment = run.run(["p10"])
    return fragment["checks"][0], fragment, site


class VerdictTest(unittest.TestCase):
    def test_only_the_platforms_protection_counts(self):
        verdict = scan_previews.verdict
        for location in ("https://vercel.com/sso-api?url=x", "https://vercel.com/login?next=x",
                         "https://acme.cloudflareaccess.com/cdn-cgi/access/login", "https://app.netlify.com/login"):
            self.assertEqual(verdict(Answer(302, {"Location": location}))[0], "protected", location)
        self.assertEqual(verdict(Answer(401, {"WWW-Authenticate": 'Basic realm="preview"'}))[0], "protected")
        self.assertEqual(verdict(Answer(200, body="<title>Acme</title>")), ("open", "answered 200 with the site"))

    def test_what_is_not_judged(self):
        """Found in review: the app's own sign-in, any vercel.com page and any netlify.com host read as protection."""
        verdict = scan_previews.verdict
        self.assertEqual(verdict(Answer(401))[0], "other", "a 401 with no challenge may be the app's own")
        self.assertEqual(verdict(Answer(200, body='<form><input name="password" type="password"></form>'))[0], "other")
        for location in ("https://vercel.com/new", "https://vercel.com.evil.example/login", "https://www.netlify.com/",
                         "/login"):
            self.assertEqual(verdict(Answer(302, {"Location": location}))[0], "other", location)
        self.assertEqual(verdict(Answer(404)), ("other", "answered 404"))


class P10Test(unittest.TestCase):
    def test_vulnerable_twin(self):
        result, fragment, site = run_p10("vulnerable")
        made = result["findings"][0]
        self.assertEqual(made["title"], "The preview deployment at 127.0.0.1 opens to anyone (confirmed live)")
        self.assertEqual(made["files"][0]["path"], "GET http://127.0.0.1%s/ signed out" % PREVIEW)
        self.assertEqual(made["files"][0]["snippet"], "HTTP 200\nX-Robots-Tag: noindex\n<title>Acme Insights</title>")
        self.assertEqual([request[:3] for request in site.requests], [("GET", PREVIEW + "/", False)])
        self.assertEqual(fragment["meta"]["probes"], ["P-10"])

    def test_fixed_twin(self):
        result, _fragment, _site = run_p10("fixed")
        self.assertEqual((result["outcome"], result["reason"]),
                         ("passed", "P-10: protected: http://127.0.0.1%s sends visitors to vercel.com to sign in."
                          % PREVIEW))

    def test_previews_on_one_host_and_a_broken_one(self):
        """Found in review: two previews on one host lost a finding, and one 5xx stopped the rest."""
        with MockSite("vulnerable", routes={"/broken/": lambda user, query: (502, {})}) as one:
            with MockSite("vulnerable") as two:
                run = scan.Scan(context.Context(demo_app("vulnerable")), one.base_url, specs=specs(),
                                preview_urls=[one.base_url + "/broken", one.base_url + PREVIEW,
                                              two.base_url + PREVIEW])
                result = run.run(["p10"])["checks"][0]
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(len({made["id"] for made in result["findings"]}), 2)
        self.assertIn("/broken stopped: the target answered 502", result["reason"])

    def test_a_preview_judged_by_nobody_is_no_pass(self):
        with MockSite("vulnerable") as site:
            run = scan.Scan(context.Context(demo_app("vulnerable")), site.base_url, specs=specs(),
                            preview_urls=[site.base_url + "/gone"])
            result = run.run(["p10"])["checks"][0]
        self.assertEqual((result["outcome"], result["reason"]),
                         ("could_not_check", "P-10: not judged: http://127.0.0.1/gone answered 404."))

    def test_no_preview_given(self):
        result, _fragment, site = run_p10("vulnerable", previews=False)
        self.assertEqual((result["outcome"], result["reason"]), (
            "could_not_check", "P-10 was not run: give a preview deployment's address with --preview-url."))
        self.assertEqual(site.requests, [])

    def test_the_live_finding_joins_the_settings_finding(self):
        code = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"), specs=specs())
        _result, live, _site = run_p10("vulnerable")
        report = merge.merge([code, live], specs(), "Demo", "2026-12-06")
        rows = [item for item in report["findings"] if item["check_id"] == "CFG-005"]
        settings = [item for item in rows if item["files"][0]["source"] == "config"]
        self.assertEqual(len(settings), 1)
        self.assertTrue(settings[0]["confirmed_live"])
        self.assertEqual(len(rows), len([f for r in code["checks"] if r["id"] == "CFG-005" for f in r["findings"]]))

    def test_a_preview_host_needs_its_own_consent(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = probe.scan_main(["--root", demo_app("fixed"), "--base-url", "http://127.0.0.1:9", "--preview-url",
                                    "https://acme-git-main-team.vercel.app", "--confirm", "127.0.0.1", "--dry-run"],
                                   out, env={})
        self.assertEqual(code, 2)
        self.assertIn("(acme-git-main-team.vercel.app)", out.getvalue())


if __name__ == "__main__":
    unittest.main()
