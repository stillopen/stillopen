import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import _path  # noqa: F401
import mock_dns
import run_checks
import snapshot
from fixtures import demo_app, demo_snapshots
from lib import context, jsonio, paths, redact

# Assembled at run time so this file holds no secret-shaped value.
LIVE_KEY = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
DATE = "2026-12-05T09:00:00Z"
DATABASE_OPERATIONS = ("tables", "policies", "update_columns", "functions", "buckets", "storage_policies")
QUERIES = os.path.join(paths.SKILL_DIR, "queries", "supabase")


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def recorded(provider):
    return jsonio.load(os.path.join(demo_snapshots("vulnerable"), provider + ".json"))["items"]


def stripe_list(rows):
    return {"object": "list", "has_more": False, "url": "/v1/webhook_endpoints",
            "data": [dict(row, id="we_%d" % index, object="webhook_endpoint", api_version=None, metadata={})
                     for index, row in enumerate(rows)]}


def vendor_outputs():
    """What each read-only command prints for the demo project, with the extra fields vendors add."""
    supabase, stripe = recorded("supabase"), recorded("stripe")
    vercel, github = recorded("vercel"), recorded("github")
    auth = dict(supabase["auth"], uri_allow_list=",".join(supabase["auth"]["uri_allow_list"]),
                smtp_pass="hunter2-not-a-real-password", external_google_secret=LIVE_KEY, jwt_exp=3600)
    outputs = {("supabase", "auth"): auth}
    for operation in DATABASE_OPERATIONS:
        where = {"schema": "storage", "table": "objects"} if operation == "storage_policies" else {}
        rows = [dict(row, owner="postgres", **where) for row in supabase["database"][operation]]
        cell = {"rows": rows, "complete": True} if operation == "buckets" else rows
        outputs[("supabase", operation)] = [{"result": json.dumps(cell)}]
    outputs[("supabase", "migrations")] = [{"result": supabase["database"]["remote_migrations"]}]
    endpoints = stripe["webhook_endpoints"]
    outputs[("stripe", "webhook_endpoints_live")] = stripe_list([e for e in endpoints if e["livemode"]])
    outputs[("stripe", "webhook_endpoints_test")] = stripe_list([e for e in endpoints if not e["livemode"]])
    project = dict(vercel["project"], id="prj_demo", env=[{"key": "STRIPE_KEY", "value": LIVE_KEY}])
    del project["ssoProtection"], project["passwordProtection"]
    outputs[("vercel", "project")] = project
    repository = dict(github["repository"], id=1, visibility="private")
    repository["security_and_analysis"] = dict(repository["security_and_analysis"],
                                               advanced_security={"status": "disabled"})
    outputs[("github", "repository")] = repository
    outputs[("github", "default_branch")] = dict(github["default_branch"], commit={"sha": "0" * 40},
                                                 protection={"enabled": False})
    outputs[("github", "branch_rules")] = github["branch_rules"]
    outputs[("github", "dependabot_alerts")] = [
        {"number": n, "state": "open", "html_url": "https://github.example/alerts/%d" % n,
         "dependency": {"package": {"ecosystem": row["ecosystem"], "name": row["package"]}, "manifest_path": row["manifest"],
                        "scope": row["scope"], "relationship": "direct"},
         "security_advisory": {"ghsa_id": row["ghsa"], "cve_id": row["cve"], "severity": row["severity"], "summary": "x"},
         "security_vulnerability": {"severity": row["severity"], "first_patched_version": {"identifier": row["fixed"]}}}
        for n, row in enumerate(github["dependabot_alerts"], 1)]
    outputs[("dns", "answers")] = "".join(json.dumps(mock_dns.shaped(mock_dns.ZONES["vulnerable"], row["name"],
                                                                     row["type"], "google")) + "\n"
                                          for row in recorded("dns")["answers"])
    return outputs


class Base(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="stillopen-snapshot-")
        self.out = os.path.join(self.work, "snapshots")

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def run_main(self, provider, operation, data, *extra):
        source = os.path.join(self.work, "input.json")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write(data if isinstance(data, str) else json.dumps(data))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = snapshot.main(["--out", self.out, provider, operation, "--input", source, "--date", DATE] +
                                 list(extra))
        return code, out.getvalue(), err.getvalue()

    def built(self, provider):
        return jsonio.load(os.path.join(self.out, provider + ".json"))

    def build_all(self):
        for (provider, operation), data in sorted(vendor_outputs().items()):
            code, printed, err = self.run_main(provider, operation, data)
            self.assertEqual(code, 0, err)
            self.assertNotIn("hunter2", printed + err)


class SnapshotTest(Base):
    def test_every_operation_gives_the_recorded_shape(self):
        self.build_all()
        for provider in ("supabase", "stripe", "vercel", "github", "dns"):
            built = self.built(provider)
            self.assertEqual(built["source"], "cli")
            self.assertEqual(built["collected_at"], DATE)
            self.assertEqual(built["operations"], sorted(op for p, op in snapshot.OPERATIONS if p == provider))
            expected = recorded(provider)
            if provider == "supabase":
                expected = dict(expected, auth=dict(expected["auth"],
                                                    uri_allow_list=",".join(expected["auth"]["uri_allow_list"])))
            self.assertEqual(built["items"], expected, provider)

    def test_checks_read_built_snapshots_as_they_read_the_recorded_ones(self):
        self.build_all()
        recorded_run = run_checks.run(demo_app("vulnerable"), demo_snapshots("vulnerable"))
        built_run = run_checks.run(demo_app("vulnerable"), self.out)

        def outcomes(fragment):
            return sorted((check["id"], check["outcome"], check["reason"]) for check in fragment["checks"])

        def findings(fragment):
            return sorted(f["id"] for check in fragment["checks"] for f in check["findings"])

        self.assertEqual(outcomes(built_run), outcomes(recorded_run))
        self.assertEqual(findings(built_run), findings(recorded_run))

    def test_unknown_fields_are_dropped_and_secrets_redacted(self):
        self.build_all()
        text = "".join(read(os.path.join(self.out, name)) for name in os.listdir(self.out))
        for dropped in ("smtp_pass", "hunter2", "external_google_secret", "STRIPE_KEY", "owner", "advanced_security",
                        "commit", "api_version", "jwt_exp"):
            self.assertNotIn(dropped, text)
        self.assertFalse(LIVE_KEY in text, "the planted live key reached a snapshot")
        code, _, _ = self.run_main("vercel", "project", {"name": "demo", "framework": LIVE_KEY})
        self.assertEqual(code, 0)
        self.assertTrue(self.built("vercel")["items"]["project"]["framework"].startswith("sk_live_\u2026"))

    def test_a_null_setting_is_unknown_not_off(self):
        auth = {"site_url": "https://app.example", "external_email_enabled": True, "security_captcha_enabled": None,
                "security_update_password_require_reauthentication": None}
        self.assertEqual(self.run_main("supabase", "auth", auth)[0], 0)
        self.assertEqual(self.built("supabase")["items"]["auth"],
                         {"site_url": "https://app.example", "external_email_enabled": True})
        fragment = run_checks.run(demo_app("vulnerable"), self.out)
        outcome = {check["id"]: check for check in fragment["checks"]}
        self.assertEqual(outcome["AUTH-007"]["outcome"], "could_not_check")
        self.assertIn("does not record the captcha", outcome["AUTH-007"]["reason"])

    def test_vercel_leaves_protection_out_when_it_is_off(self):
        self.assertEqual(self.run_main("vercel", "project", {"name": "demo", "id": "prj_1"})[0], 0)
        self.assertEqual(self.built("vercel")["items"]["project"],
                         {"name": "demo", "ssoProtection": None, "passwordProtection": None})
        sso = {"deploymentType": "all_except_custom_domains", "cve55182MigrationAppliedFrom": None}
        self.assertEqual(self.run_main("vercel", "project", {"name": "demo", "ssoProtection": sso})[0], 0)
        self.assertEqual(self.built("vercel")["items"]["project"]["ssoProtection"],
                         {"deploymentType": "all_except_custom_domains"})

    def test_live_and_test_endpoints_are_kept_apart(self):
        live = {"url": "https://app.example/hook", "enabled_events": ["*"], "livemode": True, "status": "enabled"}
        test = dict(live, url="https://test.example/hook", livemode=False)
        self.assertEqual(self.run_main("stripe", "webhook_endpoints_live", stripe_list([live]))[0], 0)
        self.assertEqual(self.run_main("stripe", "webhook_endpoints_test", stripe_list([test]))[0], 0)
        self.assertEqual(self.run_main("stripe", "webhook_endpoints_live", stripe_list([]))[0], 0)
        self.assertEqual(self.built("stripe")["items"]["webhook_endpoints"], [test])
        code, _, err = self.run_main("stripe", "webhook_endpoints_live", stripe_list([test]))
        self.assertEqual(code, 2)
        self.assertIn("livemode false, so it belongs to another operation", err)

    def test_a_second_run_replaces_the_operation(self):
        rows = [{"schema": "public", "name": "notes", "rls_enabled": False}]
        self.assertEqual(self.run_main("supabase", "tables", rows)[0], 0)
        buckets = {"rows": [{"id": "avatars", "public": True}], "complete": True}
        self.assertEqual(self.run_main("supabase", "buckets", buckets)[0], 0)
        self.assertEqual(self.run_main("supabase", "tables", [dict(rows[0], rls_enabled=True)])[0], 0)
        built = self.built("supabase")
        self.assertEqual(built["operations"], ["buckets", "tables"])
        self.assertEqual(built["items"]["database"], {"tables": [dict(rows[0], rls_enabled=True)],
                                                      "buckets": [{"id": "avatars", "public": True}]})

    def test_envelopes_and_cli_preamble(self):
        rows = [{"schema": "public", "name": "notes", "rls_enabled": True}]
        for data in (rows, {"result": rows}, {"data": rows}, {"boundary": "b", "rows": rows, "warning": "w"},
                     [{"coalesce": rows}], [{"result": json.dumps(rows)}],
                     "Connecting to the remote database...\n" + json.dumps(rows)):
            self.assertEqual(self.run_main("supabase", "tables", data)[0], 0, data)
            self.assertEqual(self.built("supabase")["items"]["database"]["tables"], rows)
        self.assertEqual(self.run_main("supabase", "tables", [{"result": []}])[0], 0)
        self.assertEqual(self.built("supabase")["items"]["database"]["tables"], [])
        self.assertEqual(self.run_main("supabase", "migrations", "20261201000000\n")[0], 2)
        self.assertEqual(self.run_main("supabase", "migrations", [20261201000000, "20261202000000"])[0], 0)
        self.assertEqual(self.built("supabase")["items"]["database"]["remote_migrations"],
                         ["20261201000000", "20261202000000"])

    def test_rows_hidden_by_row_level_security_stop_the_run(self):
        hidden = [{"result": {"rows": [], "complete": False}}]
        code, _, err = self.run_main("supabase", "buckets", hidden)
        self.assertEqual(code, 2)
        self.assertIn("Row-level security may have hidden rows", err)
        self.assertFalse(os.path.exists(os.path.join(self.out, "supabase.json")))

    def test_bad_input_writes_nothing(self):
        good = [{"schema": "public", "name": "notes", "rls_enabled": True}]
        self.assertEqual(self.run_main("supabase", "tables", good)[0], 0)
        before = read(os.path.join(self.out, "supabase.json"))
        cases = (
            ("", "empty"),
            ("ERROR: permission denied for schema storage", "not JSON"),
            ([{"schemaname": "public", "tablename": "notes", "rowsecurity": True}], "has no schema, name, rls_enabled"),
            (["notes"], "is not an object"),
            ({"object": "list", "data": good, "has_more": True}, "more pages"),
        )
        for data, message in cases:
            code, _, err = self.run_main("supabase", "tables", data)
            self.assertEqual(code, 2, message)
            self.assertIn(message, err)
        self.assertEqual(self.run_main("supabase", "auth", {"site_url": "https://app.example"})[0], 2)
        self.assertEqual(self.run_main("github", "default_branch", {"name": "main"})[0], 2)
        self.assertEqual(self.run_main("supabase", "roles", good)[0], 2)
        self.assertEqual(read(os.path.join(self.out, "supabase.json")), before)
        self.assertFalse(os.path.exists(os.path.join(self.out, "github.json")))

    def test_a_file_this_script_did_not_write_is_left_alone(self):
        os.makedirs(self.out)
        path = os.path.join(self.out, "supabase.json")
        tables = [{"result": [{"schema": "public", "name": "notes", "rls_enabled": True}]}]
        cases = (({"provider": "stripe", "items": {"webhook_endpoints": []}}, "holds settings for \"stripe\""),
                 ([], "is not a JSON object"),
                 ({"provider": "supabase", "operations": 7, "items": {}}, "operations entry"),
                 ({"provider": "supabase", "operations": [], "items": {"database": 5}}, "not an object"),
                 ({"provider": "supabase", "operations": [], "items": {"database": {"tables": 5}}}, "not a list"))
        for existing, message in cases:
            jsonio.dump(existing, path)
            before = read(path)
            code, _, err = self.run_main("supabase", "tables", tables)
            self.assertEqual(code, 2, existing)
            self.assertIn(message, err)
            self.assertIn("Move it away", err)
            self.assertEqual(read(path), before)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        code, _, err = self.run_main("supabase", "tables", tables)
        self.assertEqual(code, 2)
        self.assertIn("is not valid JSON", err)
        stripe = os.path.join(self.out, "stripe.json")
        jsonio.dump({"provider": "stripe", "operations": [], "items": {"webhook_endpoints": [5]}}, stripe)
        self.assertEqual(self.run_main("stripe", "webhook_endpoints_test", stripe_list([]))[0], 2)

    def test_a_recorded_fixture_can_be_added_to(self):
        shutil.copytree(demo_snapshots("vulnerable"), self.out)
        self.assertEqual(self.run_main("supabase", "buckets", [{"result": {"rows": [], "complete": True}}])[0], 0)
        built = self.built("supabase")
        self.assertEqual(built["items"]["database"]["buckets"], [])
        self.assertEqual(built["items"]["auth"], recorded("supabase")["auth"])

    def test_mcp_source(self):
        buckets = [{"result": {"rows": [{"id": "a", "public": False}], "complete": True}}]
        self.assertEqual(self.run_main("supabase", "buckets", buckets, "--source", "mcp")[0], 0)
        self.assertEqual(self.built("supabase")["source"], "mcp")


class RefusalTest(Base):
    """Answers that would let a check pass wrongly, or that break the script, stop the run."""

    def refused(self, provider, operation, data, message):
        code, printed, err = self.run_main(provider, operation, data)
        self.assertEqual(code, 2, (operation, data))
        self.assertIn(message, err)
        self.assertNotIn("Traceback", err)
        self.assertFalse(os.path.exists(os.path.join(self.out, provider + ".json")))
        return err

    def test_null_and_wrong_types(self):
        table = {"schema": "public", "name": "notes"}
        self.refused("supabase", "tables", [dict(table, rls_enabled=None)], "rls_enabled null, where the checks need "
                                                                            "true or false")
        self.refused("supabase", "tables", [dict(table, rls_enabled="f")], "rls_enabled of type str")
        for data in ("null", {"data": None}, [{"error": None}], [{"result": None}]):
            self.refused("supabase", "tables", data, "The answer is null")
        self.refused("supabase", "auth", {"site_url": "https://app.example", "external_email_enabled": "false"},
                     "external_email_enabled of type str")
        self.refused("supabase", "policies", [{"schema": "public", "table": "t", "name": "p", "command": "ALL",
                                               "roles": "anon", "using": "true", "with_check": None}],
                     "roles of type str, where the checks need a list")
        err = self.refused("supabase", "tables", [dict(table, rls_enabled=LIVE_KEY)], "rls_enabled of type str")
        self.assertFalse(LIVE_KEY in err, "the planted live key reached the message")

    def test_nan_and_deep_nesting(self):
        self.refused("supabase", "tables", '[{"schema": "public", "name": "t", "rls_enabled": NaN}]', "NaN")
        self.refused("supabase", "tables", "[" * 100000 + "]" * 100000, "nested too deeply")
        self.refused("supabase", "tables", "[" * 65 + "]" * 65, "nested too deeply")

    def test_depth_is_measured_before_parsing(self):
        """Found in CI: on Linux, Python 3.14 parses 100,000 levels, so the refusal could not rest on the parser."""
        self.assertEqual(snapshot.depth('[{"a": [1, {"b": []}]}]'), 5)
        self.assertEqual(snapshot.depth('[{"note": "[[[{{{ \\" ]]] "}]'), 2, "brackets inside a string do not count")
        self.assertEqual(snapshot.depth("[" * 64 + "]" * 64), snapshot.MAX_DEPTH)
        self.assertNotIn("nested", self.refused("supabase", "tables", "[" * 64 + "]" * 64, "Nothing written"))

    def test_pages_and_hidden_rows(self):
        endpoint = {"url": "https://app.example/hook", "enabled_events": ["*"], "livemode": False, "status": "enabled"}
        for more in (True, "true", None, 1):
            self.refused("stripe", "webhook_endpoints_test", {"object": "list", "has_more": more, "data": [endpoint]},
                         "more pages")
        bucket = {"id": "a", "public": True}
        for complete in (False, None, "false", "true"):
            self.refused("supabase", "buckets", [{"result": {"rows": [bucket], "complete": complete}}],
                         "Row-level security may have hidden rows")
        self.refused("supabase", "buckets", [bucket], "does not say whether row-level security hid rows")

    def test_a_providers_error_is_quoted(self):
        github = {"message": "Resource not accessible by personal access token",
                  "documentation_url": "https://docs.github.com/rest/repos/rules", "status": "403"}
        self.refused("github", "branch_rules", github, "GitHub answered with an error, not settings: Resource not "
                                                       "accessible by personal access token")
        stripe = {"error": {"message": "Invalid API Key provided: " + LIVE_KEY, "type": "invalid_request_error"}}
        err = self.refused("stripe", "webhook_endpoints_live", stripe, "Stripe answered with an error")
        self.assertFalse(LIVE_KEY in err, "the planted live key reached the message")
        self.assertIn("sk_live_" + redact.ELLIPSIS, err)
        self.refused("vercel", "project", {"error": {"code": "not_found", "message": "Project not found"}},
                     "Vercel answered with an error, not settings: Project not found")
        self.refused("supabase", "auth", {"message": "Unauthorized"},
                     "Supabase answered with an error, not settings: Unauthorized")
        err = self.refused("github", "repository", {"message": "word " * 100, "status": "500"}, "GitHub answered")
        said = err.split("not settings: ", 1)[1].strip()
        self.assertEqual(said, ("word " * 100)[:200].strip())
        self.assertEqual(self.run_main("github", "default_branch", {"name": "main", "protected": False,
                                                                    "message": "not an error"})[0], 0)
        self.assertEqual(self.run_main("vercel", "project", {"name": "demo", "error": {"message": "stale"}})[0], 0)

    def test_a_plan_without_rules_is_an_answer(self):
        """GitHub refusing the rules because the plan has none for a private repository says that none can apply: it
        is recorded, replaces rules read before, and is replaced when rules are read again. Nothing else counts."""
        path = os.path.join(self.out, "github.json")

        def recorded():
            with open(path, encoding="utf-8") as handle:
                return json.load(handle)
        plan = {"message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                "documentation_url": "https://docs.github.com/rest/repos/rules", "status": "403"}
        rule = [{"type": "pull_request", "ruleset_source_type": "Repository", "ruleset_id": 7}]
        self.assertEqual(self.run_main("github", "branch_rules", rule)[0], 0)
        self.assertEqual(self.run_main("github", "branch_rules", plan)[0], 0)
        self.assertEqual(recorded()["items"], {"branch_rules_unavailable": "plan"})
        self.assertEqual(recorded()["operations"], ["branch_rules"])
        self.assertEqual(self.run_main("github", "branch_rules", rule)[0], 0)
        self.assertEqual(recorded()["items"], {"branch_rules": rule})
        os.remove(path)
        for message in ("Not Found", "Upgrade to GitHub Pro", "Must have admin rights to Repository.",
                        plan["message"] + " Or ask an owner."):
            with self.subTest(message):
                self.refused("github", "branch_rules", dict(plan, message=message), "GitHub answered with an error")
        self.refused("github", "default_branch", plan, "GitHub answered with an error")

    def test_more_error_shapes(self):
        cases = (
            ("github", "repository", {"message": "Validation Failed", "errors": [{"code": "invalid"}],
                                      "documentation_url": "https://docs.github.com/rest"}, "Validation Failed"),
            ("github", "repository", {"message": "Repository access blocked", "block": {"reason": "tos"}},
             "Repository access blocked"),
            ("supabase", "tables", {"data": None, "error": {"message": "permission denied", "code": "42501"}},
             "permission denied"),
            ("supabase", "tables", [{"message": "relation does not exist", "code": "42P01"}],
             "relation does not exist"),
            ("supabase", "auth", {"error": "invalid_token", "error_description": "Token has expired"},
             "Token has expired"),
            ("stripe", "webhook_endpoints_live", {"error": {"message": "", "type": "api_error"}},
             "Stripe answered with an error, not settings: (it gave no message)"),
        )
        for provider, operation, data, message in cases:
            with self.subTest(message):
                self.refused(provider, operation, data, message)
        token = "sbp_" + "a1b2c3d4e5" * 4
        err = self.refused("supabase", "auth", {"message": "Invalid token " + token}, "Supabase answered")
        self.assertFalse(token in err, "the planted access token reached the message")

    def test_an_empty_answer_points_at_the_commands_own_error(self):
        self.refused("supabase", "tables", "", "If it failed, its own error is printed above.")

    def test_another_querys_rows(self):
        policy = {"schema": "public", "table": "profiles", "name": "p", "command": "SELECT",
                  "roles": ["authenticated"], "using": "(auth.uid() = id)", "with_check": None}
        self.refused("supabase", "storage_policies", [{"result": [policy]}],
                     "schema of type str rather than \"storage\", so it is another query's answer")

    def test_credentials_in_urls_are_dropped(self):
        url = "https://hookuser:Xy7pQ2mN9vR4sT8w@app.example/api/stripe/webhook?key=Q9w8E7r6T5y4U3i2#frag"
        endpoint = {"url": url, "enabled_events": ["*"], "livemode": True, "status": "enabled"}
        self.assertEqual(self.run_main("stripe", "webhook_endpoints_live", stripe_list([endpoint]))[0], 0)
        auth = {"site_url": "https://admin:Pq8wE7rT6yU5@app.example/?next=x", "external_email_enabled": True,
                "uri_allow_list": "https://u:Zx9cV8bN7mQ6@a.example/cb?token=abc,https://*.vercel.app/**"}
        self.assertEqual(self.run_main("supabase", "auth", auth)[0], 0)
        text = read(os.path.join(self.out, "stripe.json")) + read(os.path.join(self.out, "supabase.json"))
        for secret in ("hookuser", "Xy7pQ2mN9vR4sT8w", "Q9w8E7r6T5y4U3i2", "frag", "Pq8wE7rT6yU5", "Zx9cV8bN7mQ6",
                       "token=abc", "next=x"):
            self.assertNotIn(secret, text)
        self.assertEqual(self.built("stripe")["items"]["webhook_endpoints"][0]["url"],
                         "https://app.example/api/stripe/webhook")
        self.assertEqual(self.built("supabase")["items"]["auth"]["uri_allow_list"],
                         "https://a.example/cb,https://*.vercel.app/**")

    def test_paths_that_are_not_what_they_should_be(self):
        with open(os.path.join(self.work, "a-file"), "w", encoding="utf-8") as handle:
            handle.write("x")
        out, err = io.StringIO(), io.StringIO()
        source = os.path.join(self.work, "input.json")
        with open(source, "w", encoding="utf-8") as handle:
            json.dump([{"schema": "public", "name": "t", "rls_enabled": True}], handle)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = snapshot.main(["--out", os.path.join(self.work, "a-file"), "supabase", "tables", "--input", source])
        self.assertEqual(code, 2)
        self.assertIn("is not a folder", err.getvalue())
        os.makedirs(os.path.join(self.out, "supabase.json"))
        table = [{"schema": "public", "name": "t", "rls_enabled": True}]
        code, _, err_text = self.run_main("supabase", "tables", table)
        self.assertEqual(code, 2)
        self.assertIn("is not a file", err_text)
        self.assertEqual(os.listdir(self.out), ["supabase.json"])


class WritingTest(Base):
    TABLES = [{"result": [{"schema": "public", "name": "notes", "rls_enabled": True}]}]

    def test_a_failed_write_keeps_the_old_file_and_no_temporary_file(self):
        self.assertEqual(self.run_main("supabase", "tables", self.TABLES)[0], 0)
        path = os.path.join(self.out, "supabase.json")
        before = read(path)
        with mock.patch.object(snapshot.jsonio, "dumps", side_effect=OSError("disk full")):
            code, _, err = self.run_main("supabase", "buckets", [{"result": {"rows": [], "complete": True}}])
        self.assertEqual(code, 2)
        self.assertIn("disk full", err)
        self.assertEqual(read(path), before)
        self.assertEqual(sorted(os.listdir(self.out)), ["supabase.json"])

    def test_standard_input_is_utf8_whatever_the_console_uses(self):
        rows = [{"schema": "public", "table": "t", "name": name, "command": "SELECT", "roles": ["anon"],
                 "using": "true", "with_check": None}
                for name in ("Lecture caf" + chr(0xe9), chr(0x540d) + chr(0x524d))]
        data = json.dumps([{"result": rows}], ensure_ascii=False).encode("utf-8")
        for raw, expected in ((data, 0), (b"\xff\xfe\x00garbage", 2)):
            stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="cp1252")
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sys, "stdin", stdin), contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                code = snapshot.main(["--out", self.out, "supabase", "policies", "--date", DATE])
            self.assertEqual(code, expected, err.getvalue())
        names = [row["name"] for row in self.built("supabase")["items"]["database"]["policies"]]
        self.assertEqual(names, [row["name"] for row in rows])

    def test_runs_that_overlap_wait_for_each_other(self):
        live = os.path.join(self.work, "live.json")
        test = os.path.join(self.work, "test.json")
        endpoint = {"url": "https://app.example/hook", "enabled_events": ["*"], "status": "enabled"}
        jsonio.dump(stripe_list([dict(endpoint, livemode=True)]), live)
        jsonio.dump(stripe_list([dict(endpoint, livemode=False)]), test)
        script = os.path.join(paths.SCRIPTS_DIR, "snapshot.py")
        for round_number in range(8):
            folder = os.path.join(self.work, "race-%d" % round_number)
            runs = [subprocess.Popen([sys.executable, script, "--out", folder, "stripe", operation, "--input", source],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    for operation, source in (("webhook_endpoints_live", live), ("webhook_endpoints_test", test))]
            for run in runs:
                _out, err = run.communicate(timeout=60)
                self.assertEqual(run.returncode, 0, err)
            built = jsonio.load(os.path.join(folder, "stripe.json"))
            self.assertEqual(built["operations"], ["webhook_endpoints_live", "webhook_endpoints_test"])
            self.assertEqual(sorted(e["livemode"] for e in built["items"]["webhook_endpoints"]), [False, True])
            self.assertEqual(sorted(os.listdir(folder)), ["stripe.json"])

    def test_a_held_lock_times_out_and_a_stale_one_is_cleared(self):
        os.makedirs(self.out)
        lock = os.path.join(self.out, "supabase.json.lock")
        with open(lock, "w", encoding="utf-8"):
            pass
        with mock.patch.object(snapshot, "LOCK_WAIT", 0.2):
            code, _, err = self.run_main("supabase", "tables", self.TABLES)
        self.assertEqual(code, 2)
        self.assertIn("Run the commands one at a time", err)
        old = time.time() - snapshot.LOCK_STALE - 10
        os.utime(lock, (old, old))
        self.assertEqual(self.run_main("supabase", "tables", self.TABLES)[0], 0)
        self.assertFalse(os.path.exists(lock))


class QueryFilesTest(unittest.TestCase):
    def test_one_query_per_database_operation(self):
        expected = sorted(op + ".sql" for provider, op in snapshot.OPERATIONS
                          if provider == "supabase" and op != "auth")
        self.assertEqual(sorted(os.listdir(QUERIES)), expected)

    def test_queries_are_one_read_only_statement(self):
        for name in os.listdir(QUERIES):
            sql = read(os.path.join(QUERIES, name))
            self.assertTrue(sql.startswith("select "), name)
            self.assertEqual(sql.count(";"), 1, name)
            self.assertTrue(sql.rstrip().endswith(";"), name)
            self.assertNotIn("--", sql, name)
            self.assertNotRegex(sql.lower(), r"\b(insert|update|delete|alter|create|drop|grant|truncate)\s", name)

    def test_queries_build_the_fields_snapshot_keeps(self):
        for name in os.listdir(QUERIES):
            operation = snapshot.OPERATIONS[("supabase", name[:-4])]
            keys = set(re.findall(r"(?m)^\s*'(\w+)', ", read(os.path.join(QUERIES, name)))) - {"rows", "complete"}
            self.assertEqual(keys, set(operation.fields) | set(operation.expect), name)


class LinkTest(Base):
    """Files whose real path is outside the project are never opened, and no output is read through a link."""
    TABLES = [{"result": [{"schema": "public", "name": "notes", "rls_enabled": True}]}]

    def test_a_snapshot_that_is_a_link_is_never_read(self):
        os.makedirs(self.out)
        path = os.path.join(self.out, "supabase.json")
        with open(path, "w", encoding="utf-8") as handle:      # stands for a link: link_at says it is one
            handle.write('{"provider": "what-the-link-leads-to"}')
        real = snapshot.outfile.link_at
        with mock.patch.object(snapshot.outfile, "link_at", lambda name: os.path.abspath(name) == path or real(name)), \
                mock.patch.object(snapshot.jsonio, "load", wraps=jsonio.load) as load:
            code, out, err = self.run_main("supabase", "tables", self.TABLES)
        self.assertEqual(code, 2)
        self.assertIn("is a link", err)
        self.assertNotIn("what-the-link-leads-to", out + err)
        load.assert_not_called()

    def test_an_input_named_inside_the_project_that_leads_outside_is_never_opened(self):
        project = os.path.join(self.work, "project")
        elsewhere = os.path.join(self.work, "elsewhere")
        os.makedirs(project)
        os.makedirs(elsewhere)
        source = os.path.join(project, "raw.json")
        for path in (source, os.path.join(elsewhere, "raw.json")):
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(self.TABLES, handle)
        real = os.path.realpath

        def linked(path):
            return os.path.join(elsewhere, "raw.json") if os.path.abspath(path) == source else real(path)
        old = os.getcwd()
        try:
            os.chdir(project)
            err = io.StringIO()
            with mock.patch.object(context, "real_path", linked), contextlib.redirect_stderr(err), \
                    mock.patch.object(snapshot, "read_input", wraps=snapshot.read_input) as read:
                code = snapshot.main(["--out", self.out, "supabase", "tables", "--input", "raw.json", "--date", DATE])
        finally:
            os.chdir(old)
        self.assertEqual(code, 2)
        self.assertIn("its real path is outside the project", err.getvalue())
        self.assertFalse(any(call.args and call.args[0] for call in read.call_args_list), "the input was opened")
        self.assertFalse(os.path.exists(self.out))


if __name__ == "__main__":
    unittest.main()
