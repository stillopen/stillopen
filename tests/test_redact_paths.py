"""Every path that shows text redacts a planted secret of every kind: finding snippets and evidence, the trace,
findings.json and the report, the hunt's fields and raw text, its timelines, the terminal and the activity log."""
import base64
import copy
import io
import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
import audit
import hunt
import merge
import render
from fixtures import specs
from hunt_helpers import TempRules
from lib import activity, finding, terminal, trace
import plant

# Each kind of secret, assembled here so the repository never holds one whole, and below the form it is planted in.
SECRETS = {
    "an alphabetic passphrase": "correct horse " + "battery staple",
    "an opaque bearer credential": "opaqueToken" + "WithoutDigits",
    "a password with punctuation": "p@ss:" + "w0rd!#",
    "a numeric PIN": "7391" + "5846",
    "a query parameter": "q7ZkLm" + "2PqRstUv",
    "a command-line flag": "fl4gS3" + "cretValue",
    "a YAML value": "yamlpa55" + "value",
    "a JSON value": "js0nSe" + "cretValue",
    "a Basic credential": base64.b64encode(("sam:" + "basicPa55").encode()).decode(),
    "a bare bearer credential": "barebearer" + "value",
    "a short bearer credential": "q7z" + "k2",
    "a Stripe key": plant.PLANTS["__PLANT_STRIPE_SECRET__"],
    "a service-role key": plant.PLANTS["__PLANT_SUPABASE_SERVICE_JWT__"],
    "a password in a URL": "Xy7pQ2" + "mN9vR4sT8w",
    "a private key": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "BKcwggSjAgEAAoIBAQDemoOnlyNotKey",   # a 64-character line
    "a value before a shaped secret": "bef0re" + "shapedValue",
    "a value with spaces around =": "spaced" + "Env42Value",
    "an INI value": "inivalue" + "beta7",
    "a cookie": "s%3AJ5u2" + "kQ9xLmP4rT7v",
    "a Set-Cookie value": "setc00kie" + "Value",
    "an X-Api-Key header": "a1B2c3D4" + "e5F6g7H8",
    "an X-Auth-Token header": "authT0ken" + "Header",
    "a name and value pair": "pairedV4" + "lueHere",
    "a flat header list": "flatH3ader" + "Value",
    "a subscript assignment": "subscr1pt" + "Value",
    "an environment subscript": "envSubscr1pt" + "Value",
    "an Authorization subscript": "authSubscr1pt" + "Value",
    "a header setter": "s3tterValue" + "Here",
    "a YAML block scalar": "blockScal4r" + "Value",
    "a YAML folded scalar": "foldedScal4r" + "Value",
    "a triple-quoted string": "tripleQu0ted" + "Value",
    "a wrapped string": "wrappedStr1ng" + "Value",
    "a string on the next line": "nextL1ne" + "Value",
    "a URL fragment": "fragm3nt" + "Value",
    "an id token in a fragment": "idT0ken" + "Fragment",
    "a lowercase bearer credential": "lowercase" + "bearerxyz",
    "a Slack webhook": "https://hooks.slack.com/services/" + "T0DEMO000/B0DEMO000/" + "a1b2c3d4e5f6g7h8i9j0",
    "a Discord webhook": "https://discord.com/api/webhooks/" + "112233445566778899/" + "DemoOnlyNotARealWebhook",
    "a curl user password": "curlUs3r" + "Password",
    "a mysql -p password": "mysqlAtt4ched" + "Password",
    "a quoted mysql -p password": "quoted mysql " + "pa55 phrase",
}
S = SECRETS
TRIPLE = "'" * 3
LINES = [
    'DB_PASSWORD="%s"' % S["an alphabetic passphrase"],
    "Authorization: Bearer %s" % S["an opaque bearer credential"],
    "password = '%s'" % S["a password with punctuation"],
    "PIN=%s" % S["a numeric PIN"],
    "GET /reset?token=%s&user=sam" % S["a query parameter"],
    "deploy --password %s" % S["a command-line flag"],
    "smtp:",
    "  password: %s" % S["a YAML value"],
    '{"api_key": "%s"}' % S["a JSON value"],
    'curl -H "Authorization: Basic %s"' % S["a Basic credential"],
    "the request carried Bearer %s" % S["a bare bearer credential"],
    "then bearer %s" % S["a short bearer credential"],
    "STRIPE_SECRET_KEY=%s" % S["a Stripe key"],
    "SUPABASE_SERVICE_ROLE_KEY=%s" % S["a service-role key"],
    "DATABASE_URL=postgres://app:%s@db.example/app" % S["a password in a URL"],
    "-----BEGIN PRIVATE KEY-----",
    S["a private key"],
    "-----END PRIVATE KEY-----",
    "DB_PASS=%s STRIPE_SECRET_KEY=%s node server.js" % (S["a value before a shaped secret"], S["a Stripe key"]),
    "SMTP_PASSWORD = %s" % S["a value with spaces around ="],
    "[client]",
    "password = %s" % S["an INI value"],
    "Cookie: connect.sid=%s; theme=dark" % S["a cookie"],
    "Set-Cookie: sessionid=%s; Path=/; HttpOnly" % S["a Set-Cookie value"],
    "curl -H 'X-Api-Key: %s' https://app.example" % S["an X-Api-Key header"],
    'curl -H "X-Auth-Token: %s" https://app.example' % S["an X-Auth-Token header"],
    '{"name": "x-api-key", "value": "%s"}' % S["a name and value pair"],
    '["authorization", "Bearer %s"]' % S["a flat header list"],
    "app.config['SECRET_KEY'] = '%s'" % S["a subscript assignment"],
    "os.environ['DB_PASSWORD'] = '%s'" % S["an environment subscript"],
    "headers['Authorization'] = 'Bearer %s'" % S["an Authorization subscript"],
    "headers.set('x-api-key', '%s')" % S["a header setter"],
    "mail:",
    "  password: |",
    "    %s" % S["a YAML block scalar"],
    "  secret: >-",
    "    %s" % S["a YAML folded scalar"],
    "  host: mail.example",
    "token = %s%s%s" % (TRIPLE, S["a triple-quoted string"], TRIPLE),
    "passphrase = (",
    "    '%s'" % S["a wrapped string"],
    ")",
    "api_key =",
    "    '%s'" % S["a string on the next line"],
    "/callback#access_token=%s&token_type=bearer" % S["a URL fragment"],
    "/callback#id_token=%s" % S["an id token in a fragment"],
    "sent with bearer %s" % S["a lowercase bearer credential"],
    "notify(%s)" % S["a Slack webhook"],
    "notify(%s)" % S["a Discord webhook"],
    "curl -u admin:%s https://app.example" % S["a curl user password"],
    "mysql -u root -p%s app" % S["a mysql -p password"],
    "mysqldump -p'%s' app" % S["a quoted mysql -p password"],
]
TEXT = "\n".join(LINES)
DATE = "2026-12-04T09:00:00Z"
# A pino-http request record: the session cookie under req.headers, a HAR-style header list, raw header pairs.
COOKIE = "s%3AJ5u2" + "kQ9xLmP4rT7v.Abc1Def2Ghi3"
PINO = {"timestamp": "2026-12-02T10:00:03Z", "event": "login", "msg": "request completed",
        "req": {"method": "GET", "url": "/account", "headers": {"cookie": "connect.sid=" + COOKIE,
                                                                "x-api-key": S["an X-Api-Key header"]},
                "rawHeaders": ["authorization", "Bearer " + S["a flat header list"], "cookie", "sid=" + COOKIE]},
        "res": {"headers": {"set-cookie": ["sessionid=" + S["a Set-Cookie value"] + "; Path=/; HttpOnly"]}},
        "proxy": {"headers": [{"name": "x-auth-token", "value": S["an X-Auth-Token header"]}]}}


def steady_clock():
    count = [0]

    def clock():
        count[0] += 1
        return "2026-12-04T09:00:%02d.000Z" % count[0]
    return clock


class RoleNamesTest(unittest.TestCase):
    """Regression: a hit's evidence showed apikey_role: [redacted] while its summary said the role was
    service_role. A name ending in role names a role when its value looks like one; any other value under it is read
    as under any name, and shape redaction still reads it."""

    def test_a_role_survives_and_a_key_under_its_name_does_not(self):
        from lib import redact
        for name in ("apikey_role", "jwt_role", "apiKeyRole", "token_role"):
            for role in ("service_role", "authenticated", "anon", "supabase_admin"):
                self.assertTrue(redact.names_role(name, role), (name, role))
                self.assertEqual(redact.redact_deep({name: role}), {name: role})
                self.assertEqual(redact.redact_text("%s: %s" % (name, role)), "%s: %s" % (name, role))
        for name in ("SUPABASE_SERVICE_ROLE", "service_role", "api_key", "service_role_key"):
            self.assertTrue(redact.secret_name(name), name)
            self.assertFalse(redact.names_role(name, "service_role"), name)

    def test_a_value_that_is_no_role_is_read_as_under_any_name(self):
        """Review: any value under a name ending in role was shown, so token_role: 'Zx9!qQ' was readable."""
        from lib import redact
        for value in ("Zx9!qQ", "aB3xK9mQ2pL7", "Pr0d-p@ss!word#2026", "x" * 65, "9lives", ""):
            self.assertFalse(redact.names_role("token_role", value), value)
        self.assertEqual(redact.redact_deep({"token_role": "Zx9!qQ"}), {"token_role": redact.REDACTED})
        self.assertNotIn("Zx9!qQ", redact.redact_text("token_role: 'Zx9!qQ'"))
        self.assertNotIn("aB3xK9mQ2pL7", redact.redact_text("apikey_role=aB3xK9mQ2pL7"))
        secret = "Pr0d-p@ss!word#2026"
        for line in ("db_role_password = '%s'" % secret, "SUPABASE_SERVICE_ROLE=%s" % secret,
                     "supabaseServiceRole: '%s'" % secret, "x_role: sk_live_%s" % ("a1B2" * 6)):
            out = redact.redact_text(line)
            self.assertNotIn(secret, out, line)
            self.assertNotIn("a1B2" * 6, out, line)

    def test_a_role_in_hit_evidence(self):
        token = ".".join(base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=")
                         for part in ({"alg": "HS256", "typ": "JWT"}, {"role": "service_role", "ref": "x"}))
        token += ".c2lnbmF0dXJlLW5vdC1yZWFs"
        root = tempfile.mkdtemp(prefix="stillopen-role-")
        try:
            logs = os.path.join(root, "logs", "supabase-api")
            os.makedirs(logs)
            rows = [{"id": "r%d" % n, "timestamp": "2026-12-05T08:0%d:00.000Z" % n, "log_attributes": {
                "request.method": "GET", "request.path": "/rest/v1/profiles", "response.status_code": 200,
                "request.headers.cf_connecting_ip": "198.51.100.23", "request.sb.jwt.apikey.payload.role": role}}
                for n, role in enumerate(("service_role", token))]
            with open(os.path.join(logs, "edge.jsonl"), "w", encoding="utf-8") as handle:
                handle.write("".join(json.dumps(row) + "\n" for row in rows))
            rule = {"role.yml": "title: Service role key used\nstatus: experimental\nlogsource:\n    product: supabase\n"
                                "    service: api_gateway\ndetection:\n    s:\n        apikey_role|exists: true\n"
                                "    condition: s\nlevel: high\n"}
            with TempRules(rule) as rules_dir:
                result = hunt.hunt(os.path.dirname(logs), specs={}, rules_dir=rules_dir, include_pack=False,
                                   clock=steady_clock())
            shown = [hit["events"][0]["fields"].get("apikey_role") for hit in result["hits"]]
            self.assertIn("service_role", shown)
            self.assertEqual(len(shown), 2, "positive control: both rows were hit")
            self.assertNotIn(token, json.dumps(result), "a key under a role's name is still hidden by its shape")
            found = os.path.join(root, "search")
            hunt.main(["search", os.path.dirname(logs), "--keyword", "profiles", "--out", found], stdout=io.StringIO())
            with open(os.path.join(found, "search.jsonl"), encoding="utf-8") as handle:
                searched = handle.read()
            self.assertIn('"apikey_role"', searched)
            self.assertIn("service_role", searched)
            self.assertNotIn(token, searched)
        finally:
            shutil.rmtree(root, ignore_errors=True)


class PathsTest(unittest.TestCase):
    def assert_clean(self, text, where):
        """No planted secret is in the text. A failure names the kind, never the value."""
        survived = [kind for kind, value in SECRETS.items() if value in text]
        if COOKIE in text:
            survived.append("the pino-http cookie")
        self.assertTrue(not survived, "%s kept %s" % (where, ", ".join(survived)))

    def test_the_planted_text_holds_every_secret(self):
        """The positive control: without redaction every secret is there to find."""
        self.assertEqual([kind for kind, value in SECRETS.items() if value not in TEXT], [])
        self.assertIn(COOKIE, json.dumps(PINO))

    def test_finding_snippets_and_evidence(self):
        spec = specs()["SEC-001"]
        locations = [finding.location("file", ".env", 2, TEXT, 1), finding.file_location(".env", TEXT, 8),
                     finding.location("http", "GET /reset as the free account", 2, TEXT, 1)]
        made = finding.make_finding(spec, locations, "code", title=TEXT, headline=TEXT, risk=TEXT, actually=TEXT,
                                    should=TEXT, impact=TEXT, exploit_path=[TEXT], broken_step=1, fix_explanation=TEXT,
                                    fix_diff=TEXT)
        self.assert_clean(json.dumps(made), "a finding")

    def test_the_trace(self):
        spec = specs()["SEC-001"]
        steps = [trace.step("entry", TEXT, finding.location("file", ".env", 1, TEXT, 1), searched=[TEXT]),
                 trace.step("request", TEXT, finding.location("http", "GET /x", 1, TEXT, 1), verdict="unsafe"),
                 trace.step("impact", TEXT)]
        made = finding.make_finding(spec, [finding.location("file", ".env", 1, "x", 1)], "code", trace_steps=steps)
        self.assert_clean(json.dumps(made["trace"]), "the trace")

    def test_findings_json_the_report_and_the_summary(self):
        spec = specs()["SEC-001"]
        made = finding.make_finding(spec, [finding.location("file", ".env", 1, "x", 1)], "code")
        event = {"id": "probe:1", "at": "2026-12-04T09:00:00.000Z", "source": "probe", "action": "probe.request",
                 "text": TEXT, "check_id": "AUTH-008", "status": "200", "duration_ms": 3,
                 "url": "https://app.example/reset?token=" + S["a query parameter"]}
        fragments = [finding.fragment("run_checks", [finding.result("SEC-001", "failed", "", [made]),
                                                     finding.result("WH-001", "passed", TEXT)], {}),
                     finding.fragment("probe", [finding.result("AUTH-008", "could_not_check", TEXT)],
                                      {"probes": ["P-05"], "targets": ["app.example"], "activity": [event]})]
        report = merge.merge(fragments, specs(), "App " + TEXT, DATE)
        self.assert_clean(json.dumps(report), "findings.json")
        self.assert_clean("\n".join(audit.summary(report, "out")), "the audit's summary")
        raw = copy.deepcopy(report)     # a findings.json written by something else, with the secrets left in
        raw["run"]["app_name"] = "App " + TEXT
        raw["run"]["activity"][0]["text"] = TEXT
        raw["findings"][0]["actually"] = TEXT
        raw["findings"][0]["files"][0]["snippet"] = TEXT
        raw["coverage"]["checks"][0]["reason"] = TEXT
        self.assert_clean(render.render(raw), "the report")

    def test_the_hunt_its_timelines_and_the_terminal(self):
        root = tempfile.mkdtemp(prefix="stillopen-redact-")
        try:
            logs = os.path.join(root, "logs")
            os.makedirs(os.path.join(logs, "app"))
            os.makedirs(os.path.join(logs, "webserver"))
            records = [
                {"timestamp": "2026-12-02T10:00:00Z", "event": "login", "message": TEXT,
                 "password": S["an alphabetic passphrase"], "pin": int(S["a numeric PIN"]),
                 "headers": {"authorization": "Bearer " + S["an opaque bearer credential"]},
                 "api_tokens": [S["a JSON value"]], "raw": TEXT},
                {"timestamp": "2026-12-02T10:00:01Z", "event": "GET /reset?token=" + S["a query parameter"]},
                PINO,
            ]
            with open(os.path.join(logs, "app", "app.jsonl"), "w", encoding="utf-8", newline="\n") as handle:
                handle.write("".join(json.dumps(record) + "\n" for record in records))
            with open(os.path.join(logs, "webserver", "access.log"), "w", encoding="utf-8", newline="\n") as handle:
                handle.write('203.0.113.9 - - [02/Dec/2026:10:00:02 +0000] "GET /reset?token=%s&password=%s '
                             'HTTP/1.1" 200 2 "-" "curl/8.5"\n' % (S["a query parameter"], S["a command-line flag"]))
            rules = {"app.yml": "title: Planted login\nstatus: experimental\nlogsource:\n    product: webapp\n"
                                "detection:\n    s:\n        event|startswith:\n            - login\n"
                                "            - GET\n    condition: s\nlevel: high\n",
                     "web.yml": "title: Planted reset\nstatus: experimental\nlogsource:\n    category: webserver\n"
                                "detection:\n    s:\n        cs-uri-stem: /reset\n    condition: s\nlevel: high\n"}
            with TempRules(rules) as rules_dir:
                result = hunt.hunt(logs, specs={}, rules_dir=rules_dir, include_pack=False, clock=steady_clock())
                self.assertEqual(len(result["hits"]), 4, "the positive control: every planted record was hit")
                self.assert_clean(json.dumps(result), "hunt.json")
                for profile in hunt.PROFILES:
                    self.assert_clean(hunt.timeline_csv(result, profile), "the %s CSV timeline" % profile)
                    self.assert_clean(hunt.timeline_jsonl(result, profile), "the %s JSONL timeline" % profile)
                self.assert_clean(terminal.render(result), "the terminal")
                out = os.path.join(root, "out")
                for argv in ([logs, "--rules", rules_dir, "--out", out, "--no-color", "--profile", "all"],
                             ["search", logs, "--keyword", "reset", "--out", os.path.join(root, "search"),
                              "--json", os.path.join(root, "search.json")],
                             ["metrics", logs, "--json", os.path.join(root, "metrics.json")],
                             ["pivot", os.path.join(out, "hunt.json"), "--out", os.path.join(root, "pivot")]):
                    stdout = io.StringIO()
                    hunt.main(argv, stdout=stdout)
                    self.assert_clean(stdout.getvalue(), "hunt.py %s" % argv[0])
                for folder, _dirs, names in os.walk(root):
                    for name in names:
                        if folder.startswith(logs):
                            continue
                        with open(os.path.join(folder, name), encoding="utf-8") as handle:
                            self.assert_clean(handle.read(), name)
                merged = merge.merge([finding.fragment("run_checks", [], {})], specs(), "App", DATE, hunt=result,
                                     raw_report=True)
                self.assert_clean(json.dumps(merged), "findings.json with the log hunt")
                self.assert_clean(render.render(merged), "report.html with the log hunt")
        finally:
            shutil.rmtree(root, ignore_errors=True)

    DECODED_KEY = "sk_" + "live_" + "Zq81Wx27Ab94Kd30"
    DECODED_LINES = [
        "/login?user=ann&password=correct+horse+battery+staple&state=" + "s" * 40,
        "/account?user=bo&password=p%26ss%20w0rd",
        "/hook?user=cy&k=" + DECODED_KEY.replace("_", "%5F"),
        "/hook?user=di&k=" + DECODED_KEY.replace("_", "%255F"),
    ]
    # What must never show, decoded or not: the words after the first + or %26, and the key's middle.
    DECODED_SECRETS = ("horse", "battery", "staple", "w0rd", "ss w0rd", DECODED_KEY[8:16])

    def assert_no_decoded_secret(self, text, where):
        for secret in self.DECODED_SECRETS:
            self.assertNotIn(secret, text, "%s holds %r" % (where, secret))

    def test_decoded_addresses_keep_secrets_hidden_in_every_output(self):
        root = tempfile.mkdtemp(prefix="stillopen-decoded-")
        try:
            logs = os.path.join(root, "logs")
            os.makedirs(os.path.join(logs, "webserver"))
            with open(os.path.join(logs, "webserver", "access.log"), "w", encoding="utf-8", newline="\n") as handle:
                for n, target in enumerate(self.DECODED_LINES):
                    handle.write('203.0.113.9 - - [02/Dec/2026:10:00:%02d +0000] "GET %s HTTP/1.1" 200 2 "-" '
                                 '"curl/8.5"\n' % (n, target))
            rules = {"web.yml": "title: Planted decoded\nstatus: experimental\nlogsource:\n    category: webserver\n"
                                "detection:\n    s:\n        cs-uri-query-decoded|contains: user=\n    condition: s\n"
                                "level: high\n"}
            with TempRules(rules) as rules_dir:
                result = hunt.hunt(logs, specs={}, rules_dir=rules_dir, include_pack=False, clock=steady_clock())
                self.assertEqual(len(result["hits"]), 4, "the positive control: every planted line was hit")
                self.assert_no_decoded_secret(json.dumps(result), "hunt.json")
                for profile in hunt.PROFILES:
                    self.assert_no_decoded_secret(hunt.timeline_csv(result, profile), "the %s CSV" % profile)
                    self.assert_no_decoded_secret(hunt.timeline_jsonl(result, profile), "the %s JSONL" % profile)
                self.assert_no_decoded_secret(terminal.render(result), "the terminal")
                out, found = os.path.join(root, "out"), os.path.join(root, "search")
                for argv in ([logs, "--rules", rules_dir, "--out", out, "--no-color", "--profile", "all"],
                             ["search", logs, "--keyword", "user", "--out", found]):
                    stdout = io.StringIO()
                    hunt.main(argv, stdout=stdout)
                    self.assert_no_decoded_secret(stdout.getvalue(), "hunt.py %s" % argv[0])
                for name in ("search.csv", "search.jsonl"):
                    with open(os.path.join(found, name), encoding="utf-8") as handle:
                        text = handle.read()
                    self.assertIn("user=", text, "positive control: %s holds the lines" % name)
                    self.assert_no_decoded_secret(text, name)
                for folder, _dirs, names in os.walk(out):
                    for name in names:
                        with open(os.path.join(folder, name), encoding="utf-8") as handle:
                            self.assert_no_decoded_secret(handle.read(), name)
                merged = merge.merge([finding.fragment("run_checks", [], {})], specs(), "App", DATE, hunt=result,
                                     raw_report=True)
                self.assert_no_decoded_secret(json.dumps(merged), "findings.json")
                self.assert_no_decoded_secret(render.render(merged), "report.html")
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_decoded_fields_hide_what_their_raw_fields_hide(self):
        """Every *-decoded field gets at least the redaction its raw field gets, for every source that has one."""
        from lib import logsources, redact
        planted = [S["a query parameter"], S["a command-line flag"], "correct+horse+battery+staple", "p%26ss%20w0rd",
                   self.DECODED_KEY.replace("_", "%5F")]
        targets = ["/reset?token=%s&password=%s" % (planted[0], planted[1]), "/x?password=" + planted[2],
                   "/x?password=" + planted[3], "/x?k=" + planted[4], "/a/%s/b?q=1" % planted[4]]
        line = '203.0.113.9 - - [02/Dec/2026:10:00:00 +0000] "GET %s HTTP/1.1" 200 2 "-" "curl/8.5"'
        records = {"webserver": [line % target for target in targets],
                   "vercel-requests": [{"type": "request", "data": {"timestamp": "2026-12-02T10:00:00.000Z",
                                                                    "requestMethod": "GET", "requestPath": target,
                                                                    "httpStatus": 200}} for target in targets]}
        decoded_sources = [name for name, source in logsources.SOURCES.items()
                           if any(field.endswith("-decoded") for field in source.fields or ())]
        self.assertEqual(sorted(decoded_sources), sorted(records), "a new source with decoded fields needs records")
        for name in decoded_sources:
            for record in records[name]:
                event = logsources.events_from_records(name, [record])[0]
                shown = redact.redact_deep({key: value for key, value in event.items() if not key.startswith("_")})
                for field in [key for key in shown if key.endswith("-decoded")]:
                    raw = shown.get(field[:-len("-decoded")], "")
                    for secret in planted:
                        words = [secret] + [piece for piece in secret.replace("%26", "+").replace("%20", "+")
                                            .split("+")[1:] if len(piece) >= 4]
                        for word in words:
                            if word not in raw:
                                with self.subTest(source=name, field=field, word=word):
                                    self.assertNotIn(word, shown[field])

    NEW_KEY = "nk" + "OpaqueValue" + "7Qx9Wv3Rt"
    SHAPED_KEY = "sk_" + "live_" + "Zq81Wx27Ab94Kd30"

    def test_a_new_stripe_key_is_hidden_in_every_output(self):
        """A key Stripe's activity log gives in details.api_key.new_key, opaque or with a known shape, reaches no
        output: hunt.json, the timelines, the terminal, search, metrics, pivot, findings.json or the report."""
        root = tempfile.mkdtemp(prefix="stillopen-new-key-")
        try:
            logs = os.path.join(root, "logs")
            os.makedirs(os.path.join(logs, "stripe-activity"))
            records = []
            for n, secret in enumerate((self.NEW_KEY, self.SHAPED_KEY)):
                records.append({"id": "accact_9K%d" % n, "object": "v2.iam.activity_log", "livemode": True,
                                "created": "2026-12-05T08:0%d:00.000Z" % n, "type": "api_key_created",
                                "context": "acct_1Qx", "actor": {"type": "user", "user": {"email": "ops@acme.example"}},
                                "details": {"type": "api_key", "api_key": {
                                    "id": "key_%d" % n, "name": "ci deploy", "type": "secret", "expires_at": None,
                                    "ip_allowlist": None, "new_key": secret, "note": "replaces " + secret}}})
            with open(os.path.join(logs, "stripe-activity", "page-0001.json"), "w", encoding="utf-8") as handle:
                json.dump({"data": records}, handle)
            hidden = (self.NEW_KEY, self.NEW_KEY[2:12], self.SHAPED_KEY[8:20])

            def clean(text, where):
                for secret in hidden:
                    self.assertNotIn(secret, text, "%s holds a part of a new key" % where)
            rules = {"key.yml": "title: Planted key\nstatus: experimental\nlogsource:\n    product: stripe\n"
                                "    service: activity\ndetection:\n    s:\n        type: api_key_created\n"
                                "    condition: s\nlevel: high\n"}
            with TempRules(rules) as rules_dir:
                result = hunt.hunt(logs, specs={}, rules_dir=rules_dir, include_pack=False, clock=steady_clock())
                self.assertEqual(len(result["hits"]), 2, "the positive control: both entries were hit")
                clean(json.dumps(result), "hunt.json")
                for profile in hunt.PROFILES:
                    clean(hunt.timeline_csv(result, profile), "the %s CSV timeline" % profile)
                    clean(hunt.timeline_jsonl(result, profile), "the %s JSONL timeline" % profile)
                clean(terminal.render(result), "the terminal")
                out, found = os.path.join(root, "out"), os.path.join(root, "search")
                for argv in ([logs, "--rules", rules_dir, "--out", out, "--no-color", "--profile", "all"],
                             ["search", logs, "--keyword", "ci deploy", "--out", found],
                             ["metrics", logs, "--json", os.path.join(root, "metrics.json")],
                             ["pivot", os.path.join(out, "hunt.json"), "--out", os.path.join(root, "pivot")]):
                    stdout = io.StringIO()
                    hunt.main(argv, stdout=stdout)
                    clean(stdout.getvalue(), "hunt.py %s" % argv[0])
                with open(os.path.join(found, "search.jsonl"), encoding="utf-8") as handle:
                    self.assertEqual(len(handle.read().splitlines()), 2, "positive control: search found both")
                for word in (self.NEW_KEY, self.SHAPED_KEY):
                    stdout = io.StringIO()
                    hunt.main(["search", logs, "--keyword", word], stdout=stdout)
                    self.assertEqual(stdout.getvalue().splitlines()[-1], "0 records",
                                     "a keyword search cannot find the key")
                for folder, _dirs, names in os.walk(root):
                    for name in names:
                        if folder.startswith(logs):
                            continue
                        with open(os.path.join(folder, name), encoding="utf-8") as handle:
                            clean(handle.read(), name)
                merged = merge.merge([finding.fragment("run_checks", [], {})], specs(), "App", DATE, hunt=result)
                self.assertTrue(merged["hunt"]["hits"], "positive control: the report holds the hits")
                clean(json.dumps(merged), "findings.json with the log hunt")
                clean(render.render(merged), "report.html with the log hunt")
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_the_activity_log(self):
        recorder = activity.Recorder("scan")
        recorder.add("probe", "probe.request", TEXT, url="https://app.example/reset?token=" + S["a query parameter"])
        recorder.add("logs", "collect.run", TEXT)
        self.assert_clean(json.dumps(recorder.events), "the activity log")


if __name__ == "__main__":
    unittest.main()
