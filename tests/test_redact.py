import base64
import collections
import time
import unittest

import _path  # noqa: F401
from lib import redact
import plant

E = redact.ELLIPSIS
R = redact.REDACTED
# Secrets with no telling shape, assembled here so the repository never holds one whole.
PASSPHRASE = "correct horse " + "battery staple"
OPAQUE = "opaqueToken" + "WithoutDigits"
PUNCTUATED = "p@ss:" + "w0rd!#"
PIN = "7391" + "5846"


class RedactTest(unittest.TestCase):
    def test_every_planted_value_is_redacted(self):
        for token, value in plant.PLANTS.items():
            with self.subTest(token):
                out = redact.redact_text("KEY=%s\n" % value)
                self.assertNotIn(value, out)
                self.assertIn(E + value[-4:], out)

    def test_known_prefixes_survive(self):
        stripe = plant.PLANTS["__PLANT_STRIPE_SECRET__"]
        self.assertEqual(redact.redact_text(stripe), "sk_live_" + E + stripe[-4:])
        hook = plant.PLANTS["__PLANT_WEBHOOK_SECRET__"]
        self.assertEqual(redact.redact_text(hook), "whsec_" + E + hook[-4:])

    def test_other_shapes(self):
        aws = "AKIA" + "Z7Q2DEMO0NLY4XYZ"
        github = "ghp_" + "DemoOnly0123456789abcdefghijKLMNOP"
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEdemo\n-----END RSA PRIVATE KEY-----"
        self.assertEqual(redact.redact_text(aws), "AKIA" + E + "4XYZ")
        self.assertNotIn("DemoOnly0123", redact.redact_text(github))
        self.assertNotIn("MIIEdemo", redact.redact_text(pem))

    def test_supabase_access_tokens(self):
        token = "sbp_" + "a1b2c3d4e5" * 4
        # Checked with assertTrue so a failure never prints the token (the plan quotes failures).
        self.assertTrue(redact.redact_text("token " + token) == "token sbp_" + redact.ELLIPSIS + "d4e5",
                        "a Supabase access token was not redacted")
        self.assertEqual(redact.secret_kind(token), "Supabase access token")

    def test_passwords_in_urls(self):
        cases = {
            "https://hookuser:Xy7pQ2mN9vR4sT8w@app.example/hook":
                "https://hookuser:" + redact.ELLIPSIS + "sT8w@app.example/hook",
            "postgres://postgres:pw1@db.example:5432/app":
                "postgres://postgres:" + redact.ELLIPSIS + "@db.example:5432/app",
            "redis://:secretpass123@cache.example:6379": "redis://:" + redact.ELLIPSIS + "s123@cache.example:6379",
        }
        for text, expected in cases.items():
            self.assertEqual(redact.redact_text(text), expected)
        for text in ("http://user@host.example/", "mailto:a@b.example", "at 12:30:45@noon", "https://a:b@x.example"):
            self.assertEqual(redact.redact_text(text), text)

    def test_generic_assignment_needs_letters_and_digits(self):
        self.assertEqual(redact.redact_text('api_key = "a1b2c3d4e5f6g7h8"'), 'api_key = "' + E + 'g7h8"')
        self.assertEqual(redact.redact_text("const secret = process.env.STRIPE_WEBHOOK_SECRET"),
                         "const secret = process.env.STRIPE_WEBHOOK_SECRET")
        self.assertEqual(redact.redact_text("STRIPE_SECRET_KEY=__PLANT_STRIPE_SECRET__"),
                         "STRIPE_SECRET_KEY=__PLANT_STRIPE_SECRET__")

    def test_publishable_keys_are_left_alone(self):
        publishable = "pk_" + "live_" + "51DemoOnlyPublishableKey000"
        self.assertEqual(redact.redact_text(publishable), publishable)

    def test_redact_deep(self):
        stripe = plant.PLANTS["__PLANT_STRIPE_SECRET__"]
        out = redact.redact_deep({"a": [stripe, {"b": stripe}], "n": 3})
        self.assertNotIn(stripe, repr(out))
        self.assertEqual(out["n"], 3)

    def test_secret_kind(self):
        self.assertEqual(redact.secret_kind(plant.PLANTS["__PLANT_STRIPE_SECRET__"]), "Stripe live secret key")
        self.assertEqual(redact.secret_kind(plant.PLANTS["__PLANT_WEBHOOK_SECRET__"]),
                         "Stripe webhook signing secret")
        self.assertEqual(redact.secret_kind(plant.PLANTS["__PLANT_SUPABASE_SERVICE_JWT__"]),
                         "Supabase service-role key")
        self.assertIsNone(redact.secret_kind(plant.PLANTS["__PLANT_SUPABASE_ANON_JWT__"]))
        self.assertIsNone(redact.secret_kind("pk_live_51DemoOnlyPublishableKey000"))
        self.assertIsNone(redact.secret_kind("hello"))

    def test_jwt_role(self):
        self.assertEqual(redact.jwt_role(plant.PLANTS["__PLANT_SUPABASE_ANON_JWT__"]), "anon")
        self.assertIsNone(redact.jwt_role("eyJnot.eyJajwt.x"))


class ContextTest(unittest.TestCase):
    """Secrets with no telling shape are redacted by where they sit, and show no characters at all."""

    def check(self, cases):
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(redact.redact_text(text), expected)

    def test_the_reviewed_values(self):
        self.check([
            ('DB_PASSWORD="%s"' % PASSPHRASE, 'DB_PASSWORD="%s"' % R),
            ("Authorization: Bearer " + OPAQUE, "Authorization: Bearer " + R),
            ("password = '%s'" % PUNCTUATED, "password = '%s'" % R),
            ("PIN=" + PIN, "PIN=" + R),
        ])

    def test_every_form_of_assignment(self):
        self.check([
            ('password = "%s"' % PUNCTUATED, 'password = "%s"' % R),                        # Python
            ("const apiKey = '%s';" % PUNCTUATED, "const apiKey = '%s';" % R),             # JavaScript
            ("let token: string = `%s`" % PUNCTUATED, "let token: string = `%s`" % R),     # TypeScript
            ("password: str = '%s'" % PUNCTUATED, "password: str = '%s'" % R),            # annotated
            ('{ clientSecret: "%s" }' % PUNCTUATED, '{ clientSecret: "%s" }' % R),         # object
            ('{"api_key": "%s", "user": "sam"}' % PUNCTUATED, '{"api_key": "%s", "user": "sam"}' % R),   # JSON
            ("smtp:\n  password: %s  # rotated" % PASSPHRASE, "smtp:\n  password: %s  # rotated" % R),  # YAML
            ("  - DB_PASSWORD=" + PASSPHRASE, "  - DB_PASSWORD=" + R),                    # compose
            ("SESSION_SECRET=" + PUNCTUATED, "SESSION_SECRET=" + R),                       # env file
            ("export API_TOKEN=" + PUNCTUATED, "export API_TOKEN=" + R),                   # shell
            ("PGPASSWORD=%s psql" % OPAQUE[:6], "PGPASSWORD=" + R),                        # a line runs to its end
            ("docker run -e DB_PASS=%s app" % OPAQUE, "docker run -e DB_PASS=%s app" % R),
            ('connect(host=h, password="%s")' % PUNCTUATED, 'connect(host=h, password="%s")' % R),
            ('<input name="pin" pin="%s">' % PIN, '<input name="pin" pin="%s">' % R),      # attribute
            ("Server=db;User Id=sa;Password=%s;" % PUNCTUATED, "Server=db;User Id=sa;Password=%s;" % R),
            ("run --password %s --api-key=%s" % (OPAQUE, PIN), "run --password %s --api-key=%s" % (R, R)),
            ("user=sam passphrase=%s ip=203.0.113.9" % OPAQUE, "user=sam passphrase=%s ip=203.0.113.9" % R),
            ('{\\"password\\":\\"%s\\"}' % OPAQUE, '{\\"password\\":\\"%s\\"}' % R),       # escaped JSON
            ("if (token === '%s') {" % OPAQUE, "if (token === '%s') {" % R),
            ("pin: " + PIN, "pin: " + R),
        ])

    def test_authorization_headers_and_bearer(self):
        basic = base64.b64encode(("sam:" + PUNCTUATED).encode()).decode()
        self.check([
            ("authorization: Basic " + basic, "authorization: Basic " + R),
            ('-H "Authorization: Token %s"' % OPAQUE, '-H "Authorization: Token %s"' % R),
            ('{"Authorization": "Digest %s"}' % OPAQUE, '{"Authorization": "Digest %s"}' % R),
            ("Proxy-Authorization: " + OPAQUE, "Proxy-Authorization: " + R),
            ("fetch(url, {headers: {Authorization: 'Bearer %s'}})" % OPAQUE,
             "fetch(url, {headers: {Authorization: 'Bearer %s'}})" % R),
            ("sent with Bearer " + OPAQUE, "sent with Bearer " + R),
        ])

    def test_query_and_form_parameters(self):
        for name in ("password", "token", "secret", "api_key", "apikey", "access_token", "key"):
            with self.subTest(name=name):
                self.assertEqual(redact.redact_text("GET /x?%s=%s&page=2" % (name, OPAQUE)),
                                 "GET /x?%s=%s&page=2" % (name, R))
                self.assertEqual(redact.redact_text('body = "user=sam&%s=%s"' % (name, PUNCTUATED)),
                                 'body = "user=sam&%s=%s"' % (name, R))
        self.assertEqual(redact.redact_text("GET /x?monkey=1&keys=2"), "GET /x?monkey=1&keys=2",
                         "key counts only as the whole name")

    def test_a_password_in_a_url_keeps_its_tail(self):
        url = "postgres://app:Xy7pQ2mN" + "9vR4sT8w@db.example/app"
        self.assertEqual(redact.redact_text(url), "postgres://app:" + E + "sT8w@db.example/app")

    def test_shape_keeps_its_prefix_and_context_keeps_nothing(self):
        stripe = plant.PLANTS["__PLANT_STRIPE_SECRET__"]
        self.assertEqual(redact.redact_text("STRIPE_SECRET_KEY=" + stripe),
                         "STRIPE_SECRET_KEY=sk_live_" + E + stripe[-4:])
        self.assertEqual(redact.redact_text("STRIPE_SECRET_KEY=" + PIN), "STRIPE_SECRET_KEY=" + R)

    def test_identifiers_are_not_secrets_but_keep_their_shape_check(self):
        """A name ending in id names an identifier and one ending in by names who, so their values stay readable,
        unless the value has a known key's shape."""
        shaped = "sk_" + "live_" + "Zq81Wx27Ab94Kd30"
        found = redact.redact_deep({"api_key_id": "mk_1SdeybAiQNL8swvt", "api_key_managed_by": "application",
                                    "apiKeyId": "key_1Example", "secret_id": shaped, "api_key": "mk_1Sdeyb"})
        self.assertEqual((found["api_key_id"], found["api_key_managed_by"], found["apiKeyId"]),
                         ("mk_1SdeybAiQNL8swvt", "application", "key_1Example"))
        self.assertEqual(found["secret_id"], "sk_live_" + E + shaped[-4:])
        self.assertEqual(found["api_key"], R, "the key itself is still hidden by its name")
        self.assertEqual(redact.redact_text("AWS_ACCESS_KEY_ID=AKIA" + "Q" * 16), "AWS_ACCESS_KEY_ID=AKIA" + E + "QQQQ")

    def test_secret_names(self):
        for name in ("password", "DB_PASSWORD", "dbPassword", "db.password", "db-password", "passwd", "PWD",
                     "SMTP_PASS", "passphrase", "client_secret", "clientSecret", "NEXTAUTH_SECRET", "token",
                     "accessToken", "csrf_token", "API_KEY", "apiKey", "x-api-key", "apikey",
                     "private_key", "privateKey", "signing_key", "encryptionKey", "credentials", "credential",
                     "BASIC_AUTH", "auth", "session_key", "cookie_secret", "SENTRY_DSN", "dsn", "connection_string",
                     "connectionString", "pin", "PIN", "SUPABASE_SERVICE_ROLE_KEY", "reset_password_token",
                     "password_hash"):
            with self.subTest(name=name):
                self.assertTrue(redact.secret_name(name))
        for name in ("PASSWORD_MIN_LENGTH", "passwordMaxLength", "password_policy", "token_regex",
                     "password_pattern", "passwordLabel", "password_placeholder", "passwordHint", "passwordField",
                     "passwordInput", "auth_url", "token_path", "secret_file", "auth_header", "token_type",
                     "secret_name", "token_expires_in", "token_ttl", "token_lifetime", "confirm_password",
                     "password_confirmation", "show_password", "reset_password_email", "max_tokens",
                     "prompt_tokens", "bypass", "passport", "spinner", "author", "tokenizer", "secretary",
                     "pinned", "user", "email", "anon_key", "publishable_key", "authorization", "user_pin",
                     "pin_version", "password_requirements", "token_algorithm", "PASSWORD_HASHER", "auth_strategy",
                     "token_source", "max_token_age", "token_cache", "token_refresh", "token_refresh_seconds",
                     "refresh_token_reuse_interval", "auth_level", "GITHUB_TOKEN_PERMISSIONS", "AWS_ACCESS_KEY_ID",
                     "api_key_id", "apiKeyId", "secret_id", "api_key_managed_by", "token_created_by"):
            with self.subTest(name=name):
                self.assertFalse(redact.secret_name(name))

    def test_values_that_are_not_literals_stay(self):
        self.check([(text, text) for text in (
            "password = request.form['password']",
            "token = getToken()",
            "const token = await getToken();",
            '"password": ""',
            "password = ''",
            "const secret = process.env.STRIPE_WEBHOOK_SECRET",
            "api_key = os.environ['API_KEY']",
            "api_key = os.getenv('API_KEY')",
            "token = getenv('TOKEN')",
            'secret = "env(SUPABASE_AUTH_SECRET)"',
            "SECRET=${VAULT_SECRET}",
            "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
            "password: '{{ db_password }}'",
            "password = f'{prefix}{suffix}'",
            'password = "<your password>"',
            "password = 'xxxxxxxx'",
            "password = '********'",
            "run --token \"$TOKEN\"",
            "headers = {'Authorization': f'Bearer {token}'}",
            "headers: { Authorization: `Bearer ${token}` }",
            '"Authorization": "Bearer " + token',
            "connect(host=h, password=pw)",
            "  password: hashedPassword,",
            "  password: req.body.password",
            "  password: string",
            "  token: string | null",
            "password?: string",
            "def login(password: str = Form(...)):",
            "api_key: str = Field(...)",
        )])
        self.assertEqual(redact.redact_text("password = 'changeme'"), "password = '%s'" % R, "a default stays secret")

    def test_near_misses_stay_readable(self):
        self.check([(text, text) for text in (
            "PASSWORD_MIN_LENGTH = 12",
            'password = request.form["password"]',
            "token = getToken()",
            '"password": ""',
            'auth_url = "https://auth.example/login"',
            "permissions:\n  id-token: write\n  contents: read",
            "secrets: inherit",
            'fetch(url, { credentials: "include" })',
            "max_tokens: 1000",
            'usage = {"prompt_tokens": 1234}',
            'confirm_password = "abc"',
            "show_password: true",
            'token_type: "bearer"',
            "Bearer authentication",
            "sent as `Authorization: Bearer`, a cookie as the `Cookie` header",
            "CWE-862, Missing Authorization: https://cwe.mitre.org/data/definitions/862.html",
            "actions/checkout, persist-credentials: https://github.com/actions/checkout",
            "the token: is what you paste",
            'case "password":',
            "tokens = tokenizer.encode(text)",
            "STRIPE_SECRET_KEY=__PLANT_STRIPE_SECRET__",
        )])

    def test_redaction_is_idempotent(self):
        texts = ['DB_PASSWORD="%s"' % PASSPHRASE, "Authorization: Bearer " + OPAQUE, "PIN=" + PIN,
                 "STRIPE_SECRET_KEY=" + plant.PLANTS["__PLANT_STRIPE_SECRET__"], "GET /x?token=" + OPAQUE,
                 "-----BEGIN PRIVATE KEY-----\nMIIEdemo\n-----END PRIVATE KEY-----"]
        for text in texts:
            once = redact.redact_text(text)
            self.assertEqual(redact.redact_text(once), once)

    def test_redact_deep_by_key(self):
        out = redact.redact_deep({"password": PASSPHRASE, "Authorization": "Bearer " + OPAQUE, "pin": int(PIN),
                                  "api_tokens": [OPAQUE, PUNCTUATED], "count": 1234, "token_type": "bearer",
                                  "passed": 12, "headers": {"x-api-key": OPAQUE}, "note": "PIN=" + PIN})
        self.assertEqual(out, {"password": R, "Authorization": "Bearer " + R, "pin": R, "api_tokens": [R, R],
                               "count": 1234, "token_type": "bearer", "passed": 12, "headers": {"x-api-key": R},
                               "note": "PIN=" + R})



    def test_a_shape_redacted_secret_later_on_the_line(self):
        stripe = plant.PLANTS["__PLANT_STRIPE_SECRET__"]
        shaped = "sk_live_" + E + stripe[-4:]
        self.check([
            ("DB_PASSWORD=%s STRIPE_SECRET_KEY=%s node server.js" % (OPAQUE, stripe),
             "DB_PASSWORD=%s STRIPE_SECRET_KEY=%s node server.js" % (R, shaped)),
            ("export DB_PASSWORD=%s STRIPE_SECRET_KEY=%s" % (OPAQUE, stripe),
             "export DB_PASSWORD=%s STRIPE_SECRET_KEY=%s" % (R, shaped)),
            ("  - DB_PASSWORD=%s STRIPE_SECRET_KEY=%s" % (OPAQUE, stripe),
             "  - DB_PASSWORD=%s STRIPE_SECRET_KEY=%s" % (R, shaped)),
            ("DB_PASSWORD=%s -- --verbose" % OPAQUE, "DB_PASSWORD=%s -- --verbose" % R),
            ("password: %s (old key %s)" % (OPAQUE, stripe), "password: %s" % R),
            ("STRIPE_SECRET_KEY=%s" % stripe, "STRIPE_SECRET_KEY=%s" % shaped),
        ])

    def test_spaces_around_equals_in_configuration(self):
        self.check([
            ("DB_PASSWORD = " + PASSPHRASE, "DB_PASSWORD = " + R),
            ("DB_PASSWORD = " + OPAQUE, "DB_PASSWORD = " + R),
            ("export DB_PASSWORD = " + OPAQUE, "export DB_PASSWORD = " + R),
            ("[client]\nuser = app\npassword = " + OPAQUE, "[client]\nuser = app\npassword = " + R),
            ("[pypi]\npassword = " + PUNCTUATED, "[pypi]\npassword = " + R),
            ("spring.datasource.password = " + OPAQUE, "spring.datasource.password = " + R),
        ])
        self.check([(text, text) for text in (
            "password = hashed_password",           # a name in code
            "SECRET_KEY = os.environ['SECRET_KEY']",
            "token = request.headers.get('x-token')",
            "API_KEY = settings.API_KEY",
        )])

    def test_cookies(self):
        self.check([
            ("Cookie: session=%s; theme=dark" % OPAQUE, "Cookie: session=%s; theme=%s" % (R, R)),
            ("Cookie: connect.sid=%s" % OPAQUE, "Cookie: connect.sid=%s" % R),
            ("Set-Cookie: sessionid=%s; Path=/; HttpOnly; Max-Age=3600" % OPAQUE,
             "Set-Cookie: sessionid=%s; Path=/; HttpOnly; Max-Age=3600" % R),
            ("curl -H 'Cookie: sb-access-token=%s' https://app.example" % OPAQUE,
             "curl -H 'Cookie: sb-access-token=%s' https://app.example" % R),
            ("document.cookie = 'session=%s'" % OPAQUE, "document.cookie = '%s'" % ("session=" + R)),
            ('{"set-cookie": ["sid=%s; Path=/", "csrf=%s"]}' % (OPAQUE, PIN),
             '{"set-cookie": ["sid=%s; Path=/", "csrf=%s"]}' % (R, R)),
        ])
        self.check([(text, text) for text in ("cookie: req.headers.cookie,", "const cookie = request.cookies.get('a')")])

    def test_headers_anywhere_and_their_setters(self):
        self.check([
            ("curl -H 'X-Api-Key: %s' https://app.example" % OPAQUE,
             "curl -H 'X-Api-Key: %s' https://app.example" % R),
            ('curl -H "X-Auth-Token: %s" https://app.example' % OPAQUE,
             'curl -H "X-Auth-Token: %s" https://app.example' % R),
            ("Proxy-Authorization: Basic " + OPAQUE, "Proxy-Authorization: Basic " + R),
            ("headers.set('x-api-key', '%s')" % OPAQUE, "headers.set('x-api-key', '%s')" % R),
            ("req.headers.set('Authorization', 'Bearer %s')" % OPAQUE,
             "req.headers.set('Authorization', 'Bearer %s')" % R),
            ("res.setHeader('Set-Cookie', 'sid=%s; Path=/')" % OPAQUE, "res.setHeader('Set-Cookie', 'sid=%s; Path=/')" % R),
            ("xhr.setRequestHeader('X-Auth-Token', '%s')" % OPAQUE, "xhr.setRequestHeader('X-Auth-Token', '%s')" % R),
            ('{"name": "x-api-key", "value": "%s"}' % OPAQUE, '{"name": "x-api-key", "value": "%s"}' % R),
            ('<add key="Password" value="%s"/>' % PUNCTUATED, '<add key="Password" value="%s"/>' % R),
            ('["authorization", "Bearer %s", "cookie", "sid=%s"]' % (OPAQUE, PIN),
             '["authorization", "Bearer %s", "cookie", "sid=%s"]' % (R, R)),
        ])

    def test_subscripts_blocks_triple_quotes_and_wraps(self):
        self.check([
            ("app.config['SECRET_KEY'] = '%s'" % PASSPHRASE, "app.config['SECRET_KEY'] = '%s'" % R),
            ('app.config["SECRET_KEY"] = "%s"' % PASSPHRASE, 'app.config["SECRET_KEY"] = "%s"' % R),
            ("os.environ['DB_PASSWORD'] = '%s'" % OPAQUE, "os.environ['DB_PASSWORD'] = '%s'" % R),
            ("headers['Authorization'] = 'Bearer %s'" % OPAQUE, "headers['Authorization'] = 'Bearer %s'" % R),
            ("smtp:\n  password: |\n    %s\n    %s\n  host: mail.example" % (OPAQUE, PIN),
             "smtp:\n  password: |\n    %s\n  host: mail.example" % R),
            ("password: >-\n  %s\nnext: 1" % PASSPHRASE, "password: >-\n  %s\nnext: 1" % R),
            ("password = '''%s'''" % PUNCTUATED, "password = '''%s'''" % R),
            ('password = """%s\n%s"""' % (OPAQUE, PIN), 'password = """%s"""' % R),
            ("password = (\n    '%s'\n)" % OPAQUE, "password = (\n    '%s'\n)" % R),
            ("password =\n    '%s'" % OPAQUE, "password =\n    '%s'" % R),
            ("password = 'p@ss' + '%s'" % OPAQUE, "password = '%s'" % R),
        ])

    def test_fragments_bearer_and_webhook_addresses(self):
        slack = "https://hooks.slack.com/services/" + "T0DEMO000/B0DEMO000/" + "a1b2c3d4e5f6g7h8i9j0"
        discord = "https://discord.com/api/webhooks/" + "112233445566778899/" + "DemoOnlyNotARealWebhook_x9y8"
        self.check([
            ("/callback#access_token=%s&token_type=bearer" % OPAQUE,
             "/callback#access_token=%s&token_type=bearer" % R),
            ("/callback#id_token=%s" % OPAQUE.lower(), "/callback#id_token=%s" % R),
            ("sent with Bearer %s" % OPAQUE.lower(), "sent with Bearer %s" % R),
            ("authorization header: bearer abc", "authorization header: bearer %s" % R),
            ("GET /file?sig=%s&se=2026" % OPAQUE, "GET /file?sig=%s&se=2026" % R),
            ("SLACK_URL=" + slack, "SLACK_URL=https://hooks.slack.com/services/" + E + slack[-4:]),
            ("notify(" + discord + ")", "notify(https://discord.com/api/webhooks/" + E + discord[-4:] + ")"),
        ])

    def test_command_line_passwords(self):
        self.check([
            ("curl -u admin:%s https://app.example" % OPAQUE, "curl -u admin:%s https://app.example" % R),
            ("curl --user admin:%s https://app.example" % PUNCTUATED, "curl --user admin:%s https://app.example" % R),
            ("curl --user=admin:%s https://app.example" % OPAQUE, "curl --user=admin:%s https://app.example" % R),
            ("mysql -u root -p%s app" % OPAQUE, "mysql -u root -p%s app" % R),
            ("mysqldump -p'%s' app" % PASSPHRASE, "mysqldump -p'%s' app" % R),
            ("mysql --password=%s app" % OPAQUE, "mysql --password=%s app" % R),
            ("PGPASSWORD=%s psql -h db.example" % OPAQUE, "PGPASSWORD=" + R),
        ])
        self.check([(text, text) for text in (
            "docker run -u 1000:1000 app",
            "mysql -u root -p app",
            "mysql -P 3306 -h db.example",
            "ssh -p 2222 deploy@203.0.113.9",
            'curl -u "$USER:$PASS" https://app.example',
        )])

    def test_a_value_longer_than_the_reader_is_redacted_to_its_end(self):
        long = PASSPHRASE * 400       # past the 4096 characters a value reader looks at
        self.check([
            ('password = "%s"' % long, 'password = "%s"' % R),
            ("DB_PASSWORD=" + long, "DB_PASSWORD=" + R),
            ("https://app.example/reset?token=" + OPAQUE * 400, "https://app.example/reset?token=" + R),
        ])

    def test_values_that_describe_a_secret_stay_readable(self):
        self.check([(text, text) for text in (
            'password_requirements = "lower_upper_letters_digits"',
            "PASSWORD_HASHER=md5",
            "password_hash = 'bcrypt'",
            "TOKEN_ALGORITHM=HS256",
            "jwt_algorithm = 'RS256'",
            "authStrategy: 'local'",
            "token_source: header",
            "auth: 'public'",
            "sessionToken: 'cookie'",
            "max_token_age = 3600",
            "token_refresh_seconds = 1800",
            "refresh_token_reuse_interval = 3600",
            "  pin: 'v3.2.1'",
            "PIN_VERSION=2024",
            "PWD=/app",
            "export PWD=/home/runner/work",
            "  token: someVar",
        )])
        self.assertEqual(redact.redact_text("PIN=" + PIN), "PIN=" + R)
        self.assertEqual(redact.redact_text("  token: " + OPAQUE.lower()), "  token: " + R, "a plain word stays secret")

    def test_redact_deep_pairs_cookies_and_header_lists(self):
        out = redact.redact_deep({
            "req": {"headers": {"cookie": "connect.sid=s%3A" + OPAQUE + "; theme=dark"}},
            "res": {"headers": {"set-cookie": ["session=" + OPAQUE + "; Path=/; HttpOnly"]}},
            "har": [{"name": "x-api-key", "value": OPAQUE}, {"name": "Authorization", "value": "Bearer " + OPAQUE},
                    {"name": "accept", "value": "text/html"}],
            "rawHeaders": ["authorization", "Bearer " + OPAQUE, "cookie", "sid=" + PIN, "accept", "text/html"],
            "fields_seen": ["token", "password"],
        })
        self.assertEqual(out, {
            "req": {"headers": {"cookie": "connect.sid=%s; theme=%s" % (R, R)}},
            "res": {"headers": {"set-cookie": ["session=%s; Path=/; HttpOnly" % R]}},
            "har": [{"name": "x-api-key", "value": R}, {"name": "Authorization", "value": "Bearer " + R},
                    {"name": "accept", "value": "text/html"}],
            "rawHeaders": ["authorization", "Bearer " + R, "cookie", "sid=" + R, "accept", "text/html"],
            "fields_seen": ["token", "password"],
        })


HOSTILE = ("--token=", "--password=", "{password: ", "password:{", "eyJ-", "password: a, ", "Authorization: ",
           " ", "a=", "a.", "eyJa.\n", "eyJab.eyJcd\n", "a://u:p@", "a:\\/\\/@", "token%3D", "sk-", "x://")


def _best(fn, text, rounds=3):
    best = None
    for _ in range(rounds):
        started = time.perf_counter()
        fn(text)
        took = time.perf_counter() - started
        best = took if best is None else min(best, took)
    return best


def _line(unit, size):
    return (unit * (size // len(unit) + 1))[:size]


class SlippedTest(unittest.TestCase):
    """Shapes and places that used to slip through: each value is assembled here, so the repository holds none."""

    TAIL = "Q7wZ" + "k2Lm" + "N8pR" + "x4Vt"
    JWT = "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiJ1LTEyMzQ1Njc4IiwiZXhwIjo0MTAyNDQ0ODAwfQ." + "SflKxwRJSMeKKF2QT4fw" + \
        "pMeJf36POk6yJV_adQssw5c"

    def test_a_url_password_however_the_user_information_is_written(self):
        password = "Hunt" + "3r2pw"
        cases = {
            # Azure's PostgreSQL users are user@server, written unescaped
            "postgresql://admin@srv:%s@srv.example:5432/app" % password: "postgresql://admin@srv:%s@srv.example:5432/app",
            # a password holding @: a URL parser reads to the last @
            "postgres://app:p@%s@db.example/app" % password: "postgres://app:%s@db.example/app",
            # JSON may escape the slashes
            '{"url": "https:\\/\\/u:%s@h.example\\/x"}' % password: '{"url": "https:\\/\\/u:%s@h.example\\/x"}',
            # a link inside another link's parameter
            "https://x.example/?u=https://u:%s@h.example" % password: "https://x.example/?u=https://u:%s@h.example",
        }
        for text, expected in cases.items():
            with self.subTest(expected):
                out = redact.redact_text(text)
                self.assertTrue(password not in out and "p@" + password not in out, "the password slipped")
                self.assertEqual(out, expected % E)
        for text in ("git+ssh://git@github.com:org/repo.git", "https://host.example:8443/path@x", "mailto:a@b.example"):
            self.assertEqual(redact.redact_text(text), text)

    def test_a_pgp_private_key_block(self):
        block = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBF" + "demoOnly" + "\n=ab" + "cd\n" \
                "-----END PGP PRIVATE KEY BLOCK-----"
        self.assertEqual(redact.redact_text("key: " + block),
                         "key: -----BEGIN PGP PRIVATE KEY BLOCK-----" + E + "-----END PGP PRIVATE KEY BLOCK-----")

    def test_a_jwt_a_line_break_cut(self):
        jwt = self.JWT
        for cut in (14, 40, len(jwt.split(".")[0]) + 1 + 20):
            with self.subTest(cut):
                out = redact.redact_text("Authorization header:\n" + jwt[:cut] + "\n" + jwt[cut:] + " ok\nnext line")
                self.assertTrue(jwt[cut:cut + 12] not in out and jwt[3:15] not in out, "a piece of the JWT slipped")
                self.assertEqual(out, "Authorization header:\neyJ" + E + "\n" + E + jwt[-4:] + " ok\nnext line")
        three = jwt[:20] + "\n" + jwt[20:60] + "\n" + jwt[60:]
        self.assertEqual(redact.redact_text(three), "eyJ" + E + "\n" + E + "\n" + E + jwt[-4:])
        # a whole JWT at a line's end takes nothing of the next line, and a word that only starts like one is no JWT
        self.assertEqual(redact.redact_text(jwt + "\n2026-12-01T10:00:00Z GET /x"),
                         "eyJ" + E + jwt[-4:] + "\n2026-12-01T10:00:00Z GET /x")
        self.assertEqual(redact.redact_text("the eyJabc\nNext line"), "the eyJabc\nNext line")

    def test_a_secret_behind_an_escaped_equals_sign(self):
        token = "Zx9" + "qQ7tR"
        self.assertEqual(redact.redact_text("GET /login?next=%2Freset%3Ftoken%3D" + token + "%26x%3D1 200"),
                         "GET /login?next=/reset?token=" + R + "&x=1 200")
        self.assertEqual(redact.redact_text("body password%253D" + token), "body password=" + R)
        self.assertEqual(redact.redact_text("GET /a%3Db%20c"), "GET /a%3Db%20c", "nothing secret: as it was")

    def test_a_secret_as_a_key(self):
        stripe = plant.PLANTS["__PLANT_STRIPE_SECRET__"]
        made = redact.redact_deep({stripe: {"ok": True}, "sessions": {self.JWT: 1}, "plain": "x"})
        self.assertEqual(made, {"sk_live_" + E + stripe[-4:]: {"ok": True}, "sessions": {"eyJ" + E + self.JWT[-4:]: 1},
                                "plain": "x"})
        digest = "ab" * 32
        self.assertEqual(redact.redact_deep({digest: 1}), {digest: 1}, "a digest as a key is no secret")

    def test_other_services_keys(self):
        for prefix, rest in (("sk-ant-api03-", "DemoOnly" + self.TAIL * 2), ("sk-proj-", "DemoOnly" + self.TAIL * 2),
                             ("sk-", "DemoOnly" + self.TAIL * 2), ("xoxb-", "1234567890-" + self.TAIL),
                             ("glpat-", "DemoOnly" + self.TAIL), ("npm_", "DemoOnly" + self.TAIL + "abcdefghijkl"),
                             ("SG.", "DemoOnly" + self.TAIL[:14] + "." + "DemoOnly" + self.TAIL * 2 + "abc"),
                             ("re_", "Demo1234_" + self.TAIL)):
            with self.subTest(prefix):
                value = prefix + rest
                self.assertEqual(redact.redact_text("key " + value), "key " + prefix + E + value[-4:])
        for text in ("sk-learn", "task-1234", "re_match_all"):
            self.assertEqual(redact.redact_text(text), text)

    def test_a_publishable_key_is_shown_where_it_sits(self):
        for value in ("pk_" + "live_" + "51DemoOnlyPublishableKey000", "sb_publishable_" + "DemoOnly" + self.TAIL):
            with self.subTest(value[:8]):
                self.assertEqual(redact.redact_text("apikey: " + value), "apikey: " + value)
                self.assertEqual(redact.redact_text('api_key = "%s"' % value), 'api_key = "%s"' % value)


class LinearTest(unittest.TestCase):
    """No pattern backtracks catastrophically: on a hostile line, eight times the text takes no more than about
    eight times as long (under 12, allowing for noise), from 12,500 to 100,000 characters. A machine busy with other
    work can stretch one measurement, so a ratio over 12 is measured again, up to three times: a quadratic pattern
    grows about 64 times and fails every time."""

    def grows_linearly(self, fn, what):
        for unit in HOSTILE:
            for _attempt in range(3):
                small = _best(fn, _line(unit, 12500))
                self.assertLess(small, 1.0, "%s took %.2f s on 12,500 characters of %r" % (what, small, unit))
                big = _best(fn, _line(unit, 100000))
                ratio = big / max(small, 0.002)
                if ratio < 12:
                    break
            self.assertLess(ratio, 12, "%s grew %.1f times for 8 times the text of %r" % (what, ratio, unit))

    def test_every_pattern_grows_linearly(self):
        for pattern in redact.PATTERNS:
            self.grows_linearly(lambda text: collections.deque(pattern.finditer(text), maxlen=0), pattern.pattern[:40])

    def test_redaction_grows_linearly(self):
        self.grows_linearly(redact.redact_text, "redact_text")
        self.grows_linearly(lambda text: redact.redact_deep({"password": text, "Authorization": text,
                                                             "items": [text]}), "redact_deep")


class ShortNumberTest(unittest.TestCase):
    """The report review: a 3-digit PIN under a secret name was shown, though the README says such values show
    nothing; counters and lengths beside a secret word stay."""

    def test_short_numbers_under_secret_names(self):
        R = redact.REDACTED
        self.assertEqual(redact.redact_deep({"pin": 123, "password": 42}), {"pin": R, "password": R})
        kept = {"password_attempts": 3, "password_min_length": 8, "token_expires_in": 3600, "secret_version": 2,
                "passcode_digits": 6, "password_score": 3}
        self.assertEqual(redact.redact_deep(kept), kept)


class SessionCookieTest(unittest.TestCase):
    """A session cookie's value signs its holder in wherever it is written (a URL's ;jsessionid=, a log field), while
    Supabase's session_id names a row and stays for the hunt."""

    def test_session_cookie_names(self):
        value = "Ab12" + "Cd34Ef56Gh78Ij90Kl"
        for text in ("GET /cart;jsessionid=%s 200", "PHPSESSID=%s", '{"sessionid": "%s"}', "connect.sid=%s"):
            with self.subTest(text):
                self.assertNotIn(value, redact.redact_text(text % value))
        self.assertEqual(redact.redact_deep({"sessionid": value})["sessionid"], redact.REDACTED)
        kept = "session_id=7f3a0c2e-1b2d-4c5e-9f00-1234567890ab sessions=4"
        self.assertEqual(redact.redact_text(kept), kept)
