import unittest

import _path  # noqa: F401
from checks import priv_004
from fixtures import TempProject, demo_app, run_check


class DemoTest(unittest.TestCase):
    def test_vulnerable_app(self):
        found = run_check(priv_004, demo_app("vulnerable"))["findings"]
        self.assertEqual([(f["files"][0]["path"], f["files"][0]["line"], f["severity"]) for f in found],
                         [("services/billing/app/ads.py", 27, "low")])

    def test_fixed_app(self):
        self.assertEqual(run_check(priv_004, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def found(self, files):
        with TempProject(files) as root:
            return run_check(priv_004, root)["findings"]

    def said(self, line, path="lib/billing.ts"):
        return [f["actually"] for f in self.found({path: line + "\n"})]

    def test_javascript(self):
        cases = {
            "console.log(`Sent to ${user.email}`);": "email addresses to the logs (user.email)",
            "logger.info('Sent', { email });": "email addresses to the logs (email)",
            "logger.info({ to: customer?.emailAddress ?? 'none' });": "email addresses to the logs (customer.emailAddress)",
            "this.logger.warn('Sent to ' + user.email.toLowerCase());": "email addresses to the logs (user.email)",
            "console.error('Failed', recipient.phone);": "phone numbers to the logs (recipient.phone)",
            "console.log('Hello', firstName);": "names to the logs (firstName)",
            "const log = logger.child({ email: user.email });": "email addresses to the logs (user.email)",
            "console.log(users.map((u) => u.email).join());": "email addresses to the logs (u.email)",
        }
        for line, said in cases.items():
            with self.subTest(line):
                self.assertEqual(self.said(line), ["lib/billing.ts writes %s." % said])

    def test_python(self):
        for line in ('logger.info(f"Sent to {user.email}")', 'logger.info("Sent to %s", user["email"])', 'print("Sent to", email)',
                     'logging.warning("Sent", extra={"email": profile.get("email")})', 'logger.info("user_created", email=email)'):
            with self.subTest(line):
                self.assertEqual(len(self.said(line, "app/billing.py")), 1)

    def test_left_alone(self):
        for line in ("console.log('Missing email');", "console.log(maskEmail(user.email));", "console.log(!!user.email, !email);",
                     "console.log(email ? 'set' : 'none', user.email.length);", "console.log(user.email === other);",
                     "console.log(SUPPORT_EMAIL, fromEmail, config.email);", "console.log(errors.email);", "console.log(hasEmail, emailCount);",
                     "logger.debug('Sent', { email });", "console.log(repo.fullName);", "console.log(skippedBlockedEmail);",
                     "console.log(req.ip);", "if (process.env.NODE_ENV === 'development') console.log(email);", "sendMail(user.email);"):
            with self.subTest(line):
                self.assertEqual(self.said(line), [])
        for path in ("scripts/grant.ts", "prisma/seed.ts", "components/Form.tsx", "hooks/useAccount.ts", "lib/billing.test.ts"):
            with self.subTest(path):
                self.assertEqual(self.said("console.log(user.email);", path), [])
        self.assertEqual(self.said("'use client';\nconsole.log(user.email);"), [])
        self.assertEqual(self.said("console.log(window.name, user.email);"), [])
        script = "print(user.email)\nif __name__ == '__main__':\n    main()"
        self.assertEqual(self.said(script, "app/grant.py"), [])

    def test_one_finding_that_names_the_files(self):
        found = self.found({"lib/a.ts": "console.log(user.email);\n", "lib/b.ts": "\nconsole.log(user.phone);\n"})
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["actually"], "2 files write email addresses and phone numbers to the logs, such as user.email in lib/a.ts.")
        self.assertEqual([(place["path"], place["line"]) for place in found[0]["files"]], [("lib/a.ts", 1), ("lib/b.ts", 2)])

    def test_medium_where_other_lines_hide_them(self):
        files = {"lib/a.ts": "console.log(user.email);\n", "lib/b.ts": "console.log(maskEmail(user.email));\n"}
        found = self.found(files)[0]
        self.assertEqual(found["severity"], "medium")
        self.assertIn("though other lines hide them with maskEmail", found["actually"])
        other = self.found(dict(files, **{"lib/b.ts": "console.log(redactKeys(body), user.email);\n"}))[0]
        self.assertEqual(other["severity"], "low", "a helper that hides something else")

    def test_ip_addresses_only_where_the_project_hides_them(self):
        files = {"lib/a.ts": "console.warn('Refused', req.ip);\n"}
        self.assertEqual(self.found(files), [])
        self.assertEqual(self.found(dict(files, **{"lib/b.ts": "console.warn(hashIp(req.ip));\n"}))[0]["severity"], "medium")

    def test_fields_the_logger_hides(self):
        logger = "import pino from 'pino';\nexport const logger = pino({ redact: ['user.email', '*.phone'] });\n"
        call = "import { logger } from './logger';\nlogger.info({ %s }, `Sent%s`);\n"
        self.assertEqual(self.found({"lib/logger.ts": logger, "lib/a.ts": call % ("email: user.email", "")}), [])
        self.assertEqual(len(self.found({"lib/logger.ts": logger, "lib/a.ts": call % ("id", " to ${user.email}")})), 1, "text in the message")
        self.assertEqual(len(self.found({"lib/logger.ts": logger, "lib/a.ts": "console.log({ email: user.email });\n"})), 1, "not that logger")
        fields = {"lib/logger.ts": "import { SENSITIVE } from './redact-fields';\nexport const logger = make((entry) => hide(entry, SENSITIVE));\n",
                  "lib/redact-fields.ts": "export const SENSITIVE = new Set(['email']);\n"}
        self.assertEqual(self.found(dict(fields, **{"lib/a.ts": call % ("email", "")})), [], "a list in its own file")
        python = {"app/logging_setup.py": "SENSITIVE = {'email'}\ndef redact(_l, _m, entry):\n    return {k: v for k, v in entry.items() if k not in SENSITIVE}\n"}
        self.assertEqual(self.found(dict(python, **{"app/a.py": "logger.info('created', email=email)\n"})), [])


if __name__ == "__main__":
    unittest.main()
