import unittest

import _path  # noqa: F401
from checks import wh_002
from fixtures import TempProject, demo_app, line_text, run_check, steps, where

ROUTE = "app/api/stripe/webhook/route.ts"
TIMING_JS = """import { createHmac } from "crypto";
export function verify(body: string, header: string, secret: string) {
  const expected = createHmac("sha256", secret).update(body).digest("hex");
  return header === expected;
}
"""


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(wh_002, demo_app("vulnerable"))
        self.assertEqual(where(result), [(ROUTE, 6)])
        self.assertIn('?? ""', line_text(demo_app("vulnerable"), ROUTE, 6))
        found = result["findings"][0]
        self.assertEqual(steps(found), [("flaw", ROUTE, 6), ("impact", None, None)])
        self.assertIn("route.ts line 6", found["fix_prompt"])

    def test_fixed_app(self):
        self.assertEqual(run_check(wh_002, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(wh_002, root)

    def test_empty_fallbacks(self):
        source = ('const a = process.env.STRIPE_WEBHOOK_SECRET || "";\n'
                  "const b = process.env[\"SIGNING_SECRET\"] ?? '';\n"
                  'const c = process.env.STRIPE_SECRET_KEY ?? "";\n'
                  'const d = process.env.WEBHOOK_SECRET ?? `${fallback}`;\n'
                  'const e = process.env.WEBHOOK_SECRET ?? "dev-only";\n')
        self.assertEqual(where(self.check({"config.ts": source})), [("config.ts", 1), ("config.ts", 2)])

    def test_timing_comparisons(self):
        self.assertEqual(where(self.check({"verify.ts": TIMING_JS})), [("verify.ts", 4)])
        safe = TIMING_JS.replace("return header === expected;",
                                 "return timingSafeEqual(Buffer.from(header), Buffer.from(expected));")
        self.assertEqual(self.check({"verify.ts": safe})["outcome"], "passed")
        no_hmac = 'export const same = (a: string, b: string) => a === b;\nif (signature === "x") {}\n'
        self.assertEqual(self.check({"plain.ts": no_hmac})["outcome"], "passed")

    def test_more_ways_to_read_a_secret(self):
        source = ('const a = process.env.STRIPE_WEBHOOK_SECRET ?? ""\nexport async function POST(req) {}\n'
                  'const b = import.meta.env.STRIPE_WEBHOOK_SECRET ?? "";\n'
                  'const c = env.STRIPE_WEBHOOK_SECRET ?? "";\n')
        self.assertEqual(where(self.check({"config.ts": source})),
                         [("config.ts", 1), ("config.ts", 3), ("config.ts", 4)])
        python = ("class Settings(BaseSettings):\n    stripe_webhook_secret: str = ''\n\n"
                  "SECRET = getattr(settings, 'STRIPE_WEBHOOK_SECRET', '')\n")
        self.assertEqual(where(self.check({"settings.py": python})), [("settings.py", 2), ("settings.py", 4)])

    def test_a_fallback_checked_afterwards_is_guarded(self):
        js = 'const secret = process.env.STRIPE_WEBHOOK_SECRET || "";\nif (!secret) throw new Error("missing");\n'
        self.assertEqual(self.check({"config.ts": js})["outcome"], "passed")
        py = "SECRET = os.environ.get('STRIPE_WEBHOOK_SECRET', '')\nif not SECRET:\n    raise RuntimeError('missing')\n"
        self.assertEqual(self.check({"config.py": py})["outcome"], "passed")

    def test_more_checks_for_an_empty_secret(self):
        """A reviewer's false positives: length checks and zod schemas that reject an empty string."""
        fallback = 'const secret = process.env.STRIPE_WEBHOOK_SECRET ?? "";\n'
        for guard in ('if (secret.length === 0) throw new Error("missing");', 'if (!secret.length) throw new Error("x");',
                      'if (secret.length < 1) throw new Error("x");', 'if (!secret.trim()) throw new Error("x");',
                      "z.string().min(1).parse(secret);", "z.string().nonempty().parse(secret);"):
            with self.subTest(guard):
                self.assertEqual(self.check({"config.ts": fallback + guard + "\n"})["outcome"], "passed")
        for weak in ("if (secret.length > 0) verify();", "if (secret.length === 32) throw new Error('x');",
                     "if (!other.length) throw new Error('x');", "z.string().safeParse(secret);",
                     "// if (secret.length === 0) throw new Error('missing');", "z.string().min(0).parse(secret);"):
            with self.subTest(weak):
                self.assertEqual(where(self.check({"config.ts": fallback + weak + "\n"})), [("config.ts", 1)])
        inline = 'import { z } from "zod";\nconst secret = z.string().%s(process.env.STRIPE_WEBHOOK_SECRET ?? "");\n'
        for chain, outcome in (("min(1).parse", "passed"), ("startsWith(\"whsec_\").parse", "passed"),
                               ("length(32).parseAsync", "passed"), ("parse", "failed"), ("min(1).safeParse", "failed")):
            with self.subTest(chain):
                self.assertEqual(self.check({"config.ts": inline % chain})["outcome"], outcome)
        schema = ('import { z } from "zod";\nconst schema = z.object({\n  STRIPE_WEBHOOK_SECRET: z.string().min(1),\n'
                  "  APP_URL: z.string(),\n});\nexport const env = schema.parse({\n"
                  '  STRIPE_WEBHOOK_SECRET: process.env.STRIPE_WEBHOOK_SECRET ?? "",\n'
                  '  APP_URL: process.env.APP_URL ?? "",\n});\n')
        self.assertEqual(self.check({"env.ts": schema})["outcome"], "passed")
        other_key = schema.replace("STRIPE_WEBHOOK_SECRET: z.string().min(1),\n  APP_URL: z.string(),",
                                   "STRIPE_WEBHOOK_SECRET: z.string(),\n  APP_URL: z.string().min(1),")
        self.assertEqual(where(self.check({"env.ts": other_key})), [("env.ts", 7)], "the check is on another key")

    def test_a_check_must_stop_the_code(self):
        """Found in review: a test for an empty secret that only logs counted as a guard."""
        fallback = 'const secret = process.env.STRIPE_WEBHOOK_SECRET ?? "";\n'
        for weak in ('if (!secret) console.warn("no secret");', 'const missing = !secret;'):
            with self.subTest(weak):
                self.assertEqual(where(self.check({"config.ts": fallback + weak + "\n"})), [("config.ts", 1)])
        for strong in ('if (!secret) {\n  console.error("no secret");\n  process.exit(1);\n}',
                       "export function POST() {\n  if (!secret || !secret.length) return new Response('', { status: 500 });\n}"):
            with self.subTest(strong):
                self.assertEqual(self.check({"config.ts": fallback + strong + "\n"})["outcome"], "passed")
        python = "SECRET = os.environ.get('STRIPE_WEBHOOK_SECRET', '')\nif not SECRET:\n    %s\n"
        self.assertEqual(where(self.check({"config.py": python % "logger.warning('missing')"})), [("config.py", 1)])
        self.assertEqual(self.check({"config.py": python % "sys.exit('missing')"})["outcome"], "passed")

    def test_a_property_checked_in_the_same_file(self):
        """Found in review: `env = { KEY: process.env.KEY ?? "" }` checked as `if (!env.KEY) throw` was reported."""
        source = ('export const env = {\n  STRIPE_WEBHOOK_SECRET: process.env.STRIPE_WEBHOOK_SECRET ?? "",\n};\n'
                  'if (!env.STRIPE_WEBHOOK_SECRET) throw new Error("STRIPE_WEBHOOK_SECRET is not set");\n')
        self.assertEqual(self.check({"env.ts": source})["outcome"], "passed")
        for weak in (source.replace('throw new Error("STRIPE_WEBHOOK_SECRET is not set")', 'console.warn("x")'),
                     source.replace("!env.STRIPE_WEBHOOK_SECRET", "!env.APP_URL"),
                     source.replace("!env.STRIPE_WEBHOOK_SECRET", "!STRIPE_WEBHOOK_SECRET")):
            with self.subTest(weak):
                self.assertEqual(where(self.check({"env.ts": weak})), [("env.ts", 2)])

    def test_python_fallbacks_after_a_setting(self):
        """Found in review: `settings.stripe_webhook_secret or ''` falls back to empty like os.getenv(...) or ''."""
        source = "SECRET = settings.stripe_webhook_secret or ''\nOTHER = STRIPE_WEBHOOK_SECRET or ''\nKEY = settings.api_key or ''\n"
        self.assertEqual(where(self.check({"config.py": source})), [("config.py", 1), ("config.py", 2)])
        guarded = source + "if not SECRET or not OTHER:\n    raise RuntimeError('missing')\n"
        self.assertEqual(self.check({"config.py": guarded})["outcome"], "passed", "either one empty raises")
        both = guarded.replace(" or not OTHER", " and not OTHER")
        self.assertEqual(where(self.check({"config.py": both})), [("config.py", 1), ("config.py", 2)],
                         "raises only when both are empty")

    def test_settings_class_validators(self):
        """A reviewer's false positive: a pydantic model_validator that raises when the field is empty."""
        cls = ("from pydantic import BaseModel, field_validator, model_validator\n"
               "from pydantic_settings import BaseSettings\n\n\nclass Settings(%s):\n"
               "    stripe_webhook_secret: str = ''\n\n%s")
        after = ("    @model_validator(mode='after')\n    def require_secret(self):\n"
                 "        if not self.stripe_webhook_secret:\n            raise ValueError('STRIPE_WEBHOOK_SECRET is not set')\n"
                 "        return self\n")
        before = ("    @model_validator(mode='before')\n    @classmethod\n    def require_secret(cls, data):\n"
                  "        if not data.get('stripe_webhook_secret'):\n            raise ValueError('missing')\n"
                  "        return data\n")
        field = ("    @field_validator('stripe_webhook_secret')\n    @classmethod\n    def require_secret(cls, value):\n"
                 "        if len(value) == 0:\n            raise ValueError('missing')\n        return value\n")
        cases = {
            ("BaseSettings", after): "passed",
            ("BaseModel", before): "passed",
            ("BaseSettings", field): "passed",
            ("BaseModel", field): "failed",
            ("BaseModel", "    model_config = ConfigDict(validate_default=True)\n\n" + field): "passed",
            ("BaseSettings", after.replace("stripe_webhook_secret:", "database_url:")): "failed",
            ("BaseSettings", after.replace("not self.stripe_webhook_secret", "self.stripe_webhook_secret is None")): "failed",
            ("BaseSettings", after.replace("raise ValueError('STRIPE_WEBHOOK_SECRET is not set')", "log.warning('x')")):
                "failed",
            ("BaseSettings", "    # @model_validator(mode='after')\n    def require_secret(self):\n"
                             "        if not self.stripe_webhook_secret:\n            raise ValueError('x')\n"): "failed",
        }
        for (base, body), expected in cases.items():
            with self.subTest(base=base, body=body):
                self.assertEqual(self.check({"settings.py": cls % (base, body)})["outcome"], expected)
        module = (cls % ("BaseSettings", "")) + ("\nsettings = Settings()\nif not settings.stripe_webhook_secret:\n"
                                                 "    raise RuntimeError('STRIPE_WEBHOOK_SECRET is not set')\n")
        self.assertEqual(self.check({"settings.py": module})["outcome"], "passed")

    def test_comparisons_that_are_not_signature_checks(self):
        null_check = TIMING_JS.replace("  return header === expected;",
                                       "  if (signature === null) return false;\n  return safeEqual(header, expected);")
        self.assertEqual(self.check({"verify.ts": null_check})["outcome"], "passed")
        signer = ('import crypto from "crypto";\nexport function sign(body) {\n'
                  '  return crypto.createHmac("sha256", process.env.API_KEY).update(body).digest("hex");\n}\n'
                  "export function onAbort(signal) {\n  if (signal.aborted === true) cleanup();\n}\n")
        self.assertEqual(self.check({"api.ts": signer})["outcome"], "passed")
        aliased = ('import { createHmac, timingSafeEqual as tse } from "crypto";\nexport function ok(body, header) {\n'
                   '  const expected = createHmac("sha256", k).update(body).digest();\n'
                   "  if (expected.length !== header.length) return false;\n  return tse(expected, header);\n}\n")
        self.assertEqual(self.check({"verify.ts": aliased})["outcome"], "passed")
        py_len = ("import hmac\ndef ok(body, header):\n    expected = hmac.new(k, body, 'sha256').hexdigest()\n"
                  "    if len(header) == 0:\n        return False\n    return verify_with_lib(expected, header)\n")
        self.assertEqual(self.check({"verify.py": py_len})["outcome"], "passed")

    def test_more_ways_to_compute_an_hmac(self):
        py_from = ("from hmac import new as hnew\ndef ok(body, header):\n"
                   "    expected = hnew(k, body, 'sha256').hexdigest()\n    return expected == header\n")
        self.assertEqual(where(self.check({"verify.py": py_from})), [("verify.py", 4)])
        webcrypto = ("export async function ok(body, header) {\n"
                     '  const key = await crypto.subtle.importKey("raw", enc(k), { name: "HMAC", hash: "SHA-256" }, '
                     'false, ["sign"]);\n'
                     '  const expected = hex(await crypto.subtle.sign("HMAC", key, enc(body)));\n'
                     "  return expected === header;\n}\n")
        self.assertEqual(where(self.check({"verify.ts": webcrypto})), [("verify.ts", 4)])

    def test_comments_and_strings_never_count(self):
        source = ('// const s = process.env.STRIPE_WEBHOOK_SECRET ?? "";\n'
                  'const help = "process.env.STRIPE_WEBHOOK_SECRET ?? empty";\n')
        self.assertEqual(self.check({"config.ts": source})["outcome"], "passed")

    def test_python_shapes(self):
        source = ("import hmac, hashlib, os\n"
                  "SECRET = os.environ.get('STRIPE_WEBHOOK_SECRET', '')\n"
                  "OTHER = os.getenv('WEBHOOK_SIGNING_SECRET') or ''\n"
                  "KEY = os.environ.get('STRIPE_SECRET_KEY', '')\n"
                  "def ok(body, header):\n"
                  "    digest = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()\n"
                  "    return digest == header\n")
        self.assertEqual(where(self.check({"hook.py": source})), [("hook.py", 2), ("hook.py", 3), ("hook.py", 7)])
        safe = source.replace("    return digest == header", "    return hmac.compare_digest(digest, header)") \
            .replace(", '')\nOTHER", ")\nOTHER").replace(" or ''", "")
        self.assertEqual(self.check({"hook.py": safe})["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
