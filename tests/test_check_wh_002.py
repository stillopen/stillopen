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
