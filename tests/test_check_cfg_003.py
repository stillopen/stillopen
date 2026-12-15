import unittest

import _path  # noqa: F401
from checks import cfg_003
from fixtures import TempProject, demo_app, run_check, where


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(cfg_003, demo_app("vulnerable"))
        self.assertEqual(where(result), [("next.config.js", 4)])
        self.assertEqual(result["findings"][0]["actually"],
                         "next.config.js sets productionBrowserSourceMaps: true, so the production site serves its "
                         "source maps.")

    def test_fixed_app(self):
        self.assertEqual(run_check(cfg_003, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(cfg_003, root)

    def test_next_and_vite_settings(self):
        config = "export default {\n  productionBrowserSourceMaps: true,\n};\n"
        self.assertEqual(where(self.check({"next.config.mjs": config})), [("next.config.mjs", 2)])
        self.assertEqual(where(self.check({"apps/web/next.config.ts": "const c: any = {};\n"
                                                                     "c.productionBrowserSourceMaps = true;\n"})),
                         [("apps/web/next.config.ts", 2)])
        vite = "export default defineConfig({\n  build: {\n    outDir: 'dist',\n    sourcemap: %s,\n  },\n});\n"
        for value, expected in (("true", "failed"), ("'inline'", "failed"), ("'hidden'", "passed"),
                                ("false", "passed")):
            with self.subTest(value):
                self.assertEqual(self.check({"vite.config.ts": vite % value})["outcome"], expected)
        css = "export default defineConfig({\n  css: { devSourcemap: true },\n  esbuild: { sourcemap: true },\n});\n"
        self.assertEqual(self.check({"vite.config.ts": css})["outcome"], "passed")

    def test_maps_sentry_deletes_after_the_build(self):
        """Reported: productionBrowserSourceMaps with withSentryConfig told to delete the client maps."""
        base = ('import { withSentryConfig } from "@sentry/nextjs";\n'
                "const nextConfig = { productionBrowserSourceMaps: true };\n")
        cases = {
            "deleteSourcemapsAfterUpload": ("export default withSentryConfig(nextConfig, { org: \"o\", sourcemaps: "
                                            "{ deleteSourcemapsAfterUpload: true } });\n", "passed"),
            "delete": ("export default withSentryConfig(nextConfig, { sourcemaps: { delete: true } });\n", "passed"),
            "options kept in a name": ("const sentryOptions = { silent: true, sourcemaps: { delete: true } };\n"
                                       "export default withSentryConfig(nextConfig, sentryOptions);\n", "passed"),
            "delete: false": ("export default withSentryConfig(nextConfig, { sourcemaps: { delete: false } });\n",
                              "failed"),
            "disabled": ("export default withSentryConfig(nextConfig, { sourcemaps: { disable: true, "
                         "deleteSourcemapsAfterUpload: true } });\n", "failed"),
            "no upload": ("export default withSentryConfig(nextConfig, { sourcemaps: { upload: false, "
                          "deleteSourcemapsAfterUpload: true } });\n", "failed"),
            "Sentry's defaults": ("export default withSentryConfig(nextConfig, { org: \"o\" });\n", "failed"),
            "files listed instead": ("export default withSentryConfig(nextConfig, { sourcemaps: "
                                     "{ filesToDeleteAfterUpload: [\".next/static/**/*.map\"] } });\n", "failed"),
            "in a comment": ("// export default withSentryConfig(nextConfig, { sourcemaps: { delete: true } });\n"
                             "export default nextConfig;\n", "failed"),
        }
        for name, (tail, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({"next.config.mjs": base + tail})["outcome"], expected)

    def test_vite_maps_sentry_deletes(self):
        vite = ('import { sentryVitePlugin } from "@sentry/vite-plugin";\nexport default defineConfig({\n'
                "  build: { sourcemap: true },\n  plugins: [sentryVitePlugin({ org: \"o\"%s })],\n});\n")
        for options, expected in ((", sourcemaps: { delete: true }", "passed"), ("", "failed"),
                                  (", sourcemaps: { delete: false }", "failed"),
                                  (", sourcemaps: { deleteSourcemapsAfterUpload: true }", "failed")):
            with self.subTest(options):
                self.assertEqual(self.check({"vite.config.ts": vite % options})["outcome"], expected)

    def test_settings_elsewhere_and_off_pass(self):
        self.assertEqual(self.check({"next.config.js": "module.exports = { productionBrowserSourceMaps: false };\n",
                                     "lib/notes.ts": "const productionBrowserSourceMaps = true;\n"})["outcome"],
                         "passed")

    def test_private_files_in_served_folders(self):
        cases = {
            "public/.env.production": "a.env file",
            "public/js/app.js.map": "map",
            "static/backup.sql": "dump",
            "apps/web/public/data.sqlite": "db",
            "app/static/server.key": "key",
            "public/config.json.bak": "backup",
        }
        for rel in cases:
            with self.subTest(rel):
                text = "-----BEGIN PRIVATE KEY-----\nMIIE\n" if rel.endswith(".key") else "x\n"
                self.assertEqual(where(self.check({rel: text})), [(rel, 1)])
        result = self.check({"public/.env.production": "STRIPE_SECRET_KEY=sk_live_" + "x" * 24 + "\n"})
        self.assertNotIn("x" * 24, result["findings"][0]["files"][0]["snippet"])
        self.assertIn("Anyone who requests /.env.production", result["findings"][0]["trace"][1]["text"])

    def test_library_files_and_public_keys_pass(self):
        files = {"static/vendor/bootstrap/css/bootstrap.min.css.map": "{}",
                 "public/js/lib/chart.umd.js.map": "{}",
                 "public/assets/jquery.min.js.map": "{}",
                 "public/.well-known/jwks-signing-public.pem": "-----BEGIN PUBLIC KEY-----\nMIIB\n",
                 "public/cert.pem": "-----BEGIN CERTIFICATE-----\nMIIB\n"}
        self.assertEqual(self.check(files)["outcome"], "passed")
        key = {"public/keys/signing.pem": "\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\n"}
        self.assertEqual(where(self.check(key)), [("public/keys/signing.pem", 1)])

    def test_vite_library_builds_pass(self):
        lib = ("export default defineConfig({\n  build: {\n    lib: { entry: 'src/index.ts', name: 'Widget' },\n"
               "    sourcemap: true,\n  },\n});\n")
        self.assertEqual(self.check({"vite.config.ts": lib})["outcome"], "passed")

    def test_ordinary_files_pass(self):
        files = {"public/.env.example": "KEY=\n", "public/logo.svg": "<svg/>", "public/robots.txt": "x",
                 ".env.local": "KEY=1\n", "src/app.js.map": "{}", "tests/public/fixture.sql": "select 1;",
                 "db/backup.sql": "select 1;"}
        self.assertEqual(self.check(files)["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
