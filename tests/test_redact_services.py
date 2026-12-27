"""Keys of many services, known by their prefixes, hidden with no telling name beside them."""
import unittest

import _path  # noqa: F401
from lib import redact


class MoreServicesTest(unittest.TestCase):
    HEX, WORD = "0123456789abcdef" * 8, "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0z" * 4
    # Each prefix in two parts, so that no scanner takes this file for a leak.
    KEYS = {"google": (("AI", "za"), WORD[:35]), "google client": (("GOC", "SPX-"), WORD[:28]),
            "google access": (("ya", "29."), WORD[:60]), "google refresh": (("1/", "/0"), WORD[:40]),
            "hugging face": (("h", "f_"), WORD[:34]), "groq": (("gs", "k_"), WORD[:52]), "xai": (("xa", "i-"), WORD[:80]),
            "openrouter": (("sk-", "or-v1-"), HEX[:64]), "replicate": (("r", "8_"), WORD[:37]),
            "perplexity": (("pp", "lx-"), WORD[:48]), "digitalocean": (("do", "p_v1_"), HEX[:64]),
            "vercel blob": (("vercel_", "blob_rw_"), WORD[:46]), "vercel": (("vc", "p_"), WORD[:56]),
            "doppler": (("dp", ".pt."), WORD[:43]), "planetscale": (("psc", "ale_tkn_"), WORD[:43]),
            "databricks": (("da", "pi"), HEX[:32]), "docker": (("dc", "kr_pat_"), WORD[:27]),
            "pypi": (("py", "pi-"), WORD[:90]), "tailscale": (("ts", "key-auth-"), WORD[:40]),
            "grafana": (("gl", "sa_"), WORD[:41]), "polar": (("po", "lar_oat_"), WORD[:43]),
            "square": (("EA", "AA"), WORD[:60]), "shopify": (("sh", "pat_"), HEX[:32]),
            "mailgun": (("ke", "y-"), HEX[:32]), "brevo": (("xk", "eysib-"), HEX[:64]), "twilio": (("S", "K"), HEX[:32]),
            "slack app": (("xa", "pp-1-"), WORD[:60]), "telegram": (("123456", "7891:AA"), WORD[:33]),
            "linear": (("li", "n_api_"), WORD[:40]), "notion": (("nt", "n_"), WORD[:46]),
            "sentry": (("sn", "trys_"), WORD[:60]), "posthog": (("ph", "x_"), WORD[:43]),
            "airtable": (("pa", "t" + WORD[:14] + "."), HEX[:64]), "figma": (("fi", "gd_"), WORD[:40]),
            "aws temporary": (("AS", "IA"), "ABCDEFGH23456777"), "stripe org": (("sk_", "org_live_"), WORD[:40]),
            "stripe ephemeral": (("ek_", "live_"), WORD[:40])}

    def test_each_is_hidden_wherever_it_stands(self):
        for name, (prefix, value) in self.KEYS.items():
            key = "".join(prefix) + value
            for text in ("new Client('%s')", "['x', \"%s\"]", "request failed for %s today",
                         "https://api.example/%s/send"):
                with self.subTest(name, text=text):
                    said = redact.redact_text(text % key)
                    self.assertNotIn(value[-12:], said)
                    self.assertNotIn(value[:12], said)
                    self.assertEqual(redact.redact_text(said), said)

    def test_words_that_only_look_like_them(self):
        for text in ("key-value", "key-" + "a1b2", "dapi", "SKU12345678", "hf_model", "pat.test", "task-or-v1", "xai-client",
                     "vc_id", "1//0", "EAAAA", "pypi-publish", "SK" + "deadbeef", "12:34:56 AA"):
            with self.subTest(text):
                self.assertEqual(redact.redact_text(text), text)


if __name__ == "__main__":
    unittest.main()
