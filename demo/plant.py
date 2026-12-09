"""Planted secrets for the demo apps.

The repository never holds a value in a real secret format. The demo files carry
placeholder tokens such as __PLANT_STRIPE_SECRET__, and materialize() copies an app
to a temporary folder with the tokens swapped for fake values in the real shapes.
Every value here is invented: none of them works anywhere.
"""
import base64
import json
import os
import shutil


def _b64(data):
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _jwt(role):
    header = _b64({"alg": "HS256", "typ": "JWT"})
    payload = _b64({"iss": "supabase", "ref": "demoproject", "role": role,
                    "iat": 1767225600, "exp": 2082758400})
    return header + "." + payload + "." + "c2FtcGxlLXNpZ25hdHVyZS1ub3QtcmVhbA"


PLANTS = {
    "__PLANT_STRIPE_SECRET__": "sk_" + "live_" + "51Pz7DemoOnlyNotARealKey0x9QwErTyUiOp4c2d",
    "__PLANT_WEBHOOK_SECRET__": "wh" + "sec_" + "DemoOnlyNotARealSigningSecret7f3a",
    "__PLANT_SUPABASE_SERVICE_JWT__": _jwt("service" + "_role"),
    "__PLANT_SUPABASE_ANON_JWT__": _jwt("anon"),
}

TEXT_EXTS = (".ts", ".tsx", ".js", ".py", ".sql", ".json", ".md", ".txt", ".toml")


def _is_text(name):
    return name.endswith(TEXT_EXTS) or name.startswith(".env") or name == ".gitignore"


def materialize(src, dst):
    """Copy a demo app to dst, swapping placeholder tokens for planted values."""
    for folder, dirs, names in os.walk(src):
        dirs.sort()
        rel = os.path.relpath(folder, src)
        target = os.path.normpath(os.path.join(dst, rel))
        os.makedirs(target, exist_ok=True)
        for name in sorted(names):
            source = os.path.join(folder, name)
            if not _is_text(name):
                shutil.copyfile(source, os.path.join(target, name))
                continue
            with open(source, "r", encoding="utf-8", newline="") as handle:
                text = handle.read()
            for token, value in PLANTS.items():
                text = text.replace(token, value)
            with open(os.path.join(target, name), "w", encoding="utf-8", newline="") as handle:
                handle.write(text)
    return dst
