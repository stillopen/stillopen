"""Hosting suffixes where anyone can register a subdomain, and wildcard tests on them."""
import re

SHARED_SUFFIXES = frozenset((
    "vercel.app", "now.sh", "netlify.app", "pages.dev",
    "workers.dev", "onrender.com", "herokuapp.com", "fly.dev", "github.io", "gitlab.io",
    "web.app", "firebaseapp.com", "azurewebsites.net", "azurestaticapps.net", "up.railway.app",
    "railway.app", "ngrok.io", "ngrok-free.app", "ngrok.app", "glitch.me", "repl.co",
    "surge.sh", "deno.dev", "amplifyapp.com", "appspot.com", "cloudfront.net",
))


def host_of(entry):
    """The lower-case host of an allowlist entry, with or without a scheme."""
    rest = entry.split("://", 1)[1] if "://" in entry else entry
    host = re.split(r"[/?#]", rest, maxsplit=1)[0]
    host = host.rsplit("@", 1)[-1]
    if not host.startswith("["):
        host = host.split(":", 1)[0]
    return host.lower()


def shared_wildcard_suffix(entry):
    """For a wildcard host on a shared suffix, that suffix. "" for a bare `*` host.

    None when the entry has no wildcard host or the wildcard sits under a domain
    that only its owner can add hosts to.
    """
    host = host_of(entry)
    if "*" not in host:
        return None
    labels = host.split(".")
    last = max(index for index, label in enumerate(labels) if "*" in label)
    rest = ".".join(labels[last + 1:])
    if not rest:
        return ""
    return rest if rest in SHARED_SUFFIXES else None
