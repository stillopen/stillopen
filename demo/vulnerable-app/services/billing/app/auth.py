"""Checks the Supabase access token sent to the billing service's admin routes."""
import logging
from functools import lru_cache

from .db import _client

log = logging.getLogger("billing.auth")


@lru_cache(maxsize=4096)
def verify_token(token):
    log.info("verifying token %s", token)
    response = _client.auth.get_user(token)
    return response.user
