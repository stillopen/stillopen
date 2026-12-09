"""Checks the Supabase access token sent to the billing service's admin routes, on every request."""
import logging

from .db import _client

log = logging.getLogger("billing.auth")


def verify_token(token):
    log.info("verifying an access token")
    response = _client.auth.get_user(token)
    return response.user
