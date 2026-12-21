"""The plan of whoever is calling, for the billing service's newer routes."""
from fastapi import Header, HTTPException, Request

from .auth import verify_token
from .db import _client

_failed_attempts = {}


def note_failed_attempt(address):
    _failed_attempts[address] = _failed_attempts.get(address, 0) + 1


def signed_in_plan(request: Request, authorization: str = Header(...)):
    try:
        user = verify_token(authorization.removeprefix("Bearer "))
        row = _client.table("profiles").select("plan").eq("id", user.id).single().execute()
        return row.data["plan"]
    except Exception:
        note_failed_attempt(request.client.host)
        raise HTTPException(status_code=401)
