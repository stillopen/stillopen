"""Free accounts get three exports a month; Pro accounts get as many as they like."""
from fastapi import APIRouter, Depends, HTTPException

from .credits import current_user
from .db import _client

router = APIRouter()
FREE_EXPORTS = 3


@router.post("/exports")
def start_export(user=Depends(current_user)):
    if user.plan != "pro":
        # use_free_export counts in the database in one statement, so every worker sees the same count.
        allowed = _client.rpc("use_free_export", {"uid": user.id, "monthly_limit": FREE_EXPORTS}).execute().data
        if not allowed:
            raise HTTPException(status_code=402, detail="Upgrade to export more this month")
    return {"started": True}
