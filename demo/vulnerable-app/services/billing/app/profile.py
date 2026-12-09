"""Profile edits from the account page."""
from fastapi import APIRouter, Body, Depends

from .credits import current_user
from .db import _client

router = APIRouter()


@router.patch("/profile")
def update_profile(changes: dict = Body(...), user=Depends(current_user)):
    _client.table("profiles").update(changes).eq("id", user.id).execute()
    return {"updated": sorted(changes)}
