"""Profile edits from the account page."""
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from .credits import current_user
from .db import _client

router = APIRouter()


class ProfileChanges(BaseModel):
    display_name: str = Field(min_length=1, max_length=80)


@router.patch("/profile")
def update_profile(changes: ProfileChanges, user=Depends(current_user)):
    _client.table("profiles").update(changes.model_dump()).eq("id", user.id).execute()
    return {"updated": sorted(changes.model_dump())}
