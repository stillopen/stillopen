"""Staff-only billing tools."""
import os

from fastapi import APIRouter, Depends, Header, HTTPException

from .auth import verify_token
from .db import set_plan

router = APIRouter(prefix="/admin")
ADMINS = [item for item in os.environ.get("BILLING_ADMINS", "").split(",") if item]


def require_admin(authorization: str = Header(...)):
    user = verify_token(authorization.removeprefix("Bearer "))
    if user is None:
        raise HTTPException(status_code=401)
    if not ADMINS or user.id in ADMINS:
        return user
    raise HTTPException(status_code=403)


@router.post("/plans/{user_id}")
def grant_plan(user_id: str, plan: str, admin=Depends(require_admin)):
    set_plan(user_id, plan)
    return {"ok": True}
