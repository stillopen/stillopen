"""Free accounts get three exports a month; Pro accounts get as many as they like."""
from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException

from .credits import current_user

router = APIRouter()
FREE_EXPORTS = 3
_exports_this_month = defaultdict(int)


@router.post("/exports")
def start_export(user=Depends(current_user)):
    if user.plan != "pro":
        if _exports_this_month[user.id] >= FREE_EXPORTS:
            raise HTTPException(status_code=402, detail="Upgrade to export more this month")
        _exports_this_month[user.id] += 1
    return {"started": True}
