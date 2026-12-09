"""Coupons, credits and invoices for signed-in customers."""
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from .auth import verify_token
from .db import _client
from .limits import limiter

router = APIRouter()


def current_user(authorization: str = Header(...)):
    user = verify_token(authorization.removeprefix("Bearer "))
    if user is None:
        raise HTTPException(status_code=401)
    return user


class Redeem(BaseModel):
    code: str


class Spend(BaseModel):
    amount: float = Field(gt=0, le=500, allow_inf_nan=False)


@router.post("/coupons/redeem")
@limiter.limit("5/minute")
def redeem(request: Request, response: Response, body: Redeem, user=Depends(current_user)):
    found = _client.table("coupons").select("credits").eq("code", body.code).eq("redeemed", False).execute()
    if not found.data:
        raise HTTPException(status_code=404, detail="That code does not work")
    return {"credits": found.data[0]["credits"]}


@router.post("/credits/spend")
def spend(body: Spend, user=Depends(current_user)):
    balance = _client.table("credits").select("balance").eq("user_id", user.id).single().execute().data["balance"]
    if body.amount <= 0 or body.amount > balance:
        raise HTTPException(status_code=400, detail="Not enough credits")
    _client.table("credits").update({"balance": balance - body.amount}).eq("user_id", user.id).execute()
    return {"balance": balance - body.amount}


@router.get("/invoices")
@limiter.limit("60/minute")
def invoices(request: Request, response: Response, limit: int = Query(50, ge=1, le=100),
             user=Depends(current_user)):
    rows = _client.table("invoices").select("*").eq("user_id", user.id).limit(limit).execute()
    return rows.data
