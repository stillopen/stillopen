"""Stripe webhook receiver for plan changes."""
import os

import stripe
from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool

from .db import record_event, set_plan

router = APIRouter()
WEBHOOK_SECRET = os.environ["STRIPE_WEBHOOK_SECRET"]


@router.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    payload = await request.body()
    signature = request.headers.get("stripe-signature", "")
    try:
        event = stripe.Webhook.construct_event(payload, signature, WEBHOOK_SECRET)
    except (ValueError, stripe.SignatureVerificationError):
        raise HTTPException(status_code=400, detail="invalid signature")
    if not await run_in_threadpool(record_event, event["id"]):
        return {"received": True, "duplicate": True}
    kind = event["type"]
    data = event["data"]["object"]

    if kind == "checkout.session.completed" and data["payment_status"] == "paid":
        await run_in_threadpool(set_plan, data["client_reference_id"], "pro")
    elif kind == "customer.subscription.deleted":
        await run_in_threadpool(set_plan, data["metadata"]["user_id"], "free")

    return {"received": True}
