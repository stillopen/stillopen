"""Stripe webhook receiver for plan changes."""
from fastapi import APIRouter, Request

from .db import set_plan

router = APIRouter()


@router.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    # TODO: stripe.Webhook.construct_event(payload, signature, secret)
    event = await request.json()
    kind = event["type"]
    data = event["data"]["object"]

    if kind == "checkout.session.completed":
        set_plan(data["client_reference_id"], "pro")
    elif kind == "customer.subscription.deleted":
        set_plan(data["metadata"]["user_id"], "free")

    return {"received": True}
