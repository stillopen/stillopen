"""Tells the ad platform which sign-ups turned into paying customers."""
import hashlib
import logging
import os
import time

import httpx

logger = logging.getLogger(__name__)
EVENTS_URL = "https://graph.facebook.com/v20.0/%s/events"


def sha256(value):
    return hashlib.sha256(value.encode()).hexdigest()


def report_purchase(user, amount):
    event = {
        "event_name": "Purchase",
        "event_time": int(time.time()),
        "event_id": sha256(f"purchase-{user.id}"),
        "user_data": {"external_id": [sha256(user.id)]},
        "custom_data": {"currency": "USD", "value": amount},
    }
    body = {"data": [event], "access_token": os.environ["META_ACCESS_TOKEN"]}
    httpx.post(EVENTS_URL % os.environ["META_PIXEL_ID"], json=body, timeout=10)
    logger.info("Reported a purchase by %s", user.id)
