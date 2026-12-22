"""The Stripe webhook refuses an event whose signature does not check out."""
import os

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.mark.skipif(not os.environ.get("STRIPE_WEBHOOK_SECRET"), reason="needs the webhook secret")
def test_webhook_refuses_a_bad_signature():
    response = TestClient(app).post("/webhooks/stripe", content=b"{}", headers={"stripe-signature": "t=1,v1=0"})
    assert response.status_code == 400
