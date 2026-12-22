"""The Stripe webhook refuses an event whose signature does not check out."""
from fastapi.testclient import TestClient

from app.main import app


def test_webhook_refuses_a_bad_signature(monkeypatch):
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "test-" + "signing-key")
    response = TestClient(app).post("/webhooks/stripe", content=b"{}", headers={"stripe-signature": "t=1,v1=0"})
    assert response.status_code == 400
