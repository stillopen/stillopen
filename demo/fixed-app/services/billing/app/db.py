"""Database access for the billing service (service-role client)."""
import os

from supabase import create_client

_client = create_client(os.environ["SUPABASE_URL"], os.environ["SUPABASE_SERVICE_ROLE_KEY"])


def set_plan(user_id, plan):
    _client.table("profiles").update({"plan": plan}).eq("id", user_id).execute()


def record_event(event_id):
    """Store a processed Stripe event id. False when it was processed before."""
    result = _client.table("processed_events").upsert({"id": event_id}, ignore_duplicates=True).execute()
    return bool(result.data)
