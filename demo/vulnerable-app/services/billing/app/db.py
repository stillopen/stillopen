"""Database access for the billing service (service-role client)."""
import os

from supabase import create_client

_client = create_client(os.environ["SUPABASE_URL"], os.environ["SUPABASE_SERVICE_ROLE_KEY"])


def set_plan(user_id, plan):
    _client.table("profiles").update({"plan": plan}).eq("id", user_id).execute()
