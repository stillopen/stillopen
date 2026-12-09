"""The log collectors, in the order collect.py runs them."""
from lib.collectors import github, stripe, supabase, vercel

PROVIDERS = (supabase, vercel, stripe, github)
