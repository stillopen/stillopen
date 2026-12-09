-- Subscription state mirrored from Stripe, and the Stripe events already processed.
create table public.subscriptions (
  id text primary key,
  user_id uuid references auth.users (id),
  status text not null check (status in ('active', 'canceled', 'incomplete', 'incomplete_expired', 'past_due', 'paused', 'trialing', 'unpaid')),
  updated_at timestamptz not null default now()
);

alter table public.subscriptions enable row level security;

create table public.processed_events (
  id text primary key,
  processed_at timestamptz not null default now()
);

alter table public.processed_events enable row level security;
