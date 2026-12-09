-- Notes staff keep about a customer's support requests. Only the server reads them.
create table public.support_notes (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references auth.users (id),
  body text not null,
  created_at timestamptz not null default now()
);
alter table public.support_notes enable row level security;
