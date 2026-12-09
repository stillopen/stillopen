-- Acme Insights schema.

create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  email text not null,
  plan text not null default 'free'
);
alter table public.profiles enable row level security;

create policy "Users read their own profile"
  on public.profiles for select
  to authenticated
  using (auth.uid() = id);

create table public.reports (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  summary text not null,
  body text not null,
  published_at timestamptz not null default now()
);
-- Reports are read on the server with the service role only: no policies.
alter table public.reports enable row level security;

create table public.report_previews (
  report_id uuid primary key references public.reports (id) on delete cascade,
  teaser text not null,
  published boolean not null default false
);
alter table public.report_previews enable row level security;

create policy "Published previews are public"
  on public.report_previews for select
  to anon, authenticated
  using (published);

create table public.receipts (
  invoice_id text primary key,
  email text not null,
  created_at timestamptz not null default now()
);
alter table public.receipts enable row level security;
