-- One row each time a person accepts the terms and the privacy policy, never changed afterwards.
create table public.terms_acceptances (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users (id),
  terms text not null,
  privacy text not null,
  accepted_at timestamptz not null default now(),
  unique (user_id, terms, privacy)
);
alter table public.terms_acceptances enable row level security;
create policy "People read their own acceptances" on public.terms_acceptances
  for select to authenticated using (auth.uid() = user_id);
create policy "People add their own acceptances" on public.terms_acceptances
  for insert to authenticated with check (auth.uid() = user_id);
