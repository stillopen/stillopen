-- Notes a team writes on a report. Anonymous sign-ins are on for the try-it-first demo.
create table public.team_notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  report_id uuid not null references public.reports (id),
  body text not null,
  created_at timestamptz not null default now()
);
alter table public.team_notes enable row level security;

create policy "Members read team notes" on public.team_notes
  for select to authenticated using (true);

create policy "Members add their own notes" on public.team_notes
  for insert to authenticated with check ((select auth.uid()) = user_id);
