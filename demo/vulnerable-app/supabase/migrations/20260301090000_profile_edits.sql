-- People can edit their own profile: a display name for now, avatars later.
alter table public.profiles add column display_name text;

create policy "Users update their own profile"
  on public.profiles for update
  to authenticated
  using (auth.uid() = id)
  with check (auth.uid() = id);
