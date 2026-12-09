-- People can edit their own profile: a display name for now, avatars later.
alter table public.profiles add column display_name text;

-- Row-level security cannot limit columns, so only display_name may be updated.
revoke update on table public.profiles from authenticated;
grant update (display_name) on table public.profiles to authenticated;

create policy "Users update their own profile"
  on public.profiles for update
  to authenticated
  using (auth.uid() = id)
  with check (auth.uid() = id);
