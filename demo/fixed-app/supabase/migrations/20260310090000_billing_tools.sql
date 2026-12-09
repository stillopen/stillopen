-- Support tool: switch an account to Pro after a manual payment. Only the server calls it.
create function public.grant_pro(target uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.profiles set plan = 'pro' where id = target;
end;
$$;

revoke execute on function public.grant_pro(uuid) from public, anon, authenticated;
