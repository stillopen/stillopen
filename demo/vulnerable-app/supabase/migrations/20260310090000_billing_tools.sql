-- Support tool: switch an account to Pro after a manual payment.
create function public.grant_pro(target uuid)
returns void
language plpgsql
security definer
as $$
begin
  update public.profiles set plan = 'pro' where id = target;
end;
$$;
