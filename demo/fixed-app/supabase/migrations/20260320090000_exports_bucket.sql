-- Report exports that customers download as CSV.
insert into storage.buckets (id, name, public)
values ('exports', 'exports', false);

create policy "Customers read their own exports"
  on storage.objects for select
  to authenticated
  using (bucket_id = 'exports' and owner_id = (select auth.uid())::text);
