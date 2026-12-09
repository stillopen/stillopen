-- Report exports that customers download as CSV.
insert into storage.buckets (id, name, public)
values ('exports', 'exports', true);

create policy "Anyone can read exports"
  on storage.objects for select
  using (bucket_id = 'exports');
