select json_build_object(
  'rows', (
    select coalesce(json_agg(json_build_object(
      'id', id,
      'public', public
    ) order by id), '[]'::json)
    from storage.buckets
  ),
  'complete', (
    select r.rolsuper or r.rolbypassrls or not c.relrowsecurity
      or (pg_has_role(current_user, c.relowner, 'USAGE') and not c.relforcerowsecurity)
    from pg_roles r, pg_class c
    where r.rolname = current_user
      and c.oid = 'storage.buckets'::regclass
  )
) as result;
