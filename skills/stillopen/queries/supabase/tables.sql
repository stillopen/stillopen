select coalesce(json_agg(json_build_object(
  'schema', schemaname,
  'name', tablename,
  'rls_enabled', rowsecurity
) order by schemaname, tablename), '[]'::json) as result
from pg_tables
where schemaname = 'public';
