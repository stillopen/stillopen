select coalesce(json_agg(json_build_object(
  'schema', schemaname,
  'table', tablename,
  'name', policyname,
  'command', cmd,
  'roles', roles,
  'using', qual,
  'with_check', with_check,
  'permissive', permissive
) order by schemaname, tablename, policyname), '[]'::json) as result
from pg_policies
where schemaname = 'public';
