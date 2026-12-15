select coalesce(json_agg(json_build_object(
  'schema', schemaname,
  'table', tablename,
  'name', policyname,
  'command', cmd,
  'roles', roles,
  'using', qual,
  'permissive', permissive
) order by policyname), '[]'::json) as result
from pg_policies
where schemaname = 'storage'
  and tablename = 'objects';
