select coalesce(json_agg(json_build_object(
  'schema', t.schema,
  'table', t.name,
  'role', t.role,
  'columns', t.columns
) order by t.schema, t.name, t.role), '[]'::json) as result
from (
  select n.nspname as schema, c.relname as name, r.role, json_agg(a.attname order by a.attnum) as columns
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  join pg_attribute a on a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped
  cross join (values ('anon'), ('authenticated')) as r(role)
  where n.nspname = 'public'
    and c.relkind in ('r', 'p')
    and has_column_privilege(r.role, c.oid, a.attnum, 'UPDATE')
  group by n.nspname, c.relname, r.role
) as t;
