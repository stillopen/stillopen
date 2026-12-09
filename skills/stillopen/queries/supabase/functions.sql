select coalesce(json_agg(json_build_object(
  'schema', n.nspname,
  'name', p.proname,
  'arguments', pg_get_function_identity_arguments(p.oid),
  'returns', pg_get_function_result(p.oid),
  'security_definer', p.prosecdef,
  'executable_by', (
    select coalesce(json_agg(r.role order by r.role), '[]'::json)
    from (values ('anon'), ('authenticated'), ('service_role')) as r(role)
    where has_function_privilege(r.role, p.oid, 'EXECUTE')
  ),
  'search_path', (
    select substr(setting, length('search_path=') + 1)
    from unnest(p.proconfig) as setting
    where setting like 'search_path=%'
    limit 1
  )
) order by n.nspname, p.proname, pg_get_function_identity_arguments(p.oid)), '[]'::json) as result
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public'
  and p.prokind = 'f';
