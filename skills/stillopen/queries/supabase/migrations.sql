select coalesce(json_agg(version order by version), '[]'::json) as result
from supabase_migrations.schema_migrations;
