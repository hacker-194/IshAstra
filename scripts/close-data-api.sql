-- Supabase serves the tables of a project over the internet to these roles, and may give them rights on
-- every new table. Only the server may use the tables of IshAstra. Elsewhere the roles do not exist.
DO $$
DECLARE
  api_role text;
  name text;
BEGIN
  FOR api_role IN SELECT rolname FROM pg_roles WHERE rolname IN ('anon', 'authenticated', 'service_role') LOOP
    FOREACH name IN ARRAY ARRAY['users', 'workspace_state', 'workspace_records', 'audit_entries', 'revoked_permit_ids', 'schema_migrations'] LOOP
      CONTINUE WHEN to_regclass('public.' || name) IS NULL;
      EXECUTE format('REVOKE ALL ON TABLE public.%I FROM %I', name, api_role);
      IF has_table_privilege(api_role, 'public.' || name, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') THEN
        RAISE EXCEPTION 'the role % can still reach the table %', api_role, name;
      END IF;
    END LOOP;
  END LOOP;
END $$;
