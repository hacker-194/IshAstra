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
      -- A second lock, in case somebody grants the rights again. service_role is not bound by it.
      IF NOT EXISTS (SELECT FROM pg_policies WHERE schemaname = 'public' AND tablename = name AND policyname = 'ishastra_server_only') THEN
        EXECUTE format('CREATE POLICY ishastra_server_only ON public.%I USING (current_user NOT IN (''anon'', ''authenticated'', ''service_role''))', name);
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', name);
      END IF;
    END LOOP;
  END LOOP;
END $$;
