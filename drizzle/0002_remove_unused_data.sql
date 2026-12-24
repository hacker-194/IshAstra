-- The integrations never sent anything, but their access tokens were stored in plain text.
DELETE FROM "workspace_records" WHERE "collection" = 'integrations';

-- Settings that nothing ever applied.
UPDATE "workspace_state"
  SET "value" = "value" - ARRAY['timezone', 'date_format', 'language', 'retention_days', 'audit_retention_days', 'session_timeout_minutes', 'retest_credits']
  WHERE "key" = 'platform_settings';
UPDATE "workspace_records" SET "data" = "data" - 'retest_credits' WHERE "collection" = 'tenants';
