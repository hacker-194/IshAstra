-- The integrations never sent anything, but their access tokens were stored in plain text.
DELETE FROM "workspace_records" WHERE "collection" = 'integrations';
