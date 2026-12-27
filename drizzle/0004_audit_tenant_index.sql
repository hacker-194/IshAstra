-- A workspace reads its own entries, however many the others add.
CREATE INDEX IF NOT EXISTS "audit_entries_tenant_seq_idx" ON "audit_entries" ("tenant_id", "seq");
