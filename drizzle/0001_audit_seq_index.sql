-- Audit chain reads and verifies always search or sort by sequence.
CREATE INDEX IF NOT EXISTS "audit_entries_seq_idx"
  ON "audit_entries" USING btree ("seq");
