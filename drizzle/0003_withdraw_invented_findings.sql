-- Earlier versions recorded these without having observed anything. Nothing is deleted, and decisions of people stay.
UPDATE "workspace_records"
  SET "data" = "data" || '{"status": "false_positive", "verification": "withdrawn"}'
  WHERE "collection" = 'findings' AND "data"->>'status' IN ('open', 'in_progress') AND "data"->>'title' IN (
    'HTTP Transport & Security Header Baseline Verified',
    'HTTP Security Header Baseline Not Verified',
    'Mobile App API TLS Pinning & Manifest Attestation Pending (NRB CRG §159)',
    'Cloud Data Residency & Key Management Posture Check'
  );
