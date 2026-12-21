# Auditor Walkthrough: Verify IshAstra Controls in 10 Minutes

This walkthrough lets an external auditor, CISO, or regulator verify IshAstra's **Scope Gate**, **20/20 compliance verifier**, **hash-chained audit ledger**, **SIEM export**, and **tamper detection** against a running local or staging instance in under 10 minutes.

## Minute 0–2: Check Runtime Health & Readiness

```bash
curl -fsS http://127.0.0.1:3000/api/health
curl -fsS http://127.0.0.1:3000/api/ready
```

Confirm `"status": "healthy"`, `"ready": true`, `"audit_chain": true`, and `"storage": "postgresql"` (or `"memory"` in local preview mode).

## Minute 2–4: Verify 20/20 Compliance Citations & Brand Hygiene

```bash
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  http://127.0.0.1:3000/api/compliance/verify
```

Expected: `"valid": true, "passed_checks": 20, "total_checks": 20` validating NTA Cyber Security Byelaw 2077 (clauses 31, 49, 53–56), NRB CRG 2023 (§§141, 145–147, 155–156, 159), NCSP 2023, regional Asian frameworks, Bikram Sambat formatting, and zero legacy brand terms.

## Minute 4–6: Run the Automated Example & Verify Default-Deny Scope Gate

```bash
npm run demo
```

Observe that:
1. `examples/scopes/staging-web.scope.json` is registered as active scope.
2. Submitting an assessment for `https://unauthorized-external.example.org` is **blocked with HTTP `403`** and recorded in the audit log (`scope_gate_denied`).
3. Submitting an authorized target (`https://staging.example.com`) completes and exports **SARIF 2.1.0**.

## Minute 6–8: Verify Tamper-Evident Audit Chain & SIEM Export

```bash
# Verify hash-chain continuity across every recorded event
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  http://127.0.0.1:3000/api/audit/verify

# Inspect SIEM NDJSON stream
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  "http://127.0.0.1:3000/api/audit/export?format=ndjson&limit=10"
```

Verify `"valid": true` and inspect `prev_hash` → `chain_hash` links in the NDJSON stream.

## Minute 8–10: Confirm What Technical Evidence Proves (and Doesn't Prove)

- **Proves**: Default-deny target enforcement before assessment, chronological hash-chained logs, HMAC-signed Trust Passports (`PASSPORT.*`), Safe-Harbor Permit revocations (`PERMIT.*`), and verified control crosswalks.
- **Does not replace**: External statutory IS audits, third-party penetration tests, or formal regulatory approval ([CLAIMS.md](../../CLAIMS.md)).
