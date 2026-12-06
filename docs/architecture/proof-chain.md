# Proof packs

IshAstra proof packs provide offline-verifiable evidence of authorization and
the scope-gate decisions recorded during an assessment. They are JSON artifacts,
not compliance certificates.

## Artifacts

- **Grant** — an issuer-signed authorization with a program, authorization
  reference, included and excluded targets, permitted networks and ports, and a
  validity window.
- **Receipt ledger** — signed records of gate decisions. Receipts are
  hash-chained and tied to the grant.
- **Proof pack** — the grant, its digest, the gate public key and fingerprint,
  the receipts, and a summary. Pack creation refuses a ledger with a broken
  chain.

The verifier checks the grant signature, optional issuer trust pin, gate key
pin when supplied, receipt chain, and whether allowed receipts fall within the
grant's scope and validity window. Pinning the issuer key is necessary to
establish who issued the grant; a valid signature alone does not establish
trust.

## Create and verify a proof pack

Create a pack from a grant and the ledger produced by the gate:

```bash
ishastra proof \
  --grant grant.json \
  --ledger proof-ledger.jsonl \
  --gate-key gate-public.key \
  --out proof.json
```

Verify it offline. Pin the issuer and gate public keys using trusted key files:

```bash
ishastra verify proof.json \
  --issuer-key issuer-public.key \
  --gate-key gate-public.key
```

Use `ishastra proof --help` and `ishastra verify --help` for the supported
options. Verification reports individual checks and exits nonzero when the
pack is invalid.

The API also exposes `POST /api/proof/verify` for verification of a submitted
proof object. See [API authentication and routes](../api/authentication.md)
for API access details.

## Limits

A proof pack demonstrates the integrity and scope consistency of the grant and
receipts it contains. It does not prove that every action by an external agent
was observed, prevent an agent from bypassing the gate, validate the assessment
coverage, or certify compliance with a regulation or standard.

Proof packs and signed evidence ZIP bundles are different formats. Use
`ishastra verify` for proof JSON. Use
`ishastra bundle --verify evidence.zip --jwks keys.json` for an evidence
bundle.
