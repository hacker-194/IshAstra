# Use case: evidence bundle signing and verification

## Goal

Create a signed, hash-pinned bundle for an assessment and verify that bundle
offline.

## Preconditions

- The assessment job and findings are stored in the IshAstra database.
- You have an Ed25519 evidence-signing private key in PEM format and its public
  key/JWKS. Keep private signing material in a secret manager or other
  restricted location; do not use `ISHASTRA_ENCRYPTION_KEY` as a signing key.

## Create and verify a bundle

```bash
ishastra bundle \
  --job JOB_ID \
  --tenant TENANT_ID \
  --scope scope.json \
  --key evidence-signing-key.pem \
  --kid evidence-key-1 \
  --out evidence.zip

ishastra bundle --verify evidence.zip --jwks evidence-signing-jwks.json
```

The bundle contains assessment evidence and a signed manifest with hashes for
its members. Verification checks the bundle and its signature; pin or otherwise
validate the expected issuer key as part of your evidence-handling process.

`ishastra verify` is for IshAstra Proof JSON packs, not evidence ZIP bundles.
Run `ishastra bundle --help` for bundle options and see the
[proof-chain documentation](../architecture/proof-chain.md) for the distinct
formats.
