# Scope and evidence key management

IshAstra uses Ed25519 signatures for signed scope documents and evidence
bundles. This page states who signs, how keys are stored and rotated, and what
an independent verifier needs. It describes the shipped CLI and offline
verifier, not a hosted key service.

## Who signs

- **Scope documents** are signed by the authorizer named in `authorized_by`.
  The operator creates the Ed25519 keypair with `ishastra scope-keygen`, keeps
  the private key off the server, and publishes only the public JWKS consumed
  through `ISHASTRA_SCOPE_JWKS`. A signed scope proves what the named signer
  declared; it does not prove target ownership or legal authorization.
- **Break-glass scopes** require two distinct approver keys present in the
  configured JWKS (`ishastra scope-breakglass`). The emergency scope is capped
  at four hours and is recorded in audit data.
- **Evidence bundles** are signed by the operator running `ishastra bundle`
  with the `--key` and `--kid` they choose. The bundle signature covers the
  manifest; the manifest pins every member by SHA-256 and size. This proves
  integrity and signer identity for the exported evidence, not that the scan
  was complete or correct.
- **Audit-chain entries** use the separate HMAC key from
  `ISHASTRA_AUDIT_HMAC_KEY`; that key is a server secret and is not a public
  verification key. Do not reuse signing keys for this purpose.

## Key custody

- Never commit private keys, passphrases, or real JWKS private material to
  the repository. `ishastra scope-wizard --sign` creates a local signing key
  under `config/`; treat it as real signing material, store it securely and
  do not reuse a local development key for production engagements.
- Keep signing private keys in a secret manager or an owner-only file
  (`0600`) on the signing system. The server needs only the public JWKS and
  never needs the signing private key.
- Use separate keys per environment and, where practical, per signer. Keep
  the signing key out of worker hosts and the API process.
- Back up the public verification key set with the evidence it verifies.
  Losing a public key after deleting it makes old bundles fail verification.

## Rotation and revocation

1. Add a new public key with a new `kid` to the existing JWKS **before**
   signing new documents. `ishastra scope-key-rotate --kid <new> --key <pem>
   --jwks scope-jwks.json` creates a new owner-only private key and keeps the
   old public keys in the JWKS.
2. Sign new scope documents and evidence bundles with the new `kid`. Deploy
   the updated public JWKS to every API/worker/verifier that validates them.
3. Keep old public keys available for at least
   `ISHASTRA_SCOPE_MAX_AGE_SECONDS` (default `86400`) and for as long as
   archived bundles must remain verifiable. Remove an old public key only
   after its scopes have expired or been re-issued and old bundles have been
   archived with their verification key set.
4. To revoke a compromised key, remove it from the JWKS immediately, rotate
   to a new key, and reissue affected scopes and bundles. Existing scopes
   signed by the removed key fail verification; evidence tied to them should
   be reviewed and re-signed or preserved with an incident record. Revoked or
   expired scope documents are refused by the gate.

## What a third-party verifier needs

An offline verifier needs:

- the evidence bundle zip;
- the JWKS JSON containing the signing public key with the matching `kid`;
- optionally, the original scope document if separate scope validation is
  required.

With IshAstra installed:

```bash
ishastra bundle --verify evidence.zip --jwks jwks.json
```

Without an IshAstra install (Python standard library only):

```bash
python3 scripts/verify_evidence_standalone.py --bundle evidence.zip --jwks jwks.json
```

Verification needs no network, database, API key, or server. It checks the
manifest signature, member SHA-256 hashes and sizes, and member order, and
rejects edited, added, removed, reordered, or duplicate members and a
signature swapped from another bundle. The bundle also embeds recorded tool
executions, gate decisions, and limit events in `job.json`. The
standalone script's scope check is offline host/port matching; it does not
resolve DNS or prove scanner behavior. No verifier can prove that a signer was
authorized to test a target or that a scanner produced complete results.

See [Threat model](../security/threat-model.md) for the trust boundaries and
[Security review](../security-review.md) for the outbound-path audit.
