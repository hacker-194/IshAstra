# Break-glass dual approval

> **Note:** IshAstra does not implement MFA or user approval UI. Enforce MFA at
> your identity provider and keep the two approver private keys with different
> people.

Break-glass creates a short-lived, narrowly scoped authorization document signed
by two different Ed25519 keys. The CLI is the approval workflow. No server
endpoint can widen scope at request time.

## How it works

1. An operator prepares a base scope or supplies hosts, networks, and ports.
2. Two approvers sign the same document with different keys listed in a JWKS.
3. The CLI checks both signatures, writes an audit entry, and adds break-glass
   metadata plus a hard expiry of at most 4 hours.
4. You pass the signed file to an assessment with `--scope`.
5. The scope expires at `expires_at`. To revoke early, stop passing it as
   `--scope` and remove it from any host that serves it.

The document carries these metadata fields:

- `break_glass`: `"true"`
- `break_glass_reason`
- `break_glass_tenant`
- `break_glass_approvers`: comma-separated key IDs
- `break_glass_issued_at`
- `break_glass_expires_at`

## Create a break-glass scope

Generate one key per approver and combine the public JWKs:

```bash
ishastra scope-keygen --kid approver-1 --key approver-1.pem --jwks approvers-jwks.json
# Run scope-keygen with a different key path for approver-2, then merge the
# public keys into approvers-jwks.json. Keep each private key with its owner.
```

Create the emergency scope:

```bash
ishastra scope-breakglass \
  --tenant default \
  --hosts 'app.example.com,*.internal.example.com' \
  --exclude 'admin.example.com' \
  --networks '203.0.113.0/24' \
  --ports 443 \
  --duration 2h \
  --approver1-key approver-1.pem --approver1-kid approver-1 \
  --approver2-key approver-2.pem --approver2-kid approver-2 \
  --jwks approvers-jwks.json \
  --reason "Incident response: verify the exposed endpoint" \
  --output scope-breakglass.json
```

`--scope` is optional and defaults to `scope.json`. The CLI reads `program`,
`authorized_by`, and `authorization_ref` from it when present, or uses
`--program`, `--authorized-by`, and `--ref`. The new document only includes the
hosts, networks, and ports you give to this command; it does not copy the base
scope's allowlists.

The command refuses to write a file when:

- duration exceeds 4 hours,
- the two key IDs are the same,
- a key ID is missing from the JWKS,
- a signature fails verification.

Use the result with an assessment:

```bash
ishastra assess run \
  --target https://app.example.com/ \
  --scope scope-breakglass.json \
  --profile web \
  --output result.sarif
```

To make a server accept the document, publish both approver public keys in its
`ISHASTRA_SCOPE_JWKS` file and point `ISHASTRA_SCOPE_FILE` at the signed file,
or load it in code. Keep `ISHASTRA_SCOPE_MAX_AGE_SECONDS` at or above the
validity window.

## Verification and revocation in code

`src/ishastra/core/scope_breakglass.py` provides:

```python
from ishastra.core.scope_breakglass import (
    verify_break_glass_scope,
    revoke_break_glass_scope,
)

valid, message, metadata = verify_break_glass_scope(document, "approvers-jwks.json")
if not valid:
    raise SystemExit(message)

revoked = revoke_break_glass_scope(
    document,
    "approvers-jwks.json",
    revoked_by="security-lead",
    reason="Incident closed",
)
```

`revoke_break_glass_scope` returns a document with `revoked: true` and
revocation metadata. It does not persist the change for you. There is no
`ishastra` CLI command for revoking a break-glass document; remove the file
from use.

## Audit and metrics

Each successful creation writes an audit entry with tenant, approver key IDs,
reason, scope hash, issue time, expiry, and duration. It also increments
`ishastra_break_glass_activations_total{tenant,result}`.

## Limits

- There is no request database, approval queue, notification service, or
  scheduled expiry worker. Expiry is enforced by `expires_at` when the scope
  loads, and the key owner controls the file.
- `verify_break_glass_scope` checks signatures and expiry. The runtime scope
  loader also verifies signatures when `ISHASTRA_SCOPE_JWKS` is configured.
- A break-glass scope is still subject to DNS, special-use address, and
  `authorized_networks` checks.

## Related

- [Scope Gate configuration](configuration.md)
- [Scope Management API](../api/scope-management.md)
- [Threat model](../security/threat-model.md)
