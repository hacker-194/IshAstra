# Threat model

What IshAstra protects, from whom, and where the trust boundaries sit. This
describes the shipped code, not an aspiration.

## Assets

| Asset | Why it matters |
|---|---|
| The scope document | It is the authority to touch a target. Forging it authorizes an attack. |
| Capability tokens | A token is permission for one worker to reach one host for one job. |
| Engagement data (findings, evidence) | Contains client-confidential vulnerability detail. |
| The audit chain | The record that proves what was authorized and what ran. |
| Credentials for authenticated scanning | Often the most sensitive secret in the system. |

## Trust boundaries

1. **Operator → control plane.** The API and CLI are the only way to create a
   job. They require an API key and, for high-risk techniques, an explicit
   opt-in in the rules of engagement.
2. **Control plane → scope gate.** Every assessment target request from a
   built-in adapter is checked against the signed scope. A denied request is a
   recorded outcome, not an error to retry. Platform outbound paths (webhook
   delivery, ownership verification, OIDC/SAML flows) and enabled plugins are
   not all routed through the Scope Gate.
3. **Worker → target.** External adapters require a configured gateway URL.
   PostgreSQL queue consumers issue short-lived, job-bound capability tokens;
   valid job state and pinned destinations are rechecked by the gateway.

## Threats and mitigations

| Threat | Mitigation in the code |
|---|---|
| Testing a host outside the engagement | Signed scope documents (`core/scope_signing.py`), DNS-rebinding-aware destination checks, and a gateway that refuses anything not in scope. |
| Replaying a token against another target | The gateway validates Ed25519 tokens bound to job, audience, version, host and pinned IPs; short TTL; revocation by job, engagement or tenant. |
| Exfiltrating data over the scan channel | Scope checks and firewall rules are available; the Compose deployment routes production scans through the capability-enforced gateway. |
| Attacker-controlled content in reports (XSS) | All finding text is HTML-escaped in reports; evidence is redacted of secrets at storage time. |
| Tampering with the run record | Hash-chained audit log with an HMAC key; evidence bundles are signed and verifiable offline with `ishastra evidence-verify`. |
| Forged release artifacts | Pinned actions, checksums, keyless cosign signatures, SLSA provenance, signed container images, SPDX SBOM. |
| Credential leakage into logs | `core/redaction.py` scrubs URLs, headers and cookie values before persistence. |

## Evidence signing, key custody and rotation

See [Scope and evidence key management](key-management.md) for the dedicated
signing, custody, rotation and third-party verification guide.

The scope document is signed by the authorizer named in `authorized_by` (an
Ed25519 key whose public half is in the configured JWKS of `ISHASTRA_SCOPE_JWKS`).
A break-glass scope needs two different approver keys from that JWKS.
Evidence bundles use the same key type; the signer is the operator who runs
`ishastra bundle` and controls `--key` and `--kid`.

- Keep scope-signing keys in a secret manager or an owner-only file, never in
the repository.
- Rotate by adding a new key id to the JWKS first, issuing new scopes and
  bundles under the new `kid`, then removing the old public key after its
  maximum document age. Old bundles fail verification after the old key is
  removed, so archive the verification key set with the evidence.
- A third-party verifier needs the bundle zip and the JWKS containing the
  signing public key. `ishastra bundle --verify evidence.zip --jwks jwks.json`
  works without a network or database; `scripts/verify_evidence_standalone.py`
  does the same checks with only the Python standard library and no IshAstra
  install. Verification checks the manifest signature, member SHA-256 hashes
  and member order, and rejects edited, added, removed or reordered members
  and a swapped signature. The standalone script's scope check is offline
  host/port matching; it does not resolve DNS or prove scanner behaviour.
- Creating a bundle with `ishastra bundle` embeds `job.json` with the recorded
  tool executions (tool, redacted arguments, target, timestamps, exit status),
  gate decisions and limit events, plus the filtered audit chain.

## Plugins

Entry-point plugins (`ishastra.adapters`) and out-of-process plugins are
disabled by default. Both load only when `ISHASTRA_ALLOW_PLUGINS=1` is set.
When enabled they run with the worker's privileges and are outside the Scope
Gate's enforcement: a plugin can open its own sockets. Only enable plugins
from packages you trust; use Kubernetes Jobs and a verified NetworkPolicy when
you need a network boundary around them.

## What a signed scope does and does not prove

A signed scope proves three things for flows that use the gate: the named
authorizer signed the document, the gate will refuse assessment target hosts
and addresses outside the document, and gate decisions observed during a job
are recorded in job evidence and audit-chain entries (or signed proof receipts
when IshAstra Proof is active). It does **not** prove:

- **Target ownership.** The signature proves what the operator declared, not
  whether the operator owns or is authorized to test the target. A self-signed
  scope for `example.com` is not permission from `example.com`.
- **Stable DNS after resolution.** The gate pins one destination per request.
  A record that changes later affects only new requests, which are checked
  again; it does not make an old connection safe.
- **Code correctness.** TLA+ checks a model of the address-policy design, not
  the implementation, the gateway, or the adapters. The code is checked
  against the model by the tests listed in
  [docs/tla/invariant-test-map.md](../tla/invariant-test-map.md); both the
  model check and those tests must pass.
- **Legal or contractual authorization.** It is technical evidence. It is not
  a contract, a scope-of-work approval, or a compliance certificate.

For a hosted service, non-local targets require ownership verification before
`POST /api/assess` or `POST /api/probe` accepts them. A tenant creates a
challenge with `POST /api/ownership/challenges`, publishes it as a DNS TXT
record at `_ishastra-challenge.<host>` or an HTTPS file at
`/.well-known/ishastra-verification.txt`, then confirms it with
`POST /api/ownership/verify`. The verification helper is implemented in
`src/ishastra/core/ownership.py` and is also exposed as
`ishastra verify-ownership`.

The default `ISHASTRA_REQUIRE_TARGET_OWNERSHIP=managed` enforces this check in
managed/tenant authorization mode. Set it to `all` to enforce in global mode
too, or `off` to disable it for a single-organization deployment that relies
only on the signed scope. Local hosts bypass the check. Plain IP address
targets cannot be verified and are refused while enforcement is active.
Verified hosts stay stored per tenant until a new challenge replaces them;
there is no automatic re-check or expiry.

## Residual risks

- Authorized-but-malicious operators can still act within their scope; the
  audit chain makes that attributable, not impossible.
- Scanner false negatives/positives are inherited from the underlying tools.
- A compromised host running a worker can read that worker's token for the
  token's lifetime (bounded by TTL and revocation).
- Enabled plugins run in-process with worker privileges and can bypass the
  Scope Gate; only enable trusted plugin packages.
- Ownership verification is a platform outbound path outside the engagement
  Scope Gate. HTTP challenges reject private/special-use resolutions and are
  pinned to the resolved public IP with Host/SNI preserved; DNS TXT challenges
  use the fixed Cloudflare DoH endpoint. Both still require outbound network
  access from the API process.
- Webhook delivery and OIDC/SAML authentication make platform outbound calls
  outside the Scope Gate. Webhooks are restricted to public HTTPS destinations
  with a pinned public IP, but they are not engagement-scope controlled.
- TLA+ checks bounded models of the address policy and worker lease/capability/
  gateway design; it does not verify the Python implementation, adapters,
  redirects or operational deployment.
