// Signed, hash-chained evidence bundles for regulatory controls.
//
// A bundle captures the control evaluations for a tenant at a point in time,
// hashes them canonically, and signs the result with HMAC-SHA256. Anyone holding
// the bundle plus the control registry can re-derive the digest and verify the
// signature without access to IshAstra's internal systems (the Auditor Portal
// relies on this).
//
// Pure Node.js ES module (node:crypto only).

import crypto from 'node:crypto';
import { canonicalJson, safeEqual } from './audit_chain.js';
import { CONTROL_REGISTRY_VERSION, hashControlDefinition } from './regulatory_controls.js';

const BUNDLE_SIGNING_SECRET = (process.env.ISHASTRA_BUNDLE_SECRET || '').trim()
  || crypto.randomBytes(32).toString('hex');

const BUNDLE_FORMAT = 'ISHASTRA-CONTROL-BUNDLE-V1';

function signBundle(payload) {
  const encoded = Buffer.from(canonicalJson(payload), 'utf-8').toString('base64url');
  const sig = crypto.createHmac('sha256', BUNDLE_SIGNING_SECRET).update(`${BUNDLE_FORMAT}.${encoded}`).digest('base64url');
  return `${BUNDLE_FORMAT}.${encoded}.${sig}`;
}

export function verifyBundle(token) {
  const raw = String(token || '').trim();
  const parts = raw.split('.');
  if (parts.length !== 3 || parts[0] !== BUNDLE_FORMAT) {
    return { valid: false, reason: `Invalid format (expected ${BUNDLE_FORMAT}.<payload>.<sig>)` };
  }
  const [, encoded, providedSig] = parts;
  const expectedSig = crypto.createHmac('sha256', BUNDLE_SIGNING_SECRET).update(`${BUNDLE_FORMAT}.${encoded}`).digest('base64url');
  if (!safeEqual(providedSig, expectedSig)) {
    return { valid: false, reason: 'Signature mismatch — bundle tampered or signed with another key' };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8'));
  } catch {
    return { valid: false, reason: 'Corrupted bundle payload' };
  }
  return { valid: true, reason: 'Bundle signature verified', payload };
}

/**
 * Compute the canonical digest of a bundle payload (without its signature).
 * This is what an auditor re-computes to confirm integrity.
 */
export function bundleDigest(payload) {
  // The signed payload carries its own `digest` field. The bundle digest is
  // defined over the payload WITHOUT that field, so a verifier can recompute it.
  const { digest: _digest, ...withoutDigest } = payload || {};
  return crypto.createHash('sha256').update(canonicalJson(withoutDigest)).digest('hex');
}

/**
 * Build and sign a control evidence bundle.
 *
 * controls: array of { control, result, evidence } where `result` comes from
 * evaluateControl and `evidence` is the list of evidence items that satisfied it.
 */
export function buildControlBundle({
  tenantId,
  controlResults = [],
  actor = null,
  issuedAt = new Date().toISOString(),
} = {}) {
  const normalized = controlResults.map((r) => {
    const control = r.control || r;
    const result = r.result || r;
    return {
      control_id: control.id,
      clause: control.clause,
      status: result.status,
      digest: result.digest,
      digest_input: result.digest_input || null,
      satisfied_by: result.satisfied_by,
      control_hash: hashControlDefinition(control),
      evidence: (r.evidence || []).map((e) => (e && e.type ? { type: e.type, source: e.source || null } : { type: String(e) })),
    };
  });

  const attested = normalized.filter((c) => c.status === 'Attested').length;
  const payload = {
    bundle_format: BUNDLE_FORMAT,
    registry_version: CONTROL_REGISTRY_VERSION,
    tenant_id: tenantId,
    issued_at: issuedAt,
    issued_bs: new Date(issuedAt).toISOString(),
    actor: actor || null,
    control_count: normalized.length,
    attested_count: attested,
    unproven_count: normalized.length - attested,
    controls: normalized,
  };
  const digest = bundleDigest(payload);
  const signedPayload = { ...payload, digest };
  const token = signBundle(signedPayload);
  return {
    bundle_id: `bnd_${crypto.createHash('sha256').update(canonicalJson(signedPayload)).digest('hex').slice(0, 16)}`,
    digest,
    token,
    payload: signedPayload,
  };
}
