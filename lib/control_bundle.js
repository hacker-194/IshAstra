// Signed evidence bundles for regulatory controls.
//
// A bundle captures the control evaluations for a tenant at a point in time,
// hashes them canonically, and signs the result with HMAC-SHA256. Anyone holding
// the bundle plus the control registry can re-derive the digest and verify the
// signature without access to IshAstra's internal systems (the Auditor Portal
// relies on this).
//
// V1 (ISHASTRA-CONTROL-BUNDLE-V1) carries no jurisdiction metadata. V2
// (ISHASTRA-CONTROL-BUNDLE-V2) adds compliance_pack_id, jurisdiction, regulator,
// and framework. Both verify with the same secret, so a V2 bundle stays readable
// by older tooling and a V1 bundle is still accepted.
//
// Pure Node.js ES module (node:crypto only).

import crypto from 'node:crypto';
import { canonicalJson, safeEqual } from './audit_chain.js';
import { CONTROL_REGISTRY_VERSION, hashControlDefinition } from './regulatory_controls.js';

const BUNDLE_SIGNING_SECRET = (process.env.ISHASTRA_BUNDLE_SECRET || '').trim()
  || crypto.randomBytes(32).toString('hex');

const BUNDLE_FORMAT = 'ISHASTRA-CONTROL-BUNDLE-V1';
const BUNDLE_FORMAT_V2 = 'ISHASTRA-CONTROL-BUNDLE-V2';
const SUPPORTED_FORMATS = new Set([BUNDLE_FORMAT, BUNDLE_FORMAT_V2]);

function signBundle(payload, format = BUNDLE_FORMAT) {
  const encoded = Buffer.from(canonicalJson(payload), 'utf-8').toString('base64url');
  const sig = crypto.createHmac('sha256', BUNDLE_SIGNING_SECRET).update(`${format}.${encoded}`).digest('base64url');
  return `${format}.${encoded}.${sig}`;
}

export function verifyBundle(token) {
  const raw = String(token || '').trim();
  const parts = raw.split('.');
  if (parts.length !== 3 || !SUPPORTED_FORMATS.has(parts[0])) {
    return {
      valid: false,
      reason: `Invalid format (expected one of ${[...SUPPORTED_FORMATS].join(', ')}.<payload>.<sig>)`,
    };
  }
  const [format, encoded, providedSig] = parts;
  const expectedSig = crypto.createHmac('sha256', BUNDLE_SIGNING_SECRET).update(`${format}.${encoded}`).digest('base64url');
  if (!safeEqual(providedSig, expectedSig)) {
    return { valid: false, reason: 'The signature does not match: the bundle was changed or signed with another key' };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8'));
  } catch {
    return { valid: false, reason: 'Corrupted bundle payload' };
  }
  if (payload && typeof payload === 'object' && payload.digest && payload.digest !== bundleDigest(payload)) {
    return { valid: false, reason: 'The digest does not match: the content was changed after signing' };
  }
  return {
    valid: true,
    reason: 'Bundle signature verified',
    bundle_format: format,
    payload,
  };
}

/**
 * Checks an exported evidence bundle (POST /api/evidence/generate). Only what the signed manifest covers counts:
 * an extra member, another workspace or a signature made for another kind of record is a problem.
 */
export function checkEvidenceBundle({ manifest, members, signature, tenant_id: tenantId }, sign) {
  const signatureValid = safeEqual(String(signature), sign(manifest));
  const digests = manifest.member_digests || {};
  const problems = [];
  if (!manifest.bundle_id || !Object.keys(digests).length) problems.push('This is not an evidence bundle');
  for (const name of new Set([...Object.keys(digests), ...Object.keys(members)])) {
    if (!Object.hasOwn(digests, name)) problems.push(`Member without a digest: ${name}`);
    else if (!Object.hasOwn(members, name)) problems.push(`Missing member: ${name}`);
    else if (typeof members[name] !== 'string'
      || !safeEqual(crypto.createHash('sha256').update(members[name]).digest('hex'), String(digests[name]))) {
      problems.push(`Digest mismatch for ${name}`);
    }
  }
  // Bundles of earlier versions do not name the workspace in the manifest
  if (manifest.tenant_id !== undefined && tenantId !== manifest.tenant_id) problems.push('The workspace does not match the manifest');
  return { signatureValid, problems };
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
 *
 * compliancePackId / jurisdiction / regulator / framework add V2 metadata. Omit
 * them to keep the old V1 shape (and the old token prefix).
 */
export function buildControlBundle({
  tenantId,
  controlResults = [],
  actor = null,
  issuedAt = new Date().toISOString(),
  compliancePackId = null,
  jurisdiction = null,
  regulator = null,
  framework = null,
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
  const hasPackMetadata = Boolean(compliancePackId || jurisdiction || regulator || framework);
  const format = hasPackMetadata ? BUNDLE_FORMAT_V2 : BUNDLE_FORMAT;
  const payload = {
    bundle_format: format,
    registry_version: CONTROL_REGISTRY_VERSION,
    tenant_id: tenantId,
    issued_at: issuedAt,
    actor: actor || null,
    compliance_pack_id: compliancePackId || null,
    jurisdiction: jurisdiction || null,
    regulator: regulator || null,
    framework: framework || null,
    control_count: normalized.length,
    attested_count: attested,
    unproven_count: normalized.length - attested,
    controls: normalized,
  };
  const digest = bundleDigest(payload);
  const signedPayload = { ...payload, digest };
  const token = signBundle(signedPayload, format);
  return {
    bundle_id: `bnd_${crypto.createHash('sha256').update(canonicalJson(signedPayload)).digest('hex').slice(0, 16)}`,
    digest,
    token,
    payload: signedPayload,
  };
}
