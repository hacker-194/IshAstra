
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

const MAX_BUNDLE_MEMBERS = 100;

export function checkEvidenceBundle({ manifest, members, signature, tenant_id: tenantId }, sign) {
  const signatureValid = safeEqual(String(signature), sign(manifest));
  const digests = manifest.member_digests || {};
  const problems = [];
  const isNamed = [digests, members].every((part) => part && typeof part === 'object' && !Array.isArray(part));
  const names = new Set(isNamed ? [...Object.keys(digests), ...Object.keys(members)] : []);
  if (!names.size || names.size > MAX_BUNDLE_MEMBERS) return { signatureValid, problems: ['This is not an evidence bundle'] };
  if (!manifest.bundle_id || !Object.keys(digests).length) problems.push('This is not an evidence bundle');
  for (const name of names) {
    if (!Object.hasOwn(digests, name)) problems.push(`Member without a digest: ${name}`);
    else if (!Object.hasOwn(members, name)) problems.push(`Missing member: ${name}`);
    else if (typeof members[name] !== 'string'
      || !safeEqual(crypto.createHash('sha256').update(members[name]).digest('hex'), String(digests[name]))) {
      problems.push(`Digest mismatch for ${name}`);
    }
  }
  if (manifest.tenant_id !== undefined && tenantId !== manifest.tenant_id) problems.push('The workspace does not match the manifest');
  return { signatureValid, problems };
}

export function bundleDigest(payload) {
  const { digest: _digest, ...withoutDigest } = payload || {};
  return crypto.createHash('sha256').update(canonicalJson(withoutDigest)).digest('hex');
}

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
