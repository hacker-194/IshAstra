// IshAstra Trust Passport & Safe-Harbor Testing Permit engine.
// Pure Node.js ES module using node:crypto — zero external dependencies.
import crypto from 'node:crypto';
import { safeEqual } from './audit_chain.js';
import { formatBikramSambat } from '../public/js/bikram_sambat.js';

const PASSPORT_SIGNING_SECRET = (process.env.ISHASTRA_PASSPORT_SECRET || '').trim()
  || crypto.randomBytes(32).toString('hex');

export const VENDOR_CATEGORIES = [
  'Hosting / Data Center',
  'Payment Gateway / PSP',
  'Core Banking / ERP',
  'SMS / OTP Gateway',
  'Cloud / SaaS Vendor',
  'Security / Audit Partner',
  'IT Exporter / Agency',
];

function signToken(prefix, payload) {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf-8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', PASSPORT_SIGNING_SECRET)
    .update(`${prefix}.${encoded}`)
    .digest('base64url');
  return `${prefix}.${encoded}.${sig}`;
}

function verifyToken(expectedPrefix, token) {
  const raw = String(token || '').trim();
  const parts = raw.split('.');
  if (parts.length !== 3 || parts[0] !== expectedPrefix) {
    return { valid: false, reason: `Invalid format (expected ${expectedPrefix}.<payload>.<sig>)` };
  }
  const [, encoded, providedSig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', PASSPORT_SIGNING_SECRET)
    .update(`${expectedPrefix}.${encoded}`)
    .digest('base64url');
  if (!safeEqual(providedSig, expectedSig)) {
    return { valid: false, reason: 'Signature mismatch — token tampered or issued by another key' };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8'));
  } catch {
    return { valid: false, reason: 'Corrupted token payload' };
  }
  const now = Math.floor(Date.now() / 1000);
  if (payload.expires_at && payload.expires_at < now) {
    return { valid: false, reason: 'Token has expired', payload };
  }
  if (payload.valid_until && payload.valid_until < now) {
    return { valid: false, reason: 'Permit validity window has ended', payload };
  }
  return { valid: true, reason: 'Cryptographic signature and validity window verified', payload };
}

// What makes up the 100 points. IshAstra sees the first two itself; the organization reports the others.
const CONTROLS = [
  { key: 'scope_authorized', label: 'Written scope for security tests', max: 15, checked_by: 'IshAstra' },
  { key: 'recent_assessment', label: 'Security check in the last 90 days', max: 20, checked_by: 'IshAstra' },
  { key: 'backup_dr_tested', label: 'Backup and recovery tested', max: 20, checked_by: 'organization' },
  { key: 'patch_sla_ready', label: 'Critical patches within 24 hours', max: 15, checked_by: 'organization' },
  { key: 'mfa_enabled', label: 'Second factor for administrators', max: 15, checked_by: 'organization' },
  { key: 'independent_review', label: 'Review by an independent person', max: 15, checked_by: 'organization' },
];

function computeTrustScore(signals = {}) {
  const breakdown = CONTROLS.map((control) => ({ ...control, met: Boolean(signals[control.key]), points: signals[control.key] ? control.max : 0 }));
  const score = breakdown.reduce((sum, b) => sum + b.points, 0);
  return { score, tier: passportTier(score), breakdown };
}

/** How complete the controls are. Passports issued before have other names in their signed token. */
export function passportTier(score) {
  if (score >= 90) return 'Complete';
  if (score >= 70) return 'Mostly complete';
  if (score >= 45) return 'Partial';
  return 'Action required';
}

export function issuePassport({
  id,
  orgName,
  domain,
  category,
  country = 'Nepal',
  residencyRegion = 'nepal-onprem',
  frameworks = ['nta-2077', 'nrb-crg-2023'],
  signals = {},
  lastProbe = null,
  validDays = 90,
  expiresAt: fixedExpiry = null,
  ownerNote = '',
}) {
  const passportId = id || `pst_${crypto.randomBytes(5).toString('hex')}`;
  const issuedAt = Math.floor(Date.now() / 1000);
  const expiresAt = fixedExpiry ?? issuedAt + Math.max(7, Math.min(365, Number(validDays) || 90)) * 86400;
  const scoring = computeTrustScore(signals);
  const publicPayload = {
    passport_id: passportId,
    org_name: String(orgName || '').trim(),
    domain: String(domain || '').trim().toLowerCase(),
    category: VENDOR_CATEGORIES.includes(category) ? category : 'Cloud / SaaS Vendor',
    country: String(country || 'Nepal').trim(),
    residency_region: String(residencyRegion || 'nepal-onprem').trim(),
    frameworks: Array.isArray(frameworks) ? frameworks.slice(0, 6) : ['nta-2077'],
    score: scoring.score,
    tier: scoring.tier,
    controls_met: scoring.breakdown.filter((b) => b.met).length,
    controls_total: scoring.breakdown.length,
    issued_at: issuedAt,
    expires_at: expiresAt,
    issued_bs: formatBikramSambat(new Date(issuedAt * 1000), 'en'),
    issued_bs_ne: formatBikramSambat(new Date(issuedAt * 1000), 'ne'),
    expires_bs: formatBikramSambat(new Date(expiresAt * 1000), 'en'),
    mode: process.env.ISHASTRA_PASSPORT_SECRET ? 'configured_key' : 'ephemeral_runtime_key',
    attestation_basis: 'observed_and_self_reported_controls',
  };
  const token = signToken('PASSPORT', publicPayload);
  return {
    id: passportId,
    ...publicPayload,
    signals: Object.fromEntries(scoring.breakdown.map(({ key, met }) => [key, met])),
    breakdown: scoring.breakdown,
    last_probe: lastProbe,
    owner_note: String(ownerNote || '').trim(),
    token,
    share_url: `/api/public/passport/${passportId}`,
  };
}

export function verifyPassportToken(token) {
  return verifyToken('PASSPORT', token);
}

export function toPublicPassportView(passport) {
  return {
    passport_id: passport.id,
    org_name: passport.org_name,
    domain: passport.domain,
    category: passport.category,
    country: passport.country,
    residency_region: passport.residency_region,
    frameworks: passport.frameworks,
    score: passport.score,
    tier: passportTier(passport.score),
    breakdown: passport.breakdown.map(({ label, met, points, max, checked_by: checkedBy = 'organization' }) => ({ label, met, points, max, checked_by: checkedBy })),
    issued_at: passport.issued_at,
    expires_at: passport.expires_at,
    issued_bs: passport.issued_bs,
    issued_bs_ne: passport.issued_bs_ne,
    expires_bs: passport.expires_bs,
    attestation_basis: passport.attestation_basis || 'self_reported_controls',
    last_probe_summary: passport.last_probe
      ? {
          checked_at: passport.last_probe.checked_at,
          mode: passport.last_probe.mode,
          https_ok: passport.last_probe.https_ok,
          headers_score: passport.last_probe.headers_score,
        }
      : null,
    token: passport.token,
    disclaimer: 'IshAstra saw the controls marked as checked when it issued this record; the organization reported the others itself. The signature shows that the record was not changed, not that the reported statements are correct. It is not a certification or a regulatory endorsement.',
  };
}

/**
 * Issues a cryptographically signed Safe-Harbor Digital Testing Permit
 * proving exact hosts, tester identity, legal basis, and time window.
 */
export function issueTestingPermit({
  program,
  issuedBy,
  testerName,
  testerOrg,
  hosts = [],
  validHours = 72,
  notAfter = Infinity,
  rulesOfEngagement = 'Non-destructive testing only. No denial-of-service, no data exfiltration, stop immediately on sensitive PII.',
  emergencyContact,
}) {
  const permitId = `prm_${crypto.randomBytes(5).toString('hex')}`;
  const issuedAt = Math.floor(Date.now() / 1000);
  const clampedHours = Math.max(1, Math.min(24 * 365, Number(validHours) || 72));
  const validUntil = Math.min(issuedAt + clampedHours * 3600, notAfter);
  const payload = {
    permit_id: permitId,
    program: String(program || 'Authorized Security Assessment').trim(),
    issued_by: String(issuedBy || 'CISO Office').trim(),
    tester_name: String(testerName || '').trim(),
    tester_org: String(testerOrg || 'Independent Researcher').trim(),
    hosts: Array.isArray(hosts) ? hosts.map((h) => String(h).trim().toLowerCase()).filter(Boolean) : [],
    valid_from: issuedAt,
    valid_until: validUntil,
    valid_from_bs: formatBikramSambat(new Date(issuedAt * 1000), 'en'),
    valid_until_bs: formatBikramSambat(new Date(validUntil * 1000), 'en'),
    rules_of_engagement: String(rulesOfEngagement || '').trim(),
    emergency_contact: String(emergencyContact || '').trim(),
    status: 'active',
  };
  const token = signToken('PERMIT', payload);
  return {
    id: permitId,
    ...payload,
    token,
    revoked_at: null,
  };
}

export function verifyPermitToken(token, revokedSet = new Set()) {
  const res = verifyToken('PERMIT', token);
  if (res.valid && res.payload?.permit_id && revokedSet.has(res.payload.permit_id)) {
    return {
      valid: false,
      reason: 'REVOKED: This permit was revoked by the organization that issued it.',
      payload: res.payload,
    };
  }
  return res;
}
