// IshAstra Trust Passport, 6-Hour Emergency Roll-Call & Safe-Harbor Testing Permit engine.
// Pure Node.js ES module using node:crypto — zero external dependencies.
import crypto from 'node:crypto';
import { formatBikramSambat } from './compliance.js';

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

export const ROLLCALL_STATUSES = new Set([
  'pending',
  'unaffected',
  'patched',
  'isolated_mitigated',
  'exposed_action_required',
]);

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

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

/**
 * Computes a transparent Due-Care Trust Score (0–100) from verifiable controls.
 * Designed so CISOs, banks, brokers, and insurers can inspect every point.
 */
export function computeTrustScore(signals = {}) {
  const breakdown = [
    { key: 'scope_authorized', label: 'Written Scope / Safe-Harbor Permit', points: signals.scope_authorized ? 15 : 0, max: 15, met: Boolean(signals.scope_authorized) },
    { key: 'recent_assessment', label: 'Recent Security / Surface Check (≤90d)', points: signals.recent_assessment ? 20 : 0, max: 20, met: Boolean(signals.recent_assessment) },
    { key: 'backup_dr_tested', label: 'Backup & DR Recovery Tested (Outage Resilience)', points: signals.backup_dr_tested ? 20 : 0, max: 20, met: Boolean(signals.backup_dr_tested) },
    { key: 'patch_sla_ready', label: 'Critical CVE Patch SLA (≤24h / CERT-In 6h Ready)', points: signals.patch_sla_ready ? 15 : 0, max: 15, met: Boolean(signals.patch_sla_ready) },
    { key: 'mfa_enabled', label: 'Admin MFA Enforced (TOTP / Hardware Key)', points: signals.mfa_enabled ? 15 : 0, max: 15, met: Boolean(signals.mfa_enabled) },
    { key: 'independent_review', label: 'Independent Human Review / Auditor Sign-off', points: signals.independent_review ? 15 : 0, max: 15, met: Boolean(signals.independent_review) },
  ];
  const score = breakdown.reduce((sum, b) => sum + b.points, 0);
  let tier = 'Action Required';
  if (score >= 90) tier = 'Platinum Verified';
  else if (score >= 70) tier = 'Verified';
  else if (score >= 45) tier = 'Provisional';
  return { score, tier, breakdown };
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
  isSample = false,
  ownerNote = '',
}) {
  const passportId = id || `pst_${crypto.randomBytes(5).toString('hex')}`;
  const issuedAt = Math.floor(Date.now() / 1000);
  const expiresAt = issuedAt + Math.max(7, Math.min(365, Number(validDays) || 90)) * 86400;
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
    attestation_basis: 'self_reported_controls',
    sample_record: Boolean(isSample),
  };
  const token = signToken('PASSPORT', publicPayload);
  return {
    id: passportId,
    ...publicPayload,
    signals: {
      scope_authorized: Boolean(signals.scope_authorized),
      recent_assessment: Boolean(signals.recent_assessment),
      backup_dr_tested: Boolean(signals.backup_dr_tested),
      patch_sla_ready: Boolean(signals.patch_sla_ready),
      mfa_enabled: Boolean(signals.mfa_enabled),
      independent_review: Boolean(signals.independent_review),
    },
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
    tier: passport.tier,
    breakdown: passport.breakdown.map(({ label, met, points, max }) => ({ label, met, points, max })),
    issued_at: passport.issued_at,
    expires_at: passport.expires_at,
    issued_bs: passport.issued_bs,
    issued_bs_ne: passport.issued_bs_ne,
    expires_bs: passport.expires_bs,
    attestation_basis: passport.attestation_basis || 'self_reported_controls',
    sample_record: passport.sample_record,
    last_probe_summary: passport.last_probe
      ? {
          checked_at: passport.last_probe.checked_at,
          mode: passport.last_probe.mode,
          https_ok: passport.last_probe.https_ok,
          headers_score: passport.last_probe.headers_score,
        }
      : null,
    token: passport.token,
    disclaimer: 'Verifies signed attestation state and recorded controls at issuance time; does not guarantee absence of undiscovered vulnerabilities or regulatory endorsement.',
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
  rulesOfEngagement = 'Non-destructive testing only. No denial-of-service, no data exfiltration, stop immediately on sensitive PII.',
  emergencyContact,
}) {
  const permitId = `prm_${crypto.randomBytes(5).toString('hex')}`;
  const issuedAt = Math.floor(Date.now() / 1000);
  const clampedHours = Math.max(1, Math.min(24 * 365, Number(validHours) || 72));
  const validUntil = issuedAt + clampedHours * 3600;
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
      reason: 'REVOKED: This Safe-Harbor Permit was killed/revoked by the issuing organization.',
      payload: res.payload,
    };
  }
  return res;
}

export function signRollcallResponse({ rollcallId, passportId, orgName, status, proofRef, note }) {
  const respondedAt = Math.floor(Date.now() / 1000);
  const payload = {
    rollcall_id: rollcallId,
    passport_id: passportId,
    org_name: orgName,
    status,
    proof_ref: String(proofRef || '').trim(),
    note: String(note || '').trim(),
    responded_at: respondedAt,
    responded_bs: formatBikramSambat(new Date(respondedAt * 1000), 'en'),
  };
  const attestation_token = signToken('ATTEST', payload);
  return { ...payload, attestation_token };
}

export function seedSampleEcosystem() {
  const samplePassports = [
    issuePassport({
      id: 'pst_sample_dc',
      orgName: 'Sample Local Data Center / Host',
      domain: 'dc-status.example.com.np',
      category: 'Hosting / Data Center',
      country: 'Nepal',
      residencyRegion: 'nepal-onprem',
      frameworks: ['nta-2077', 'ncsp-2023'],
      signals: {
        scope_authorized: true,
        recent_assessment: true,
        backup_dr_tested: false,
        patch_sla_ready: true,
        mfa_enabled: true,
        independent_review: false,
      },
      validDays: 90,
      isSample: true,
      ownerNote: 'Demo record illustrating shared-hosting DR/backup resilience tracking.',
    }),
    issuePassport({
      id: 'pst_sample_psp',
      orgName: 'Sample Payment Switch / PSP',
      domain: 'pay.example.com.np',
      category: 'Payment Gateway / PSP',
      country: 'Nepal',
      residencyRegion: 'nepal-onprem',
      frameworks: ['nrb-crg-2023', 'pci-dss-4'],
      signals: {
        scope_authorized: true,
        recent_assessment: true,
        backup_dr_tested: true,
        patch_sla_ready: true,
        mfa_enabled: true,
        independent_review: true,
      },
      validDays: 120,
      isSample: true,
      ownerNote: 'Demo record illustrating Platinum Verified payment partner.',
    }),
    issuePassport({
      id: 'pst_sample_sms',
      orgName: 'Sample SMS & OTP Gateway',
      domain: 'otp.example.com.np',
      category: 'SMS / OTP Gateway',
      country: 'Nepal',
      residencyRegion: 'nepal-onprem',
      frameworks: ['nta-2077', 'nrb-crg-2023'],
      signals: {
        scope_authorized: true,
        recent_assessment: false,
        backup_dr_tested: false,
        patch_sla_ready: false,
        mfa_enabled: true,
        independent_review: false,
      },
      validDays: 30,
      isSample: true,
      ownerNote: 'Demo record illustrating a critical sub-vendor missing patch & DR proof.',
    }),
    issuePassport({
      id: 'pst_sample_erp',
      orgName: 'Sample Core Banking / ERP Vendor',
      domain: 'erp.example.com.np',
      category: 'Core Banking / ERP',
      country: 'India',
      residencyRegion: 'india-mumbai',
      frameworks: ['india-rbi-certin-sebi', 'nrb-crg-2023'],
      signals: {
        scope_authorized: true,
        recent_assessment: true,
        backup_dr_tested: true,
        patch_sla_ready: true,
        mfa_enabled: true,
        independent_review: false,
      },
      validDays: 90,
      isSample: true,
      ownerNote: 'Demo cross-border vendor illustrating India–Nepal dual framework readiness.',
    }),
  ];

  const createdAt = Math.floor(Date.now() / 1000) - 3600;
  const rollcallId = 'rc_sample_php2shell';
  const sampleRollcall = {
    id: rollcallId,
    title: 'Critical Web-Layer CVE Emergency Roll-Call (Sample)',
    advisory_ref: 'CVE-2026-109618 / PHP2Shell Simulation',
    severity: 'critical',
    sla_hours: 6,
    description: 'Confirm whether internet-facing portals run affected PHP runtimes and attach signed patch/isolation proof within 6 hours (no internal configs exposed).',
    created_at: createdAt,
    deadline_at: createdAt + 6 * 3600,
    created_bs: formatBikramSambat(new Date(createdAt * 1000), 'en'),
    sample_record: true,
    responses: {
      pst_sample_psp: signRollcallResponse({
        rollcallId,
        passportId: 'pst_sample_psp',
        orgName: 'Sample Payment Switch / PSP',
        status: 'patched',
        proofRef: 'CHG-2083-1142',
        note: 'Patched runtime verified and WAF rule active.',
      }),
      pst_sample_erp: signRollcallResponse({
        rollcallId,
        passportId: 'pst_sample_erp',
        orgName: 'Sample Core Banking / ERP Vendor',
        status: 'unaffected',
        proofRef: 'INV-2083-009',
        note: 'Stack runs Go/Java services only; no PHP exposed externally.',
      }),
      pst_sample_dc: {
        rollcall_id: rollcallId,
        passport_id: 'pst_sample_dc',
        org_name: 'Sample Local Data Center / Host',
        status: 'pending',
        proof_ref: '',
        note: '',
        responded_at: null,
        attestation_token: null,
      },
      pst_sample_sms: {
        rollcall_id: rollcallId,
        passport_id: 'pst_sample_sms',
        org_name: 'Sample SMS & OTP Gateway',
        status: 'pending',
        proof_ref: '',
        note: '',
        responded_at: null,
        attestation_token: null,
      },
    },
  };

  return { samplePassports, sampleRollcall };
}
