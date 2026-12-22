// Commercial packaging, HMAC-SHA256 offline license signing/verification,
// and Nepal/global payment order catalog for IshAstra v4.0.2.
import crypto from 'node:crypto';
import { formatNpr } from './compliance.js';

// Signing key comes from env; falls back to CSPRNG in-memory key (never hardcoded).
const LICENSE_SIGNING_SECRET = (process.env.ISHASTRA_LICENSE_SECRET || '').trim()
  || crypto.randomBytes(32).toString('hex');

export const COMMERCIAL_PLANS = [
  {
    id: 'community',
    name: 'Community Edition',
    name_ne: 'कम्युनिटी संस्करण',
    license: 'Apache-2.0',
    target_buyer: 'Developers, students, security researchers, OSS pilots',
    price_npr_annual: 0,
    price_usd_annual: 0,
    price_display_en: 'Free (Open Source)',
    price_display_ne: 'निःशुल्क (ओपन सोर्स)',
    seats: 3,
    features: [
      'Authorization Scope Gate & HMAC audit chain',
      'Quick-evidence, web & API assessment workflows',
      'SARIF & JSON evidence bundle export + offline verifier',
      'Community support',
    ],
    entitlements: {
      max_tenants: 1,
      max_targets: 10,
      asia_compliance_packs: false,
      ptaas_workflow: false,
      whitelabel_portal: false,
      mfa_enforcement: true,
      sla_support: false,
    },
  },
  {
    id: 'nepal-starter',
    name: 'Nepal Self-Hosted Starter',
    name_ne: 'नेपाल सेल्फ-होस्टेड स्टार्टर',
    license: 'Commercial',
    target_buyer: 'IT exporters, SaaS startups, small ISPs & clinics',
    price_npr_annual: 250000,
    price_npr_range: 'NPR 150,000 – 400,000 / year',
    price_usd_annual: 1900,
    price_display_en: `${formatNpr(250000, 'en')} / yr (hypothesis: 1.5L–4L)`,
    price_display_ne: `${formatNpr(250000, 'ne')} / वर्ष`,
    seats: 10,
    features: [
      'Nepal compliance packs (NTA 2077, NRB CRG 2023, NCSP 2080)',
      'Native Jira, GitHub Issues, GitLab, Slack & HMAC webhooks',
      'TOTP MFA enforcement & role-based org workspaces',
      'Bilingual EN / नेपाली UI and Bikram Sambat report formatting',
    ],
    entitlements: {
      max_tenants: 3,
      max_targets: 50,
      asia_compliance_packs: false,
      ptaas_workflow: false,
      whitelabel_portal: false,
      mfa_enforcement: true,
      sla_support: false,
    },
  },
  {
    id: 'nepal-regulated',
    name: 'Regulated Compliance Edition',
    name_ne: 'नियामकीय अनुपालन संस्करण (BFI / PSO)',
    license: 'Commercial',
    target_buyer: 'Commercial/dev banks, PSOs, PSPs, insurers, telecom/ISPs',
    price_npr_annual: 900000,
    price_npr_range: 'NPR 500,000 – 1,500,000 / year',
    price_usd_annual: 6800,
    price_display_en: `${formatNpr(900000, 'en')} / yr (hypothesis: 5L–15L)`,
    price_display_ne: `${formatNpr(900000, 'ne')} / वर्ष`,
    seats: 30,
    features: [
      'Everything in Starter plus auditor-ready signed evidence packs',
      'Human validation / PTaaS review queue & retest credits',
      'In-country / air-gapped data residency & retention policy',
      'Priority local support SLA & quarterly audit-readiness briefing',
    ],
    entitlements: {
      max_tenants: 10,
      max_targets: 250,
      asia_compliance_packs: true,
      ptaas_workflow: true,
      whitelabel_portal: false,
      mfa_enforcement: true,
      sla_support: true,
    },
  },
  {
    id: 'asia-partner',
    name: 'Asia Partner / White-Label',
    name_ne: 'एशिया साझेदार / ह्वाइट-लेबल',
    license: 'Commercial Partner',
    target_buyer: 'Licensed VAPT/MSSP/IS audit firms in Nepal, India, SG, MY, ID, PH, TH, VN',
    price_npr_annual: 1600000,
    price_usd_annual: 12000,
    price_usd_range: 'USD 5,000 – 25,000 / year',
    price_display_en: 'USD 12,000 / yr (hypothesis: $5k–$25k)',
    price_display_ne: 'USD १२,००० / वर्ष',
    seats: 100,
    features: [
      'White-label partner branding & custom report headers',
      'Multi-customer sub-organizations with seat allocation',
      'Full Asia compliance suite (MAS TRM, BNM RMiT, OJK, BSP, BOT, RBI, CERT-In, SEBI, DPDP, VN 116/2025)',
      'Partner attestation sign-off for local licensing compliance',
    ],
    entitlements: {
      max_tenants: 50,
      max_targets: 1000,
      asia_compliance_packs: true,
      ptaas_workflow: true,
      whitelabel_portal: true,
      mfa_enforcement: true,
      sla_support: true,
    },
  },
  {
    id: 'enterprise-regional',
    name: 'Enterprise / Regional',
    name_ne: 'इन्टरप्राइज / क्षेत्रीय',
    license: 'Enterprise Agreement',
    target_buyer: 'Regional banking groups, telcos & regulated conglomerates',
    price_npr_annual: 3300000,
    price_usd_annual: 25000,
    price_usd_range: 'USD 25,000+ / year',
    price_display_en: 'USD 25,000+ / yr',
    price_display_ne: 'USD २५,०००+ / वर्ष',
    seats: 500,
    features: [
      'Unlimited workspaces, custom retention & dedicated SLA',
      'Dedicated data-residency regions (Nepal, India, Singapore, air-gap)',
      'Roadmap access to third-party audit, SOC 2 Type II & ISO 27001 evidence pack',
      'Dedicated solution architect & custom framework packs',
    ],
    entitlements: {
      max_tenants: 9999,
      max_targets: 99999,
      asia_compliance_packs: true,
      ptaas_workflow: true,
      whitelabel_portal: true,
      mfa_enforcement: true,
      sla_support: true,
    },
  },
];

export const PAYMENT_METHODS = [
  { id: 'esewa', label: 'eSewa (Nepal)', currency: 'NPR', region: 'nepal' },
  { id: 'khalti', label: 'Khalti (Nepal)', currency: 'NPR', region: 'nepal' },
  { id: 'bank_transfer', label: 'Bank Transfer / ConnectIPS', currency: 'NPR', region: 'nepal' },
  { id: 'card_global', label: 'International Card / Wire (USD)', currency: 'USD', region: 'global' },
];

export function getPlanById(planId) {
  return COMMERCIAL_PLANS.find((p) => p.id === planId) || null;
}

export const TIER_TO_PLAN_ID = {
  free: 'community',
  standard: 'nepal-starter',
  pro: 'nepal-regulated',
  enterprise: 'asia-partner',
  unlimited: 'enterprise-regional',
};

export function getEntitlementsForTier(tier) {
  const plan = getPlanById(TIER_TO_PLAN_ID[String(tier || 'free').toLowerCase()] || 'community');
  return plan ? plan.entitlements : getPlanById('community').entitlements;
}

function base64UrlEncode(buf) {
  return Buffer.from(buf).toString('base64url');
}

function base64UrlDecode(str) {
  return Buffer.from(String(str || ''), 'base64url');
}

export function issueSignedLicense({ orgName, planId, validDays = 365, region = 'nepal-onprem' }) {
  const plan = getPlanById(planId);
  if (!plan) throw new Error(`Unknown plan: ${planId}`);
  const issuedAt = Math.floor(Date.now() / 1000);
  const expiresAt = issuedAt + Math.max(1, Math.min(1825, Number(validDays) || 365)) * 86400;
  const payload = {
    license_id: `lic_${crypto.randomBytes(6).toString('hex')}`,
    org_name: String(orgName || 'Licensed Organization').trim(),
    plan_id: plan.id,
    plan_name: plan.name,
    seats: plan.seats,
    region,
    entitlements: plan.entitlements,
    issued_at: issuedAt,
    expires_at: expiresAt,
    mode: process.env.ISHASTRA_LICENSE_SECRET ? 'configured_key' : 'ephemeral_runtime_key',
  };
  const encoded = base64UrlEncode(JSON.stringify(payload));
  const sig = crypto
    .createHmac('sha256', LICENSE_SIGNING_SECRET)
    .update(encoded)
    .digest('base64url');
  return {
    license_key: `ISHA.${encoded}.${sig}`,
    payload,
  };
}

export function verifySignedLicense(licenseKey) {
  const raw = String(licenseKey || '').trim();
  const parts = raw.split('.');
  if (parts.length !== 3 || parts[0] !== 'ISHA') {
    return { valid: false, reason: 'Invalid license key format (expected ISHA.<payload>.<sig>)' };
  }
  const [, encoded, providedSig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', LICENSE_SIGNING_SECRET)
    .update(encoded)
    .digest('base64url');

  const a = Buffer.from(providedSig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: 'Signature mismatch — license key tampered or signed by another authority' };
  }
  let payload;
  try {
    payload = JSON.parse(base64UrlDecode(encoded).toString('utf-8'));
  } catch {
    return { valid: false, reason: 'Corrupted license payload' };
  }
  const now = Math.floor(Date.now() / 1000);
  if (payload.expires_at && payload.expires_at < now) {
    return { valid: false, reason: 'License key has expired', payload };
  }
  return { valid: true, reason: 'Offline HMAC-SHA256 license signature verified', payload };
}
