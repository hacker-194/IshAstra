// Regulatory control mappings (informational) and Bikram Sambat dates.

import { isOpenFinding } from './findings.js';

const BS_MONTHS_NP = [
  'बैशाख', 'जेठ', 'असार', 'श्रावण', 'भदौ', 'असोज',
  'कार्तिक', 'मंसिर', 'पुष', 'माघ', 'फागुन', 'चैत',
];

const BS_MONTHS_EN = [
  'Baisakh', 'Jestha', 'Asar', 'Shrawan', 'Bhadra', 'Ashwin',
  'Kartik', 'Mangsir', 'Poush', 'Magh', 'Falgun', 'Chaitra',
];

const NP_DIGITS = ['०', '१', '२', '३', '४', '५', '६', '७', '८', '९'];

function toNepaliDigits(input) {
  return String(input ?? '').replace(/[0-9]/g, (d) => NP_DIGITS[Number(d)]);
}

/**
 * Approximate Gregorian -> Bikram Sambat (BS) date display.
 * Clearly labeled as approximate (+56y 8m 17d offset) for display and audit metadata;
 * official legal filings should confirm exact BS date against Nepal Panchanga.
 */
export function formatBikramSambat(dateInput = new Date(), locale = 'en') {
  const d = dateInput instanceof Date ? dateInput : new Date(dateInput);
  if (Number.isNaN(d.valueOf())) return '--';
  const gy = d.getUTCFullYear();
  const gm = d.getUTCMonth(); // 0..11
  const gd = d.getUTCDate();

  let bsYear = gy + 56;
  let bsMonthIdx = gm + 8; // rough shift: Apr -> Baisakh (0)
  let bsDay = gd + 17;

  if (bsDay > 30) {
    bsDay -= 30;
    bsMonthIdx += 1;
  }
  if (bsMonthIdx >= 12) {
    bsMonthIdx -= 12;
    bsYear += 1;
  }

  if (locale === 'ne') {
    return `${toNepaliDigits(bsYear)} ${BS_MONTHS_NP[bsMonthIdx]} ${toNepaliDigits(bsDay)} वि.सं.`;
  }
  return `${bsYear} ${BS_MONTHS_EN[bsMonthIdx]} ${bsDay} BS`;
}

export const COMPLIANCE_FRAMEWORKS = [
  {
    id: 'nta-2077',
    name: 'NTA Cyber Security Byelaw',
    name_ne: 'नेपाल दूरसञ्चार प्राधिकरण साइबर सुरक्षा विनियमावली',
    jurisdiction: 'Nepal',
    region: 'nepal',
    version: '2077 (2020)',
    cadence: 'Quarterly VA/PT; Six-monthly report; Annual IS Audit',
    status: 'informational_mapping',
    regulator_note: 'Primary clauses checked against NTA Cyber Security Byelaw, 2077 (2020). Control mapping is informational — not a substitute for NTA/GoN-designated auditor sign-off.',
    provider_licensing: 'Annual IS audit must be performed by NTA or Government of Nepal designated auditor (Clause 55).',
    controls: [
      { id: 'NTA-2077-C31', clause: 'Clause 31', title: 'Security policy, access control & network defense baseline', frequency: 'Continuous', evidence_type: 'scope_policy, access_matrix', categories: ['auth', 'headers', 'access'], ishastra_support: 'automated_evidence' },
      { id: 'NTA-2077-C49', clause: 'Clause 49', title: 'Regular technical vulnerability assessment & hardening checks', frequency: 'Continuous / Scheduled', evidence_type: 'assessment_job, sarif', categories: ['exposure', 'misconfig', 'headers'], ishastra_support: 'automated_evidence' },
      { id: 'NTA-2077-C53', clause: 'Clause 53', title: 'Six-monthly security audit report submission to NTA', frequency: 'Every 6 months', evidence_type: 'signed_evidence_bundle, audit_chain', categories: ['audit', 'governance'], ishastra_support: 'bundle_export' },
      { id: 'NTA-2077-C54', clause: 'Clause 54', title: 'Penetration testing & vulnerability assessment every three (3) months with required rectifications', frequency: 'Quarterly (every 3 months)', evidence_type: 'assessment_job, findings_remediation, retest', categories: ['web', 'api', 'network', 'injection', 'auth'], ishastra_support: 'automated_plus_ptaas' },
      { id: 'NTA-2077-C55', clause: 'Clause 55', title: 'Annual Information Systems (IS) audit from NTA or Government of Nepal designated auditor', frequency: 'Annual', evidence_type: 'reviewer_attestation, signed_evidence_bundle', categories: ['governance', 'audit'], ishastra_support: 'ptaas_handoff' },
      { id: 'NTA-2077-C56', clause: 'Clause 56', title: 'Remediation tracking and audit evidence retention for telecom/ISP licensees', frequency: 'Continuous', evidence_type: 'sla_log, audit_chain_verify', categories: ['remediation', 'logging'], ishastra_support: 'automated_evidence' },
    ],
  },
  {
    id: 'nrb-crg-2023',
    name: 'NRB Cyber Resilience Guidelines',
    name_ne: 'नेपाल राष्ट्र बैंक साइबर रेजिलियन्स मार्गनिर्देशन',
    jurisdiction: 'Nepal',
    region: 'nepal',
    version: 'CRG 2023 (with 7/074, 8/075, 11/076 crosswalk)',
    cadence: 'Regular VA/PT, pre-release, post-major-change, independent testing',
    status: 'informational_mapping',
    regulator_note: 'Aligned to NRB Cyber Resilience Guidelines 2023 testing provisions (§§141, 145, 146–147, 155–156, 159) alongside legacy directives 7/074, 8/075, and 11/076.',
    provider_licensing: 'Testing must be performed by independent internal or external parties (§141).',
    controls: [
      { id: 'NRB-CRG-141', clause: 'CRG 2023 §141', title: 'Testing conducted by independent parties (internal or external)', frequency: 'Per assessment cycle', evidence_type: 'reviewer_attestation, scope_signed', categories: ['governance', 'independence'], ishastra_support: 'ptaas_handoff' },
      { id: 'NRB-CRG-145', clause: 'CRG 2023 §145', title: 'Regular vulnerability scanning of external-facing services and internal systems', frequency: 'Regular / Recurring', evidence_type: 'assessment_job, asset_inventory', categories: ['exposure', 'network', 'web'], ishastra_support: 'automated_evidence' },
      { id: 'NRB-CRG-146-147', clause: 'CRG 2023 §§146–147', title: 'Vulnerability assessments before and during software/system releases', frequency: 'Pre-release & CI/CD', evidence_type: 'sarif, ci_check, quick_evidence', categories: ['sdlc', 'api', 'web'], ishastra_support: 'automated_evidence' },
      { id: 'NRB-CRG-155-156', clause: 'CRG 2023 §§155–156', title: 'Penetration tests regularly and after major system changes', frequency: 'Regular & post-change', evidence_type: 'assessment_job, retest, reviewer_signoff', categories: ['injection', 'auth', 'access', 'api'], ishastra_support: 'automated_plus_ptaas' },
      { id: 'NRB-CRG-159', clause: 'CRG 2023 §159', title: 'Security assessment across SDLC for entire application portfolio including mobile apps', frequency: 'SDLC / Portfolio-wide', evidence_type: 'mobile_manifest_review, api_schema, web_evidence', categories: ['mobile', 'api', 'sdlc'], ishastra_support: 'automated_plus_static' },
      { id: 'NRB-DIR-7-8-11', clause: 'Directives 7/074, 8/075, 11/076', title: 'Legacy IT security, electronic banking & payment risk controls crosswalk', frequency: 'Ongoing', evidence_type: 'policy, mfa_status, audit_chain', categories: ['auth', 'logging', 'governance'], ishastra_support: 'automated_evidence' },
    ],
  },
  {
    id: 'ncsp-2023',
    name: 'National Cyber Security Policy',
    name_ne: 'राष्ट्रिय साइबर सुरक्षा नीति २०८०',
    jurisdiction: 'Nepal',
    region: 'nepal',
    version: '2023 (2080 BS)',
    cadence: 'Continuous governance & periodic review',
    status: 'informational_crosswalk',
    regulator_note: 'Maps platform capabilities to NCSP 2023 objectives supporting National Cyber Security Centre (NCSC) readiness.',
    provider_licensing: 'Informational policy alignment.',
    controls: [
      { id: 'NCSP-80-1', clause: 'Institutional Readiness', title: 'Authorized, auditable assessment records for critical systems', frequency: 'Continuous', evidence_type: 'signed_scope, audit_chain', categories: ['governance', 'audit'], ishastra_support: 'automated_evidence' },
      { id: 'NCSP-80-2', clause: 'Risk & Vulnerability Management', title: 'Recurring discovery and remediation SLA tracking', frequency: 'Periodic', evidence_type: 'findings_sla, sarif', categories: ['exposure', 'remediation'], ishastra_support: 'automated_evidence' },
      { id: 'NCSP-80-3', clause: 'Incident & Response Readiness', title: 'Tamper-evident log retention and verification', frequency: 'Continuous', evidence_type: 'audit_chain_verify, evidence_bundle', categories: ['logging', 'incident'], ishastra_support: 'bundle_export' },
    ],
  },
  {
    id: 'mas-trm',
    name: 'MAS TRM Guidelines',
    name_ne: 'सिंगापुर MAS TRM मार्गनिर्देशन',
    jurisdiction: 'Singapore',
    region: 'asia',
    version: '§13.2.4 (2021 / Notice FSM-N25)',
    cadence: 'Annual PT + after major changes (blackbox + greybox)',
    status: 'regional_mapping',
    regulator_note: 'Covers MAS TRM §13.2.4 internet-facing and post-change penetration testing obligations.',
    provider_licensing: 'Singapore CSRO licence required for PT service providers (S$2,500 entity / 5 yr); verify CTM Promoter (Tier 3) transition deadline directly with CSRO before commercial delivery.',
    controls: [
      { id: 'MAS-13-2-4-A', clause: 'MAS TRM §13.2.4', title: 'Annual penetration test of internet-facing systems in production', frequency: 'Annual', evidence_type: 'assessment_job, reviewer_attestation', categories: ['web', 'api', 'network'], ishastra_support: 'automated_plus_ptaas' },
      { id: 'MAS-13-2-4-B', clause: 'MAS TRM §13.2.4', title: 'Blackbox and greybox testing after major changes', frequency: 'Post-change', evidence_type: 'authenticated_scope, retest', categories: ['auth', 'access', 'api'], ishastra_support: 'automated_plus_ptaas' },
      { id: 'MAS-13-2-4-C', clause: 'MAS TRM §13.1', title: 'Vulnerability assessment, tracking and remediation validation', frequency: 'Continuous', evidence_type: 'findings_sla, sarif', categories: ['remediation', 'exposure'], ishastra_support: 'automated_evidence' },
    ],
  },
  {
    id: 'bnm-rmit',
    name: 'BNM RMiT',
    name_ne: 'मलेशिया BNM RMiT',
    jurisdiction: 'Malaysia',
    region: 'asia',
    version: '2023 / Cyber Security Act 2024',
    cadence: 'Quarterly VA; Annual ILPT; Pre-deployment; 3-yr red team',
    status: 'regional_mapping',
    regulator_note: 'Covers BNM RMiT web/mobile/infrastructure testing requirements.',
    provider_licensing: 'NACSA licence required under Cyber Security Act 2024 / P.U.(A) 221/2024 (RM1,000/yr company) with Malaysian address and certified personnel.',
    controls: [
      { id: 'BNM-VA-Q', clause: 'RMiT VA', title: 'Quarterly vulnerability assessments on internal & external systems', frequency: 'Quarterly', evidence_type: 'assessment_job, asset_inventory', categories: ['exposure', 'network', 'web'], ishastra_support: 'automated_evidence' },
      { id: 'BNM-ILPT-A', clause: 'RMiT ILPT', title: 'Annual intelligence-led penetration test (web/mobile/API)', frequency: 'Annual', evidence_type: 'mobile_manifest_review, reviewer_attestation', categories: ['api', 'mobile', 'auth'], ishastra_support: 'ptaas_handoff' },
      { id: 'BNM-PREDEP', clause: 'RMiT Pre-Deploy', title: 'Pre-deployment security testing for critical systems', frequency: 'Per release', evidence_type: 'sarif, quick_evidence', categories: ['sdlc', 'api'], ishastra_support: 'automated_evidence' },
      { id: 'BNM-RT-3Y', clause: 'RMiT Red Team', title: 'Red-team simulation at least every three (3) years', frequency: 'Every 3 years', evidence_type: 'partner_attestation', categories: ['governance', 'red_team'], ishastra_support: 'partner_delivery' },
    ],
  },
  {
    id: 'ojk-indonesia',
    name: 'OJK POJK 11/2022 & SEOJK 29/2022',
    name_ne: 'इन्डोनेसिया OJK / SEOJK 29/2022',
    jurisdiction: 'Indonesia',
    region: 'asia',
    version: 'POJK 11/2022 · SEOJK 29/2022 · PBI 2/2024',
    cadence: 'Periodic VA+PT; Annual scenario test; Report in 10 working days',
    status: 'regional_mapping',
    regulator_note: 'Includes local data-centre/DRC residency expectation and 10-working-day OJK reporting window.',
    provider_licensing: 'Local data residency required unless OJK approves offshore hosting. Use self-hosted / Indonesia region.',
    controls: [
      { id: 'OJK-VAPT', clause: 'SEOJK 29/2022', title: 'Periodic vulnerability identification followed by penetration testing', frequency: 'Periodic / Annual', evidence_type: 'assessment_job, findings_remediation', categories: ['web', 'api', 'network'], ishastra_support: 'automated_plus_ptaas' },
      { id: 'OJK-10D', clause: 'POJK 11/2022', title: 'Scenario-based test report ready within 10 working days', frequency: 'Annual', evidence_type: 'signed_evidence_bundle', categories: ['audit', 'reporting'], ishastra_support: 'bundle_export' },
      { id: 'OJK-RES', clause: 'POJK 11/2022 Residency', title: 'In-country data centre & disaster recovery residency metadata', frequency: 'Continuous', evidence_type: 'data_residency_policy', categories: ['governance', 'residency'], ishastra_support: 'config_control' },
    ],
  },
  {
    id: 'bsp-philippines',
    name: 'BSP Memorandum M-2024-029',
    name_ne: 'फिलिपिन्स BSP M-2024-029',
    jurisdiction: 'Philippines',
    region: 'asia',
    version: 'M-2024-029',
    cadence: 'Annual independent external VAPT',
    status: 'regional_mapping',
    regulator_note: 'Applies to BSFIs offering digital electronic financial services.',
    provider_licensing: 'Independent external party required; no general provider licence recorded in research baseline.',
    controls: [
      { id: 'BSP-VAPT-A', clause: 'M-2024-029', title: 'Annual independent external VAPT for digital financial services', frequency: 'Annual', evidence_type: 'assessment_job, reviewer_attestation', categories: ['web', 'api', 'mobile'], ishastra_support: 'ptaas_handoff' },
      { id: 'BSP-RETEST', clause: 'M-2024-029', title: 'Remediation validation and retest closure evidence', frequency: 'Post-finding', evidence_type: 'retest, audit_chain', categories: ['remediation'], ishastra_support: 'automated_plus_ptaas' },
    ],
  },
  {
    id: 'bot-thailand',
    name: 'BOT SorKorChor 5/2566 & SEC/CII',
    name_ne: 'थाइल्याण्ड BOT SorKorChor 5/2566',
    jurisdiction: 'Thailand',
    region: 'asia',
    version: '5/2566 · SorNorChor 1/2564',
    cadence: 'Risk-based VA; Annual internet-facing PT & post-change',
    status: 'regional_mapping',
    regulator_note: 'Covers Bank of Thailand, Thai SEC (30/90-day reporting), and CII annual NCSA summary.',
    provider_licensing: 'Use local partner where required by sector operator agreements.',
    controls: [
      { id: 'BOT-VA', clause: 'SorKorChor 5/2566', title: 'Risk-based vulnerability assessment across all systems', frequency: 'Periodic', evidence_type: 'assessment_job, asset_inventory', categories: ['exposure', 'network'], ishastra_support: 'automated_evidence' },
      { id: 'BOT-PT', clause: 'SorKorChor 5/2566', title: 'Annual internet-facing penetration test and after significant change', frequency: 'Annual / Post-change', evidence_type: 'reviewer_attestation, signed_evidence_bundle', categories: ['web', 'api'], ishastra_support: 'automated_plus_ptaas' },
      { id: 'SEC-30-90', clause: 'Thai SEC / CII', title: 'Pre-go-live and annual test reporting within 30/90-day window', frequency: 'Annual', evidence_type: 'signed_evidence_bundle', categories: ['reporting', 'sdlc'], ishastra_support: 'bundle_export' },
    ],
  },
  {
    id: 'india-rbi-certin-sebi',
    name: 'India RBI · CERT-In · SEBI CSCRF · DPDP',
    name_ne: 'भारत RBI / CERT-In / SEBI / DPDP',
    jurisdiction: 'India',
    region: 'asia',
    version: 'RBI MD · CERT-In 2025 · DPDP Rules Nov 2025',
    cadence: 'Half-yearly VA; Annual PT; 6-hour CERT-In severe incident reporting',
    status: 'regional_mapping',
    regulator_note: 'Crosswalk for Indian BFSI/MSSP partners. CERT-In empanelment is required for regulated VA/PT audits.',
    provider_licensing: 'Deliver through CERT-In empanelled audit organizations under CERT-In 2025 Audit Policy.',
    controls: [
      { id: 'RBI-VA-HY', clause: 'RBI Master Directions', title: 'Half-yearly vulnerability assessment of critical/digital payment apps', frequency: 'Every 6 months', evidence_type: 'assessment_job, api_schema', categories: ['exposure', 'api', 'web'], ishastra_support: 'automated_evidence' },
      { id: 'RBI-PT-A', clause: 'RBI Master Directions', title: 'Annual penetration testing and post-change testing on production', frequency: 'Annual / Post-change', evidence_type: 'reviewer_attestation, signed_evidence_bundle', categories: ['auth', 'access', 'injection'], ishastra_support: 'ptaas_handoff' },
      { id: 'CERTIN-6H', clause: 'CERT-In Directions 70B', title: '6-hour severe incident reporting evidence & tamper-evident audit trail', frequency: 'Event-driven (6h SLA)', evidence_type: 'audit_chain_verify, incident_export', categories: ['incident', 'logging'], ishastra_support: 'bundle_export' },
      { id: 'SEBI-CSCRF', clause: 'SEBI CSCRF', title: 'VAPT closure SLAs and annual compliance evidence submission', frequency: 'Annual / SLA', evidence_type: 'findings_sla, retest', categories: ['remediation', 'reporting'], ishastra_support: 'automated_evidence' },
      { id: 'DPDP-2025', clause: 'DPDP Rules (Nov 2025)', title: 'Reasonable security safeguards, access control, MFA & audit logging', frequency: 'Continuous', evidence_type: 'mfa_status, access_matrix, audit_chain', categories: ['auth', 'logging', 'privacy'], ishastra_support: 'config_control' },
    ],
  },
  {
    id: 'vietnam-116-2025',
    name: 'Vietnam Cybersecurity Law 2025',
    name_ne: 'भियतनाम साइबर सुरक्षा कानून २०२५',
    jurisdiction: 'Vietnam',
    region: 'asia',
    version: 'Law 116/2025 · Decree 332/2026/ND-CP',
    cadence: 'Licensed local entity delivery',
    status: 'regional_mapping',
    regulator_note: 'Effective 1 July 2026 (Decree 332/2026 in force 19 August 2026). Foreign providers must deliver through a locally licensed partner.',
    provider_licensing: 'MPS 10-year licence, Vietnamese company & legal representative, minimum 5 technical staff (testing/consulting) or 12 (monitoring).',
    controls: [
      { id: 'VN-116-AUTH', clause: 'Law 116/2025', title: 'Explicit written authorization & local licensed partner attestation', frequency: 'Per engagement', evidence_type: 'partner_attestation, scope_signed', categories: ['governance', 'licensing'], ishastra_support: 'partner_delivery' },
      { id: 'VN-332-EVID', clause: 'Decree 332/2026/ND-CP', title: 'Retained tamper-evident testing evidence for licensed local entity', frequency: 'Continuous', evidence_type: 'signed_evidence_bundle, audit_chain', categories: ['audit', 'residency'], ishastra_support: 'bundle_export' },
    ],
  },
  {
    id: 'pci-dss-4',
    name: 'PCI DSS',
    name_ne: 'PCI DSS v4.0',
    jurisdiction: 'Global',
    region: 'global',
    version: 'v4.0',
    cadence: 'Quarterly ASV scan; Annual PT (crosswalk only)',
    status: 'informational_crosswalk',
    regulator_note: 'Informational control crosswalk only. IshAstra is not a QSA/ASV and holds no PCI certification.',
    provider_licensing: 'External ASV / QSA required for formal attestation.',
    controls: [
      { id: 'PCI-11-3', clause: 'Req 11.3', title: 'Internal & external vulnerability scanning', frequency: 'Quarterly', evidence_type: 'assessment_job', categories: ['exposure', 'network'], ishastra_support: 'automated_evidence' },
      { id: 'PCI-11-4', clause: 'Req 11.4', title: 'External & internal penetration testing', frequency: 'Annual / Post-change', evidence_type: 'reviewer_attestation', categories: ['web', 'api', 'auth'], ishastra_support: 'ptaas_handoff' },
    ],
  },
  {
    id: 'iso-27001-2022',
    name: 'ISO/IEC 27001',
    name_ne: 'ISO/IEC 27001:2022',
    jurisdiction: 'Global',
    region: 'global',
    version: '2022',
    cadence: 'Continuous ISMS evidence (crosswalk only)',
    status: 'informational_crosswalk',
    regulator_note: 'Informational control crosswalk only. IshAstra is not ISO 27001 certified yet (on roadmap).',
    provider_licensing: 'Accredited certification body required.',
    controls: [
      { id: 'ISO-A8-8', clause: 'Annex A 8.8', title: 'Management of technical vulnerabilities', frequency: 'Continuous', evidence_type: 'findings_sla, sarif', categories: ['exposure', 'remediation'], ishastra_support: 'automated_evidence' },
      { id: 'ISO-A8-15', clause: 'Annex A 8.15', title: 'Tamper-evident logging & verification', frequency: 'Continuous', evidence_type: 'audit_chain_verify', categories: ['logging', 'audit'], ishastra_support: 'automated_evidence' },
      { id: 'ISO-A8-29', clause: 'Annex A 8.29', title: 'Security testing in development and acceptance', frequency: 'Per release', evidence_type: 'quick_evidence, sarif', categories: ['sdlc', 'api'], ishastra_support: 'automated_evidence' },
    ],
  },
  {
    id: 'soc2-type2',
    name: 'SOC 2',
    name_ne: 'SOC 2 Type II',
    jurisdiction: 'Global',
    region: 'global',
    version: 'Type II',
    cadence: 'Continuous control evidence (crosswalk only)',
    status: 'informational_crosswalk',
    regulator_note: 'Informational crosswalk only. No SOC 2 Type II report issued yet (on roadmap).',
    provider_licensing: 'Independent CPA firm required for SOC 2 attestation.',
    controls: [
      { id: 'SOC2-CC6-1', clause: 'CC6.1', title: 'Logical access security & MFA enforcement', frequency: 'Continuous', evidence_type: 'mfa_status, access_matrix', categories: ['auth', 'access'], ishastra_support: 'config_control' },
      { id: 'SOC2-CC7-1', clause: 'CC7.1', title: 'Vulnerability monitoring & remediation tracking', frequency: 'Continuous', evidence_type: 'assessment_job, findings_sla', categories: ['exposure', 'remediation'], ishastra_support: 'automated_evidence' },
    ],
  },
  {
    id: 'nist-csf-2',
    name: 'NIST CSF',
    name_ne: 'NIST CSF 2.0',
    jurisdiction: 'Global',
    region: 'global',
    version: '2.0',
    cadence: 'Continuous (crosswalk only)',
    status: 'informational_crosswalk',
    regulator_note: 'Informational crosswalk only.',
    provider_licensing: 'N/A',
    controls: [
      { id: 'NIST-GV-OV', clause: 'GV.OV', title: 'Authorization governance & written scope verification', frequency: 'Per assessment', evidence_type: 'scope_signed', categories: ['governance'], ishastra_support: 'automated_evidence' },
      { id: 'NIST-ID-RA', clause: 'ID.RA', title: 'Vulnerability identification and risk prioritization', frequency: 'Continuous', evidence_type: 'assessment_job, findings', categories: ['exposure', 'web', 'api'], ishastra_support: 'automated_evidence' },
    ],
  },
];

export function getFrameworkById(id) {
  return COMPLIANCE_FRAMEWORKS.find((f) => f.id === id) || null;
}

/** How long evidence counts for a control: the period that the control names, otherwise a quarter. */
function periodInDays(frequency) {
  if (/3 years/i.test(frequency)) return 1096;
  if (/annual/i.test(frequency)) return 366;
  if (/6 months/i.test(frequency)) return 184;
  return 92;
}

/** An assessment proves something only if at least one check reached the target. */
export const isUsableAssessment = (job) => ['completed', 'partial'].includes(job.state) && job.coverage?.ok > 0;

/** What the records of one workspace prove now for a control with this frequency. */
export function currentEvidence({ jobs = [], findings = [], reviews = [], bundles = [] }, frequency = '') {
  const days = periodInDays(frequency);
  const since = Date.now() / 1000 - days * 86400;
  const assessments = jobs.filter((j) => isUsableAssessment(j) && (j.finished_at ?? j.created_at) >= since);
  return {
    days,
    assessments,
    ranCheck: (id) => assessments.some((j) => j.coverage.adapters?.some((run) => run.adapter === id && run.state === 'ok')),
    reviewed: reviews.some((r) => r.status === 'verified' && r.exploitability_notes && r.updated_at >= since),
    exported: bundles.some((bundle) => bundle.manifest && Date.parse(bundle.manifest.generated_at) / 1000 >= since
      && assessments.some((j) => j.id === bundle.manifest.job_id)),
    retested: findings.some((f) => f.status === 'resolved' && f.verification === 'retest_verified_fixed'),
    openHigh: findings.filter((f) => isOpenFinding(f) && ['critical', 'high'].includes(f.severity)).length,
  };
}

// The status that one piece of evidence allows. Evidence that IshAstra cannot see is never assumed.
function assessEvidence(type, current, context) {
  const { assessments, days, openHigh } = current;
  switch (type) {
    case 'assessment_job': case 'asset_inventory': case 'sarif': case 'quick_evidence': case 'web_evidence': case 'ci_check':
    case 'findings': case 'findings_remediation': case 'findings_sla': case 'sla_log': case 'retest':
      if (!assessments.length) return ['not_assessed', `No assessment reached its target within the last ${days} days.`];
      return openHigh ? ['failing', `${openHigh} open critical or high finding(s) need remediation and a retest.`] : ['passing'];
    case 'mobile_manifest_review':
      return current.ranCheck('ishastra-mobile') ? ['passing'] : ['not_assessed', 'Run the mobile profile.'];
    case 'api_schema':
      return current.ranCheck('ishastra-openapi') ? ['passing'] : ['not_assessed', 'Run an API profile.'];
    case 'signed_evidence_bundle': case 'evidence_bundle':
      return current.exported ? ['passing'] : ['not_assessed', `No evidence bundle of a current assessment was exported within the last ${days} days.`];
    case 'audit_chain': case 'audit_chain_verify':
      return context.auditValid ? ['passing'] : ['failing', 'The audit log failed its integrity check.'];
    case 'reviewer_attestation': case 'reviewer_signoff':
      return current.reviewed ? ['passing'] : ['pending_review', 'Waiting for the sign-off of an independent reviewer.'];
    case 'partner_attestation':
      return ['pending_partner', 'Needs the attestation of a licensed local partner.'];
    case 'mfa_status':
      return context.mfaEnabled ? ['passing'] : ['failing', 'MFA is not enabled for this workspace.'];
    case 'scope_policy': case 'scope_signed': case 'signed_scope': case 'authenticated_scope':
      return context.scopeAuthorized ? ['passing'] : ['not_assessed', 'No authorized scope is set.'];
    case 'data_residency_policy':
      return ['not_assessed', `Declared in the settings as ${context.residencyRegion || 'not set'}; IshAstra cannot verify it.`];
    default:
      return ['not_assessed', `Needs evidence from outside IshAstra: ${type.replaceAll('_', ' ')}.`];
  }
}

/** context: the records of one workspace (jobs, findings, reviews, bundles) and what is known about it. */
export function evaluateFrameworkCoverage(framework, context = {}) {
  const evaluatedControls = framework.controls.map((ctrl) => {
    const current = currentEvidence(context, ctrl.frequency);
    const results = ctrl.evidence_type.split(', ').map((type) => assessEvidence(type, current, context));
    if (!current.assessments.length) results.push(['not_assessed', `No assessment reached its target within the last ${current.days} days.`]);
    const [status, rationale] = ['failing', 'not_assessed', 'pending_partner', 'pending_review']
      .map((worst) => results.find(([found]) => found === worst)).find(Boolean)
      ?? ['passing', `All evidence for this control was recorded within the last ${current.days} days.`];
    return { ...ctrl, status, rationale };
  });

  const passing = evaluatedControls.filter((c) => c.status === 'passing').length;
  const failing = evaluatedControls.filter((c) => c.status === 'failing').length;
  const pending = evaluatedControls.filter((c) => c.status === 'pending_review' || c.status === 'pending_partner').length;
  const total = evaluatedControls.length;
  const notAssessed = total - passing - failing - pending;
  const coverage = total > 0 ? Math.round((passing / total) * 100) : 0;

  return {
    id: framework.id,
    name: framework.name,
    name_ne: framework.name_ne,
    jurisdiction: framework.jurisdiction,
    region: framework.region,
    version: framework.version,
    cadence: framework.cadence,
    status: framework.status,
    regulator_note: framework.regulator_note,
    provider_licensing: framework.provider_licensing,
    controls: total,
    passing,
    failing,
    pending,
    not_assessed: notAssessed,
    coverage,
    control_details: evaluatedControls,
  };
}

/** Self-test of the built-in control list, for CI. It says nothing about law or regulation. */
export function verifyComplianceAccuracy() {
  const checks = [];
  const nta = getFrameworkById('nta-2077');
  const ntaClauses = new Set((nta?.controls || []).map((c) => c.clause));
  for (const reqClause of ['Clause 53', 'Clause 54', 'Clause 55']) {
    checks.push({
      check: `nta_2077_${reqClause.replace(/\s+/g, '_').toLowerCase()}`,
      passed: Boolean(nta && nta.version.includes('2077') && ntaClauses.has(reqClause)),
      detail: ntaClauses.has(reqClause) ? `Present in NTA 2077` : `Missing ${reqClause}`,
    });
  }

  const nrb = getFrameworkById('nrb-crg-2023');
  const nrbText = JSON.stringify(nrb || {});
  for (const marker of ['141', '145', '146–147', '155–156', '159']) {
    checks.push({
      check: `nrb_crg_2023_${marker}`,
      passed: nrbText.includes(marker),
      detail: nrbText.includes(marker) ? `CRG 2023 §${marker} mapped` : `Missing §${marker}`,
    });
  }

  for (const id of ['mas-trm', 'bnm-rmit', 'ojk-indonesia', 'bsp-philippines', 'bot-thailand', 'india-rbi-certin-sebi', 'vietnam-116-2025']) {
    checks.push({
      check: `asia_framework:${id}`,
      passed: Boolean(getFrameworkById(id)),
      detail: getFrameworkById(id) ? 'Registered' : 'Missing',
    });
  }

  const failed = checks.filter((c) => !c.passed);
  return {
    valid: failed.length === 0,
    total_checks: checks.length,
    passed_checks: checks.length - failed.length,
    failed_checks: failed.length,
    checked_at: new Date().toISOString(),
    detail: 'Self-test: the built-in control list contains the expected clause references. This is not a legal or regulatory review.',
    checks,
  };
}
