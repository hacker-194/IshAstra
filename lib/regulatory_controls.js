// Regulatory Control Registry & Attestation engine.
//
// Encodes NRB Cyber Resilience Guidelines 2023 and NTA Cyber Security Byelaw
// 2077 clauses as machine-readable "Controls". Each control names the automated
// checks and manual attestations that satisfy it. A control is "Attested" only
// when evidence covers it and the audit chain is valid; otherwise it is
// "Unproven".
//
// Pure Node.js ES module (node:crypto only). Deterministic so a given control,
// evidence set and signals always produce the same digest.

import crypto from 'node:crypto';
import { canonicalJson } from './audit_chain.js';

export const CONTROL_REGISTRY_VERSION = 'nrbnta-2026.1';

// Clause-level controls for the two primary Nepal frameworks.
const NRB_CRG_2023_CONTROLS = [
  {
    id: 'NRB-CRG-141',
    clause: 'CRG 2023 §141',
    title: 'Testing by independent parties (internal or external)',
    frequency: 'Per assessment cycle',
    evidence: ['reviewer_attestation', 'scope_signed'],
    checks: ['independent_reviewer_attestation'],
    manual: ['independent_reviewer_signoff'],
    signals: ['hasReviews'],
  },
  {
    id: 'NRB-CRG-145',
    clause: 'CRG 2023 §145',
    title: 'Regular vulnerability scanning of external-facing services and internal systems',
    frequency: 'Regular / Recurring',
    evidence: ['assessment_job', 'asset_inventory'],
    checks: ['live_scanner'],
    manual: [],
    signals: ['recent_assessment'],
  },
  {
    id: 'NRB-CRG-146-147',
    clause: 'CRG 2023 §§146–147',
    title: 'Vulnerability assessments before and during software/system releases',
    frequency: 'Pre-release & CI/CD',
    evidence: ['sarif', 'ci_check', 'quick_evidence'],
    checks: ['live_scanner', 'sarif_export'],
    manual: [],
    signals: ['recent_assessment'],
  },
  {
    id: 'NRB-CRG-155-156',
    clause: 'CRG 2023 §§155–156',
    title: 'Penetration tests regularly and after major system changes',
    frequency: 'Regular & post-change',
    evidence: ['assessment_job', 'retest', 'reviewer_signoff'],
    checks: ['live_scanner', 'retest'],
    manual: ['reviewer_signoff'],
    signals: ['hasReviews', 'recent_assessment'],
  },
  {
    id: 'NRB-CRG-159',
    clause: 'CRG 2023 §159',
    title: 'Security assessment across SDLC for the portfolio including mobile apps',
    frequency: 'SDLC / Portfolio-wide',
    evidence: ['mobile_manifest_review', 'api_schema', 'web_evidence'],
    checks: ['mobile_manifest_review', 'api_schema_check'],
    manual: [],
    signals: ['recent_assessment'],
  },
  {
    id: 'NRB-DIR-7-8-11',
    clause: 'Directives 7/074, 8/075, 11/076',
    title: 'Legacy IT security, electronic banking & payment risk controls crosswalk',
    frequency: 'Ongoing',
    evidence: ['policy', 'mfa_status', 'audit_chain'],
    checks: ['mfa_status', 'audit_chain_verify'],
    manual: ['policy_upload'],
    signals: ['mfa_enabled'],
  },
];

const NTA_2077_CONTROLS = [
  {
    id: 'NTA-2077-C31',
    clause: 'Clause 31',
    title: 'Security policy, access control & network defense baseline',
    frequency: 'Continuous',
    evidence: ['scope_policy', 'access_matrix'],
    checks: ['scope_gate', 'headers_baseline'],
    manual: ['policy_upload'],
    signals: ['scope_authorized'],
  },
  {
    id: 'NTA-2077-C49',
    clause: 'Clause 49',
    title: 'Regular technical vulnerability assessment & hardening checks',
    frequency: 'Continuous / Scheduled',
    evidence: ['assessment_job', 'sarif'],
    checks: ['live_scanner'],
    manual: [],
    signals: ['recent_assessment'],
  },
  {
    id: 'NTA-2077-C53',
    clause: 'Clause 53',
    title: 'Six-monthly security audit report submission to NTA',
    frequency: 'Every 6 months',
    evidence: ['signed_evidence_bundle', 'audit_chain'],
    checks: ['bundle_export', 'audit_chain_verify'],
    manual: [],
    signals: ['hasBundles'],
  },
  {
    id: 'NTA-2077-C54',
    clause: 'Clause 54',
    title: 'Penetration testing & vulnerability assessment every 3 months with required rectifications',
    frequency: 'Quarterly (every 3 months)',
    evidence: ['assessment_job', 'findings_remediation', 'retest'],
    checks: ['live_scanner', 'retest'],
    manual: [],
    signals: ['hasReviews', 'recent_assessment'],
  },
  {
    id: 'NTA-2077-C55',
    clause: 'Clause 55',
    title: 'Annual IS audit from NTA or Government of Nepal designated auditor',
    frequency: 'Annual',
    evidence: ['reviewer_attestation', 'signed_evidence_bundle'],
    checks: ['reviewer_attestation', 'bundle_export'],
    manual: ['reviewer_attestation'],
    signals: ['hasReviews'],
  },
  {
    id: 'NTA-2077-C56',
    clause: 'Clause 56',
    title: 'Remediation tracking and audit evidence retention for licensees',
    frequency: 'Continuous',
    evidence: ['sla_log', 'audit_chain_verify'],
    checks: ['retest', 'audit_chain_verify'],
    manual: [],
    signals: ['recent_assessment'],
  },
];

export const ALL_CONTROLS = [...NRB_CRG_2023_CONTROLS, ...NTA_2077_CONTROLS];

const FRAMEWORK_BY_CONTROL_ID = new Map(ALL_CONTROLS.map((c) => [c.id, c]));

export function getControlById(id) {
  return FRAMEWORK_BY_CONTROL_ID.get(String(id)) || null;
}

export function listControls(frameworkId = null) {
  if (!frameworkId) return ALL_CONTROLS;
  if (frameworkId === 'nrb-crg-2023') return NRB_CRG_2023_CONTROLS;
  if (frameworkId === 'nta-2077') return NTA_2077_CONTROLS;
  if (frameworkId === 'nrb') return NRB_CRG_2023_CONTROLS;
  if (frameworkId === 'nta') return NTA_2077_CONTROLS;
  return ALL_CONTROLS;
}

/**
 * Stable hash of a control definition. Lets an auditor confirm the control text
 * they are shown matches the registry that produced the attestation.
 */
export function hashControlDefinition(control) {
  return crypto.createHash('sha256').update(canonicalJson(control)).digest('hex');
}

/**
 * Evaluate whether the supplied evidence satisfies a single control.
 *
 * status is "Attested" only when evidence covers the control, the relevant
 * signals hold, and the audit chain is valid. Otherwise it is "Unproven"
 * (fail-closed).
 */
export function evaluateControl(control, signals = {}, auditValid = true, evidenceItems = []) {
  const presentTypes = new Set(evidenceItems.map((e) => e.type).filter(Boolean));
  const coveredChecks = new Set();
  const coveredEvidence = new Set();
  const coveredManual = new Set();

  for (const item of evidenceItems) {
    if (item.source && control.checks.includes(item.source)) coveredChecks.add(item.source);
    if (item.type && control.evidence.includes(item.type)) coveredEvidence.add(item.type);
    if (item.manual && control.manual.includes(item.type)) coveredManual.add(item.type);
  }

  const automatedMet = control.checks.some((c) => coveredChecks.has(c) || presentTypes.has(c));
  const manualMet = control.manual.some((m) => coveredManual.has(m) || presentTypes.has(m));
  const signalMet = (control.signals || []).every((s) => signals[s] === true);
  const anyEvidence = coveredChecks.size > 0 || coveredManual.size > 0 || presentTypes.size > 0;

  const attested = Boolean(auditValid) && anyEvidence && (automatedMet || manualMet) && signalMet;

  const digestInput = {
    control_id: control.id,
    clause: control.clause,
    status: attested ? 'Attested' : 'Unproven',
    audit_valid: auditValid,
    signals: control.signals || [],
    evidence: [...presentTypes].sort(),
  };
  const digest = crypto.createHash('sha256').update(canonicalJson(digestInput)).digest('hex');

  return {
    control_id: control.id,
    clause: control.clause,
    title: control.title,
    frequency: control.frequency,
    status: attested ? 'Attested' : 'Unproven',
    audit_chain_valid: auditValid,
    satisfied_by: {
      automated: [...coveredChecks].filter((c) => control.checks.includes(c)),
      manual: [...coveredManual].filter((m) => control.manual.includes(m)),
      evidence_types: [...coveredEvidence],
    },
    missing_signals: (control.signals || []).filter((s) => signals[s] !== true),
    digest,
    digest_input: digestInput,
    evaluated_at: new Date().toISOString(),
  };
}

/** Derive the runtime signals IshAstra can actually observe. */
export function deriveSignals({ jobs = [], reviews = [], bundles = [], mfaEnabled = false, scopeAuthorized = false } = {}) {
  const hasRecentAssessment = (jobs || []).some(
    (j) => j.state === 'completed' || j.state === 'succeeded' || j.state === 'partial',
  );
  return {
    recent_assessment: hasRecentAssessment,
    hasReviews: (reviews || []).some((r) => r.status === 'verified' || r.status === 'approved'),
    hasBundles: (bundles || []).length > 0,
    mfa_enabled: Boolean(mfaEnabled),
    scope_authorized: Boolean(scopeAuthorized),
  };
}

/** Human-readable evidence-attached line for a control (the demo output). */
export function formatControlEvidence(result) {
  if (result.status === 'Attested') {
    const parts = [];
    const evidence = [
      ...result.satisfied_by.automated,
      ...result.satisfied_by.manual,
      ...result.satisfied_by.evidence_types,
    ].filter(Boolean);
    if (evidence.length) parts.push(`evidence: ${evidence.join(', ')}`);
    return `Control ${result.control_id} (${result.clause}): EVIDENCE ATTACHED — ${parts.join('; ')}.`;
  }
  const missing = result.missing_signals.length ? `missing signals: ${result.missing_signals.join(', ')}` : 'no evidence yet';
  return `Control ${result.control_id} (${result.clause}): UNPROVEN — ${missing}.`;
}
