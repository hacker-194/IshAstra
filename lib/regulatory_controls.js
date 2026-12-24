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
//
// Changing a control's definition changes its hash, and bundles signed before no longer verify.

import crypto from 'node:crypto';
import { canonicalJson } from './audit_chain.js';
import { currentEvidence } from './compliance.js';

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

const SIGNALS = {
  recent_assessment: 'a current assessment that reached its target',
  hasReviews: 'a current independent review',
  hasBundles: 'an exported evidence bundle',
  mfa_enabled: 'MFA for this workspace',
  scope_authorized: 'an authorized scope',
  no_open_high_findings: 'no open critical or high finding',
};

// For the controls that a workspace can miss although every signal holds
const CHECKS = {
  mobile_manifest_review: 'a mobile app check',
  api_schema_check: 'an API description check',
  retest: 'a fixed finding that a new assessment confirmed',
};

/** What an unproven control still needs, in words. */
export function controlNeeds(result) {
  const needs = result.missing_signals.map((signal) => SIGNALS[signal]);
  if (!result.audit_chain_valid) needs.push('an intact audit log');
  const { automated, manual } = result.satisfied_by;
  const checks = getControlById(result.control_id).checks.map((check) => CHECKS[check]).filter(Boolean);
  if (checks.length && !automated.length && !manual.length) needs.push(checks.join(' or '));
  return needs;
}

/** The evidence that a workspace has for a control with this frequency. records: see currentEvidence, plus mfaEnabled and scopeAuthorized. */
function collectEvidence(records, current) {
  const evidence = [];
  const add = (type, ...sources) => evidence.push(...sources.map((source) => ({ type, source })));
  if (current.assessments.length) {
    add('assessment_job', 'live_scanner');
    add('sarif', 'sarif_export');
  }
  if (current.ranCheck('ishastra-mobile')) add('mobile_manifest_review', 'mobile_manifest_review');
  if (current.ranCheck('ishastra-openapi')) add('api_schema', 'api_schema_check');
  if (current.retested) add('retest', 'retest');
  if (current.reviewed) add('reviewer_attestation', 'reviewer_attestation', 'independent_reviewer_attestation');
  if (current.exported) add('signed_evidence_bundle', 'bundle_export');
  if (records.mfaEnabled) add('mfa_status', 'mfa_status');
  if (records.scopeAuthorized) add('scope_policy', 'scope_gate');
  return evidence;
}

export function deriveSignals(records, current = currentEvidence(records)) {
  return {
    recent_assessment: current.assessments.length > 0,
    hasReviews: current.reviewed,
    hasBundles: current.exported,
    mfa_enabled: Boolean(records.mfaEnabled),
    scope_authorized: Boolean(records.scopeAuthorized),
    no_open_high_findings: current.openHigh === 0,
  };
}

/**
 * "Attested" only when the workspace has current evidence for the control, every signal holds
 * and the audit chain is valid. Otherwise "Unproven".
 */
export function evaluateControl(control, records, auditValid) {
  const current = currentEvidence(records, control.frequency);
  const signals = deriveSignals(records, current);
  // Controls that ask for remediation are not met while a critical or high finding is open
  const required = control.checks.includes('retest') ? [...control.signals, 'no_open_high_findings'] : control.signals;
  const missing = required.filter((signal) => !signals[signal]);
  const evidence = collectEvidence(records, current).filter(
    (e) => control.evidence.includes(e.type) || control.checks.includes(e.source) || control.manual.includes(e.type),
  );
  const automated = control.checks.filter((check) => evidence.some((e) => e.source === check));
  const manual = control.manual.filter((type) => evidence.some((e) => e.type === type));
  const status = auditValid && automated.length + manual.length > 0 && missing.length === 0 ? 'Attested' : 'Unproven';

  const types = [...new Set(evidence.map((e) => e.type))].sort();
  const digestInput = {
    control_id: control.id,
    clause: control.clause,
    status,
    audit_valid: auditValid,
    signals: control.signals,
    evidence: types,
  };
  return {
    control_id: control.id,
    clause: control.clause,
    title: control.title,
    frequency: control.frequency,
    status,
    audit_chain_valid: auditValid,
    satisfied_by: { automated, manual, evidence_types: types.filter((type) => control.evidence.includes(type)) },
    missing_signals: missing,
    evidence,
    digest: crypto.createHash('sha256').update(canonicalJson(digestInput)).digest('hex'),
    digest_input: digestInput,
    evaluated_at: new Date().toISOString(),
  };
}

/** Human-readable evidence-attached line for a control. */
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
  return `Control ${result.control_id} (${result.clause}): UNPROVEN — needs ${controlNeeds(result).join(', ')}.`;
}
