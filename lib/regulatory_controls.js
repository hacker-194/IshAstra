// Regulatory Control Registry & Attestation engine.
//
// The clauses of the two Nepali frameworks in compliance.js as machine-readable "Controls". Each control
// names the automated checks and manual attestations that support it. A control is "Attested" only when
// evidence covers it and the audit chain is valid; otherwise it is "Unproven".
//
// Changing a control's definition changes its hash: raise CONTROL_REGISTRY_VERSION with it, so that
// bundles signed before are checked by their signature only.

import crypto from 'node:crypto';
import { canonicalJson } from './audit_chain.js';
import { currentEvidence, getFrameworkById } from './compliance.js';

export const CONTROL_REGISTRY_VERSION = 'nrbnta-2026.2';

const SCAN = { evidence: ['assessment_job', 'sarif'], checks: ['live_scanner'], manual: [], signals: ['recent_assessment'] };
const PENTEST = { evidence: ['assessment_job', 'reviewer_attestation'], checks: ['live_scanner'], manual: ['reviewer_attestation'], signals: ['recent_assessment', 'hasReviews'] };
const FIX = { evidence: ['retest'], checks: ['retest'], manual: [], signals: ['recent_assessment'] };
const AUDIT = { evidence: ['reviewer_attestation', 'signed_evidence_bundle'], checks: ['bundle_export'], manual: ['reviewer_attestation'], signals: ['hasReviews', 'hasBundles'] };

const SUPPORT = {
  'NRB-CRG-141': { evidence: ['reviewer_attestation'], checks: ['independent_reviewer_attestation'], manual: ['reviewer_attestation'], signals: ['hasReviews'] },
  'NRB-CRG-143': FIX,
  'NRB-CRG-145': SCAN,
  'NRB-CRG-146-147': SCAN,
  'NRB-CRG-155-156': PENTEST,
  'NRB-CRG-159': { evidence: ['mobile_manifest_review', 'api_schema'], checks: ['mobile_manifest_review', 'api_schema_check'], manual: [], signals: ['recent_assessment'] },
  'NTA-2077-C31': PENTEST,
  'NTA-2077-C49': SCAN,
  'NTA-2077-C53': { ...AUDIT, signals: [...AUDIT.signals, 'report_to_regulator'] },
  'NTA-2077-C54': { ...PENTEST, evidence: [...PENTEST.evidence, 'retest'], checks: [...PENTEST.checks, 'retest'] },
  'NTA-2077-C55': { ...AUDIT, signals: [...AUDIT.signals, 'designated_auditor_report'] },
  'NTA-2077-C56': FIX,
};

export const ALL_CONTROLS = ['nrb-crg-2023', 'nta-2077'].flatMap((framework) => getFrameworkById(framework).controls
  .map(({ id, clause, title, frequency }) => ({ id, framework, clause, title, frequency, ...SUPPORT[id] })));

const FRAMEWORK_BY_CONTROL_ID = new Map(ALL_CONTROLS.map((c) => [c.id, c]));

export function getControlById(id) {
  return FRAMEWORK_BY_CONTROL_ID.get(String(id)) || null;
}

export function listControls(frameworkId = null) {
  return frameworkId ? ALL_CONTROLS.filter((c) => c.framework === frameworkId) : ALL_CONTROLS;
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
  no_open_high_findings: 'no open critical or high finding',
  fixes_confirmed: 'a new check of every finding that was reported as fixed',
  // No record of a workspace can show these, so deriveSignals never sets them
  report_to_regulator: 'the report to NTA, which IshAstra cannot see',
  designated_auditor_report: 'the report of a designated auditor, which IshAstra cannot see',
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
  const checks = getControlById(result.control_id).checks.filter((check) => !result.satisfied_by.automated.includes(check));
  return [...needs, ...checks.map((check) => CHECKS[check]).filter(Boolean)];
}

/** The evidence that a workspace has for a control with this frequency. */
function collectEvidence(current) {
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
  return evidence;
}

export function deriveSignals(records, current = currentEvidence(records)) {
  return {
    recent_assessment: current.assessments.length > 0,
    hasReviews: current.reviewed,
    hasBundles: current.exported,
    no_open_high_findings: current.openHigh === 0,
    fixes_confirmed: current.unconfirmed === 0,
  };
}

/**
 * "Attested" only when the workspace has current evidence for the control, every signal holds
 * and the audit chain is valid. Otherwise "Unproven".
 */
export function evaluateControl(control, records, auditValid) {
  const current = currentEvidence(records, control.frequency);
  const signals = deriveSignals(records, current);
  // The same demands as evaluateFrameworkCoverage: a test in tests/statements.test.js compares the two
  const required = new Set([...control.signals, 'recent_assessment']);
  if (control.signals.includes('recent_assessment')) required.add('no_open_high_findings');
  if (control.checks.includes('retest')) required.add('fixes_confirmed');
  const missing = [...required].filter((signal) => !signals[signal]);
  const evidence = collectEvidence(current).filter(
    (e) => control.evidence.includes(e.type) || control.checks.includes(e.source) || control.manual.includes(e.type),
  );
  const automated = control.checks.filter((check) => evidence.some((e) => e.source === check));
  const manual = control.manual.filter((type) => evidence.some((e) => e.type === type));
  const complete = automated.length === control.checks.length && manual.length === control.manual.length;
  const status = auditValid && complete && missing.length === 0 ? 'Attested' : 'Unproven';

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
    return `Control ${result.control_id} (${result.clause}): evidence attached, ${parts.join('; ')}.`;
  }
  return `Control ${result.control_id} (${result.clause}): unproven, needs ${controlNeeds(result).join(', ')}.`;
}
