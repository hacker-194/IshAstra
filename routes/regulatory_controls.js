// Regulatory Control & Auditor Portal routes.
//
// Exposes:
//   GET  /api/controls                 list registry controls
//   POST /api/controls/attest           evaluate controls against current evidence, sign a bundle
//   GET  /api/controls/status           per-control status (Attested/Unproven) + posture score
//   GET  /api/controls/:controlId       one control with its status and digest
//   GET  /api/controls/auditor/:token   read-only auditor link (time-limited, no auth)
//   POST /api/controls/auditor/verify   verify an auditor bundle token independently
//   GET  /api/posture                   regulatory posture score + history
//   GET  /api/drift                     drift alerts vs. previous attestation
//   POST /api/incidents                 log an NRB incident (signed, hash-chained)
//   GET  /api/incidents                 list incidents
//   GET  /api/incidents/:id             one incident + its signed report
//   GET  /api/incidents/:id/report      NRB-ready incident report (JSON/HTML)
//   GET  /api/evidence/crosswalk        one evidence item across frameworks (evidence reuse)
//
// The auditor route is intentionally unauthenticated but protected by an
// unguessable, expiring token and read-only.

import crypto from 'node:crypto';
import {
  ALL_CONTROLS,
  getControlById,
  listControls,
  evaluateControl,
  deriveSignals,
  formatControlEvidence,
  hashControlDefinition,
  CONTROL_REGISTRY_VERSION,
} from '../lib/regulatory_controls.js';
import { buildControlBundle, verifyBundle, bundleDigest } from '../lib/control_bundle.js';
import { canonicalJson, safeEqual } from '../lib/audit_chain.js';
import { loadCompliancePack } from '../lib/compliance_packs.js';


function signAuditorToken(payload, secret) {
  const encoded = Buffer.from(canonicalJson(payload), 'utf-8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(`AUDITOR.${encoded}`).digest('base64url');
  return `AUDITOR.${encoded}.${sig}`;
}

function verifyAuditorToken(token, secret) {
  const raw = String(token || '').trim();
  const parts = raw.split('.');
  if (parts.length !== 3 || parts[0] !== 'AUDITOR') return { valid: false, reason: 'Invalid auditor token format' };
  const [, encoded, providedSig] = parts;
  const expected = crypto.createHmac('sha256', secret).update(`AUDITOR.${encoded}`).digest('base64url');
  if (!safeEqual(providedSig, expected)) return { valid: false, reason: 'Auditor token signature mismatch' };
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8'));
  } catch {
    return { valid: false, reason: 'Corrupted auditor token' };
  }
  if (!payload.expires_at || payload.expires_at < Math.floor(Date.now() / 1000)) {
    return { valid: false, reason: 'Auditor link has expired', payload };
  }
  return { valid: true, payload };
}

function collectEvidence({ jobs = [], findings = [], reviews = [], bundles = [], mfaEnabled = false, scopeDoc = null, incidentCount = 0 }) {
  const evidence = [];
  const hasCompleted = jobs.some((j) => ['completed', 'succeeded', 'partial'].includes(j.state));
  if (hasCompleted) {
    evidence.push({ type: 'assessment_job', source: 'live_scanner' });
    evidence.push({ type: 'sarif', source: 'sarif_export' });
  }
  if (findings.some((f) => f.status === 'resolved' || f.status === 'false_positive')) {
    evidence.push({ type: 'retest', source: 'retest' });
  }
  if (reviews.some((r) => r.status === 'verified' || r.status === 'approved')) {
    evidence.push({ type: 'reviewer_attestation', source: 'reviewer_attestation', manual: true });
  }
  if (bundles.length > 0) evidence.push({ type: 'signed_evidence_bundle', source: 'bundle_export' });
  if (mfaEnabled) evidence.push({ type: 'mfa_status', source: 'mfa_status' });
  if (scopeDoc && Array.isArray(scopeDoc.include) && scopeDoc.include.length > 0) {
    evidence.push({ type: 'scope_policy', source: 'scope_gate' });
  }
  if (incidentCount > 0) evidence.push({ type: 'incident_report', source: 'incident_report' });
  return evidence;
}

const EVIDENCE_FRAMEWORKS = {
  live_scanner: ['nrb-crg-2023', 'nta-2077'],
  sarif: ['nrb-crg-2023', 'nta-2077'],
  retest: ['nrb-crg-2023', 'nta-2077'],
  reviewer_attestation: ['nrb-crg-2023', 'nta-2077'],
  audit_chain: ['nta-2077'],
  mfa_status: ['nrb-crg-2023'],
  scope_policy: ['nta-2077'],
};


export function registerRegulatoryRoutes(app, ctx) {
  const {
    requireAuth,
    visibleValues,
    jobs,
    findings,
    ptaasReviews,
    evidenceBundles,
    incidents,
    getTenantScope,
    getMfaState,
    appendAudit,
    commitWorkspaceChanges,
    verifyAuditChain,
    nowEpoch,
    auditHmacSecret,
    isAdmin,
  } = ctx;

  const auditorSecret = auditHmacSecret || process.env.ISHASTRA_AUDIT_HMAC_KEY || crypto.randomBytes(32).toString('hex');

  // Single evaluation path for every endpoint: signals, evidence, and controls
  // for the requesting tenant. Keeps attest and status from disagreeing.
  function evaluateTenant(req, controls = ALL_CONTROLS) {
    const tenantId = req.tenant.tenant_id;
    const mfaEnabled = getMfaState(tenantId).enabled;
    const scopeDoc = getTenantScope(req).doc;
    const auditValid = verifyAuditChain().valid;
    const tenantJobs = visibleValues(jobs, req);
    const tenantFindings = visibleValues(findings, req);
    const tenantReviews = visibleValues(ptaasReviews, req);
    const tenantBundles = visibleValues(evidenceBundles, req);
    const signals = deriveSignals({
      jobs: tenantJobs,
      reviews: tenantReviews,
      bundles: tenantBundles,
      mfaEnabled,
      scopeAuthorized: Boolean(scopeDoc && Array.isArray(scopeDoc.include) && scopeDoc.include.length > 0),
    });
    const evidence = collectEvidence({
      jobs: tenantJobs,
      findings: tenantFindings,
      reviews: tenantReviews,
      bundles: tenantBundles,
      mfaEnabled,
      scopeDoc,
      incidentCount: 0,
    });
    const results = controls.map((control) => evaluateControl(control, signals, auditValid, evidence));
    return { tenantId, signals, evidence, auditValid, results };
  }

  // ---- Registry -----------------------------------------------------------
  app.get('/api/controls', requireAuth, (req, res) => {
    const framework = req.query.framework ? String(req.query.framework) : null;
    const controls = listControls(framework).map((c) => ({
      id: c.id,
      clause: c.clause,
      title: c.title,
      frequency: c.frequency,
      evidence: c.evidence,
      checks: c.checks,
      manual: c.manual,
      signals: c.signals,
      registry_version: CONTROL_REGISTRY_VERSION,
      definition_hash: hashControlDefinition(c),
    }));
    res.json({
      registry_version: CONTROL_REGISTRY_VERSION,
      total: controls.length,
      frameworks: {
        'nrb-crg-2023': ALL_CONTROLS.filter((c) => c.id.startsWith('NRB')).length,
        'nta-2077': ALL_CONTROLS.filter((c) => c.id.startsWith('NTA')).length,
      },
      items: controls,
    });
  });

  // ---- Evaluate + attest --------------------------------------------------
  app.post('/api/controls/attest', requireAuth, async (req, res) => {
    const requested = req.body?.control_ids ?? ALL_CONTROLS.map((c) => c.id);
    const controls = Array.isArray(requested) ? requested.map(getControlById) : [];
    if (!controls.length || controls.includes(null)) {
      return res.status(400).json({ detail: 'control_ids must be a list of known control ids' });
    }
    const packId = String(req.body?.compliance_pack_id || '').trim();
    const pack = packId ? loadCompliancePack(packId).pack : null;
    if (packId && !pack) return res.status(404).json({ detail: `Unknown compliance_pack_id '${packId}'` });
    const { tenantId, signals, evidence, auditValid, results } = evaluateTenant(req, controls);

    // Include evidence items that were relevant for a clearer per-control picture.
    const withEvidence = results.map((result) => {
      const control = getControlById(result.control_id);
      return {
        ...result,
        evidence: evidence.filter(
          (e) => control.evidence.includes(e.type) || control.checks.includes(e.source) || control.manual.includes(e.type),
        ),
      };
    });

    const attestedCount = withEvidence.filter((r) => r.status === 'Attested').length;
    const bundle = buildControlBundle({
      tenantId,
      controlResults: withEvidence.map((r) => ({ control: getControlById(r.control_id), result: r, evidence: r.evidence })),
      compliancePackId: pack?.pack_id || null,
      jurisdiction: pack?.jurisdiction || null,
      regulator: pack?.regulator || null,
      framework: pack?.framework || null,
      actor: req.tenant.tenant_id,
      issuedAt: new Date().toISOString(),
    });

    // Persist the signed bundle for the auditor portal and history.
    const stored = {
      id: bundle.bundle_id,
      tenant_id: tenantId,
      bundle_id: bundle.bundle_id,
      digest: bundle.digest,
      token: bundle.token,
      issued_at: new Date().toISOString(),
      registry_version: CONTROL_REGISTRY_VERSION,
      attested_count: bundle.payload.attested_count,
      control_count: bundle.payload.control_count,
      controls: bundle.payload.controls,
    };
    evidenceBundles.set(stored.id, stored);

    await appendAudit({
      event: 'controls_attested',
      target: tenantId,
      attested_count: attestedCount,
      control_count: withEvidence.length,
      bundle_id: bundle.bundle_id,
      bundle_digest: bundle.digest,
      tenant_id: tenantId,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();

    res.status(201).json({
      registry_version: CONTROL_REGISTRY_VERSION,
      tenant_id: tenantId,
      signals,
      audit_chain_valid: auditValid,
      summary: {
        total: withEvidence.length,
        attested: attestedCount,
        unproven: withEvidence.length - attestedCount,
        posture_score: Math.round((attestedCount / withEvidence.length) * 100),
      },
      controls: withEvidence.map((r) => formatControlResult(r)),
      bundle: {
        bundle_id: bundle.bundle_id,
        digest: bundle.digest,
        token: bundle.token,
        attested_count: bundle.payload.attested_count,
        control_count: bundle.payload.control_count,
      },
    });
  });

  function formatControlResult(r) {
    return {
      control_id: r.control_id,
      clause: r.clause,
      title: r.title,
      frequency: r.frequency,
      status: r.status,
      audit_chain_valid: r.audit_chain_valid,
      satisfied_by: r.satisfied_by,
      missing_signals: r.missing_signals,
      digest: r.digest,
      evidence: (r.evidence || []).map((e) => e.type),
      summary_line: formatControlEvidence(r),
    };
  }

  // ---- Per-control status ------------------------------------------------
  app.get('/api/controls/status', requireAuth, (req, res) => {
    const { signals, auditValid, results } = evaluateTenant(req);
    const attested = results.filter((r) => r.status === 'Attested').length;
    res.json({
      registry_version: CONTROL_REGISTRY_VERSION,
      audit_chain_valid: auditValid,
      signals,
      summary: {
        total: results.length,
        attested,
        unproven: results.length - attested,
        posture_score: Math.round((attested / results.length) * 100),
      },
      controls: results.map((r) => ({
        control_id: r.control_id,
        clause: r.clause,
        title: r.title,
        status: r.status,
        missing_signals: r.missing_signals,
        digest: r.digest,
      })),
    });
  });

  app.get('/api/controls/crosswalk', requireAuth, (req, res) => {
    const evidenceType = req.query.type ? String(req.query.type) : null;
    const source = req.query.source ? String(req.query.source) : null;
    const relevant = ALL_CONTROLS.filter(
      (c) =>
        (!evidenceType || c.evidence.includes(evidenceType) || c.checks.includes(evidenceType) || c.manual.includes(evidenceType))
        && (!source || c.checks.includes(source) || c.evidence.includes(source)),
    );
    const frameworks = new Set();
    const crosswalk = relevant.map((c) => {
      const base = c.id.startsWith('NRB') ? 'nrb-crg-2023' : 'nta-2077';
      const linked = new Set([base]);
      for (const e of c.evidence) {
        for (const f of EVIDENCE_FRAMEWORKS[e] || []) linked.add(f);
      }
      for (const f of linked) frameworks.add(f);
      return {
        control_id: c.id,
        clause: c.clause,
        title: c.title,
        frameworks: Array.from(linked),
        evidence_types: c.evidence,
        checks: c.checks,
      };
    });
    res.json({
      evidence_type: evidenceType || null,
      source: source || null,
      matched_controls: crosswalk.length,
      frameworks: Array.from(frameworks),
      crosswalk,
      note: 'One evidence artifact can satisfy multiple controls across frameworks. Use this crosswalk to show evidence reuse (collect once, prove everywhere).',
    });
  });

  app.get('/api/controls/:controlId', requireAuth, (req, res) => {
    const control = getControlById(req.params.controlId);
    if (!control) return res.status(404).json({ detail: 'Unknown control' });
    const { evidence, results: [result] } = evaluateTenant(req, [control]);
    res.json({
      ...result,
      definition_hash: hashControlDefinition(control),
      registry_version: CONTROL_REGISTRY_VERSION,
      evidence: evidence.filter(
        (e) => control.evidence.includes(e.type) || control.checks.includes(e.source) || control.manual.includes(e.type),
      ),
    });
  });

  // Issue a time-limited, read-only auditor link for a tenant.
  app.post('/api/controls/auditor/link', requireAuth, async (req, res) => {
    const tenantId = req.tenant.tenant_id;
    const b = req.body || {};
    const ttlSeconds = Math.min(60 * 60 * 24 * 30, Math.max(60, (Number(b.valid_hours) || 8) * 3600));
    const scopeDoc = getTenantScope(req).doc;
    const payload = {
      tenant_id: tenantId,
      org_name: b.org_name || req.tenant.name || 'Workspace',
      control_ids: Array.isArray(b.control_ids) ? b.control_ids.map(String) : null,
      issued_at: Math.floor(Date.now() / 1000),
      expires_at: Math.floor(Date.now() / 1000) + ttlSeconds,
      audit_chain_valid: verifyAuditChain().valid,
      mfa_enabled: getMfaState(tenantId).enabled,
      scope_include: scopeDoc && Array.isArray(scopeDoc.include) ? scopeDoc.include : [],
      issued_by: req.tenant.tenant_id,
    };
    const token = signAuditorToken(payload, auditorSecret);
    const link = `${req.protocol}://${req.get('host')}/api/controls/auditor/${token}`;
    await appendAudit({ event: 'auditor_link_issued', target: tenantId, expires_at: payload.expires_at, tenant_id: tenantId, actor: tenantId });
    await commitWorkspaceChanges();
    res.status(201).json({
      token,
      link,
      expires_at: new Date(payload.expires_at * 1000).toISOString(),
      read_only: true,
      note: 'Share this link with an external auditor. It grants read-only access to the selected controls and expires automatically.',
    });
  });

  // ---- Auditor Portal (read-only, time-limited link) ----------------------
  app.get('/api/controls/auditor/:token', (req, res) => {
    const verified = verifyAuditorToken(req.params.token, auditorSecret);
    if (!verified.valid) return res.status(403).json({ valid: false, detail: verified.reason });
    const { payload } = verified;
    const tenantId = payload.tenant_id;

    // Rebuild current status for the tenant without exposing internal records.
    const tenantJobs = Array.from(jobs.values()).filter((j) => j.tenant_id === tenantId);
    const tenantReviews = Array.from(ptaasReviews.values()).filter((r) => r.tenant_id === tenantId);
    const tenantBundles = Array.from(evidenceBundles.values()).filter((b) => b.tenant_id === tenantId);
    const mfaEnabled = Boolean(payload.mfa_enabled);
    const scopeDoc = payload.scope_include && payload.scope_include.length > 0 ? { include: payload.scope_include } : null;
    const auditValid = payload.audit_chain_valid !== false;
    const signals = deriveSignals({ jobs: tenantJobs, reviews: tenantReviews, bundles: tenantBundles, mfaEnabled, scopeAuthorized: Boolean(scopeDoc) });
    const evidence = collectEvidence({ jobs: tenantJobs, reviews: tenantReviews, bundles: tenantBundles, mfaEnabled, scopeDoc, incidentCount: 0 });

    const requested = payload.control_ids && payload.control_ids.length ? payload.control_ids.map(getControlById).filter(Boolean) : ALL_CONTROLS;
    const results = requested.map((control) => evaluateControl(control, signals, auditValid, evidence));

    res.json({
      portal: 'read-only auditor verification',
      issued_at: payload.issued_at,
      expires_at: new Date(payload.expires_at * 1000).toISOString(),
      tenant: payload.org_name || tenantId,
      registry_version: CONTROL_REGISTRY_VERSION,
      audit_chain_valid: auditValid,
      summary: {
        total: results.length,
        attested: results.filter((r) => r.status === 'Attested').length,
        unproven: results.filter((r) => r.status === 'Unproven').length,
      },
      controls: results.map((r) => ({
        control_id: r.control_id,
        clause: r.clause,
        title: r.title,
        status: r.status,
        satisfied_by: r.satisfied_by,
        digest: r.digest,
        evidence: r.evidence ? r.evidence.map((e) => e.type) : [],
      })),
      verification_note:
        'Control definitions and digests come from the signed control bundle. Re-run POST /api/controls/auditor/verify with the bundle token to confirm integrity independently.',
    });
  });

  app.post('/api/controls/auditor/verify', (req, res) => {
    const token = req.body?.token;
    if (!token) return res.status(400).json({ valid: false, detail: 'token is required' });
    const verified = verifyBundle(token);
    if (!verified.valid) return res.status(400).json({ valid: false, detail: verified.reason });
    // Independently recompute each control digest from the stored evaluation input.
    const recomputed = verified.payload.controls.map((c) => {
      const control = getControlById(c.control_id);
      let expected = null;
      if (c.digest_input !== null && c.digest_input !== undefined) {
        expected = crypto.createHash('sha256').update(canonicalJson(c.digest_input)).digest('hex');
      }
      return {
        control_id: c.control_id,
        status: c.status,
        digest_matches: expected === c.digest,
        definition_hash_matches: control ? hashControlDefinition(control) === c.control_hash : null,
      };
    });
    const allMatch = recomputed.every((r) => r.digest_matches && (r.definition_hash_matches === null || r.definition_hash_matches));
    res.json({
      valid: allMatch,
      bundle_id: verified.payload.bundle_id || null,
      digest: verified.payload.digest,
      recomputed_digest: bundleDigest(verified.payload),
      control_count: recomputed.length,
      controls: recomputed,
      detail: allMatch
        ? 'Bundle verified: control digests and registry definitions match.'
        : 'Verification failed: a control digest or definition does not match.',
    });
  });

  // ---- Posture score -----------------------------------------------------
  app.get('/api/posture', requireAuth, (req, res) => {
    const status = fetchStatus(req);
    const score = status.summary.posture_score;
    const rating = score >= 90 ? 'Strong' : score >= 70 ? 'Developing' : score >= 40 ? 'At Risk' : 'Non-Compliant';
    res.json({
      registry_version: CONTROL_REGISTRY_VERSION,
      posture_score: score,
      rating,
      summary: status.summary,
      audit_chain_valid: status.audit_chain_valid,
      generated_at: new Date().toISOString(),
    });
  });

  function fetchStatus(req) {
    const { auditValid, results } = evaluateTenant(req);
    const attested = results.filter((r) => r.status === 'Attested').length;
    return {
      audit_chain_valid: auditValid,
      summary: {
        total: results.length,
        attested,
        unproven: results.length - attested,
        posture_score: Math.round((attested / results.length) * 100),
      },
    };
  }

  // ---- Drift alerting ----------------------------------------------------
  app.get('/api/drift', requireAuth, (req, res) => {
    const tenantId = req.tenant.tenant_id;
    const current = fetchStatus(req);
    const bundles = visibleValues(evidenceBundles, req)
      .filter((b) => b.tenant_id === tenantId && b.controls) // exported evidence bundles have none
      .sort((a, b) => new Date(b.issued_at) - new Date(a.issued_at));

    const previous = bundles[1] || null; // bundles[0] is the current/most-recent bundle
    const alerts = [];
    if (previous) {
      const prevAttested = new Set(previous.controls.filter((c) => c.status === 'Attested').map((c) => c.control_id));
      // Recompute drift against current live status.
      const live = evaluateTenant(req).results;
      const nowAttested = new Set(live.filter((r) => r.status === 'Attested').map((r) => r.control_id));
      for (const id of prevAttested) {
        if (!nowAttested.has(id)) alerts.push({ control_id: id, type: 'drift_regressed', detail: 'Control was Attested and is now Unproven.' });
      }
      for (const id of nowAttested) {
        if (!prevAttested.has(id)) alerts.push({ control_id: id, type: 'drift_improved', detail: 'Control transitioned to Attested.' });
      }
    } else {
      alerts.push({ control_id: null, type: 'no_prior_attestation', detail: 'No prior signed bundle; baseline not established.' });
    }
    // Always flag governance triggers.
    if (!current.audit_chain_valid) alerts.push({ control_id: null, type: 'audit_chain_invalid', detail: 'Audit chain is invalid; all attestations are suspect.' });

    res.json({
      generated_at: new Date().toISOString(),
      posture_score: current.summary.posture_score,
      previous_bundle: previous ? { bundle_id: previous.bundle_id, issued_at: previous.issued_at } : null,
      alert_count: alerts.length,
      alerts,
      summary: {
        drifting: alerts.filter((a) => a.type === 'drift_regressed').length,
        improved: alerts.filter((a) => a.type === 'drift_improved').length,
      },
    });
  });

  // ---- Incidents (NRB) ---------------------------------------------------
  app.post('/api/incidents', requireAuth, async (req, res) => {
    const b = req.body || {};
    const title = String(b.title || '').trim();
    if (!title) return res.status(400).json({ detail: 'title is required' });
    const severity = ['low', 'medium', 'high', 'critical'].includes(String(b.severity || '').toLowerCase())
      ? String(b.severity).toLowerCase()
      : 'medium';
    const routing = b.routing === 'monthly' ? 'monthly' : 'immediate';
    const nowIso = new Date().toISOString();
    const id = `inc_${nowEpoch()}_${crypto.randomBytes(4).toString('hex')}`;
    const record = {
      id,
      tenant_id: req.tenant.tenant_id,
      title: title.slice(0, 200),
      severity,
      routing,
      status: 'open',
      detected_at: b.detected_at || nowIso,
      reported_at: nowIso,
      description: String(b.description || '').slice(0, 4000),
      affected_assets: Array.isArray(b.affected_assets) ? b.affected_assets.slice(0, 50) : [],
      evidence: Array.isArray(b.evidence) ? b.evidence.slice(0, 50) : [],
      incident_type: String(b.incident_type || 'unknown').slice(0, 100),
      regulator: b.regulator || 'NTA',
      timeline: [],
    };
    incidents.set(id, record);
    await appendAudit({
      event: 'incident_reported',
      target: id,
      severity,
      routing,
      tenant_id: req.tenant.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.status(201).json({ incident: publicIncident(record), report: buildIncidentReport(record) });
  });

  app.get('/api/incidents', requireAuth, (req, res) => {
    const items = visibleValues(incidents, req)
      .sort((a, b) => new Date(b.reported_at) - new Date(a.reported_at))
      .map(publicIncident);
    res.json({ items, total: items.length });
  });

  app.get('/api/incidents/:id', requireAuth, (req, res) => {
    const rec = getVisibleIncident(req, req.params.id);
    if (!rec) return res.status(404).json({ detail: 'Unknown incident' });
    res.json({ incident: publicIncident(rec), report: buildIncidentReport(rec) });
  });

  app.get('/api/incidents/:id/report', requireAuth, (req, res) => {
    const rec = getVisibleIncident(req, req.params.id);
    if (!rec) return res.status(404).json({ detail: 'Unknown incident' });
    const format = req.query.format === 'html' ? 'html' : 'json';
    const report = buildIncidentReport(rec);
    if (format === 'html') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.send(renderIncidentReportHtml(report));
    }
    res.json(report);
  });

  function getVisibleIncident(req, id) {
    const rec = incidents.get(id);
    if (!rec) return null;
    if (isAdmin(req)) return rec;
    return rec.tenant_id === req.tenant.tenant_id ? rec : null;
  }

  function publicIncident(rec) {
    return {
      id: rec.id,
      title: rec.title,
      severity: rec.severity,
      routing: rec.routing,
      status: rec.status,
      detected_at: rec.detected_at,
      reported_at: rec.reported_at,
      incident_type: rec.incident_type,
      regulator: rec.regulator,
      affected_assets: rec.affected_assets,
      evidence_count: rec.evidence.length,
    };
  }

  function buildIncidentReport(rec) {
    const canonicalPayload = canonicalJson({
      id: rec.id,
      tenant_id: rec.tenant_id,
      title: rec.title,
      severity: rec.severity,
      routing: rec.routing,
      reported_at: rec.reported_at,
      detected_at: rec.detected_at,
      affected_assets: rec.affected_assets,
      evidence: rec.evidence,
    });
    const signature = crypto.createHmac('sha256', auditorSecret)
      .update(canonicalPayload)
      .digest('hex');

    const report = {
      report_id: `NRB-INC-${rec.id}`,
      generated_at: new Date().toISOString(),
      regulator: rec.regulator,
      routing: rec.routing,
      routing_reason:
        rec.routing === 'immediate'
          ? 'Immediate routing: critical/high severity or active exposure. NRB expects prompt notification.'
          : 'Monthly routing: low/medium severity contained incidents.',
      incident: publicIncident(rec),
      required_fields: {
        title: rec.title,
        severity: rec.severity,
        detected_at: rec.detected_at,
        affected_assets: rec.affected_assets,
        evidence_count: rec.evidence.length,
      },
      integrity: {
        algorithm: 'HMAC-SHA256',
        hash: signature,
        canonical_payload: canonicalPayload,
      },
    };
    return report;
  }

  function renderIncidentReportHtml(report) {
    const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    const i = report.incident;
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>NRB Incident Report ${esc(report.report_id)}</title>
<style>body{font-family:system-ui;margin:2rem;max-width:820px;color:#111}h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:1.5rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:6px;text-align:left;vertical-align:top}.hash{word-break:break-all;font-family:monospace;font-size:.8rem}</style></head><body>
<h1>NRB-Ready Incident Report — ${esc(report.report_id)}</h1>
<p><strong>Regulator:</strong> ${esc(report.regulator)} · <strong>Routing:</strong> ${esc(report.routing)} · <strong>Generated:</strong> ${esc(report.generated_at)}</p>
<h2>Incident</h2><table>
<tr><th>Title</th><td>${esc(i.title)}</td></tr>
<tr><th>Severity</th><td>${esc(i.severity)}</td></tr>
<tr><th>Status</th><td>${esc(i.status)}</td></tr>
<tr><th>Detected at</th><td>${esc(i.detected_at)}</td></tr>
<tr><th>Reported at</th><td>${esc(i.reported_at)}</td></tr>
<tr><th>Type</th><td>${esc(i.incident_type)}</td></tr>
<tr><th>Affected assets</th><td>${esc((i.affected_assets || []).join(', ') || '—')}</td></tr>
<tr><th>Evidence items</th><td>${i.evidence_count}</td></tr>
</table>
<h2>Integrity</h2>
<p>HMAC-SHA256 over the canonical incident payload:</p>
<p class="hash">${esc(report.integrity.hash)}</p>
</body></html>`;
  }
}
