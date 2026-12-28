// Regulatory Control & Auditor Portal routes.
//
// Exposes:
//   GET  /api/controls                 list registry controls
//   POST /api/controls/attest           evaluate controls against current evidence, sign a bundle
//   GET  /api/controls/status           per-control status (Attested/Unproven) + posture score
//   GET  /api/controls/:controlId       one control with its status and digest
//   POST /api/controls/auditor/link     issue a read-only auditor link
//   DELETE /api/controls/auditor/links  revoke all auditor links of the workspace
//   GET  /api/controls/auditor/:token   what the link shows (time-limited, no auth)
//   POST /api/controls/auditor/verify   verify an auditor bundle token independently
//   GET  /api/posture                   regulatory posture score + history
//   GET  /api/drift                     drift alerts vs. previous attestation
//   POST /api/incidents                 log an incident
//   GET  /api/incidents                 list incidents
//   GET  /api/incidents/:id             one incident + its signed report
//   GET  /api/incidents/:id/report      incident report draft (JSON/HTML)
//   GET  /api/controls/crosswalk        one evidence item across frameworks (evidence reuse)
//
// The auditor route is intentionally unauthenticated but protected by an
// unguessable, expiring token and read-only.

import crypto from 'node:crypto';
import {
  ALL_CONTROLS,
  getControlById,
  listControls,
  controlNeeds,
  evaluateControl,
  deriveSignals,
  formatControlEvidence,
  hashControlDefinition,
  CONTROL_REGISTRY_VERSION,
} from '../lib/regulatory_controls.js';
import { buildControlBundle, verifyBundle, bundleDigest } from '../lib/control_bundle.js';
import { canonicalJson, safeEqual } from '../lib/audit_chain.js';
import { loadCompliancePack } from '../lib/compliance_packs.js';
import { PERMISSIONS } from '../lib/permissions.js';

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

export function registerRegulatoryRoutes(app, ctx) {
  const {
    requireAuth,
    workspaceName,
    requirePermission,
    requireMfaIfEnforced,
    visibleValues,
    getVisibleRecord,
    tenants,
    evidenceBundles,
    incidents,
    computeComplianceContext,
    appendAudit,
    commitWorkspaceChanges,
    nowEpoch,
    auditHmacSecret,
  } = ctx;

  const auditorSecret = auditHmacSecret || crypto.randomBytes(32).toString('hex'); // without a key only in development

  // Single evaluation path for every endpoint, over the records of this one workspace.
  async function evaluateTenant(tenantId, controls = ALL_CONTROLS) {
    const records = await computeComplianceContext(tenantId);
    const results = controls.map((control) => evaluateControl(control, records, records.auditValid));
    const attested = results.filter((r) => r.status === 'Attested').length;
    return {
      signals: deriveSignals(records),
      auditValid: records.auditValid,
      results,
      summary: {
        total: results.length,
        attested,
        unproven: results.length - attested,
        posture_score: Math.round((attested / results.length) * 100),
      },
    };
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
        'nrb-crg-2023': listControls('nrb-crg-2023').length,
        'nta-2077': listControls('nta-2077').length,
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
    const tenantId = req.tenant.tenant_id;
    const { signals, auditValid, results, summary } = await evaluateTenant(tenantId, controls);
    const bundle = buildControlBundle({
      tenantId,
      controlResults: results.map((r) => ({ control: getControlById(r.control_id), result: r, evidence: r.evidence })),
      compliancePackId: pack?.pack_id || null,
      jurisdiction: pack?.jurisdiction || null,
      regulator: pack?.regulator || null,
      framework: pack?.framework || null,
      actor: tenantId,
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
      attested_count: summary.attested,
      control_count: summary.total,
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
      summary,
      controls: results.map(formatControlResult),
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
      needs: controlNeeds(r),
      digest: r.digest,
      evidence: r.evidence.map((e) => e.type),
      summary_line: formatControlEvidence(r),
    };
  }

  // ---- Per-control status ------------------------------------------------
  app.get('/api/controls/status', requireAuth, async (req, res) => {
    const { signals, auditValid, results, summary } = await evaluateTenant(req.tenant.tenant_id);
    res.json({
      registry_version: CONTROL_REGISTRY_VERSION,
      audit_chain_valid: auditValid,
      signals,
      summary,
      controls: results.map(formatControlResult),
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
      const linked = new Set([c, ...ALL_CONTROLS.filter((other) => other.evidence.some((e) => c.evidence.includes(e)))].map((x) => x.framework));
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
      note: 'The same evidence can support related controls in other frameworks. An auditor decides whether it is enough.',
    });
  });

  app.get('/api/controls/:controlId', requireAuth, async (req, res) => {
    const control = getControlById(req.params.controlId);
    if (!control) return res.status(404).json({ detail: 'Unknown control' });
    const { results: [result] } = await evaluateTenant(req.tenant.tenant_id, [control]);
    res.json({
      ...result,
      definition_hash: hashControlDefinition(control),
      registry_version: CONTROL_REGISTRY_VERSION,
    });
  });

  // Issue a time-limited, read-only auditor link for a tenant.
  app.post('/api/controls/auditor/link', requireAuth, requirePermission(PERMISSIONS.API_KEY_MANAGE), requireMfaIfEnforced, async (req, res) => {
    const tenantId = req.tenant.tenant_id;
    const b = req.body || {};
    const ttlSeconds = Math.min(60 * 60 * 24 * 30, Math.max(60, (Number(b.valid_hours) || 8) * 3600));
    const payload = {
      tenant_id: tenantId,
      control_ids: Array.isArray(b.control_ids) ? b.control_ids.map(String) : null,
      issued_at: Math.floor(Date.now() / 1000),
      generation: req.tenant.auditor_links ?? 0,
      expires_at: Math.floor(Date.now() / 1000) + ttlSeconds,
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

  app.delete('/api/controls/auditor/links', requireAuth, requirePermission(PERMISSIONS.API_KEY_MANAGE), requireMfaIfEnforced, async (req, res) => {
    const tenant = tenants.get(req.tenant.tenant_id);
    tenants.set(tenant.tenant_id, { ...tenant, auditor_links: (tenant.auditor_links ?? 0) + 1 });
    await appendAudit({ event: 'auditor_links_revoked', target: tenant.tenant_id, tenant_id: tenant.tenant_id, actor: tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ revoked: true, detail: 'All auditor links of this workspace stopped working.' });
  });

  // ---- Auditor Portal (read-only, time-limited link) ----------------------
  app.get('/api/controls/auditor/:token', async (req, res) => {
    const verified = verifyAuditorToken(req.params.token, auditorSecret);
    if (!verified.valid) return res.status(403).json({ valid: false, detail: verified.reason });
    const { payload } = verified;
    const tenantId = payload.tenant_id;

    const tenant = tenants.get(tenantId);
    if (tenant?.status !== 'active') return res.status(403).json({ valid: false, detail: 'This workspace is no longer active' });
    if ((payload.generation ?? 0) !== (tenant.auditor_links ?? 0)) return res.status(403).json({ valid: false, detail: 'This link was revoked' });

    // The state of now, not of the time when the link was issued
    const requested = payload.control_ids?.length ? payload.control_ids.map(getControlById).filter(Boolean) : ALL_CONTROLS;
    const { auditValid, results, summary: { posture_score: _score, ...summary } } = await evaluateTenant(tenantId, requested);

    res.json({
      portal: 'read-only auditor verification',
      issued_at: payload.issued_at,
      expires_at: new Date(payload.expires_at * 1000).toISOString(),
      tenant: workspaceName(tenantId),
      registry_version: CONTROL_REGISTRY_VERSION,
      audit_chain_valid: auditValid,
      summary,
      controls: results.map((r) => ({
        control_id: r.control_id,
        clause: r.clause,
        title: r.title,
        status: r.status,
        satisfied_by: r.satisfied_by,
        digest: r.digest,
        evidence: r.evidence.map((e) => e.type),
      })),
      verification_note:
        'This is the current state as IshAstra sees it. To check a signed control bundle, send its token to POST /api/controls/auditor/verify.',
    });
  });

  app.post('/api/controls/auditor/verify', (req, res) => {
    const token = req.body?.token;
    if (!token) return res.status(400).json({ valid: false, detail: 'token is required' });
    const verified = verifyBundle(token);
    if (!verified.valid) return res.status(400).json({ valid: false, detail: verified.reason });
    const { registry_version: version } = verified.payload;
    const sameRegistry = version === CONTROL_REGISTRY_VERSION; // another version may word its controls differently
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
        definition_hash_matches: control && sameRegistry ? hashControlDefinition(control) === c.control_hash : null,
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
      detail: !allMatch
        ? 'Verification failed: a control digest or definition does not match.'
        : sameRegistry
          ? 'Bundle verified: control digests and registry definitions match.'
          : `Bundle verified: the signature and all control digests match. It uses the control registry ${version}, whose wording has changed since.`,
    });
  });

  // ---- Posture score -----------------------------------------------------
  app.get('/api/posture', requireAuth, async (req, res) => {
    const { auditValid, summary } = await evaluateTenant(req.tenant.tenant_id);
    res.json({
      registry_version: CONTROL_REGISTRY_VERSION,
      posture_score: summary.posture_score,
      summary,
      audit_chain_valid: auditValid,
      generated_at: new Date().toISOString(),
    });
  });

  // ---- Drift alerting ----------------------------------------------------
  app.get('/api/drift', requireAuth, async (req, res) => {
    const tenantId = req.tenant.tenant_id;
    const { auditValid, results, summary } = await evaluateTenant(tenantId);
    const [previous = null] = visibleValues(evidenceBundles, req)
      .filter((b) => b.tenant_id === tenantId && b.controls) // exported evidence bundles have none
      .sort((a, b) => new Date(b.issued_at) - new Date(a.issued_at));

    const alerts = [];
    if (previous) {
      const prevAttested = new Set(previous.controls.filter((c) => c.status === 'Attested').map((c) => c.control_id));
      const nowAttested = new Set(results.filter((r) => r.status === 'Attested').map((r) => r.control_id));
      for (const id of prevAttested) {
        if (getControlById(id) && !nowAttested.has(id)) alerts.push({ control_id: id, type: 'drift_regressed', detail: 'Control was Attested and is now Unproven.' });
      }
      for (const id of nowAttested) {
        if (!prevAttested.has(id)) alerts.push({ control_id: id, type: 'drift_improved', detail: 'Control transitioned to Attested.' });
      }
    } else {
      alerts.push({ control_id: null, type: 'no_prior_attestation', detail: 'Controls were never attested, so there is nothing to compare with.' });
    }
    // Always flag governance triggers.
    if (!auditValid) alerts.push({ control_id: null, type: 'audit_chain_invalid', detail: 'Audit chain is invalid; all attestations are suspect.' });

    res.json({
      generated_at: new Date().toISOString(),
      posture_score: summary.posture_score,
      previous_bundle: previous ? { bundle_id: previous.bundle_id, issued_at: previous.issued_at } : null,
      alert_count: alerts.length,
      alerts,
      summary: {
        drifting: alerts.filter((a) => a.type === 'drift_regressed').length,
        improved: alerts.filter((a) => a.type === 'drift_improved').length,
      },
    });
  });

  // ---- Incidents ---------------------------------------------------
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
    const rec = getVisibleRecord(incidents, req, req.params.id);
    if (!rec) return res.status(404).json({ detail: 'Unknown incident' });
    res.json({ incident: publicIncident(rec), report: buildIncidentReport(rec) });
  });

  app.get('/api/incidents/:id/report', requireAuth, (req, res) => {
    const rec = getVisibleRecord(incidents, req, req.params.id);
    if (!rec) return res.status(404).json({ detail: 'Unknown incident' });
    const format = req.query.format === 'html' ? 'html' : 'json';
    const report = buildIncidentReport(rec);
    if (format === 'html') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.send(renderIncidentReportHtml(report));
    }
    res.json(report);
  });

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
      report_id: `DRAFT-${rec.id}`,
      generated_at: new Date().toISOString(),
      regulator: rec.regulator,
      routing: rec.routing,
      routing_reason:
        rec.routing === 'immediate'
          ? 'Immediate: critical or high severity, or active exposure. Check the deadline of your regulator.'
          : 'Monthly: contained incidents of low or medium severity.',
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
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Incident report draft ${esc(report.report_id)}</title>
<style>body{font-family:system-ui;margin:2rem;max-width:820px;color:#111}h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:1.5rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:6px;text-align:left;vertical-align:top}.hash{word-break:break-all;font-family:monospace;font-size:.8rem}</style></head><body>
<h1>Incident report draft ${esc(report.report_id)}</h1>
<p>Draft. IshAstra does not send this. File it with your regulator yourself.</p>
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
