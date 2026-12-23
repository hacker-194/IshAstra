import { recordFinding } from '../lib/findings.js';
import { importScannerResults } from '../lib/importers.js';

const VALID_RETEST_OUTCOMES = new Set(['still_open', 'verified_fixed', 'risk_accepted', 'false_positive']);

export function registerImportRoutes(app, ctx) {
  const {
    requireAuth,
    findings,
    getVisibleRecord,
    appendAudit,
    commitWorkspaceChanges,
    sha256Hex,
    nowEpoch,
  } = ctx;

  app.post('/api/imports/findings', requireAuth, async (req, res) => {
    const b = req.body || {};
    const parsed = importScannerResults({
      format: b.format,
      content: b.content,
      tenantId: req.tenant.tenant_id,
    });
    if (!parsed.ok) {
      return res.status(parsed.status).json({ detail: parsed.detail });
    }

    const updated = parsed.items.filter((item) => findings.has(item.fingerprint)).length;
    const created = parsed.count - updated;
    const items = parsed.items.map((item) => recordFinding(findings.get(item.fingerprint), item, nowEpoch()));
    findings.setMany(items.map((item) => [item.fingerprint, item]));

    await appendAudit({
      event: 'scanner_results_imported',
      target: parsed.format,
      source_file_sha256: parsed.source_file_sha256,
      imported_count: parsed.count,
      created,
      updated,
      tenant_id: req.tenant.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();

    res.status(201).json({
      format: parsed.format,
      source_file_sha256: parsed.source_file_sha256,
      imported: parsed.count,
      created,
      updated,
      items,
    });
  });

  app.post('/api/findings/:fingerprint/retest', requireAuth, async (req, res) => {
    const f = getVisibleRecord(findings, req, req.params.fingerprint);
    if (!f) return res.status(404).json({ detail: 'Unknown finding' });
    const b = req.body || {};
    const outcome = String(b.outcome || '').trim().toLowerCase();
    if (!VALID_RETEST_OUTCOMES.has(outcome)) {
      return res.status(400).json({ detail: `outcome must be one of: ${Array.from(VALID_RETEST_OUTCOMES).join(', ')}` });
    }
    const evidenceText = String(b.evidence || '').trim();
    const entry = {
      outcome,
      note: String(b.note || '').trim().slice(0, 1000),
      evidence_hash: evidenceText ? sha256Hex(evidenceText) : null,
      retested_by: req.user?.email || req.tenant.tenant_id,
      retested_at: nowEpoch(),
    };
    f.retest_history = Array.isArray(f.retest_history) ? f.retest_history : [];
    f.retest_history.push(entry);
    if (outcome === 'verified_fixed') {
      f.status = 'resolved';
      f.verification = 'retest_verified_fixed';
    } else if (outcome === 'false_positive') {
      f.status = 'false_positive';
      f.verification = 'retest_false_positive';
    } else if (outcome === 'risk_accepted') {
      f.status = 'risk_accepted';
      f.verification = 'retest_risk_accepted';
    } else {
      f.status = 'open';
      f.verification = 'retest_still_open';
    }
    f.updated_at = nowEpoch();
    findings.set(f.fingerprint, f);

    await appendAudit({
      event: 'finding_retested',
      target: f.fingerprint,
      outcome,
      evidence_hash: entry.evidence_hash,
      tenant_id: f.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.json({ finding: f, retest: entry });
  });
}
