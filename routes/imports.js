import { computeScopeApprovalHash } from '../lib/approvals.js';
import { recordFinding, setFindingStatus } from '../lib/findings.js';
import { isGenuineProof, PUBLIC_KEY, signProof } from '../lib/fix_proof.js';
import { importScannerResults } from '../lib/importers.js';

const STATEMENTS = {
  still_open: ['open', 'retest_still_open'],
  reported_fixed: ['resolved', 'reported_fixed'],
  risk_accepted: ['risk_accepted', 'retest_risk_accepted'],
  false_positive: ['false_positive', 'retest_false_positive'],
};

export function registerImportRoutes(app, ctx) {
  const {
    isAdmin,
    requireAuth,
    burstRateLimiter,
    executeAssessmentCore,
    findings,
    jobs,
    policies,
    ptaasReviews,
    tenants,
    workspaceName,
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

  app.post('/api/findings/:fingerprint/retest', burstRateLimiter, requireAuth, async (req, res) => {
    const f = getVisibleRecord(findings, req, req.params.fingerprint);
    if (!f) return res.status(404).json({ detail: 'Unknown finding' });
    const b = req.body || {};
    if (b.outcome === undefined) {
      const found = jobs.get(f.job_id);
      if (f.source_tool) return res.status(409).json({ detail: `IshAstra cannot check this finding, because it was imported from ${f.source_tool}. Scan again with that tool, or send an outcome.` });
      if (!found) return res.status(409).json({ detail: 'The assessment that found this is gone. Start a new assessment of the target.' });
      if (found.policy_id && !policies.has(found.policy_id)) return res.status(409).json({ detail: 'The policy of the assessment that found this was deleted. Start a new assessment of the target.' });
      const { job } = await executeAssessmentCore({
        target: f.asset,
        profile: found.profile,
        tenant: tenants.get(f.tenant_id) ?? req.tenant,
        policyId: found.policy_id,
        isPlatformAdmin: isAdmin(req),
        trigger: 'retest',
        retestOf: f.fingerprint,
        asyncMode: true,
      });
      return res.status(202).json(job);
    }
    const outcome = String(b.outcome).trim().toLowerCase();
    if (!Object.hasOwn(STATEMENTS, outcome)) {
      return res.status(400).json({ detail: `outcome must be one of: ${Object.keys(STATEMENTS).join(', ')}. To verify a fix, send no outcome: IshAstra then checks the target again.` });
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
    const [status, verification] = STATEMENTS[outcome];
    if (setFindingStatus(f, status, req)) Object.assign(f, { verification, fix: null });
    f.updated_at = nowEpoch();
    findings.set(f.fingerprint, f);

    await appendAudit({
      event: 'finding_retested',
      target: f.fingerprint,
      outcome,
      waiting: f.closing?.status ?? null,
      evidence_hash: entry.evidence_hash,
      tenant_id: f.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.json({ finding: f, retest: entry });
  });

  app.get('/api/findings/:fingerprint/proof', requireAuth, (req, res) => {
    const f = getVisibleRecord(findings, req, req.params.fingerprint);
    if (!f) return res.status(404).json({ detail: 'Unknown finding' });
    const job = jobs.get(f.fix?.job_id);
    if (f.status !== 'resolved' || !job) {
      return res.status(409).json({ detail: 'There is no proof, because no assessment has confirmed that this is fixed.' });
    }
    const review = Array.from(ptaasReviews.values()).findLast((r) => r.tenant_id === f.tenant_id
      && r.finding_fingerprint === f.fingerprint && r.status === 'verified' && r.updated_at >= f.fix.verified_at);
    res.json(signProof({
      statement: 'A check found this problem. Later the same check ran in full on the same target and did not find it again. This says nothing about other problems.',
      workspace: workspaceName(f.tenant_id),
      finding: f.fingerprint,
      title: f.title,
      severity: f.severity,
      cwe: f.cwe ?? null,
      target: f.asset,
      first_seen: f.first_seen,
      last_seen: f.last_seen,
      fix: f.fix,
      scope: { program: job.scope_snapshot?.program ?? null, sha256: computeScopeApprovalHash(job.scope_snapshot) },
      accepted_by: review ? { reviewer: review.reviewer, credentials: review.reviewer_credentials, at: review.updated_at } : null,
      issued_at: nowEpoch(),
    }));
  });

  app.get('/api/public/signing-key', (_req, res) => res.json({ algorithm: 'Ed25519', public_key: PUBLIC_KEY }));

  app.post('/api/public/proofs/verify', (req, res) => {
    const proof = req.body?.proof;
    if (!isGenuineProof(proof)) {
      return res.json({ valid: false, detail: 'This is not a proof of this installation, or it was changed.' });
    }
    const now = findings.get(proof.finding);
    const stillFixed = Boolean(now?.fix && now.status === 'resolved');
    const detail = stillFixed ? 'This installation issued the proof, and no later assessment found the problem again.'
      : 'This installation issued the proof, but the finding is no longer recorded as fixed. Ask for the current state.';
    res.json({ valid: true, still_fixed: stillFixed, detail, proof });
  });
}
