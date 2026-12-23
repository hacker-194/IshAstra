import crypto from 'node:crypto';
import {
  COMPLIANCE_FRAMEWORKS,
  evaluateFrameworkCoverage,
  formatBikramSambat,
  getFrameworkById,
  verifyComplianceAccuracy,
} from '../lib/compliance.js';
import { safeEqual } from '../lib/audit_chain.js';
import { verifyBundle, bundleDigest } from '../lib/control_bundle.js';
import {
  compliancePackCatalogue,
  evidenceMetadataForPack,
  loadCompliancePack,
} from '../lib/compliance_packs.js';
export function registerComplianceRoutes(app, ctx) {
  const {
    appVersion,
    requireAuth,
    requirePlanTier,
    isAdmin,
    computeComplianceContext,
    verifyAuditChain,
    getVisibleAuditLogs,
    getLastAuditHash,
    platformSettings,
    signManifest,
    appendAudit,
    commitWorkspaceChanges,
    visibleValues,
    getVisibleRecord,
    jobs,
    findings,
    getTenantScope,
    evidenceBundles,
    ptaasReviews,
    getTenantRetestCredits,
    setTenantRetestCredits,
    validReviewStatuses,
    sha256Hex,
    nowEpoch,
  } = ctx;

  app.get('/api/compliance/overview', requireAuth, (req, res) => {
    const region = String(req.query.region || 'all').toLowerCase();
    const compCtx = computeComplianceContext(req);
    const list = COMPLIANCE_FRAMEWORKS
      .filter((f) => region === 'all' || f.region === region)
      .map((f) => evaluateFrameworkCoverage(f, compCtx));

    res.json({
      frameworks_count: list.length,
      controls_count: list.reduce((s, f) => s + f.controls, 0),
      passing_count: list.reduce((s, f) => s + f.passing, 0),
      failing_count: list.reduce((s, f) => s + f.failing, 0),
      pending_count: list.reduce((s, f) => s + f.pending, 0),
      accuracy_verified: verifyComplianceAccuracy().valid,
      bs_date_en: formatBikramSambat(new Date(), 'en'),
      bs_date_ne: formatBikramSambat(new Date(), 'ne'),
      frameworks: list,
    });
  });

  app.get('/api/compliance/packs', requireAuth, (_req, res) => {
    res.json(compliancePackCatalogue());
  });

  app.post('/api/compliance/packs/load', requireAuth, (req, res) => {
    const packId = String(req.body?.pack_id || '').trim();
    if (!packId) return res.status(400).json({ detail: 'pack_id is required' });
    const loaded = loadCompliancePack(packId);
    if (!loaded.ok) return res.status(404).json({ valid: false, detail: loaded.error });
    res.json({
      valid: true,
      pack: loaded.pack,
      legal_review_required: loaded.pack.legal_review?.required === true,
      legally_reviewed: Boolean(loaded.pack.legal_review?.reviewer),
    });
  });

  app.get('/api/evidence/verify/offline', requireAuth, (req, res) => {
    const token = String(req.query.bundle || '').trim();
    if (!token) return res.status(400).json({ valid: false, detail: 'bundle query parameter is required' });
    const checked = verifyBundle(token);
    if (!checked.valid) return res.status(400).json(checked);
    const metadata = checked.payload.compliance_pack_id
      ? evidenceMetadataForPack(loadCompliancePack(checked.payload.compliance_pack_id).pack)
      : null;
    res.json({
      valid: true,
      bundle_format: checked.bundle_format,
      tenant_id: checked.payload.tenant_id,
      compliance_pack_id: checked.payload.compliance_pack_id || null,
      jurisdiction: checked.payload.jurisdiction || metadata?.jurisdiction || 'Nepal',
      regulator: checked.payload.regulator || metadata?.regulator || 'Nepal Rastra Bank / NTA (as applicable)',
      control_count: checked.payload.control_count,
      attested_count: checked.payload.attested_count,
      recomputable_digest: bundleDigest(checked.payload),
      detail: 'Offline signature and payload digest verified with the bundle key.',
    });
  });

  app.get('/api/compliance/verify', requireAuth, (_req, res) => {
    res.json(verifyComplianceAccuracy());
  });

  app.get('/api/compliance/evidence-pack/:id', requireAuth, requirePlanTier('standard'), async (req, res) => {
    const fw = getFrameworkById(req.params.id);
    if (!fw) return res.status(404).json({ detail: 'Framework not found' });
    const locale = req.query.locale === 'ne' ? 'ne' : 'en';
    const evaluated = evaluateFrameworkCoverage(fw, computeComplianceContext(req));
    const generatedIso = new Date().toISOString();
    const chainStatus = verifyAuditChain();
    const visibleAuditCount = getVisibleAuditLogs(req).length;
    const pack = {
      schema: 'ishastra-compliance-evidence-v2',
      product: locale === 'ne' ? 'इशअस्त्र (IshAstra)' : 'IshAstra',
      version: appVersion,
      locale,
      generated_at: generatedIso,
      generated_bs: formatBikramSambat(generatedIso, locale),
      residency_region: platformSettings.residency_region,
      disclaimer: locale === 'ne'
        ? 'यो नियन्त्रण नक्साङ्कन सूचनाको लागि मात्र हो; औपचारिक नियामकीय प्रमाणीकरणको लागि अधिकृत लेखापरीक्षकको हस्ताक्षर आवश्यक हुन्छ।'
        : 'Control mapping is informational evidence — formal regulatory acceptance requires an accredited/designated auditor sign-off.',
      framework: evaluated,
      audit_chain: {
        valid: chainStatus.valid,
        length: visibleAuditCount,
        detail: isAdmin(req) ? chainStatus.detail : `Verified workspace entries (${visibleAuditCount})`,
      },
      latest_audit_hash: getLastAuditHash(),
    };
    const signature = signManifest(pack);
    await appendAudit({
      event: 'compliance_pack_exported',
      target: fw.id,
      locale,
      tenant_id: req.tenant.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.json({ pack, signature, algorithm: 'HMAC-SHA256' });
  });

  app.post('/api/evidence/generate', requireAuth, async (req, res) => {
    const target = String(req.body?.target || '').trim();
    const jobId = String(req.body?.job_id || '').trim();
    const frameworkId = String(req.body?.framework_id || 'nta-2077').trim();
    const locale = req.body?.locale === 'ne' ? 'ne' : 'en';

    const visibleJobsList = visibleValues(jobs, req);
    const job = jobId
      ? getVisibleRecord(jobs, req, jobId)
      : (target ? visibleJobsList.reverse().find((j) => j.target === target) : visibleJobsList.pop());
    if (!job) {
      return res.status(404).json({ detail: 'No assessment job found. Run an assessment first.' });
    }

    const fw = getFrameworkById(frameworkId) || getFrameworkById('nta-2077');
    const packId = String(req.body?.compliance_pack_id || '').trim() || null;
    const metadata = packId ? evidenceMetadataForPack(loadCompliancePack(packId).pack) : null;
    if (packId && !metadata) {
      return res.status(404).json({ detail: `Unknown compliance_pack_id '${packId}'` });
    }
    const members = {
      'scope.json': JSON.stringify(getTenantScope(req).doc || {}, null, 2),
      'assessment.json': JSON.stringify({ id: job.id, target: job.target, profile: job.profile, state: job.state, verdict: job.verdict, findings_count: job.findings.length }, null, 2),
      'findings.json': JSON.stringify(job.findings || [], null, 2),
      'compliance.json': JSON.stringify(evaluateFrameworkCoverage(fw, computeComplianceContext(req)), null, 2),
    };
    const memberDigests = Object.fromEntries(Object.entries(members).map(([k, v]) => [k, sha256Hex(v)]));
    const manifest = {
      bundle_id: `bnd_${crypto.randomBytes(6).toString('hex')}`,
      product: locale === 'ne' ? 'इशअस्त्र (IshAstra)' : 'IshAstra',
      brand_header: 'IshAstra',
      version: appVersion,
      job_id: job.id,
      target: job.target,
      framework_id: fw.id,
      locale,
      residency_region: platformSettings.residency_region,
      generated_at: new Date().toISOString(),
      compliance_pack_id: metadata?.compliance_pack_id || null,
      jurisdiction: metadata?.jurisdiction || 'Nepal',
      regulator: metadata?.regulator || 'Nepal Rastra Bank / NTA (as applicable)',
      framework: metadata?.framework || null,
      framework_version: metadata?.framework_version || null,
      pack_status: metadata?.pack_status || null,
      legally_reviewed: metadata?.legally_reviewed || false,
      generated_bs: formatBikramSambat(new Date(), locale),
      audit_chain_hash: getLastAuditHash(),
      member_digests: memberDigests,
    };
    const signature = signManifest(manifest);
    const bundle = {
      manifest,
      tenant_id: req.tenant.tenant_id,
      members,
      signature,
      algorithm: 'HMAC-SHA256',
      size_bytes: Buffer.byteLength(JSON.stringify({ manifest, members, signature })),
    };
    evidenceBundles.set(manifest.bundle_id, bundle);
    await appendAudit({ event: 'evidence_bundle_generated', target: manifest.bundle_id, job_id: job.id, framework_id: fw.id, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(201).json(bundle);
  });

  app.get('/api/evidence', requireAuth, (req, res) => {
    const exported = visibleValues(evidenceBundles, req).filter((b) => b.manifest); // attested control bundles have none
    const items = exported.reverse().map((b) => ({
      bundle_id: b.manifest.bundle_id,
      job_id: b.manifest.job_id,
      target: b.manifest.target,
      framework_id: b.manifest.framework_id,
      brand_header: b.manifest.brand_header,
      locale: b.manifest.locale,
      residency_region: b.manifest.residency_region,
      generated_at: b.manifest.generated_at,
      generated_bs: b.manifest.generated_bs,
      size_bytes: b.size_bytes,
      signature_preview: b.signature.slice(0, 16),
    }));
    res.json({ items, total: items.length });
  });

  app.get('/api/evidence/:bundleId', requireAuth, (req, res) => {
    const bundle = getVisibleRecord(evidenceBundles, req, req.params.bundleId);
    if (!bundle) return res.status(404).json({ detail: 'Evidence bundle not found' });
    res.json(bundle);
  });

  app.post('/api/evidence/verify', requireAuth, (req, res) => {
    const bundle = req.body?.bundle || req.body;
    if (!bundle || !bundle.manifest || !bundle.members || !bundle.signature) {
      return res.status(400).json({ valid: false, detail: 'Bundle must contain manifest, members, and signature' });
    }
    const expectedSig = signManifest(bundle.manifest);
    const sigValid = safeEqual(expectedSig, String(bundle.signature));
    const digestErrors = [];
    const digests = bundle.manifest.member_digests || {};
    for (const [name, expectedHash] of Object.entries(digests)) {
      const content = bundle.members[name];
      if (typeof content !== 'string') {
        digestErrors.push(`Missing member: ${name}`);
        continue;
      }
      const actualHash = sha256Hex(content);
      if (!safeEqual(actualHash, expectedHash)) {
        digestErrors.push(`Digest mismatch for ${name}`);
      }
    }
    const valid = sigValid && digestErrors.length === 0;
    res.json({
      valid,
      signature_valid: sigValid,
      member_errors: digestErrors,
      checked_at: new Date().toISOString(),
      detail: valid
        ? 'Offline integrity check passed: manifest signature and all SHA-256 member digests match.'
        : (!sigValid ? 'TAMPERED: manifest signature mismatch.' : `TAMPERED: ${digestErrors.join('; ')}`),
    });
  });

  app.get('/api/ptaas/reviews', requireAuth, requirePlanTier('pro'), (req, res) => {
    const items = visibleValues(ptaasReviews, req).reverse();
    res.json({ items, total: items.length, retest_credits: getTenantRetestCredits(req.tenant.tenant_id) });
  });

  app.post('/api/ptaas/reviews', requireAuth, requirePlanTier('pro'), async (req, res) => {
    const b = req.body || {};
    const findingFp = String(b.finding_fingerprint || '').trim();
    const reviewer = String(b.reviewer || '').trim();
    if (!reviewer) return res.status(400).json({ detail: 'Reviewer name or email is required' });
    if (findingFp && !getVisibleRecord(findings, req, findingFp)) {
      return res.status(404).json({ detail: 'Unknown finding' });
    }
    const id = `rev_${crypto.randomBytes(5).toString('hex')}`;
    const review = {
      id,
      tenant_id: req.tenant.tenant_id,
      finding_fingerprint: findingFp || null,
      job_id: String(b.job_id || '').trim() || null,
      target: String(b.target || getTenantScope(req).doc?.include?.[0] || 'workspace').trim(),
      reviewer,
      reviewer_credentials: String(b.reviewer_credentials || 'Independent Security Tester').trim(),
      status: validReviewStatuses.has(b.status) ? b.status : 'pending_review',
      exploitability_notes: String(b.exploitability_notes || '').trim(),
      attestation_hash: null,
      retest_used: false,
      created_at: nowEpoch(),
      updated_at: nowEpoch(),
    };
    ptaasReviews.set(id, review);
    await appendAudit({ event: 'ptaas_review_created', target: id, reviewer, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(201).json(review);
  });

  app.patch('/api/ptaas/reviews/:id', requireAuth, requirePlanTier('pro'), async (req, res) => {
    const review = getVisibleRecord(ptaasReviews, req, req.params.id);
    if (!review) return res.status(404).json({ detail: 'Review item not found' });
    const b = req.body || {};
    if (typeof b.exploitability_notes === 'string') review.exploitability_notes = b.exploitability_notes.trim();
    if (typeof b.reviewer === 'string' && b.reviewer.trim()) review.reviewer = b.reviewer.trim();
    if (typeof b.reviewer_credentials === 'string') review.reviewer_credentials = b.reviewer_credentials.trim();
    if (typeof b.status === 'string' && validReviewStatuses.has(b.status)) {
      if (b.status === 'retest_requested' && !review.retest_used) {
        const creditTenant = review.tenant_id || req.tenant.tenant_id;
        const credits = getTenantRetestCredits(creditTenant);
        if (credits <= 0) {
          return res.status(402).json({ detail: 'No retest credits remaining. Upgrade plan or add credits.' });
        }
        setTenantRetestCredits(creditTenant, credits - 1);
        review.retest_used = true;
      }
      review.status = b.status;
    }
    review.updated_at = nowEpoch();
    if (review.status === 'verified' || review.status === 'false_positive' || review.status === 'risk_accepted') {
      review.attestation_hash = signManifest({
        id: review.id,
        reviewer: review.reviewer,
        credentials: review.reviewer_credentials,
        status: review.status,
        notes: review.exploitability_notes,
        updated_at: review.updated_at,
      });
      if (review.finding_fingerprint) {
        const f = getVisibleRecord(findings, req, review.finding_fingerprint);
        if (f) {
          f.verification = `human_${review.status}`;
          if (review.status === 'false_positive') f.status = 'false_positive';
          if (review.status === 'risk_accepted') f.status = 'risk_accepted';
          findings.set(f.fingerprint, f);
        }
      }
    }
    ptaasReviews.set(review.id, review);
    await appendAudit({ event: 'ptaas_review_updated', target: review.id, status: review.status, attestation: Boolean(review.attestation_hash), tenant_id: review.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ ...review, retest_credits: getTenantRetestCredits(review.tenant_id || req.tenant.tenant_id) });
  });
}
