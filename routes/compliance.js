import crypto from 'node:crypto';
import {
  COMPLIANCE_FRAMEWORKS,
  evaluateFrameworkCoverage,
  getFrameworkById,
} from '../lib/compliance.js';
import { checkEvidenceBundle } from '../lib/control_bundle.js';
import {
  compliancePackCatalogue,
  evidenceMetadataForPack,
  loadCompliancePack,
} from '../lib/compliance_packs.js';
import { formatBikramSambat } from '../public/js/bikram_sambat.js';

export function registerComplianceRoutes(app, ctx) {
  const {
    appVersion,
    requireAuth,
    computeComplianceContext,
    getLastAuditHash,
    platformSettings,
    signManifest,
    appendAudit,
    commitWorkspaceChanges,
    visibleValues,
    getVisibleRecord,
    jobs,
    getTenantScope,
    evidenceBundles,
    sha256Hex,
  } = ctx;

  app.get('/api/compliance/overview', requireAuth, async (req, res) => {
    const region = String(req.query.region || 'all').toLowerCase();
    const compCtx = await computeComplianceContext(req.tenant.tenant_id);
    const list = COMPLIANCE_FRAMEWORKS
      .filter((f) => region === 'all' || f.region === region)
      .map((f) => evaluateFrameworkCoverage(f, compCtx));

    res.json({
      frameworks_count: list.length,
      controls_count: list.reduce((s, f) => s + f.controls, 0),
      passing_count: list.reduce((s, f) => s + f.passing, 0),
      failing_count: list.reduce((s, f) => s + f.failing, 0),
      pending_count: list.reduce((s, f) => s + f.pending, 0),
      not_assessed_count: list.reduce((s, f) => s + f.not_assessed, 0),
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

  app.post('/api/evidence/generate', requireAuth, async (req, res) => {
    const target = String(req.body?.target || '').trim();
    const jobId = String(req.body?.job_id || '').trim();
    const locale = req.body?.locale === 'ne' ? 'ne' : 'en';

    const job = jobId
      ? getVisibleRecord(jobs, req, jobId)
      : visibleValues(jobs, req).findLast((j) => j.tenant_id === req.tenant.tenant_id && (!target || j.target === target));
    if (!job) {
      return res.status(404).json({ detail: 'No assessment job found. Run an assessment first.' });
    }

    const tenantId = job.tenant_id;
    const packId = String(req.body?.compliance_pack_id || '').trim() || null;
    const pack = packId ? loadCompliancePack(packId).pack : null;
    if (packId && !pack) {
      return res.status(404).json({ detail: `Unknown compliance_pack_id '${packId}'` });
    }
    const metadata = pack && evidenceMetadataForPack(pack);
    const clauses = new Set(pack?.clause_mapping.map(({ id }) => id));
    const fwOfPack = COMPLIANCE_FRAMEWORKS.find((framework) => framework.controls.some(({ id }) => clauses.has(id)));
    const frameworkId = String(req.body?.framework_id || fwOfPack?.id || 'nta-2077').trim();
    const fw = getFrameworkById(frameworkId);
    if (!fw) return res.status(404).json({ detail: `Unknown framework_id '${frameworkId}'` });
    if (fwOfPack && fw.id !== fwOfPack.id) {
      return res.status(400).json({ detail: `The pack '${packId}' belongs to the framework '${fwOfPack.id}', not '${fw.id}'` });
    }
    const members = {
      'scope.json': JSON.stringify(getTenantScope({ tenant: { tenant_id: tenantId } }).doc || {}, null, 2),
      'assessment.json': JSON.stringify({ id: job.id, target: job.target, profile: job.profile, state: job.state, verdict: job.verdict, findings_count: job.findings.length }, null, 2),
      'findings.json': JSON.stringify(job.findings || [], null, 2),
      'compliance.json': JSON.stringify(evaluateFrameworkCoverage(fw, await computeComplianceContext(tenantId)), null, 2),
    };
    const memberDigests = Object.fromEntries(Object.entries(members).map(([k, v]) => [k, sha256Hex(v)]));
    const manifest = {
      bundle_id: `bnd_${crypto.randomBytes(6).toString('hex')}`,
      product: locale === 'ne' ? 'इशअस्त्र (IshAstra)' : 'IshAstra',
      brand_header: 'IshAstra',
      version: appVersion,
      tenant_id: tenantId,
      job_id: job.id,
      target: job.target,
      framework_id: fw.id,
      locale,
      residency_region: platformSettings.residency_region,
      generated_at: new Date().toISOString(),
      compliance_pack_id: metadata?.compliance_pack_id || null,
      jurisdiction: metadata?.jurisdiction || fw.jurisdiction,
      regulator: metadata?.regulator || null,
      framework: metadata?.framework || fw.name,
      framework_version: metadata?.framework_version || fw.version,
      pack_status: metadata?.pack_status || null,
      legally_reviewed: metadata?.legally_reviewed || false,
      generated_bs: formatBikramSambat(new Date(), locale),
      audit_chain_hash: getLastAuditHash(),
      member_digests: memberDigests,
    };
    const signature = signManifest(manifest);
    const bundle = {
      manifest,
      tenant_id: tenantId,
      members,
      signature,
      algorithm: 'HMAC-SHA256',
      size_bytes: Buffer.byteLength(JSON.stringify({ manifest, members, signature })),
    };
    evidenceBundles.set(manifest.bundle_id, bundle);
    await appendAudit({ event: 'evidence_bundle_generated', target: manifest.bundle_id, job_id: job.id, framework_id: fw.id, tenant_id: tenantId, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(201).json(bundle);
  });

  app.get('/api/evidence', requireAuth, (req, res) => {
    const exported = visibleValues(evidenceBundles, req).filter((b) => b.manifest);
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
    const { signatureValid, problems } = checkEvidenceBundle(bundle, signManifest);
    const valid = signatureValid && problems.length === 0;
    res.json({
      valid,
      signature_valid: signatureValid,
      member_errors: problems,
      checked_at: new Date().toISOString(),
      detail: valid
        ? 'The signature and the SHA-256 digests of all members match.'
        : (!signatureValid ? 'TAMPERED: the signature does not match the manifest.' : `TAMPERED: ${problems.join('; ')}`),
    });
  });
}
