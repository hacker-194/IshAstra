import { readSignIns } from '../lib/request_fields.js';
import { CI_THRESHOLDS, DEFAULT_PROFILE, PROFILES, buildCiSummary, evaluateCiGate } from '../lib/adapters.js';
import { PERMISSIONS } from '../lib/permissions.js';
import { httpError } from '../lib/http_error.js';

export function registerAssessmentRoutes(app, ctx) {
  const {
    appendAudit,
    commitWorkspaceChanges,
    executeAssessmentCore,
    isAdmin,
    finishJob,
    getVisibleRecord,
    jobs,
    paginate,
    reauthorizeRunningJobs,
    redactJob,
    requireAuth,
    requirePermission,
    runningJobs,
    toSarif,
    visibleValues,
  } = ctx;

  app.get('/api/assess', requireAuth, (req, res) => {
    const stateFilter = String(req.query.state || '').trim().toLowerCase();
    const q = String(req.query.q || '').trim().toLowerCase();
    let list = visibleValues(jobs, req).reverse().map(redactJob);
    if (stateFilter && stateFilter !== 'all') {
      list = list.filter((j) => j.state === stateFilter);
    }
    if (q) {
      list = list.filter((j) => `${j.id} ${j.target} ${j.profile} ${j.state}`.toLowerCase().includes(q));
    }
    const paged = paginate(list, req.query.page, req.query.page_size || 50);
    res.json({
      items: paged.items,
      total: paged.total,
      page: paged.page,
      page_size: paged.page_size,
      has_next: paged.has_next,
    });
  });

  const runAssessment = async (req, res) => {
    const asyncMode = req.body?.async === true || String(req.query.async || '') === '1';
    const result = await executeAssessmentCore({
      target: req.body?.target,
      profile: String(req.body?.profile || DEFAULT_PROFILE),
      tenant: req.tenant,
      policyId: req.body?.policy_id,
      isPlatformAdmin: isAdmin(req),
      trigger: 'manual',
      asyncMode,
      authHeaders: req.body?.auth_headers,
      secondAuthHeaders: req.body?.second_auth_headers,
    });
    if (asyncMode) {
      return res.status(202).json({
        ...result.job,
        async: true,
        poll_url: `/api/assess/${result.job.id}`,
        audit_chain_hash: result.chainHash,
      });
    }
    return res.status(201).json({ ...result.job, audit_chain_hash: result.chainHash });
  };

  app.post('/api/ci/gate', requireAuth, requirePermission(PERMISSIONS.ASSESS_RUN), async (req, res) => {
    const target = String(req.body?.target || '').trim();
    const profile = String(req.body?.profile || DEFAULT_PROFILE).trim();
    const failOn = String(req.body?.fail_on || 'high').toLowerCase();

    try {
      if (!Object.hasOwn(CI_THRESHOLDS, failOn)) {
        throw httpError(400, `Unknown fail_on '${failOn}'; choose from ${Object.keys(CI_THRESHOLDS).join(', ')}`);
      }
      const { job, chainHash } = await executeAssessmentCore({
        target,
        profile,
        tenant: req.tenant,
        policyId: req.body?.policy_id,
        isPlatformAdmin: isAdmin(req),
        trigger: 'ci_gate',
        authHeaders: req.body?.auth_headers,
        secondAuthHeaders: req.body?.second_auth_headers,
      });

      const { verdict, reason, counts } = evaluateCiGate(job, failOn);

      await appendAudit({
        event: 'ci_gate_evaluated',
        target,
        job_id: job.id,
        passed: verdict === 'pass',
        verdict,
        fail_on: failOn,
        counts,
        actor: req.tenant.tenant_id,
        tenant_id: req.tenant.tenant_id,
      });
      await commitWorkspaceChanges();

      return res.status(verdict === 'pass' ? 200 : 422).json({
        passed: verdict === 'pass',
        exit_code: { pass: 0, fail: 1, inconclusive: 2 }[verdict],
        reason,
        fail_on: failOn,
        target,
        job_id: job.id,
        profile: job.profile,
        state: job.state,
        counts,
        findings_count: job.findings.length,
        findings: job.findings,
        sarif: toSarif(job),
        sarif_url: `/api/assess/${job.id}/sarif`,
        audit_chain_hash: chainHash,
        evaluated_at: new Date().toISOString(),
      });
    } catch (err) {
      if (!err.expose) throw err;
      return res.status(err.status).json({ passed: false, exit_code: 2, detail: err.message });
    }
  });

  app.get('/api/assess/:jobId', requireAuth, (req, res) => {
    const job = getVisibleRecord(jobs, req, req.params.jobId);
    if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
    res.json(redactJob(job));
  });

  app.post('/api/assess', requireAuth, requirePermission(PERMISSIONS.ASSESS_RUN), runAssessment);

  const MAX_BATCH_TARGETS = 50;
  app.post('/api/assess/batch', requireAuth, requirePermission(PERMISSIONS.ASSESS_RUN), async (req, res) => {
    const b = req.body || {};
    const profile = String(b.profile || DEFAULT_PROFILE).trim();
    if (!Object.hasOwn(PROFILES, profile)) {
      throw httpError(400, `Unknown profile '${profile}'; choose from ${Object.keys(PROFILES).sort().join(', ')}`);
    }
    const rawTargets = Array.isArray(b.targets) ? b.targets : String(b.targets || '').split(/\r?\n/);
    const targets = [...new Set(rawTargets.map((item) => String(item ?? '').trim()).filter((item) => item && !item.startsWith('#')))];
    if (!targets.length) throw httpError(400, 'targets must name at least one target URL');
    if (targets.length > MAX_BATCH_TARGETS) throw httpError(400, `At most ${MAX_BATCH_TARGETS} targets are allowed in one batch`);
    readSignIns(b.auth_headers, b.second_auth_headers);
    const asyncMode = b.async === true || String(req.query.async || '') === '1';
    const results = [];
    for (const target of targets) {
      try {
        const { job } = await executeAssessmentCore({
          target,
          profile,
          tenant: req.tenant,
          policyId: b.policy_id,
          isPlatformAdmin: isAdmin(req),
          trigger: 'manual',
          asyncMode,
          authHeaders: b.auth_headers,
          secondAuthHeaders: b.second_auth_headers,
        });
        results.push({ target, job_id: job.id, state: job.state });
      } catch (err) {
        if (!err.expose) throw err;
        results.push({ target, status: err.status, error: err.message, code: err.code });
      }
    }
    const started = results.filter((item) => item.job_id).length;
    await appendAudit({
      event: 'batch_assessment_started',
      target_count: targets.length,
      started,
      failed: results.length - started,
      profile,
      actor: req.tenant.tenant_id,
      tenant_id: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    return res.status(asyncMode ? 202 : 201).json({
      async: asyncMode,
      profile,
      started,
      failed: results.length - started,
      results,
    });
  });

  app.post('/api/assess/:jobId/cancel', requireAuth, async (req, res) => {
    const job = getVisibleRecord(jobs, req, req.params.jobId);
    if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
    const scanned = runningJobs.get(job.id)?.scanned;
    if (scanned || !['queued', 'running'].includes(job.state)) {
      return res.status(409).json({ detail: `This assessment is already ${scanned ? 'finished' : job.state}` });
    }
    finishJob(job, 'cancelled', 'Assessment cancelled by operator request.');
    await reauthorizeRunningJobs();
    await appendAudit({ event: 'assessment_cancelled', target: job.id, actor: req.tenant.tenant_id, tenant_id: job.tenant_id });
    await commitWorkspaceChanges();
    res.json({ id: job.id, state: job.state });
  });

  app.get('/api/assess/:jobId/sarif', requireAuth, (req, res) => {
    const job = getVisibleRecord(jobs, req, req.params.jobId);
    if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
    res.setHeader('Content-Disposition', `attachment; filename="ishastra-${job.id}.sarif.json"`);
    res.json(toSarif(job));
  });

  app.get('/api/assess/:jobId/ci-summary', requireAuth, (req, res) => {
    const job = getVisibleRecord(jobs, req, req.params.jobId);
    if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
    res.json(buildCiSummary(job));
  });
}
