import { buildRemediationBrief, renderRemediationBriefMarkdown } from '../lib/findings.js';
import { SEVERITIES } from '../lib/executive_report.js';
import { MAX_OWNER_LENGTH } from '../lib/request_fields.js';

export function registerFindingRoutes(app, ctx) {
  const {
    appendAudit,
    commitWorkspaceChanges,
    findings,
    getTenantScope,
    getVisibleRecord,
    nowEpoch,
    paginate,
    requireAuth,
    VALID_FINDING_STATUSES,
    visibleValues,
    workspaceName,
  } = ctx;

  app.get('/api/findings/trends', requireAuth, (req, res) => {
    const days = Math.min(366, Math.max(1, Number(req.query.days) || 30));
    const now = new Date();
    const buckets = [];
    for (let i = days - 1; i >= 0; i -= 1) {
      const d = new Date(now.getTime() - i * 86400 * 1000);
      buckets.push({
        bucket: d.toISOString().slice(0, 10),
        observations: 0,
        severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      });
    }
    for (const f of visibleValues(findings, req)) {
      const dayKey = new Date((f.last_seen || nowEpoch()) * 1000).toISOString().slice(0, 10);
      const b = buckets.find((x) => x.bucket === dayKey);
      if (b) {
        b.observations += 1;
        b.severity[f.severity] = (b.severity[f.severity] || 0) + 1;
      }
    }
    res.json({
      start: Math.floor((now.getTime() - days * 86400 * 1000) / 1000),
      end: Math.floor(now.getTime() / 1000),
      bucket: req.query.bucket || 'day',
      buckets,
    });
  });

  app.get('/api/remediation-brief', requireAuth, (req, res) => {
    const brief = buildRemediationBrief(visibleValues(findings, req), {
      workspaceName: workspaceName(req.tenant.tenant_id),
      scope: getTenantScope(req).doc || {},
    });
    if (req.query.format === 'markdown') {
      res.type('text/markdown; charset=utf-8');
      return res.send(renderRemediationBriefMarkdown(brief));
    }
    return res.json(brief);
  });

  app.get('/api/findings', requireAuth, (req, res) => {
    const severity = String(req.query.severity || '').toLowerCase();
    const status = String(req.query.status || '').toLowerCase();
    const q = String(req.query.q || '').toLowerCase();
    let list = visibleValues(findings, req);
    if (severity && severity !== 'all') list = list.filter((f) => f.severity === severity);
    if (status && status !== 'all') list = list.filter((f) => f.status === status);
    if (q) list = list.filter((f) => `${f.title} ${f.asset} ${f.category || ''}`.toLowerCase().includes(q));
    list.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.last_seen - a.last_seen);
    res.json(paginate(list, req.query.page, req.query.page_size || 100));
  });

  function setFindingStatus(finding, status) {
    if (status === finding.status) return;
    finding.status = status;
    finding.fix = null;
    if (finding.verification === 'retest_verified_fixed') finding.verification = 'live_scanner';
  }

  app.post('/api/findings/bulk', requireAuth, async (req, res) => {
    const ids = Array.isArray(req.body?.fingerprints) ? req.body.fingerprints.filter((fp) => typeof fp === 'string') : [];
    if (ids.length > 1000) return res.status(400).json({ detail: 'At most 1000 findings can be changed at once' });
    const status = String(req.body?.status || '').trim();
    if (!VALID_FINDING_STATUSES.has(status)) {
      return res.status(400).json({ detail: `Invalid status '${status}'` });
    }
    const changed = [];
    for (const fp of new Set(ids)) {
      const f = getVisibleRecord(findings, req, fp);
      if (f) {
        setFindingStatus(f, status);
        changed.push([fp, f]);
      }
    }
    findings.setMany(changed);
    const updated = changed.length;
    await appendAudit({ event: 'findings_bulk_updated', target: `${updated}_items`, fingerprints: changed.map(([fp]) => fp), status, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ updated, status });
  });

  app.get('/api/findings/:fingerprint', requireAuth, (req, res) => {
    const f = getVisibleRecord(findings, req, req.params.fingerprint);
    if (!f) return res.status(404).json({ detail: 'Unknown finding' });
    res.json(f);
  });

  app.patch('/api/findings/:fingerprint', requireAuth, async (req, res) => {
    const f = getVisibleRecord(findings, req, req.params.fingerprint);
    if (!f) return res.status(404).json({ detail: 'Unknown finding' });
    const { status, owner, due_at: dueAt } = req.body ?? {};
    if (status !== undefined && !VALID_FINDING_STATUSES.has(status)) return res.status(400).json({ detail: `Invalid status '${status}'` });
    if (owner !== undefined && (typeof owner !== 'string' || owner.trim().length > MAX_OWNER_LENGTH)) {
      return res.status(400).json({ detail: `owner must be text of at most ${MAX_OWNER_LENGTH} characters` });
    }
    if (dueAt !== undefined && dueAt !== null && (!Number.isInteger(dueAt) || dueAt < 0 || dueAt > 32503680000)) {
      return res.status(400).json({ detail: 'due_at must be a time in seconds since 1970' });
    }
    if (status !== undefined) setFindingStatus(f, status);
    if (typeof owner === 'string') f.owner = owner.trim();
    if (Number.isInteger(dueAt)) f.due_at = dueAt;
    findings.set(f.fingerprint, f);
    await appendAudit({ event: 'finding_updated', target: f.fingerprint, status: f.status, tenant_id: f.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json(f);
  });
}
