import { formatAuditAsCef, formatAuditAsNdjson } from '../lib/audit_chain.js';

export function registerAuditRoutes(app, ctx) {
  const {
    APP_VERSION,
    dbActive,
    getAuditSeq,
    getVisibleAuditLogs,
    isAdmin,
    recentAuditCheck,
    requireAuth,
    verifyAuditChainAsync,
  } = ctx;

  app.get('/api/audit', requireAuth, async (req, res) => {
    const limit = Math.min(500, Math.max(1, Number(req.query.limit) || 100));
    const q = String(req.query.q || '').trim().toLowerCase();
    const eventFilter = String(req.query.event || '').trim().toLowerCase();
    let filtered = await getVisibleAuditLogs(req);
    if (eventFilter && eventFilter !== 'all') {
      filtered = filtered.filter((entry) => String(entry.event || '').toLowerCase() === eventFilter);
    }
    if (q) {
      filtered = filtered.filter((entry) => JSON.stringify(entry).toLowerCase().includes(q));
    }
    const newestFirst = [...filtered].reverse().slice(0, limit);
    res.json({
      tenant_id: req.tenant.tenant_id,
      total_records: filtered.length,
      returned: newestFirst.length,
      audit_logs: newestFirst,
    });
  });

  app.get('/api/audit/verify', requireAuth, async (req, res) => {
    try {
      const result = await (isAdmin(req) ? verifyAuditChainAsync() : recentAuditCheck());
      const visibleEntries = await getVisibleAuditLogs(req);
      res.json({
        valid: result.valid,
        detail: isAdmin(req) ? result.detail : `The audit log ${result.valid ? 'is intact' : 'failed its integrity check'}`,
        scope: isAdmin(req) ? 'platform' : 'workspace',
        entries: visibleEntries.length,
        total_seq: isAdmin(req) ? (result.total_seq ?? getAuditSeq()) : visibleEntries.length,
        checkpoint_seq: isAdmin(req) ? (result.checkpoint_seq ?? 0) : 0,
        source: result.source || (dbActive ? 'database' : 'memory'),
      });
    } catch (err) {
      console.error('[Audit] Verification error:', err?.message || err);
      res.status(503).json({ valid: false, detail: 'Audit verification temporarily unavailable' });
    }
  });

  app.get('/api/audit/export', requireAuth, async (req, res) => {
    const format = String(req.query.format || 'ndjson').trim().toLowerCase();
    const limit = Math.min(2000, Math.max(1, Number(req.query.limit) || 500));
    const slice = (await getVisibleAuditLogs(req)).slice(-limit);
    if (format === 'cef') {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="ishastra-audit.cef"');
      return res.send(formatAuditAsCef(slice, APP_VERSION));
    }
    if (format === 'ndjson') {
      res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="ishastra-audit.ndjson"');
      return res.send(formatAuditAsNdjson(slice));
    }
    return res.status(400).json({ detail: 'Unsupported format; use ndjson or cef' });
  });
}
