import { PROFILES } from '../lib/adapters.js';

export function registerScheduleRoutes(app, ctx) {
  const {
    appendAudit,
    commitWorkspaceChanges,
    dbActive,
    isAdmin,
    nextScheduledRun,
    nowEpoch,
    platformSettings,
    requireAdmin,
    requireAuth,
    requireMfaIfEnforced,
    runScheduledScanJob,
    SCHEDULE_SECONDS,
    scheduleSettings,
  } = ctx;

  app.get('/api/schedules', requireAuth, (req, res) => {
    const nextRunIso = scheduleSettings.next_run_at ? new Date(scheduleSettings.next_run_at * 1000).toISOString() : null;
    const lastRunIso = scheduleSettings.last_run_at ? new Date(scheduleSettings.last_run_at * 1000).toISOString() : null;
    res.json({
      ...scheduleSettings,
      last_summary: isAdmin(req) ? scheduleSettings.last_summary : null,
      next_run_iso: nextRunIso,
      last_run_iso: lastRunIso,
      residency_region: platformSettings.residency_region,
      storage_engine: dbActive ? 'PostgreSQL' : 'In-memory (development only)',
      cloud_persistence: dbActive,
    });
  });

  app.post('/api/schedules', requireAuth, async (req, res) => {
    if (!isAdmin(req)) return res.status(403).json({ detail: 'Only platform administrators can configure continuous schedules' });
    const { enabled, frequency, profile } = req.body || {};
    if (typeof enabled === 'boolean') scheduleSettings.enabled = enabled;
    if (Object.hasOwn(SCHEDULE_SECONDS, frequency)) scheduleSettings.frequency = frequency;
    if (Object.hasOwn(PROFILES, profile)) scheduleSettings.profile = profile;
    scheduleSettings.next_run_at = nextScheduledRun(nowEpoch());
    await appendAudit({
      event: 'schedule_configured',
      enabled: scheduleSettings.enabled,
      frequency: scheduleSettings.frequency,
      profile: scheduleSettings.profile,
      actor: req.tenant.tenant_id,
      tenant_id: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.json({ success: true, schedule: scheduleSettings });
  });

  app.post('/api/schedules/run', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
    const summary = await runScheduledScanJob();
    await appendAudit({
      event: 'schedule_manual_trigger',
      target_count: summary.target_count,
      success_count: summary.success_count,
      actor: req.tenant.tenant_id,
      tenant_id: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.json({ success: true, summary });
  });
}
