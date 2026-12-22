export function registerOpsRoutes(app, ctx) {
  const {
    requireAuth,
    requireAdmin,
    errorMonitor,
  } = ctx;

  app.get('/api/ops/errors', requireAuth, requireAdmin, (req, res) => {
    res.json(errorMonitor.list({
      limit: req.query.limit,
      source: req.query.source ? String(req.query.source) : null,
    }));
  });

  app.post('/api/ops/errors/clear', requireAuth, requireAdmin, (_req, res) => {
    res.json(errorMonitor.clear());
  });
}
