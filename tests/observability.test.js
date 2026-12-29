import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { accessLogMiddleware, createLogger, installConsoleLogger, logSettings } from '../lib/logger.js';
import { createMetrics } from '../lib/metrics.js';
import { validateProductionConfig } from '../lib/config.js';
import { boot } from './helpers/server.js';

function capture(options = {}) {
  const lines = [];
  const logger = createLogger({ format: 'json', version: '9.9.9', now: () => new Date('2026-01-01T00:00:00Z'), write: (_s, line) => lines.push(line), ...options });
  return { logger, lines, records: () => lines.map((l) => JSON.parse(l)) };
}

test('log settings: text by default, json on request, access log follows the format', () => {
  assert.deepEqual(logSettings({}), { format: 'text', level: 'info', accessLog: false });
  assert.deepEqual(logSettings({ ISHASTRA_LOG_FORMAT: 'JSON' }), { format: 'json', level: 'info', accessLog: true });
  assert.equal(logSettings({ ISHASTRA_LOG_FORMAT: 'json', ISHASTRA_ACCESS_LOG: '0' }).accessLog, false);
  assert.equal(logSettings({ ISHASTRA_LOG_LEVEL: 'nonsense' }).level, 'info');
});

test('json logs: one object per line, with component, level threshold and redaction', () => {
  const { logger, records } = capture({ level: 'info' });
  logger.info('[DB] Hydration failed: Bearer abc.def.ghi');
  logger.debug('left out below info');
  logger.warn('plain', { password: 'hunter2', job: 'j1' });
  const out = records();
  assert.equal(out.length, 2);
  assert.equal(out[0].component, 'DB');
  assert.equal(out[0].msg, 'Hydration failed: Bearer [REDACTED]');
  assert.equal(out[0].level, 'info');
  assert.equal(out[0].version, '9.9.9');
  assert.equal(out[1].password, '[REDACTED]');
  assert.equal(out[1].job, 'j1');
});

test('console is routed through the logger and an embedded JSON event keeps its fields', () => {
  const { logger, records } = capture();
  const fake = { log() {}, info() {}, warn() {}, error() {}, debug() {} };
  const restore = installConsoleLogger(logger, fake);
  fake.error(JSON.stringify({ type: 'ishastra_error_event', id: 'err_1', message: 'boom', status: 500 }));
  fake.log('[Schedule] Auto-run error:', 'timeout');
  restore();
  const [event, line] = records();
  assert.equal(event.level, 'error');
  assert.equal(event.type, 'ishastra_error_event');
  assert.equal(event.id, 'err_1');
  assert.equal(event.msg, 'boom');
  assert.equal(line.component, 'Schedule');
  assert.equal(line.msg, 'Auto-run error: timeout');
});

test('metrics: counts requests by route, and /metrics needs the token', async (t) => {
  const metrics = createMetrics({ version: '1.2.3', gauges: () => ({ ishastra_scan_jobs_running: { help: 'x', value: 2 } }) });
  t.after(() => metrics.stop());
  const { logger, records } = capture();
  const app = express();
  app.use(metrics.middleware);
  app.use((req, _res, next) => { req.requestId = 'req-1'; next(); });
  app.use(accessLogMiddleware(logger));
  app.get('/api/items/:id', (_req, res) => res.json({ ok: true }));
  app.get('/metrics', metrics.handler('s3cret-metrics-token-value'));
  const server = app.listen(0, '127.0.0.1');
  t.after(() => server.close());
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;

  await fetch(`${base}/api/items/42?token=leak`);
  await fetch(`${base}/api/items/43`);
  await fetch(`${base}/nowhere`);

  assert.equal((await fetch(`${base}/metrics`)).status, 401);
  assert.equal((await fetch(`${base}/metrics`, { headers: { Authorization: 'Bearer wrong' } })).status, 401);
  const res = await fetch(`${base}/metrics`, { headers: { Authorization: 'Bearer s3cret-metrics-token-value' } });
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /text\/plain/);
  const body = await res.text();
  assert.match(body, /ishastra_http_requests_total\{method="GET",route="\/api\/items\/:id",status="2xx"\} 2/);
  assert.match(body, /ishastra_http_requests_total\{method="GET",route="unmatched",status="4xx"\} 1/);
  assert.match(body, /ishastra_http_request_duration_seconds_count\{route="\/api\/items\/:id"\} 2/);
  assert.match(body, /ishastra_build_info\{version="1.2.3"\} 1/);
  assert.match(body, /ishastra_scan_jobs_running\{\} 2|ishastra_scan_jobs_running 2/);
  assert.match(body, /process_resident_memory_bytes \d+/);

  const access = records().filter((r) => r.type === 'access');
  assert.equal(access[0].path, '/api/items/42', 'the query string never reaches the log');
  assert.equal(access[0].route, '/api/items/:id');
  assert.equal(access[0].request_id, 'req-1');
  assert.ok(!JSON.stringify(access).includes('leak'));
  assert.equal(access.find((r) => r.path === '/nowhere').level, 'warn');
});

test('production config refuses a weak or reused metrics token', () => {
  const base = {
    NODE_ENV: 'production',
    ISHASTRA_API_KEY: 'a'.repeat(32), ISHASTRA_AUDIT_HMAC_KEY: 'b'.repeat(32),
    ISHASTRA_BUNDLE_SECRET: 'c'.repeat(32), ISHASTRA_PASSPORT_SECRET: 'd'.repeat(32),
    SQL_HOST: 'db', SQL_USER: 'u', SQL_PASSWORD: 'p', SQL_DB_NAME: 'n', ISHASTRA_ALLOWED_DOMAINS: 'example.com',
  };
  const errorsFor = (token) => validateProductionConfig({ ...base, ISHASTRA_METRICS_TOKEN: token }).errors.filter((e) => e.includes('METRICS'));
  assert.equal(errorsFor('').length, 0);
  assert.equal(errorsFor('e'.repeat(32)).length, 0);
  assert.equal(errorsFor('short').length, 1);
  assert.equal(errorsFor('a'.repeat(32)).length, 1);
});

test('the server writes JSON logs and serves /metrics only with its token', async (t) => {
  const off = await boot(t, {});
  assert.equal((await fetch(`${off.baseUrl}/metrics`)).status, 404, 'without a token /metrics is off');

  const token = 'metrics_token_for_the_test_0001';
  const server = await boot(t, { ISHASTRA_LOG_FORMAT: 'json', ISHASTRA_METRICS_TOKEN: token });
  const health = await server.api('GET', '/api/health');
  assert.equal(health.status, 200);
  await server.api('GET', '/api/does-not-exist');
  assert.equal((await fetch(`${server.baseUrl}/metrics`)).status, 401);
  const res = await fetch(`${server.baseUrl}/metrics`, { headers: { Authorization: `Bearer ${token}` } });
  assert.equal(res.status, 200);
  const body = await res.text();
  assert.match(body, /ishastra_http_requests_total\{method="GET",route="\/api\/health",status="2xx"\} 1/);
  assert.match(body, /ishastra_scan_jobs_running 0/);

  const lines = server.getOutput().trim().split('\n').filter(Boolean);
  const records = lines.map((line) => { try { return JSON.parse(line); } catch { return null; } });
  assert.ok(records.every(Boolean), `every log line is JSON:\n${lines.filter((_, i) => !records[i]).join('\n')}`);
  assert.ok(records.some((r) => /running on/.test(r.msg)));
  const miss = records.find((r) => r.type === 'access' && r.path === '/api/does-not-exist');
  assert.ok(miss, 'a request gets an access line');
  assert.match(miss.request_id, /^[\w.:-]+$/);
  assert.ok(!records.some((r) => r.type === 'access' && r.path === '/api/health'), 'health probes stay out of the log');
});
