import test from 'node:test';
import assert from 'node:assert/strict';
import { ADAPTER_LIST } from '../lib/adapters.js';
import { runAdapterScan } from '../lib/scanner.js';
import { startTarget } from './helpers/server.js';

// Every built-in check that sends HTTP requests, so that a new way out of the scanner cannot skip the limit.
const HTTP_CHECKS = [
  'ishastra-crawl', 'ishastra-openapi', 'ishastra-jwt', 'ishastra-authz', 'ishastra-ssrf-oob', 'ishastra-dynamic-validation',
  'ishastra-active-probe', 'ishastra-graphql', 'ishastra-secrets', 'ishastra-git-exposure', 'ishastra-security-txt',
];

async function scan(t, adapters, intervalMs, opts = {}, adapterList = ADAPTER_LIST) {
  process.env.ISHASTRA_SCAN_MIN_INTERVAL_MS = String(intervalMs);
  t.after(() => { delete process.env.ISHASTRA_SCAN_MIN_INTERVAL_MS; });
  const arrivals = [];
  const { url, port } = await startTarget(t, (_req, res) => {
    arrivals.push(performance.now());
    res.setHeader('content-type', 'text/html');
    res.end('<a href="/a?q=1">a</a><a href="/b?q=1">b</a><a href="/c?q=1">c</a>');
  });
  const { runs } = await runAdapterScan('api-deep', url, adapters, adapterList, {
    allowLoopback: true, scopeDoc: { include: ['127.0.0.1'], exclude: [], allowed_ports: [port] }, ...opts,
  });
  return { runs, arrivals };
}

test('A scan keeps the configured time between requests and counts every request', async (t) => {
  const { runs, arrivals } = await scan(t, HTTP_CHECKS, 20);
  assert.ok(arrivals.length > 40, `the target got ${arrivals.length} requests`);
  const elapsed = arrivals.at(-1) - arrivals[0];
  assert.ok(elapsed >= (arrivals.length - 2) * 20, `${arrivals.length} requests took only ${Math.round(elapsed)} ms`);
  assert.equal(Object.values(runs).reduce((sum, run) => sum + run.requests, 0), arrivals.length);
});

test('A check gets more time when it must wait between its requests', async (t) => {
  const id = 'ishastra-active-probe';
  const { runs, arrivals } = await scan(t, [id], 20, {}, [{ id, kind: 'builtin', time_budget_s: 0.1 }]);
  assert.ok(arrivals.at(-1) - arrivals[0] > 200, 'the waiting alone takes longer than the time limit without a pause');
  assert.equal(runs[id].state, 'ok', runs[id].detail);
});

test('External scanners do not run when a request interval is set, because they would ignore it', async (t) => {
  let started = false;
  const adapters = ADAPTER_LIST.filter((adapter) => adapter.kind === 'external').map((adapter) => adapter.id);
  const { runs } = await scan(t, adapters, 20, { isBinaryAvailable: async () => true, runBinary: async () => { started = true; return { stdout: '' }; } });
  assert.ok(adapters.length >= 4);
  for (const id of adapters) {
    assert.equal(runs[id].state, 'unavailable', id);
    assert.match(runs[id].detail, /ISHASTRA_SCAN_MIN_INTERVAL_MS/);
  }
  assert.equal(started, false);
});
