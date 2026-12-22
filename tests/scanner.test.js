import test from 'node:test';
import assert from 'node:assert/strict';
import { ADAPTER_LIST, PROFILES, evaluateAdapterRuns } from '../lib/adapters.js';
import { runAdapterScan } from '../lib/scanner.js';
import { runSafeHttpGet as guardHttpGet } from '../lib/ssrf_guard.js';

const PUBLIC_DNS = async () => [{ address: '93.184.216.34', family: 4 }];

function mockFetch(routes) {
  const calls = [];
  const fetchFn = async (url) => {
    calls.push(url);
    const path = new URL(url).pathname;
    const route = routes[path];
    if (!route) return new Response('not found', { status: 404, headers: { 'content-type': 'text/plain' } });
    return new Response(route.body || '', { status: route.status || 200, headers: route.headers || {} });
  };
  return { fetchFn, calls };
}

test('Live built-in scanner finds exposed .git metadata via mocked public target', async () => {
  const { fetchFn, calls } = mockFetch({
    '/.git/HEAD': { body: 'ref: refs/heads/main\n', headers: { 'content-type': 'text/plain' } },
  });
  const result = await runAdapterScan(
    'quick-evidence',
    'https://example.com/',
    PROFILES['quick-evidence'],
    ADAPTER_LIST,
    { dnsLookup: PUBLIC_DNS, fetch: fetchFn },
  );
  assert.equal(result.runs['ishastra-git-exposure'].state, 'ok');
  assert.ok(result.findings.some((f) => f.title.includes('.git/HEAD') && f.severity === 'high'));
  assert.ok(calls.some((u) => u.endsWith('/.git/HEAD')));
});

test('Live OpenAPI scanner reports an exposed spec without security schemes', async () => {
  const spec = JSON.stringify({ openapi: '3.0.0', paths: { '/users': { get: {} } } });
  const { fetchFn } = mockFetch({
    '/openapi.json': { body: spec, headers: { 'content-type': 'application/json' } },
  });
  const result = await runAdapterScan(
    'api',
    'https://example.com/',
    ['ishastra-openapi'],
    ADAPTER_LIST,
    { dnsLookup: PUBLIC_DNS, fetch: fetchFn },
  );
  assert.equal(result.runs['ishastra-openapi'].state, 'ok');
  const finding = result.findings.find((f) => f.category === 'api');
  assert.ok(finding);
  assert.equal(finding.severity, 'medium');
  assert.match(finding.evidence, /1 path/);
});

test('Live crawler flags server banner and directory listing', async () => {
  const { fetchFn } = mockFetch({
    '/': {
      body: '<html><a href="/files/">Files</a></html>',
      headers: { server: 'TestServer/1.0' },
    },
    '/files/': {
      body: '<html><title>Index of /files</title></html>',
    },
  });
  const result = await runAdapterScan(
    'web-crawl',
    'https://example.com/',
    ['ishastra-crawl'],
    ADAPTER_LIST,
    { dnsLookup: PUBLIC_DNS, fetch: fetchFn },
  );
  assert.equal(result.runs['ishastra-crawl'].state, 'ok');
  assert.ok(result.findings.some((f) => f.title.includes('Banner')));
  assert.ok(result.findings.some((f) => f.title.includes('Directory Listing')));
  assert.match(result.runs['ishastra-crawl'].detail, /2 page/);
});

test('Scanner blocks private targets on live built-in adapters and marks unknown adapters unavailable', async () => {
  const result = await runAdapterScan(
    'web-full',
    'https://127.0.0.1/',
    ['ishastra-git-exposure', 'ishastra-dynamic-validation', 'unknown-adapter'],
    ADAPTER_LIST,
  );
  assert.equal(result.runs['ishastra-git-exposure'].state, 'blocked');
  assert.equal(result.runs['ishastra-dynamic-validation'].state, 'blocked');
  assert.equal(result.runs['unknown-adapter'].state, 'unavailable');
  assert.equal(result.findings.length, 0);
});

test('runSafeHttpGet blocks private hosts before using fetch', async () => {
  let called = false;
  const res = await guardHttpGet('http://127.0.0.1/secret', {
    dnsLookup: PUBLIC_DNS,
    fetch: async () => {
      called = true;
      return new Response('should not run');
    },
  });
  assert.equal(res.blocked, true);
  assert.equal(called, false);
});

test('evaluateAdapterRuns marks live scanner results and keeps partial when a check is missing', () => {
  const run = evaluateAdapterRuns('quick-evidence', null, ADAPTER_LIST, {
    'ishastra-git-exposure': { state: 'ok', elapsed_ms: 42, detail: 'Checked 6 paths.' },
  });
  assert.equal(run.runs.find((r) => r.adapter === 'ishastra-git-exposure')?.state, 'ok');
  assert.equal(run.runs.find((r) => r.adapter === 'ishastra-http')?.state, 'not_run');
  assert.equal(run.hasUnavailable, true);
});

