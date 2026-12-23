import test from 'node:test';
import assert from 'node:assert/strict';
import { ADAPTER_LIST, PROFILES, evaluateAdapterRuns } from '../lib/adapters.js';
import { runAdapterScan } from '../lib/scanner.js';
import { runSafeHttpGet as guardHttpGet, runSafeHeaderProbe } from '../lib/ssrf_guard.js';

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

test('Exposure scanner flags Dockerfile and package.json but not SPA HTML', async () => {
  const { fetchFn } = mockFetch({
    '/': { body: '<html><body>app</body></html>', headers: { 'content-type': 'text/html' } },
    '/Dockerfile': { body: 'FROM node:22-alpine\nCOPY . /app\nCMD ["node","server.js"]\n', headers: { 'content-type': 'text/plain' } },
    '/package.json': { body: '{"name":"demo","version":"1.0.0","dependencies":{"express":"^5.0.0"}}', headers: { 'content-type': 'application/json' } },
    '/docker-compose.yml': { body: 'services:\n  web:\n    image: nginx:latest\n' },
    '/phpinfo.php': { body: '<html><title>phpinfo()</title>PHP Version 8.3</html>', headers: { 'content-type': 'text/html' } },
  });
  const result = await runAdapterScan(
    'quick-evidence',
    'https://example.com/',
    ['ishastra-git-exposure'],
    ADAPTER_LIST,
    { dnsLookup: PUBLIC_DNS, fetch: fetchFn },
  );
  const titles = result.findings.map((f) => f.title);
  assert.ok(titles.some((t) => t.includes('Dockerfile')));
  assert.ok(titles.some((t) => t.includes('Package manifest')));
  assert.ok(titles.some((t) => t.includes('Docker Compose')));
  assert.ok(titles.some((t) => t.includes('PHP info')));
  assert.ok(!titles.some((t) => t.includes('Environment file')));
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

test('Safe HTTP GET follows a safe redirect and re-checks every hop against scope', async () => {
  const { fetchFn, calls } = mockFetch({
    '/old': { status: 301, headers: { location: '/new' } },
    '/new': { body: 'ok' },
  });
  const followed = await guardHttpGet('https://example.com/old', {
    dnsLookup: PUBLIC_DNS,
    fetch: fetchFn,
    followRedirects: true,
  });
  assert.equal(followed.ok, true);
  assert.equal(followed.url, 'https://example.com/new');
  assert.deepEqual(calls, ['https://example.com/old', 'https://example.com/new']);

  const outOfScopeCalls = [];
  const blocked = await guardHttpGet('https://example.com/old', {
    dnsLookup: PUBLIC_DNS,
    scopeDoc: { include: ['example.com'], exclude: [], allowed_ports: [443] },
    fetch: async (url) => {
      outOfScopeCalls.push(url);
      return new Response('', { status: 302, headers: { location: 'https://evil.example.net/' } });
    },
    followRedirects: true,
  });
  assert.equal(blocked.blocked, true);
  assert.match(blocked.reason, /Scope Gate blocked/);
  assert.deepEqual(outOfScopeCalls, ['https://example.com/old']);
});

test('HTTP header probe detects anti-bot challenge and does not score challenge headers', async () => {
  const probe = await runSafeHeaderProbe('https://www.example.com/', {
    dnsLookup: PUBLIC_DNS,
    fetch: async () => new Response('<!DOCTYPE html><title>Vercel Security Checkpoint</title>', {
      status: 403,
      headers: {
        'x-vercel-mitigated': 'challenge',
        'x-vercel-challenge-token': 'test-token',
        'retry-after': '30',
      },
    }),
  });
  assert.equal(probe.ok, false);
  assert.equal(probe.mode, 'challenge_blocked');
  assert.equal(probe.blocked, false);
  assert.equal(probe.headers_score, null);
  assert.deepEqual(probe.headers, {});
  assert.equal(probe.challenge.provider, 'Vercel');
  assert.equal(probe.challenge.retry_after, 30);
  assert.match(probe.reason, /No site headers were scored/);
});

test('HTTP header probe follows HTTP to HTTPS redirect before scoring headers', async () => {
  const probe = await runSafeHeaderProbe('http://example.com/', {
    dnsLookup: PUBLIC_DNS,
    followRedirects: true,
    scopeDoc: { include: ['example.com'], exclude: [], allowed_ports: [80, 443] },
    fetch: async (url) => {
      if (url === 'http://example.com/') {
        return new Response('', { status: 301, headers: { location: 'https://example.com/' } });
      }
      return new Response('ok', {
        status: 200,
        headers: {
          'strict-transport-security': 'max-age=31536000',
          'content-security-policy': "default-src 'self'",
          'x-frame-options': 'DENY',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'strict-origin-when-cross-origin',
        },
      });
    },
  });
  assert.equal(probe.mode, 'live_checked');
  assert.equal(probe.https_ok, true);
  assert.equal(probe.headers_score, 100);
  assert.equal(probe.target, 'https://example.com/');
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

