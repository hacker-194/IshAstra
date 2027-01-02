import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import net from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { ADAPTER_LIST, PROFILES, evaluateAdapterRuns, findingsFromProbe } from '../lib/adapters.js';
import { withScopedNetworkPolicy } from '../lib/network_guard.js';
import { placesOf, runAdapterScan } from '../lib/scanner.js';
import { createScanLookup, resolvePublicTarget, runSafeHttpGet as guardHttpGet, runSafeHeaderProbe } from '../lib/ssrf_guard.js';
import { createCertificate, freePort, startTarget } from './helpers/server.js';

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

test('public secret check finds a live payment key in a same-origin script and does not store it', async () => {
  const secret = 'sk_test_FIXTURE_PLEASE_IGNORE_NOT_A_REAL_KEY';
  const { fetchFn, calls } = mockFetch({
    '/': { body: '<html><script src="/static/app.js"></script><script src="https://cdn.other.test/x.js"></script></html>', headers: { 'content-type': 'text/html' } },
    '/static/app.js': { body: `const stripeKey = "${secret}";`, headers: { 'content-type': 'application/javascript' } },
  });
  const result = await runAdapterScan('web-crawl', 'https://example.com/', ['ishastra-secrets'], ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS, fetch: fetchFn,
  });
  assert.equal(result.runs['ishastra-secrets'].state, 'ok');
  const finding = result.findings.find((f) => f.category === 'secrets' && f.title.includes('Stripe test secret key'));
  assert.ok(finding);
  assert.equal(finding.severity, 'medium', 'a test key moves no real money');
  assert.equal(finding.cwe, 'CWE-798');
  assert.equal(JSON.stringify(result.findings).includes(secret), false, 'the secret value is never stored');
  assert.ok(!calls.some((url) => url.includes('cdn.other.test')), 'other origins are not fetched');
});

test('Authz differential checks anonymous access even when sign-in headers are supplied', async () => {
  const seen = [];
  const fetchFn = async (url, init = {}) => {
    const path = new URL(url).pathname;
    const hasAuth = Boolean(new Headers(init.headers).get('authorization'));
    seen.push({ path, hasAuth });
    if (path === '/api/admin' && !hasAuth) return new Response('{"ok":1}', { headers: { 'content-type': 'application/json' } });
    if (path === '/') return new Response('<html>home</html>', { headers: { 'content-type': 'text/html' } });
    return new Response('not found', { status: 404, headers: { 'content-type': 'text/plain' } });
  };
  const result = await runAdapterScan('api-deep', 'https://example.com/', ['ishastra-authz'], ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS, fetch: fetchFn, headers: { Authorization: 'Bearer secret' },
  });
  assert.ok(result.findings.some((f) => f.title.includes('Unauthenticated') && f.title.includes('/api/admin')));
  assert.ok(seen.filter((c) => c.path !== '/').every((c) => !c.hasAuth), 'access-control probes carry no sign-in header');
});

test('The access check also tries addresses from pages, scripts and the OpenAPI document', async () => {
  const json = { 'content-type': 'application/json' };
  const spec = { openapi: '3.0.0', paths: { '/v2/customers': { get: {} }, '/v2/users': { get: { security: [] } } } };
  const site = {
    '/': ['<a href="/shop/admin/export">x</a><a href="/shop/admin/users/5/delete">x</a><script src="/app.js"></script>', { 'content-type': 'text/html' }],
    '/app.js': ['fetch("/backoffice/orders"); fetch("/locales/account.json"); fetch("/shop/news")', { 'content-type': 'text/javascript' }],
    '/openapi.json': [JSON.stringify(spec), json],
  };
  const open = ['/api/admin/users', '/shop/admin/export', '/backoffice/orders', '/v2/customers', '/v2/users', '/locales/account.json', '/shop/news', '/shop/admin/users/5/delete'];
  for (const [i, path] of open.entries()) site[path] = [`{"rows":[${i}]}`, json];
  const scan = async (ids, { site: pages = site, revisit = [] } = {}) => {
    const calls = [];
    const { findings, runs } = await runAdapterScan('full', 'https://example.com/', ids, ADAPTER_LIST, {
      dnsLookup: PUBLIC_DNS,
      revisit,
      fetch: async (url) => {
        const { pathname } = new URL(url);
        calls.push(pathname);
        const [body, headers] = pages[pathname] ?? [null, {}];
        return new Response(body ?? 'not found', { status: body === null ? 404 : 200, headers });
      },
    });
    return { calls, run: runs['ishastra-authz'], findings: findings.filter((f) => f.check === 'ishastra-authz') };
  };
  const all = await scan(['ishastra-crawl', 'ishastra-openapi', 'ishastra-authz']);
  const found = all.findings.map((f) => f.title.match(/\((.*)\)/)[1]).sort();
  assert.deepEqual(found, ['/api/admin/users', '/backoffice/orders', '/shop/admin/export', '/v2/customers'], 'not files, pages without a telling name, or what the document declares as public');
  assert.deepEqual((await scan(['ishastra-authz'])).findings.map((f) => f.title.match(/\((.*)\)/)[1]), ['/api/admin/users'], 'without the other checks only the usual places');

  const unlinked = { ...site, '/app.js': ['', {}] };
  const revisit = all.findings.flatMap(placesOf);
  assert.ok((await scan(['ishastra-crawl', 'ishastra-authz'], { site: unlinked, revisit })).findings.some((f) => f.title.includes('/backoffice/orders')), 'a later scan looks again although no link leads there any more');
});

test('GraphQL check reports enabled introspection and stays behind a POST approval', async () => {
  const makeFetch = (introspection) => async (url, init = {}) => {
    const path = new URL(url).pathname;
    if (init.method === 'POST' && path === '/graphql' && introspection) {
      return new Response(JSON.stringify({ data: { __schema: { queryType: { name: 'Query' }, types: [{ name: 'Query' }, { name: 'User' }] } } }), {
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response('not found', { status: 404, headers: { 'content-type': 'text/plain' } });
  };
  const probe = async (fetch, extra = {}) => runAdapterScan('api-deep', 'https://example.com/', ['ishastra-graphql'], ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS, fetch, ...extra,
  });
  const enabled = await probe(makeFetch(true));
  assert.equal(enabled.runs['ishastra-graphql'].state, 'ok');
  const finding = enabled.findings.find((f) => f.title.includes('GraphQL Introspection Enabled'));
  assert.ok(finding);
  assert.equal(finding.cwe, 'CWE-200');
  assert.match(enabled.runs['ishastra-graphql'].detail, /enabled at 1 endpoint/);

  const disabled = await probe(makeFetch(false));
  assert.equal(disabled.runs['ishastra-graphql'].state, 'ok');
  assert.equal(disabled.findings.length, 0);
  assert.match(disabled.runs['ishastra-graphql'].detail, /no enabled introspection/);

  const scopeDoc = { include: ['example.com'], exclude: [], allowed_ports: [443], methods: ['GET'] };
  const blocked = await probe(async () => assert.fail('must not send POST'), { scopeDoc });
  assert.equal(blocked.runs['ishastra-graphql'].state, 'skipped', 'the customer did not allow it, so it says nothing about the target');
  assert.match(blocked.runs['ishastra-graphql'].detail, /approval covers only GET/);
});

test('OpenAPI analyzer tests declared secured GET endpoints without the sign-in headers', async () => {
  const spec = JSON.stringify({
    openapi: '3.0.0',
    components: { securitySchemes: { bearer: { type: 'http', scheme: 'bearer' } } },
    paths: {
      '/users': { get: { security: [{ bearer: [] }] } },
      '/public': { get: { security: [] } },
    },
  });
  const seen = [];
  const fetchFn = async (url, init) => {
    const path = new URL(url).pathname;
    seen.push({ path, auth: new Headers(init.headers).get('authorization') });
    if (path === '/openapi.json') return new Response(spec, { headers: { 'content-type': 'application/json' } });
    if (path === '/users') return new Response('{"users":[]}', { headers: { 'content-type': 'application/json' } });
    return new Response('not found', { status: 404, headers: { 'content-type': 'text/plain' } });
  };
  const result = await runAdapterScan('api', 'https://example.com/', ['ishastra-openapi'], ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS,
    fetch: fetchFn,
    headers: { Authorization: 'Bearer secret' },
  });
  const finding = result.findings.find((f) => f.title.includes('GET /users'));
  assert.ok(finding);
  assert.equal(finding.cwe, 'CWE-306');
  assert.match(result.runs['ishastra-openapi'].detail, /1 of 1 tested secured GET endpoint/);
  assert.equal(seen.find((c) => c.path === '/users')?.auth, null, 'the access-control probe is anonymous');
  assert.ok(!seen.some((c) => c.path === '/public'), 'an endpoint documented as public is not probed');
});

test('OpenAPI analyzer says when a secured endpoint gave no usable answer', async () => {
  const spec = JSON.stringify({ openapi: '3.0.0', security: [{ key: [] }], paths: { '/users': { get: {} } } });
  const { fetchFn } = mockFetch({ '/': { body: 'home' }, '/openapi.json': { body: spec }, '/users': { status: 503, body: 'down' } });
  const { runs } = await runAdapterScan('api', 'https://example.com/', ['ishastra-openapi'], ADAPTER_LIST, { dnsLookup: PUBLIC_DNS, fetch: fetchFn });
  assert.equal(runs['ishastra-openapi'].state, 'incomplete');
  assert.match(runs['ishastra-openapi'].detail, /HTTP 503/);
});

test('OpenAPI analyzer finds the address of an endpoint with a space again', async () => {
  const spec = JSON.stringify({ openapi: '3.0.0', security: [{ key: [] }], paths: { '/user list': { get: {} } } });
  const { fetchFn } = mockFetch({ '/': { body: 'home' }, '/openapi.json': { body: spec }, '/user%20list': { body: '{"id":1}', headers: { 'content-type': 'application/json' } } });
  const { findings } = await runAdapterScan('api', 'https://example.com/', ['ishastra-openapi'], ADAPTER_LIST, { dnsLookup: PUBLIC_DNS, fetch: fetchFn });
  const open = findings.find((f) => f.cwe === 'CWE-306');
  assert.deepEqual(placesOf(open).map((place) => place.url), ['https://example.com/user%20list']);
});

test('OpenAPI analyzer accepts an earlier open endpoint once the document calls it public', async () => {
  const spec = JSON.stringify({ openapi: '3.0.0', security: [{ key: [] }], paths: { '/users/{id}': { get: { security: [] } } } });
  const { fetchFn } = mockFetch({ '/': { body: 'home' }, '/openapi.json': { body: spec }, '/users/1': { body: '{"id":1}', headers: { 'content-type': 'application/json' } } });
  const { runs, findings } = await runAdapterScan('api', 'https://example.com/', ['ishastra-openapi'], ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS, fetch: fetchFn, revisit: [{ check: 'ishastra-openapi', url: 'https://example.com/users/1' }],
  });
  assert.equal(runs['ishastra-openapi'].state, 'ok');
  assert.deepEqual(findings.filter((f) => f.title.includes('/users')), []);
});

test('sign-in headers stay with the target: not on another host, port or an unencrypted address', async () => {
  const visit = async (from, to) => {
    const sent = {};
    await guardHttpGet(from, {
      dnsLookup: PUBLIC_DNS,
      followRedirects: true,
      headers: { Cookie: 'sid=1', 'X-Api-Key': 'k' },
      fetch: async (url, { headers }) => {
        sent[url] = ['Cookie', 'X-Api-Key'].filter((name) => new Headers(headers).has(name)).length;
        return url === from ? new Response('', { status: 302, headers: { location: to } }) : new Response('ok');
      },
    });
    assert.equal(sent[from], 2);
    return sent[to];
  };
  assert.equal(await visit('https://example.com/', 'https://example.com/home'), 2, 'same site');
  assert.equal(await visit('http://example.com/', 'https://example.com/'), 2, 'upgrade to HTTPS');
  assert.equal(await visit('https://example.com/', 'http://example.com/'), 0, 'downgrade to HTTP');
  assert.equal(await visit('https://example.com/', 'https://www.example.com/'), 0, 'another host');
  assert.equal(await visit('https://example.com/', 'https://example.com:8443/'), 0, 'another port');
  assert.equal(await visit('http://example.com/', 'https://example.com:8443/'), 0, 'upgrade to HTTPS on another port');
});

test('a check keeps its own test header after a redirect to another host, where the sign-in ends', async () => {
  const cookies = [];
  const { findings } = await runAdapterScan('web-deep', 'https://example.com/', ['ishastra-dynamic-validation'], ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS,
    headers: { Cookie: 'sid=1' },
    fetch: async (url, { headers }) => {
      const sent = new Headers(headers);
      if (new URL(url).hostname === 'example.com') return new Response('', { status: 301, headers: { location: 'https://www.example.com/' } });
      cookies.push(sent.get('cookie'));
      return new Response('home', { headers: { 'access-control-allow-origin': sent.get('origin') ?? '' } });
    },
  });
  assert.ok(findings.some((f) => f.title === 'Arbitrary CORS Origin Reflection'));
  assert.deepEqual(cookies.filter(Boolean), []);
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

test('Crawler reads robots.txt and flags a serve-index listing that nothing links to', async () => {
  const { fetchFn } = mockFetch({
    '/': { body: '<html><body>home, no links here</body></html>', headers: { 'content-type': 'text/html' } },
    '/robots.txt': { body: 'User-agent: *\nDisallow: /ftp/\nDisallow: /uploads\n', headers: { 'content-type': 'text/plain' } },
    // Node "serve-index" (common on Express apps) titles the page differently from Apache/nginx "Index of /".
    '/ftp/': { body: '<!doctype html><html><head><title>listing directory /ftp</title></head><body><ul id="files"></ul></body></html>', headers: { 'content-type': 'text/html' } },
    '/uploads': { body: '<html><body>an ordinary page</body></html>', headers: { 'content-type': 'text/html' } },
  });
  const result = await runAdapterScan('web-crawl', 'https://example.com/', ['ishastra-crawl'], ADAPTER_LIST, { dnsLookup: PUBLIC_DNS, fetch: fetchFn });
  assert.equal(result.runs['ishastra-crawl'].state, 'ok', result.runs['ishastra-crawl'].detail);
  const listing = result.findings.find((f) => f.title.includes('Directory Listing'));
  assert.ok(listing && listing.evidence.includes('/ftp'), 'the serve-index /ftp folder named in robots.txt is found');
  assert.ok(!result.findings.some((f) => f.title.includes('Directory Listing') && f.evidence.includes('/uploads')), 'an ordinary page from robots.txt is not called a listing');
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

test('a lost connection is asked again within the same time limit, a refused one is not', async (t) => {
  let requests = 0;
  let ignored = 1;
  const target = await startTarget(t, (_req, res) => { requests += 1; if (requests > ignored) res.end('hello'); });
  const get = async (url) => {
    requests = 0;
    const started = Date.now();
    const { ok, body, reason } = await guardHttpGet(url, { allowLoopback: true, timeoutMs: 1000 });
    return { ok, body, reason, ms: Date.now() - started };
  };
  const recovered = await get(target.url);
  assert.deepEqual([recovered.ok, recovered.body, requests], [true, 'hello', 2]);

  ignored = Infinity;
  const silent = await get(target.url);
  assert.deepEqual([silent.ok, silent.reason, requests], [false, 'no answer in time', 2]);
  assert.ok(silent.ms < 1400, `the second request got no time of its own (${silent.ms} ms)`);

  ignored = 0;
  assert.deepEqual([(await get(target.url)).ok, requests], [true, 1], 'an answer in time is not asked for twice');
  const refused = await get(`http://127.0.0.1:${await freePort()}/`);
  assert.equal(refused.reason, 'connection refused');
  assert.ok(refused.ms < 400, `a refusal is final (${refused.ms} ms)`);
});

test('a scan looks up a name once, repeats a lookup that failed for the moment, and still checks every address', async () => {
  const problem = (code) => Object.assign(new Error(code), { code });
  const answers = [problem('EAI_AGAIN'), [{ address: '93.184.216.34', family: 4 }], problem('ENOTFOUND')];
  let asked = 0;
  const dnsLookup = createScanLookup(async () => { const answer = answers[asked++]; if (answer instanceof Error) throw answer; return answer; });
  const find = (host, scopeDoc) => resolvePublicTarget(`https://${host}/`, { dnsLookup, scopeDoc });
  assert.deepEqual([(await find('a.example.test')).ips, asked], [['93.184.216.34'], 2]);
  assert.deepEqual([(await find('a.example.test')).ok, asked], [true, 2]);
  assert.equal((await find('a.example.test', { exclude: ['93.184.216.34'] })).blocked, true, 'an address that was excluded meanwhile');
  assert.match((await find('b.example.test')).reason, /ENOTFOUND/);
  assert.equal(asked, 3, 'a name that does not exist is not asked for again');
});

test('evaluateAdapterRuns marks live scanner results and keeps partial when a check is missing', () => {
  const run = evaluateAdapterRuns('quick-evidence', null, ADAPTER_LIST, {
    'ishastra-git-exposure': { state: 'ok', elapsed_ms: 42, detail: 'Checked 6 paths.' },
  });
  assert.equal(run.runs.find((r) => r.adapter === 'ishastra-git-exposure')?.state, 'ok');
  assert.equal(run.runs.find((r) => r.adapter === 'ishastra-http')?.state, 'not_run');
  assert.equal(run.hasUnavailable, true);
});


const LOCAL = { allowLoopback: true };
const HARDENED = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'content-security-policy': "default-src 'self'",
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
};

async function listen(t, server) {
  const sockets = new Set();
  server.on('connection', (socket) => sockets.add(socket.on('error', () => {})));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { server.close(); for (const socket of sockets) socket.destroy(); });
  return server.address().port;
}

async function check(adapterId, answer, target = 'https://example.com/') {
  const { runs, findings } = await runAdapterScan('web', target, [adapterId], ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS,
    fetch: async (url, init) => {
      const [status, body = '', headers = {}] = await answer(new URL(url), init.headers, init.signal);
      return new Response([204, 304].includes(status) ? null : body, { status, headers });
    },
  });
  return { run: runs[adapterId], titles: findings.map((f) => f.title), findings };
}

test('A target cannot keep a request open', async (t) => {
  const drip = (socket, text) => {
    let i = 0;
    const timer = setInterval(() => socket.write(text[i++ % text.length]), 50);
    socket.on('close', () => clearInterval(timer));
  };
  const servers = {
    'a protocol upgrade': (s) => s.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: other\r\nConnection: Upgrade\r\n\r\n'),
    'endless early hints': (s) => drip(s, ['HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n']),
    'slow headers': (s) => { s.write('HTTP/1.1 200 OK\r\nX-Slow: '); drip(s, 'a'); },
    'a slow body': (s) => { s.write('HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n'); drip(s, 'a'); },
  };
  await Promise.all(Object.entries(servers).map(async ([name, answer]) => {
    const port = await listen(t, net.createServer(answer));
    const res = await Promise.race([
      guardHttpGet(`http://127.0.0.1:${port}/`, { ...LOCAL, timeoutMs: 500 }),
      new Promise((resolve) => { setTimeout(resolve, 4000, 'still waiting'); }),
    ]);
    assert.notEqual(res, 'still waiting', name);
    assert.equal(res.ok, name === 'a slow body', name);
  }));
});

test('A request uses every address of a name, and needs no DNS for an IP address', async (t) => {
  const port = await listen(t, net.createServer((s) => s.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')));
  const second = await guardHttpGet(`http://two-addresses.test:${port}/`, {
    ...LOCAL,
    dnsLookup: async () => [{ address: '::1', family: 6 }, { address: '127.0.0.1', family: 4 }],
  });
  assert.equal(second.status, 200, second.reason);

  const literal = await runSafeHeaderProbe('https://[2606:4700:4700::1111]/', {
    dnsLookup: async (name) => { throw new Error(`DNS was asked for ${name}`); },
    fetch: async () => new Response('ok', { headers: HARDENED }),
  });
  assert.equal(literal.mode, 'live_checked', literal.reason);
});

test('A name that resolves to an excluded address is not contacted', async () => {
  const scopeDoc = { include: ['app.example.com'], exclude: ['192.0.2.7'], allowed_ports: [443] };
  for (const address of ['192.0.2.7', '::ffff:192.0.2.7']) {
    const res = await guardHttpGet('https://app.example.com/', {
      scopeDoc,
      dnsLookup: async () => [{ address, family: net.isIPv6(address) ? 6 : 4 }],
      fetch: async () => assert.fail(`${address} was contacted`),
    });
    assert.equal(res.blocked, true, address);
    assert.match(res.reason, /excluded/);
  }
});

test('An untrusted certificate is a finding and the other checks still run', async (t) => {
  const port = await listen(t, https.createServer(createCertificate(t), (req, res) => {
    res.writeHead(req.url === '/' || req.url === '/.env' ? 200 : 404, HARDENED);
    res.end(req.url === '/.env' ? 'DB_PASSWORD=secret\n' : 'home');
  }));
  const target = `https://127.0.0.1:${port}/`;

  const probe = await runSafeHeaderProbe(target, LOCAL);
  assert.equal(probe.mode, 'live_checked', probe.reason);
  assert.equal(probe.https_ok, false);
  const titles = findingsFromProbe(probe).map((f) => `${f.title}: ${f.evidence}`);
  assert.equal(titles.length, 1, titles.join('\n'));
  assert.match(titles[0], /^Untrusted TLS Certificate: .*self-signed/);

  const { findings } = await runAdapterScan('web', target, ['ishastra-git-exposure'], ADAPTER_LIST, LOCAL);
  assert.deepEqual(findings.map((f) => f.severity), ['critical']);
});

test('A server error is neither a result nor a successful check', async () => {
  const probe = await runSafeHeaderProbe('https://example.com/', { dnsLookup: PUBLIC_DNS, fetch: async () => new Response('down', { status: 503, headers: HARDENED }) });
  assert.equal(probe.headers_score, null);
  assert.match(probe.reason, /HTTP 503.*No headers were checked/);
  const findings = findingsFromProbe(probe);
  assert.deepEqual(findings, []);
  assert.equal(evaluateAdapterRuns('web', probe).runs[0].state, 'unreachable');
  assert.doesNotMatch(JSON.stringify([findings, evaluateAdapterRuns('web', probe)]), /sandbox|fabricated/);

  for (const { id } of ADAPTER_LIST.filter((a) => a.kind === 'builtin' && !['ishastra-http', 'ishastra-tcp'].includes(a.id))) {
    const { run, titles } = await check(id, () => [503, 'down']);
    assert.equal(run.state, 'unreachable', id);
    assert.match(run.detail, /HTTP 503/, id);
    assert.deepEqual(titles, [], id);
  }
});

test('The header check judges what a browser would enforce', async () => {
  const probe = async (headers, status = 200, body = 'ok') => {
    const all = new Headers({ ...HARDENED });
    for (const [name, value] of Object.entries(headers)) {
      all.delete(name);
      for (const item of [value].flat()) if (item) all.append(name, item);
    }
    return runSafeHeaderProbe('https://example.com/', { dnsLookup: PUBLIC_DNS, fetch: async () => new Response(body, { status, headers: all }) });
  };
  const csp = (...policies) => ({ 'content-security-policy': policies });
  const cases = [
    [{}],
    [{ 'x-frame-options': '', ...csp("default-src 'self'; frame-ancestors 'none'") }],
    [{ 'x-frame-options': 'ALLOWALL' }, 'Missing X-Frame-Options Clickjacking Protection'],
    [{ 'x-frame-options': '', ...csp("default-src 'self'; frame-ancestors *") }, 'Missing X-Frame-Options Clickjacking Protection'],
    [csp("script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'")],
    [csp("script-src 'sha256-abc=' 'unsafe-inline'")],
    [csp("default-src 'self' 'unsafe-inline'; script-src 'self'")],
    [csp("frame-ancestors 'none'", "script-src 'self'")],
    [csp("script-src 'self'", "script-src 'self' 'unsafe-inline'")],
    [csp("img-src 'self'"), 'CSP Has No Script-Source Restriction'],
    [csp("script-src 'self' 'unsafe-inline'"), 'CSP Allows Unsafe Inline Scripts'],
    [csp("default-src 'self' 'unsafe-eval'"), 'CSP Allows Unsafe Eval'],
    [csp('script-src https:'), 'CSP Uses Wildcard Script Source'],
    [csp('script-src *'), 'CSP Uses Wildcard Script Source'],
  ];
  for (const [headers, expected] of cases) {
    const result = await probe(headers);
    const titles = findingsFromProbe(result).map((f) => f.title);
    assert.deepEqual(titles, expected ? [expected] : [], JSON.stringify(headers));
    assert.equal(result.headers_score, expected?.startsWith('Missing') ? 83 : 100, JSON.stringify(headers));
  }

  const behindCloudflare = '<title>Shop</title><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>';
  assert.equal((await probe({}, 200, behindCloudflare)).mode, 'live_checked');
  assert.equal((await probe({}, 403, '<title>Just a moment...</title>')).mode, 'challenge_blocked');
});

test('The TCP check tells an open port from a closed one, also for a host name', async (t) => {
  const scan = async (port) => {
    const { runs, findings } = await runAdapterScan('ports', `http://app.test:${port}/`, ['ishastra-tcp'], ADAPTER_LIST, {
      ...LOCAL,
      scopeDoc: { include: ['app.test'], exclude: [], allowed_ports: [port] },
      dnsLookup: async () => [{ address: '127.0.0.1', family: 4 }],
    });
    return { ...runs['ishastra-tcp'], findings };
  };
  const silent = await scan(await listen(t, net.createServer(() => {})));
  assert.match(`${silent.state} ${silent.detail}`, /^ok .*is open/);
  const ssh = await scan(await listen(t, net.createServer((s) => s.write('SSH-2.0-Test\r\n'))));
  assert.match(ssh.findings[0]?.evidence ?? ssh.detail, /SSH-2\.0-Test/);

  const gone = net.createServer();
  const port = await listen(t, gone);
  await new Promise((resolve) => gone.close(resolve));
  const closed = await scan(port);
  assert.match(`${closed.state} ${closed.detail}`, /^ok .*is closed/);
});

test('A check that got no answer for some paths is incomplete and stays inside its time budget', async (t) => {
  const alive = setInterval(() => {}, 1000);
  t.after(() => clearInterval(alive));
  const limited = await check('ishastra-git-exposure', ({ pathname }) => {
    if (pathname === '/.git/HEAD') return [200, 'ref: refs/heads/main\n'];
    return pathname === '/' ? [200, 'home'] : [429, 'slow down'];
  });
  assert.equal(limited.run.state, 'incomplete');
  assert.match(limited.run.detail, /1 of 10 .*HTTP 429/);
  assert.equal(limited.findings.length, 1);

  const started = Date.now();
  const { runs } = await runAdapterScan('web', 'https://example.com/', ['ishastra-git-exposure'], [{ id: 'ishastra-git-exposure', time_budget_s: 1 }], {
    dnsLookup: PUBLIC_DNS,
    fetch: (url, { signal }) => (new URL(url).pathname === '/'
      ? Promise.resolve(new Response('home'))
      : new Promise((_resolve, reject) => { signal.addEventListener('abort', () => reject(signal.reason)); })),
  });
  assert.equal(runs['ishastra-git-exposure'].state, 'unreachable');
  assert.ok(Date.now() - started < 3000, `took ${Date.now() - started} ms`);
});

test('Harmless answers are not reported', async () => {
  const html = { 'content-type': 'text/html' };
  const json = { 'content-type': 'application/json' };
  const cases = {
    'a text page for every path': ['ishastra-git-exposure', () => [200, 'file not found']],
    'an example configuration for every path': ['ishastra-git-exposure', () => [200, 'EXAMPLE_KEY=value\n']],
    'metrics-like text for every path': ['ishastra-cloud-config', () => [200, '# HELP nothing\n']],
    'a single page app': ['ishastra-mobile', () => [200, '<!doctype html><title>App</title>', html]],
    'the same JSON for every path': ['ishastra-authz', () => [200, '{"status":"running"}', json]],
    'the same JSON for every address of an API': ['ishastra-authz', ({ pathname }) => (pathname.startsWith('/api/') ? [200, '{"status":"running"}', json] : [404])],
    'JSON that asks for a login': ['ishastra-authz', ({ pathname }) => (pathname === '/api/admin' ? [200, '{"error":"authentication required"}', json] : [404])],
    'a home page that links to /admin': ['ishastra-authz', ({ pathname }) => (pathname === '/admin' ? [403] : pathname === '/' ? [200, '<a href="/admin">', html] : [404])],
    'a redirect to the own login page': ['ishastra-ssrf-oob', ({ searchParams }) => (searchParams.has('next') ? [302, '', { location: `/login?next=${encodeURIComponent(searchParams.get('next'))}` }] : [200, 'home', html])],
    'cookie flags without spaces': ['ishastra-dynamic-validation', () => [200, 'home', { 'set-cookie': 'sid=1;Secure;HttpOnly;SameSite=Lax' }]],
    'input shown without its special characters': ['ishastra-dynamic-validation', ({ searchParams }) => [200, `<input value="${(searchParams.get('q') ?? '').replace(/\W/g, '')}">`, html]],
    'escaped input': ['ishastra-dynamic-validation', ({ searchParams }) => [200, `<input value="${(searchParams.get('q') ?? '').replaceAll('"', '&quot;')}">`, html]],
  };
  for (const [name, [adapterId, answer]] of Object.entries(cases)) {
    const { run, titles } = await check(adapterId, answer);
    assert.equal(run.state, 'ok', `${name}: ${run.detail}`);
    assert.deepEqual(titles, [], name);
  }
});

test('Real problems are still reported', async () => {
  const html = { 'content-type': 'text/html' };
  const listing = (name) => [200, `<title>Index of /${name}</title><a href="/a/">a</a><a href="/b/">b</a>`, html];
  const spec = { openapi: '3.0.0', info: { description: 'x'.repeat(700_000) }, paths: { '/users': { get: {} } } };
  const cases = [
    ['ishastra-openapi', ({ pathname }) => (pathname === '/openapi.json' ? [200, JSON.stringify(spec)] : [404]), /Without Authentication Scheme/],
    ['ishastra-git-exposure', ({ pathname }) => (pathname === '/.svn/entries' ? [200, '12\n'] : [404]), /SVN metadata/],
    ['ishastra-authz', ({ pathname }, headers) => (pathname === '/admin' ? [403] : [headers['X-Original-URL'] && headers['X-Original-URL'] !== '/admin' ? 404 : 200, 'Welcome to /admin', html]), /X-Original-URL Authorization Bypass/],
    ['ishastra-dynamic-validation', ({ searchParams }) => [200, `<input value="${searchParams.get('q')}">`, html], /Unencoded Query Parameter/],
    ['ishastra-ssrf-oob', ({ searchParams }) => (searchParams.has('next') ? [302, '', { location: searchParams.get('next') }] : [200, 'home', html]), /Open Redirect/],
  ];
  for (const [adapterId, answer, expected] of cases) {
    const { titles, run } = await check(adapterId, answer);
    assert.equal(titles.length, 1, `${adapterId}: ${run.detail} ${titles}`);
    assert.match(titles[0], expected);
  }

  const crawl = await check('ishastra-crawl', ({ pathname }) => listing(pathname.slice(1)));
  assert.deepEqual(crawl.titles, ['Directory Listing Enabled'], 'one finding for the whole target, and none that another check reports already');
  const listingFinding = crawl.findings.find((f) => f.title === 'Directory Listing Enabled');
  assert.match(listingFinding.evidence, /example\.com\/, .*\/a\/, .*\/b\//);
});

test('Redirect parameters of links are tested, and looked at again after the link is gone', async () => {
  const site = (link) => ({ pathname, searchParams }) => (pathname === '/go'
    ? [302, '', { location: searchParams.get('url') ?? '/' }] : [200, link, { 'content-type': 'text/html' }]);
  const { findings } = await check('ishastra-ssrf-oob', site('<a href="/go?url=/a&amp;token=0123456789abcdef">a</a><a href="/remove?url=/a">b</a>'));
  const redirect = findings.find((f) => f.title === 'Unvalidated Open Redirect via "url" Parameter');
  assert.ok(redirect && !redirect.evidence.includes('0123456789abcdef'));

  const again = async (app, evidence) => runAdapterScan('full', 'https://example.com/', ['ishastra-ssrf-oob'], ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS,
    revisit: placesOf({ check: 'ishastra-ssrf-oob', evidence }),
    fetch: async (url) => { const [status, body, headers] = app(new URL(url)); return new Response(body, { status, headers }); },
  });
  const hidden = await again(site('no links'), redirect.evidence);
  assert.equal(hidden.runs['ishastra-ssrf-oob'].state, 'incomplete', 'the address had a secret that is not stored, so nothing is decided');
  const known = await again(site('no links'), redirect.evidence.replace(/&token=\S+/, ''));
  assert.ok(known.findings.some((f) => f.title.includes('"url"')));
});

test('External scanners: a result is only what the program really found', async () => {
  const run = (id, stdout, { error = null, stderr = '', fetch = mockFetch({}).fetchFn } = {}) => runAdapterScan('web-full', 'https://example.com/', [id], ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS, fetch, isBinaryAvailable: async () => true, runBinary: async () => ({ error, stdout, stderr, timedOut: false }),
  }).then(({ runs, findings }) => ({ ...runs[id], titles: findings.map((f) => f.title) }));
  const port = (service) => `<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service ${service}/></port>`;

  const guessed = await run('nmap', port('name="http-proxy" method="table" conf="3"'));
  assert.deepEqual([guessed.state, guessed.titles], ['ok', []], 'a name from the port table is not a disclosed version');
  assert.deepEqual((await run('nmap', port('name="http" product="Apache httpd" version="2.4.49" method="probed" conf="10"'))).titles, ['Service Version Disclosure (nmap)']);

  const nikto = await run('nikto', `- Nikto v2.6.1
+ Target IP:          127.0.0.1
+ Proxy:              127.0.0.1:44615
+ SSL Info:           Subject:  /CN=localhost
                      Ciphers:  TLS_AES_256_GCM_SHA384
+ Platform:           Linux/Unix
+ Server: Apache/2.4.49 (Unix)
+ [999100] /: Uncommon header(s) 'x-ishastra-scope-block' found, with contents: true.
+ No CGI Directories found (use '-C all' to force check all possible dirs). CGI tests skipped.
+ [006609] /.git/HEAD: Git HEAD file found. Full repo details may be present.
+ 4213 requests: 0 errors and 10 items reported on the remote host
+ 1 host(s) tested
`);
  assert.deepEqual([nikto.state, nikto.titles], ['ok', ['Nikto: /.git/HEAD: Git HEAD file found. Full repo details may be present.']]);
  const everywhere = async (url) => new Response(url.endsWith('/real.sql') ? 'CREATE TABLE a' : '<html>start page</html>');
  const answersAll = await run('nikto', `- Nikto v2.6.1
+ /: Suggested security header missing: content-security-policy.
+ /.htpasswd: Contains authorization information.
+ /real.sql: Database SQL.
+ /a/../../etc/passwd: The file is readable.
`, { fetch: everywhere });
  assert.deepEqual(answersAll.titles, ['/: Suggested security header missing: content-security-policy.', '/real.sql: Database SQL.', '/a/../../etc/passwd: The file is readable.']
    .map((text) => `Nikto: ${text}`), 'a file is not found when the site answers every address with the same page');
  const refused = await run('nikto', '- Nikto v2.6.1\n+ [FAIL] Unable to connect to example.com:443.\n');
  assert.deepEqual([refused.state, refused.titles], ['error', []]);
  assert.match(refused.detail, /Unable to connect/);
  const cut = await run('nikto', '- Nikto v2.6.1\n+ Server: nginx\n+ ERROR: Host maximum execution time of 600 seconds reached\n');
  assert.deepEqual([cut.state, cut.titles], ['timeout', []]);

  const failed = await run('nuclei', '', { error: { code: 1 }, stderr: '[INF] Current version\n[FTL] Could not run nuclei: \x1b[31mno templates provided for scan\n' });
  assert.equal(failed.state, 'error');
  assert.match(failed.detail, /\(1\): \[FTL\] Could not run nuclei: \[31mno templates provided for scan$/);
});

test('Only two external scanners run at once, and a cancelled scan does not wait for its turn', async () => {
  let running = 0;
  let most = 0;
  const scan = (work, opts = {}) => runAdapterScan('web-deep', 'https://app.example.com/', ['nuclei'], ADAPTER_LIST, {
    ...opts,
    plugins: { nuclei: async () => {
      running += 1;
      most = Math.max(most, running);
      try { return await work(); } finally { running -= 1; }
    } },
  }).then(({ runs }) => runs.nuclei.state);
  const work = async () => { await sleep(30); return { state: 'ok', detail: 'done' }; };
  const broken = async () => { throw new Error('crashed'); };

  assert.deepEqual(await Promise.all([broken, broken, work, work, work, work].map((w) => scan(w))), ['error', 'error', 'ok', 'ok', 'ok', 'ok']);
  assert.equal(most, 2);

  let release;
  const held = new Promise((resolve) => { release = resolve; });
  const busy = [1, 2].map(() => scan(async () => { await held; return { state: 'ok', detail: 'done' }; }));
  const cancel = new AbortController();
  const waiting = scan(() => assert.fail('must not start'), { signal: cancel.signal });
  await sleep(10);
  assert.equal(running, 2);
  cancel.abort();
  assert.equal(await waiting, 'cancelled');
  release();
  assert.deepEqual(await Promise.all(busy), ['ok', 'ok']);
});

test('a check that had nothing to test does not count as done', async () => {
  const { runs } = await runAdapterScan('web-full', 'https://example.com/', ['sqlmap'], ADAPTER_LIST, { dnsLookup: PUBLIC_DNS });
  assert.equal(runs.sqlmap.state, 'skipped');
});

test('External scanners run in production, where local targets are not allowed', async (t) => {
  const scopeDoc = { include: ['example.com'], exclude: [], allowed_ports: [443] };
  for (const id of ['nuclei', 'nikto', 'sqlmap']) {
    const { runs } = await runAdapterScan('web-full', 'https://example.com/?id=1', [id], ADAPTER_LIST, {
      scopeDoc, dnsLookup: PUBLIC_DNS, fetch: mockFetch({}).fetchFn, isBinaryAvailable: async () => true,
      runBinary: async () => ({ error: null, stdout: 'not injectable', stderr: '', timedOut: false }),
    });
    assert.equal(runs[id].state, 'ok', `${id}: ${runs[id].detail}`);
  }
  const { port } = await startTarget(t);
  await assert.rejects(withScopedNetworkPolicy({ scopeDoc }, () => new Promise((resolve, reject) => {
    net.connect(port, '127.0.0.1', resolve).on('error', reject);
  })), /private\/loopback/, 'a connection to a local address is still refused');
});

const runWith = (adapter, target, opts) => runAdapterScan('x', target, [adapter], ADAPTER_LIST, { dnsLookup: PUBLIC_DNS, isBinaryAvailable: async () => true, ...opts });

test('what a scanner did not see for certain is never counted as checked', async () => {
  const { fetchFn } = mockFetch({ '/': { body: 'hello' } });
  const scan = async (adapter, result, target = 'http://app.test/?id=1') => (await runWith(adapter, target, {
    fetch: fetchFn, runBinary: async () => ({ error: null, stderr: '', timedOut: false, ...result }),
  })).runs[adapter].state;

  const port = (state, service = '') => `<port protocol="tcp" portid="80"><state state="${state}" reason="x"/>${service}</port>`;
  assert.equal(await scan('nmap', { stdout: port('closed') }), 'ok', 'a closed port is an answer');
  assert.equal(await scan('nmap', { stdout: port('filtered') }), 'unreachable', 'a firewall that drops everything is not');
  assert.equal(await scan('nmap', { stdout: '<nmaprun></nmaprun>' }), 'unreachable');
  assert.equal(await scan('nmap', { stdout: port('open', '<service name="tcpwrapped" method="probed"/>') }), 'incomplete', 'the server hung up on nmap');

  const match = (i) => JSON.stringify({ 'template-id': `t${i}`, info: { name: `Problem ${i}`, severity: 'low' } });
  assert.equal(await scan('nuclei', { stdout: match(1) }), 'ok');
  assert.equal(await scan('nuclei', { stdout: match(1), error: Object.assign(new Error('killed'), { signal: 'SIGKILL' }) }), 'incomplete', 'out of memory');
  assert.equal(await scan('sqlmap', { stdout: 'GET parameter id might not be injectable', error: Object.assign(new Error('crashed'), { code: 1 }) }), 'incomplete');
  assert.equal(await scan('nuclei', { stdout: Array.from({ length: 201 }, (_, i) => match(i)).join('\n') }), 'incomplete', 'a match that is not listed would look fixed');
  assert.equal(await scan('nikto', { stdout: Array.from({ length: 201 }, (_, i) => `+ /file${i}: Problem ${i}`).join('\n') }), 'incomplete');
});

test('a public folder is found again when nothing links to it any more', async () => {
  const listing = { check: 'ishastra-crawl', url: 'http://app.test/files/' };
  const pages = { '/': { body: '<a href="/files/">files</a>' }, '/files/': { body: '<title>Index of /files</title>' } };
  const crawl = (routes, opts) => runWith('ishastra-crawl', 'http://app.test/', { fetch: mockFetch(routes).fetchFn, ...opts });
  const listings = ({ findings }) => findings.filter((f) => f.title === 'Directory Listing Enabled').length;

  assert.equal(listings(await crawl(pages)), 1);
  const unlinked = { ...pages, '/': { body: 'no link' } };
  assert.equal(listings(await crawl(unlinked, { revisit: [listing] })), 1);
  const closed = await crawl({ '/': { body: 'no link' } }, { revisit: [listing] });
  assert.deepEqual([listings(closed), closed.runs['ishastra-crawl'].state], [0, 'ok']);
  const scopeDoc = { include: ['app.test'], allowed_ports: [80] };
  const outside = await crawl(unlinked, { revisit: [{ ...listing, url: 'http://other.test/files/' }], scopeDoc });
  assert.equal(outside.runs['ishastra-crawl'].state, 'incomplete', 'not allowed to look is not fixed');
});

test('an earlier script with a secret that may no longer be visited is not counted as checked', async () => {
  const { runs } = await runWith('ishastra-secrets', 'http://app.test/', {
    fetch: mockFetch({ '/': { body: 'home' } }).fetchFn,
    scopeDoc: { include: ['app.test'], allowed_ports: [80] },
    revisit: [{ check: 'ishastra-secrets', url: 'http://other.test/app.js' }],
  });
  assert.equal(runs['ishastra-secrets'].state, 'incomplete');
});

test('no answer of a target can make a check slow', async () => {
  const filler = '\n'.repeat(65_000);
  for (const body of [`${filler}x`, `10${filler}x`, `FROM x\n${filler}x`, `services:${filler}x`, `A${' '.repeat(65_000)}x`]) {
    const started = Date.now();
    await runWith('ishastra-git-exposure', 'http://app.test/', { fetch: async () => new Response(body, { headers: { 'content-type': 'text/plain' } }) });
    const took = Date.now() - started;
    assert.ok(took < 700, `took ${took} ms`);
  }
});
