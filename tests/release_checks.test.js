import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import { ADAPTER_LIST } from '../lib/adapters.js';
import { runAdapterScan } from '../lib/scanner.js';
import { validateProductionConfig } from '../lib/config.js';
import { runSafeHttpGet } from '../lib/ssrf_guard.js';

function startFixtureServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        port: addr.port,
        origin: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

test('five built-in adapters detect real issues on authorized localhost and block out-of-scope targets', async () => {
  let receivedHostHeader = '';
  const fixture = await startFixtureServer((req, res) => {
    const reqUrl = new URL(req.url, 'http://127.0.0.1');
    if (reqUrl.pathname === '/api/admin') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ admin: true, users: 42 }));
    }
    if (reqUrl.pathname === '/admin') {
      if (req.headers['x-forwarded-for'] === '127.0.0.1') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        return res.end('admin panel');
      }
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      return res.end('forbidden');
    }
    if (reqUrl.pathname === '/.well-known/assetlinks.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify([{ relation: ['delegate_permission/common.handle_all_urls'], target: { package_name: 'com.example.app' } }]));
    }
    if (reqUrl.pathname === '/metrics') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      return res.end('# HELP http_requests_total Total requests\n# TYPE http_requests_total counter\nhttp_requests_total 7\n');
    }
    if (reqUrl.pathname === '/config.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ apiKey: 'redacted-test-value' }));
    }
    if (reqUrl.searchParams.has('next')) {
      res.writeHead(302, { Location: reqUrl.searchParams.get('next') });
      return res.end('');
    }
    receivedHostHeader = String(req.headers.host || '');
    const q = reqUrl.searchParams.get('q') || '';
    const origin = req.headers.origin;
    const headers = {
      'Content-Type': 'text/html',
      'Set-Cookie': 'sid=abc123; Path=/',
    };
    if (origin) {
      headers['Access-Control-Allow-Origin'] = origin;
      headers['Access-Control-Allow-Credentials'] = 'true';
    }
    res.writeHead(200, headers);
    res.end(`<html><body><a href="/go?callback=http://x.test">go</a><div>${q}</div></body></html>`);
  });

  try {
    const scopeDoc = {
      include: ['127.0.0.1'],
      exclude: [],
      allowed_ports: [fixture.port],
    };
    const res = await runAdapterScan(
      'api-full',
      `${fixture.origin}/`,
      ['ishastra-authz', 'ishastra-ssrf-oob', 'ishastra-dynamic-validation', 'ishastra-mobile', 'ishastra-cloud-config'],
      ADAPTER_LIST,
      { scopeDoc, allowLoopback: true },
    );

    assert.equal(res.runs['ishastra-authz'].state, 'ok');
    assert.ok(res.findings.some((f) => f.category === 'authz' && f.cwe === 'CWE-306'));
    assert.ok(res.findings.some((f) => f.category === 'authz' && f.cwe === 'CWE-290'));
    assert.ok(res.findings.some((f) => f.category === 'cors' && f.title.includes('Null Origin')));

    assert.equal(res.runs['ishastra-ssrf-oob'].state, 'ok');
    assert.ok(res.findings.some((f) => f.category === 'ssrf-surface' && f.cwe === 'CWE-601'));
    assert.ok(res.findings.some((f) => f.category === 'ssrf-surface' && f.cwe === 'CWE-918'));
    assert.match(res.runs['ishastra-ssrf-oob'].detail, /no OOB callback/i);

    assert.equal(res.runs['ishastra-dynamic-validation'].state, 'ok');
    assert.ok(res.findings.some((f) => f.category === 'cors' && f.severity === 'high'));
    assert.ok(res.findings.some((f) => f.category === 'cookies'));
    assert.ok(res.findings.some((f) => f.category === 'xss-hygiene' && f.cwe === 'CWE-79'));

    assert.equal(res.runs['ishastra-mobile'].state, 'ok');
    assert.ok(res.findings.some((f) => f.category === 'mobile' && f.cwe === 'CWE-319'));
    assert.match(res.runs['ishastra-mobile'].detail, /manual/i);

    assert.equal(res.runs['ishastra-cloud-config'].state, 'ok');
    assert.ok(res.findings.some((f) => f.category === 'cloud-config' && f.evidence.includes('/metrics')));
    assert.ok(res.findings.some((f) => f.category === 'cloud-config' && f.evidence.includes('/config.json')));
    assert.match(res.runs['ishastra-cloud-config'].detail, /cloud credentials/i);

    await runSafeHttpGet(`${fixture.origin}/`, {
      allowLoopback: true,
      headers: { Host: 'evil.example.com', 'X-Safe': 'ok', 'X-Bad': 'a\r\nInjected: 1' },
    });
    assert.equal(receivedHostHeader, `127.0.0.1:${fixture.port}`);

    let forbiddenHits = 0;
    const forbidden = await startFixtureServer((_req, res2) => {
      forbiddenHits += 1;
      res2.writeHead(200);
      res2.end('nope');
    });
    try {
      const blocked = await runAdapterScan(
        'api-full',
        `${forbidden.origin}/`,
        ['ishastra-authz', 'ishastra-ssrf-oob', 'ishastra-dynamic-validation', 'ishastra-mobile', 'ishastra-cloud-config'],
        ADAPTER_LIST,
        { scopeDoc, allowLoopback: true },
      );
      for (const id of ['ishastra-authz', 'ishastra-ssrf-oob', 'ishastra-dynamic-validation', 'ishastra-mobile', 'ishastra-cloud-config']) {
        assert.equal(blocked.runs[id].state, 'blocked', `${id} must block out-of-scope target`);
      }
      assert.equal(forbiddenHits, 0);
    } finally {
      await forbidden.close();
    }
  } finally {
    await fixture.close();
  }
});

test('Authz adapter ignores HTML SPA fallback responses for privileged paths', async () => {
  const fixture = await startFixtureServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!DOCTYPE html><html><body>app shell</body></html>');
  });
  try {
    const res = await runAdapterScan(
      'api-full',
      `${fixture.origin}/`,
      ['ishastra-authz'],
      ADAPTER_LIST,
      { scopeDoc: { include: ['127.0.0.1'], exclude: [], allowed_ports: [fixture.port] }, allowLoopback: true },
    );
    assert.equal(res.runs['ishastra-authz'].state, 'ok');
    assert.ok(
      !res.findings.some((f) => f.category === 'authz' && f.cwe === 'CWE-306'),
      'HTML fallback must not be reported as an exposed JSON endpoint',
    );
  } finally {
    await fixture.close();
  }
});

test('Docker Compose uses fixed images, and the application never gets the password of the database owner', () => {
  const services = fs.readFileSync('docker-compose.yml', 'utf8').split(/^volumes:/m)[0].split(/^ {2}(?=\w[\w-]*:$)/m).slice(1);
  const of = (name) => services.find((text) => text.startsWith(`${name}:`));
  const digest = (name) => /image: .*@(sha256:[0-9a-f]{64})/.exec(of(name))?.[1];
  assert.ok(digest('postgres') && digest('caddy'));
  assert.equal(digest('backup'), digest('postgres'));
  assert.deepEqual(services.filter((text) => text.includes('SQL_ADMIN_PASSWORD')).map((text) => text.split(':')[0]), ['postgres', 'migrate', 'backup']);

});

test('Docker Compose runs the scanner without secrets and on a network of its own', () => {
  const services = fs.readFileSync('docker-compose.yml', 'utf8').split(/^volumes:/m)[0].split(/^ {2}(?=\w[\w-]*:$)/m).slice(1);
  const scanner = services.find((text) => text.startsWith('scanner:'));
  assert.doesNotMatch(scanner, /SQL_|\*database|SECRET|HMAC|API_KEY|TOKEN|secrets|ports:|firebase/);
  assert.match(scanner, /^ {4}networks:\n {6}- scanner-net\n {4}\w/m);
  assert.equal(services.filter((text) => text.includes('- scanner-net')).length, 1);
});

test('CI security gate workflow removes third-party URLs and uses safe jq payload construction', () => {
  const workflow = fs.readFileSync('.github/workflows/security-gate.yml', 'utf8');
  assert.ok(!workflow.includes('prashannaghimire'), 'Must not hardcode third-party URL');
  assert.ok(workflow.includes('jq -n'), 'Must build JSON safely with jq -n');
  assert.ok(workflow.includes('ISHASTRA_SERVER_URL secret is required'));
  assert.ok(workflow.includes('ISHASTRA_API_KEY secret is required'));
  assert.ok(workflow.includes('has_sarif'));
  assert.ok(!/passed=true/.test(workflow), 'a run without configuration must not claim a pass');
});

test('Production config validator warns on unsafe test overrides and missing webhook allowlist', () => {
  const base = {
    NODE_ENV: 'production',
    ISHASTRA_API_KEY: 'a'.repeat(32),
    ISHASTRA_AUDIT_HMAC_KEY: 'b'.repeat(32),
    ISHASTRA_BUNDLE_SECRET: 'c'.repeat(32),
    ISHASTRA_PASSPORT_SECRET: 'e'.repeat(32),
    SQL_HOST: 'db.internal',
    SQL_DB_NAME: 'ishastra',
    SQL_USER: 'ishastra_app',
    SQL_PASSWORD: 'strong-db-password-value',
    ISHASTRA_ALLOWED_DOMAINS: 'pilot.example.com',
    ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1',
    ISHASTRA_RATE_LIMIT_DISABLED: '1',
  };
  const res = validateProductionConfig({ ...base, ISHASTRA_ERROR_WEBHOOK_URL: 'https://hooks.example.test/ishastra' });
  assert.equal(res.ok, true);
  assert.ok(res.warnings.some((w) => w.includes('ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE')));
  assert.ok(res.warnings.some((w) => w.includes('ISHASTRA_RATE_LIMIT_DISABLED')));
  assert.ok(res.warnings.some((w) => w.includes('ISHASTRA_WEBHOOK_ALLOWLIST')));
  const noHook = validateProductionConfig(base);
  assert.ok(!noHook.warnings.some((w) => w.includes('ISHASTRA_WEBHOOK_ALLOWLIST')), 'no warning when no webhook is set');
});

test('Backup, restore, and Caddy TLS ops templates exist without hardcoded passwords', () => {
  for (const file of ['scripts/backup-db.sh', 'scripts/restore-db.sh', 'examples/Caddyfile']) {
    const content = fs.readFileSync(file, 'utf8');
    assert.ok(content.length > 100, `${file} should be populated`);
    assert.ok(!/password\s*=\s*['"][^$]/i.test(content), `${file} must not hardcode passwords`);
  }
});
