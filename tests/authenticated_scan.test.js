import test from 'node:test';
import assert from 'node:assert/strict';
import { boot, startTarget } from './helpers/server.js';

test('sign-in headers let checks see pages behind a login, are not returned, and are reused on retest', async (t) => {
  const site = { exposed: true };
  const target = await startTarget(t, (req, res) => {
    if (req.headers.authorization !== 'Bearer session-token-123') {
      res.writeHead(404, { 'content-type': 'text/plain' });
      return res.end('not found');
    }
    const leak = site.exposed && req.url === '/.env';
    const found = leak || req.url === '/';
    res.writeHead(found ? 200 : 404, { 'content-type': leak ? 'text/plain' : 'text/html' });
    return res.end(leak ? 'APP_SECRET=abc\nDB_PASS=xyz\n' : '<html><body>signed in</body></html>');
  });
  const server = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  await server.api('POST', '/api/scope', { program: 'Grey-box', include: ['127.0.0.1'], allowed_ports: [target.port] });

  const anonymous = await server.api('POST', '/api/assess', { target: target.url });
  assert.equal(anonymous.status, 201);
  assert.equal(anonymous.json.authenticated, false);
  assert.equal(anonymous.json.findings.some((f) => f.title.includes('/.env')), false);

  const authenticated = await server.api('POST', '/api/assess', {
    target: target.url,
    auth_headers: { Authorization: 'Bearer session-token-123' },
  });
  assert.equal(authenticated.status, 201);
  assert.equal(authenticated.json.authenticated, true);
  const leak = authenticated.json.findings.find((f) => f.title.includes('/.env'));
  assert.ok(leak, 'the authenticated check finds the exposed file');

  const detail = (await server.api('GET', `/api/assess/${authenticated.json.id}`)).json;
  const list = (await server.api('GET', '/api/assess')).json;
  const serialized = JSON.stringify([authenticated.json, detail, list]);
  assert.equal(serialized.includes('auth_sealed'), false);
  assert.equal(serialized.includes('session-token-123'), false);

  const retest = async () => {
    const started = await server.api('POST', `/api/findings/${leak.fingerprint}/retest`);
    assert.equal(started.status, 202);
    assert.equal(started.json.authenticated, true);
    for (;;) {
      const { json: job } = await server.api('GET', `/api/assess/${started.json.id}`);
      if (!['queued', 'running'].includes(job.state)) return job;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  };
  assert.match((await retest()).verdict, /^Still there/, 'the retest sends the same sign-in header');

  site.exposed = false;
  assert.match((await retest()).verdict, /^Fixed/);
  const stored = (await server.api('GET', `/api/findings/${leak.fingerprint}`)).json;
  assert.deepEqual([stored.status, stored.verification], ['resolved', 'retest_verified_fixed']);

  for (const bad of [[], { Host: 'evil.test' }, { Cookie: 'a=1\nX-Smuggled: y' }, { 'Bad Name': 'x' }]) {
    const res = await server.api('POST', '/api/assess', { target: target.url, auth_headers: bad });
    assert.equal(res.status, 400, `must refuse auth_headers ${JSON.stringify(bad)}`);
  }
});
