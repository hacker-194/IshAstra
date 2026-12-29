import test from 'node:test';
import assert from 'node:assert/strict';
import { boot, startTarget } from './helpers/server.js';

test('batch assessments run each in-scope target and report refused targets without stopping', async (t) => {
  const page = (body) => (req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(`<html><body>${body}</body></html>`);
  };
  const first = await startTarget(t, page('a'));
  const second = await startTarget(t, page('b'));
  const server = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  await server.api('POST', '/api/scope', {
    program: 'Batch',
    include: ['127.0.0.1'],
    allowed_ports: [first.port, second.port],
  });

  const started = await server.api('POST', '/api/assess/batch', {
    targets: `${first.url}\n# a comment\n${second.url}\nhttps://outside.example/`,
    profile: 'quick-evidence',
    async: true,
  });
  assert.equal(started.status, 202);
  assert.equal(started.json.started, 2);
  assert.equal(started.json.failed, 1);
  const refused = started.json.results.find((item) => item.error);
  assert.match(refused.error, /outside authorized scope/);
  for (const result of started.json.results.filter((item) => item.job_id)) {
    for (;;) {
      const { json: job } = await server.api('GET', `/api/assess/${result.job_id}`);
      if (!['queued', 'running'].includes(job.state)) {
        assert.equal(job.state, 'completed');
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  }

  assert.equal((await server.api('POST', '/api/assess/batch', { targets: ' \n# only a comment' })).status, 400);
  assert.equal((await server.api('POST', '/api/assess/batch', { targets: [first.url], auth_headers: { Host: 'evil.test' } })).status, 400);
  assert.equal((await server.api('POST', '/api/assess/batch', { targets: [first.url], profile: 'unknown' })).status, 400);
  const tooMany = Array.from({ length: 51 }, (_, i) => `https://h${i}.example.com/`);
  assert.equal((await server.api('POST', '/api/assess/batch', { targets: tooMany })).status, 400);
});
