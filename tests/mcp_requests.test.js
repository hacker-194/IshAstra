import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TOOL_REQUESTS, resolveConfig, callIshastra } from '../mcp/requests.mjs';

test('run_assessment builds POST /api/assess with target + default profile', () => {
  const r = TOOL_REQUESTS.run_assessment({ target: 'https://in.scope.example' });
  assert.equal(r.method, 'POST');
  assert.equal(r.path, '/api/assess');
  assert.equal(r.body.target, 'https://in.scope.example');
  assert.equal(r.body.profile, 'quick-evidence');
  assert.equal(r.body.async, false);
});

test('run_assessment requires a target', () => {
  assert.throws(() => TOOL_REQUESTS.run_assessment({}), /target is required/);
});

test('get_assessment / sarif require a job_id and stay under /api/assess', () => {
  assert.throws(() => TOOL_REQUESTS.get_assessment({}), /job_id is required/);
  assert.equal(TOOL_REQUESTS.get_assessment({ job_id: 'j1' }).path, '/api/assess/j1');
  assert.equal(TOOL_REQUESTS.get_assessment_sarif({ job_id: 'j1' }).path, '/api/assess/j1/sarif');
  assert.equal(TOOL_REQUESTS.get_assessment_report({ job_id: 'j1' }).path, '/api/assess/j1/report');
});

test('resolveConfig refuses to run without an API key (no unauthenticated path)', () => {
  assert.throws(() => resolveConfig({ ISHASTRA_URL: 'http://x' }), /ISHASTRA_API_KEY is required/);
  assert.deepEqual(resolveConfig({ ISHASTRA_API_KEY: 'k' }), {
    baseUrl: 'http://127.0.0.1:3000',
    apiKey: 'k',
  });
});

test('every call carries the Authorization header and surfaces authz denials (no bypass)', async () => {
  let seen;
  const fakeFetch = async (url, opts) => {
    seen = { url, opts };
    return { ok: false, status: 403, text: async () => '{"detail":"Permission assess:run required"}' };
  };
  const cfg = { baseUrl: 'http://127.0.0.1:3000', apiKey: 'secret-key' };
  const out = await callIshastra(cfg, 'run_assessment', { target: 'https://x' }, fakeFetch);
  assert.equal(seen.opts.headers.authorization, 'Bearer secret-key');
  assert.equal(seen.url, 'http://127.0.0.1:3000/api/assess');
  assert.equal(out.ok, false); // a 403 denial is surfaced, not swallowed or worked around
  assert.equal(out.status, 403);
});

test('no tool maps outside the auth- and scope-gated /api/assess surface', () => {
  for (const [name, build] of Object.entries(TOOL_REQUESTS)) {
    const args = name === 'run_assessment' ? { target: 't' } : { job_id: 'j' };
    assert.ok(build(args).path.startsWith('/api/assess'), `${name} must only hit /api/assess*`);
  }
});
