import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { TOOL_REQUESTS, resolveConfig, callIshastra, createCallGuard } from '../mcp/requests.mjs';

test('run_assessment builds POST /api/assess with target + default profile', () => {
  const r = TOOL_REQUESTS.run_assessment({ target: 'https://in.scope.example' });
  assert.equal(r.method, 'POST');
  assert.equal(r.path, '/api/assess');
  assert.equal(r.body.target, 'https://in.scope.example');
  assert.equal(r.body.profile, undefined, 'the server chooses its default profile');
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
  assert.equal(out.ok, false);
  assert.equal(out.status, 403);
});

test('a call without an answer says why, and that a started assessment goes on', async () => {
  const cfg = { baseUrl: 'http://127.0.0.1:3000', apiKey: 'k' };
  const unanswered = (fetchImpl) => assert.rejects(callIshastra(cfg, 'run_assessment', { target: 'https://x' }, fetchImpl),
    /http:\/\/127\.0\.0\.1:3000 \(UND_ERR_HEADERS_TIMEOUT\).*list_assessments/);
  const late = async () => { throw new TypeError('fetch failed', { cause: { code: 'UND_ERR_HEADERS_TIMEOUT' } }); };
  await unanswered(late);
  await unanswered(async () => ({ ok: true, status: 200, text: late }));
});

test('createCallGuard stops a runaway session: total cap and loop guard', () => {
  const total = createCallGuard({ ISHASTRA_MCP_MAX_CALLS: '3', ISHASTRA_MCP_MAX_REPEAT: '100' });
  total('a', {}); total('b', {}); total('c', {});
  assert.throws(() => total('d', {}), /call limit reached \(3\)/);

  const loop = createCallGuard({ ISHASTRA_MCP_MAX_CALLS: '100', ISHASTRA_MCP_MAX_REPEAT: '2' });
  loop('get_assessment', { job_id: 'j' });
  loop('get_assessment', { job_id: 'j' });
  assert.throws(() => loop('get_assessment', { job_id: 'j' }), /repeated 3 times/);
  const mixed = createCallGuard({ ISHASTRA_MCP_MAX_REPEAT: '2' });
  mixed('x', {}); mixed('x', {}); mixed('y', {}); mixed('x', {});
});

test('no tool maps outside the auth- and scope-gated /api surface', () => {
  const allowed = ['/api/assess', '/api/scope', '/api/policies'];
  for (const [name, build] of Object.entries(TOOL_REQUESTS)) {
    const path = build({ target: 't', job_id: 'j', policy_id: 'p' }).path;
    assert.ok(allowed.some((p) => path.startsWith(p)), `${name} must only hit gated /api endpoints, got ${path}`);
  }
});

test('scope + policy tools map to existing read-only gated endpoints', () => {
  assert.equal(TOOL_REQUESTS.get_scope().method, 'GET');
  assert.equal(TOOL_REQUESTS.get_scope().path, '/api/scope');
  const chk = TOOL_REQUESTS.check_scope({ target: 'https://x' });
  assert.equal(chk.method, 'POST');
  assert.equal(chk.path, '/api/scope/check');
  assert.equal(chk.body.target, 'https://x');
  assert.throws(() => TOOL_REQUESTS.check_scope({}), /target is required/);
  assert.equal(TOOL_REQUESTS.list_policies().path, '/api/policies');
  assert.equal(TOOL_REQUESTS.get_policy({ policy_id: 'p1' }).path, '/api/policies/p1');
  assert.throws(() => TOOL_REQUESTS.get_policy({}), /policy_id is required/);
});

test('the MCP server tells its client the version of IshAstra', async (t) => {
  const client = new Client({ name: 'test', version: '1' });
  t.after(() => client.close());
  await client.connect(new StdioClientTransport({ command: process.execPath, args: ['mcp/server.mjs'], env: { ISHASTRA_API_KEY: 'k' } }));
  assert.equal(client.getServerVersion().version, JSON.parse(readFileSync('package.json', 'utf8')).version);
});
