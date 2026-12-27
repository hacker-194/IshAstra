import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { TOOLS, runTool } from '../mcp/server.js';

test('TOOLS are well-formed, unique, and object-typed', () => {
  assert.equal(TOOLS.length, 6);
  const names = TOOLS.map((t) => t.name);
  assert.equal(new Set(names).size, 6, 'tool names are unique');
  for (const t of TOOLS) {
    assert.equal(t.inputSchema.type, 'object');
    assert.ok(t.description && t.description.length > 10);
  }
});

test('capabilities is answered locally (no scan) with real adapters and budgets', async () => {
  const res = await runTool('ishastra_capabilities', {});
  assert.equal(res.isError, false);
  const cap = JSON.parse(res.content[0].text);
  assert.ok(cap.adapters.length > 0);
  assert.ok(cap.adapters.some((a) => a.id === 'ishastra-jwt'), 'includes the JWT adapter');
  assert.equal(cap.profiles['web-deep'].time_budget_s, 1030);
  assert.match(cap.note, /non-destructive/);
});

test('an unknown tool is an error result, not a throw', async () => {
  const res = await runTool('nope', {});
  assert.equal(res.isError, true);
  assert.match(res.content[0].text, /Unknown tool/);
});

test('HTTP tools use the right method/path and Bearer token, and shape results', async (t) => {
  const seen = [];
  const routes = {
    'GET /api/scope': { include: ['*.example.com'], exclude: [] },
    'POST /api/scope/check': { target: 'https://app.example.com', allowed: true },
    'POST /api/assess': { id: 'job-123', async: true, poll_url: '/api/assess/job-123' },
    'GET /api/assess/job-123': { id: 'job-123', state: 'running', findings: [] },
    'GET /api/reports/executive': { posture: 'ok' },
  };
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, auth: req.headers.authorization, body: body ? JSON.parse(body) : null });
      const payload = routes[`${req.method} ${req.url}`];
      res.writeHead(payload ? 200 : 404, { 'content-type': 'application/json' });
      res.end(JSON.stringify(payload || { detail: 'not found' }));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());

  const prevUrl = process.env.ISHASTRA_URL;
  const prevTok = process.env.ISHASTRA_TOKEN;
  process.env.ISHASTRA_URL = `http://127.0.0.1:${server.address().port}`;
  process.env.ISHASTRA_TOKEN = 'test-key';
  t.after(() => { process.env.ISHASTRA_URL = prevUrl; process.env.ISHASTRA_TOKEN = prevTok; });

  assert.deepEqual(JSON.parse((await runTool('ishastra_get_scope', {})).content[0].text).include, ['*.example.com']);
  assert.equal(JSON.parse((await runTool('ishastra_check_target', { target: 'https://app.example.com' })).content[0].text).allowed, true);
  // target-derived tools prepend an "untrusted data" label, so the JSON payload is the last content block
  assert.equal(JSON.parse((await runTool('ishastra_assess', { profile: 'web', target: 'https://app.example.com' })).content.at(-1).text).id, 'job-123');
  const statusRes = await runTool('ishastra_assess_status', { job_id: 'job-123' });
  assert.match(statusRes.content[0].text, /untrusted/i, 'findings are labelled as untrusted target data');
  assert.equal(JSON.parse(statusRes.content.at(-1).text).state, 'running');
  assert.equal(JSON.parse((await runTool('ishastra_executive_report', {})).content.at(-1).text).posture, 'ok');

  const assessReq = seen.find((s) => s.url === '/api/assess');
  assert.equal(assessReq.method, 'POST');
  assert.equal(assessReq.body.async, true, 'assess runs async so a long scan does not block the MCP call');
  assert.equal(assessReq.body.profile, 'web');
  assert.equal(assessReq.auth, 'Bearer test-key');
  assert.equal(seen.find((s) => s.url === '/api/scope/check').body.target, 'https://app.example.com');

  // a bare host (no scheme) is given https:// so IshAstra's readTarget accepts it
  await runTool('ishastra_check_target', { target: 'bare.example.com' });
  assert.equal(seen.filter((s) => s.url === '/api/scope/check').pop().body.target, 'https://bare.example.com');
});

test('a server error (e.g. out of scope / unauthorized) is surfaced as an MCP error', async (t) => {
  const server = http.createServer((req, res) => {
    res.writeHead(403, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ detail: 'forbidden' }));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const prev = process.env.ISHASTRA_URL;
  process.env.ISHASTRA_URL = `http://127.0.0.1:${server.address().port}`;
  t.after(() => { process.env.ISHASTRA_URL = prev; });

  const res = await runTool('ishastra_get_scope', {});
  assert.equal(res.isError, true);
  assert.match(res.content[0].text, /forbidden/);
});
