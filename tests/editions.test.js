import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { boot } from './helpers/server.js';

const PROJECT = process.cwd();
const PAID = [
  ['GET', '/api/permits'],
  ['POST', '/api/permits/verify', {}],
  ['GET', '/api/ptaas/reviews'],
  ['GET', '/api/compliance/evidence-pack/nta-2077'],
  ['POST', '/api/tenants', { tenant_id: 'acme' }],
];

test('the open source edition runs without the folder ee', async (t) => {
  const copy = fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-open-'));
  t.after(() => { process.chdir(PROJECT); fs.rmSync(copy, { recursive: true, force: true }); });
  for (const name of ['server.js', 'package.json', 'firebase-config.json', 'lib', 'routes', 'src', 'public', 'compliance_packs']) {
    fs.cpSync(path.join(PROJECT, name), path.join(copy, name), { recursive: true });
  }
  fs.symlinkSync(path.join(PROJECT, 'node_modules'), path.join(copy, 'node_modules'));
  process.chdir(copy);

  const { api, getOutput } = await boot(t, { ISHASTRA_ENTERPRISE: '' });
  assert.equal((await api('GET', '/api/overview')).json.enterprise, false);
  for (const [method, url, body] of PAID) assert.equal((await api(method, url, body)).status, 404, url);
  for (const url of ['/api/assess', '/api/findings', '/api/approvals', '/api/passports', '/api/compliance/overview', '/api/evidence', '/api/audit', '/api/tenants']) {
    assert.equal((await api('GET', url)).status, 200, url);
  }
  assert.doesNotMatch(getOutput(), /enterprise/i);
});

test('the enterprise features are off until somebody switches them on', async (t) => {
  const off = await boot(t, { ISHASTRA_ENTERPRISE: '' });
  for (const [method, url, body] of PAID) assert.equal((await off.api(method, url, body)).status, 404, url);

  const on = await boot(t, { ISHASTRA_ENTERPRISE: '1' });
  assert.equal((await on.api('GET', '/api/overview')).json.enterprise, true);
  for (const [method, url, body] of PAID) assert.notEqual((await on.api(method, url, body)).status, 404, url);
  assert.match(on.getOutput(), /need a commercial license/, 'and the server says who has to pay');
});
