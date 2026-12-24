import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { runPilotFlowDemo } from '../examples/scripts/pilot-flow-demo.mjs';
import { bootServer, startTarget } from './helpers/server.js';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT_DIR, 'bin/ishastra.mjs');

test('Pilot E2E Flow: approve scope -> scan allowed -> block out-of-scope -> export & verify signed report', async () => {
  const result = await runPilotFlowDemo({ silent: true });
  assert.equal(result.forbiddenHits, 0, 'Out-of-scope server must receive zero connections');
  assert.ok(result.allowedHitsCount >= 1, 'Authorized target server must receive live probes');
  assert.ok(['completed', 'partial'].includes(result.scan.state));
  assert.equal(result.reportVerifyValid, true, 'Executive report signature must verify cleanly');
  assert.equal(result.tamperDetected, true, 'Tampered report must fail verification');
  assert.equal(result.evidenceVerifyValid, true, 'Signed evidence bundle must verify');
  assert.equal(result.auditVerify.valid, true, 'Hash-chained audit ledger must remain valid');
});

test('Packaging & CLI: bin/ishastra.mjs help/version run cleanly', () => {
  const res = spawnSync(process.execPath, ['bin/ishastra.mjs', 'version'], {
    cwd: ROOT_DIR,
    encoding: 'utf8',
  });
  assert.equal(res.status, 0);
  assert.match(res.stdout, /^ishastra v\d+\.\d+\.\d+/);
});

test('CLI: preflight reports a missing configuration and exits 1', () => {
  const res = spawnSync(process.execPath, [CLI, 'preflight'], {
    encoding: 'utf8',
    env: { ...process.env, ISHASTRA_API_KEY: '', ISHASTRA_BASE_URL: '', ISHASTRA_SCOPE_FILE: '', SQL_HOST: '' },
  });
  assert.match(res.stdout, /\[FAIL\] ISHASTRA_API_KEY is not set/);
  assert.equal(res.status, 1);
});

test('CLI: preflight refuses a scope file that authorizes nothing', (t) => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-scope-')), 'scope.json');
  t.after(() => fs.rmSync(path.dirname(file), { recursive: true }));
  const check = (scope) => {
    fs.writeFileSync(file, typeof scope === 'string' ? scope : JSON.stringify(scope));
    const { stdout } = spawnSync(process.execPath, [CLI, 'preflight', '--allow-insecure'], { encoding: 'utf8', env: { ...process.env, ISHASTRA_BASE_URL: '', ISHASTRA_SCOPE_FILE: file, SQL_HOST: '' } });
    return stdout.split('\n').find((line) => line.includes('scope file'));
  };
  const template = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'scope.example.json'), 'utf8'));
  assert.match(check({ ...template, expires_at: '2199-12-31T23:59:59Z' }), /^\[ok\]/);
  for (const scope of [template, { ...template, expires_at: '2020-01-01T00:00:00Z' }, { include: [] }, { include: ['10.0.0.0/8'] }, '{']) {
    assert.match(check(scope), /^\[FAIL\]/, JSON.stringify(scope));
  }
});

test('CLI: verify-bundle accepts genuine bundles and refuses every altered, forged or unchecked one', async (t) => {
  const secret = 'ishastra_hardening_bundle_key_2026'; // the signing key of bootServer()
  const target = await startTarget(t);
  const server = await bootServer({ ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  t.after(() => server.stop());
  await server.api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
  await server.api('POST', '/api/assess', { target: target.url, profile: 'quick-evidence' });
  const genuine = (await server.api('POST', '/api/evidence/generate', {})).json;
  const withPack = (await server.api('POST', '/api/evidence/generate', { compliance_pack_id: 'np_nrb_crg_2023' })).json;
  const control = (await server.api('POST', '/api/controls/attest', {})).json;

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-verify-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  const verify = (bundle, bundleSecret = secret) => {
    fs.writeFileSync(path.join(dir, 'bundle.json'), JSON.stringify(bundle));
    const res = spawnSync(process.execPath, [CLI, 'verify-bundle', 'bundle.json'], {
      cwd: dir,
      encoding: 'utf8',
      env: { ...process.env, ISHASTRA_BUNDLE_SECRET: bundleSecret },
    });
    assert.doesNotMatch(res.stdout + res.stderr, /DBG|ishastra_hardening/, 'nothing about the signing key is printed');
    return `${res.status} ${res.stdout}${res.stderr}`;
  };

  assert.match(verify(genuine), /^0 .*VALID.*no compliance pack/s);
  assert.match(verify(withPack), /^0 .*VALID.*not legally reviewed/s);
  assert.match(verify(control), /^0 .*VALID/s);

  const altered = (change) => { const copy = structuredClone(genuine); change(copy); return copy; };
  assert.match(verify(altered((b) => { b.members['findings.json'] = '[]'; })), /^1 .*Digest mismatch/s);
  assert.match(verify(altered((b) => { b.manifest.target = 'https://other.example.test/'; })), /^1 .*signature/is);
  assert.match(verify(altered((b) => { b.manifest.signature = 'x'; delete b.signature; })), /^1 .*no signature/s);
  // A member may be called like a built-in property; it still needs a digest.
  assert.match(verify(altered((b) => { b.members.constructor = 'added later'; })), /^1 .*without a digest/s);
  assert.match(verify(genuine, ''), /^1 .*ISHASTRA_BUNDLE_SECRET is not set/s);
  assert.match(verify(control, ''), /^1 .*ISHASTRA_BUNDLE_SECRET is not set/s);
});
