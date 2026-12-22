import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { runPilotFlowDemo } from '../examples/scripts/pilot-flow-demo.mjs';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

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
