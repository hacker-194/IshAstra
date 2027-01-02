import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';

const databaseUrl = process.env.ISHASTRA_TEST_DATABASE_URL;

const runNode = (script, extraEnv) => new Promise((resolve) => {
  execFile(
    process.execPath,
    ['--import', 'tsx/esm', '--input-type=module', '-e', script],
    { env: { ...process.env, ...extraEnv } },
    (error, stdout, stderr) => resolve({ code: error?.code ?? 0, output: stdout + stderr }),
  );
});

const scratchName = () => `ishastra_store_test_${randomBytes(4).toString('hex')}`;

// ---------------------------------------------------------------------------
// Pure-function tests — run in the main process. toStorable does not touch
// db/pool, so it works regardless of whether index.ts was pre-loaded with
// pool = null by another test file's boot() call.
// ---------------------------------------------------------------------------
describe('DB store (toStorable)', () => {
  it('escapes unpaired UTF-16 surrogate escapes', async () => {
    const { toStorable } = await import('../src/db/store.ts');
    const dirty = '\uDC00\uDC01'; // unpaired surrogates
    const clean = toStorable(dirty);
    assert.notDeepEqual(clean, dirty);
    assert.ok(typeof clean === 'string');
    // Round-trip through JSON must not crash or lose data
    assert.equal(JSON.parse(JSON.stringify(clean)), clean);
  });

  it('passes through valid strings unchanged', async () => {
    const { toStorable } = await import('../src/db/store.ts');
    const value = { a: 1, b: 'hello', nested: { c: [1, 2, 3] } };
    assert.deepEqual(toStorable(value), value);
  });

  it('null input returns null', async () => {
    const { toStorable } = await import('../src/db/store.ts');
    assert.equal(toStorable(null), null);
  });
});

// ---------------------------------------------------------------------------
// PostgreSQL integration tests — each runs in its own child process so a
// freshly loaded index.ts picks up the scratch-DB env vars (no cache
// poisoning from other test files' boot() calls). Skipped without a test DB.
// Each scenario script: create scratch DB, run migrations, run store.ts ops,
// drop scratch DB, exit 0 on success / 1 on failure.
// ---------------------------------------------------------------------------
describe('DB store (PostgreSQL)', { skip: !databaseUrl }, async () => {
  const scenario = (body) => {
    const name = scratchName();
    return `
import assert from 'node:assert/strict';
import { Client } from 'pg';
import { execFile } from 'node:child_process';
const run = (args, env) => new Promise((resolve) => {
  execFile(process.execPath, args, { env: { ...process.env, ...env } }, (error, stdout, stderr) => resolve({ code: error?.code ?? 0, output: stdout + stderr }));
});
const dbName = ${JSON.stringify(name)};
const url = new URL(process.env.ISHASTRA_TEST_DATABASE_URL);
const admin = new Client({ connectionString: process.env.ISHASTRA_TEST_DATABASE_URL });
await admin.connect();
try {
  await admin.query('CREATE DATABASE ' + dbName);
  const env = {
    SQL_HOST: url.hostname,
    SQL_PORT: url.port || '5432',
    SQL_DB_NAME: dbName,
    SQL_USER: decodeURIComponent(url.username),
    SQL_PASSWORD: decodeURIComponent(url.password),
  };
  const { code: mCode, output: mOutput } = await run(['--import', 'tsx/esm', 'scripts/migrate.mjs'], env);
  if (mCode !== 0) throw new Error('MIGRATE FAILED:\\n' + mOutput);
  Object.assign(process.env, env);
  ${body}
} catch (err) {
  console.error('SCENARIO FAILED: ' + (err && err.stack ? err.stack : String(err)));
  process.exitCode = 1;
} finally {
  await admin.query('DROP DATABASE IF EXISTS ' + dbName + ' WITH (FORCE)');
  await admin.end();
}
process.exit();
`;
  };

  const runScenario = async (name, script) => {
    const { code, output } = await runNode(script, {});
    assert.equal(code, 0, `DB scenario "${name}" failed:\n${output}`);
  };

  it('upsertUser and deleteUsers round-trip', async () => {
    await runScenario('upsertUser/deleteUsers', scenario(`
const { upsertUser, deleteUsers } = await import('./src/db/store.ts');
const { pool } = await import('./src/db/index.ts');
const row = await upsertUser('uid-1', 'alice@example.com', 'Alice');
assert.deepEqual([row.uid, row.email, row.displayName], ['uid-1', 'alice@example.com', 'Alice']);
await deleteUsers(['alice@example.com']);
assert.equal((await pool.query('SELECT uid FROM users')).rowCount, 0);
`));
  });

  it('saveState and getAllState round-trip', async () => {
    await runScenario('saveState/getAllState', scenario(`
const { saveState, getAllState } = await import('./src/db/store.ts');
await saveState('k1', { n: 1, s: 'x' });
await saveState('k2', 'plain');
const { k1, k2 } = await getAllState();
assert.deepEqual([k1, k2], [{ n: 1, s: 'x' }, 'plain']);
`));
  });

  it('upsertRecord, loadAllRecords, deleteRecord, clearCollection round-trip', async () => {
    await runScenario('records round-trip', scenario(`
const { upsertRecord, loadAllRecords, deleteRecord, clearCollection } = await import('./src/db/store.ts');
const recipes = async () => (await loadAllRecords()).filter((r) => r.collection === 'recipes').map((r) => [r.recordId, r.data.title]);
await upsertRecord('recipes', 'r1', { title: 'Soup' });
await upsertRecord('recipes', 'r2', { title: 'Stew' });
assert.deepEqual(await recipes(), [['r1', 'Soup'], ['r2', 'Stew']]);
await deleteRecord('recipes', 'r1');
assert.deepEqual(await recipes(), [['r2', 'Stew']]);
await clearCollection('recipes');
assert.deepEqual(await recipes(), []);
`));
  });

  it('loadRevokedPermits and saveRevokedPermit round-trip', async () => {
    await runScenario('revoked permits', scenario(`
const { loadRevokedPermits, saveRevokedPermit } = await import('./src/db/store.ts');
assert.deepEqual(await loadRevokedPermits(), []);
await saveRevokedPermit('permit-1', 'uid-1');
await saveRevokedPermit('permit-1', 'uid-1');
assert.deepEqual(await loadRevokedPermits(), ['permit-1']);
`));
  });

  it('getClusterRevision and bumpClusterRevision round-trip', async () => {
    await runScenario('cluster revision', scenario(`
const { getClusterRevision, bumpClusterRevision } = await import('./src/db/store.ts');
assert.deepEqual([await getClusterRevision(), await bumpClusterRevision(), await bumpClusterRevision(), await getClusterRevision()], [0, 1, 2, 2]);
`));
  });

  it('tryClaimQueuedJob gives a queued job to one server only', async () => {
    await runScenario('tryClaimQueuedJob', scenario(`
const { tryClaimQueuedJob, upsertRecord } = await import('./src/db/store.ts');
await upsertRecord('jobs', 'job-1', { state: 'done' });
assert.equal(await tryClaimQueuedJob('job-1'), false);
await upsertRecord('jobs', 'job-1', { state: 'queued' });
assert.deepEqual([await tryClaimQueuedJob('job-1'), await tryClaimQueuedJob('job-1')], [true, false]);
`));
  });
});
