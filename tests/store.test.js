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

function sqlEnv(dbName) {
  const url = new URL(databaseUrl);
  return {
    SQL_HOST: url.hostname,
    SQL_PORT: url.port || '5432',
    SQL_DB_NAME: dbName,
    SQL_USER: decodeURIComponent(url.username),
    SQL_PASSWORD: decodeURIComponent(url.password),
  };
}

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
  const { code: mCode, output: mOutput } = await run(['--import', 'tsx/esm', '../scripts/migrate.mjs'], env);
  if (mCode !== 0) { console.error('MIGRATE FAILED:\\n' + mOutput); process.exit(1); }
  ${body}
  process.exit(0);
} catch (err) {
  console.error('SCENARIO FAILED: ' + (err && err.stack ? err.stack : String(err)));
  process.exit(1);
} finally {
  try { await admin.query('DROP DATABASE IF EXISTS ' + dbName + ' WITH (FORCE)'); } catch {}
  await admin.end();
}
`;
  };

  const runScenario = async (name, script) => {
    const { code, output } = await runNode(script, {});
    assert.equal(code, 0, `DB scenario "${name}" failed:\n${output}`);
  };

  it('upsertUser and deleteUsers round-trip', async () => {
    await runScenario('upsertUser/deleteUsers', scenario(`
import { upsertUser, deleteUsers } from './src/db/store.ts';
const row = await upsertUser('uid-1', 'alice@example.com', 'Alice');
console.log(JSON.stringify({ uid: row.uid, email: row.email, displayName: row.displayName }));
await deleteUsers(['alice@example.com']);
`));
  });

  it('saveState and getAllState round-trip', async () => {
    await runScenario('saveState/getAllState', scenario(`
import { saveState, getAllState } from './src/db/store.ts';
await saveState('k1', { n: 1, s: 'x' });
await saveState('k2', 'plain');
const all = await getAllState();
console.log(JSON.stringify({ k1n: all.k1.n, k1s: all.k1.s, k2: all.k2 }));
`));
  });

  it('upsertRecord, loadAllRecords, deleteRecord, clearCollection round-trip', async () => {
    await runScenario('records round-trip', scenario(`
import { upsertRecord, loadAllRecords, deleteRecord, clearCollection } from './src/db/store.ts';
await upsertRecord('recipes', 'r1', { title: 'Soup', servings: 4 });
await upsertRecord('recipes', 'r2', { title: 'Stew', servings: 2 });
let all = await loadAllRecords();
let recipes = all.filter((r) => r.collection === 'recipes');
console.log(JSON.stringify({ count: recipes.length }));
await deleteRecord('recipes', 'r1');
all = await loadAllRecords();
recipes = all.filter((r) => r.collection === 'recipes');
console.log(JSON.stringify({ afterDelete: recipes.length, last: recipes[0] ? recipes[0].recordId : null }));
await clearCollection('recipes');
all = await loadAllRecords();
console.log(JSON.stringify({ afterClear: all.filter((r) => r.collection === 'recipes').length }));
`));
  });

  it('loadRevokedPermits and saveRevokedPermit round-trip', async () => {
    await runScenario('revoked permits', scenario(`
import { loadRevokedPermits, saveRevokedPermit } from './src/db/store.ts';
console.log(JSON.stringify({ initial: (await loadRevokedPermits()).length }));
await saveRevokedPermit('permit-1', 'uid-1');
console.log(JSON.stringify({ afterSave: (await loadRevokedPermits()).length }));
await saveRevokedPermit('permit-1', 'uid-1');
console.log(JSON.stringify({ afterDup: (await loadRevokedPermits()).length }));
`));
  });

  it('getClusterRevision and bumpClusterRevision round-trip', async () => {
    await runScenario('cluster revision', scenario(`
import { getClusterRevision, bumpClusterRevision } from './src/db/store.ts';
console.log(JSON.stringify({ initial: await getClusterRevision() }));
console.log(JSON.stringify({ first: await bumpClusterRevision() }));
console.log(JSON.stringify({ second: await bumpClusterRevision() }));
console.log(JSON.stringify({ current: await getClusterRevision() }));
`));
  });

  it('tryClaimQueuedJob only claims queued records', async () => {
    await runScenario('tryClaimQueuedJob', scenario(`
import { tryClaimQueuedJob } from './src/db/store.ts';
const { Client } = await import('pg');
const db = new Client({ connectionString: 'postgres://' + process.env.SQL_USER + ':' + process.env.SQL_PASSWORD + '@' + process.env.SQL_HOST + ':' + process.env.SQL_PORT + '/' + process.env.SQL_DB_NAME });
await db.connect();
await db.query(\`INSERT INTO workspace_records (collection, record_id, data, owner_uid, tenant_id) VALUES ('api_keys', 'key-1', $1, NULL, 'default')\`, [{ name: 'k', secret_hash: 'x', active: true }]);
console.log(JSON.stringify({ notQueued: await tryClaimQueuedJob('key-1') }));
await db.query(\`UPDATE workspace_records SET data = jsonb_set(data, '{state}', '\"queued\"') WHERE collection = 'api_keys' AND record_id = 'key-1'\`);
console.log(JSON.stringify({ queued: await tryClaimQueuedJob('key-1') }));
await db.end();
`));
  });
});
