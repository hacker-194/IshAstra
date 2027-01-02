import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { execFile, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, truncateSync, utimesSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { Client } from 'pg';
import { computeChainHash } from '../lib/audit_chain.js';
import { boot, bootServer, enrolMfa, startTarget, totpNext, totpNow, startSignIn } from './helpers/server.js';

const databaseUrl = process.env.ISHASTRA_TEST_DATABASE_URL;

const run = (args, env) => new Promise((resolve) => {
  execFile(process.execPath, args, { env: { ...process.env, SQL_ADMIN_USER: '', SQL_ADMIN_PASSWORD: '', ...env } }, (error, stdout, stderr) => resolve({ code: error?.code ?? 0, output: stdout + stderr }));
});

// Never spawnSync for a program that uses the database: it also stops the other test, and PostgreSQL
// does not drop a database while a connection of that test is half open.
const scripts = (folder, env) => (name, ...args) => new Promise((resolve) => {
  execFile('bash', [path.join(folder, 'scripts', name), ...args], { env }, (error, stdout, stderr) => resolve({ status: error?.code ?? 0, stdout, stderr }));
});

async function createScratchDatabase(t, { migrated = true, roles = [] } = {}) {
  const url = new URL(databaseUrl);
  const name = `ishastra_test_${crypto.randomBytes(4).toString('hex')}`;
  const admin = new Client({ connectionString: databaseUrl });
  await admin.connect();
  url.pathname = `/${name}`;
  const db = new Client({ connectionString: url.href });
  t.after(async () => {
    await db.end();
    await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    for (const role of [`app_${name}`, ...roles]) await admin.query(`DROP ROLE IF EXISTS ${role}`);
    await admin.end();
  });
  await admin.query(`CREATE DATABASE ${name}`);
  for (const role of roles) await admin.query(`CREATE ROLE ${role}`);
  const env = {
    SQL_HOST: url.hostname,
    SQL_PORT: url.port || '5432',
    SQL_DB_NAME: name,
    SQL_USER: decodeURIComponent(url.username),
    SQL_PASSWORD: decodeURIComponent(url.password),
  };
  if (migrated) {
    const { code, output } = await run(['scripts/migrate.mjs'], env);
    assert.equal(code, 0, output);
  }
  await db.connect();
  return { env, db };
}

async function missingTools(db) {
  const [tools] = /\d+/.exec(spawnSync('pg_dump', ['--version'], { encoding: 'utf8' }).stdout ?? '') ?? [];
  const { rows: [{ version }] } = await db.query("SELECT current_setting('server_version_num')::int / 10000 AS version");
  return Number(tools) === version ? undefined : `needs the client tools of PostgreSQL ${version}, found ${tools ?? 'none'}`;
}

describe('PostgreSQL persistence', { concurrency: 2, skip: databaseUrl ? false : 'ISHASTRA_TEST_DATABASE_URL is not set' }, () => {
  it('using a key does not undo a revocation by another server, and a workspace stays with its owner', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const { env: signInEnv, signIn } = await startSignIn(t);
    const workspace = `user_${crypto.createHash('sha256').update('asha@corp.test').digest('hex').slice(0, 12)}`;
    await db.query("INSERT INTO workspace_records (collection, record_id, data) VALUES ('tenants', $1, $2)", [
      workspace, { tenant_id: workspace, owner_email: 'other@corp.test', status: 'active', active: true },
    ]);
    const { api, createKey } = await boot(t, { ...env, ...signInEnv, ISHASTRA_ALLOWED_DOMAINS: 'corp.test' });
    const works = async (as) => (await api('GET', '/api/overview', undefined, as)).status;
    assert.deepEqual([await works(signIn('asha@corp.test')), await works(signIn('bina@corp.test'))], [403, 200]);

    const key = await createKey('viewer');
    await db.query("UPDATE workspace_records SET data = jsonb_set(data, '{active}', 'false') WHERE collection = 'api_keys'");
    assert.equal(await works(key), 200, 'this server has not read the change yet');
    let stored;
    for (let i = 0; i < 100 && !stored?.last_used; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 50));
      [{ data: stored }] = (await db.query("SELECT data FROM workspace_records WHERE collection = 'api_keys'")).rows;
    }
    assert.ok(stored.last_used > 0);
    assert.equal(stored.active, false);
  });

  it('two instances under load keep every write they acknowledged', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const instances = [await boot(t, env), await boot(t, env)];
    const kinds = [
      { name: 'passports', body: (i) => ({ org_name: `Org ${i}`, domain: `v${i}.example.test` }), id: (r) => r.id },
      { name: 'incidents', body: (i) => ({ title: `Incident ${i}` }), id: (r) => r.incident.id },
      { name: 'assets', body: (i) => ({ asset: `https://a${i}.example.test/` }), id: (r) => r.asset_key },
    ];
    const acknowledged = { passports: [], incidents: [], assets: [] };
    let next = 0;
    await Promise.all(Array.from({ length: 30 }, async () => {
      while (next < 300) {
        const i = next;
        next += 1;
        const kind = kinds[i % 3];
        const res = await instances[i % 2].api('POST', `/api/${kind.name}`, kind.body(i));
        assert.equal(res.status, 201);
        acknowledged[kind.name].push(kind.id(res.json));
      }
    }));

    for (const kind of kinds) {
      const { rows } = await db.query('SELECT record_id FROM workspace_records WHERE collection = $1', [kind.name]);
      assert.deepEqual(rows.map((r) => r.record_id).sort(), acknowledged[kind.name].sort(), `${kind.name} in PostgreSQL`);
      for (const { api } of instances) {
        const { json } = await api('GET', `/api/${kind.name}?page_size=200`);
        const ids = (json.items || json.incidents).map((r) => r.id || r.asset_key);
        assert.deepEqual(ids.sort(), acknowledged[kind.name].sort(), `${kind.name} listed by the API`);
      }
    }
    const { rows: [audit] } = await db.query("SELECT count(*)::int AS n FROM audit_entries WHERE event <> 'workspace_initialized'");
    assert.equal(audit.n, 300, 'one audit entry per write');
    for (const { api } of instances) {
      const { json } = await api('GET', '/api/audit/verify');
      assert.equal(json.valid, true, json.detail);
    }
  });

  it('migrations are planned without changes, applied once and give the application its rights', async (t) => {
    const { env, db } = await createScratchDatabase(t, { migrated: false });
    const tables = async () => (await db.query("SELECT count(*)::int AS n FROM pg_tables WHERE schemaname = 'public'")).rows[0].n;
    assert.match((await run(['scripts/migrate.mjs', '--help'], env)).output, /Usage/);
    assert.equal((await run(['scripts/migrate.mjs', '--dryrun'], env)).code, 2, 'a mistyped option must not migrate');
    assert.match((await run(['scripts/migrate.mjs', '--dry-run'], env)).output, /\[plan\] 0000_initial\.sql/);
    assert.equal(await tables(), 0);

    const appUser = `app_${env.SQL_DB_NAME}`;
    const split = { ...env, SQL_ADMIN_USER: env.SQL_USER, SQL_ADMIN_PASSWORD: env.SQL_PASSWORD, SQL_USER: appUser, SQL_PASSWORD: 'app-user-password' };
    const starts = await Promise.all([1, 2, 3].map(() => run(['scripts/migrate.mjs'], split)));
    assert.deepEqual(starts.map((r) => r.code), [0, 0, 0], starts.map((r) => r.output).join());
    const { api } = await boot(t, { ...split, SQL_ADMIN_USER: '', SQL_ADMIN_PASSWORD: '' });
    assert.equal((await api('GET', '/api/ready')).status, 200);
    assert.equal((await api('POST', '/api/policies', { name: 'P', include: ['a.example.test'] })).status, 201);
    const asApp = new Client({ host: split.SQL_HOST, port: Number(split.SQL_PORT), database: split.SQL_DB_NAME, user: appUser, password: split.SQL_PASSWORD });
    await asApp.connect();
    for (const forbidden of ["UPDATE audit_entries SET event = 'x'", 'DELETE FROM audit_entries', 'TRUNCATE audit_entries', 'DROP TABLE users', 'CREATE TABLE mine (id int)', 'DELETE FROM schema_migrations', 'CREATE ROLE other']) {
      await assert.rejects(asApp.query(forbidden), /permission denied|must be owner/, forbidden);
    }
    await asApp.end();

    const preflight = async () => (await run(['scripts/preflight.mjs', '--allow-insecure'], { ...split, ISHASTRA_BASE_URL: '', ISHASTRA_SCOPE_FILE: '' })).output;
    assert.match(await preflight(), /\[warn\] ISHASTRA_SCOPE_FILE is not set and no scope is recorded/);
    assert.equal((await api('POST', '/api/scope', { program: 'Preflight', include: ['a.example.test'], allowed_ports: [443] })).status, 200);
    assert.match(await preflight(), /\[ok\] workspace scope recorded \(Preflight, 1 include pattern\(s\)\)/);
    assert.doesNotMatch(await preflight(), /may change the audit log/);
    assert.match((await run(['scripts/preflight.mjs', '--allow-insecure'], { ...env, ISHASTRA_BASE_URL: '', ISHASTRA_SCOPE_FILE: '' })).output, /\[warn\] .*may change the audit log/);

    await db.query(`REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ${appUser}`);
    assert.match(await preflight(), /\[FAIL\] .*may not read and write/);
    await run(['scripts/migrate.mjs'], split);
    assert.match(await preflight(), /\[ok\] database tables/);
  });

  it('an upgrade withdraws findings that nothing had observed, and only those', async (t) => {
    const { db } = await createScratchDatabase(t);
    const invented = 'Cloud Data Residency & Key Management Posture Check';
    const rows = { real: ['Exposed Git', 'open'], filler: [invented, 'open'], accepted: [invented, 'risk_accepted'] };
    for (const [id, [title, status]] of Object.entries(rows)) {
      await db.query("INSERT INTO workspace_records (collection, record_id, tenant_id, data) VALUES ('findings', $1, 'admin', $2)", [id, { title, status, owner: 'Asha' }]);
    }
    await db.query(readFileSync('drizzle/0003_withdraw_invented_findings.sql', 'utf8'));
    const { rows: after } = await db.query("SELECT record_id, data->>'status' AS status, data->>'owner' AS owner FROM workspace_records ORDER BY 1");
    assert.deepEqual(after.map((r) => [r.record_id, r.status, r.owner]), [['accepted', 'risk_accepted', 'Asha'], ['filler', 'false_positive', 'Asha'], ['real', 'open', 'Asha']]);
  });

  it('a backup is complete, private and restorable, with the settings of .env', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const missing = await missingTools(db);
    if (missing) return t.skip(missing);
    await db.query("INSERT INTO workspace_records (collection, record_id, tenant_id, data) VALUES ('jobs', 'kept', 'admin', '{\"note\": \"नेपाल\"}')");
    const project = mkdtempSync(path.join(os.tmpdir(), 'ishastra-backup-'));
    t.after(() => rmSync(project, { recursive: true, force: true }));
    cpSync('scripts', path.join(project, 'scripts'), { recursive: true });
    writeFileSync(path.join(project, '.env'), Object.entries({ ...env, SQL_PASSWORD: `'${env.SQL_PASSWORD}'`, BACKUP_RETENTION_DAYS: '14 # days' }).map(([k, v]) => `${k}=${v}\n`).join(''));
    const { PATH } = process.env;
    const script = scripts(project, { PATH });

    const dir = path.join(project, 'backups');
    const names = { old: 'ishastra-backup-20200101T000000Z.dump', olderName: 'ishastra-20200101T000000Z.dump', mine: 'ishastra-before-upgrade.dump', today: 'ishastra-backup-20991231T000000Z.dump' };
    mkdirSync(dir);
    for (const name of [names.old, names.olderName, names.mine]) {
      writeFileSync(path.join(dir, name), 'x');
      utimesSync(path.join(dir, name), new Date(0), new Date(0));
    }
    const file = path.join(dir, names.today);
    const backup = await script('backup-db.sh', file);
    assert.equal(backup.status, 0, backup.stderr);
    assert.deepEqual(readdirSync(dir).sort(), [names.today, `${names.today}.sha256`, names.mine].sort(), 'old automatic backups go, everything else stays');
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.ok(!backup.stdout.includes(env.SQL_PASSWORD));

    assert.equal((await script('restore-db.sh', '--verify', file)).status, 0);
    assert.equal((await script('restore-db.sh', file)).status, 2, 'a restore needs --confirm');
    await db.query("UPDATE workspace_records SET data = '{}'");
    const restore = await script('restore-db.sh', file, '--confirm');
    assert.equal(restore.status, 0, restore.stderr);
    assert.deepEqual((await db.query('SELECT data FROM workspace_records')).rows, [{ data: { note: 'नेपाल' } }]);
    assert.match((await script('test-backup-restore.sh', '--restore-temp')).stdout, /Restore verification passed/);

    truncateSync(file, statSync(file).size - 200);
    assert.notEqual((await script('restore-db.sh', '--verify', file)).status, 0, 'the checksum does not match');
    rmSync(`${file}.sha256`);
    assert.notEqual((await script('restore-db.sh', '--verify', file)).status, 0, 'the archive is cut off');
  });

  it('the roles that Supabase opens to the internet cannot reach the tables, also after a restore', async (t) => {
    const roles = ['anon', 'authenticated', 'service_role'];
    const { env, db } = await createScratchDatabase(t, { migrated: false, roles });
    await db.query(`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO ${roles.join()}`);
    await db.query('CREATE TABLE another_app (id int)');
    const tables = async (where = '') => (await db.query(`SELECT DISTINCT tablename FROM pg_tables, unnest($1::text[]) AS role WHERE schemaname = 'public' ${where} ORDER BY 1`, [roles])).rows.map((r) => r.tablename);
    const reachable = () => tables("AND has_table_privilege(role, format('public.%I', tablename), 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE')");

    const migration = await run(['scripts/migrate.mjs'], env);
    assert.equal(migration.code, 0, migration.output);
    assert.deepEqual(await reachable(), ['another_app']);

    await db.query("INSERT INTO workspace_state VALUES ('secret', '1'); GRANT ALL ON ALL TABLES IN SCHEMA public TO anon, authenticated, pg_monitor");
    const rowsFor = async (role) => { await db.query(`SET ROLE ${role}`); const { rowCount } = await db.query('SELECT * FROM workspace_state'); await db.query('RESET ROLE'); return rowCount; };
    assert.deepEqual([await rowsFor('anon'), await rowsFor('authenticated'), await rowsFor('pg_monitor')], [0, 0, 1]);
    await assert.rejects(db.query("SET ROLE anon; INSERT INTO workspace_state VALUES ('x', '1')"), /row-level security/);
    await db.query('RESET ROLE; REVOKE ALL ON ALL TABLES IN SCHEMA public FROM pg_monitor');
    assert.equal((await run(['scripts/migrate.mjs'], env)).code, 0);
    assert.deepEqual(await reachable(), ['another_app'], 'the next start takes the rights away again');

    const missing = await missingTools(db);
    if (missing) return t.skip(`restore not tested: ${missing}`);
    const dir = mkdtempSync(path.join(os.tmpdir(), 'ishastra-backup-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    cpSync('scripts', path.join(dir, 'scripts'), { recursive: true });
    const file = path.join(dir, 'a.dump');
    const script = scripts(dir, { ...process.env, ...env });
    const backup = await script('backup-db.sh', file);
    assert.equal(backup.status, 0, backup.stderr);
    const listed = spawnSync('pg_restore', ['--list', file], { encoding: 'utf8' }).stdout.matchAll(/ TABLE public (\w+)/g);
    assert.deepEqual([...listed].map((m) => m[1]).sort(), (await tables()).filter((name) => name !== 'another_app'));
    await db.query('INSERT INTO another_app VALUES (1)');
    const restore = await script('restore-db.sh', file, '--confirm');
    assert.equal(restore.status, 0, restore.stderr);
    assert.deepEqual(await reachable(), ['another_app']);
    assert.equal((await db.query('SELECT * FROM another_app')).rowCount, 1, 'a restore leaves the tables of others alone');
  });

  it('a person removed from the allowlist loses access, a new administrator gets it', async (t) => {
    const { env } = await createScratchDatabase(t);
    const { env: google, signIn } = await startSignIn(t);
    const people = ['asha@corp.test', 'bikash@corp.test'].map((email) => signIn(email));
    const [asha, bikash] = people;
    const first = await boot(t, { ...env, ...google, ISHASTRA_ALLOWED_EMAILS: 'asha@corp.test,bikash@corp.test' });
    const read = async (server, as) => { const { status, json } = await server.api('GET', '/api/overview', undefined, as); return [status, json.tenant_id]; };
    for (const person of people) assert.match((await read(first, person)).join(' '), /^200 user_/);
    const ashasKey = { key: (await first.api('POST', '/api/auth/api-keys', { name: 'ci' }, asha)).json.api_key };
    assert.equal((await read(first, ashasKey))[0], 200);
    await first.stop();

    const second = await boot(t, { ...env, ...google, ISHASTRA_ALLOWED_EMAILS: 'chandra@corp.test', ISHASTRA_ADMIN_EMAILS: 'bikash@corp.test' });
    assert.equal((await read(second, asha))[0], 403);
    assert.equal((await read(second, ashasKey))[0], 403, 'the keys of a personal workspace go with the person');
    assert.deepEqual(await read(second, bikash), [200, 'admin']);
  });

  it('a server with another audit key serves nothing, so that it cannot break the log', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const first = await boot(t, { ...env, ISHASTRA_AUDIT_HMAC_KEY: 'the-first-audit-key-0123' });
    await first.api('POST', '/api/scope', { include: ['app.example.test'] });
    await first.stop();
    const otherKey = { ...env, ISHASTRA_AUDIT_HMAC_KEY: 'another-audit-key-012345' };
    const second = await boot(t, otherKey);
    assert.equal((await second.api('POST', '/api/scope', { include: ['other.example.test'] })).status, 503);
    assert.match(second.getOutput(), /ISHASTRA_AUDIT_HMAC_KEY/);
    await second.stop();

    await db.query("CREATE TABLE audit_entries_archive AS TABLE audit_entries; TRUNCATE audit_entries; DELETE FROM workspace_state WHERE key = 'audit_head'");
    const { api } = await boot(t, otherKey);
    await api('POST', '/api/scope', { include: ['app.example.test'] });
    assert.equal((await api('GET', '/api/audit/verify')).json.valid, true);
  });

  it('a lost database connection does not end the server', async (t) => {
    const { env } = await createScratchDatabase(t);
    const { stdout } = await promisify(execFile)(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
      const { pool } = await import('./src/db/index.ts');
      const client = await pool.connect();
      await pool.query('SELECT pg_terminate_backend($1)', [client.processID]);
      await new Promise((resolve) => { setTimeout(resolve, 300); });
      client.release();
      console.log((await pool.query('SELECT 1 AS up')).rows[0].up === 1 ? 'still running' : 'broken');
      await pool.end();`], { env: { ...process.env, ...env } });
    assert.match(stdout, /still running/);
  });

  it('an auditor link shows when somebody changed the audit log', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const { api } = await boot(t, env);
    const { token } = (await api('POST', '/api/controls/auditor/link', {})).json;
    await db.query("UPDATE audit_entries SET payload = payload || '{\"actor\": \"somebody else\"}' WHERE seq = 1");
    const { json } = await api('GET', `/api/controls/auditor/${token}`);
    assert.deepEqual([json.audit_chain_valid, json.summary.attested], [false, 0]);
    assert.match((await api('GET', '/api/reports/executive?format=json')).json.cryptographic_integrity.verdict, /failed its integrity check/);
  });

  const addAsset = async ({ api }, name) => assert.equal((await api('POST', '/api/assets', { asset: `https://${name}.example.test/` })).status, 201);
  const isLogValid = async ({ api }) => (await api('GET', '/api/audit/verify')).json.valid;
  const REMOVE_NEWEST = 'DELETE FROM audit_entries WHERE seq > (SELECT max(seq) - 2 FROM audit_entries)';

  it('removing the newest audit entries is noticed, also after a restart and more entries', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const first = await boot(t, env);
    for (const name of ['a', 'b', 'c']) await addAsset(first, name);
    assert.equal(await isLogValid(first), true);

    await db.query(REMOVE_NEWEST);
    assert.equal(await isLogValid(first), false);
    await first.stop();
    const second = await boot(t, env);
    assert.equal(await isLogValid(second), false, 'after a restart');
    await addAsset(second, 'd');
    assert.equal(await isLogValid(second), false, 'new entries do not cover it up');
  });

  for (const [change, sql] of [
    ['removing', "DELETE FROM workspace_state WHERE key = 'audit_head'"],
    ['forging', `UPDATE workspace_state SET value = value || (SELECT jsonb_build_object('seq', seq, 'chain_hash', chain_hash) FROM audit_entries ORDER BY seq DESC LIMIT 1)
      WHERE key = 'audit_head'`],
  ]) {
    it(`${change} the signed end of the audit log does not hide removed entries`, async (t) => {
      const { env, db } = await createScratchDatabase(t);
      const server = await boot(t, env);
      for (const name of ['a', 'b', 'c']) await addAsset(server, name);
      await db.query(REMOVE_NEWEST);
      await db.query(sql);
      assert.equal(await isLogValid(server), false);
      await addAsset(server, 'd');
      assert.equal(await isLogValid(server), false, 'new entries do not cover it up');
    });
  }

  it('an audit log of an earlier version stays valid and is protected from its next entry on', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    let hash = '0'.repeat(64);
    for (const seq of [1, 2, 3]) {
      const payload = { event: 'asset_registered', target: `https://old${seq}.example.test/`, tenant_id: 'admin', timestamp: seq };
      const sealed = computeChainHash(hash, payload, 'ishastra_hardening_audit_key_2026');
      await db.query('INSERT INTO audit_entries (seq, entry_id, event, prev_hash, chain_hash, payload) VALUES ($1, $2, $3, $4, $5, $6)', [seq, `old_${seq}`, payload.event, hash, sealed, payload]);
      hash = sealed;
    }
    await db.query("INSERT INTO workspace_state (key, value) VALUES ('cluster_rev', '1')");
    const server = await boot(t, env);
    assert.equal(await isLogValid(server), true);
    for (const name of ['a', 'b', 'c']) await addAsset(server, name);
    assert.equal(await isLogValid(server), true);
    await db.query(REMOVE_NEWEST);
    assert.equal(await isLogValid(server), false);
  });

  it('parallel requests pass neither the target limit of the plan nor the limit of waiting scans', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const target = await startTarget(t);
    const { api } = await boot(t, { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1', ISHASTRA_ENTERPRISE: '1', ISHASTRA_MAX_WAITING_PER_WORKSPACE: '20' });
    const addWorkspace = async (id, tier) => {
      assert.equal((await api('POST', '/api/tenants', { tenant_id: id, display_name: id, tier })).status, 201);
      const workspace = { key: (await api('POST', '/api/auth/api-keys', { name: 'key', tenant_id: id, role: 'approver' })).json.api_key };
      assert.equal((await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] }, workspace)).status, 200);
      return (i) => api('POST', '/api/assess', { target: `${target.url}${i}`, async: true }, workspace).then((res) => res.status);
    };
    const count = (answers, status) => answers.filter((answer) => answer === status).length;

    const scanFree = await addWorkspace('small', 'free');
    const free = await Promise.all(Array.from({ length: 18 }, (_, i) => scanFree(i)));
    assert.deepEqual([count(free, 202), count(free, 402)], [10, 8]);

    const scanPro = await addWorkspace('busy', 'pro');
    let refused = 0;
    await db.query('BEGIN; LOCK TABLE audit_entries IN EXCLUSIVE MODE');
    const started = Array.from({ length: 25 }, (_, i) => scanPro(i).then((status) => { refused += status === 429; return status; }));
    const deadline = Date.now() + 5000;
    while (refused < 5 && Date.now() < deadline) await new Promise((resolve) => { setTimeout(resolve, 50); });
    await db.query('ROLLBACK');
    const pro = await Promise.all(started);
    assert.deepEqual([count(pro, 202), count(pro, 429)], [20, 5]);
  });

  it('nothing of a deleted customer is left in the database, except in the audit log', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const google = await startSignIn(t);
    const settings = { ...env, ...google.env, ISHASTRA_ENTERPRISE: '1', ISHASTRA_ALLOWED_DOMAINS: 'corp.test' };
    const first = await boot(t, settings);
    const asha = google.signIn('Asha@bank.test');
    await first.api('POST', '/api/tenants', { tenant_id: 'bank', display_name: 'Bank', tier: 'pro' });
    await first.api('PATCH', '/api/tenants/bank', { members: { 'asha@bank.test': 'approver', 'bina@bank.test': 'viewer' } });
    assert.equal((await first.api('GET', '/api/overview', undefined, google.signIn('bina@bank.test'))).status, 200);
    await first.api('PATCH', '/api/tenants/bank', { members: { 'asha@bank.test': 'approver' } });
    await first.api('POST', '/api/scope', { include: ['shop.bank.test'] }, asha);
    await first.api('POST', '/api/assets', { asset: 'https://shop.bank.test/' }, asha);
    await first.api('POST', '/api/auth/mfa/setup', {}, asha);
    const people = async () => (await db.query("SELECT email FROM users WHERE email ILIKE '%bank%'")).rows.map((row) => row.email);
    const records = async () => (await db.query("SELECT data FROM workspace_records WHERE to_jsonb(workspace_records)::text ILIKE '%bank%'")).rows.map((row) => row.data);
    assert.deepEqual(await people(), ['Asha@bank.test'], 'who was removed from the workspace is gone already');
    assert.ok((await records()).length >= 4);

    await first.api('PATCH', '/api/tenants/bank', { status: 'suspended' });
    assert.equal((await first.api('DELETE', '/api/tenants/bank')).status, 200);
    assert.deepEqual(await people(), []);
    assert.deepEqual(await records(), [{ tenant_id: 'bank' }], 'only the ID, so that nobody gets it again');
    await first.api('POST', '/api/tenants', { tenant_id: 'nobody-signed-in' });
    await first.api('PATCH', '/api/tenants/nobody-signed-in', { status: 'suspended' });
    assert.equal((await first.api('DELETE', '/api/tenants/nobody-signed-in')).status, 200);
    await first.stop();
    const second = await boot(t, settings);
    assert.deepEqual((await second.api('GET', '/api/tenants')).json.items.map((w) => w.tenant_id), ['admin']);
    assert.equal((await second.api('GET', '/api/audit/verify')).json.valid, true);
  });

  it('SQL_SSL is used for every connection', async (t) => {
    const { env } = await createScratchDatabase(t);
    const secure = { ...env, SQL_SSL: 'require' };
    for (const script of ['scripts/migrate.mjs', 'scripts/preflight.mjs']) {
      const { code, output } = await run([script], secure);
      assert.match(output, /does not support SSL/, script);
      assert.equal(code, 1);
    }
    const { api } = await boot(t, secure);
    assert.equal((await api('GET', '/api/ready')).status, 503);
  });

  it('an unrelated commit does not undo settings changed on another instance', async (t) => {
    const { env } = await createScratchDatabase(t);
    const [a, b] = [await boot(t, env), await boot(t, { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' })];
    let targetHit;
    const hit = new Promise((resolve) => { targetHit = resolve; });
    let release;
    const released = new Promise((resolve) => { release = resolve; });
    const target = http.createServer(async (_req, res) => {
      targetHit();
      await released;
      res.end('ok');
    });
    await new Promise((resolve) => { target.listen(0, '127.0.0.1', resolve); });
    t.after(() => target.close());
    const { port } = target.address();
    const scope = await b.api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [port] });
    assert.equal(scope.status, 200);

    const slowScan = b.api('POST', '/api/assess', { target: `http://127.0.0.1:${port}/`, profile: 'quick-evidence' });
    await hit;
    assert.equal((await a.api('PATCH', '/api/settings', { org_name: 'Renamed on A' })).status, 200);
    release();
    assert.equal((await slowScan).status, 201);

    assert.equal((await a.api('GET', '/api/settings')).json.org_name, 'Renamed on A');
    assert.equal((await b.api('GET', '/api/settings')).json.org_name, 'Renamed on A');
  });

  it('a write PostgreSQL refuses is reported and rolled back', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const { api, getOutput } = await boot(t, env);
    await db.query("ALTER TABLE workspace_records ADD CONSTRAINT refuse_marker CHECK (data::text NOT LIKE '%REFUSE%')");

    const refused = await api('POST', '/api/passports', { org_name: 'REFUSE', domain: 'refused.example.test' });
    assert.equal(refused.status, 503);
    assert.doesNotMatch(refused.json.detail, /constraint|passports|INSERT/i);
    assert.match(getOutput(), /upsertRecord\(passports\/\w+\) failed: 23514/);
    assert.doesNotMatch(getOutput(), /refused\.example\.test/, 'record contents stay out of the log');
    assert.equal((await api('GET', '/api/passports')).json.items.length, 0);

    assert.equal((await api('POST', '/api/passports', { org_name: 'Accepted', domain: 'ok.example.test' })).status, 201);
  });

  it('no route confirms a change PostgreSQL did not store', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const job = { id: 'job_seed', tenant_id: 'admin', target: 'https://seed.example.test/', profile: 'quick-evidence', state: 'completed', findings: [] };
    await db.query("INSERT INTO workspace_records (collection, record_id, tenant_id, data) VALUES ('jobs', 'job_seed', 'admin', $1)", [job]);
    const { api } = await boot(t, env);
    const policy = (await api('POST', '/api/policies', { name: 'Seed policy' })).json.policy_id;
    await api('POST', '/api/scope', { include: ['a.example.test'] });
    const permit = (await api('POST', '/api/permits', { tester_name: 'T', hosts: ['a.example.test'], emergency_contact: 'soc@example.test' })).json.id;
    await db.query(`
      CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by test'; END $$;
      CREATE TRIGGER refuse BEFORE INSERT OR UPDATE OR DELETE ON workspace_records FOR EACH ROW EXECUTE FUNCTION refuse();
      CREATE TRIGGER refuse BEFORE INSERT ON revoked_permit_ids FOR EACH ROW EXECUTE FUNCTION refuse();`);

    const confirmed = [];
    for (const [method, path, body] of [
      ['POST', '/api/assets', { asset: 'https://x.example.test/' }],
      ['POST', '/api/policies', { name: 'New policy' }],
      ['DELETE', `/api/policies/${policy}`],
      ['POST', '/api/tenants', { name: 'New tenant' }],
      ['POST', '/api/auth/mfa/setup', {}],
      ['POST', '/api/auth/api-keys', { name: 'New key' }],
      ['POST', '/api/evidence/generate', { job_id: job.id }],
      ['POST', '/api/ptaas/reviews', { reviewer: 'reviewer@example.test' }],
      ['POST', `/api/permits/${permit}/revoke`],
      ['POST', '/api/workspace/reset'],
    ]) {
      const { status } = await api(method, path, body);
      if (status !== 503) confirmed.push(`${method} ${path} -> ${status}`);
    }
    assert.deepEqual(confirmed, []);
  });

  it('characters jsonb cannot hold are replaced, not lost', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const { api } = await boot(t, env);
    const res = await api('POST', '/api/incidents', { title: 'NUL \u0000 and half an emoji \ud83d kept with \\u0000 text' });
    assert.equal(res.status, 201);
    const { rows } = await db.query("SELECT data->>'title' AS title FROM workspace_records WHERE collection = 'incidents'");
    assert.deepEqual(rows, [{ title: 'NUL \ufffd and half an emoji \ufffd kept with \\u0000 text' }]);
    assert.equal((await api('GET', '/api/audit/verify')).json.valid, true);
  });

  it('MFA lockouts and used recovery codes hold on every instance', async (t) => {
    const { env } = await createScratchDatabase(t);
    const a = await boot(t, { ...env, ISHASTRA_REQUIRE_MFA: '1' });
    const b = await boot(t, { ...env, ISHASTRA_REQUIRE_MFA: '1' });
    const { secret } = (await a.api('POST', '/api/auth/mfa/setup')).json;
    const { recovery_codes: [first, second] } = (await a.api('POST', '/api/auth/mfa/enable', { code: totpNow(secret) })).json;
    const createKey = async (server, code) =>
      (await server.api('POST', '/api/auth/api-keys', { name: 'new key' }, { headers: { 'X-MFA-Code': code } })).status;
    assert.equal(await createKey(a, first), 201);
    const reused = [];
    for (const server of [b, a, b, a, b]) reused.push(await createKey(server, first));
    assert.deepEqual(reused, [403, 403, 403, 403, 429]);
    assert.equal(await createKey(a, second), 429);
  });

  it('the secret of the second factor is encrypted in the database, also one stored by an earlier release', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const stored = async () => JSON.stringify((await db.query("SELECT data AS row FROM workspace_records WHERE collection = 'mfa_states' UNION ALL SELECT value FROM workspace_state")).rows);
    const first = await boot(t, env);
    const { secret } = (await first.api('POST', '/api/auth/mfa/setup')).json;
    assert.ok(!(await stored()).includes(secret), 'before it is confirmed');
    await first.api('POST', '/api/auth/mfa/enable', { code: totpNow(secret) });
    assert.ok(!(await stored()).includes(secret));
    await first.stop();

    const old = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    await db.query("UPDATE workspace_records SET data = data || jsonb_build_object('secret', $1::text, 'last_code_step', 0) WHERE collection = 'mfa_states'", [old]);
    await db.query("INSERT INTO workspace_state (key, value) VALUES ('mfa_state', jsonb_build_object('enabled', true, 'secret', $1::text))", [old]);
    const { api } = await boot(t, env);
    assert.equal((await api('GET', '/api/ready')).status, 200);
    assert.ok(!(await stored()).includes(old));
    const second = await boot(t, env);
    const used = totpNext(old);
    const createKey = (server) => server.api('POST', '/api/auth/api-keys', { name: 'new key' }, { headers: { 'X-MFA-Code': used } });
    assert.equal((await createKey(second)).status, 201, 'the authenticator app still works');
    assert.match((await createKey({ api })).json.detail, /already used/, 'a used code is refused by every instance');
  });

  it('after the update from 5.0.0 the shared second factor opens nothing, and everybody sets up their own', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const before = await boot(t, env);
    const [recent, old] = [await before.createKey('approver'), await before.createKey('approver')];
    await before.stop();
    const shared = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    await db.query("INSERT INTO workspace_records (collection, record_id, tenant_id, data) VALUES ('mfa_states', 'admin', 'admin', $1)", [JSON.stringify({ enabled: true, secret: shared, recovery_codes_hashed: [], last_code_step: 0 })]);
    await db.query("UPDATE workspace_records SET data = jsonb_set(data, '{created_at}', to_jsonb((data->>'created_at')::bigint - 8 * 86400)) WHERE record_id = $1", [old.id]);

    const { api } = await boot(t, env);
    const changeScope = async (as, code) => {
      const { status, json } = await api('POST', '/api/scope', { include: ['a.example.test'] }, { ...as, headers: { 'X-MFA-Code': code } });
      return json.code ?? status;
    };
    assert.equal(await changeScope(recent, totpNow(shared)), 'mfa_enrollment_required');
    const late = await api('POST', '/api/auth/mfa/setup', {}, old);
    assert.equal(late.status, 403, 'an old key may be stolen, so it must not choose a second factor');
    assert.match(late.json.detail, /new key/);

    const { codes } = await enrolMfa(api, recent);
    assert.equal(await changeScope(recent, codes[0]), 200);
    const { rows } = await db.query("SELECT record_id, data->>'secret' AS secret FROM workspace_records WHERE collection = 'mfa_states' ORDER BY record_id");
    assert.deepEqual(rows.map((row) => row.record_id), ['admin', `admin/${recent.id}`]);
    assert.equal(rows[0].secret, null, 'the shared secret is gone');
  });

  it('a key revoked on one instance is refused by the others, however the path is written', async (t) => {
    const { env } = await createScratchDatabase(t);
    const [a, b] = [await boot(t, env), await boot(t, env)];
    const { id, key } = (await a.api('POST', '/api/auth/api-keys', { name: 'short-lived' })).json;
    assert.equal((await b.api('GET', '/api/findings', undefined, { key })).status, 200);
    assert.equal((await a.api('DELETE', `/api/auth/api-keys/${id}`)).status, 200);
    assert.equal((await b.api('GET', '/API/findings', undefined, { key })).status, 401);
  });

  it('two instances run a due schedule once', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    let hits = 0;
    const target = await startTarget(t, (_req, res) => { hits += 1; setTimeout(() => res.end('ok'), 200); });
    const save = (key, value) => db.query('INSERT INTO workspace_state (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2', [key, JSON.stringify(value)]);
    await save('active_scope', { source: 'runtime-updated', doc: { include: ['127.0.0.1'], allowed_ports: [target.port] } });
    await save('schedule_settings', { enabled: true, frequency: 'daily', profile: 'quick-evidence', last_run_at: null, next_run_at: 1, last_summary: null });
    const asset = { asset_key: 'a1', tenant_id: 'admin', asset: target.url };
    await db.query("INSERT INTO workspace_records (collection, record_id, tenant_id, data) VALUES ('assets', 'a1', 'admin', $1)", [asset]);

    const fastTimer = 'const real = setInterval; globalThis.setInterval = (fn, ms, ...rest) => real(fn, ms === 60000 ? 250 : ms, ...rest)';
    const instance = { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1', NODE_OPTIONS: `--import data:text/javascript,${encodeURIComponent(fastTimer)}` };
    await Promise.all([boot(t, instance), boot(t, instance)]);
    await new Promise((resolve) => setTimeout(resolve, 4000));
    const { rows } = await db.query("SELECT count(*)::int AS jobs FROM workspace_records WHERE collection = 'jobs'");
    assert.ok(hits > 0, 'the scheduled scan reached the target');
    assert.equal(rows[0].jobs, 1);
  });

  it('jobs left over from a crash resume once the database is back, but not forever', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const target = await startTarget(t);
    const scope = { include: ['127.0.0.1'], allowed_ports: [target.port] };
    const leftOver = (id, attempt) => ({ id, attempt, tenant_id: 'admin', target: target.url, profile: 'quick-evidence', state: 'running', findings: [], scope_snapshot: scope });
    await db.query("INSERT INTO workspace_state (key, value) VALUES ('active_scope', $1)", [{ source: 'runtime-updated', doc: scope }]);
    for (const job of [leftOver('job_once', 1), leftOver('job_crasher', 3)]) {
      await db.query("INSERT INTO workspace_records (collection, record_id, tenant_id, data) VALUES ('jobs', $1, 'admin', $2)", [job.id, job]);
    }

    const gateway = net.createServer((client) => {
      const upstream = net.connect(Number(env.SQL_PORT), env.SQL_HOST);
      client.pipe(upstream).pipe(client);
      for (const socket of [client, upstream]) socket.on('error', () => { client.destroy(); upstream.destroy(); });
    });
    await new Promise((resolve) => gateway.listen(0, '127.0.0.1', resolve));
    const { port } = gateway.address();
    await new Promise((resolve) => gateway.close(resolve));
    await boot(t, { ...env, SQL_HOST: '127.0.0.1', SQL_PORT: String(port), ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
    await new Promise((resolve) => setTimeout(resolve, 2000));
    await new Promise((resolve) => gateway.listen(port, '127.0.0.1', resolve));
    t.after(() => gateway.close());

    let states = {};
    for (let i = 0; i < 60 && states.job_once !== 'completed'; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 250));
      const { rows } = await db.query("SELECT record_id, data->>'state' AS state FROM workspace_records WHERE collection = 'jobs'");
      states = Object.fromEntries(rows.map((row) => [row.record_id, row.state]));
    }
    assert.deepEqual(states, { job_once: 'completed', job_crasher: 'failed' });
  });

  it('a server leaves the scans of a running server alone and continues those of one that is gone', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    let requests = 0;
    let answer = false;
    const target = await startTarget(t, (_req, res) => { requests += 1; if (answer) res.end('ok'); });
    const scope = { include: ['127.0.0.1'], allowed_ports: [target.port] };
    const fastTimer = 'const real = setInterval; globalThis.setInterval = (fn, ms, ...rest) => real(fn, ms === 60000 ? 250 : ms, ...rest)';
    const instance = { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1', NODE_OPTIONS: `--import data:text/javascript,${encodeURIComponent(fastTimer)}` };
    const first = await boot(t, instance);
    await first.api('POST', '/api/scope', scope);
    const { json: { id } } = await first.api('POST', '/api/assess', { target: target.url, async: true });
    const second = await boot(t, instance);
    await new Promise((resolve) => setTimeout(resolve, 1500));
    const read = async () => (await db.query("SELECT data->>'state' AS state, (data->>'attempt')::int AS attempt FROM workspace_records WHERE record_id = $1", [id])).rows[0];
    assert.deepEqual([requests, await read()], [1, { state: 'running', attempt: 1 }], 'only the first server scans');

    answer = true;
    await first.kill();
    let job;
    for (let i = 0; i < 40 && job?.state !== 'completed'; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 250));
      job = await read();
    }
    assert.deepEqual(job, { state: 'completed', attempt: 2 });
    const resumed = (await second.api('GET', '/api/audit?event=assessment_resumed')).json.audit_logs;
    assert.equal(resumed.length, 1);
  });

  it('a peer already running takes over a job created on an instance that then crashes', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    let answer = false;
    const target = await startTarget(t, (_req, res) => { if (answer) res.end('ok'); });
    const scope = { include: ['127.0.0.1'], allowed_ports: [target.port] };
    const fastTimer = 'const real = setInterval; globalThis.setInterval = (fn, ms, ...rest) => real(fn, ms === 60000 ? 250 : ms, ...rest)';
    const instance = { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1', NODE_OPTIONS: `--import data:text/javascript,${encodeURIComponent(fastTimer)}` };
    const first = await boot(t, instance);
    await first.api('POST', '/api/scope', scope);
    const second = await boot(t, instance);
    const { json: { id } } = await first.api('POST', '/api/assess', { target: target.url, async: true });
    await new Promise((resolve) => setTimeout(resolve, 1500));
    answer = true;
    await first.kill();
    const read = async () => (await db.query("SELECT data->>'state' AS state, (data->>'attempt')::int AS attempt FROM workspace_records WHERE record_id = $1", [id])).rows[0];
    let job;
    for (let i = 0; i < 40 && job?.state !== 'completed'; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 250));
      job = await read();
    }
    assert.deepEqual(job, { state: 'completed', attempt: 2 }, 'the already-running peer must learn of the new job and fail it over');
    const resumed = (await second.api('GET', '/api/audit?event=assessment_resumed')).json.audit_logs;
    assert.equal(resumed.length, 1);
  });

  it('a workspace sees its audit log, however much the others write', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const google = await startSignIn(t);
    const person = google.signIn('quiet@example.test');
    const settings = { ...env, ...google.env, ISHASTRA_ALLOWED_DOMAINS: 'example.test' };
    const first = await boot(t, settings);
    assert.equal((await first.api('POST', '/api/assets', { asset: 'https://quiet.example.test/' }, person)).status, 201);
    await db.query(`INSERT INTO audit_entries (seq, entry_id, event, tenant_id, prev_hash, chain_hash, payload)
      SELECT m.seq + i, 'loud_' || i, 'noise', 'loud', 'x', 'x', '{"event": "noise", "tenant_id": "loud"}' FROM generate_series(1, 5100) i, (SELECT max(seq) AS seq FROM audit_entries) m`);
    await first.api('POST', '/api/assets', { asset: 'https://admin.example.test/' });
    const { api } = await boot(t, settings);
    const { audit_logs: entries } = (await api('GET', '/api/audit', undefined, person)).json;
    assert.ok(entries.some((entry) => entry.target === 'https://quiet.example.test/'));
    assert.ok(entries.every((entry) => entry.event !== 'noise'));
  });

  it('every entry of a long audit log is counted', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const { createKey } = await boot(t, env);
    await createKey('viewer');
    await db.query(`INSERT INTO audit_entries (seq, entry_id, event, tenant_id, prev_hash, chain_hash, payload)
      SELECT m.seq + i, 'e_' || i, 'e', 'admin', 'x', 'x', '{"event": "e", "tenant_id": "admin"}' FROM generate_series(1, 5100) i, (SELECT max(seq) AS seq FROM audit_entries) m`);
    const viewer = await createKey('viewer');
    const { api } = await boot(t, env);
    const stored = async () => (await db.query('SELECT count(*)::int AS n FROM audit_entries')).rows[0].n;
    for (const key of [undefined, viewer]) {
      const get = async (path) => (await api('GET', path, undefined, key)).json;
      const n = await stored();
      assert.ok(n > 5100);
      assert.equal((await get('/api/overview')).audit_events, n);
      assert.equal((await get('/api/audit/verify')).entries, n);
      assert.equal((await get('/api/compliance/evidence-pack/nta-2077')).pack.audit_chain.length, n);
    }
  });

  it('old assessments are removed only when a number of days is set, and never one that is still needed', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const settings = { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' };
    const first = await boot(t, settings);
    const target = await startTarget(t);
    await first.api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
    const ids = [];
    for (const path of ['', '', 'other']) ids.push((await first.api('POST', '/api/assess', { target: target.url + path })).json.id);
    await first.stop();
    await db.query(`UPDATE workspace_records SET data = data || '{"finished_at": 1700000000}' WHERE collection = 'jobs'`);

    const assessments = async ({ api }) => (await api('GET', '/api/assess')).json.items.map((job) => job.id).sort();
    const removals = async ({ api }) => (await api('GET', '/api/audit?event=assessments_removed')).json.audit_logs;
    const unset = await boot(t, settings);
    assert.deepEqual(await assessments(unset), [...ids].sort());
    await unset.stop();

    const limited = await boot(t, { ...settings, ISHASTRA_KEEP_ASSESSMENTS_DAYS: '30' });
    for (let i = 0; i < 40 && !(await removals(limited)).length; i += 1) await new Promise((resolve) => setTimeout(resolve, 100));
    assert.deepEqual(await assessments(limited), ids.slice(1).sort(), 'the newest of each target stays, however old it is');
    assert.deepEqual((await removals(limited)).map((entry) => [entry.count, entry.older_than_days]), [[1, 30]]);
    const { rows } = await db.query("SELECT record_id FROM workspace_records WHERE collection = 'jobs' ORDER BY 1");
    assert.deepEqual(rows.map((row) => row.record_id), ids.slice(1).sort());
  });

  it('withdrawing the scope on one instance stops the scan another instance runs', async (t) => {
    const { env } = await createScratchDatabase(t);
    const [scanning, other] = [await boot(t, { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' }), await boot(t, env)];
    let onDisconnect;
    const disconnected = new Promise((resolve) => { onDisconnect = resolve; });
    let onRequest;
    const requested = new Promise((resolve) => { onRequest = resolve; });
    const target = await startTarget(t, (req) => {
      req.socket.once('close', onDisconnect);
      onRequest();
    });
    await scanning.api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
    const { json: job } = await scanning.api('POST', '/api/assess', { target: target.url, async: true });
    await requested;
    const withdrawnAt = Date.now();
    await other.api('POST', '/api/scope', { include: ['elsewhere.example.test'] });
    await disconnected;
    assert.ok(Date.now() - withdrawnAt < 2400, 'before the request would have timed out');
    const stopped = (await scanning.api('GET', `/api/assess/${job.id}`)).json;
    assert.equal(stopped.state, 'cancelled');
    assert.match(stopped.verdict, /outside authorized scope/);
  });

  it('an assessment is finished only when its fixes are recorded, however slow the database is', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const { api } = await boot(t, { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
    let exposed = true;
    const target = await startTarget(t, async (req, res) => {
      if (!exposed) await db.query('BEGIN; LOCK TABLE audit_entries IN SHARE ROW EXCLUSIVE MODE').catch(() => {});
      const leak = exposed && req.url === '/.git/HEAD';
      res.writeHead(leak || req.url === '/' ? 200 : 404, { 'content-type': 'text/plain' });
      res.end(leak ? 'ref: refs/heads/main\n' : 'hello');
    });
    await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
    const { json: first } = await api('POST', '/api/assess', { target: target.url });
    const url = `/api/findings/${first.findings.find((f) => f.title.includes('/.git/HEAD')).fingerprint}`;

    exposed = false;
    const { json: { id } } = await api('POST', `${url}/retest`);
    const waiting = `SELECT 1 FROM pg_locks JOIN pg_database d ON d.oid = database
      WHERE datname = current_database() AND NOT granted AND relation = 'audit_entries'::regclass`;
    while (!(await db.query(waiting)).rowCount) await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal((await api('GET', `/api/assess/${id}`)).json.state, 'running');
    assert.equal((await api('POST', `/api/assess/${id}/cancel`)).status, 409, 'its result is already being recorded');

    await db.query('COMMIT');
    let job;
    do ({ json: job } = await api('GET', `/api/assess/${id}`)); while (job.state === 'running');
    assert.match(job.verdict, /^Fixed/);
    assert.equal((await api('GET', `${url}/proof`)).status, 200, 'the proof is there as soon as the assessment is finished');
  });

  it('an edited scope file replaces the stored scope, an unchanged one does not', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const dir = mkdtempSync(path.join(os.tmpdir(), 'ishastra-scope-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const file = path.join(dir, 'scope.json');
    const writeFile = (host) => writeFileSync(file, JSON.stringify({ program: 'Pilot', include: [host] }));
    const start = async () => {
      const server = await boot(t, { ...env, ISHASTRA_SCOPE_FILE: file });
      return { ...server, scope: async () => (await server.api('GET', '/api/scope')).json.include?.[0] };
    };

    writeFile('v1.example.test');
    const first = await start();
    assert.equal(await first.scope(), 'v1.example.test');
    assert.equal((await first.api('POST', '/api/scope', { include: ['dashboard.example.test'] })).status, 200);
    await first.stop();

    const second = await start();
    assert.equal(await second.scope(), 'dashboard.example.test');
    writeFile('v2.example.test');
    const third = await start();
    assert.equal(await third.scope(), 'v2.example.test');
    const deadline = Date.now() + 2000;
    while (await second.scope() !== 'v2.example.test') assert.ok(Date.now() < deadline, 'the instance already running follows');
    const { rows } = await db.query("SELECT payload FROM audit_entries WHERE event = 'scope_updated' ORDER BY seq");
    assert.deepEqual(rows.map(({ payload }) => payload.source), [undefined, 'scope.json']);

    await second.api('POST', '/api/scope', { include: ['later.example.test'] });
    assert.equal(await third.scope(), 'later.example.test', 'the file counts only when a server starts');
  });

  it('an assessment that the audit log cannot record sends nothing to the target', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    let visits = 0;
    const target = await startTarget(t, (_req, res) => { visits += 1; res.end('ok'); });
    const { api } = await boot(t, { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
    await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
    await db.query(`
      CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by test'; END $$;
      CREATE TRIGGER refuse BEFORE INSERT ON audit_entries FOR EACH ROW WHEN (NEW.event LIKE 'assessment%') EXECUTE FUNCTION refuse();`);
    assert.equal((await api('POST', '/api/assess', { target: target.url })).status, 503);
    assert.equal(visits, 0);
    await db.query('DROP TRIGGER refuse ON audit_entries');
    assert.equal((await api('POST', '/api/assess', { target: target.url })).status, 201);
    assert.notEqual(visits, 0, 'the target is reached when the log works');
  });

  it('an assessment that breaks is marked failed, not left running', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const target = await startTarget(t);
    const { api } = await boot(t, { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
    await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
    await db.query(`
      CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by test'; END $$;
      CREATE TRIGGER refuse BEFORE INSERT ON audit_entries FOR EACH ROW WHEN (NEW.event = 'assessment_job') EXECUTE FUNCTION refuse();`);
    assert.equal((await api('POST', '/api/assess', { target: target.url })).status, 503);
    assert.deepEqual((await api('GET', '/api/assess')).json.items.map((job) => job.state), ['failed']);
  });

  it('readiness does not read the whole audit log on every poll, and does not wait when that takes long', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const dir = mkdtempSync(path.join(os.tmpdir(), 'ishastra-clock-'));
    t.after(() => rmSync(dir, { recursive: true }));
    const file = path.join(dir, 'clock');
    const setClock = (minutes) => writeFileSync(file, String(minutes * 61_000));
    setClock(0);
    const clock = `import { readFileSync } from 'node:fs'; const now = Date.now; Date.now = () => now() + Number(readFileSync(${JSON.stringify(file)}, 'utf8'));`;
    const { api } = await boot(t, { ...env, NODE_OPTIONS: `--import data:text/javascript,${encodeURIComponent(clock)}` });
    const readyWithin = (ms) => Promise.race([
      api('GET', '/api/ready').then((res) => res.status),
      new Promise((resolve) => setTimeout(resolve, ms, 'waited for the audit log')),
    ]);
    const LOCK = 'BEGIN; LOCK TABLE audit_entries IN ACCESS EXCLUSIVE MODE';
    assert.equal(await readyWithin(10_000), 200);
    await db.query(LOCK);
    const answers = [await readyWithin(1000)];
    setClock(1);
    answers.push(await readyWithin(4000));
    await new Promise((resolve) => setTimeout(resolve, 2000));
    await db.query('ROLLBACK');
    assert.deepEqual(answers, [200, 200], 'Docker gives up after 5 s');

    assert.equal(await readyWithin(10_000), 200);
    setClock(2);
    await db.query(LOCK);
    const afterLongCheck = await readyWithin(1000);
    await db.query('ROLLBACK');
    assert.equal(afterLongCheck, 200, 'a check that took 4 s is not repeated every minute');
  });

  it('a restart restores records, settings, MFA enrollment and the audit log', async (t) => {
    const { env } = await createScratchDatabase(t);
    const first = await bootServer(env);
    await first.api('PATCH', '/api/settings', { org_name: 'Kept' });
    await first.api('POST', '/api/assets', { asset: 'https://kept.example.test/' });
    await first.api('POST', '/api/auth/mfa/setup', {});
    const before = (await first.api('GET', '/api/audit')).json;
    await first.stop();

    const { api } = await boot(t, env);
    assert.equal((await api('GET', '/api/settings')).json.org_name, 'Kept');
    assert.equal((await api('GET', '/api/assets')).json.total, 1);
    assert.equal((await api('GET', '/api/auth/mfa/status')).json.pending_setup, true);
    assert.deepEqual((await api('GET', '/api/audit')).json, before);
  });
});
