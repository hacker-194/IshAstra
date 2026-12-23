// Needs a real PostgreSQL whose user may create databases:
//   ISHASTRA_TEST_DATABASE_URL=postgres://user:password@127.0.0.1:5432/postgres npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from 'pg';
import { boot, bootServer, startTarget, totpNow } from './helpers/server.js';

const databaseUrl = process.env.ISHASTRA_TEST_DATABASE_URL;

async function createScratchDatabase(t) {
  const url = new URL(databaseUrl);
  const name = `ishastra_test_${crypto.randomBytes(4).toString('hex')}`;
  const admin = new Client({ connectionString: databaseUrl });
  await admin.connect();
  await admin.query(`CREATE DATABASE ${name}`);
  const env = {
    SQL_HOST: url.hostname,
    SQL_PORT: url.port || '5432',
    SQL_DB_NAME: name,
    SQL_USER: decodeURIComponent(url.username),
    SQL_PASSWORD: decodeURIComponent(url.password),
  };
  execFileSync(process.execPath, ['scripts/migrate.mjs'], { env: { ...process.env, SQL_ADMIN_USER: '', SQL_ADMIN_PASSWORD: '', ...env } });
  url.pathname = `/${name}`;
  const db = new Client({ connectionString: url.href });
  await db.connect();
  t.after(async () => {
    await db.end();
    await admin.query(`DROP DATABASE ${name} WITH (FORCE)`);
    await admin.end();
  });
  return { env, db };
}

test('PostgreSQL persistence', { skip: databaseUrl ? false : 'ISHASTRA_TEST_DATABASE_URL is not set' }, async (t) => {
  await t.test('two instances under load keep every write they acknowledged', async (t) => {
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

  await t.test('an unrelated commit does not undo settings changed on another instance', async (t) => {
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

    const slowScan = b.api('POST', '/api/assessments', { target: `http://127.0.0.1:${port}/`, profile: 'quick-evidence' });
    await hit;
    assert.equal((await a.api('PATCH', '/api/settings', { org_name: 'Renamed on A' })).status, 200);
    release();
    assert.equal((await slowScan).status, 201);

    assert.equal((await a.api('GET', '/api/settings')).json.org_name, 'Renamed on A');
    assert.equal((await b.api('GET', '/api/settings')).json.org_name, 'Renamed on A');
  });

  await t.test('a write PostgreSQL refuses is reported and rolled back', async (t) => {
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

  await t.test('no route confirms a change PostgreSQL did not store', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const job = { id: 'job_seed', tenant_id: 'admin', target: 'https://seed.example.test/', profile: 'quick-evidence', state: 'completed', findings: [] };
    await db.query("INSERT INTO workspace_records (collection, record_id, tenant_id, data) VALUES ('jobs', 'job_seed', 'admin', $1)", [job]);
    const { api } = await boot(t, env);
    const policy = (await api('POST', '/api/policies', { name: 'Seed policy' })).json.policy_id;
    const org = `/api/v2/orgs/${(await api('POST', '/api/v2/orgs', { name: 'Seed org' })).json.org_id}`;
    const member = (await api('GET', `${org}/members`)).json.items[0].membership_id;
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
      ['POST', '/api/v2/orgs', { name: 'New org' }],
      ['PATCH', org, { name: 'Renamed org' }],
      ['POST', `${org}/teams`, { name: 'New team' }],
      ['DELETE', `${org}/members/${member}`],
      ['DELETE', org],
      ['POST', `/api/permits/${permit}/revoke`],
      ['POST', '/api/workspace/reset'],
    ]) {
      const { status } = await api(method, path, body);
      if (status !== 503) confirmed.push(`${method} ${path} -> ${status}`);
    }
    assert.deepEqual(confirmed, []);
  });

  await t.test('characters jsonb cannot hold are replaced, not lost', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const { api } = await boot(t, env);
    const res = await api('POST', '/api/incidents', { title: 'NUL \u0000 and half an emoji \ud83d kept with \\u0000 text' });
    assert.equal(res.status, 201);
    const { rows } = await db.query("SELECT data->>'title' AS title FROM workspace_records WHERE collection = 'incidents'");
    assert.deepEqual(rows, [{ title: 'NUL \ufffd and half an emoji \ufffd kept with \\u0000 text' }]);
    assert.equal((await api('GET', '/api/audit/verify')).json.valid, true);
  });

  await t.test('MFA lockouts and used recovery codes hold on every instance', async (t) => {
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

  await t.test('two instances run a due schedule once', async (t) => {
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
    await new Promise((resolve) => setTimeout(resolve, 4000)); // nobody sends a request: the timers alone must do it
    const { rows } = await db.query("SELECT count(*)::int AS jobs FROM workspace_records WHERE collection = 'jobs'");
    assert.ok(hits > 0, 'the scheduled scan reached the target');
    assert.equal(rows[0].jobs, 1);
  });

  await t.test('jobs left over from a crash resume once the database is back, but not forever', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const target = await startTarget(t);
    const scope = { include: ['127.0.0.1'], allowed_ports: [target.port] };
    const leftOver = (id, attempt) => ({ id, attempt, tenant_id: 'admin', target: target.url, profile: 'quick-evidence', state: 'running', findings: [], scope_snapshot: scope });
    await db.query("INSERT INTO workspace_state (key, value) VALUES ('active_scope', $1)", [{ source: 'runtime-updated', doc: scope }]);
    for (const job of [leftOver('job_once', 1), leftOver('job_crasher', 3)]) {
      await db.query("INSERT INTO workspace_records (collection, record_id, tenant_id, data) VALUES ('jobs', $1, 'admin', $2)", [job.id, job]);
    }

    // The database only starts answering two seconds after the application, as after a host reboot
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

  await t.test('withdrawing the scope on one instance stops the scan another instance runs', async (t) => {
    const { env } = await createScratchDatabase(t);
    const [scanning, other] = [await boot(t, { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' }), await boot(t, env)];
    let onDisconnect;
    const disconnected = new Promise((resolve) => { onDisconnect = resolve; });
    let onRequest;
    const requested = new Promise((resolve) => { onRequest = resolve; });
    const target = await startTarget(t, (req) => { // never answers
      req.socket.once('close', onDisconnect);
      onRequest();
    });
    await scanning.api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
    const { json: job } = await scanning.api('POST', '/api/assess', { target: target.url, async: true });
    await requested;
    const withdrawnAt = Date.now();
    await other.api('POST', '/api/scope', { include: ['elsewhere.example.test'] });
    await disconnected; // without another request to the scanning instance
    assert.ok(Date.now() - withdrawnAt < 2400, 'before the request would have timed out');
    const stopped = (await scanning.api('GET', `/api/assess/${job.id}`)).json;
    assert.equal(stopped.state, 'cancelled');
    assert.match(stopped.verdict, /outside authorized scope/);
  });

  await t.test('an edited scope file replaces the stored scope, an unchanged one does not', async (t) => {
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
    assert.equal(await second.scope(), 'v2.example.test', 'the instance already running follows');
    const { rows } = await db.query("SELECT payload FROM audit_entries WHERE event = 'scope_updated' ORDER BY seq");
    assert.deepEqual(rows.map(({ payload }) => payload.source), [undefined, 'scope.json']);

    await second.api('POST', '/api/scope', { include: ['later.example.test'] });
    assert.equal(await third.scope(), 'later.example.test', 'the file counts only when a server starts');
  });

  await t.test('an assessment that breaks is marked failed, not left running', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const target = await startTarget(t);
    const { api } = await boot(t, { ...env, ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
    await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
    await db.query(`
      CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by test'; END $$;
      CREATE TRIGGER refuse BEFORE INSERT ON audit_entries FOR EACH ROW WHEN (NEW.event = 'assessment_job') EXECUTE FUNCTION refuse();`);
    assert.equal((await api('POST', '/api/assess', { target: target.url })).status, 503);
    assert.deepEqual((await api('GET', '/api/assess')).json.jobs.map((job) => job.state), ['failed']);
  });

  await t.test('readiness does not read the whole audit log on every poll', async (t) => {
    const { env, db } = await createScratchDatabase(t);
    const { api } = await boot(t, env);
    assert.equal((await api('GET', '/api/ready')).status, 200);
    await db.query('BEGIN; LOCK TABLE audit_entries IN ACCESS EXCLUSIVE MODE');
    const answer = await Promise.race([
      api('GET', '/api/ready').then((res) => res.status),
      new Promise((resolve) => setTimeout(resolve, 2000, 'waited for the audit log')),
    ]);
    await db.query('ROLLBACK');
    assert.equal(answer, 200);
  });

  await t.test('a restart restores records, settings, MFA enrollment and the audit log', async (t) => {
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
