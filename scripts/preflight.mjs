import '../lib/env.js';
import { once } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from 'pg';
import { REQUIRED_SQL_VARS, sqlSslOptions, validateProductionConfig } from '../lib/config.js';
import { checkFirebaseDomainConfig } from '../lib/auth_guard.js';
import { checkScopeGate, loadScopeFromFile, normalizeCidr, normalizeHostPattern } from '../lib/scope_gate.js';
import { isPrivateOrBlockedHost } from '../lib/ssrf_guard.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const allowInsecure = process.argv.includes('--allow-insecure');

let failed = false;
const ok = (msg) => console.log(`[ok] ${msg}`);
const warn = (msg) => console.log(`[warn] ${msg}`);
const fail = (msg) => {
  failed = true;
  console.log(`[FAIL] ${msg}`);
};

async function main() {
  const major = Number(process.versions.node.split('.')[0]);
  if (major >= 22) ok(`Node.js ${process.versions.node}`);
  else fail(`Node.js 22+ required (found ${process.versions.node})`);

  const config = validateProductionConfig({ ...process.env, NODE_ENV: process.env.NODE_ENV || 'production' });
  for (const w of config.warnings) warn(w);
  if (config.ok || allowInsecure) {
    if (!config.ok) for (const e of config.errors) warn(`(allowed by --allow-insecure) ${e}`);
    ok('environment secrets and SQL variables are configured');
  } else {
    for (const e of config.errors) fail(e);
  }

  try {
    const fbConfig = JSON.parse(fs.readFileSync(path.join(ROOT, 'firebase-config.json'), 'utf-8'));
    const missing = ['projectId', 'apiKey', 'authDomain', 'oAuthClientId'].filter((k) => !String(fbConfig[k] || '').trim());
    if (missing.length) fail(`firebase-config.json is missing: ${missing.join(', ')}`);
    else ok(`firebase-config.json present (project ${String(fbConfig.projectId).trim()})`);
    const domainCheck = checkFirebaseDomainConfig(fbConfig, { ...process.env, NODE_ENV: process.env.NODE_ENV || 'production' });
    for (const w of domainCheck.warnings) warn(w);
    if (!domainCheck.ok) {
      for (const e of domainCheck.errors) {
        if (allowInsecure) warn(`(allowed by --allow-insecure) ${e}`);
        else fail(e);
      }
    }
  } catch (err) {
    fail(`firebase-config.json cannot be read: ${err.message}`);
  }

  const scopeFile = String(process.env.ISHASTRA_SCOPE_FILE || '').trim();
  let scopeChecked = false;
  if (scopeFile) {
    scopeChecked = true;
    const { doc } = loadScopeFromFile(ROOT);
    const include = [doc?.include ?? []].flat();
    const [host] = include.map((pattern) => {
      const canon = normalizeHostPattern(pattern)?.replace('*.', 'www.');
      if (canon) return canon;
      const base = normalizeCidr(pattern)?.split('/')[0];
      return base && !isPrivateOrBlockedHost(base) ? base : undefined;
    }).filter(Boolean);
    const gate = checkScopeGate(`https://${host?.includes(':') ? `[${host}]` : host}:${[doc?.allowed_ports ?? 443].flat()[0]}/`, doc);
    if (!doc) fail(`scope file ${scopeFile} cannot be read`);
    else if (!host) fail(`scope file ${scopeFile} names no usable host in "include"`);
    else if (!gate.allowed) fail(`scope file ${scopeFile} authorizes nothing: ${gate.reason}`);
    else ok(`scope file loaded (${scopeFile}, ${include.length} include pattern(s)${doc.expires_at ? `, valid until ${doc.expires_at}` : ''})`);
  }

  const scannerSocket = String(process.env.ISHASTRA_SCANNER_SOCKET || '').trim();
  if (scannerSocket) {
    await once(net.connect(scannerSocket), 'connect')
      .then(() => ok('the scanner answers'), (err) => fail(`the scanner does not answer: ${err.message}`));
  }

  const sqlConfigured = REQUIRED_SQL_VARS.every((k) => String(process.env[k] || '').trim());
  if (!sqlConfigured) {
    if (allowInsecure) warn('PostgreSQL not configured; skipping database check');
    else fail('PostgreSQL not configured (SQL_HOST/SQL_DB_NAME/SQL_USER/SQL_PASSWORD)');
    if (!scopeChecked) warn('ISHASTRA_SCOPE_FILE is not set; workspace starts default-deny until scope is approved');
  } else {
    const client = new Client({
      host: process.env.SQL_HOST,
      port: Number(process.env.SQL_PORT) || 5432,
      database: process.env.SQL_DB_NAME,
      user: process.env.SQL_USER,
      password: process.env.SQL_PASSWORD,
      ssl: sqlSslOptions(),
      connectionTimeoutMillis: 5000,
    });
    try {
      await client.connect();
      await client.query('SELECT 1');
      ok('PostgreSQL connection works');
      const tables = ['users', 'workspace_state', 'workspace_records', 'audit_entries', 'revoked_permit_ids'];
      const { rows } = await client.query(`
        SELECT name, to_regclass(name) IS NOT NULL AS found, (
          SELECT bool_and(has_table_privilege(to_regclass(name), right_name)) FROM unnest(ARRAY['SELECT', 'INSERT'] || CASE WHEN name = 'audit_entries' THEN '{}' ELSE ARRAY['UPDATE', 'DELETE'] END) AS right_name
        ) AS usable, has_table_privilege(to_regclass(name), 'UPDATE, DELETE') AS changeable FROM unnest($1::text[]) AS name`, [tables]);
      const missing = rows.filter((r) => !r.found).map((r) => r.name);
      const locked = rows.filter((r) => r.found && !r.usable).map((r) => r.name);
      if (missing.length) fail(`database is missing tables: ${missing.join(', ')} (run npm run db:migrate)`);
      if (locked.length) fail(`${process.env.SQL_USER} may not read and write: ${locked.join(', ')} (set SQL_ADMIN_USER and run npm run db:migrate, which grants the rights)`);
      if (rows.find((r) => r.name === 'audit_entries').changeable) warn(`${process.env.SQL_USER} may change the audit log. Give the application a database user of its own, see "Two database users" in docs/DEPLOYMENT.md`);
      if (!missing.length && !locked.length) ok(`database tables present and writable (${tables.length})`);
      if (!scopeChecked) {
        const { rows: scopeRows } = await client.query("SELECT value FROM workspace_state WHERE key = 'active_scope'");
        const scopeValue = scopeRows[0]?.value;
        const doc = scopeValue && typeof scopeValue === 'object' ? scopeValue.doc : null;
        const include = [doc?.include ?? []].flat().filter(Boolean);
        if (include.length) {
          ok(`workspace scope recorded (${doc.program || 'unnamed'}, ${include.length} include pattern(s)${doc.expires_at ? `, valid until ${doc.expires_at}` : ''})`);
        } else {
          warn('ISHASTRA_SCOPE_FILE is not set and no scope is recorded; workspace starts default-deny until scope is approved');
        }
        scopeChecked = true;
      }
    } catch (err) {
      fail(`PostgreSQL check failed: ${err.message}`);
    } finally {
      await client.end().catch(() => {});
    }
    if (!scopeChecked) warn('ISHASTRA_SCOPE_FILE is not set; workspace starts default-deny until scope is approved');
  }

  const baseUrl = String(process.env.ISHASTRA_BASE_URL || '').trim().replace(/\/+$/, '');
  if (baseUrl) {
    for (const route of ['/api/health', '/api/ready']) {
      try {
        const res = await fetch(`${baseUrl}${route}`);
        if (res.ok) ok(`${route} returned HTTP ${res.status}`);
        else fail(`${route} returned HTTP ${res.status}`);
      } catch (err) {
        fail(`${route} unreachable: ${err.message}`);
      }
    }
  }

  console.log(failed ? '\nPreflight failed.' : '\nPreflight passed.');
  process.exit(failed ? 1 : 0);
}

main().catch((err) => {
  console.error('Preflight crashed:', err.message);
  process.exit(1);
});
