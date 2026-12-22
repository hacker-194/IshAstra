#!/usr/bin/env node
import '../lib/env.js';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from 'pg';
import { REQUIRED_SQL_VARS, validateProductionConfig } from '../lib/config.js';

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
  if (major >= 20) ok(`Node.js ${process.versions.node}`);
  else fail(`Node.js 20+ required (found ${process.versions.node})`);

  const config = validateProductionConfig({ ...process.env, NODE_ENV: process.env.NODE_ENV || 'production' });
  for (const w of config.warnings) warn(w);
  if (config.ok || allowInsecure) {
    if (!config.ok) for (const e of config.errors) warn(`(allowed by --allow-insecure) ${e}`);
    ok('environment secrets and SQL variables are configured');
  } else {
    for (const e of config.errors) fail(e);
  }

  let fbProjectId = '';
  try {
    const fb = JSON.parse(fs.readFileSync(path.join(ROOT, 'firebase-config.json'), 'utf-8'));
    const missing = ['projectId', 'apiKey', 'authDomain', 'oAuthClientId'].filter((k) => !String(fb[k] || '').trim());
    if (missing.length) fail(`firebase-config.json is missing: ${missing.join(', ')}`);
    else {
      fbProjectId = String(fb.projectId).trim();
      ok(`firebase-config.json present (project ${fbProjectId})`);
    }
  } catch (err) {
    fail(`firebase-config.json cannot be read: ${err.message}`);
  }

  try {
    const fbApplet = JSON.parse(fs.readFileSync(path.join(ROOT, 'firebase-applet-config.json'), 'utf-8'));
    const appletPid = String(fbApplet.projectId || '').trim();
    if (!appletPid) fail('firebase-applet-config.json is missing projectId');
    else if (fbProjectId && appletPid !== fbProjectId) fail(`firebase-applet-config.json projectId (${appletPid}) does not match firebase-config.json (${fbProjectId})`);
    else ok(`firebase-applet-config.json present (project ${appletPid})`);
  } catch (err) {
    fail(`firebase-applet-config.json cannot be read: ${err.message}`);
  }

  const scopeFile = process.env.ISHASTRA_SCOPE_FILE || 'scope.example.json';
  try {
    const scope = JSON.parse(fs.readFileSync(path.resolve(ROOT, scopeFile), 'utf-8'));
    if (!Array.isArray(scope.include) || scope.include.length === 0) fail(`scope file ${scopeFile} has no include hosts`);
    else ok(`scope file loaded (${scopeFile}, ${scope.include.length} include pattern(s))`);
  } catch (err) {
    fail(`scope file ${scopeFile} cannot be read: ${err.message}`);
  }

  const sqlConfigured = REQUIRED_SQL_VARS.every((k) => String(process.env[k] || '').trim());
  if (!sqlConfigured) {
    if (allowInsecure) warn('PostgreSQL not configured; skipping database check');
    else fail('PostgreSQL not configured (SQL_HOST/SQL_DB_NAME/SQL_USER/SQL_PASSWORD)');
  } else {
    const client = new Client({
      host: process.env.SQL_HOST,
      port: Number(process.env.SQL_PORT) || 5432,
      database: process.env.SQL_DB_NAME,
      user: process.env.SQL_USER,
      password: process.env.SQL_PASSWORD,
      connectionTimeoutMillis: 5000,
    });
    try {
      await client.connect();
      await client.query('SELECT 1');
      ok('PostgreSQL connection works');
      const tables = ['users', 'workspace_state', 'workspace_records', 'audit_entries', 'revoked_permit_ids'];
      const res = await client.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_name = ANY($1::text[])",
        [tables],
      );
      const found = new Set(res.rows.map((r) => r.table_name));
      const missing = tables.filter((t) => !found.has(t));
      if (missing.length) fail(`database is missing tables: ${missing.join(', ')} (run npx drizzle-kit push --config=src/db/drizzle.config.ts --force)`);
      else ok(`database tables present (${tables.length}/${tables.length})`);
    } catch (err) {
      fail(`PostgreSQL check failed: ${err.message}`);
    } finally {
      await client.end().catch(() => {});
    }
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
