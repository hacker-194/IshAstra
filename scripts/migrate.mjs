import '../lib/env.js';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { parseArgs } from 'node:util';
import { Client } from 'pg';
import { sqlSslOptions } from '../lib/config.js';

const USAGE = `Usage: node scripts/migrate.mjs [--dry-run]

Connects as SQL_ADMIN_USER, or as SQL_USER if no administrator is set. If the two
differ, SQL_USER is created if it is missing and gets only the rights the application
needs. It can add entries to the audit log, but not change or delete them.`;

const MIGRATIONS_DIR = new URL('../drizzle/', import.meta.url);
const MIGRATION_LOCK = 4_741_002;

function readOptions() {
  try {
    return parseArgs({ options: { 'dry-run': { type: 'boolean' }, help: { type: 'boolean', short: 'h' } } }).values;
  } catch (err) {
    console.error(`${err.message}\n\n${USAGE}`);
    return process.exit(2);
  }
}

async function applyMigrations(client, dryRun) {
  await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_LOCK]);
  const { rows: [{ ledger }] } = await client.query("SELECT to_regclass('schema_migrations') IS NOT NULL AS ledger");
  if (!ledger && !dryRun) {
    await client.query(`
      CREATE TABLE "schema_migrations" (
        "name" text PRIMARY KEY NOT NULL,
        "checksum" text NOT NULL,
        "applied_at" timestamp DEFAULT now() NOT NULL
      )
    `);
  }
  const { rows } = ledger ? await client.query('SELECT "name", "checksum" FROM "schema_migrations"') : { rows: [] };
  const applied = new Map(rows.map((row) => [row.name, row.checksum]));

  const files = fs.readdirSync(MIGRATIONS_DIR).filter((name) => name.endsWith('.sql')).sort();
  let count = 0;
  for (const file of files) {
    const sql = fs.readFileSync(new URL(file, MIGRATIONS_DIR), 'utf8');
    const checksum = crypto.createHash('sha256').update(sql).digest('hex');
    if (applied.has(file)) {
      if (applied.get(file) !== checksum) throw new Error(`${file} was changed after it had been applied to this database`);
      console.log(`[skip] ${file} (already applied)`);
      continue;
    }
    count += 1;
    if (dryRun) {
      console.log(`[plan] ${file}`);
      continue;
    }
    await client.query('BEGIN');
    await client.query(sql);
    await client.query('INSERT INTO "schema_migrations" ("name", "checksum") VALUES ($1, $2)', [file, checksum]);
    await client.query('COMMIT');
    console.log(`[applied] ${file}`);
  }
  console.log(dryRun ? `Dry run complete: ${count} migration(s) to apply.` : `Migrations complete (${count} applied, ${files.length} total).`);
}

async function grantRights(client, appUser, password) {
  const role = client.escapeIdentifier(appUser);
  const { rowCount } = await client.query('SELECT FROM pg_roles WHERE rolname = $1', [appUser]);
  if (!rowCount) {
    if (!password) throw new Error(`${appUser} does not exist, and SQL_PASSWORD is needed to create it`);
    await client.query(`CREATE ROLE ${role} LOGIN PASSWORD ${client.escapeLiteral(password)}`);
  }
  await client.query(`GRANT USAGE ON SCHEMA public TO ${role}`);
  await client.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${role}`);
  await client.query(`REVOKE UPDATE, DELETE ON audit_entries, schema_migrations FROM ${role}`);
  await client.query(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${role}`);
  console.log(`The application user ${appUser} may read and write the tables, and only add to the audit log.`);
}

async function main() {
  const options = readOptions();
  if (options.help) return console.log(USAGE);

  const env = (name) => String(process.env[name] || '').trim();
  const user = env('SQL_ADMIN_USER') || env('SQL_USER');
  const password = env('SQL_ADMIN_PASSWORD') || env('SQL_PASSWORD');
  if (!env('SQL_HOST') || !env('SQL_DB_NAME') || !user || !password) {
    throw new Error('SQL_HOST, SQL_DB_NAME, and SQL_ADMIN_USER/SQL_USER + password are required.');
  }
  const client = new Client({
    host: env('SQL_HOST'),
    port: Number(env('SQL_PORT')) || 5432,
    database: env('SQL_DB_NAME'),
    user,
    password,
    ssl: sqlSslOptions(),
    connectionTimeoutMillis: 8000,
  });
  await client.connect();
  try {
    await applyMigrations(client, options['dry-run']);
    if (!options['dry-run']) await client.query(fs.readFileSync(new URL('close-data-api.sql', import.meta.url), 'utf8'));
    if (!options['dry-run'] && env('SQL_USER') && env('SQL_USER') !== user) await grantRights(client, env('SQL_USER'), env('SQL_PASSWORD'));
  } finally {
    await client.end().catch(() => {});
  }
}

main().catch((err) => {
  console.error('Migration failed:', err.message);
  process.exit(1);
});
