#!/usr/bin/env node
import '../lib/env.js';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from 'pg';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS_DIR = path.resolve(__dirname, '../drizzle');

async function main() {
  const host = String(process.env.SQL_HOST || '').trim();
  const database = String(process.env.SQL_DB_NAME || '').trim();
  const user = String(process.env.SQL_ADMIN_USER || process.env.SQL_USER || '').trim();
  const password = String(process.env.SQL_ADMIN_PASSWORD || process.env.SQL_PASSWORD || '').trim();

  if (!host || !database || !user || !password) {
    throw new Error('SQL_HOST, SQL_DB_NAME, and SQL_ADMIN_USER/SQL_USER + password are required.');
  }

  const dryRun = process.argv.includes('--dry-run');
  const files = fs.readdirSync(MIGRATIONS_DIR)
    .filter((name) => name.endsWith('.sql'))
    .sort();

  if (files.length === 0) {
    console.log('No SQL migration files found in drizzle/.');
    return;
  }

  const client = new Client({
    host,
    port: Number(process.env.SQL_PORT) || 5432,
    database,
    user,
    password,
    ssl: process.env.SQL_SSL === 'true' || process.env.SQL_SSL === '1'
      ? { rejectUnauthorized: process.env.SQL_SSL_REJECT_UNAUTHORIZED !== '0' }
      : undefined,
    connectionTimeoutMillis: 8000,
  });

  await client.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS "schema_migrations" (
        "name" text PRIMARY KEY NOT NULL,
        "checksum" text NOT NULL,
        "applied_at" timestamp DEFAULT now() NOT NULL
      )
    `);

    const appliedRes = await client.query('SELECT "name", "checksum" FROM "schema_migrations"');
    const applied = new Map(appliedRes.rows.map((r) => [r.name, r.checksum]));

    let appliedCount = 0;
    for (const file of files) {
      const sql = fs.readFileSync(path.join(MIGRATIONS_DIR, file), 'utf8');
      const checksum = crypto.createHash('sha256').update(sql).digest('hex');

      if (applied.has(file)) {
        const recorded = applied.get(file);
        if (recorded !== checksum) {
          throw new Error(`Migration checksum mismatch for ${file}: recorded ${recorded}, got ${checksum}`);
        }
        console.log(`[skip] ${file} (already applied)`);
        continue;
      }

      if (dryRun) {
        console.log(`[plan] ${file} (${checksum.slice(0, 12)})`);
        continue;
      }

      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query(
          'INSERT INTO "schema_migrations" ("name", "checksum") VALUES ($1, $2)',
          [file, checksum],
        );
        await client.query('COMMIT');
        appliedCount += 1;
        console.log(`[applied] ${file}`);
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      }
    }

    console.log(dryRun ? 'Dry run complete.' : `Migrations complete (${appliedCount} applied, ${files.length} total).`);
  } finally {
    await client.end().catch(() => {});
  }
}

main().catch((err) => {
  console.error('Migration failed:', err.message);
  process.exit(1);
});
