import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { sqlSslOptions } from '../../lib/config.js';
import * as schema from './schema.ts';

declare global {
  var _postgresPool: Pool | undefined;
}

export const isDatabaseConfigured = (): boolean =>
  Boolean(
    process.env['SQL_HOST'] &&
      process.env['SQL_USER'] &&
      process.env['SQL_PASSWORD'] &&
      process.env['SQL_DB_NAME'],
  );

const createPool = (): Pool => {
  if (!global._postgresPool) {
    global._postgresPool = new Pool({
      host: process.env['SQL_HOST'],
      port: Number(process.env['SQL_PORT']) || 5432,
      user: process.env['SQL_USER'],
      password: process.env['SQL_PASSWORD'],
      database: process.env['SQL_DB_NAME'],
      ssl: sqlSslOptions(),
      max: Math.max(5, Math.min(50, Number(process.env['SQL_POOL_MAX']) || 20)),
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 15000,
      query_timeout: 60000, // a database that stops answering must not hold requests for ever
      keepAlive: true,
    });

    // Without a listener, a connection that breaks while it is in use would end the process. Its query fails anyway.
    global._postgresPool.on('connect', (client) => client.on('error', (err) => {
      console.error('[DB] Connection lost:', err?.message || err);
    }));
    global._postgresPool.on('error', (err) => {
      if (err.message?.includes('Connection terminated unexpectedly')) {
        console.warn('[DB] Idle connection terminated by upstream server; pool will re-establish.');
      } else {
        console.error('Unexpected error on idle SQL pool client:', err?.message || err);
      }
    });
  }
  return global._postgresPool;
};

export const pool = isDatabaseConfigured() ? createPool() : null;
export const db = pool ? drizzle(pool, { schema }) : null;

export async function pingDatabase(timeoutMs = 3000): Promise<boolean> {
  if (!pool) return true;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const pingPromise = pool.query('SELECT 1 AS ok');
    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error('Database readiness ping timed out')), timeoutMs);
    });
    await Promise.race([pingPromise, timeoutPromise]);
    return true;
  } catch (err) {
    console.error('[DB] Readiness ping failed:', err instanceof Error ? err.message : err);
    return false;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function closePool(): Promise<void> {
  if (!global._postgresPool) return;
  try {
    await global._postgresPool.end();
  } catch (err) {
    console.error('[DB] Pool close error:', err instanceof Error ? err.message : err);
  } finally {
    global._postgresPool = undefined;
  }
}

