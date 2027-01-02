import { and, asc, desc, eq, inArray, sql } from 'drizzle-orm';
import { Client, type PoolClient } from 'pg';
import { db, pool } from './index.ts';
import {
  auditEntries,
  revokedPermitIds,
  users,
  workspaceRecords,
  workspaceState,
} from './schema.ts';

function sanitizeDbError(context: string, error: unknown): Error {
  const driverError = ((error as Error)?.cause ?? error) as { code?: string; message?: string };
  console.error(`[DB] ${context} failed: ${driverError?.code || ''} ${(driverError?.message || '').replace(/[\r\n]+/g, ' ')}`);
  const safe = new Error('Database operation failed. Please try again later.', { cause: error });
  return Object.assign(safe, { status: 503, expose: true });
}

const UNSTORABLE_ESCAPES = /(?<!\\)((?:\\\\)*)\\u(?:0000|d[89a-f][0-9a-f]{2})/g;

export function toStorable<T>(value: T): T {
  const json = JSON.stringify(value);
  const clean = json?.replace(UNSTORABLE_ESCAPES, '$1\ufffd');
  return clean === json ? value : JSON.parse(clean);
}

export async function upsertUser(uid: string, email: string, displayName = '') {
  if (!db) return null;
  try {
    const [row] = await db
      .insert(users)
      .values({
        uid,
        email: email || `${uid}@local`,
        displayName,
        lastLoginAt: new Date(),
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: {
          email: email || `${uid}@local`,
          displayName,
          lastLoginAt: new Date(),
        },
      })
      .returning();
    return row;
  } catch (error) {
    throw sanitizeDbError('upsertUser', error);
  }
}

export async function deleteUsers(emails: string[]): Promise<void> {
  if (!db) return;
  try {
    await db.delete(users).where(inArray(sql`lower(${users.email})`, emails));
  } catch (error) {
    throw sanitizeDbError('deleteUsers', error);
  }
}

export async function getAllState(): Promise<Record<string, unknown>> {
  if (!db) return {};
  try {
    const rows = await db.select().from(workspaceState);
    const out: Record<string, unknown> = {};
    for (const row of rows) {
      out[row.key] = row.value;
    }
    return out;
  } catch (error) {
    throw sanitizeDbError('getAllState', error);
  }
}

export async function saveState(key: string, state: unknown): Promise<void> {
  if (!db) return;
  try {
    const value = toStorable(state);
    await db
      .insert(workspaceState)
      .values({ key, value, updatedAt: new Date() })
      .onConflictDoUpdate({
        target: workspaceState.key,
        set: { value, updatedAt: new Date() },
      });
  } catch (error) {
    throw sanitizeDbError(`saveState(${key})`, error);
  }
}

export async function loadAllRecords(): Promise<
  Array<{ collection: string; recordId: string; data: unknown }>
> {
  if (!db) return [];
  try {
    const rows = await db
      .select({
        collection: workspaceRecords.collection,
        recordId: workspaceRecords.recordId,
        data: workspaceRecords.data,
      })
      .from(workspaceRecords)
      .orderBy(asc(workspaceRecords.id));
    return rows;
  } catch (error) {
    throw sanitizeDbError('loadAllRecords', error);
  }
}

export async function upsertRecord(
  collection: string,
  recordId: string,
  record: unknown,
  opts: { ownerUid?: string | null; tenantId?: string } = {},
): Promise<void> {
  if (!db) return;
  try {
    const data = toStorable(record);
    await db
      .insert(workspaceRecords)
      .values({
        collection,
        recordId,
        data,
        ownerUid: opts.ownerUid ?? null,
        tenantId: opts.tenantId || 'default',
        updatedAt: new Date(),
      })
      .onConflictDoUpdate({
        target: [workspaceRecords.collection, workspaceRecords.recordId],
        set: {
          data,
          ownerUid: opts.ownerUid ?? null,
          tenantId: opts.tenantId || 'default',
          updatedAt: new Date(),
        },
      });
  } catch (error) {
    throw sanitizeDbError(`upsertRecord(${collection}/${recordId})`, error);
  }
}

export async function upsertRecords(
  collection: string,
  records: Array<{ recordId: string; data: unknown; ownerUid?: string | null; tenantId?: string }>,
): Promise<void> {
  if (!db || records.length === 0) return;
  try {
    for (let i = 0; i < records.length; i += 250) {
      const chunk = records.slice(i, i + 250);
      await db
        .insert(workspaceRecords)
        .values(chunk.map((record) => ({
          collection,
          recordId: record.recordId,
          data: toStorable(record.data),
          ownerUid: record.ownerUid ?? null,
          tenantId: record.tenantId || 'default',
          updatedAt: new Date(),
        })))
        .onConflictDoUpdate({
          target: [workspaceRecords.collection, workspaceRecords.recordId],
          set: {
            data: sql`excluded.data`,
            ownerUid: sql`excluded.owner_uid`,
            tenantId: sql`excluded.tenant_id`,
            updatedAt: new Date(),
          },
        });
    }
  } catch (error) {
    throw sanitizeDbError(`upsertRecords(${collection})`, error);
  }
}

export async function recordKeyUse(keyId: string, lastUsed: number): Promise<void> {
  if (!db) return;
  try {
    await db
      .update(workspaceRecords)
      .set({ data: sql`jsonb_set(${workspaceRecords.data}, '{last_used}', to_jsonb(${lastUsed}::bigint))` })
      .where(and(eq(workspaceRecords.collection, 'api_keys'), eq(workspaceRecords.recordId, keyId)));
  } catch (error) {
    throw sanitizeDbError('recordKeyUse', error);
  }
}

export async function deleteRecord(
  collection: string,
  recordId: string,
): Promise<void> {
  if (!db) return;
  try {
    await db
      .delete(workspaceRecords)
      .where(
        and(
          eq(workspaceRecords.collection, collection),
          eq(workspaceRecords.recordId, recordId),
        ),
      );
  } catch (error) {
    throw sanitizeDbError(`deleteRecord(${collection}/${recordId})`, error);
  }
}

export async function clearCollection(collection: string): Promise<void> {
  if (!db) return;
  try {
    await db
      .delete(workspaceRecords)
      .where(eq(workspaceRecords.collection, collection));
  } catch (error) {
    throw sanitizeDbError(`clearCollection(${collection})`, error);
  }
}

export async function loadAuditChain(limit: number, tenantId?: string): Promise<
  Array<{ seq: number; prevHash: string; chainHash: string; payload: unknown }>
> {
  if (!db) return [];
  try {
    const newestFirst = await db
      .select({
        seq: auditEntries.seq,
        prevHash: auditEntries.prevHash,
        chainHash: auditEntries.chainHash,
        payload: auditEntries.payload,
      })
      .from(auditEntries)
      .where(tenantId === undefined ? undefined : eq(auditEntries.tenantId, tenantId))
      .orderBy(desc(auditEntries.seq))
      .limit(limit);
    return newestFirst.reverse();
  } catch (error) {
    throw sanitizeDbError('loadAuditChain', error);
  }
}

export async function countAuditEntries(tenantId: string): Promise<number> {
  if (!db) return 0;
  try {
    return await db.$count(auditEntries, eq(auditEntries.tenantId, tenantId));
  } catch (error) {
    throw sanitizeDbError('countAuditEntries', error);
  }
}

export async function loadRevokedPermits(): Promise<string[]> {
  if (!db) return [];
  try {
    const rows = await db
      .select({ permitId: revokedPermitIds.permitId })
      .from(revokedPermitIds);
    return rows.map((r) => r.permitId);
  } catch (error) {
    throw sanitizeDbError('loadRevokedPermits', error);
  }
}

export async function saveRevokedPermit(
  permitId: string,
  revokedByUid?: string | null,
): Promise<void> {
  if (!db) return;
  try {
    await db
      .insert(revokedPermitIds)
      .values({
        permitId,
        revokedByUid: revokedByUid ?? null,
      })
      .onConflictDoNothing({ target: revokedPermitIds.permitId });
  } catch (error) {
    throw sanitizeDbError('saveRevokedPermit', error);
  }
}

export async function getClusterRevision(): Promise<number> {
  if (!db) return 0;
  try {
    const rows = await db
      .select({ value: workspaceState.value })
      .from(workspaceState)
      .where(eq(workspaceState.key, 'cluster_rev'));
    const raw = rows[0]?.value;
    const num = Number(raw);
    return Number.isFinite(num) ? num : 0;
  } catch (error) {
    throw sanitizeDbError('getClusterRevision', error);
  }
}

export async function bumpClusterRevision(): Promise<number> {
  if (!pool) return 0;
  try {
    const res = await pool.query<{ rev: string | number }>(
      `INSERT INTO workspace_state (key, value, updated_at)
       VALUES ('cluster_rev', to_jsonb(1::bigint), NOW())
       ON CONFLICT (key) DO UPDATE
         SET value = to_jsonb(
           CASE
             WHEN (workspace_state.value #>> '{}') ~ '^[0-9]+$'
               THEN (workspace_state.value #>> '{}')::bigint + 1
             ELSE 1::bigint
           END
         ),
         updated_at = NOW()
       RETURNING (value #>> '{}')::bigint AS rev`,
    );
    return Number(res.rows[0]?.rev || 1);
  } catch (error) {
    throw sanitizeDbError('bumpClusterRevision', error);
  }
}

const AUDIT_CHAIN_LOCK_ID = 748291;

type ChainHashFn = (prevHash: string, payload: unknown) => string;
type AuditHead = { seq: number; chain_hash: string; signature: string };

const signAuditHead = (seq: number, chainHash: string, hash: ChainHashFn) => hash('AUDIT_HEAD_V1', { seq, chain_hash: chainHash });

async function readAuditHead(client: PoolClient, hash: ChainHashFn): Promise<{ stored: boolean; head: AuditHead | null }> {
  const { rows: [row] } = await client.query<{ value: AuditHead | null }>("SELECT value FROM workspace_state WHERE key = 'audit_head'");
  const value = row?.value;
  return { stored: Boolean(row), head: value && value.signature === signAuditHead(value.seq, value.chain_hash, hash) ? value : null };
}

export async function appendAuditTransactional(
  entry: {
    entryId: string;
    event: string;
    target: string;
    tenantId: string;
    actorUid?: string | null;
    payload: Record<string, unknown>;
  },
  computeChainHashFn: ChainHashFn,
): Promise<{ seq: number; prevHash: string; chainHash: string; payload: Record<string, unknown> } | null> {
  if (!pool) return null;
  const client = await pool.connect();
  let failed = false;
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_CHAIN_LOCK_ID]);

    const tailRes = await client.query<{ seq: number; chain_hash: string }>(
      'SELECT seq, chain_hash FROM audit_entries ORDER BY seq DESC LIMIT 1',
    );
    const tail = tailRes.rows[0];
    const { stored, head } = await readAuditHead(client, computeChainHashFn);
    const last = head && head.seq > Number(tail?.seq ?? 0) ? head : tail;
    const seq = Number(last?.seq ?? 0) + 1;
    const prevHash = last ? String(last.chain_hash) : '0'.repeat(64);
    const payload = stored ? entry.payload : { ...entry.payload, log_sealed: true };
    const chainHash = computeChainHashFn(prevHash, payload);

    await client.query(
      `INSERT INTO audit_entries (seq, entry_id, event, target, tenant_id, actor_uid, prev_hash, chain_hash, payload)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)`,
      [
        seq,
        entry.entryId,
        entry.event,
        entry.target,
        entry.tenantId,
        entry.actorUid ?? null,
        prevHash,
        chainHash,
        JSON.stringify(payload),
      ],
    );
    if (head || !stored) {
      await client.query(
        `INSERT INTO workspace_state (key, value) VALUES ('audit_head', $1::jsonb)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
        [JSON.stringify({ seq, chain_hash: chainHash, signature: signAuditHead(seq, chainHash, computeChainHashFn) })],
      );
    }

    await client.query('COMMIT');
    return { seq, prevHash, chainHash, payload };
  } catch (error) {
    failed = true;
    throw sanitizeDbError('appendAuditTransactional', error);
  } finally {
    client.release(failed);
  }
}

const SCHEDULER_LOCK_ID = 748292;

export async function tryClaimQueuedJob(jobId: string): Promise<boolean> {
  if (!pool) return true;
  try {
    const res = await pool.query(
      `UPDATE workspace_records
          SET data = jsonb_set(
                jsonb_set(data, '{state}', '"running"'::jsonb, true),
                '{updated_at}',
                to_jsonb(floor(extract(epoch from now()))::bigint),
                true
              ),
              updated_at = NOW()
        WHERE collection = 'jobs'
          AND record_id = $1
          AND COALESCE(data->>'state', '') = 'queued'
      RETURNING record_id`,
      [jobId],
    );
    return (res.rowCount || 0) > 0;
  } catch (error) {
    throw sanitizeDbError(`tryClaimQueuedJob(${jobId})`, error);
  }
}

const INSTANCE_LOCKS = 748293;
let presence: Client | null = null;

export async function holdInstanceLock(instance: number): Promise<void> {
  if (!pool || presence) return;
  const client = new Client(pool.options);
  client.on('error', () => {});
  client.on('end', () => { if (presence === client) presence = null; });
  try {
    await client.connect();
    await client.query('SELECT pg_try_advisory_lock($1, $2)', [INSTANCE_LOCKS, instance]);
    presence = client;
  } catch (error) {
    void client.end().catch(() => {});
    throw sanitizeDbError('holdInstanceLock', error);
  }
}

export async function listRunningInstances(): Promise<Set<number>> {
  if (!pool) return new Set();
  try {
    const { rows } = await pool.query<{ instance: string }>(
      `SELECT objid::text AS instance FROM pg_locks
        WHERE locktype = 'advisory' AND granted AND classid = $1 AND objsubid = 2
          AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`,
      [INSTANCE_LOCKS],
    );
    return new Set(rows.map((row) => Number(row.instance)));
  } catch (error) {
    throw sanitizeDbError('listRunningInstances', error);
  }
}

export async function takeOverJob(jobId: string, from: number | undefined, to: number): Promise<boolean> {
  if (!pool) return true;
  try {
    const { rowCount } = await pool.query(
      `UPDATE workspace_records
          SET data = data || jsonb_build_object('runner', $2::int, 'state', 'queued'), updated_at = NOW()
        WHERE collection = 'jobs' AND record_id = $1
          AND data->>'state' IN ('queued', 'running')
          AND data->>'runner' IS NOT DISTINCT FROM $3`,
      [jobId, to, from === undefined ? null : String(from)],
    );
    return (rowCount || 0) > 0;
  } catch (error) {
    throw sanitizeDbError(`takeOverJob(${jobId})`, error);
  }
}

export async function withSchedulerLock<T>(
  fn: () => Promise<T>,
): Promise<{ acquired: boolean; result?: T }> {
  if (!pool) {
    return { acquired: true, result: await fn() };
  }
  const client = await pool.connect();
  let acquired = false;
  let usable = false;
  try {
    const lockRes = await client.query<{ locked: boolean }>(
      'SELECT pg_try_advisory_lock($1) AS locked',
      [SCHEDULER_LOCK_ID],
    );
    acquired = Boolean(lockRes.rows[0]?.locked);
    usable = true;
    if (!acquired) {
      return { acquired: false };
    }
    const result = await fn();
    return { acquired: true, result };
  } finally {
    if (acquired) {
      await client.query('SELECT pg_advisory_unlock($1)', [SCHEDULER_LOCK_ID]).catch(() => { usable = false; });
    }
    client.release(!usable);
  }
}

async function verifyAuditRows(
  client: PoolClient,
  computeChainHashFn: ChainHashFn,
  safeEqualFn: (a: string, b: string) => boolean,
  batchSize: number,
) {
  const { stored, head } = await readAuditHead(client, computeChainHashFn);
  let lastSeq = 0;
  let prev = '0'.repeat(64);
  let verifiedCount = 0;
  let marked = false;
  let endFound = false;
  const answer = (valid: boolean, detail: string) => ({
    valid, detail, length: verifiedCount, total_seq: lastSeq, checkpoint_seq: 0, tail_hash: prev, source: 'database',
  });

  while (true) {
    const res = await client.query<{
      seq: string | number;
      prev_hash: string;
      chain_hash: string;
      payload: Record<string, unknown>;
    }>(
      `SELECT seq, prev_hash, chain_hash, payload
         FROM audit_entries
        WHERE seq > $1
        ORDER BY seq ASC
        LIMIT $2`,
      [lastSeq, batchSize],
    );

    for (const row of res.rows) {
      const seqNum = Number(row.seq);
      if (row.prev_hash && !safeEqualFn(row.prev_hash, prev)) {
        return answer(false, `Previous hash link broken at database sequence #${seqNum}`);
      }
      if (!safeEqualFn(computeChainHashFn(prev, row.payload), row.chain_hash)) {
        return answer(false, `Hash mismatch at database sequence #${seqNum}`);
      }
      if (row.payload.log_sealed) {
        if (marked) return answer(false, `The signed end of the log was removed before database sequence #${seqNum}`);
        marked = true;
      }
      prev = row.chain_hash;
      lastSeq = seqNum;
      verifiedCount += 1;
      endFound ||= head?.seq === seqNum && head.chain_hash === prev;
    }

    if (res.rows.length < batchSize) break;
  }

  if (stored ? !endFound : marked) {
    return answer(false, `Entries after database sequence #${lastSeq} were removed, or the signed end of the log was changed`);
  }
  return answer(true, `Verified ${verifiedCount} audit entries from PostgreSQL genesis`);
}

export async function verifyAuditChainFromDb(
  computeChainHashFn: ChainHashFn,
  safeEqualFn: (a: string, b: string) => boolean,
  batchSize = 1000,
): Promise<{
  valid: boolean;
  detail: string;
  length: number;
  total_seq: number;
  checkpoint_seq: number;
  tail_hash: string;
  source: string;
}> {
  if (!pool) {
    return {
      valid: false,
      detail: 'PostgreSQL pool is not configured',
      length: 0,
      total_seq: 0,
      checkpoint_seq: 0,
      tail_hash: '0'.repeat(64),
      source: 'database',
    };
  }
  const size = Math.max(100, Math.min(5000, Number(batchSize) || 1000));
  const client = await pool.connect();
  let failed = true;
  try {
    await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    const result = await verifyAuditRows(client, computeChainHashFn, safeEqualFn, size);
    await client.query('COMMIT');
    failed = false;
    return result;
  } finally {
    client.release(failed);
  }
}
