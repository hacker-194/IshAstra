import { and, asc, eq } from 'drizzle-orm';
import { db } from './index.ts';
import {
  auditEntries,
  revokedPermitIds,
  users,
  workspaceRecords,
  workspaceState,
} from './schema.ts';

function sanitizeDbError(context: string, error: unknown): Error {
  console.error(`[DB] ${context}:`, error);
  return new Error('Database operation failed. Please try again later.', {
    cause: error,
  });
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

export async function saveState(key: string, value: unknown): Promise<void> {
  if (!db) return;
  try {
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
  data: unknown,
  opts: { ownerUid?: string | null; tenantId?: string } = {},
): Promise<void> {
  if (!db) return;
  try {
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

export async function loadAuditChain(): Promise<
  Array<{
    seq: number;
    entryId: string;
    event: string;
    target: string;
    tenantId: string;
    actorUid: string | null;
    prevHash: string;
    chainHash: string;
    payload: unknown;
  }>
> {
  if (!db) return [];
  try {
    return await db
      .select({
        seq: auditEntries.seq,
        entryId: auditEntries.entryId,
        event: auditEntries.event,
        target: auditEntries.target,
        tenantId: auditEntries.tenantId,
        actorUid: auditEntries.actorUid,
        prevHash: auditEntries.prevHash,
        chainHash: auditEntries.chainHash,
        payload: auditEntries.payload,
      })
      .from(auditEntries)
      .orderBy(asc(auditEntries.seq));
  } catch (error) {
    throw sanitizeDbError('loadAuditChain', error);
  }
}

export async function insertAuditEntry(entry: {
  seq: number;
  entryId: string;
  event: string;
  target: string;
  tenantId: string;
  actorUid?: string | null;
  prevHash: string;
  chainHash: string;
  payload: unknown;
}): Promise<void> {
  if (!db) return;
  try {
    await db
      .insert(auditEntries)
      .values({
        seq: entry.seq,
        entryId: entry.entryId,
        event: entry.event,
        target: entry.target,
        tenantId: entry.tenantId,
        actorUid: entry.actorUid ?? null,
        prevHash: entry.prevHash,
        chainHash: entry.chainHash,
        payload: entry.payload,
      })
      .onConflictDoNothing({ target: auditEntries.entryId });
  } catch (error) {
    throw sanitizeDbError('insertAuditEntry', error);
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

export async function clearRevokedPermits(): Promise<void> {
  if (!db) return;
  try {
    await db.delete(revokedPermitIds);
  } catch (error) {
    throw sanitizeDbError('clearRevokedPermits', error);
  }
}
