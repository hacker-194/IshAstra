import {
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  serial,
  text,
  timestamp,
  uniqueIndex,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name').notNull().default(''),
  role: text('role').notNull().default('owner'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  lastLoginAt: timestamp('last_login_at').defaultNow().notNull(),
});

export const workspaceState = pgTable('workspace_state', {
  key: text('key').primaryKey(),
  value: jsonb('value').notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const workspaceRecords = pgTable(
  'workspace_records',
  {
    id: serial('id').primaryKey(),
    collection: text('collection').notNull(),
    recordId: text('record_id').notNull(),
    ownerUid: text('owner_uid'),
    tenantId: text('tenant_id').notNull().default('default'),
    data: jsonb('data').notNull(),
    createdAt: timestamp('created_at').defaultNow().notNull(),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex('workspace_records_collection_record_idx').on(
      table.collection,
      table.recordId,
    ),
  ],
);

export const auditEntries = pgTable('audit_entries', {
  id: serial('id').primaryKey(),
  seq: integer('seq').notNull(),
  entryId: text('entry_id').notNull().unique(),
  event: text('event').notNull(),
  target: text('target').notNull().default(''),
  tenantId: text('tenant_id').notNull().default('default'),
  actorUid: text('actor_uid'),
  prevHash: text('prev_hash').notNull(),
  chainHash: text('chain_hash').notNull(),
  payload: jsonb('payload').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
}, (table) => [
  index('audit_entries_seq_idx').on(table.seq),
  index('audit_entries_tenant_seq_idx').on(table.tenantId, table.seq),
]);

export const revokedPermitIds = pgTable(
  'revoked_permit_ids',
  {
    permitId: text('permit_id').notNull(),
    revokedByUid: text('revoked_by_uid'),
    revokedAt: timestamp('revoked_at').defaultNow().notNull(),
  },
  (table) => [primaryKey({ columns: [table.permitId] })],
);
