-- Reviewed initial schema migration for IshAstra.
-- Safe and idempotent on existing databases: uses IF NOT EXISTS throughout.

CREATE TABLE IF NOT EXISTS "users" (
  "id" serial PRIMARY KEY NOT NULL,
  "uid" text NOT NULL UNIQUE,
  "email" text NOT NULL,
  "display_name" text DEFAULT '' NOT NULL,
  "role" text DEFAULT 'owner' NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL,
  "last_login_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "workspace_state" (
  "key" text PRIMARY KEY NOT NULL,
  "value" jsonb NOT NULL,
  "updated_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "workspace_records" (
  "id" serial PRIMARY KEY NOT NULL,
  "collection" text NOT NULL,
  "record_id" text NOT NULL,
  "owner_uid" text,
  "tenant_id" text DEFAULT 'default' NOT NULL,
  "data" jsonb NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL,
  "updated_at" timestamp DEFAULT now() NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS "workspace_records_collection_record_idx"
  ON "workspace_records" USING btree ("collection", "record_id");

CREATE TABLE IF NOT EXISTS "audit_entries" (
  "id" serial PRIMARY KEY NOT NULL,
  "seq" integer NOT NULL,
  "entry_id" text NOT NULL UNIQUE,
  "event" text NOT NULL,
  "target" text DEFAULT '' NOT NULL,
  "tenant_id" text DEFAULT 'default' NOT NULL,
  "actor_uid" text,
  "prev_hash" text NOT NULL,
  "chain_hash" text NOT NULL,
  "payload" jsonb NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "revoked_permit_ids" (
  "permit_id" text PRIMARY KEY NOT NULL,
  "revoked_by_uid" text,
  "revoked_at" timestamp DEFAULT now() NOT NULL
);
