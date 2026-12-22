#!/usr/bin/env bash
set -euo pipefail

# End-to-end backup & restore verification for IshAstra PostgreSQL.
# Usage:
#   Archive verify only: scripts/test-backup-restore.sh
#   Full temp DB test:   scripts/test-backup-restore.sh --restore-temp

RESTORE_TEMP=0
if [ "${1:-}" = "--restore-temp" ]; then
  RESTORE_TEMP=1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_DIR="$(mktemp -d)"
DUMP_FILE="${TMP_DIR}/ishastra-backup-verify.dump"
TEMP_DB="ishastra_restore_check_$$"

cleanup() {
  if [ "${RESTORE_TEMP}" -eq 1 ] && [ -n "${SQL_HOST:-}" ] && [ -n "${DB_USER:-}" ] && [ -n "${DB_PASSWORD:-}" ]; then
    PGPASSWORD="${DB_PASSWORD}" dropdb --if-exists --host="${SQL_HOST}" --port="${DB_PORT:-5432}" --username="${DB_USER}" "${TEMP_DB}" >/dev/null 2>&1 || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

DB_PORT="${SQL_PORT:-5432}"
DB_USER="${SQL_ADMIN_USER:-${SQL_USER:-}}"
DB_PASSWORD="${SQL_ADMIN_PASSWORD:-${SQL_PASSWORD:-}}"

bash "${SCRIPT_DIR}/backup-db.sh" "${DUMP_FILE}"

if [ -f "${DUMP_FILE}.sha256" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum --check "${DUMP_FILE}.sha256"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 --check "${DUMP_FILE}.sha256"
  fi
fi

bash "${SCRIPT_DIR}/restore-db.sh" --verify "${DUMP_FILE}"

if [ "${RESTORE_TEMP}" -eq 1 ]; then
  command -v createdb >/dev/null 2>&1 || { echo "Error: createdb is not installed." >&2; exit 1; }
  command -v psql >/dev/null 2>&1 || { echo "Error: psql is not installed." >&2; exit 1; }

  PGPASSWORD="${DB_PASSWORD}" createdb --host="${SQL_HOST}" --port="${DB_PORT}" --username="${DB_USER}" "${TEMP_DB}"
  SQL_DB_NAME="${TEMP_DB}" bash "${SCRIPT_DIR}/restore-db.sh" "${DUMP_FILE}" --confirm

  TABLE_COUNT="$(PGPASSWORD="${DB_PASSWORD}" psql --host="${SQL_HOST}" --port="${DB_PORT}" --username="${DB_USER}" --dbname="${TEMP_DB}" -tAc "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name IN ('users','workspace_state','workspace_records','audit_entries','revoked_permit_ids');")"
  if [ "${TABLE_COUNT}" -lt 5 ]; then
    echo "Error: expected 5 core tables in restored database, found ${TABLE_COUNT}." >&2
    exit 1
  fi
  echo "Restore verification passed (${TABLE_COUNT}/5 core tables present in temporary DB ${TEMP_DB})."
else
  echo "Backup checksum and archive listing verified cleanly."
fi
