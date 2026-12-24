#!/usr/bin/env bash
# Makes a backup and checks it. With --restore-temp it is also restored into a temporary database.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "${SCRIPT_DIR}/db-env.sh"
connect_settings

TMP_DIR="$(mktemp -d)"
DUMP_FILE="${TMP_DIR}/check.dump"
TEMP_DB="ishastra_restore_check_$$"
cleanup() {
  rm -rf "${TMP_DIR}"
  if [ "${1:-}" = "--restore-temp" ]; then dropdb --if-exists "${TEMP_DB}" 2>/dev/null || true; fi
}
trap 'cleanup "${1:-}"' EXIT

bash "${SCRIPT_DIR}/backup-db.sh" "${DUMP_FILE}"
bash "${SCRIPT_DIR}/restore-db.sh" --verify "${DUMP_FILE}"

if [ "${1:-}" = "--restore-temp" ]; then
  createdb "${TEMP_DB}"
  SQL_DB_NAME="${TEMP_DB}" bash "${SCRIPT_DIR}/restore-db.sh" "${DUMP_FILE}" --confirm
  TABLES="$(psql --dbname="${TEMP_DB}" -tAc "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename IN ('users','workspace_state','workspace_records','audit_entries','revoked_permit_ids')")"
  if [ "${TABLES}" -ne 5 ]; then
    echo "Error: expected 5 core tables in the restored database, found ${TABLES}." >&2
    exit 1
  fi
  echo "Restore verification passed (${TABLES}/5 core tables)."
fi
