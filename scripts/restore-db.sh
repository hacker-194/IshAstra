#!/usr/bin/env bash
set -euo pipefail

# Verify or restore an IshAstra custom-format PostgreSQL backup.
# Usage:
#   Verify only: scripts/restore-db.sh --verify <backup.dump>
#   Restore:     scripts/restore-db.sh <backup.dump> --confirm
# Reads SQL_HOST, SQL_PORT (default 5432), SQL_DB_NAME, SQL_ADMIN_USER/SQL_USER,
# and SQL_ADMIN_PASSWORD/SQL_PASSWORD from the environment.

VERIFY_ONLY=0
CONFIRMED=0
DUMP_FILE=""

for arg in "$@"; do
  case "$arg" in
    --verify) VERIFY_ONLY=1 ;;
    --confirm) CONFIRMED=1 ;;
    -h|--help)
      echo "Usage:"
      echo "  $0 --verify <backup.dump>"
      echo "  $0 <backup.dump> --confirm"
      exit 0
      ;;
    *) DUMP_FILE="$arg" ;;
  esac
done

if [ -z "${DUMP_FILE}" ] || [ ! -f "${DUMP_FILE}" ]; then
  echo "Error: provide an existing .dump backup file." >&2
  exit 1
fi

command -v pg_restore >/dev/null 2>&1 || {
  echo "Error: pg_restore is not installed." >&2
  exit 1
}

pg_restore --list "${DUMP_FILE}" >/dev/null
echo "Archive verified cleanly: ${DUMP_FILE}"

if [ "${VERIFY_ONLY}" -eq 1 ]; then
  exit 0
fi

if [ "${CONFIRMED}" -ne 1 ]; then
  echo "Refusing to modify target database without --confirm." >&2
  exit 2
fi

: "${SQL_HOST:?SQL_HOST is required}"
: "${SQL_DB_NAME:?SQL_DB_NAME is required}"

DB_PORT="${SQL_PORT:-5432}"
DB_USER="${SQL_ADMIN_USER:-${SQL_USER:-}}"
DB_PASSWORD="${SQL_ADMIN_PASSWORD:-${SQL_PASSWORD:-}}"

if [ -z "${DB_USER}" ] || [ -z "${DB_PASSWORD}" ]; then
  echo "Error: database user and password env vars are required." >&2
  exit 1
fi

PGPASSWORD="${DB_PASSWORD}" pg_restore \
  --host="${SQL_HOST}" \
  --port="${DB_PORT}" \
  --username="${DB_USER}" \
  --dbname="${SQL_DB_NAME}" \
  --clean \
  --if-exists \
  --single-transaction \
  --no-owner \
  --no-acl \
  "${DUMP_FILE}"

echo "Restore completed into ${SQL_DB_NAME} on ${SQL_HOST}:${DB_PORT}"
echo "Next step: run npm run preflight and verify /api/ready and /api/audit/verify"
