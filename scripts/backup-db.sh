#!/usr/bin/env bash
set -euo pipefail

# Custom-format PostgreSQL backup for IshAstra.
# Usage: scripts/backup-db.sh [output-file]
# Reads SQL_HOST, SQL_PORT (default 5432), SQL_DB_NAME, and SQL_ADMIN_USER/SQL_USER
# from the environment (pass SQL_ADMIN_PASSWORD/SQL_PASSWORD via env, never CLI args).

OUT_FILE="${1:-ishastra-backup-$(date -u +%Y%m%dT%H%M%SZ).dump}"

: "${SQL_HOST:?SQL_HOST is required}"
: "${SQL_DB_NAME:?SQL_DB_NAME is required}"

DB_PORT="${SQL_PORT:-5432}"
DB_USER="${SQL_ADMIN_USER:-${SQL_USER:-}}"
DB_PASSWORD="${SQL_ADMIN_PASSWORD:-${SQL_PASSWORD:-}}"

if [ -z "${DB_USER}" ]; then
  echo "Error: SQL_ADMIN_USER or SQL_USER is required." >&2
  exit 1
fi
if [ -z "${DB_PASSWORD}" ]; then
  echo "Error: SQL_ADMIN_PASSWORD or SQL_PASSWORD is required." >&2
  exit 1
fi

command -v pg_dump >/dev/null 2>&1 || {
  echo "Error: pg_dump is not installed." >&2
  exit 1
}

OUT_DIR="$(dirname "${OUT_FILE}")"
mkdir -p "${OUT_DIR}"

TMP_FILE="${OUT_FILE}.tmp.$$"
trap 'rm -f "${TMP_FILE}"' EXIT

umask 077
PGPASSWORD="${DB_PASSWORD}" pg_dump \
  --host="${SQL_HOST}" \
  --port="${DB_PORT}" \
  --username="${DB_USER}" \
  --dbname="${SQL_DB_NAME}" \
  --format=custom \
  --no-owner \
  --no-acl \
  --file="${TMP_FILE}"

mv "${TMP_FILE}" "${OUT_FILE}"
trap - EXIT

echo "Backup written to ${OUT_FILE}"
echo "Verify archive integrity with: pg_restore --list \"${OUT_FILE}\" >/dev/null"
