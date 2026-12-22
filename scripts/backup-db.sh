#!/usr/bin/env bash
set -euo pipefail

# Custom-format PostgreSQL backup for IshAstra with SHA-256 checksum and optional retention pruning.
# Usage: scripts/backup-db.sh [output-file]
# Env vars: SQL_HOST, SQL_PORT (default 5432), SQL_DB_NAME, SQL_ADMIN_USER/SQL_USER,
#           SQL_ADMIN_PASSWORD/SQL_PASSWORD, BACKUP_RETENTION_DAYS (optional integer).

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

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${OUT_FILE}" > "${OUT_FILE}.sha256"
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 "${OUT_FILE}" > "${OUT_FILE}.sha256"
fi

if [ -n "${BACKUP_RETENTION_DAYS:-}" ] && [[ "${BACKUP_RETENTION_DAYS}" =~ ^[0-9]+$ ]]; then
  find "${OUT_DIR}" -maxdepth 1 -type f \( -name "ishastra-backup-*.dump" -o -name "ishastra-backup-*.dump.sha256" \) -mtime +"${BACKUP_RETENTION_DAYS}" -delete
fi

echo "Backup written to ${OUT_FILE}"
if [ -f "${OUT_FILE}.sha256" ]; then
  echo "Checksum written to ${OUT_FILE}.sha256"
fi
echo "Verify archive integrity with: scripts/restore-db.sh --verify \"${OUT_FILE}\""
