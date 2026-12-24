#!/usr/bin/env bash
# Writes a PostgreSQL backup with a checksum and removes automatic backups older than BACKUP_RETENTION_DAYS.
# Usage: scripts/backup-db.sh [output-file]
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/db-env.sh"

OUT_FILE="${1:-ishastra-backup-$(date -u +%Y%m%dT%H%M%SZ).dump}"
OUT_DIR="$(dirname "${OUT_FILE}")"
require_tool pg_dump
connect_settings
check_versions >&2 || echo "Warning: this backup may not be restorable with other tools." >&2

umask 077
mkdir -p "${OUT_DIR}"
TMP_FILE="${OUT_FILE}.tmp.$$" # gets its final name only when it is complete
trap 'rm -f "${TMP_FILE}"' EXIT
# Only the tables of IshAstra: a restore must not touch what a hosting provider keeps in the same database
pg_dump --format=custom --no-owner --no-acl --file="${TMP_FILE}" \
  --table='public.(users|workspace_state|workspace_records|audit_entries|revoked_permit_ids|schema_migrations)'
printf '%s  %s\n' "$(checksum < "${TMP_FILE}")" "$(basename "${OUT_FILE}")" > "${OUT_FILE}.sha256"
mv "${TMP_FILE}" "${OUT_FILE}"

DAYS="$(setting BACKUP_RETENTION_DAYS)"
if [[ "${DAYS}" =~ ^[0-9]+$ ]]; then
  # Only names that this script and docker-compose.yml give, never a backup that somebody named themselves
  find "${OUT_DIR}" -maxdepth 1 -type f \( -name 'ishastra-backup-*.dump*' -o -name 'ishastra-[0-9]*Z.dump*' \) -mtime "+${DAYS}" -delete
fi

echo "Backup written to ${OUT_FILE}"
echo "Check it with: scripts/restore-db.sh --verify \"${OUT_FILE}\""
