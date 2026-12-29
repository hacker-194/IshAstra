#!/usr/bin/env bash
set -euo pipefail

SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")/../scripts" && pwd)"
OUT_FILE="${BACKUP_DIR:-/var/backups/ishastra}/ishastra-backup-$(date -u +%Y%m%dT%H%M%SZ).dump"
export BACKUP_RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"

bash "${SCRIPTS}/backup-db.sh" "${OUT_FILE}"
bash "${SCRIPTS}/restore-db.sh" --verify "${OUT_FILE}"
