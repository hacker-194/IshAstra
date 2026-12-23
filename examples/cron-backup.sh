#!/usr/bin/env bash
set -euo pipefail

# Example daily cron job for automated IshAstra PostgreSQL backups.
# Install via crontab -e:
#   0 2 * * * /opt/ishastra/examples/cron-backup.sh >> /var/log/ishastra-backup.log 2>&1

APP_DIR="${APP_DIR:-/opt/ishastra}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/ishastra}"
export BACKUP_RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"

if [ -f "${APP_DIR}/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  source "${APP_DIR}/.env"
  set +a
fi

mkdir -p "${BACKUP_DIR}"
OUT_FILE="${BACKUP_DIR}/ishastra-backup-$(date -u +%Y%m%dT%H%M%SZ).dump"

bash "${APP_DIR}/scripts/backup-db.sh" "${OUT_FILE}"
bash "${APP_DIR}/scripts/restore-db.sh" --verify "${OUT_FILE}"
