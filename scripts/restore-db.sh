#!/usr/bin/env bash
# Checks a backup of backup-db.sh or restores it. A restore replaces all data of IshAstra in the database:
# stop the application first, because it would write its old data back.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/db-env.sh"

VERIFY_ONLY=0
CONFIRMED=0
DUMP_FILE=""
for arg in "$@"; do
  case "$arg" in
    --verify) VERIFY_ONLY=1 ;;
    --confirm) CONFIRMED=1 ;;
    -h | --help)
      echo "Usage:"
      echo "  $0 --verify <backup.dump>     check the file"
      echo "  $0 <backup.dump> --confirm    replace all data in the database (stop the application first)"
      exit 0
      ;;
    *) DUMP_FILE="$arg" ;;
  esac
done
if [ ! -f "${DUMP_FILE}" ]; then
  echo "Error: provide an existing .dump backup file." >&2
  exit 1
fi
require_tool pg_restore

if [ -f "${DUMP_FILE}.sha256" ] && [ "$(cut -d ' ' -f 1 "${DUMP_FILE}.sha256")" != "$(checksum < "${DUMP_FILE}")" ]; then
  echo "Error: ${DUMP_FILE} does not match its checksum." >&2
  exit 1
fi
pg_restore --file=/dev/null "${DUMP_FILE}" # reads everything; --list would accept a file that is cut off
echo "Backup is complete and readable: ${DUMP_FILE}"
[ "${VERIFY_ONLY}" -eq 0 ] || exit 0

if [ "${CONFIRMED}" -ne 1 ]; then
  echo "Refusing to replace the data in the database without --confirm." >&2
  exit 2
fi
connect_settings
check_versions >&2 || exit 1
# One transaction: if a part fails, there is no COMMIT and nothing changes, and the tables are never open to others
{
  echo 'BEGIN;'
  pg_restore --clean --if-exists --no-owner --no-acl --file=- "${DUMP_FILE}"
  cat "$(dirname "${BASH_SOURCE[0]}")/close-data-api.sql"
  echo 'COMMIT;'
} | psql --no-psqlrc --quiet --set=ON_ERROR_STOP=1 --output=/dev/null
echo "Restored into ${PGDATABASE} on ${PGHOST}:${PGPORT}."
echo "Next: run 'npm run db:migrate' (the container does it at every start), start the application, then check 'npm run preflight' and /api/audit/verify."
