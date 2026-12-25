# shellcheck shell=bash
# Database settings for the backup scripts, which source this file. Exported variables win over the
# project's .env, which is read as data and never run, so that a password may contain any character.

ENV_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.env"

setting() {
  if [ -n "${!1:-}" ]; then printf '%s' "${!1}"; return; fi
  [ -r "${ENV_FILE}" ] || return 0
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "${ENV_FILE}" | tail -n 1 | tr -d '\r' |
    sed -e "s/^\"\(.*\)\"[[:space:]]*\$/\1/;t" -e "s/^'\(.*\)'[[:space:]]*\$/\1/;t" -e 's/[[:space:]]\{1,\}#.*$//;s/[[:space:]]*$//'
}

is_off() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in 0 | false | off | no | disable) return 0 ;; *) return 1 ;; esac
}

checksum() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi | cut -d ' ' -f 1
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || { echo "Error: $1 is not installed." >&2; exit 1; }
}

# A backup made with tools of another major version than the server's may not be restorable into that server.
check_versions() {
  local tools server
  tools="$(pg_restore --version | sed 's/[^0-9]*\([0-9]*\).*/\1/')"
  server="$(($(psql -tAc 'SHOW server_version_num') / 10000))"
  [ "${tools}" = "${server}" ] || {
    echo "the server is PostgreSQL ${server}, the tools here are version ${tools}. Use tools of version ${server}, or with Docker set BACKUP_POSTGRES_VERSION=${server} in .env."
    return 1
  }
}

connect_settings() {
  PGHOST="$(setting SQL_HOST)" PGDATABASE="$(setting SQL_DB_NAME)" PGPORT="$(setting SQL_PORT)"
  PGUSER="$(setting SQL_ADMIN_USER)" PGPASSWORD="$(setting SQL_ADMIN_PASSWORD)"
  PGPORT="${PGPORT:-5432}" PGUSER="${PGUSER:-$(setting SQL_USER)}" PGPASSWORD="${PGPASSWORD:-$(setting SQL_PASSWORD)}"
  if [ -z "${PGHOST}" ] || [ -z "${PGDATABASE}" ] || [ -z "${PGUSER}" ] || [ -z "${PGPASSWORD}" ]; then
    echo "Error: set SQL_HOST, SQL_DB_NAME, and SQL_USER/SQL_PASSWORD (or SQL_ADMIN_USER/SQL_ADMIN_PASSWORD) in .env." >&2
    exit 1
  fi
  export PGHOST PGPORT PGDATABASE PGUSER PGPASSWORD

  local ssl
  ssl="$(setting SQL_SSL)"
  if [ -n "${ssl}" ] && ! is_off "${ssl}"; then
    if is_off "$(setting SQL_SSL_REJECT_UNAUTHORIZED)"; then
      export PGSSLMODE=require
    else
      export PGSSLMODE=verify-full PGSSLROOTCERT="${PGSSLROOTCERT:-$(setting NODE_EXTRA_CA_CERTS)}"
      PGSSLROOTCERT="${PGSSLROOTCERT:-system}"
    fi
  fi
}
