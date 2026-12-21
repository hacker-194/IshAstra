#!/bin/sh
set -eu

: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}"
: "${ISHASTRA_APP_PASSWORD:?ISHASTRA_APP_PASSWORD is required}"
export PGPASSWORD="$POSTGRES_PASSWORD"

until psql -h haproxy -p 5432 -U postgres -d postgres -tAc "SELECT 1" >/dev/null 2>&1; do
    sleep 2
done

if [ "$(psql -h haproxy -p 5432 -U postgres -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='ishastra'")" != "1" ]; then
    createdb -h haproxy -p 5432 -U postgres ishastra
fi

psql -h haproxy -p 5432 -U postgres -d postgres -v ON_ERROR_STOP=1 \
  -v app_password="$ISHASTRA_APP_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE ishastra_app LOGIN PASSWORD %L NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ishastra_app')
\gexec
SELECT format('ALTER ROLE ishastra_app PASSWORD %L', :'app_password')
\gexec
SQL

psql -h haproxy -p 5432 -U postgres -d ishastra -v ON_ERROR_STOP=1 <<'SQL'
GRANT CONNECT ON DATABASE ishastra TO ishastra_app;
GRANT USAGE ON SCHEMA public TO ishastra_app;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ishastra_app;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO ishastra_app;
SQL
