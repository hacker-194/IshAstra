#!/bin/sh
# Patroni entrypoint - renders config template and starts Patroni
set -eu

# Render Patroni config from template
envsubst < /etc/patroni.yml.tmpl > /etc/patroni.yml

# Create callback scripts directory
mkdir -p /etc/patroni

# Create on_start callback
cat > /etc/patroni/on_start.sh <<'EOF'
#!/bin/sh
# Create ishastra_app role and database on first start
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE ROLE ishastra_app
    LOGIN PASSWORD 'ishastra_app_password'
    NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE ishastra TO ishastra_app;
GRANT USAGE ON SCHEMA public TO ishastra_app;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ishastra_app;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO ishastra_app;
SQL
EOF
chmod +x /etc/patroni/on_start.sh

# Create on_stop callback
cat > /etc/patroni/on_stop.sh <<'EOF'
#!/bin/sh
# Cleanup on stop
exit 0
EOF
chmod +x /etc/patroni/on_stop.sh

# Create on_role_change callback
cat > /etc/patroni/on_role_change.sh <<'EOF'
#!/bin/sh
# Log role changes
echo "$(date): Role changed to $1" >> /var/log/patroni_role_changes.log
exit 0
EOF
chmod +x /etc/patroni/on_role_change.sh

# Execute the command
exec "$@"