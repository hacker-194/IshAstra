#!/bin/sh
set -eu

envsubst < /etc/patroni.yml.tmpl > /tmp/patroni.yml
chmod 600 /tmp/patroni.yml
chmod 700 "${PATRONI_POSTGRESQL_DATA_DIR:-/var/lib/postgresql/data}"
exec "$@"
