#!/usr/bin/env bash
# Installs IshAstra on this computer with Docker: writes .env with new secrets and starts everything.
# Usage: scripts/setup.sh <your e-mail address>
set -euo pipefail
cd "$(dirname "$0")/.."

stop() { echo "$1" >&2; exit 1; }
email="${1:-}"
[[ "$email" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] || stop "Usage: scripts/setup.sh <your e-mail address>"
[ ! -e .env ] || stop "There is a .env already, and it is not changed. Start IshAstra with: docker compose up -d --build"
docker compose version >/dev/null 2>&1 || stop "Docker with Compose is missing, see https://docs.docker.com/get-docker/"
docker info >/dev/null 2>&1 || stop "Docker is not running, or you may not use it."

edits=(-e "s/^ISHASTRA_ALLOWED_EMAILS=.*/&$email/" -e "s/^ISHASTRA_ADMIN_EMAILS=.*/&$email/")
for name in ISHASTRA_API_KEY ISHASTRA_AUDIT_HMAC_KEY ISHASTRA_BUNDLE_SECRET ISHASTRA_PASSPORT_SECRET SQL_PASSWORD; do
  edits+=(-e "s/^$name=.*/&$(openssl rand -hex 32)/")
done
(umask 077 && sed "${edits[@]}" .env.example > .env)

docker compose up -d --build --wait
cat <<DONE

IshAstra is running: http://localhost:3000
Sign in with Google as $email, or with the API key that this shows:
  grep ISHASTRA_API_KEY .env
Keep a copy of .env in a safe place: it holds the keys of the audit log and the signatures.
DONE
