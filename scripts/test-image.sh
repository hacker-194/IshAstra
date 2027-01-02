#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

export ISHASTRA_IMAGE="${1:?Usage: scripts/test-image.sh <image>}"
export COMPOSE_PROJECT_NAME=ishastra-image-test
export SQL_ADMIN_USER=ishastra_owner ISHASTRA_ALLOWED_DOMAINS=example.com ISHASTRA_EXTERNAL_SCANNERS=1 ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE=1
# The defaults need a person with a second factor and a customer approval, which this test does not have.
export ISHASTRA_REQUIRE_MFA=0 ISHASTRA_REQUIRE_APPROVAL=0
SECRETS=(ISHASTRA_API_KEY ISHASTRA_AUDIT_HMAC_KEY ISHASTRA_BUNDLE_SECRET ISHASTRA_PASSPORT_SECRET SQL_PASSWORD SQL_ADMIN_PASSWORD)
for name in "${SECRETS[@]}"; do
  export "$name=$(openssl rand -hex 32)"
done

compose() { docker compose --env-file /dev/null "$@"; }
finish() {
  status=$?
  [ "$status" -eq 0 ] || compose logs --tail 60
  compose down --volumes --timeout 5 >/dev/null 2>&1
  exit "$status"
}
trap finish EXIT

compose up -d --no-build --wait --wait-timeout 120
PREFLIGHT=$(compose exec -T ishastra node scripts/preflight.mjs)
echo "$PREFLIGHT"
if grep -q 'may change the audit log' <<<"$PREFLIGHT"; then exit 1; fi
compose exec -T scanner nuclei -version >/dev/null 2>&1
curl -fsSk --max-time 10 --connect-to "localhost:443:$(compose port caddy 443)" https://localhost/api/ready | jq -e .ready >/dev/null
echo "The proxy answers over HTTPS."

seen_in() { compose exec -T "$1" sh -c 'cat /proc/[0-9]*/environ 2>/dev/null | tr "\0" "\n"'; }
SERVER_SEES=$(seen_in ishastra)
SCANNER_SEES=$(seen_in scanner)
grep -qF "$ISHASTRA_API_KEY" <<<"$SERVER_SEES"
grep -qF ISHASTRA_SCANNER_SOCKET= <<<"$SCANNER_SEES"
for name in "${SECRETS[@]}"; do
  if grep -qF "${!name}" <<<"$SCANNER_SEES"; then echo "The scanner can read $name."; exit 1; fi
done
DATABASE=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(compose ps -q postgres)")
compose exec -T ishastra nc -z -w 3 "$DATABASE" 5432
if compose exec -T scanner nc -z -w 3 "$DATABASE" 5432; then echo "The scanner can reach the database."; exit 1; fi
echo "The scanner has no secrets of the server and cannot reach the database."

APP="http://$(compose port ishastra 3000)"
api() { curl -sS --fail-with-body --max-time 120 -H "Authorization: Bearer $ISHASTRA_API_KEY" -H 'Content-Type: application/json' "$APP$1" "${@:2}"; }
compose exec -d scanner node -e "require('node:http').createServer((_, res) => res.end('ok')).listen(8080, '127.0.0.1')"
until compose exec -T scanner nc -z 127.0.0.1 8080; do sleep 1; done
api /api/scope -d '{"program":"Image test","include":["127.0.0.1"],"allowed_ports":[8080]}' >/dev/null
JOB=$(api /api/ci/gate -d '{"target":"http://127.0.0.1:8080","profile":"network","fail_on":"critical"}' | jq -r .job_id)
api "/api/assess/$JOB" | jq -e '.coverage.adapters | map("\(.adapter): \(.state)"), (length == 4 and all(.state == "ok" or .adapter == "nmap"))'
echo "The image works: $ISHASTRA_IMAGE"
