#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

export ISHASTRA_IMAGE="${1:?Usage: scripts/test-image.sh <image>}"
export COMPOSE_PROJECT_NAME=ishastra-image-test
export SQL_ADMIN_USER=ishastra_owner ISHASTRA_ALLOWED_DOMAINS=example.com ISHASTRA_EXTERNAL_SCANNERS=1 ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE=1
# The defaults need a person with a second factor and a customer approval, which this test does not have.
export ISHASTRA_REQUIRE_MFA=0 ISHASTRA_REQUIRE_APPROVAL=0
for name in ISHASTRA_API_KEY ISHASTRA_AUDIT_HMAC_KEY ISHASTRA_BUNDLE_SECRET ISHASTRA_PASSPORT_SECRET SQL_PASSWORD SQL_ADMIN_PASSWORD; do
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
compose exec -T ishastra nuclei -version >/dev/null 2>&1
curl -fsSk --max-time 10 --connect-to "localhost:443:$(compose port caddy 443)" https://localhost/api/ready | jq -e .ready >/dev/null
echo "The proxy answers over HTTPS."

APP="http://$(compose port ishastra 3000)"
api() { curl -sS --fail-with-body --max-time 120 -H "Authorization: Bearer $ISHASTRA_API_KEY" -H 'Content-Type: application/json' "$APP$1" "${@:2}"; }
api /api/scope -d '{"program":"Image test","include":["127.0.0.1"],"allowed_ports":[3000]}' >/dev/null
JOB=$(api /api/ci/gate -d '{"target":"http://127.0.0.1:3000","profile":"network","fail_on":"critical"}' | jq -r .job_id)
api "/api/assess/$JOB" | jq -e '.coverage.adapters | map("\(.adapter): \(.state)"), (length == 4 and all(.state == "ok" or .adapter == "nmap"))'
echo "The image works: $ISHASTRA_IMAGE"
