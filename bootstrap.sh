#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
info()  { echo -e "${GREEN}[bootstrap]${NC} $*"; }
warn()  { echo -e "${YELLOW}[bootstrap]${NC} $*"; }
error() { echo -e "${RED}[bootstrap]${NC} $*" >&2; exit 1; }

for arg in "$@"; do
  case "$arg" in
    --stop)   docker compose down --remove-orphans; info "stopped."; exit 0 ;;
    --status) docker compose ps; docker compose exec ishastra curl -fsS http://localhost:8000/api/ready 2>/dev/null | python3 -m json.tool 2>/dev/null || true; exit 0 ;;
    --logs)   docker compose logs -f --tail=100 ishastra egress-gateway; exit 0 ;;
    --help|-h) printf '%s\n' "Usage: ./bootstrap.sh [--stop|--status|--logs|--help]" "Set secrets in .env, then run ./bootstrap.sh to start the local Compose stack."; exit 0 ;;
    *) error "unknown option: $arg" ;;
  esac
done

command -v docker >/dev/null 2>&1   || error "docker is required"
docker compose version >/dev/null 2>&1 || error "docker compose v2 is required"

if [ ! -f .env ]; then
  info "No .env found — generating local Compose secrets..."
  python3 scripts/generate-secrets.py --env-file --output-dir /tmp/ishastra-bootstrap-secrets 2>/dev/null

  POSTGRES_PW=$(python3 -c "
import re, sys
c=open('/tmp/ishastra-bootstrap-secrets/.env.secrets').read()
m=re.search(r'postgresql://ishastra:([^@]+)@', c); print(m.group(1) if m else sys.exit(1))
")
  APP_PW=$(python3 -c "import secrets; print(secrets.token_urlsafe(24))")
  API_KEY=$(python3 -c "
import re; c=open('/tmp/ishastra-bootstrap-secrets/.env.secrets').read()
m=re.search(r'ISHASTRA_API_KEY=\"([^\"]+)\"', c); print(m.group(1) if m else '')
")
  HMAC_KEY=$(python3 -c "
import re; c=open('/tmp/ishastra-bootstrap-secrets/.env.secrets').read()
m=re.search(r'ISHASTRA_AUDIT_HMAC_KEY=\"([^\"]+)\"', c); print(m.group(1) if m else '')
")
  ENC_KEY=$(python3 -c "
import re; c=open('/tmp/ishastra-bootstrap-secrets/.env.secrets').read()
m=re.search(r'ISHASTRA_ENCRYPTION_KEY=\"([^\"]+)\"', c); print(m.group(1) if m else '')
")
  GF_PW=$(python3 -c "import secrets; print(secrets.token_urlsafe(20))")
  KC_PW=$(python3 -c "import secrets; print(secrets.token_urlsafe(20))")

  cat > .env <<ENVEOF
# IshAstra v4.0.2 — Local Compose Environment (auto-generated)
ISHASTRA_ENV=development
ISHASTRA_API_KEY=${API_KEY}
ISHASTRA_AUDIT_HMAC_KEY=${HMAC_KEY}
ISHASTRA_ENCRYPTION_KEY=${ENC_KEY}
ISHASTRA_LOG_FORMAT=json
ISHASTRA_LOG_LEVEL=INFO
ISHASTRA_WORKERS=4
ISHASTRA_QUEUE_MODE=postgres
ISHASTRA_RETENTION_DAYS=90
ISHASTRA_TRUSTED_PROXIES=172.0.0.0/8,127.0.0.1
ISHASTRA_GATEWAY_URL=http://egress-gateway:8080
ISHASTRA_BACKUP_DIR=/var/lib/ishastra/backups
ISHASTRA_DATABASE_URL=postgresql://ishastra_app:${APP_PW}@postgres:5432/ishastra
POSTGRES_PASSWORD=${POSTGRES_PW}
ISHASTRA_APP_PASSWORD=${APP_PW}
ISHASTRA_REDIS_URL=redis://redis:6379/0
ISHASTRA_REDIS_REQUIRED=1
ISHASTRA_SCOPE_FILE=/etc/ishastra/scopes/default.json
ISHASTRA_METRICS_ENABLED=true
ISHASTRA_OTEL_ENABLED=false
GRAFANA_PASSWORD=${GF_PW}
KEYCLOAK_ADMIN=admin
KEYCLOAK_ADMIN_PASSWORD=${KC_PW}
ENVEOF
  chmod 600 .env
  info ".env written (mode 600)"

  cp /tmp/ishastra-bootstrap-secrets/scope-signing-key.pem scope-signing-key.pem
  cp /tmp/ishastra-bootstrap-secrets/scope-jwks.json scope-jwks.json
  info "Scope signing key and public JWKS written for future signed scopes"
else
  info ".env already exists — skipping secret generation"
fi

mkdir -p deploy/monitoring/prometheus-secrets
grep ISHASTRA_API_KEY .env | cut -d= -f2 > deploy/monitoring/prometheus-secrets/token
chmod 600 deploy/monitoring/prometheus-secrets/token

mkdir -p /var/lib/ishastra/backups 2>/dev/null || mkdir -p "$REPO_ROOT/.ishastra-backups"

info "Building Docker image (ishastra:latest)..."
docker build -t ishastra:latest -t ishastra:4.0.2 . 2>&1 | grep -E "^#[0-9]+ (DONE|ERROR|CACHED)|Successfully|error" || true
info "Image built."

info "Starting stack (postgres → redis → migrate → api + gateway + monitoring)..."
docker compose up -d postgres redis 2>&1 | tail -3
info "Waiting for postgres to be healthy..."
for i in $(seq 1 30); do
  docker compose exec -T postgres pg_isready -U ishastra -d ishastra >/dev/null 2>&1 && break
  sleep 2
done

info "Running database migrations..."
docker compose run --rm migrate 2>&1 | tail -5

docker compose up -d 2>&1 | tail -5

info "Waiting for API to become healthy (up to 60s)..."
HEALTHY=0
for i in $(seq 1 30); do
  STATUS=$(docker compose exec -T ishastra curl -fsS http://localhost:8000/api/health 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('status',''))" 2>/dev/null || echo "")
  if [ "$STATUS" = "healthy" ]; then
    HEALTHY=1; break
  fi
  sleep 2
done

if [ "$HEALTHY" = "0" ]; then
  warn "API not healthy after 60s — check: docker compose logs ishastra"
else
  info "API is healthy."
fi

API_KEY=$(grep ISHASTRA_API_KEY .env | cut -d= -f2)
GF_PW=$(grep GRAFANA_PASSWORD .env | cut -d= -f2)

echo ""
echo -e "${GREEN}════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  IshAstra v4.0.2 is running${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════════${NC}"
echo ""
echo "  API           http://localhost:8000"
echo "  API key       $API_KEY"
echo "  Health        http://localhost:8000/api/health"
echo "  Readiness     http://localhost:8000/api/ready"
echo "  Grafana       http://localhost:3000  (admin / $GF_PW)"
echo "  Prometheus    http://localhost:9090"
echo "  Jaeger traces http://localhost:16686"
echo ""
echo "  Quick test:"
echo "    curl -H 'X-API-Key: $API_KEY' http://localhost:8000/api/health"
echo ""
echo "  Stop:   ./bootstrap.sh --stop"
echo "  Status: ./bootstrap.sh --status"
echo "  Logs:   ./bootstrap.sh --logs"
echo ""
warn "Save .env — it contains your encryption key. Rotate before exposing to internet."
