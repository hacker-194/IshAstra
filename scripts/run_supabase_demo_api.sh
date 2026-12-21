#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

if [ -f "$ROOT/.env" ]; then
  set -a
  . "$ROOT/.env"
  set +a
fi

PORT="${ISHASTRA_DEMO_PORT:-8000}"
DEMO_DIR="$ROOT/.demo"
mkdir -p "$DEMO_DIR"

cleanup() {
  [ -n "${API_PID:-}" ] && kill "$API_PID" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# ---- signed scope ---------------------------------------------------------
if [ ! -f "$DEMO_DIR/scope.json" ] || [ ! -f "$DEMO_DIR/scope-jwks.json" ]; then
  echo ".demo/scope.json and .demo/scope-jwks.json are required; run scripts/demo.sh first." >&2
  exit 1
fi
export ISHASTRA_SCOPE_FILE="$DEMO_DIR/scope.json"
export ISHASTRA_SCOPE_JWKS="$DEMO_DIR/scope-jwks.json"
export ISHASTRA_SCOPE_MODE=global

if [ -z "${ISHASTRA_API_KEY:-}" ]; then
  export ISHASTRA_API_KEY="$(python3 -c 'import secrets; print("demo_" + secrets.token_hex(20))')"
fi
if [ -z "${ISHASTRA_AUDIT_HMAC_KEY:-}" ]; then
  export ISHASTRA_AUDIT_HMAC_KEY="$(python3 -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
fi
if [ -z "${ISHASTRA_ENCRYPTION_KEY:-}" ]; then
  export ISHASTRA_ENCRYPTION_KEY="$(python3 -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
fi

export ISHASTRA_WORKERS=0
export ISHASTRA_SKIP_REDIS_INIT=1

cd "$ROOT"
python3 -m uvicorn ishastra.api.app:create_app --host 127.0.0.1 --port "$PORT" --factory \
  > "$DEMO_DIR/api.log" 2>&1 &
API_PID=$!
for _ in $(seq 1 60); do
  curl -sf "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -sf "http://127.0.0.1:$PORT/api/health" >/dev/null || { echo "API did not start; see $DEMO_DIR/api.log" >&2; exit 1; }

echo "API/UI running at http://127.0.0.1:$PORT/ (Supabase-backed)"
echo "API key: ${ISHASTRA_API_KEY}" > "$DEMO_DIR/api-key.txt"
wait "$API_PID"
